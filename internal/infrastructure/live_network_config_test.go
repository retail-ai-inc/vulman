//go:build integration

package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/scanner"
	"time"

	"golang.org/x/oauth2"
)

type networkConfigProbe struct {
	Name         string
	Endpoint     string
	Query        url.Values
	ComputeScope bool
}

func networkConfigProbes(project string) []networkConfigProbe {
	compute := "https://compute.googleapis.com/compute/v1/projects/" + project
	logging := "https://logging.googleapis.com/v2/projects/" + project
	management := "https://networkmanagement.googleapis.com/v1/projects/" + project + "/locations/global/vpcFlowLogsConfigs"
	return []networkConfigProbe{
		{"subnets", compute + "/aggregated/subnetworks", url.Values{"maxResults": {"100"}, "returnPartialSuccess": {"true"}}, true},
		{"firewall_rules", compute + "/global/firewalls", url.Values{"maxResults": {"100"}}, true},
		{"network_firewall_policies", compute + "/aggregated/firewallPolicies", url.Values{"maxResults": {"100"}, "returnPartialSuccess": {"true"}}, true},
		{"shared_vpc_host", compute + "/getXpnHost", url.Values{"fields": {"name,xpnProjectStatus"}}, false},
		{"flow_configs_project", management, url.Values{"pageSize": {"100"}}, false},
		{"flow_configs_organization", management + ":queryOrgVpcFlowLogsConfigs", url.Values{"pageSize": {"100"}}, false},
		{"logging_sinks", logging + "/sinks", url.Values{"pageSize": {"100"}, "filter": {`in_scope("ALL")`}}, false},
		{"logging_exclusions", logging + "/exclusions", url.Values{"pageSize": {"100"}}, false},
		{"logging_buckets", logging + "/locations/-/buckets", url.Values{"pageSize": {"100"}}, false},
		{"available_log_names", logging + "/logs", url.Values{"pageSize": {"1000"}}, false},
	}
}

// The allowlist belongs to this opt-in diagnostic, not the application runtime.
// Only these fixed GET operations can inspect configuration. Log-entry reads,
// API enablement, sink edits and firewall/network changes are refused.
type networkConfigGuard struct {
	probes      []networkConfigProbe
	impersonate string
	counts      *liveReadGuard
	base        http.RoundTripper
}

func (g networkConfigGuard) permitted(request *http.Request) bool {
	u := request.URL
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	if request.Method == http.MethodPost && u.RawQuery == "" {
		return u.Host == "oauth2.googleapis.com" && u.Path == "/token" || u.Host == "accounts.google.com" && u.Path == "/o/oauth2/token" || g.impersonate != "" && u.Host == "iamcredentials.googleapis.com" && u.Path == "/v1/projects/-/serviceAccounts/"+g.impersonate+":generateAccessToken"
	}
	if request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody {
		return false
	}
	for _, probe := range g.probes {
		endpoint, err := url.Parse(probe.Endpoint)
		if err != nil || endpoint.Host != u.Host || endpoint.Path != u.Path {
			continue
		}
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(query["pageToken"]) > 1 || len(query.Get("pageToken")) > 16384 {
			return false
		}
		query.Del("pageToken")
		return reflect.DeepEqual(query, probe.Query)
	}
	return false
}

func (g networkConfigGuard) RoundTrip(request *http.Request) (*http.Response, error) {
	if !g.permitted(request) {
		g.counts.record("refused_operation")
		return nil, errors.New("network diagnostic refused an operation outside its read-only scope")
	}
	base := g.base
	if base == nil {
		base = http.DefaultTransport
	}
	response, err := base.RoundTrip(request)
	if err != nil {
		g.counts.record("network_error")
	} else {
		g.counts.record(request.Method + "_http_" + strconv.Itoa(response.StatusCode))
	}
	return response, err
}

func TestLiveGCPNetworkLoggingConfiguration(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_NETWORK_CONFIG") != "1" {
		t.Skip("explicit read-only network configuration diagnostic opt-in required")
	}
	project := os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if !cloudProjectPattern.MatchString(project) {
		t.Fatal("explicit valid project required")
	}
	connection, err := liveWorkspaceConnection(os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), project)
	if err != nil {
		t.Fatal("saved read-only connection unavailable: " + liveErrorCode(err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("read-only credentials unavailable: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	probes := networkConfigProbes(project)
	if os.Getenv("VULMAN_LIVE_GCP_NETWORK_CONFIG_FOCUS") == "routing" {
		probes = slices.DeleteFunc(probes, func(probe networkConfigProbe) bool {
			return probe.Name != "logging_sinks" && probe.Name != "logging_exclusions" && probe.Name != "logging_buckets"
		})
	}
	if os.Getenv("VULMAN_LIVE_GCP_NETWORK_CONFIG_FOCUS") == "tcp" {
		probes = slices.DeleteFunc(probes, func(probe networkConfigProbe) bool {
			return probe.Name != "subnets" && probe.Name != "shared_vpc_host" && probe.Name != "flow_configs_project" && probe.Name != "flow_configs_organization"
		})
		for i := range probes {
			switch probes[i].Name {
			case "subnets":
				probes[i].Query.Set("fields", "items/*/subnetworks(enableFlowLogs,logConfig(enable,flowSampling)),items/*/warning(code),nextPageToken,unreachables")
			case "flow_configs_project", "flow_configs_organization":
				probes[i].Query.Set("fields", "vpcFlowLogsConfigs(state,connectionLogging),nextPageToken")
			}
		}
	}
	guard := networkConfigGuard{probes: probes, impersonate: connection.Impersonate, counts: &liveReadGuard{project: project, counts: map[string]int{}}}
	g.client.Transport = guard
	budget := int64(16 << 20)
	results := map[string]any{}
	destinations := map[string][]string{}
	activeBuckets := map[string]bool{}
	routing := map[string]int{}
	for _, probe := range probes {
		stats := map[string]any{"pages": 0, "resources": 0, "bytes": int64(0), "complete": false}
		counts := map[string]int{}
		states := map[string]int{}
		token := ""
		for page := range 10 {
			query := url.Values{}
			for key, value := range probe.Query {
				query[key] = slices.Clone(value)
			}
			if token != "" {
				query.Set("pageToken", token)
			}
			address := probe.Endpoint + "?" + query.Encode()
			source := g.artifactTokens
			if probe.ComputeScope {
				source = g.verificationTokens
			}
			if strings.HasPrefix(probe.Name, "logging_") || probe.Name == "available_log_names" {
				source = g.tokens
			}
			status, data, size, err := readNetworkConfiguration(ctx, g, guard, address, source, budget)
			budget -= size
			stats["http_status"], stats["pages"], stats["bytes"] = status, page+1, stats["bytes"].(int64)+size
			if err == nil && status == http.StatusNoContent && probe.Name == "shared_vpc_host" {
				counts["no_shared_vpc_host"]++
				stats["complete"] = true
				break
			}
			if err != nil || status != http.StatusOK {
				stats["error_code"] = liveErrorCode(err)
				if status == 403 || status == 401 {
					stats["error_code"] = googleAccessReason(data)
				}
				break
			}
			var body map[string]any
			if json.Unmarshal(data, &body) != nil {
				t.Fatal("configuration response could not be parsed")
			}
			if probe.Name == "logging_sinks" {
				for _, sink := range objectArray(body["sinks"]) {
					kind := "custom"
					if name := configText(sink, "name"); name == "_Default" || name == "_Required" {
						kind = name
					}
					if !configBool(sink, "disabled") {
						destinations[kind] = append(destinations[kind], strings.TrimPrefix(configText(sink, "destination"), "logging.googleapis.com/"))
					}
					if kind == "_Default" && !configBool(sink, "disabled") {
						if filter := configText(sink, "filter"); filter == "" || standardDefaultSinkFilter(filter) {
							routing["default_inclusion_accepts_network_log_ids"]++
						}
						for _, exclusion := range objectArray(sink["exclusions"]) {
							if configBool(exclusion, "disabled") {
								continue
							}
							if containerOnlyExclusion(configText(exclusion, "filter")) {
								routing["default_exclusions_restricted_to_container_logs"]++
							} else {
								routing["default_exclusions_need_manual_review"]++
							}
						}
					}
					printLiveJSON(t, "NETWORK_ROUTING_FILTER", map[string]any{"sink_kind": kind, "disabled": configBool(sink, "disabled"), "inclusion_filter_public_structure": publicRoutingFilter(configText(sink, "filter"))})
					for _, exclusion := range objectArray(sink["exclusions"]) {
						printLiveJSON(t, "NETWORK_ROUTING_FILTER", map[string]any{"sink_kind": kind, "exclusion": true, "disabled": configBool(exclusion, "disabled"), "filter_public_structure": publicRoutingFilter(configText(exclusion, "filter"))})
					}
				}
			}
			if probe.Name == "logging_buckets" {
				for _, bucket := range objectArray(body["buckets"]) {
					if configText(bucket, "lifecycleState") == "ACTIVE" {
						activeBuckets[configText(bucket, "name")] = true
					}
				}
			}
			counts["resources"] += summarizeNetworkConfiguration(probe.Name, body, project, counts, states)
			stats["resources"] = counts["resources"]
			token, _ = body["nextPageToken"].(string)
			if token == "" {
				stats["complete"] = counts["unreachable_scopes"] == 0
				break
			}
		}
		stats["counts"], stats["states"], stats["has_more_pages"] = counts, states, token != ""
		results[probe.Name] = stats
		printLiveJSON(t, "NETWORK_CONFIGURATION_CHECK", map[string]any{"check": probe.Name, "result": stats})
		if budget <= 0 || ctx.Err() != nil {
			t.Fatal("bounded network configuration diagnostic exhausted its budget")
		}
	}
	for kind, targets := range destinations {
		for _, target := range targets {
			if activeBuckets[target] {
				routing[kind+"_destination_is_active_local_bucket"]++
			}
		}
	}
	printLiveJSON(t, "NETWORK_CONFIGURATION_RESULT", map[string]any{"project": project, "checks": results, "routing_cross_checks": routing, "requests": guard.counts.snapshot(), "raw_logs_read_or_stored": false, "credentials_exported": false, "cloud_writes": false, "production_workspace_modified": false})
}

func readNetworkConfiguration(ctx context.Context, g *gcpReader, guard networkConfigGuard, address string, source oauth2.TokenSource, budget int64) (int, []byte, int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil) // #nosec G704 -- the fixed diagnostic allowlist is checked before credentials are attached.
	if err != nil || !guard.permitted(request) || source == nil {
		return 0, nil, 0, verificationError("invalid_response")
	}
	if g.wait != nil {
		if err := g.wait(ctx, guard.counts.project); err != nil {
			return 0, nil, 0, verificationError("request_failed")
		}
	}
	token, err := source.Token()
	if err != nil {
		return 0, nil, 0, verificationError("credentials")
	}
	token.SetAuthHeader(request)
	if g.quota != "" {
		request.Header.Set("X-Goog-User-Project", g.quota)
	}
	response, err := g.client.Do(request) // #nosec G704 -- networkConfigGuard permits only fixed project-scoped configuration GETs and the client refuses redirects.
	if err != nil {
		return 0, nil, 0, verificationError("request_failed")
	}
	defer func() { _ = response.Body.Close() }()
	limit := min(budget, int64(2<<20))
	if limit <= 0 {
		return response.StatusCode, nil, 0, errByteLimit
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return response.StatusCode, nil, int64(len(data)), verificationError("request_failed")
	}
	if int64(len(data)) > limit {
		return response.StatusCode, nil, int64(len(data)), errByteLimit
	}
	return response.StatusCode, data, int64(len(data)), nil
}

func objectArray(value any) []map[string]any {
	var result []map[string]any
	if array, ok := value.([]any); ok {
		for _, item := range array {
			if object, ok := item.(map[string]any); ok {
				result = append(result, object)
			}
		}
	}
	return result
}

func configBool(object map[string]any, key string) bool { value, _ := object[key].(bool); return value }
func configObject(object map[string]any, key string) map[string]any {
	value, _ := object[key].(map[string]any)
	return value
}
func configText(object map[string]any, key string) string {
	value, _ := object[key].(string)
	return value
}

func summarizeNetworkConfiguration(kind string, body map[string]any, project string, counts, states map[string]int) int {
	resources := 0
	if unreachable, ok := body["unreachables"].([]any); ok {
		counts["unreachable_scopes"] += len(unreachable)
	}
	switch kind {
	case "subnets", "network_firewall_policies":
		items, _ := body["items"].(map[string]any)
		for _, raw := range items {
			scope, _ := raw.(map[string]any)
			field := "subnetworks"
			if kind == "network_firewall_policies" {
				field = "firewallPolicies"
			}
			for _, item := range objectArray(scope[field]) {
				resources++
				if kind == "subnets" {
					log := configObject(item, "logConfig")
					if configBool(item, "enableFlowLogs") || configBool(log, "enable") {
						counts["flow_logging_enabled"]++
					} else {
						counts["flow_logging_disabled"]++
					}
					if sampling, ok := log["flowSampling"].(float64); ok && sampling == 0 {
						counts["zero_flow_sampling"]++
					}
					if configText(log, "filterExpr") != "" {
						counts["custom_collection_filter"]++
					}
				} else {
					for _, rule := range objectArray(item["rules"]) {
						counts["policy_rules"]++
						if !configBool(rule, "disabled") && configBool(rule, "enableLogging") {
							counts["active_rules_logging_enabled"]++
						}
					}
				}
			}
		}
	case "firewall_rules":
		for _, rule := range objectArray(body["items"]) {
			resources++
			if configBool(rule, "disabled") {
				counts["disabled_rules"]++
				continue
			}
			counts["active_rules"]++
			if configBool(configObject(rule, "logConfig"), "enable") {
				counts["active_rules_logging_enabled"]++
			} else {
				counts["active_rules_logging_disabled"]++
			}
		}
	case "shared_vpc_host":
		host := configText(body, "name")
		if host != "" {
			resources = 1
			if host != project {
				counts["different_host_project"]++
			} else {
				counts["same_project"]++
			}
		}
	case "flow_configs_project", "flow_configs_organization":
		for _, item := range objectArray(body["vpcFlowLogsConfigs"]) {
			resources++
			state := configText(item, "state")
			if !slices.Contains([]string{"ENABLED", "DISABLED"}, state) {
				state = "unknown"
			}
			states[state]++
			if state == "ENABLED" {
				switch configText(item, "connectionLogging") {
				case "ENABLED", "CONNECTION_LOGGING_ENABLED":
					counts["tcp_connection_logging_enabled"]++
				case "DISABLED", "CONNECTION_LOGGING_DISABLED":
					counts["tcp_connection_logging_disabled"]++
				case "", "CONNECTION_LOGGING_UNSPECIFIED":
					counts["tcp_connection_logging_default_disabled"]++
				default:
					counts["tcp_connection_logging_unknown"]++
				}
			}
			if sampling, ok := item["flowSampling"].(float64); ok && sampling == 0 {
				counts["zero_flow_sampling"]++
			}
			if configText(item, "filterExpr") != "" {
				counts["custom_collection_filter"]++
			}
		}
	case "logging_sinks":
		for _, sink := range objectArray(body["sinks"]) {
			resources++
			name := configText(sink, "name")
			prefix := "custom_sink"
			switch name {
			case "_Default":
				prefix = "default_sink"
			case "_Required":
				prefix = "required_sink"
			}
			if configBool(sink, "disabled") {
				counts[prefix+"_disabled"]++
			} else {
				counts[prefix+"_enabled"]++
			}
			destination := configText(sink, "destination")
			if strings.HasPrefix(destination, "logging.googleapis.com/projects/"+project+"/locations/") {
				counts[prefix+"_local_log_bucket"]++
			} else {
				counts[prefix+"_other_destination"]++
			}
			filter := configText(sink, "filter")
			if filter == "" {
				counts[prefix+"_empty_inclusion_filter"]++
			} else if standardDefaultSinkFilter(filter) {
				counts[prefix+"_standard_audit_exclusions"]++
			} else {
				counts[prefix+"_custom_inclusion_filter"]++
			}
			for _, exclusion := range objectArray(sink["exclusions"]) {
				if !configBool(exclusion, "disabled") {
					counts[prefix+"_active_exclusions"]++
				}
			}
			if configBool(sink, "interceptChildren") {
				counts["intercepting_sinks"]++
			}
		}
	case "logging_exclusions":
		for _, exclusion := range objectArray(body["exclusions"]) {
			resources++
			if !configBool(exclusion, "disabled") {
				counts["active"]++
			}
		}
	case "logging_buckets":
		for _, bucket := range objectArray(body["buckets"]) {
			resources++
			state := configText(bucket, "lifecycleState")
			if !slices.Contains([]string{"ACTIVE", "DELETE_REQUESTED", "DELETED", "CREATING", "UPDATING", "FAILED"}, state) {
				state = "unknown"
			}
			states[state]++
			if retention, ok := bucket["retentionDays"].(float64); ok {
				if retention >= 30 {
					counts["retention_at_least_30_days"]++
				} else {
					counts["retention_under_30_days"]++
				}
			}
		}
	case "available_log_names":
		if names, ok := body["logNames"].([]any); ok {
			for _, raw := range names {
				name, _ := raw.(string)
				resources++
				if source := networkLogKind(name); source != "" {
					counts[source]++
				} else if auditLogKind(name) != "" {
					counts["audit"]++
				} else {
					counts["other"]++
				}
			}
		}
	}
	return resources
}

func standardDefaultSinkFilter(filter string) bool {
	compact := strings.ToUpper(strings.Join(strings.Fields(filter), ""))
	clauses := strings.Split(compact, "AND")
	if len(clauses) < 2 || len(clauses) > 6 {
		return false
	}
	seen := map[string]bool{}
	for _, clause := range clauses {
		if !slices.Contains([]string{`NOTLOG_ID("CLOUDAUDIT.GOOGLEAPIS.COM/ACTIVITY")`, `NOTLOG_ID("CLOUDAUDIT.GOOGLEAPIS.COM/SYSTEM_EVENT")`, `NOTLOG_ID("CLOUDAUDIT.GOOGLEAPIS.COM/ACCESS_TRANSPARENCY")`, `NOTLOG_ID("EXTERNALAUDIT.GOOGLEAPIS.COM/ACTIVITY")`, `NOTLOG_ID("EXTERNALAUDIT.GOOGLEAPIS.COM/SYSTEM_EVENT")`, `NOTLOG_ID("EXTERNALAUDIT.GOOGLEAPIS.COM/ACCESS_TRANSPARENCY")`}, clause) || seen[clause] {
			return false
		}
		seen[clause] = true
	}
	return true
}

// Retain only public filter-language tokens, standard resource kinds and known
// log IDs. Private identifiers, addresses and literal values are replaced.
func publicRoutingFilter(filter string) string {
	known := []string{"AND", "OR", "NOT", "LOG_ID", "logName", "resource", "type", "severity", "sample", "insertId", "gce_subnetwork", "vpc_flow_logs_config", "gce_instance", "k8s_container", "k8s_node", "k8s_cluster", "cloudaudit.googleapis.com/activity", "cloudaudit.googleapis.com/system_event", "cloudaudit.googleapis.com/access_transparency", "externalaudit.googleapis.com/activity", "externalaudit.googleapis.com/system_event", "externalaudit.googleapis.com/access_transparency", "compute.googleapis.com/vpc_flows", "networkmanagement.googleapis.com/vpc_flows", "compute.googleapis.com/firewall", "DEFAULT", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"}
	var lexer scanner.Scanner
	lexer.Init(strings.NewReader(filter))
	lexer.Error = func(*scanner.Scanner, string) {}
	var tokens []string
	for token := lexer.Scan(); token != scanner.EOF; token = lexer.Scan() {
		value := lexer.TokenText()
		switch token {
		case scanner.String:
			decoded, err := strconv.Unquote(value)
			if err != nil || !slices.Contains(known, decoded) {
				value = `"<redacted>"`
			}
		case scanner.Ident:
			if !slices.Contains(known, value) {
				value = "<redacted>"
			}
		case scanner.Int, scanner.Float:
			value = "<number>"
		default:
			if !strings.Contains("()=<>!.,:~", value) {
				value = "<redacted>"
			}
		}
		tokens = append(tokens, value)
		if len(tokens) >= 1000 {
			tokens = append(tokens, "<truncated>")
			break
		}
	}
	return strings.Join(tokens, " ")
}

func containerOnlyExclusion(filter string) bool {
	structure := publicRoutingFilter(filter)
	prefix := `resource . type = "k8s_container"`
	return (structure == prefix || strings.HasPrefix(structure, prefix+" AND ")) && !strings.Contains(structure, " OR ")
}

func TestNetworkConfigurationDiagnosticRefusesWritesAndForeignProjects(t *testing.T) {
	project := "example-production"
	guard := networkConfigGuard{probes: networkConfigProbes(project), counts: &liveReadGuard{counts: map[string]int{}}}
	for _, probe := range guard.probes {
		request, err := http.NewRequest(http.MethodGet, probe.Endpoint+"?"+probe.Query.Encode(), nil)
		if err != nil || !guard.permitted(request) {
			t.Fatal("fixed configuration read rejected")
		}
		for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
			copy := request.Clone(context.Background())
			copy.Method = method
			if guard.permitted(copy) {
				t.Fatal("configuration guard accepted a write")
			}
		}
		foreign := request.Clone(context.Background())
		foreign.URL.Path = strings.Replace(foreign.URL.Path, project, "other-project", 1)
		if guard.permitted(foreign) {
			t.Fatal("configuration guard accepted a foreign project")
		}
		query := request.URL.Query()
		query.Set("unsafe_parameter", "unexpected")
		request.URL.RawQuery = query.Encode()
		if guard.permitted(request) {
			t.Fatal("configuration guard accepted an unbounded query")
		}
	}
	for _, endpoint := range []string{loggingEndpoint, "https://compute.googleapis.com/compute/v1/projects/example-production/global/firewalls/rule:patch", "https://serviceusage.googleapis.com/v1/projects/123/services/networkmanagement.googleapis.com:enable"} {
		request, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil || guard.permitted(request) {
			t.Fatal("diagnostic guard accepted non-configuration endpoints")
		}
	}
}

func TestNetworkConfigurationSummariesDoNotMisclassifyMissingData(t *testing.T) {
	counts, states := map[string]int{}, map[string]int{}
	var body map[string]any
	if err := json.Unmarshal([]byte(`{"items":{"regions/private-region":{"subnetworks":[{"name":"PRIVATE_SUBNET_CANARY","enableFlowLogs":false},{"logConfig":{"enable":true,"flowSampling":0}}]}},"unreachables":["private-scope"]}`), &body); err != nil {
		t.Fatal(err)
	}
	if summarizeNetworkConfiguration("subnets", body, "example-production", counts, states) != 2 || counts["flow_logging_disabled"] != 1 || counts["flow_logging_enabled"] != 1 || counts["zero_flow_sampling"] != 1 || counts["unreachable_scopes"] != 1 {
		t.Fatal("subnet coverage summary was inaccurate")
	}
	data, _ := json.Marshal(counts)
	if strings.Contains(string(data), "PRIVATE_SUBNET_CANARY") || strings.Contains(string(data), "private-scope") {
		t.Fatal("configuration names leaked into the aggregate report")
	}
	if !standardDefaultSinkFilter(`NOT LOG_ID("cloudaudit.googleapis.com/activity") AND NOT LOG_ID("cloudaudit.googleapis.com/system_event")`) || standardDefaultSinkFilter(`NOT LOG_ID("compute.googleapis.com/firewall")`) || standardDefaultSinkFilter(`logName:"private-service"`) {
		t.Fatal("custom routing filters were presented as standard routing")
	}
	redacted := publicRoutingFilter(`resource.type="gce_subnetwork" AND labels.private_name="SECRET_NAME" AND jsonPayload.src_ip="192.0.2.45"`)
	if strings.Contains(redacted, "SECRET_NAME") || strings.Contains(redacted, "192.0.2.45") || strings.Contains(redacted, "private_name") || !strings.Contains(redacted, "gce_subnetwork") {
		t.Fatal("private routing filter literals were not redacted")
	}
}

func TestNetworkRoutingFilterClassification(t *testing.T) {
	if !containerOnlyExclusion(`resource.type="k8s_container" AND resource.labels.namespace_name="private-namespace"`) || containerOnlyExclusion(`resource.type="k8s_container" OR resource.type="gce_subnetwork"`) || containerOnlyExclusion(`NOT resource.type="k8s_container"`) {
		t.Fatal("network-relevant exclusions were misclassified as container-only")
	}
	if !standardDefaultSinkFilter(`NOT LOG_ID("cloudaudit.googleapis.com/activity") AND NOT LOG_ID("externalaudit.googleapis.com/activity") AND NOT LOG_ID("cloudaudit.googleapis.com/system_event") AND NOT LOG_ID("externalaudit.googleapis.com/system_event") AND NOT LOG_ID("cloudaudit.googleapis.com/access_transparency") AND NOT LOG_ID("externalaudit.googleapis.com/access_transparency")`) {
		t.Fatal("current standard default sink filter was not recognized")
	}
}
