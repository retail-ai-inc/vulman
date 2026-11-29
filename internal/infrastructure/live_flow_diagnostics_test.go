//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Configuration is inspected in memory. Only fixed classifications, timestamps
// and aggregate counts are printed; log payloads and resource names are omitted.
func TestLiveGCPFlowLoggingDiagnostics(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_FLOW_DIAGNOSTICS") != "1" {
		t.Skip("explicit read-only flow diagnostic opt-in required")
	}
	project := os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if !cloudProjectPattern.MatchString(project) {
		t.Fatal("explicit valid project required")
	}
	connection, err := liveWorkspaceConnection(os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), project)
	if err != nil {
		t.Fatal("saved connection unavailable: " + liveErrorCode(err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("saved credentials unavailable: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	probes := networkConfigProbes(project)
	probes = slices.DeleteFunc(probes, func(p networkConfigProbe) bool {
		return p.Name != "flow_configs_project" && p.Name != "flow_configs_organization"
	})
	probes = append(probes, networkConfigProbe{"instances", "https://compute.googleapis.com/compute/v1/projects/" + project + "/aggregated/instances", url.Values{"maxResults": {"100"}, "returnPartialSuccess": {"true"}, "fields": {"items/*/instances(status,networkInterfaces(network,subnetwork)),items/*/warning(code),nextPageToken,unreachables"}}, true})
	guard := networkConfigGuard{probes: probes, impersonate: connection.Impersonate, counts: &liveReadGuard{project: project, counts: map[string]int{}}}
	queries := flowDiagnosticQueries(time.Now().UTC())
	if os.Getenv("VULMAN_LIVE_GCP_FLOW_TIMING") == "1" {
		queries = []flowDiagnosticQuery{{"first_flow_last_day", queries[0].filter, "timestamp asc"}, {"latest_flow_last_day", queries[0].filter, "timestamp desc"}}
	}
	g.client.Transport = flowDiagnosticTransport{config: guard, project: project, queries: queries}
	budget := int64(8 << 20)
	var configs, instances []map[string]any
	for _, probe := range probes {
		token := ""
		complete := false
		for page := 0; page < 4; page++ {
			if budget <= 0 || ctx.Err() != nil {
				t.Fatal("metadata diagnostic exhausted its bounded budget")
			}
			query := probe.Query.Clone()
			if token != "" {
				query.Set("pageToken", token)
			}
			source := g.artifactTokens
			if probe.ComputeScope {
				source = g.verificationTokens
			}
			status, data, size, err := readNetworkConfiguration(ctx, g, guard, probe.Endpoint+"?"+query.Encode(), source, budget)
			budget -= size
			if err != nil || status != 200 {
				printLiveJSON(t, "FLOW_DIAGNOSTIC_UNAVAILABLE", map[string]any{"source": probe.Name, "http_status": status, "reason": liveErrorCode(err)})
				break
			}
			var body map[string]any
			if json.Unmarshal(data, &body) != nil {
				t.Fatal("invalid diagnostic metadata")
			}
			if probe.Name == "instances" {
				items, _ := body["items"].(map[string]any)
				for _, item := range items {
					scope, _ := item.(map[string]any)
					instances = append(instances, objectArray(scope["instances"])...)
				}
			} else {
				configs = append(configs, objectArray(body["vpcFlowLogsConfigs"])...)
			}
			token, _ = body["nextPageToken"].(string)
			if token == "" {
				complete = true
				break
			}
		}
		printLiveJSON(t, "FLOW_METADATA_SCOPE", map[string]any{"source": probe.Name, "complete": complete})
	}
	for i, config := range configs {
		printLiveJSON(t, "FLOW_CONFIG_DIAGNOSIS", summarizeFlowDiagnostic(i+1, config, instances))
	}
	counts := map[string]int{"instances": len(instances)}
	for _, instance := range instances {
		if configText(instance, "status") == "RUNNING" {
			counts["running_instances"]++
			if slices.ContainsFunc(configs, func(config map[string]any) bool {
				return configText(config, "state") == "ENABLED" && flowDiagnosticTargetMatches(config, instance)
			}) {
				counts["running_instances_covered_by_enabled_configs"]++
			}
		}
	}
	printLiveJSON(t, "FLOW_WORKLOAD_COUNTS", counts)
	for _, query := range queries {
		token := ""
		stats := map[string]any{"query": query.name, "complete": false, "entries": 0}
		for page := 0; page < 3; page++ {
			status, data, size, err := readFlowDiagnosticMetadata(ctx, g, project, query, token, budget)
			budget -= size
			stats["http_status"], stats["pages"] = status, page+1
			if err != nil || status != 200 {
				stats["reason"] = liveErrorCode(err)
				break
			}
			var response struct {
				Entries []struct {
					Name     string    `json:"logName"`
					Time     time.Time `json:"timestamp"`
					Received time.Time `json:"receiveTimestamp"`
				} `json:"entries"`
				Next string `json:"nextPageToken"`
			}
			if json.Unmarshal(data, &response) != nil || len(response.Entries) > 1 {
				t.Fatal("unexpected metadata-only log response")
			}
			if len(response.Entries) > 0 {
				stats["entries"], stats["complete"] = 1, true
				stats["supported_flow_log"] = networkLogKind(response.Entries[0].Name) == "vpc_flow"
				entry := response.Entries[0]
				if !entry.Time.IsZero() && !entry.Received.IsZero() {
					stats["event_time"], stats["ingestion_time"] = entry.Time, entry.Received
					stats["ingestion_lag_seconds"] = entry.Received.Sub(entry.Time).Seconds()
				}
				break
			}
			token = response.Next
			if token == "" {
				stats["complete"] = true
				break
			}
		}
		printLiveJSON(t, "FLOW_LOG_PRESENCE", stats)
	}
	printLiveJSON(t, "FLOW_DIAGNOSTIC_REQUESTS", guard.counts.snapshot())
}

func summarizeFlowDiagnostic(index int, config map[string]any, instances []map[string]any) map[string]any {
	result := map[string]any{"config_index": index}
	for key, allowed := range map[string][]string{
		"state": {"ENABLED", "DISABLED"}, "targetResourceState": {"TARGET_RESOURCE_EXISTS", "TARGET_RESOURCE_DOES_NOT_EXIST"},
		"aggregationInterval": {"INTERVAL_5_SEC", "INTERVAL_30_SEC", "INTERVAL_1_MIN", "INTERVAL_5_MIN", "INTERVAL_10_MIN", "INTERVAL_15_MIN"},
		"metadata":            {"INCLUDE_ALL_METADATA", "EXCLUDE_ALL_METADATA", "CUSTOM_METADATA"}, "connectionLogging": {"CONNECTION_LOGGING_ENABLED", "CONNECTION_LOGGING_DISABLED"},
	} {
		value := configText(config, key)
		if !slices.Contains(allowed, value) {
			value = "unspecified"
		}
		result[key] = value
	}
	for _, key := range []string{"createTime", "updateTime"} {
		if value, err := time.Parse(time.RFC3339Nano, configText(config, key)); err == nil {
			result[key] = value.UTC()
		}
	}
	if sampling, ok := config["flowSampling"].(float64); ok {
		result["flowSampling"] = sampling
	}
	filter := strings.TrimSpace(configText(config, "filterExpr"))
	result["collection_filter"] = "custom_requires_review"
	switch filter {
	case "", "true":
		result["collection_filter"] = "all"
	case "false":
		result["collection_filter"] = "drops_all"
	}
	kind := "organization"
	for _, candidate := range []string{"network", "subnet", "vpnTunnel", "interconnectAttachment"} {
		if configText(config, candidate) != "" {
			kind = candidate
			break
		}
	}
	result["target_kind"] = kind
	matched, running := 0, 0
	for _, instance := range instances {
		if flowDiagnosticTargetMatches(config, instance) {
			matched++
			if configText(instance, "status") == "RUNNING" {
				running++
			}
		}
	}
	result["matching_instances"], result["matching_running_instances"] = matched, running
	return result
}

func flowDiagnosticTargetMatches(config, instance map[string]any) bool {
	if strings.HasPrefix(configText(config, "name"), "organizations/") {
		return true
	}
	canonical := func(value string) string {
		_, suffix, found := strings.Cut(value, "/projects/")
		if found {
			return "projects/" + suffix
		}
		return value
	}
	for _, nic := range objectArray(instance["networkInterfaces"]) {
		for target, field := range map[string]string{"network": "network", "subnet": "subnetwork"} {
			value := configText(config, target)
			if value != "" && canonical(value) == canonical(configText(nic, field)) {
				return true
			}
		}
	}
	return false
}

const flowDiagnosticEndpoint = loggingEndpoint + "?fields=entries(logName,timestamp,receiveTimestamp),nextPageToken"

func readFlowDiagnosticMetadata(ctx context.Context, g *gcpReader, project string, query flowDiagnosticQuery, token string, budget int64) (int, []byte, int64, error) {
	if budget <= 0 {
		return 0, nil, 0, errByteLimit
	}
	if g.wait != nil {
		if err := g.wait(ctx, project); err != nil {
			return 0, nil, 0, err
		}
	}
	access, err := g.tokens.Token()
	if err != nil {
		return 0, nil, 0, verificationError("credentials")
	}
	body, _ := json.Marshal(map[string]any{"resourceNames": []string{"projects/" + project}, "filter": query.filter, "orderBy": query.order, "pageSize": 1, "pageToken": token})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, flowDiagnosticEndpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, 0, verificationError("invalid_response")
	}
	access.SetAuthHeader(request)
	request.Header.Set("Content-Type", "application/json")
	if g.quota != "" {
		request.Header.Set("X-Goog-User-Project", g.quota)
	}
	response, err := g.client.Do(request)
	if err != nil {
		return 0, nil, 0, verificationError("request_failed")
	}
	defer func() { _ = response.Body.Close() }()
	limit := min(budget, int64(64<<10))
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if int64(len(data)) > limit {
		return response.StatusCode, nil, int64(len(data)), errByteLimit
	}
	return response.StatusCode, data, int64(len(data)), err
}

type flowDiagnosticQuery struct{ name, filter, order string }

func flowDiagnosticQueries(now time.Time) []flowDiagnosticQuery {
	ids := `(log_id("compute.googleapis.com/vpc_flows") OR log_id("networkmanagement.googleapis.com/vpc_flows"))`
	var queries []flowDiagnosticQuery
	for _, days := range []int{1, 7, 30} {
		queries = append(queries, flowDiagnosticQuery{(time.Duration(days) * 24 * time.Hour).String(), `timestamp >= "` + now.Add(-time.Duration(days)*24*time.Hour).Format(time.RFC3339Nano) + `" AND ` + ids, "timestamp desc"})
	}
	return append(queries, flowDiagnosticQuery{"any_retained_flow_log", ids, "timestamp desc"}, flowDiagnosticQuery{"any_flow_like_log_name", `logName:"vpc_flow"`, "timestamp desc"})
}

type flowDiagnosticTransport struct {
	config  networkConfigGuard
	project string
	queries []flowDiagnosticQuery
}

func (g flowDiagnosticTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if g.config.permitted(request) {
		return g.config.RoundTrip(request)
	}
	if request.Method != http.MethodPost || request.URL.String() != flowDiagnosticEndpoint || request.GetBody == nil {
		return nil, verificationError("invalid_response")
	}
	body, err := request.GetBody()
	if err != nil {
		return nil, verificationError("invalid_response")
	}
	data, err := io.ReadAll(io.LimitReader(body, 64<<10))
	_ = body.Close()
	var input struct {
		Resources []string `json:"resourceNames"`
		Filter    string   `json:"filter"`
		Order     string   `json:"orderBy"`
		Size      int      `json:"pageSize"`
		Token     string   `json:"pageToken"`
	}
	if err != nil || json.Unmarshal(data, &input) != nil || !slices.Equal(input.Resources, []string{"projects/" + g.project}) || input.Size != 1 || len(input.Token) > 16384 || !slices.ContainsFunc(g.queries, func(q flowDiagnosticQuery) bool { return q.filter == input.Filter && q.order == input.Order }) {
		return nil, verificationError("invalid_response")
	}
	request.Body = io.NopCloser(bytes.NewReader(data))
	response, err := http.DefaultTransport.RoundTrip(request)
	if response != nil {
		g.config.counts.record("flow_log_metadata_" + http.StatusText(response.StatusCode))
	}
	return response, err
}

func TestFlowDiagnosticSummaryDiscardsPrivateConfiguration(t *testing.T) {
	instance := map[string]any{"status": "RUNNING", "networkInterfaces": []any{map[string]any{"subnetwork": "https://www.googleapis.com/compute/v1/projects/example-production/regions/private-region/subnetworks/private-subnet"}}}
	config := map[string]any{"state": "ENABLED", "metadata": "INCLUDE_ALL_METADATA", "subnet": "projects/example-production/regions/private-region/subnetworks/private-subnet", "description": "PRIVATE_DESCRIPTION", "filterExpr": `src_ip == "PRIVATE_ADDRESS"`}
	summary := summarizeFlowDiagnostic(1, config, []map[string]any{instance})
	encoded, err := json.Marshal(summary)
	if err != nil || summary["matching_running_instances"] != 1 || summary["collection_filter"] != "custom_requires_review" {
		t.Fatal("incorrect redacted coverage summary")
	}
	for _, private := range []string{"private-region", "private-subnet", "PRIVATE_ADDRESS", "PRIVATE_DESCRIPTION"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("raw configuration escaped redacted diagnosis")
		}
	}
	config["filterExpr"], config["subnet"] = "false", "projects/another-project/regions/private-region/subnetworks/private-subnet"
	summary = summarizeFlowDiagnostic(1, config, []map[string]any{instance})
	if summary["matching_instances"] != 0 || summary["collection_filter"] != "drops_all" {
		t.Fatal("false collection filter or foreign target misclassified")
	}
}

func TestFlowDiagnosticGuardRejectsWritesAndRawLogFields(t *testing.T) {
	guard := flowDiagnosticTransport{config: networkConfigGuard{}, project: "example-production", queries: flowDiagnosticQueries(time.Now().UTC())}
	for _, endpoint := range []string{loggingEndpoint, loggingEndpoint + "?fields=entries", "https://logging.googleapis.com/v2/entries:write"} {
		request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guard.RoundTrip(request); err == nil {
			t.Fatal("diagnostic accepted a write or raw-log request")
		}
	}
	query := guard.queries[0]
	body, _ := json.Marshal(map[string]any{"resourceNames": []string{"projects/foreign-project"}, "filter": query.filter, "orderBy": query.order, "pageSize": 1})
	request, err := http.NewRequest(http.MethodPost, flowDiagnosticEndpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.RoundTrip(request); err == nil {
		t.Fatal("diagnostic accepted another project's log scope")
	}
}
