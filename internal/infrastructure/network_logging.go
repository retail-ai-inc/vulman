package infrastructure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Only bounded counts, fixed classifications and check times leave the reader.
// Configuration bodies, log entries and cloud resource identifiers are discarded.
type NetworkLogStatus struct {
	Configuration string `json:"configuration"`
	Inspected     int    `json:"inspected"`
	Enabled       int    `json:"enabled"`
	Disabled      int    `json:"disabled"`
	LegacyEnabled int    `json:"legacy_enabled,omitempty"`
	Partial       bool   `json:"partial"`
	Reason        string `json:"reason,omitempty"`
	Logs          string `json:"logs"`
	LogReason     string `json:"log_reason,omitempty"`
}

type NetworkLoggingReport struct {
	Project         string            `json:"project"`
	ProjectRevision int               `json:"project_revision"`
	CheckedAt       time.Time         `json:"checked_at"`
	From            time.Time         `json:"from"`
	To              time.Time         `json:"to"`
	Flow            NetworkLogStatus  `json:"vpc_flow"`
	Firewall        NetworkLogStatus  `json:"firewall"`
	TCPConnection   *NetworkLogStatus `json:"tcp_connection,omitempty"`
}

type networkLoggingReader interface {
	CheckNetworkLogging(context.Context, Project) (NetworkLoggingReport, error)
}

type networkLoggingProbe struct {
	endpoint string
	query    url.Values
	kind     string
	flow     bool
}

func (g *gcpReader) CheckNetworkLogging(ctx context.Context, p Project) (NetworkLoggingReport, error) {
	if err := Validate(&p); err != nil {
		return NetworkLoggingReport{}, err
	}
	now := time.Now().UTC()
	report := NetworkLoggingReport{Project: p.CloudProject, ProjectRevision: p.Revision, From: now.Add(-time.Duration(p.LookbackDays) * 24 * time.Hour), To: now, TCPConnection: &NetworkLogStatus{}}
	compute := "https://compute.googleapis.com/compute/v1/projects/" + p.CloudProject
	management := "https://networkmanagement.googleapis.com/v1/projects/" + p.CloudProject + "/locations/global/vpcFlowLogsConfigs"
	probes := []networkLoggingProbe{
		{compute + "/aggregated/subnetworks", url.Values{"maxResults": {"100"}, "returnPartialSuccess": {"true"}, "fields": {"items/*/subnetworks(enableFlowLogs,logConfig(enable)),items/*/warning(code),nextPageToken,unreachables"}}, "subnets", true},
		{management, url.Values{"pageSize": {"100"}, "fields": {"vpcFlowLogsConfigs(state,connectionLogging),nextPageToken"}}, "configs", true},
		{management + ":queryOrgVpcFlowLogsConfigs", url.Values{"pageSize": {"100"}, "fields": {"vpcFlowLogsConfigs(state,connectionLogging),nextPageToken"}}, "configs", true},
		{compute + "/global/firewalls", url.Values{"maxResults": {"100"}, "fields": {"items(disabled,logConfig(enable)),nextPageToken"}}, "rules", false},
		{compute + "/aggregated/firewallPolicies", url.Values{"maxResults": {"100"}, "returnPartialSuccess": {"true"}, "fields": {"items/*/firewallPolicies(rules(disabled,enableLogging)),items/*/warning(code),nextPageToken,unreachables"}}, "policies", false},
	}
	remaining := int64(8 << 20)
	for _, probe := range probes {
		status := &report.Firewall
		if probe.flow {
			status = &report.Flow
		}
		if err := g.readNetworkLoggingConfig(ctx, p, probe, status, report.TCPConnection, &remaining); err != nil {
			return report, err
		}
	}
	// Never follow a Shared VPC reference into a different project implicitly.
	code, data, size, err := g.googleRead(ctx, p.CloudProject, http.MethodGet, compute+"/getXpnHost?fields=name", nil, remaining, g.artifactTokens)
	remaining -= size
	var host struct {
		Name string `json:"name"`
	}
	if err != nil || code != http.StatusNoContent && (code != http.StatusOK || json.Unmarshal(data, &host) != nil) {
		report.Flow.markPartial(networkLoggingReason(err))
		report.Firewall.markPartial(networkLoggingReason(err))
	} else if host.Name != "" && host.Name != p.CloudProject {
		report.Flow.markPartial("shared_vpc")
		report.Firewall.markPartial("shared_vpc")
	}
	for _, status := range []*NetworkLogStatus{&report.Flow, &report.Firewall} {
		switch {
		case status.Enabled > 0:
			status.Configuration = "enabled"
		case status.Partial:
			status.Configuration = "unknown"
		case status.Inspected > 0:
			status.Configuration = "disabled"
		default:
			status.Configuration = "no_resources"
		}
	}
	report.TCPConnection.classifyTCP(report.Flow)
	report.TCPConnection.Logs, report.TCPConnection.LogReason = g.networkLogPresence(ctx, p, report, "tcp_connection", &remaining)
	report.Flow.Logs, report.Flow.LogReason = g.networkLogPresence(ctx, p, report, "vpc_flow", &remaining)
	report.Firewall.Logs, report.Firewall.LogReason = g.networkLogPresence(ctx, p, report, "firewall", &remaining)
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	report.CheckedAt = time.Now().UTC()
	return report, nil
}

func (s *NetworkLogStatus) markPartial(reason string) {
	s.Partial = true
	if s.Reason == "" {
		s.Reason = reason
	}
}

func networkLoggingReason(err error) string {
	if err == nil {
		return "incomplete"
	}
	reason := accessCheckReason(err)
	if slices.Contains([]string{"permission_denied", "api_disabled", "insufficient_scope", "credentials", "rate_limited", "byte_limit"}, reason) {
		return reason
	}
	return "unavailable"
}

func (g *gcpReader) readNetworkLoggingConfig(ctx context.Context, p Project, probe networkLoggingProbe, status, tcp *NetworkLogStatus, remaining *int64) error {
	token := ""
	for range 4 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if *remaining <= 0 {
			status.markPartial("byte_limit")
			return nil
		}
		query := url.Values{}
		for key, values := range probe.query {
			query[key] = slices.Clone(values)
		}
		if token != "" {
			query.Set("pageToken", token)
		}
		source := g.verificationTokens
		if probe.kind == "configs" {
			source = g.artifactTokens
		}
		code, data, size, err := g.googleRead(ctx, p.CloudProject, http.MethodGet, probe.endpoint+"?"+query.Encode(), nil, *remaining, source)
		*remaining -= size
		if err != nil || code != http.StatusOK {
			status.markPartial(networkLoggingReason(err))
			return nil
		}
		var response struct {
			Next        string          `json:"nextPageToken"`
			Unreachable []string        `json:"unreachables"`
			Items       json.RawMessage `json:"items"`
			Configs     []struct {
				State             string          `json:"state"`
				ConnectionLogging json.RawMessage `json:"connectionLogging"`
			} `json:"vpcFlowLogsConfigs"`
		}
		if !objectJSON(data) || json.Unmarshal(data, &response) != nil || len(response.Next) > 16384 {
			status.markPartial("unavailable")
			return nil
		}
		if len(response.Unreachable) > 0 {
			status.markPartial("incomplete")
		}
		var rules []networkLoggingRule
		switch probe.kind {
		case "subnets", "policies":
			var scopes map[string]struct {
				Warning struct {
					Code string `json:"code"`
				} `json:"warning"`
				Subnets []struct {
					Enabled bool `json:"enableFlowLogs"`
					Log     struct {
						Enabled bool `json:"enable"`
					} `json:"logConfig"`
				} `json:"subnetworks"`
				Policies []struct {
					Rules []networkLoggingRule `json:"rules"`
				} `json:"firewallPolicies"`
			}
			if len(response.Items) > 0 && json.Unmarshal(response.Items, &scopes) != nil {
				status.markPartial("unavailable")
				return nil
			}
			for _, scope := range scopes {
				if scope.Warning.Code != "" && scope.Warning.Code != "NO_RESULTS_ON_PAGE" {
					status.markPartial("incomplete")
				}
				for _, subnet := range scope.Subnets {
					status.observe(subnet.Enabled || subnet.Log.Enabled)
					if subnet.Enabled || subnet.Log.Enabled {
						tcp.LegacyEnabled++
					}
				}
				for _, policy := range scope.Policies {
					rules = append(rules, policy.Rules...)
				}
			}
		case "configs":
			for _, config := range response.Configs {
				tcp.observeTCP(config.State, config.ConnectionLogging)
				if config.State != "ENABLED" && config.State != "DISABLED" {
					status.markPartial("incomplete")
					continue
				}
				status.observe(config.State == "ENABLED")
			}
		case "rules":
			if len(response.Items) > 0 && json.Unmarshal(response.Items, &rules) != nil {
				status.markPartial("unavailable")
				return nil
			}
		}
		for _, rule := range rules {
			if !rule.Disabled {
				status.observe(rule.EnableLogging || rule.Log.Enabled)
			}
		}
		token = response.Next
		if token == "" {
			return nil
		}
	}
	status.markPartial("incomplete")
	return nil
}

type networkLoggingRule struct {
	Disabled      bool `json:"disabled"`
	EnableLogging bool `json:"enableLogging"`
	Log           struct {
		Enabled bool `json:"enable"`
	} `json:"logConfig"`
}

func (s *NetworkLogStatus) observe(enabled bool) {
	s.Inspected++
	if enabled {
		s.Enabled++
	} else {
		s.Disabled++
	}
}

func (g *gcpReader) networkLogPresence(ctx context.Context, p Project, report NetworkLoggingReport, kind string, remaining *int64) (string, string) {
	source := kind
	if kind == "tcp_connection" {
		source = "vpc_flow"
	}
	p.Sources = []string{source}
	run := Run{Rules: RulesVersion, From: report.From, To: report.To}
	filter := logFilter(p, run)
	if kind == "tcp_connection" {
		filter += tcpInitiationLogFilter
	}
	token := ""
	for range 3 {
		if ctx.Err() != nil {
			return "unknown", "unavailable"
		}
		if *remaining <= 0 {
			return "unknown", "byte_limit"
		}
		body, _ := json.Marshal(map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": filter, "orderBy": "timestamp desc", "pageSize": 1, "pageToken": token})
		code, data, size, err := g.googleRead(ctx, p.CloudProject, http.MethodPost, loggingEndpoint+"?fields=entries(logName),nextPageToken", body, *remaining, g.tokens)
		*remaining -= size
		if err != nil || code != http.StatusOK {
			return "unknown", networkLoggingReason(err)
		}
		var response struct {
			Entries []struct {
				Name string `json:"logName"`
			} `json:"entries"`
			Next string `json:"nextPageToken"`
		}
		if !objectJSON(data) || json.Unmarshal(data, &response) != nil || len(response.Entries) > 1 || len(response.Next) > 16384 {
			return "unknown", "unavailable"
		}
		if len(response.Entries) > 0 {
			if networkLogKind(response.Entries[0].Name) != source {
				return "unknown", "unavailable"
			}
			return "present", ""
		}
		token = response.Next
		if token == "" {
			return "none", ""
		}
	}
	return "unknown", "incomplete"
}

func (r NetworkLoggingReport) valid(p Project) bool {
	if r.Project != p.CloudProject || r.ProjectRevision != p.Revision || r.CheckedAt.IsZero() || r.To.IsZero() || !r.From.Before(r.To) || r.To.Sub(r.From) > 30*24*time.Hour {
		return false
	}
	if r.TCPConnection != nil && !validTCPLoggingStatus(*r.TCPConnection) {
		return false
	}
	for _, status := range []NetworkLogStatus{r.Flow, r.Firewall} {
		if status.LegacyEnabled != 0 || status.Enabled < 0 || status.Disabled < 0 || status.Inspected != status.Enabled+status.Disabled || status.Inspected > 100000 || !slices.Contains([]string{"enabled", "disabled", "no_resources", "unknown"}, status.Configuration) || !slices.Contains([]string{"present", "none", "unknown"}, status.Logs) {
			return false
		}
		if status.Configuration == "enabled" && status.Enabled == 0 || status.Configuration == "disabled" && (status.Enabled != 0 || status.Inspected == 0 || status.Partial) || status.Configuration == "no_resources" && (status.Inspected != 0 || status.Partial) || status.Configuration == "unknown" && !status.Partial {
			return false
		}
	}
	statuses := []NetworkLogStatus{r.Flow, r.Firewall}
	if r.TCPConnection != nil {
		statuses = append(statuses, *r.TCPConnection)
	}
	for _, status := range statuses {
		for _, reason := range []string{status.Reason, status.LogReason} {
			if !slices.Contains([]string{"", "permission_denied", "api_disabled", "insufficient_scope", "credentials", "rate_limited", "byte_limit", "incomplete", "unavailable", "shared_vpc"}, reason) {
				return false
			}
		}
	}
	return true
}

func allowedNetworkLoggingRead(project, method, address string) bool {
	u, err := url.Parse(address)
	if err != nil || !cloudProjectPattern.MatchString(project) || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	if u.Host == "logging.googleapis.com" {
		return method == http.MethodPost && u.Path == "/v2/entries:list" && len(query) == 1 && slices.Equal(query["fields"], []string{"entries(logName),nextPageToken"})
	}
	if method != http.MethodGet {
		return false
	}
	fields := ""
	switch u.Host {
	case "compute.googleapis.com":
		prefix := "/compute/v1/projects/" + project
		switch u.Path {
		case prefix + "/aggregated/subnetworks":
			fields = "items/*/subnetworks(enableFlowLogs,logConfig(enable)),items/*/warning(code),nextPageToken,unreachables"
		case prefix + "/global/firewalls":
			fields = "items(disabled,logConfig(enable)),nextPageToken"
		case prefix + "/aggregated/firewallPolicies":
			fields = "items/*/firewallPolicies(rules(disabled,enableLogging)),items/*/warning(code),nextPageToken,unreachables"
		case prefix + "/getXpnHost":
			fields = "name"
		}
	case "networkmanagement.googleapis.com":
		prefix := "/v1/projects/" + project + "/locations/global/vpcFlowLogsConfigs"
		if u.Path == prefix || u.Path == prefix+":queryOrgVpcFlowLogsConfigs" {
			fields = "vpcFlowLogsConfigs(state,connectionLogging),nextPageToken"
		}
	}
	if fields == "" || !slices.Equal(query["fields"], []string{fields}) {
		return false
	}
	for key, values := range query {
		if len(values) != 1 {
			return false
		}
		switch key {
		case "fields":
		case "pageToken":
			if len(values[0]) > 16384 {
				return false
			}
		case "pageSize", "maxResults":
			if values[0] != "100" {
				return false
			}
		case "returnPartialSuccess":
			if values[0] != "true" {
				return false
			}
		default:
			return false
		}
	}
	return !strings.Contains(u.Path, "..")
}
