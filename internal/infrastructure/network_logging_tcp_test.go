package infrastructure

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestTCPLoggingReadinessDistinguishesConfigurationAndEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, configs, config, logs string
		legacy, partial             bool
		enabled, disabled           int
	}{
		{"disabled actual API enum", `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":"CONNECTION_LOGGING_DISABLED"}]}`, "disabled", "none", false, false, 0, 1},
		{"enabled actual API enum", `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":"CONNECTION_LOGGING_ENABLED"}]}`, "enabled", "none", false, false, 1, 0},
		{"documented default", `{"vpcFlowLogsConfigs":[{"state":"ENABLED"}]}`, "disabled", "present", false, false, 0, 1},
		{"unspecified API default", `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":"CONNECTION_LOGGING_UNSPECIFIED"}]}`, "disabled", "none", false, false, 0, 1},
		{"legacy only", `{}`, "legacy_only", "none", true, false, 0, 0},
		{"no collectors", `{}`, "no_resources", "none", false, false, 0, 0},
		{"unknown setting", `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":"PRIVATE_SETTING_CANARY"}]}`, "unknown", "none", false, true, 0, 0},
		{"malformed setting", `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":{"private":"DO_NOT_STORE"}}]}`, "unknown", "none", false, true, 0, 0},
		{"paused collector", `{"vpcFlowLogsConfigs":[{"state":"DISABLED","connectionLogging":"CONNECTION_LOGGING_ENABLED"}]}`, "disabled", "none", false, false, 0, 1},
		{"mixed settings", `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":"CONNECTION_LOGGING_ENABLED"},{"state":"ENABLED","connectionLogging":"CONNECTION_LOGGING_DISABLED"}]}`, "enabled", "present", false, false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := readinessReader(t, func(request *http.Request) (int, string, bool) {
				if strings.HasSuffix(request.URL.Path, "/vpcFlowLogsConfigs") {
					return 200, tc.configs, true
				}
				if tc.legacy && strings.HasSuffix(request.URL.Path, "/aggregated/subnetworks") {
					return 200, `{"items":{"regions/PRIVATE_SUBNET":{"subnetworks":[{"logConfig":{"enable":true}}]}}}`, true
				}
				if request.URL.Host == "logging.googleapis.com" {
					if request.URL.Query().Get("fields") != "entries(logName),nextPageToken" {
						t.Error("readiness requested payload fields")
					}
					var body struct {
						Resources []string `json:"resourceNames"`
						Filter    string   `json:"filter"`
						Size      int      `json:"pageSize"`
						Order     string   `json:"orderBy"`
					}
					if json.NewDecoder(request.Body).Decode(&body) != nil || body.Size != 1 || body.Order != "timestamp desc" || !slices.Equal(body.Resources, []string{"projects/example-production"}) {
						t.Error("unbounded readiness log query")
					}
					if strings.Contains(body.Filter, "connection_direction") {
						if !strings.HasSuffix(body.Filter, tcpInitiationLogFilter) || !strings.Contains(body.Filter, `log_id("networkmanagement.googleapis.com/vpc_flows")`) {
							t.Error("handshake lookup accepted reporter direction alone")
						}
						if tc.logs == "present" {
							return 200, `{"entries":[{"logName":"projects/example-production/logs/networkmanagement.googleapis.com%2Fvpc_flows"}]}`, true
						}
					}
					return 200, `{}`, true
				}
				return 0, "", false
			})
			report, err := g.CheckNetworkLogging(context.Background(), testProject())
			if err != nil || report.TCPConnection == nil {
				t.Fatal("TCP check failed", err)
			}
			status := report.TCPConnection
			if status.Configuration != tc.config || status.Logs != tc.logs || status.Partial != tc.partial || status.Enabled != tc.enabled || status.Disabled != tc.disabled || !report.valid(testProject()) {
				t.Fatalf("incorrect TCP readiness: %+v", status)
			}
			data, _ := json.Marshal(report)
			for _, private := range []string{"PRIVATE_SETTING_CANARY", "PRIVATE_SUBNET", "DO_NOT_STORE"} {
				if strings.Contains(string(data), private) {
					t.Fatal("private configuration escaped into readiness")
				}
			}
		})
	}
}

func TestTCPLoggingReadinessUnknownAccessAndPaginationRemainUnknown(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"permission denied", 403, `{"error":{"message":"PRIVATE_ERROR"}}`},
		{"pagination capped", 200, `{"vpcFlowLogsConfigs":[{"state":"ENABLED","connectionLogging":"CONNECTION_LOGGING_DISABLED"}],"nextPageToken":"PRIVATE_TOKEN"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := readinessReader(t, func(r *http.Request) (int, string, bool) {
				if r.URL.Host == "networkmanagement.googleapis.com" {
					return tc.status, tc.body, true
				}
				return 0, "", false
			})
			r, err := g.CheckNetworkLogging(context.Background(), testProject())
			if err != nil || r.TCPConnection.Configuration != "unknown" || !r.TCPConnection.Partial || !r.valid(testProject()) {
				t.Fatal("incomplete metadata presented as disabled", err)
			}
		})
	}
}

func TestTCPLoggingReportsAreOptionalAndValidateClosedClassifications(t *testing.T) {
	r := readinessReport(testProject())
	if !r.valid(testProject()) {
		t.Fatal("valid report rejected")
	}
	r.TCPConnection = nil
	if !r.valid(testProject()) {
		t.Fatal("older encrypted readiness reports were invalidated")
	}
	for _, bad := range []NetworkLogStatus{
		{Configuration: "disabled", Logs: "none"},
		{Configuration: "legacy_only", LegacyEnabled: 1, Logs: "none", Partial: true},
		{Configuration: "enabled", Inspected: 1, Disabled: 1, Logs: "none"},
		{Configuration: "unknown", Logs: "none"},
		{Configuration: "no_resources", LegacyEnabled: 1, Logs: "none"},
		{Configuration: "disabled", Inspected: 1, Disabled: 1, Logs: "none", Reason: "PRIVATE_ERROR"},
	} {
		r.TCPConnection = &bad
		if r.valid(testProject()) {
			t.Fatal("invalid or unclassified readiness was accepted")
		}
	}
}
