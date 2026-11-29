package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func directionlessFirewallEvent(t *testing.T, number, port int, at time.Time) Event {
	t.Helper()
	return changeNetwork(t, networkEvent(t, number, port, at, "firewall"), func(payload map[string]any) {
		payload["rule_details"] = map[string]any{"reference": "network:private-network-canary/firewall:edge-rule"}
	})
}

func firewallDirectionBody(created time.Time) string {
	data, _ := json.Marshal(map[string]any{"name": "edge-rule", "network": "https://www.googleapis.com/compute/v1/projects/example-production/global/networks/private-network-canary", "creationTimestamp": created, "direction": "INGRESS", "denied": []any{map[string]any{"IPProtocol": "tcp"}}})
	return string(data)
}

func TestFirewallDirectionRecoveryReadsOnlyBoundMetadataAndChargesBytes(t *testing.T) {
	now := time.Now().UTC()
	event := directionlessFirewallEvent(t, 1, 22, now.Add(-time.Minute))
	body := firewallDirectionBody(now.Add(-time.Hour))
	logs, _ := json.Marshal(map[string]any{"entries": []Event{event, event}})
	metadataReads := 0
	g := configReader(t, func(request *http.Request) (int, string) {
		if request.URL.String() == loggingEndpoint {
			return 200, string(logs)
		}
		if !allowedFirewallDirectionRead("example-production", request.Method, request.URL.String()) {
			t.Fatal("direction lookup escaped the fixed read-only projection")
		}
		metadataReads++
		return 200, body
	})
	run := Run{ID: "direction-run", Rules: RulesVersion, From: now.Add(-time.Hour), To: now}
	page, err := g.Read(context.Background(), testProject(), run, "", 50, 1<<20)
	if err != nil || metadataReads != 1 || page.Bytes != int64(len(logs)+len(body)) {
		t.Fatal("direction read was not bounded, cached or charged to the download budget", err)
	}
	s := testStore(t)
	for _, event := range page.Entries {
		normalized := s.normalizeGCPEvent("project", event)
		if !normalized.NetworkChecked || normalized.Network.Direction != "ingress" || normalized.Network.DirectionSource != "firewall_rule" {
			t.Fatal("matching immutable direction was not recovered")
		}
	}
	for _, change := range []func(*Event){
		func(e *Event) { e.Timestamp = e.Timestamp.Add(time.Second) },
		func(e *Event) { e.LogName = "projects/other-project/logs/compute.googleapis.com%2Ffirewall" },
		func(e *Event) {
			*e = changeNetwork(t, *e, func(p map[string]any) {
				p["rule_details"] = map[string]any{"reference": "network:private-network-canary/firewall:different-rule"}
			})
		},
	} {
		changed := page.Entries[0]
		change(&changed)
		if s.normalizeGCPEvent("project", changed).NetworkChecked {
			t.Fatal("recovery context could be moved to another event")
		}
	}
}

func TestFirewallDirectionRecoveryRefusesUnprovenOrRecreatedRules(t *testing.T) {
	now := time.Now().UTC()
	for _, test := range []struct {
		name string
		code int
		body string
	}{
		{"recreated after event", 200, firewallDirectionBody(now)},
		{"wrong network", 200, strings.ReplaceAll(firewallDirectionBody(now.Add(-time.Hour)), "private-network-canary", "another-network")},
		{"foreign project", 200, strings.ReplaceAll(firewallDirectionBody(now.Add(-time.Hour)), "example-production", "another-project")},
		{"wrong rule", 200, strings.ReplaceAll(firewallDirectionBody(now.Add(-time.Hour)), "edge-rule", "different-rule")},
		{"unsupported direction", 200, strings.ReplaceAll(firewallDirectionBody(now.Add(-time.Hour)), "INGRESS", "INBOUND")},
		{"action mismatch", 200, strings.ReplaceAll(firewallDirectionBody(now.Add(-time.Hour)), "denied", "allowed")},
		{"missing creation time", 200, `{"name":"edge-rule","direction":"INGRESS"}`},
		{"deleted", 404, `{}`},
		{"denied", 403, `{"error":{"message":"PRIVATE_API_ERROR"}}`},
		{"invalid JSON", 200, `null`},
	} {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			g := configReader(t, func(*http.Request) (int, string) { reads++; return test.code, test.body })
			entries := []Event{directionlessFirewallEvent(t, 1, 22, now.Add(-time.Minute)), directionlessFirewallEvent(t, 2, 23, now.Add(-time.Minute))}
			run := Run{Rules: RulesVersion, From: now.Add(-time.Hour), To: now}
			if _, err := g.enrichFirewallDirections(context.Background(), testProject(), run, entries, 1<<20); err != nil {
				t.Fatal(err)
			}
			if reads != 1 || entries[0].firewallDirection != nil || entries[1].firewallDirection != nil {
				t.Fatal("uncertain historical direction was accepted or repeatedly fetched")
			}
		})
	}
}

func TestFirewallDirectionRecoveryNeverOverwritesLogsOrFollowsReferences(t *testing.T) {
	now := time.Now().UTC()
	for _, test := range []struct {
		name   string
		change func(*Event, *Run)
	}{
		{"explicit", func(e *Event, _ *Run) {
			*e = changeNetwork(t, *e, func(p map[string]any) {
				p["rule_details"] = map[string]any{"direction": "EGRESS", "reference": "network:private-network-canary/firewall:edge-rule"}
			})
		}},
		{"unsupported explicit", func(e *Event, _ *Run) {
			*e = changeNetwork(t, *e, func(p map[string]any) {
				p["rule_details"] = map[string]any{"direction": "INBOUND", "reference": "network:private-network-canary/firewall:edge-rule"}
			})
		}},
		{"foreign log", func(e *Event, _ *Run) { e.LogName = "projects/another-project/logs/compute.googleapis.com%2Ffirewall" }},
		{"URL reference", func(e *Event, _ *Run) {
			*e = changeNetwork(t, *e, func(p map[string]any) {
				p["rule_details"] = map[string]any{"reference": "https://example.invalid/private"}
			})
		}},
		{"policy reference", func(e *Event, _ *Run) {
			*e = changeNetwork(t, *e, func(p map[string]any) {
				p["rule_details"] = map[string]any{"reference": "network:private-network-canary/firewallPolicy:123"}
			})
		}},
		{"older rules", func(_ *Event, run *Run) { run.Rules = "infra-4" }},
		{"outside interval", func(e *Event, run *Run) { e.Timestamp = run.To }},
		{"disabled", func(_ *Event, run *Run) {
			settings := effectiveWindowRules(nil)
			settings.PortScan.Enabled = false
			run.WindowRules = &settings
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := configReader(t, func(*http.Request) (int, string) {
				t.Error("unsupported input initiated a metadata read")
				return 403, `{}`
			})
			event := directionlessFirewallEvent(t, 1, 22, now.Add(-time.Minute))
			run := Run{Rules: RulesVersion, From: now.Add(-time.Hour), To: now}
			test.change(&event, &run)
			entries := []Event{event}
			if _, err := g.enrichFirewallDirections(context.Background(), testProject(), run, entries, 1<<20); err != nil || entries[0].firewallDirection != nil {
				t.Fatal("unsupported evidence was enriched", err)
			}
		})
	}
}

func TestFirewallDirectionRecoveryBoundsReadsAndCancelsWithoutPublishing(t *testing.T) {
	now := time.Now().UTC()
	reads := 0
	g := configReader(t, func(*http.Request) (int, string) { reads++; return 200, firewallDirectionBody(now.Add(-time.Hour)) })
	run := Run{ID: "first-run", Rules: RulesVersion, From: now.Add(-time.Hour), To: now}
	p := testProject()
	p.MaxVerifications = 1
	first := directionlessFirewallEvent(t, 1, 22, now.Add(-time.Minute))
	second := changeNetwork(t, first, func(p map[string]any) {
		p["rule_details"] = map[string]any{"reference": "network:private-network-canary/firewall:second-rule"}
	})
	entries := []Event{first, second}
	if _, err := g.enrichFirewallDirections(context.Background(), p, run, entries, 1<<20); err != nil || reads != 1 || entries[0].firewallDirection == nil || entries[1].firewallDirection != nil {
		t.Fatal("metadata read limit did not constrain unique rules", err)
	}
	run.ID = "next-run"
	entries = []Event{first}
	if _, err := g.enrichFirewallDirections(context.Background(), p, run, entries, 1); !errors.Is(err, errByteLimit) || entries[0].firewallDirection != nil {
		t.Fatal("exhausted download budget published a direction", err)
	}
	if _, err := g.enrichFirewallDirections(context.Background(), p, run, entries, 1<<20); err != nil || entries[0].firewallDirection == nil {
		t.Fatal("a failed page poisoned a later retry", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	run.ID = "cancelled-run"
	entries = []Event{first}
	if _, err := g.enrichFirewallDirections(ctx, p, run, entries, 1<<20); !errors.Is(err, context.Canceled) || entries[0].firewallDirection != nil {
		t.Fatal("cancelled lookup published recovery context", err)
	}
}

func TestRecoveredFirewallDirectionSurvivesEncryptedRecoveryWithoutRawMetadata(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.To.Add(-time.Minute)
	g := configReader(t, func(*http.Request) (int, string) { return 200, firewallDirectionBody(at.Add(-time.Hour)) })
	entries := []Event{directionlessFirewallEvent(t, 1, 22, at), directionlessFirewallEvent(t, 2, 23, at.Add(time.Second))}
	if _, err := g.enrichFirewallDirections(context.Background(), p, cursor.Run, entries, 1<<20); err != nil {
		t.Fatal(err)
	}
	page := Page{Next: "pending-firewall-page", Bytes: 100}
	batch := analyzedSecurity(s, p, cursor.Run, entries...)
	if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.NetworkDirectionRecovered != 2 {
		t.Fatal("recovered direction counters did not commit", err)
	}
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	_, resumed, err := reopened.begin(p.ID, true)
	if err != nil || resumed.PageToken != page.Next || resumed.NetworkDirectionRecovered != 2 {
		t.Fatal("direction recovery checkpoint did not survive interruption", err)
	}
	if err := reopened.commit(p.ID, &resumed, page, batch); err != nil || resumed.NetworkDirectionRecovered != 2 {
		t.Fatal("replay inflated recovered direction coverage", err)
	}
	last := []Event{directionlessFirewallEvent(t, 3, 24, at.Add(2*time.Second))}
	if _, err := g.enrichFirewallDirections(context.Background(), p, resumed.Run, last, 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := reopened.commit(p.ID, &resumed, Page{}, analyzedSecurity(reopened, p, resumed.Run, last...)); err != nil {
		t.Fatal(err)
	}
	state, err := reopened.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Findings[0].Network.DirectionSource != "firewall_rule" || state.Findings[0].Threshold.Count != 3 || resumed.NetworkDirectionRecovered != 3 {
		t.Fatal("recovered firewall records did not reach the threshold safely", err)
	}
	inspectReplayPrivacy(t, reopened, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "edge-rule", "network:private-network-canary/firewall:edge-rule", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "creationTimestamp"})
}
