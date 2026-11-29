package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
)

func networkEvent(t *testing.T, number, port int, at time.Time, kind string) Event {
	t.Helper()
	payload := map[string]any{
		"connection":           map[string]any{"src_ip": "192.0.2.45", "dest_ip": "10.23.45.67", "src_port": 54321, "dest_port": port, "protocol": 6},
		"connection_direction": "INGRESS",
		"reporter":             "DEST", "dest_vpc": map[string]string{"project_id": "example-production", "vpc_name": "private-network-canary"},
		"vpc":            map[string]string{"project_id": "example-production", "vpc_name": "private-network-canary"},
		"rule_details":   map[string]string{"direction": "INGRESS", "reference": "private-rule-canary"},
		"payload_canary": "RAW_NETWORK_PAYLOAD_DO_NOT_STORE",
	}

	logID := "compute.googleapis.com%2Fvpc_flows"
	if kind == "firewall" {
		logID, payload["disposition"] = "compute.googleapis.com%2Ffirewall", "DENIED"
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	return Event{Timestamp: at, InsertID: fmt.Sprintf("network-%d", number), LogName: "projects/example-production/logs/" + logID, Resource: json.RawMessage(`{"type":"gce_subnetwork","labels":{"project_id":"example-production","subnetwork_id":"123456","subnetwork_name":"private-subnet-canary"}}`), JSON: data}
}

func changeNetwork(t *testing.T, event Event, change func(map[string]any)) Event {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(event.JSON, &payload); err != nil {
		t.Fatal(err)
	}
	change(payload)
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	event.JSON = data
	return event
}

func portScanProject(t *testing.T, s *Store, threshold, seconds int) Project {
	t.Helper()
	p := testProject()
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures.Enabled, settings.AuthorizationDenials.Enabled, settings.PolicyDenials.Enabled = false, false, false
	settings.PortScan = WindowRuleSettings{Enabled: true, Threshold: threshold, WindowSeconds: seconds}
	p.Sources, p.WindowRules = []string{"vpc_flow", "firewall"}, &settings
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func TestNetworkAdapterUsesExactSourcesAndClosedEvidence(t *testing.T) {
	s := testStore(t)
	for _, kind := range []string{"vpc_flow", "firewall"} {
		event := networkEvent(t, 1, 22, time.Now().UTC(), kind)
		normalized := s.normalizeGCPEvent("project", event)
		if !normalized.valid("gcp") || !normalized.NetworkChecked || normalized.NetworkSkipped || !slices.Contains(normalized.Facts, "port_scan") {
			t.Fatal("supported network event was not normalized")
		}
		data, _ := json.Marshal(normalized)
		for _, forbidden := range []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "private-rule-canary", "private-subnet-canary", "RAW_NETWORK_PAYLOAD"} {
			if bytes.Contains(data, []byte(forbidden)) {
				t.Fatal("raw data escaped the adapter")
			}
		}

		mapped := changeNetwork(t, event, func(p map[string]any) {
			p["connection"].(map[string]any)["src_ip"] = "::ffff:192.0.2.45"
		})
		if s.normalizeGCPEvent("project", mapped).SourceKey != normalized.SourceKey {
			t.Fatal("equivalent addresses changed keyed grouping")
		}
	}

	event := networkEvent(t, 1, 65535, time.Now().UTC(), "vpc_flow")
	event.LogName = "projects/example-production/logs/networkmanagement.googleapis.com%2Fvpc_flows"
	event.Resource = json.RawMessage(`{"type":"vpc_flow_logs_config"}`)
	if !s.normalizeGCPEvent("project", event).NetworkChecked {
		t.Fatal("Network Management flow logs were not supported")
	}

	event = changeNetwork(t, event, func(p map[string]any) {
		p["connection"].(map[string]any)["src_ip"], p["connection"].(map[string]any)["dest_ip"] = "2001:db8::1", "2001:db8::2"
		p["connection"].(map[string]any)["protocol"] = 17
	})
	if normalized := s.normalizeGCPEvent("project", event); !normalized.NetworkChecked || normalized.Network.Protocol != "udp" {
		t.Fatal("IPv6/UDP network records were not supported")
	}

	for _, name := range []string{"projects/example-production/logs/application-compute.googleapis.com%2Fvpc_flows", "projects/example-production/logs/compute.googleapis.com%2Ffirewall%2Fextra", "projects/example-production/logs/compute.googleapis.com%252Fvpc_flows"} {
		event.LogName = name
		if normalized := s.normalizeGCPEvent("project", event); normalized.NetworkChecked || normalized.NetworkSkipped || slices.Contains(normalized.Facts, "port_scan") {
			t.Fatal("lookalike application log accepted as network telemetry")
		}
	}
}

func TestMalformedNetworkRecordsAreSkippedWithoutRawEvidence(t *testing.T) {
	s := testStore(t)
	base := networkEvent(t, 1, 22, time.Now().UTC(), "firewall")
	for _, change := range []func(map[string]any){
		func(p map[string]any) { p["connection"].(map[string]any)["src_ip"] = "redacted" },
		func(p map[string]any) { p["connection"].(map[string]any)["dest_ip"] = "0.0.0.0" },
		func(p map[string]any) { p["connection"].(map[string]any)["dest_port"] = 0 },
		func(p map[string]any) { p["connection"].(map[string]any)["dest_port"] = 65536 },
		func(p map[string]any) { p["connection"].(map[string]any)["dest_port"] = "22" },
		func(p map[string]any) { p["connection"].(map[string]any)["protocol"] = 1 },
		func(p map[string]any) { p["disposition"] = "UNSUPPORTED" },
		func(p map[string]any) { p["rule_details"] = map[string]any{} },
	} {
		event := changeNetwork(t, base, change)
		normalized := s.normalizeGCPEvent("project", event)
		if !normalized.NetworkSkipped || normalized.Network != nil || normalized.NetworkChecked || slices.Contains(normalized.Facts, "port_scan") {
			t.Fatal("malformed or unsupported metadata was used as scan evidence")
		}
	}

	flow := networkEvent(t, 1, 22, base.Timestamp, "vpc_flow")
	flow = changeNetwork(t, flow, func(p map[string]any) { delete(p, "dest_vpc") })
	if !s.normalizeGCPEvent("project", flow).NetworkChecked {
		t.Fatal("reporting subnet fallback was not used")
	}
	flow.Resource = json.RawMessage(`{"type":"vpc_flow_logs_config"}`)
	if !s.normalizeGCPEvent("project", flow).NetworkSkipped {
		t.Fatal("missing network scope merged overlapping address spaces")
	}
}

func TestPortScanCountsDistinctPortsAndSeparatesGroups(t *testing.T) {
	for _, axis := range []string{"source", "destination", "network", "protocol", "direction", "disposition", "log_source"} {
		t.Run(axis, func(t *testing.T) {
			s := testStore(t)
			p := portScanProject(t, s, 3, 60)
			_, cursor, _ := s.begin(p.ID, false)
			at := cursor.From.Add(time.Hour)
			var entries []Event
			for n := range 30 {
				entries = append(entries, networkEvent(t, n, 22+n%2, at.Add(time.Duration(n)*time.Millisecond), "firewall"))
			}

			other := networkEvent(t, 100, 24, at.Add(time.Second), "firewall")
			other = changeNetwork(t, other, func(payload map[string]any) {
				connection := payload["connection"].(map[string]any)
				switch axis {
				case "source":
					connection["src_ip"] = "192.0.2.46"
				case "destination":
					connection["dest_ip"] = "10.23.45.68"
				case "network":
					payload["vpc"].(map[string]any)["vpc_name"] = "other-network"
				case "protocol":
					connection["protocol"] = 17
				case "direction":
					payload["rule_details"].(map[string]any)["direction"] = "EGRESS"
				case "disposition":
					payload["disposition"] = "ALLOWED"
				case "log_source":
					delete(payload, "disposition")
				}
			})
			if axis == "log_source" {
				other.LogName = "projects/example-production/logs/compute.googleapis.com%2Fvpc_flows"
			}

			entries = append(entries, other)
			if err := s.commit(p.ID, &cursor, Page{Next: "threshold"}, analyzedSecurity(s, p, cursor.Run, entries...)); err != nil {
				t.Fatal(err)
			}
			state, _ := s.Snapshot("", p.ID)
			if len(state.Findings) != 0 {
				t.Fatal("repeated ports or separate network groups inflated the threshold")
			}

			trigger := networkEvent(t, 101, 24, at.Add(2*time.Second), "firewall")
			if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, trigger)); err != nil {
				t.Fatal(err)
			}
			state, _ = s.Snapshot("", p.ID)
			if len(state.Findings) != 1 || state.Findings[0].Rule != "port_scan" || state.Findings[0].Threshold.Count != 3 || state.Findings[0].Threshold.Metric != "distinct_destination_ports" || state.Findings[0].Score != 70 || state.Findings[0].Verification != nil || state.Findings[0].Network.Disposition != "denied" {
				t.Fatal("distinct-port threshold or transparent priority was not preserved")
			}
			inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "private-rule-canary", "private-subnet-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", `"dest_port"`, `"src_ip"`, `"jsonPayload"`})
		})
	}
}

func TestPortScanWindowExpiryAndLateEvents(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	first := networkEvent(t, 1, 22, at, "vpc_flow")
	boundary := networkEvent(t, 2, 23, at.Add(time.Minute), "vpc_flow")
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, first, boundary)); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 0 {
		t.Fatal("exactly expired ports contributed to the threshold")
	}

	late := networkEvent(t, 3, 24, at, "vpc_flow")
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, late)); err != nil {
		t.Fatal(err)
	}

	if cursor.ThresholdSkipped != 1 {
		t.Fatal("expired out-of-order telemetry was not excluded")
	}

	next := networkEvent(t, 4, 22, at.Add(time.Minute+time.Nanosecond), "vpc_flow")
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, next)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Threshold.Count != 2 {
		t.Fatal("new distinct port failed to cross the threshold")
	}

	later := []Event{networkEvent(t, 5, 22, at.Add(3*time.Minute), "vpc_flow"), networkEvent(t, 6, 23, at.Add(3*time.Minute+time.Second), "vpc_flow")}

	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, later...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Occurrences != 2 {
		t.Fatal("later burst duplicated findings or failed to increment its burst count")
	}
}

func TestPortScanRollbackRecoveryAndDeduplicatedReplay(t *testing.T) {
	dir := t.TempDir()
	key := [32]byte{}

	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	initial := []Event{networkEvent(t, 1, 22, at, "vpc_flow"), networkEvent(t, 2, 23, at.Add(time.Second), "vpc_flow")}

	if err := s.commit(p.ID, &cursor, Page{Next: "resume-here"}, analyzedSecurity(s, p, cursor.Run, initial...)); err != nil {
		t.Fatal(err)
	}

	before := encryptedProjectRecords(t, s, p.ID)
	trigger := networkEvent(t, 3, 24, at.Add(2*time.Second), "vpc_flow")
	invalid := analyzedSecurity(s, p, cursor.Run, networkEvent(t, 4, 25, at.Add(3*time.Second), "vpc_flow"))
	invalid[0].Security.PortKey = "raw-invalid-port-key"
	events := append(analyzedSecurity(s, p, cursor.Run, trigger), invalid...)
	if err := s.commit(p.ID, &cursor, Page{Next: "must-rollback"}, events); err == nil {
		t.Fatal("invalid event did not reject the entire page")
	}

	after := encryptedProjectRecords(t, s, p.ID)
	if len(before) != len(after) {
		t.Fatal("failed page changed persisted records")
	}

	for k, v := range before {
		if !bytes.Equal(v, after[k]) {
			t.Fatal("failed page published partial port state, finding or cursor")
		}
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}

	var resumed checkpoint
	err = s.db.View(func(tx *bolt.Tx) error {
		_, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err == nil && record.Checkpoint != nil {
			resumed = *record.Checkpoint
		}

		return err
	})
	if err != nil || resumed.PageToken != "resume-here" || resumed.ID != cursor.ID {
		t.Fatal("lost restart checkpoint", err)
	}

	reader := readerFunc(func(_ context.Context, _ Project, _ Run, token string, _ int, _ int64) (Page, error) {
		if token != "resume-here" {
			return Page{}, errors.New("wrong recovered cursor")
		}

		return Page{Entries: append(append(slices.Clone(initial), trigger), networkEvent(t, 5, 24, at.Add(4*time.Second), "vpc_flow"))}, nil
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 || state.Projects[0].Run.Processed != 4 || state.Projects[0].Run.NetworkParsed != 4 || state.Projects[0].Run.Status != "complete" {
		t.Fatal("replay duplicated counts or failed to finish", err)
	}

	if err := s.db.View(func(tx *bolt.Tx) error {
		b, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}

		if b.Bucket([]byte("windows")) != nil {
			return errors.New("completed run retained window state")
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}
	inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
}

func TestPortScanUpgradePreservesOlderRunPolicyAndBucketLayout(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}

	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	old := WindowRulesSettings{AuthenticationFailures: WindowRuleSettings{Enabled: true, Threshold: 2, WindowSeconds: 1}, AuthorizationDenials: WindowRuleSettings{Threshold: 20, WindowSeconds: 1}, PolicyDenials: WindowRuleSettings{Threshold: 5, WindowSeconds: 1}}
	cursor.Rules, cursor.WindowRules = "infra-4", &old
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint, record.WindowRules = &cursor, &old
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}

		return s.put(root, "metadata", metadata{Schema: 10, Revision: 5})
	}); err != nil {
		t.Fatal(err)
	}

	at := cursor.From.Add(time.Hour)
	first := failureEvent(t, cursor.Run, 1, at, 16, "legacy@example.invalid", "192.0.2.1", "compute.googleapis.com")
	if err := s.commit(p.ID, &cursor, Page{Next: "legacy-cursor"}, analyzedSecurity(s, p, cursor.Run, first)); err != nil {
		t.Fatal(err)
	}

	before := encryptedProjectRecords(t, s, p.ID)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}

	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range before {
		if strings.HasPrefix(key, "windows/") && !bytes.Equal(value, after[key]) {
			t.Fatal("upgrade rewrote frozen window state")
		}
	}
	state, _ := s.Snapshot("", p.ID)
	if !state.Projects[0].WindowRules.PortScan.Enabled || !state.Projects[0].NeedsAssessment {
		t.Fatal("upgrade omitted new project defaults")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-4" || cursor.WindowRules.PortScan != (WindowRuleSettings{}) || cursor.PageToken != "legacy-cursor" {
		t.Fatal("upgrade activated a new rule in an old checkpoint", err)
	}

	last := failureEvent(t, cursor.Run, 2, at.Add(500*time.Millisecond), 16, "legacy@example.invalid", "192.0.2.1", "compute.googleapis.com")
	entries := []Event{last}

	for n := range 25 {
		entries = append(entries, networkEvent(t, 100+n, 22+n, at.Add(600*time.Millisecond), "vpc_flow"))
	}

	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Rule != "authentication_failures" || cursor.NetworkParsed != 0 || state.Findings[0].Threshold.Seconds != 1 {
		t.Fatal("old detector semantics or original window span changed")
	}
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil || fresh.Rules != RulesVersion || !fresh.WindowRules.PortScan.Enabled {
		t.Fatal("fresh assessment did not activate new rules", err)
	}

	for n := range entries {
		entries[n].Timestamp = fresh.From.Add(time.Hour)
	}

	if err := s.commit(p.ID, &fresh, Page{}, analyzedSecurity(s, p, fresh.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 2 || fresh.NetworkParsed != 25 {
		t.Fatal("fresh network detection lost old findings or missed new ones")
	}
}

func TestDisabledPortScanAndNetworkCoverage(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 5)
	p.WindowRules.PortScan.Enabled = false
	p, err := s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	entries := []Event{networkEvent(t, 1, 22, at, "firewall"), networkEvent(t, 2, 23, at.Add(time.Second), "firewall")}

	bad := networkEvent(t, 3, 0, at.Add(2*time.Second), "firewall")
	entries = append(entries, bad)
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 0 || cursor.ThresholdEvaluated != 0 || cursor.NetworkParsed != 2 || cursor.NetworkSkipped != 1 {
		t.Fatal("disabled rule ran or parser coverage became inaccurate")
	}
}

func TestNetworkGCPIntegrationUsesOnlyTheScopedLogRead(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	calls := 0
	g := configReader(t, func(request *http.Request) (int, string) {
		calls++
		if request.Method == http.MethodPost && request.URL.Host == "logging.googleapis.com" && request.URL.Path == "/v2/entries:list" && request.URL.Query().Get("fields") == tcpPrefetchFields {
			return 200, `{"entries":[]}`
		}
		if request.Method != http.MethodPost || request.URL.String() != loggingEndpoint {
			t.Error("network analysis attempted an operation other than entries:list")
			return 403, `{}`
		}
		var query struct {
			Resources []string `json:"resourceNames"`
			Filter    string   `json:"filter"`
			Order     string   `json:"orderBy"`
			Size      int      `json:"pageSize"`
		}
		if json.NewDecoder(request.Body).Decode(&query) != nil || !slices.Equal(query.Resources, []string{"projects/" + p.CloudProject}) || query.Size != 250 || query.Order != "timestamp asc" || !strings.Contains(query.Filter, `log_id("compute.googleapis.com/firewall")`) {
			t.Error("network query lost project, source or page bounds")
			return 403, `{}`
		}
		at := time.Now().UTC().Add(-time.Hour)
		entries := []Event{networkEvent(t, 1, 22, at, "firewall"), networkEvent(t, 2, 23, at.Add(time.Second), "firewall"), networkEvent(t, 3, 24, at.Add(2*time.Second), "firewall")}
		data, err := json.Marshal(map[string]any{"entries": entries})
		if err != nil {
			t.Error(err)
			return 500, `{}`
		}
		return 200, string(data)
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return g, nil })
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, err := s.Snapshot("", p.ID)
	if err != nil || calls != 2 || len(state.Findings) != 1 || state.Projects[0].Run.Status != "complete" || !state.Projects[0].Run.NetworkRequested {
		t.Fatal("scoped GCP log read did not complete network analysis", err)
	}
}

func TestPortScanSettingsValidationAndSourceFilters(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	for _, settings := range []WindowRuleSettings{{Enabled: true, Threshold: 1, WindowSeconds: 60}, {Threshold: 1001, WindowSeconds: 60}, {Threshold: 2, WindowSeconds: 0}, {Threshold: 2, WindowSeconds: 3601}} {
		input := p
		copy := *p.WindowRules
		copy.PortScan = settings
		input.WindowRules = &copy
		if _, err := s.Save(p.ID, input); apperror.Public(err).Code != "infra_port_scan_invalid" {
			t.Fatal("invalid port policy accepted", err)
		}
	}

	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}

	filter := logFilter(p, run)
	for _, required := range []string{`log_id("compute.googleapis.com/vpc_flows")`, `log_id("networkmanagement.googleapis.com/vpc_flows")`, `log_id("compute.googleapis.com/firewall")`} {
		if !strings.Contains(filter, required) {
			t.Fatal("network source filter omitted supported log IDs")
		}
	}

	if strings.Contains(filter, `NOT logName`) || strings.Contains(filter, ` OR timestamp`) {
		t.Fatal("network-only scope widened")
	}
	p.Sources = []string{"audit", "vpc_flow"}

	if filter := logFilter(p, run); !strings.Contains(filter, `logName:"cloudaudit.googleapis.com" OR log_id(`) || strings.Contains(filter, `log_id("compute.googleapis.com/firewall")`) {
		t.Fatal("combined source scope widened")
	}
	p.Sources = []string{"application"}
	run.Rules = "infra-4"
	if logFilter(p, run) != logFilter(p, Run{Rules: RulesVersion, From: run.From, To: run.To}) {
		t.Fatal("existing application log scope changed across versions")
	}
}
