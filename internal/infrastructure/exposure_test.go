package infrastructure

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func httpExposureEvent(t *testing.T, run Run) Event {
	t.Helper()
	return Event{Timestamp: run.From.Add(time.Minute), InsertID: "exposure-request", LogName: "projects/example-production/logs/requests",
		Resource: json.RawMessage(`{"type":"http_load_balancer","labels":{"project_id":"example-production","forwarding_rule_name":"private-forwarding-rule","target_proxy_name":"private-target-proxy","url_map_name":"private-url-map"}}`),
		HTTP:     json.RawMessage(`{"requestUrl":"http://private-endpoint.example.invalid/private-path?key=private-query-canary","remoteIp":"8.8.8.8","serverIp":"1.1.1.1","protocol":"HTTP/1.1","status":200}`),
		JSON:     json.RawMessage(`{"@type":"type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry","ignored":"PRIVATE_EXPOSURE_RAW_LOG"}`)}
}

func changeHTTPExposure(t *testing.T, raw Event, fn func(map[string]any)) Event {
	t.Helper()
	var request map[string]any
	if json.Unmarshal(raw.HTTP, &request) != nil {
		t.Fatal("invalid synthetic HTTP request")
	}
	fn(request)
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	raw.HTTP = data
	return raw
}

func exposureFindings(findings []Finding) []Finding {
	return slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool { return !exposureRule(f.Rule) })
}

func TestExposurePublicAddressScopeAndPortableRules(t *testing.T) {
	for _, address := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !exposurePublicIP(netip.MustParseAddr(address)) {
			t.Fatal("public address excluded")
		}
	}
	for _, address := range []string{"0.0.0.0", "10.0.0.1", "127.0.0.1", "100.64.1.1", "169.254.1.1", "172.16.0.1", "192.168.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "::1", "fc00::1", "fe80::1", "2001:db8::1", "3fff::1", "2002::1", "64:ff9b::808:808", "::ffff:192.0.2.1", "2001:4860::1%eth0"} {
		if exposurePublicIP(netip.MustParseAddr(address)) {
			t.Fatal("special-use address classified public")
		}
	}
	e := ExposureEvidence{Source: "http_lb", Protocol: "tcp", Reachability: "http_response", Service: "web", EndpointPublic: true, PeerPublic: true, TLS: "cleartext"}
	if facts := classifyExposure(e, effectiveExposure(nil)); len(facts) != 3 {
		t.Fatal("portable exposure rules missing")
	}
	e.PeerPublic = false
	if len(classifyExposure(e, effectiveExposure(nil))) != 0 {
		t.Fatal("nonpublic peer triggered exposure")
	}
	e.PeerPublic, e.TLS = true, "unknown"
	if slices.Contains(classifyExposure(e, effectiveExposure(nil)), "missing_tls_exposure") {
		t.Fatal("absent TLS classified plaintext")
	}
	if len(classifyExposure(e, ExposureSettings{})) != 0 {
		t.Fatal("disabled exposure rules evaluated")
	}
}

func TestExposureFallbackEventIdentityPreservesOlderReplay(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	raw := httpExposureEvent(t, run)
	raw.InsertID = ""
	legacy := raw
	legacy.HTTP = nil
	for _, version := range []string{"infra-11", "infra-10", "infra-9"} {
		if s.eventKeyForRun("project", Run{Rules: version}, raw) != s.eventKey("project", legacy) {
			t.Fatal("HTTP fields changed older no-ID replay identities")
		}
	}
	reordered := raw
	reordered.HTTP = json.RawMessage(`{"status":200,"protocol":"HTTP/1.1","serverIp":"1.1.1.1","remoteIp":"8.8.8.8","requestUrl":"http://private-endpoint.example.invalid/private-path?key=private-query-canary"}`)
	if s.eventKeyForRun("project", run, raw) != s.eventKeyForRun("project", run, reordered) {
		t.Fatal("HTTP field ordering changed event identity")
	}
	changed := changeHTTPExposure(t, raw, func(r map[string]any) { r["requestUrl"] = "https://private-endpoint.example.invalid/" })
	if s.eventKeyForRun("project", run, raw) == s.eventKeyForRun("project", run, changed) {
		t.Fatal("distinct no-ID HTTP events collided")
	}
}

func TestExposureHTTPScopesAndTLSNotInferredFromPorts(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	base := httpExposureEvent(t, run)
	event := s.normalizeGCPEventForRun("project", run, base)
	findings := exposureFindings(s.evaluateEvent("project", "run", event))
	if !event.valid("gcp") || !event.ExposureChecked || event.ExposureSkipped || event.TLSUnassessed || len(findings) != 3 {
		t.Fatal("supported HTTP exposure not assessed")
	}
	for _, finding := range findings {
		if finding.Score != map[string]int{"public_ip_exposure": 20, "public_port_exposure": 40, "missing_tls_exposure": 75}[finding.Rule] || eligibleForVerification(finding) {
			t.Fatal("incorrect exposure priority or confirmation")
		}
		data, _ := json.Marshal(finding)
		for _, canary := range []string{"8.8.8.8", "1.1.1.1", "private-", "requestUrl", "remoteIp", "dest_port"} {
			if strings.Contains(string(data), canary) {
				t.Fatal("raw HTTP data retained in finding")
			}
		}
	}
	for _, tc := range []struct {
		change     func(map[string]any)
		count      int
		unassessed bool
	}{
		{func(r map[string]any) { r["requestUrl"] = "https://private-endpoint.example.invalid/" }, 2, false},
		{func(r map[string]any) { r["protocol"] = "" }, 2, true},
		{func(r map[string]any) { r["status"] = 301 }, 0, false},
		{func(r map[string]any) { r["status"] = 403 }, 0, false},
		{func(r map[string]any) { r["remoteIp"] = "10.0.0.1" }, 0, false},
		{func(r map[string]any) { delete(r, "serverIp") }, 2, false},
		{func(r map[string]any) { r["serverIp"] = "10.0.0.1" }, 2, false},
	} {
		event := s.normalizeGCPEventForRun("project", run, changeHTTPExposure(t, base, tc.change))
		if !event.valid("gcp") || len(exposureFindings(s.evaluateEvent("project", "run", event))) != tc.count || event.TLSUnassessed != tc.unassessed {
			t.Fatal("HTTP source or TLS scope incorrect")
		}
	}
	contradictory := base
	contradictory.JSON = json.RawMessage(`{"tls":{"protocol":"TLSv1.3"}}`)
	event = s.normalizeGCPEventForRun("project", run, contradictory)
	if !event.TLSUnassessed || slices.Contains(event.Facts, "missing_tls_exposure") {
		t.Fatal("contradictory TLS metadata caused plaintext finding")
	}
	for _, version := range []string{"infra-11", "infra-10", "infra-9"} {
		old := run
		old.Rules = version
		event := s.normalizeGCPEventForRun("project", old, base)
		if event.Exposure != nil || event.ExposureChecked || event.ExposureSkipped {
			t.Fatal("old run acquired exposure rules")
		}
	}
	untrusted := base
	untrusted.LogName = "projects/example-production/logs/arbitrary-app-log"
	if event := s.normalizeGCPEventForRun("project", run, untrusted); event.Exposure != nil || !event.ExposureSkipped {
		t.Fatal("arbitrary app HTTP accepted as platform evidence")
	}
}

func TestExposureNetworkAllowIsNotListeningOrTLSProof(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	for _, kind := range []string{"vpc_flow", "firewall"} {
		raw := changeNetwork(t, networkEvent(t, 1, 80, run.From.Add(time.Minute), kind), func(p map[string]any) {
			connection := p["connection"].(map[string]any)
			connection["src_ip"], connection["dest_ip"] = "8.8.8.8", "1.1.1.1"
			if kind == "firewall" {
				p["disposition"] = "ALLOWED"
			}
		})
		event := s.normalizeGCPEventForRun("project", run, raw)
		if !event.valid("gcp") || !event.ExposureChecked || event.Exposure == nil || !event.TLSUnassessed || len(exposureFindings(s.evaluateEvent("project", "run", event))) != 2 || slices.Contains(event.Facts, "missing_tls_exposure") {
			t.Fatal("network traffic mislabeled listening/TLS proof")
		}
		if event.Exposure.Reachability != map[string]string{"firewall": "firewall_allowed", "vpc_flow": "tcp_handshake_reported"}[kind] {
			t.Fatal("source conclusion lost")
		}
		for _, change := range []func(map[string]any){
			func(p map[string]any) { p["connection"].(map[string]any)["src_ip"] = "100.64.1.1" },
			func(p map[string]any) {
				p["connection_direction"] = "EGRESS"
				p["rule_details"].(map[string]any)["direction"] = "EGRESS"
			},
			func(p map[string]any) {
				if kind == "firewall" {
					p["disposition"] = "DENIED"
				} else {
					p["disposition"] = "DROPPED"
				}
			},
		} {
			event := s.normalizeGCPEventForRun("project", run, changeNetwork(t, raw, change))
			if len(exposureFindings(s.evaluateEvent("project", "run", event))) != 0 {
				t.Fatal("nonpublic, reply or blocked traffic triggered exposure")
			}
		}
		if kind == "vpc_flow" {
			unknown := changeNetwork(t, raw, func(p map[string]any) { delete(p, "connection_direction") })
			if e := s.normalizeGCPEventForRun("project", run, unknown); !e.ExposureSkipped || e.Exposure != nil {
				t.Fatal("unknown flow role produced exposure")
			}
		}
	}
}

func TestExposureEndpointScopingAndHTTPTransport(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	base := httpExposureEvent(t, run)
	first := s.normalizeGCPEventForRun("project", run, base)
	changedPath := changeHTTPExposure(t, base, func(r map[string]any) { r["requestUrl"] = "http://another-host.example.invalid/another-private-path" })
	if next := s.normalizeGCPEventForRun("project", run, changedPath); next.ExposureEndpointKey != first.ExposureEndpointKey {
		t.Fatal("client URL created another endpoint identity")
	}
	var regions []string
	for _, region := range []string{"asia-northeast1", "us-central1"} {
		raw := base
		raw.LogName = "projects/example-production/logs/loadbalancing.googleapis.com%2Fexternal_regional_requests"
		resource := map[string]any{"type": "http_external_regional_lb_rule", "labels": map[string]string{"project_id": "example-production", "region": region, "forwarding_rule_name": "private-rule", "target_proxy_name": "private-proxy", "url_map_name": "private-map"}}
		raw.Resource, _ = json.Marshal(resource)
		event := s.normalizeGCPEventForRun("project", run, raw)
		if event.Exposure == nil || !event.valid("gcp") {
			t.Fatal("documented regional envelope not supported")
		}
		regions = append(regions, event.ExposureEndpointKey)
	}
	if regions[0] == regions[1] {
		t.Fatal("regional frontend identities collided")
	}
	for _, tc := range []struct{ protocol, transport string }{{"HTTP/2", "tcp"}, {"HTTP/3", "udp"}, {"", "unknown"}} {
		raw := changeHTTPExposure(t, base, func(r map[string]any) { r["protocol"] = tc.protocol; r["requestUrl"] = "https://example.invalid/" })
		event := s.normalizeGCPEventForRun("project", run, raw)
		if event.Exposure == nil || event.Exposure.Protocol != tc.transport || slices.Contains(event.Facts, "missing_tls_exposure") {
			t.Fatal("transport or HTTPS protection was guessed incorrectly")
		}
	}
}

func TestExposureEncryptedAtomicReplayAndFrozenSettings(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := testProject()
	disabled := false
	p.KubernetesExec = &disabled
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	if cursor.Exposure == nil || !cursor.Exposure.enabled() {
		t.Fatal("new assessment did not freeze exec default")
	}
	forged := cursor
	forged.Exposure = &ExposureSettings{}
	if err := s.commit(p.ID, &forged, Page{}, nil); err == nil {
		t.Fatal("checkpoint accepted a changed exec policy")
	}
	raw := httpExposureEvent(t, cursor.Run)
	batch := analyzedSecurity(s, p, cursor.Run, raw)
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	invalid := *batch[0].Security
	invalid.Schema++
	bad := append(append([]analyzedEvent{}, batch...), analyzedEvent{Key: s.fingerprint("bad-exposure-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "retry"}, bad) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed page partially committed exec findings")
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-exposure"}, batch); err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-exposure"}, batch); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if cursor.ExposureChecked != 1 || len(state.Findings) != 3 || state.Findings[0].Occurrences != 1 {
		t.Fatal("replay inflated exec findings")
	}
	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.PageToken != "resume-exposure" || resumed.Exposure == nil || !resumed.Exposure.enabled() {
		t.Fatal("resume lost frozen exec policy", err)
	}
	engine := &Engine{store: s}
	if err := engine.ingest(context.Background(), p, &resumed, readerFunc(func(context.Context, Project, Run, string, int, int64) (Page, error) {
		return Page{Entries: []Event{raw}}, nil
	})); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 3 || state.Findings[0].Occurrences != 1 {
		t.Fatal("resumed ingestion duplicated exec finding")
	}
	inspectReplayPrivacy(t, s, []string{"private-forwarding-rule", "private-target-proxy", "8.8.8.8", "1.1.1.1", "private-query-canary", "PRIVATE_EXPOSURE_RAW_LOG", "private-path", "private-endpoint.example.invalid"})
}

func TestExposureMigrationPreservesRecordsAndOldCheckpoint(t *testing.T) {
	for _, explicitOptOut := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "disabled"}[explicitOptOut], func(t *testing.T) {
			dir, key := t.TempDir(), [32]byte{}
			if _, err := rand.Read(key[:]); err != nil {
				t.Fatal(err)
			}
			s, err := Open(dir, testCipher(t, key[:]), key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			p := testProject()
			if explicitOptOut {
				p.Exposure = &ExposureSettings{}
			}
			p, err = s.Save("", p)
			if err != nil {
				t.Fatal(err)
			}
			_, cursor, err := s.begin(p.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			raw := podExecEvent(t, cursor.Run, "create")
			if err := s.commit(p.ID, &cursor, Page{Next: "old-runtime-cursor"}, analyzedSecurity(s, p, cursor.Run, raw)); err != nil {
				t.Fatal(err)
			}
			cursor.Rules, cursor.Exposure = "infra-11", nil
			cursor.ExposureChecked, cursor.ExposureSkipped = 0, 0
			if err := s.db.Update(func(tx *bolt.Tx) error {
				root := tx.Bucket([]byte("infrastructure-v1"))
				bucket, record, err := s.project(root, p.ID)
				if err != nil {
					return err
				}
				record.Checkpoint, record.NeedsAssessment = &cursor, false
				if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
					return err
				}
				var meta metadata
				if err := s.get(root, "metadata", &meta); err != nil {
					return err
				}
				meta.Schema = 18
				return s.put(root, "metadata", meta)
			}); err != nil {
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
				if key != s.fingerprint("project", p.ID) && !reflect.DeepEqual(value, after[key]) {
					t.Fatal("migration rewrote unrelated encrypted records")
				}
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || len(state.Findings) != 1 || !state.Projects[0].NeedsAssessment {
				t.Fatal("migration lost findings or fresh-assessment notice")
			}
			_, old, err := s.begin(p.ID, true)
			if err != nil || old.Rules != "infra-11" || old.Exposure != nil || old.PageToken != "old-runtime-cursor" {
				t.Fatal("migration changed frozen old work")
			}
			positive := httpExposureEvent(t, old.Run)
			if err := s.commit(p.ID, &old, Page{}, analyzedSecurity(s, p, old.Run, positive)); err != nil || old.ExposureChecked != 0 {
				t.Fatal("old run acquired runtime policy")
			}
			old.Status = "interrupted"
			if err := s.finish(p.ID, old); err != nil {
				t.Fatal(err)
			}
			_, fresh, err := s.begin(p.ID, false)
			if err != nil || fresh.Exposure == nil || fresh.Exposure.enabled() == explicitOptOut {
				t.Fatal("new run lost default or explicit opt-out")
			}
		})
	}
}
