package infrastructure

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func withoutHandshake(t *testing.T, event Event) Event {
	t.Helper()
	return changeNetwork(t, event, func(payload map[string]any) { delete(payload, "connection_direction") })
}

func reverseNetworkEvent(t *testing.T, event Event, number int) Event {
	t.Helper()
	event.InsertID = "reply-" + strconv.Itoa(number)
	return changeNetwork(t, event, func(payload map[string]any) {
		delete(payload, "connection_direction")
		connection := payload["connection"].(map[string]any)
		connection["src_ip"], connection["dest_ip"] = connection["dest_ip"], connection["src_ip"]
		connection["src_port"], connection["dest_port"] = connection["dest_port"], connection["src_port"]
	})
}

func TestNetworkRolesRequireConnectionEvidenceRatherThanPortRanges(t *testing.T) {
	s := testStore(t)
	base := networkEvent(t, 1, 65000, time.Now().UTC(), "vpc_flow")
	for _, tc := range []struct {
		name, kind, reporter, direction, role string
		protocol                              int
	}{
		{"incoming handshake", "vpc_flow", "DEST", "INGRESS", "request", 6},
		{"outgoing handshake", "vpc_flow", "SRC", "EGRESS", "request", 6},
		{"reporter alone", "vpc_flow", "DEST", "", "unknown", 6},
		{"contradictory direction", "vpc_flow", "DEST", "EGRESS", "unknown", 6},
		{"gateway", "vpc_flow", "SRC_GATEWAY", "EGRESS", "unknown", 6},
		{"UDP metadata", "vpc_flow", "DEST", "INGRESS", "unknown", 17},
		{"firewall TCP", "firewall", "DEST", "", "request", 6},
		{"firewall UDP", "firewall", "DEST", "", "request", 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := base
			if tc.kind == "firewall" {
				event = networkEvent(t, 1, 65000, base.Timestamp, "firewall")
			}
			event = changeNetwork(t, event, func(p map[string]any) {
				p["reporter"], p["connection_direction"] = tc.reporter, tc.direction
				p["connection"].(map[string]any)["src_port"] = 6379
				p["connection"].(map[string]any)["protocol"] = tc.protocol
			})
			normalized := s.normalizeGCPEvent("project", event)
			if !normalized.valid("gcp") || normalized.Network.Role != tc.role || slices.Contains(normalized.Facts, "port_scan") != (tc.role == "request") {
				t.Fatal("request/reply eligibility did not require supported connection evidence")
			}
		})
	}
}

func TestPortScanRequestReplyCorrelationIsAtomicEncryptedAndRecoverable(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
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
	var requests, replies, unknown []Event
	for n := range 3 {
		request := changeNetwork(t, networkEvent(t, n, 6379, at.Add(time.Duration(n)*time.Millisecond), "vpc_flow"), func(p map[string]any) { p["connection"].(map[string]any)["src_port"] = 54321 + n })
		requests = append(requests, request)
		reply := reverseNetworkEvent(t, request, n)
		reply.Timestamp = at.Add(time.Second + time.Duration(n)*time.Millisecond)
		replies = append(replies, reply)
		unknown = append(unknown, withoutHandshake(t, networkEvent(t, 10+n, 60000+n, at.Add(2*time.Second+time.Duration(n)*time.Millisecond), "vpc_flow")))
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "replies"}, analyzedSecurity(s, p, cursor.Run, requests...)); err != nil {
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
	for name, data := range encryptedProjectRecords(t, s, p.ID) {
		if strings.HasPrefix(name, "network-connections/") && !bytes.Equal(before[name], data) {
			t.Fatal("recovery rewrote committed correlation state")
		}
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	batch := analyzedSecurity(s, p, cursor.Run, replies...)
	invalid := *batch[0].Security
	invalid.Schema++
	checkpointBefore, recordsBefore := cursor, encryptedProjectRecords(t, s, p.ID)
	rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("bad-network-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "wrong"}, rejected) == nil || !reflect.DeepEqual(cursor, checkpointBefore) || !reflect.DeepEqual(recordsBefore, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed page partially committed correlation, counters or cursor")
	}
	if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkReplies != 3 || cursor.NetworkRequests != 3 {
		t.Fatal("recovered reverse flows were counted as requests", cursor.Run)
	}
	if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil || cursor.NetworkReplies != 3 {
		t.Fatal("replay double-counted replies", err)
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, unknown...)); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 0 || cursor.NetworkUnknown != 3 {
		t.Fatal("reply/unknown fan-out generated a scan")
	}
	var genuine []Event
	for n := range 3 {
		genuine = append(genuine, changeNetwork(t, networkEvent(t, 30+n, 62000+n, at.Add(3*time.Second+time.Duration(n)*time.Millisecond), "vpc_flow"), func(p map[string]any) { p["connection"].(map[string]any)["src_port"] = 6379 }))
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, genuine...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].RuleVersion != 3 || state.Findings[0].Score != 70 || state.Findings[0].Network.Role != "request" || cursor.NetworkRequests != 6 {
		t.Fatal("confirmed high-port requests from a service port were suppressed")
	}
	inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	for name := range encryptedProjectRecords(t, s, p.ID) {
		if strings.HasPrefix(name, "network-connections/") {
			t.Fatal("completed run retained temporary correlation")
		}
	}
}

func TestNetworkCorrelationIsBoundedExpiresAndRejectsContradictions(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	if err := s.update(func(root *bolt.Bucket) error {
		bucket, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		r := networkRoleResolver{store: s, project: bucket, run: cursor.ID, seconds: 60}
		var last SecurityEvent
		for n := range maxNetworkConnections + 1 {
			event := s.normalizeGCPEvent(p.ID, networkEvent(t, n, 10000+n, at, "vpc_flow"))
			if _, err := r.resolve(event); err != nil {
				return err
			}
			last = event
		}
		if r.count > maxNetworkConnections {
			t.Fatal("unbounded encrypted connection state")
		}
		last.Network.Role, last.Network.RoleSource = "unknown", "unresolved"
		resolved, err := r.resolve(last)
		if err != nil {
			return err
		}
		if resolved.Network.Role != "unknown" {
			t.Fatal("cache overflow guessed a request")
		}
		request := networkEvent(t, 1, 10000, at, "vpc_flow")
		reply := reverseNetworkEvent(t, request, 1)
		reply.Timestamp = at.Add(time.Second)
		resolved, err = r.resolve(s.normalizeGCPEvent(p.ID, reply))
		if err != nil {
			return err
		}
		if resolved.Network.Role != "reply" {
			t.Fatal("known reverse tuple not classified")
		}
		// Conflicting provider metadata is never repaired by a cached tuple.
		conflict := changeNetwork(t, request, func(p map[string]any) { p["connection_direction"] = "EGRESS" })
		resolved, err = r.resolve(s.normalizeGCPEvent(p.ID, conflict))
		if err != nil {
			return err
		}
		if resolved.Network.Role != "unknown" {
			t.Fatal("contradictory metadata accepted")
		}
		// Even a full cache must retain ambiguity when the opposite direction
		// also has explicit initiation evidence.
		opposite := changeNetwork(t, reply, func(p map[string]any) { p["connection_direction"] = "INGRESS" })
		opposite.Timestamp = at.Add(2 * time.Second)
		resolved, err = r.resolve(s.normalizeGCPEvent(p.ID, opposite))
		if err != nil {
			return err
		}
		if resolved.Network.Role != "unknown" {
			t.Fatal("opposing initiation evidence accepted")
		}
		request = withoutHandshake(t, request)
		request.Timestamp = at.Add(3 * time.Second)
		resolved, err = r.resolve(s.normalizeGCPEvent(p.ID, request))
		if err != nil {
			return err
		}
		if resolved.Network.Role != "unknown" {
			t.Fatal("cache exhaustion lost conflicting evidence")
		}
		reply.Timestamp = at.Add(61 * time.Second)
		resolved, err = r.resolve(s.normalizeGCPEvent(p.ID, reply))
		if err != nil {
			return err
		}
		if resolved.Network.Role != "unknown" {
			t.Fatal("expired evidence reused")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRequestReplyUpgradePreservesInfra5RulesAndEncryptedChildren(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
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
	cursor.Rules = "infra-5"
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		b, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint = &cursor
		record.NeedsAssessment = false
		if err := s.put(b, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		return s.put(root, "metadata", metadata{Schema: 11, Revision: 5})
	}); err != nil {
		t.Fatal(err)
	}
	at := cursor.From.Add(time.Hour)
	entries := []Event{withoutHandshake(t, networkEvent(t, 1, 60001, at, "vpc_flow")), withoutHandshake(t, networkEvent(t, 2, 60002, at.Add(time.Second), "vpc_flow"))}
	if err := s.commit(p.ID, &cursor, Page{Next: "legacy"}, analyzedSecurity(s, p, cursor.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	if err := s.update(func(root *bolt.Bucket) error {
		b, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		if err := s.get(b, s.fingerprint("project", p.ID), &fields); err != nil {
			return err
		}
		fields["future_field"] = json.RawMessage(`{"preserved":true}`)
		if err := s.put(b, s.fingerprint("project", p.ID), fields); err != nil {
			return err
		}
		return nil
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
	for name, data := range before {
		if strings.HasPrefix(name, "windows/") && !bytes.Equal(data, encryptedProjectRecords(t, s, p.ID)[name]) {
			t.Fatal("migration rewrote old windows")
		}
	}
	state, _ := s.Snapshot("", p.ID)
	if !state.Projects[0].NeedsAssessment {
		t.Fatal("migration omitted fresh-assessment notice")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		b, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		if err := s.get(b, s.fingerprint("project", p.ID), &fields); err != nil {
			return err
		}
		if string(fields["future_field"]) != `{"preserved":true}` {
			t.Fatal("migration discarded unknown project fields")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-5" || cursor.PageToken != "legacy" {
		t.Fatal("old run was upgraded mid-stream", err)
	}
	last := withoutHandshake(t, networkEvent(t, 3, 60003, at.Add(2*time.Second), "vpc_flow"))
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, last)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].RuleVersion != 1 || state.Findings[0].Network.Role != "" || cursor.NetworkParsed != 3 || cursor.NetworkUnknown != 0 {
		t.Fatal("legacy semantics or provenance changed")
	}
	legacyID := state.Findings[0].ID
	legacyCiphertext := encryptedProjectRecords(t, s, p.ID)["findings/"+s.fingerprint("finding", p.ID, legacyID)]
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	var current []Event
	for n := range 3 {
		current = append(current, networkEvent(t, 100+n, 60001+n, at.Add(time.Duration(n)*time.Second), "vpc_flow"))
	}
	if err := s.commit(p.ID, &fresh, Page{}, analyzedSecurity(s, p, fresh.Run, current...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 2 {
		t.Fatal("new request-only finding replaced historical all-flow evidence")
	}
	if !bytes.Equal(legacyCiphertext, encryptedProjectRecords(t, s, p.ID)["findings/"+s.fingerprint("finding", p.ID, legacyID)]) {
		t.Fatal("fresh request-only scan rewrote historical evidence")
	}

}

func TestLegacyNetworkAdapterIgnoresNewMetadataFields(t *testing.T) {
	s := testStore(t)
	event := changeNetwork(t, networkEvent(t, 1, 12345, time.Now().UTC(), "vpc_flow"), func(p map[string]any) {
		p["connection_direction"] = map[string]any{"unknown": true}
		p["connection"].(map[string]any)["src_port"] = "unknown"
	})
	legacy := s.normalizeGCPEventForRun("project", Run{Rules: "infra-5"}, event)
	current := s.normalizeGCPEvent("project", event)
	if !legacy.NetworkChecked || !slices.Contains(legacy.Facts, "port_scan") || legacy.Network.Role != "" {
		t.Fatal("new metadata parsing changed frozen infra-5 semantics")
	}
	if !current.NetworkChecked || current.Network.Role != "unknown" || slices.Contains(current.Facts, "port_scan") {
		t.Fatal("unsupported initiation metadata was trusted")
	}
}
