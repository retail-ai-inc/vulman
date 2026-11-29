package infrastructure

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/cloudconnection"
)

func hintedNetworkReply(t *testing.T, request Event, number int) Event {
	t.Helper()
	return changeNetwork(t, reverseNetworkEvent(t, request, number), func(p map[string]any) { p["reporter"], p["connection_direction"] = "DEST", "EGRESS" })
}

func TestSameTimestampNetworkProofsRequireCorroboration(t *testing.T) {
	for _, tc := range []struct {
		name                                       string
		build                                      func(*testing.T, Event) []Event
		requests, replies, unresolved, conflicting int
	}{
		{"same time request", func(t *testing.T, proof Event) []Event {
			unknown := withoutHandshake(t, proof)
			unknown.InsertID = "unknown-first"
			return []Event{unknown, proof}
		}, 2, 0, 0, 0},
		{"same time corroborated reply", func(t *testing.T, proof Event) []Event { return []Event{hintedNetworkReply(t, proof, 2), proof} }, 1, 1, 0, 0},
		{"unconfirmed reversed metadata", func(t *testing.T, proof Event) []Event { return []Event{hintedNetworkReply(t, proof, 2)} }, 0, 0, 1, 0},
		{"later confirmation", func(t *testing.T, proof Event) []Event {
			unknown := withoutHandshake(t, proof)
			unknown.InsertID = "unknown-first"
			proof.Timestamp = proof.Timestamp.Add(time.Second)
			return []Event{unknown, proof}
		}, 1, 0, 1, 0},
		{"metadata contradicts known request", func(t *testing.T, proof Event) []Event {
			hint := changeNetwork(t, proof, func(p map[string]any) { p["connection_direction"] = "EGRESS" })
			hint.InsertID = "conflicting"
			return []Event{hint, proof}
		}, 1, 0, 0, 1},
		{"unsupported metadata stays unknown", func(t *testing.T, proof Event) []Event {
			bad := changeNetwork(t, reverseNetworkEvent(t, proof, 2), func(p map[string]any) { p["connection_direction"] = "UNSUPPORTED" })
			return []Event{bad, proof}
		}, 1, 0, 0, 1},
		{"opposing confirmations stay ambiguous", func(t *testing.T, proof Event) []Event {
			opposite := changeNetwork(t, reverseNetworkEvent(t, proof, 2), func(p map[string]any) { p["connection_direction"] = "INGRESS" })
			return []Event{proof, opposite}
		}, 0, 0, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			p := portScanProject(t, s, 3, 60)
			_, cursor, _ := s.begin(p.ID, false)
			proof := networkEvent(t, 1, 65000, cursor.From.Add(time.Hour), "vpc_flow")
			entries := tc.build(t, proof)
			batch := analyzedSecurity(s, p, cursor.Run, entries...)
			if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
				t.Fatal(err)
			}
			if cursor.NetworkRequests != tc.requests || cursor.NetworkReplies != tc.replies || cursor.NetworkUnresolved != tc.unresolved || cursor.NetworkConflicting != tc.conflicting || cursor.NetworkUnknown != tc.unresolved+tc.conflicting {
				t.Fatalf("incorrect classified counts: %+v", cursor.Run)
			}
			before := cursor.Run
			if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil || cursor.NetworkRequests != before.NetworkRequests || cursor.NetworkReplies != before.NetworkReplies || cursor.NetworkUnknown != before.NetworkUnknown {
				t.Fatal("same-time replay changed coverage", err)
			}
			inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
		})
	}
}

func TestSameTimeProofsRespectEventBudgetAndPageBoundaries(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	p.MaxEvents = 100
	var err error
	p, err = s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	var entries []Event
	for n := range 100 {
		entries = append(entries, withoutHandshake(t, networkEvent(t, n, 443, at, "vpc_flow")))
	}
	entries = append(entries, networkEvent(t, 101, 443, at, "vpc_flow"))
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	if cursor.Processed != 100 || cursor.NetworkUnknown != 100 || cursor.NetworkRequests != 0 {
		t.Fatal("evidence outside the event budget influenced earlier flows")
	}

	s2 := testStore(t)
	p2 := portScanProject(t, s2, 3, 60)
	_, next, _ := s2.begin(p2.ID, false)
	proof := networkEvent(t, 1, 443, next.From.Add(time.Hour), "vpc_flow")
	unknown := withoutHandshake(t, proof)
	unknown.InsertID = "unknown-previous-page"
	if err := s2.commit(p2.ID, &next, Page{Next: "next"}, analyzedSecurity(s2, p2, next.Run, unknown)); err != nil {
		t.Fatal(err)
	}
	if next.NetworkPending != 1 || next.NetworkUnknown != 0 {
		t.Fatal("timestamp group was published before the next page arrived")
	}
	if err := s2.commit(p2.ID, &next, Page{}, analyzedSecurity(s2, p2, next.Run, proof)); err != nil {
		t.Fatal(err)
	}
	if next.NetworkUnknown != 0 || next.NetworkRequests != 2 || next.NetworkPending != 0 {
		t.Fatal("same-timestamp evidence on a later page was not applied")
	}
}

func TestSameTimeProofsRollbackWithCountersAndCursor(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	proof := networkEvent(t, 1, 443, cursor.From.Add(time.Hour), "vpc_flow")
	batch := analyzedSecurity(s, p, cursor.Run, hintedNetworkReply(t, proof, 2), proof)
	invalid := *batch[0].Security
	invalid.Schema++
	batch = append(batch, analyzedEvent{Key: s.fingerprint("bad-after-proof"), Security: &invalid})
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	if s.commit(p.ID, &cursor, Page{Next: "must-not-commit"}, batch) == nil {
		t.Fatal("invalid page accepted")
	}
	if cursor != before {
		t.Fatal("failed page changed the in-memory checkpoint")
	}
	after := encryptedProjectRecords(t, s, p.ID)
	if len(records) != len(after) {
		t.Fatal("failed page retained proof records")
	}
	for key, value := range records {
		if !bytes.Equal(value, after[key]) {
			t.Fatal("failed page changed encrypted state")
		}
	}
}

func TestInfra6RecoveryRetainsOriginalCorrelationPolicy(t *testing.T) {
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
	cursor.Rules = "infra-6"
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
		connection := cloudconnection.Record{Provider: "gcp", Owner: p.ID, Project: p.CloudProject, Mode: "browser", CredentialJSON: []byte(rand.Text()), OAuthClient: []byte(rand.Text()), Revision: 7}
		if err := s.put(b, s.fingerprint("cloud-connection", p.ID), connection); err != nil {
			return err
		}
		return s.put(root, "metadata", metadata{Schema: 12, Revision: 5})
	}); err != nil {
		t.Fatal(err)
	}
	at := cursor.From.Add(time.Hour)
	proof := networkEvent(t, 1, 22, at, "vpc_flow")
	unknown := withoutHandshake(t, proof)
	unknown.InsertID = "legacy-unknown"
	entries := []Event{unknown, proof, networkEvent(t, 3, 23, at.Add(time.Second), "vpc_flow")}
	if err := s.commit(p.ID, &cursor, Page{Next: "frozen-six"}, analyzedSecurity(s, p, cursor.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkUnknown != 1 || cursor.NetworkRequests != 2 {
		t.Fatal("old run acquired same-time inference")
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
	for name, data := range before {
		if strings.HasPrefix(name, "windows/") || strings.HasPrefix(name, "network-connections/") || name == s.fingerprint("cloud-connection", p.ID) {
			if !bytes.Equal(data, after[name]) {
				t.Fatal("upgrade rewrote credentials or recovery state")
			}
		}
	}
	state, _ := s.Snapshot("", p.ID)
	if !state.Projects[0].NeedsAssessment {
		t.Fatal("upgrade omitted new-assessment notice")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-6" || cursor.PageToken != "frozen-six" {
		t.Fatal("frozen run did not resume", err)
	}
	reply := hintedNetworkReply(t, proof, 4)
	reply.Timestamp = at.Add(2 * time.Second)
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, reply, networkEvent(t, 5, 24, at.Add(3*time.Second), "vpc_flow"))); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if cursor.NetworkUnknown != 2 || cursor.NetworkReplies != 0 || cursor.NetworkUnresolved != 0 || len(state.Findings) != 1 || state.Findings[0].RuleVersion != 2 {
		t.Fatal("infra-6 correlation or rule semantics changed")
	}
	oldID := state.Findings[0].ID
	oldCipher := encryptedProjectRecords(t, s, p.ID)["findings/"+s.fingerprint("finding", p.ID, oldID)]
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
		current = append(current, networkEvent(t, 10+n, 22+n, at.Add(time.Duration(n)*time.Second), "vpc_flow"))
	}
	if err := s.commit(p.ID, &fresh, Page{}, analyzedSecurity(s, p, fresh.Run, current...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 2 || !bytes.Equal(oldCipher, encryptedProjectRecords(t, s, p.ID)["findings/"+s.fingerprint("finding", p.ID, oldID)]) {
		t.Fatal("new policy rewrote historical finding provenance")
	}
}
