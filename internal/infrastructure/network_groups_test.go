package infrastructure

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestNetworkTimestampGroupWaitsForAllPagesAndRejectsOpposingProofs(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	proof := networkEvent(t, 1, 443, cursor.From.Add(time.Hour), "vpc_flow")
	unknown := withoutHandshake(t, proof)
	unknown.InsertID = "pending-unknown"
	opposite := changeNetwork(t, reverseNetworkEvent(t, proof, 3), func(p map[string]any) { p["connection_direction"] = "INGRESS" })
	for n, event := range []Event{unknown, proof, opposite} {
		if err := s.commit(p.ID, &cursor, Page{Next: "group-page"}, analyzedSecurity(s, p, cursor.Run, event)); err != nil {
			t.Fatal(err)
		}
		state, _ := s.Snapshot("", p.ID)
		if cursor.NetworkPending != n+1 || cursor.NetworkRequests != 0 || cursor.NetworkUnknown != 0 || len(state.Findings) != 0 {
			t.Fatal("an incomplete timestamp group published a role or finding")
		}
	}
	if err := s.commit(p.ID, &cursor, Page{}, nil); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkPending != 0 || cursor.NetworkUnknown != 3 || cursor.NetworkConflicting != 3 || cursor.NetworkRequests != 0 {
		t.Fatal("opposing same-time handshakes did not keep the entire group ambiguous")
	}
	inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
}

func TestNetworkTimestampGroupUsesSameTimeProofAcrossPagesButNeverLaterProof(t *testing.T) {
	for _, same := range []bool{true, false} {
		s := testStore(t)
		p := portScanProject(t, s, 2, 60)
		_, cursor, _ := s.begin(p.ID, false)
		proof := networkEvent(t, 1, 443, cursor.From.Add(time.Hour), "vpc_flow")
		unknown := withoutHandshake(t, proof)
		unknown.InsertID = "first-page-unknown"
		if err := s.commit(p.ID, &cursor, Page{Next: "next"}, analyzedSecurity(s, p, cursor.Run, unknown)); err != nil {
			t.Fatal(err)
		}
		if !same {
			proof.Timestamp = proof.Timestamp.Add(time.Nanosecond)
		}
		if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, proof)); err != nil {
			t.Fatal(err)
		}
		if same && (cursor.NetworkRequests != 2 || cursor.NetworkUnknown != 0) || !same && (cursor.NetworkRequests != 1 || cursor.NetworkUnknown != 1) {
			t.Fatal("timestamp grouping accepted future evidence or missed an equal-time proof")
		}
	}
}

func TestOlderOutOfOrderRecordCannotClosePendingTimestamp(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	proof := networkEvent(t, 1, 443, cursor.From.Add(time.Hour), "vpc_flow")
	unknown := withoutHandshake(t, proof)
	unknown.InsertID = "waiting-for-equal-time-proof"
	if err := s.commit(p.ID, &cursor, Page{Next: "next"}, analyzedSecurity(s, p, cursor.Run, unknown)); err != nil {
		t.Fatal(err)
	}
	older := testEvent(cursor.Run, "out-of-order", "harmless")
	older.Timestamp = proof.Timestamp.Add(-time.Second)
	if err := s.commit(p.ID, &cursor, Page{Next: "still-next"}, analyzedSecurity(s, p, cursor.Run, older)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkPending != 1 || cursor.NetworkUnknown != 0 {
		t.Fatal("an older record prematurely closed the active timestamp")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, proof)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkRequests != 2 || cursor.NetworkUnknown != 0 {
		t.Fatal("out-of-order input lost the equal-time proof")
	}
}

func TestNetworkTimestampGroupRollsBackFindingsCacheAndCursorTogether(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	requests := []Event{networkEvent(t, 1, 443, at, "vpc_flow"), networkEvent(t, 2, 444, at, "vpc_flow")}
	if err := s.commit(p.ID, &cursor, Page{Next: "next-group"}, analyzedSecurity(s, p, cursor.Run, requests...)); err != nil {
		t.Fatal(err)
	}
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	boundary := testEvent(cursor.Run, "next-time", "harmless")
	boundary.Timestamp = at.Add(time.Second)
	batch := analyzedSecurity(s, p, cursor.Run, boundary)
	invalid := *batch[0].Security
	invalid.Schema++
	bad := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("invalid-group-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{}, bad) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("invalid later event partially flushed a durable timestamp group")
	}
	if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Threshold.Count != 2 || cursor.NetworkRequests != 2 || cursor.NetworkPending != 0 {
		t.Fatal("retry failed to publish the completed group exactly once")
	}
	if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if state.Findings[0].Occurrences != 1 || cursor.Processed != 3 {
		t.Fatal("page replay counted a completed timestamp twice")
	}
}

func TestNetworkTimestampGroupCapFailsClosedAndResetsAtNextTime(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	var events []Event
	for n := range maxPendingNetworkEvents {
		events = append(events, withoutHandshake(t, networkEvent(t, n, 443, at, "vpc_flow")))
	}
	events = append(events, networkEvent(t, maxPendingNetworkEvents, 443, at, "vpc_flow"))
	if err := s.commit(p.ID, &cursor, Page{Next: "after-cap"}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkPending != 0 || cursor.NetworkUnknown != maxPendingNetworkEvents+1 || cursor.NetworkGroupingSkipped != maxPendingNetworkEvents+1 || cursor.NetworkRequests != 0 {
		t.Fatal("an incomplete capped group promoted unproven flows")
	}
	next := networkEvent(t, maxPendingNetworkEvents+1, 445, at.Add(time.Second), "vpc_flow")
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, next)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkRequests != 1 || !cursor.NetworkPendingAt.IsZero() || cursor.NetworkGroupLimited {
		t.Fatal("group cap leaked into the next timestamp")
	}
}

func TestNetworkTimestampGroupUpgradePreservesInfra7Recovery(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	cursor.Rules = "infra-7"
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint = &cursor
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 14
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	proof := networkEvent(t, 1, 443, cursor.From.Add(time.Hour), "vpc_flow")
	unknown := withoutHandshake(t, proof)
	unknown.InsertID = "legacy-page-unknown"
	if err := s.commit(p.ID, &cursor, Page{Next: "legacy-next"}, analyzedSecurity(s, p, cursor.Run, unknown)); err != nil {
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
	t.Cleanup(func() { _ = s.Close() })
	after := encryptedProjectRecords(t, s, p.ID)
	for name, data := range before {
		if (strings.HasPrefix(name, "windows/") || strings.HasPrefix(name, "network-connections/") || name == s.fingerprint("cloud-connection", p.ID)) && !bytes.Equal(data, after[name]) {
			t.Fatal("grouping upgrade rewrote unrelated encrypted data")
		}
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-7" || cursor.PageToken != "legacy-next" || cursor.NetworkUnknown != 1 {
		t.Fatal("upgrade lost a frozen infra-7 checkpoint", err)
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, proof)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkUnknown != 1 || cursor.NetworkRequests != 1 || cursor.NetworkPending != 0 {
		t.Fatal("resumed infra-7 changed its page-scoped inference policy")
	}
}
