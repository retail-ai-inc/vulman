package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func failureEvent(t testing.TB, run Run, number int, at time.Time, code int, actor, source, service string) Event {
	t.Helper()
	audit, err := json.Marshal(map[string]any{
		"methodName": "private-method-canary", "serviceName": service, "resourceName": "private-resource-canary",
		"status": map[string]int{"code": code}, "authenticationInfo": map[string]string{"principalEmail": actor},
		"requestMetadata": map[string]string{"callerIp": source}, "request": map[string]string{"private_marker": "raw-request-canary"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Event{Timestamp: at, InsertID: fmt.Sprint(number), LogName: "projects/example-production/logs/cloudaudit.googleapis.com%2Factivity", Audit: audit, Resource: json.RawMessage(`{"type":"gce_instance","labels":{"instance_id":"private-instance-canary"}}`)}
}

func analyzedSecurity(s *Store, p Project, run Run, events ...Event) []analyzedEvent {
	result := make([]analyzedEvent, 0, len(events))
	for _, event := range events {
		normalized := s.normalizeGCPEventForRun(p.ID, run, event)
		result = append(result, analyzedEvent{Key: s.eventKeyForRun(p.ID, run, event), Findings: s.evaluateEvent(p.ID, run.ID, normalized), Security: &normalized})
	}
	return result
}

func commitFailures(t *testing.T, s *Store, p Project, cursor *checkpoint, start, count, code int, at time.Time, actor string) []analyzedEvent {
	t.Helper()
	var events []Event
	for n := 0; n < count; n++ {
		events = append(events, failureEvent(t, cursor.Run, start+n, at.Add(time.Duration(n)*time.Millisecond), code, actor, "192.0.2.45", "storage.googleapis.com"))
	}
	batch := analyzedSecurity(s, p, cursor.Run, events...)
	if err := s.commit(p.ID, cursor, Page{Next: "next-page", Bytes: 100}, batch); err != nil {
		t.Fatal(err)
	}
	return batch
}

func TestWindowThresholdsGroupFailuresWithoutMixingCodesOrIdentities(t *testing.T) {
	for _, code := range []int{16, 7} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			s := testStore(t)
			p := saveTestProject(t, s)
			_, cursor, err := s.begin(p.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			limit, rule := 10, "authentication_failures"
			if code == 7 {
				limit, rule = 20, "authorization_denials"
			}
			at := cursor.From.Add(time.Minute)
			commitFailures(t, s, p, &cursor, 0, limit-1, code, at, "first@example.invalid")
			commitFailures(t, s, p, &cursor, 100, limit-1, code, at.Add(time.Second), "second@example.invalid")
			commitFailures(t, s, p, &cursor, 200, 30, 0, at.Add(2*time.Second), "first@example.invalid")
			before, _ := s.Snapshot("", p.ID)
			if len(before.Findings) != 0 {
				t.Fatal("separate identities or successful events caused a threshold finding")
			}
			commitFailures(t, s, p, &cursor, 300, 1, code, at.Add(3*time.Second), "first@example.invalid")
			after, _ := s.Snapshot("", p.ID)
			if len(after.Findings) != 1 || after.Findings[0].Rule != rule || after.Findings[0].Threshold.Count != limit || after.Findings[0].Category != "attack_attempt" {
				t.Fatalf("missing threshold evidence: %+v", after.Findings)
			}
			if after.Findings[0].Occurrences != 1 || after.Projects[0].Run.ThresholdEvaluated != 2*limit-1 {
				t.Fatal("threshold counts did not represent the deduplicated input")
			}
		})
	}
}

func TestWindowBoundaryReplayAndBurstCoalescing(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Minute)
	var events []Event
	for n := 0; n < 9; n++ {
		events = append(events, failureEvent(t, cursor.Run, n, at.Add(time.Duration(n)*time.Second), 16, "actor@example.invalid", "192.0.2.45", "storage.googleapis.com"))
	}
	batch := analyzedSecurity(s, p, cursor.Run, events...)
	if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
		t.Fatal(err)
	}
	// The event exactly 60 seconds old is outside the (end-60s, end] window.
	commitFailures(t, s, p, &cursor, 10, 1, 16, at.Add(time.Minute), "actor@example.invalid")
	before, _ := s.Snapshot("", p.ID)
	if len(before.Findings) != 0 {
		t.Fatal("expired boundary event contributed to a threshold")
	}
	latest := commitFailures(t, s, p, &cursor, 11, 20, 16, at.Add(time.Minute+time.Nanosecond), "actor@example.invalid")
	if err := s.commit(p.ID, &cursor, Page{}, append(batch, latest...)); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 || cursor.Processed != 30 || cursor.ThresholdEvaluated != 30 {
		t.Fatalf("replay or adjacent matches inflated bursts: %+v %+v", cursor, state.Findings)
	}
	commitFailures(t, s, p, &cursor, 100, 10, 16, at.Add(3*time.Minute), "actor@example.invalid")
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Occurrences != 2 {
		t.Fatal("a separate later burst was not counted")
	}
}

func TestWindowRollbackIncludesCountersFindingsAndReplayMarkers(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Minute)
	commitFailures(t, s, p, &cursor, 0, 9, 16, at, "actor@example.invalid")
	prior := cursor
	event := failureEvent(t, cursor.Run, 9, at.Add(time.Second), 16, "actor@example.invalid", "192.0.2.45", "storage.googleapis.com")
	batch := analyzedSecurity(s, p, cursor.Run, event)
	invalid := *batch[0].Security
	invalid.ActorKey = "must-never-be-persisted@example.invalid"
	batch = append(batch, analyzedEvent{Key: "invalid-schema", Security: &invalid})
	if err := s.commit(p.ID, &cursor, Page{Next: "uncommitted-token"}, batch); err == nil {
		t.Fatal("invalid shared-event schema was accepted")
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 0 || cursor.Processed != prior.Processed || state.Projects[0].Run.ThresholdEvaluated != 9 {
		t.Fatal("a failed page partially advanced detector state")
	}
	if err := s.commit(p.ID, &cursor, Page{}, batch[:1]); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 || cursor.ThresholdEvaluated != 10 {
		t.Fatal("rolled-back counter or seen marker changed the retry result")
	}
}

func TestWindowRecoveryKeepsEncryptedCountersAndNeverRetainsRawLogFields(t *testing.T) {
	dir := t.TempDir()
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	aead := testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Minute)
	actor := rand.Text() + "@private.example.invalid"
	commitFailures(t, s, p, &cursor, 0, 9, 16, at, actor)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil {
		t.Fatal("committed window could not resume", err)
	}
	commitFailures(t, s, p, &cursor, 9, 1, 16, at.Add(time.Second), actor)
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || cursor.ThresholdEvaluated != 10 {
		t.Fatal("interruption lost or double counted the threshold state")
	}
	canaries := []string{actor, "192.0.2.45", "storage.googleapis.com", "private-method-canary", "private-resource-canary", "private-instance-canary", "raw-request-canary"}
	var inspect func(*bolt.Bucket) error
	inspect = func(bucket *bolt.Bucket) error {
		return bucket.ForEach(func(key, value []byte) error {
			if value == nil {
				return inspect(bucket.Bucket(key))
			}
			var decoded any
			if err := s.get(bucket, string(key), &decoded); err != nil {
				return err
			}
			plain, _ := json.Marshal(decoded)
			for _, canary := range canaries {
				if bytes.Contains(plain, []byte(canary)) {
					t.Fatal("raw log fields were retained inside an encrypted record")
				}
			}
			return nil
		})
	}
	if err := s.db.View(func(tx *bolt.Tx) error { return inspect(tx.Bucket([]byte("infrastructure-v1"))) }); err != nil {
		t.Fatal(err)
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range canaries {
		if bytes.Contains(disk, []byte(canary)) {
			t.Fatal("detector state was not encrypted on disk")
		}
	}
}

func TestWindowStateLimitIsBoundedAndExpiredGroupsAreReclaimed(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Minute)
	var events []Event
	for n := 0; n < maxWindowGroups; n++ {
		events = append(events, failureEvent(t, cursor.Run, n, at, 16, fmt.Sprintf("actor-%d@example.invalid", n), "192.0.2.45", "storage.googleapis.com"))
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil {
		t.Fatal(err)
	}
	event := failureEvent(t, cursor.Run, maxWindowGroups, at, 16, "new-actor@example.invalid", "192.0.2.45", "storage.googleapis.com")
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, event)); !errors.Is(err, errWindowLimit) {
		t.Fatal("unbounded entity state was allowed", err)
	}
	event.Timestamp = at.Add(2 * time.Minute)
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, event)); err != nil {
		t.Fatal("expired group buckets were not reclaimed", err)
	}
}

func TestWindowMissingIdentityLateEventsAndDuplicateFactsAreExplicit(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Minute)
	event := failureEvent(t, cursor.Run, 0, at.Add(time.Minute), 16, "", "not-an-ip", "storage.googleapis.com")
	batch := analyzedSecurity(s, p, cursor.Run, event)
	event.InsertID, event.Timestamp = "late", at
	event.Audit = json.RawMessage(strings.ReplaceAll(string(event.Audit), "not-an-ip", "192.0.2.45"))
	batch = append(batch, analyzedSecurity(s, p, cursor.Run, event)...)
	if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
		t.Fatal(err)
	}
	if cursor.ThresholdSkipped != 2 || cursor.ThresholdEvaluated != 0 {
		t.Fatal("insufficient grouping metadata or expired events were counted as covered")
	}
	invalid := *batch[0].Security
	invalid.Facts = append(invalid.Facts, invalid.Facts[0])
	if invalid.valid("gcp") {
		t.Fatal("duplicate event facts could inflate counters")
	}
	// Redacted principals can still be grouped by a valid caller IP/service.
	commitFailures(t, s, p, &cursor, 100, 10, 16, at.Add(time.Minute+time.Second), "")
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || cursor.ThresholdEvaluated != 10 {
		t.Fatal("source-only grouping failed when the principal was unavailable")
	}
}

func TestPriorityComponentsAreStableAndUnratedIsNotSafe(t *testing.T) {
	for _, tc := range []struct {
		rule, severity, verification string
		score                        int
		rated                        bool
	}{
		{"firewall", "HIGH", "confirmed", 95, true},
		{"public_iam", "CRITICAL", "confirmed", 100, true},
		{"firewall", "HIGH", "not_present", 35, true},
		{"firewall", "HIGH", "unknown", 85, true},
		{"deployment_vulnerability", "UNKNOWN", "", 0, false},
		{"deployment_vulnerability", "HIGH", "", 80, true},
	} {
		finding := Finding{Rule: tc.rule, Severity: tc.severity, Verification: &Verification{Status: tc.verification}}
		for n := 0; n < 3; n++ {
			refreshPriority(&finding)
			if finding.Score != tc.score || finding.Priority.Rated != tc.rated {
				t.Fatalf("nontransparent or compounding score: %+v", finding)
			}
			total := 0
			for _, component := range finding.Priority.Components {
				total += component.Points
			}
			if total != finding.Score {
				t.Fatal("priority components do not add up to the displayed score")
			}
		}
	}
}

func TestWindowRulesRunThroughPagedIngestion(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	reader := readerFunc(func(_ context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
		start, count, next := 0, 9, "last-page"
		if token != "" {
			start, count, next = 9, 1, ""
		}
		var entries []Event
		for n := start; n < start+count; n++ {
			entries = append(entries, failureEvent(t, run, n, run.From.Add(time.Minute+time.Duration(n)*time.Second), 16, "actor@example.invalid", "192.0.2.45", "storage.googleapis.com"))
		}
		return Page{Entries: entries, Next: next, Bytes: 100}, nil
	})
	engine := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	t.Cleanup(func() { _ = engine.Close() })
	if err := engine.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}
	state := waitRun(t, s, p.ID)
	if state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.ThresholdEvaluated != 10 || len(state.Findings) != 1 {
		t.Fatalf("paged engine missed the rule: %+v", state)
	}
	if state.Findings[0].Priority.Version != priorityVersion || state.Findings[0].Score != 70 {
		t.Fatal("threshold priority was not exposed through the snapshot")
	}
}

func TestLegacyDetectionMigrationPreservesRecoveryAndFindings(t *testing.T) {
	dir := t.TempDir()
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	aead := testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	legacy := Finding{ID: "legacy", Rule: "firewall", Severity: "HIGH", Score: 85, Occurrences: 1, Verification: &Verification{Status: "confirmed"}}
	if err := s.commit(p.ID, &cursor, Page{Next: "saved-page"}, []analyzedEvent{{Key: "old-event", Findings: []Finding{legacy}}}); err != nil {
		t.Fatal(err)
	}
	// Reproduce an older file: no priority metadata, original rule version, and
	// a durable running checkpoint. The upgrade must not rewrite or lose it.
	err = s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint.Rules = "gcp-1"
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		if err := s.put(bucket.Bucket([]byte("findings")), s.fingerprint("finding", p.ID, legacy.ID), findingRecord{Finding: legacy}); err != nil {
			return err
		}
		return s.put(root, "metadata", metadata{Schema: 6, Revision: 2})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Findings[0].Score != 95 || state.Findings[0].Priority == nil || !state.Projects[0].NeedsAssessment {
		t.Fatal("migration lost findings or failed to annotate their priority", err)
	}
	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.Rules != "gcp-1" || resumed.PageToken != "saved-page" || resumed.Processed != 1 {
		t.Fatal("migration invalidated the existing recovery checkpoint", err)
	}
	commitFailures(t, s, p, &resumed, 0, 20, 16, resumed.From.Add(time.Minute), "actor@example.invalid")
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || resumed.ThresholdEvaluated != 0 {
		t.Fatal("a resumed legacy run silently changed its detector semantics")
	}
	resumed.Status = "complete"
	if err := s.finish(p.ID, resumed); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil || fresh.Rules != RulesVersion {
		t.Fatal("a fresh assessment did not use the new rules", err)
	}
}
