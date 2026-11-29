package infrastructure

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestTimeBudgetPreservesEncryptedWindowsAndResumesSameAssessment(t *testing.T) {
	s := testStore(t)
	input := testProject()
	settings := effectiveWindowRules(nil)
	settings.PortScan.Enabled = false
	input.WindowRules = &settings
	p, err := s.Save("", input)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	at := cursor.From.Add(time.Minute)
	commitFailures(t, s, p, &cursor, 0, 9, 16, at, "timeout@example.invalid")
	group := s.fingerprint("time-budget-traffic")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		state := trafficState{Version: 4, Group: group, At: at, History: []trafficBaseline{{Epoch: 1, Bytes: 100}}}
		if !state.valid() {
			t.Fatal("invalid traffic fixture")
		}
		return s.put(bucket.Bucket([]byte("traffic")), group, state)
	}); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	engine := New(s, func(context.Context, Project) (Reader, error) {
		return readerFunc(func(ctx context.Context, _ Project, _ Run, token string, size int, _ int64) (Page, error) {
			if token != "next-page" || size != 250 {
				t.Error("pagination scope changed")
			}
			<-ctx.Done()
			return Page{}, ctx.Err()
		}), nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	engine.analyze(ctx, p, cursor)
	snapshot, err := s.Snapshot("", p.ID)
	if err != nil || snapshot.Projects[0].Run.Status != "interrupted" || snapshot.Projects[0].Run.Reason != "time_limit" || snapshot.Projects[0].Run.Processed != 9 {
		t.Fatal("timeout lost resumable progress", err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range before {
		if key == s.fingerprint("project", p.ID) {
			continue
		}
		if !bytes.Equal(value, after[key]) {
			t.Fatal("time budget finalized or deleted encrypted window state")
		}
	}
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, resumed, err := s.begin(p.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ID != cursor.ID || resumed.From != cursor.From || resumed.To != cursor.To || resumed.PageToken != cursor.PageToken || resumed.LogPageSize != 250 || resumed.Processed != 9 || resumed.Bytes != cursor.Bytes {
		t.Fatal("resume restarted the window or reset cumulative budgets")
	}
	engine = New(s, func(context.Context, Project) (Reader, error) {
		return readerFunc(func(_ context.Context, _ Project, run Run, token string, size int, _ int64) (Page, error) {
			if token != "next-page" || size != 250 {
				t.Error("resume changed query parameters")
			}
			event := failureEvent(t, run, 100, at.Add(5*time.Second), 16, "timeout@example.invalid", "192.0.2.45", "storage.googleapis.com")
			return Page{Entries: []Event{event}, Bytes: 50}, nil
		}), nil
	})
	engine.analyze(context.Background(), p, resumed)
	snapshot, err = s.Snapshot("", p.ID)
	if err != nil || snapshot.Projects[0].Run.Processed != 10 {
		t.Fatal("resumed assessment lost events", err)
	}
	found := false
	for _, finding := range snapshot.Findings {
		if finding.Rule == "authentication_failures" {
			found = true
			if finding.Threshold.Count != 10 {
				t.Fatal("threshold state counted twice")
			}
		}
	}
	if !found {
		t.Fatal("threshold evidence was lost across the time limit")
	}
}

func TestLogPageSizeIsFrozenAcrossLegacyResumeAndRejectsMutation(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil || cursor.LogPageSize != 250 {
		t.Fatal("new assessments did not adopt larger pages", err)
	}
	changed := cursor
	changed.LogPageSize = 50
	before := encryptedProjectRecords(t, s, p.ID)
	if err := s.commit(p.ID, &changed, Page{Next: "next"}, nil); err == nil {
		t.Fatal("changed page size accepted with existing tokens")
	}
	if !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("page-size conflict partially committed")
	}
	cursor.LogPageSize = 0
	cursor.PageToken = "legacy-token"
	cursor.TokenAt = time.Now().UTC()
	cursor.Status = "interrupted"
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint = &cursor
		return s.put(bucket, s.fingerprint("project", p.ID), record)
	}); err != nil {
		t.Fatal(err)
	}
	_, resumed, err := s.begin(p.ID, true)
	if err != nil || logPageSize(resumed.Run) != 50 || resumed.PageToken != "legacy-token" {
		t.Fatal("legacy continuation parameters changed", err)
	}
	resumed.Status, resumed.Reason = "partial", "time_limit"
	if err := s.finish(p.ID, resumed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.begin(p.ID, true); err == nil {
		t.Fatal("old finalized partial data was resumed unsafely")
	}
}
