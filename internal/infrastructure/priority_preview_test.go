package infrastructure

import (
	"bytes"
	"math"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/epssdb"
	"vulman/internal/prioritypreview"
)

func TestDeploymentPriorityPreviewDoesNotChangeFindingsOrRecovery(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.Criticality, p.Environment = "critical", "production"
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	cursor := seedDeployment(t, s, p)
	work, _, err := s.nextArtifact(p.ID, cursor)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitArtifact(p.ID, &cursor, work, artifactPage{Next: "next-metadata-page", Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}, true); err != nil {
		t.Fatal(err)
	}
	before, err := s.Snapshot("", p.ID)
	if err != nil || len(before.Findings) != 1 {
		t.Fatal(err)
	}
	view := epssdb.View{Initialized: true, Version: "daily", Records: []epssdb.Prediction{{Row: epssdb.Row{CVE: "CVE-2026-12345", Probability: .12}, ScoreDate: time.Now().UTC().Format("2006-01-02"), Model: "private-preview-model-canary"}}}
	lookup := func([]string) (epssdb.View, error) { return view, nil }
	previous := encryptedProjectRecords(t, s, p.ID)
	report, err := s.PreviewDeploymentPriority(p.ID, before.Findings[0].ID, lookup)
	if err != nil || *report.Results[0].Lower != 70 || *report.Results[0].Upper != 85 {
		t.Fatal("image preview failed", err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range previous {
		if !bytes.Equal(value, after[key]) {
			t.Fatal("preview changed existing encrypted findings or checkpoint")
		}
	}
	delta, err := s.Snapshot(before.Version, p.ID)
	if err != nil || delta.Version != before.Version || delta.Findings != nil || delta.Projects != nil {
		t.Fatal("preview changed default snapshot or ordering", err)
	}
	view.Records[0].Probability = math.NaN()
	if _, err := s.PreviewDeploymentPriority(p.ID, before.Findings[0].ID, lookup); err == nil {
		t.Fatal("invalid preview committed")
	}
	if !reflect.DeepEqual(after, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed preview partially changed the cache")
	}
	view.Records[0].Probability = .12
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	restored, err := reopened.PreviewDeploymentPriority(p.ID, before.Findings[0].ID, lookup)
	if err != nil || !reflect.DeepEqual(report, restored) {
		t.Fatal("preview was lost on restart", err)
	}
	state, err := reopened.Snapshot("", p.ID)
	if err != nil || !reflect.DeepEqual(before.Findings, state.Findings) {
		t.Fatal("preview changed published scores or priority-2", err)
	}
	_, resumed, err := reopened.begin(p.ID, true)
	if err != nil || resumed.ID != cursor.ID {
		t.Fatal("preview broke interruption recovery", err)
	}
	work, _, err = reopened.nextArtifact(p.ID, resumed)
	if err != nil || work.Record.PageToken != "next-metadata-page" {
		t.Fatal("preview changed the saved artifact cursor", err)
	}
	raw, err := reopened.root.ReadFile(Filename)
	if err != nil || bytes.Contains(raw, []byte("private-preview-model-canary")) || bytes.Contains(raw, []byte(`"priority-3"`)) {
		t.Fatal("preview data was not encrypted", err)
	}
	resumed.Status = "complete"
	if err := reopened.finish(p.ID, resumed); err != nil {
		t.Fatal(err)
	}
	p.CloudProject = "another-project"
	if _, err := reopened.Save(p.ID, p); err != nil {
		t.Fatal(err)
	}
	if err := reopened.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := reopened.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		if bucket.Bucket([]byte(prioritypreview.Bucket)) != nil {
			t.Fatal("scope change retained the old project's preview")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
