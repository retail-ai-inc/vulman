package store

import (
	"bytes"
	"math"
	"reflect"
	"testing"
	"time"

	"vulman/internal/cvss"
	"vulman/internal/epssdb"
	"vulman/internal/model"
)

func TestPriorityPreviewEncryptedAtomicReplayAndRestartLeavePublishedDataUntouched(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	score := 7.5
	if err := s.Update(func(state *model.State) error {
		state.Projects = []model.Project{{ID: "project", Revision: 1, Criticality: "critical", Environment: "production", DataCheckedAt: time.Now(),
			Findings: []model.Finding{{ID: "CVE-2026-0001", AssetID: "a", Match: "package", Severity: "HIGH", Score: 7.5, Sources: []string{"preview-encryption-canary"}, CVSS: []cvss.Assessment{{Provider: "NVD", Score: &score, ScoreType: "base"}}}},
			Runs:     []model.Run{{ID: "keep-run", Status: "interrupted"}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, version, err := s.ReadSnapshot("")
	if err != nil {
		t.Fatal(err)
	}
	ciphertexts := workspaceCiphertexts(t, s)
	view := epssdb.View{Initialized: true, Version: "snapshot", Records: []epssdb.Prediction{{Row: epssdb.Row{CVE: "CVE-2026-0001", Probability: 0, Percentile: 0}, ScoreDate: time.Now().UTC().Format("2006-01-02"), Model: "epss-model-canary", Source: "FIRST EPSS"}}}
	lookup := func(ids []string) (epssdb.View, error) {
		if len(ids) != 1 || ids[0] != "CVE-2026-0001" {
			t.Fatal("preview requested unrelated CVEs")
		}
		return view, nil
	}
	first, err := s.PreviewSoftwarePriority("project", "CVE-2026-0001", "a", lookup)
	if err != nil || *first.Results[0].Lower != 50 || *first.Results[0].Upper != 65 || !first.Revalidation {
		t.Fatal("zero EPSS or unknown finding timestamp was mishandled", err)
	}
	after := workspaceCiphertexts(t, s)
	for key, value := range ciphertexts {
		if !bytes.Equal(value, after[key]) {
			t.Fatal("preview rewrote published data, workflow state or revisions")
		}
	}
	replayed, err := s.PreviewSoftwarePriority("project", "CVE-2026-0001", "a", lookup)
	if err != nil || !reflect.DeepEqual(first, replayed) || !reflect.DeepEqual(after, workspaceCiphertexts(t, s)) {
		t.Fatal("preview replay changed timestamps, points or ciphertext", err)
	}
	unchanged, currentVersion, err := s.ReadSnapshot(version)
	if err != nil || unchanged != nil || currentVersion != version {
		t.Fatal("preview changed polling revisions", err)
	}
	view.Records[0].Probability = math.NaN()
	if _, err := s.PreviewSoftwarePriority("project", "CVE-2026-0001", "a", lookup); err == nil {
		t.Fatal("invalid EPSS snapshot committed")
	}
	if !reflect.DeepEqual(after, workspaceCiphertexts(t, s)) {
		t.Fatal("failed calculation changed the last complete preview")
	}
	view.Records[0].Probability = .12
	fresh, err := s.PreviewSoftwarePriority("project", "CVE-2026-0001", "a", lookup)
	if err != nil || *fresh.Results[0].Lower != 70 || fresh.Previous == nil || *fresh.Previous.Lower != 50 {
		t.Fatal("new inputs lost the earlier summary", err)
	}
	raw, err := s.root.ReadFile(databaseFile)
	if err != nil || bytes.Contains(raw, []byte("epss-model-canary")) || bytes.Contains(raw, []byte("preview-encryption-canary")) || bytes.Contains(raw, []byte(`"priority-3"`)) {
		t.Fatal("preview inputs were not encrypted", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := s.PreviewSoftwarePriority("project", "CVE-2026-0001", "a", lookup)
	if err != nil || !reflect.DeepEqual(fresh, restored) {
		t.Fatal("completed preview did not survive restart", err)
	}
	state, err := s.Read()
	if err != nil || !reflect.DeepEqual(*before, state) {
		t.Fatal("preview changed published CVSS, findings or recovery state", err)
	}
}
