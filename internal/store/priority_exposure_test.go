package store

import (
	"bytes"
	bolt "go.etcd.io/bbolt"
	"math"
	"reflect"
	"testing"
	"time"

	"vulman/internal/epssdb"
	"vulman/internal/model"
	"vulman/internal/prioritypreview"
)

func TestSoftwareExposureLinksAreEncryptedScopedAtomicAndRecoverable(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	err = s.Update(func(state *model.State) error {
		state.Projects = []model.Project{{ID: "p", Assets: []model.Asset{{ID: "asset"}}, Criticality: "critical", Environment: "production", Findings: []model.Finding{{ID: "CVE-2026-0001", Aliases: []string{"CVE-2026-0002"}, AssetID: "asset", Severity: "HIGH", Match: "package", Score: 7.5}}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before, version, err := s.ReadSnapshot("")
	if err != nil {
		t.Fatal(err)
	}
	view := epssdb.View{}
	lookup := func([]string) (epssdb.View, error) { return view, nil }
	base, err := s.PreviewSoftwarePriority("p", "CVE-2026-0001", "asset", lookup)
	if err != nil {
		t.Fatal(err)
	}
	available := true
	resolve := func(link prioritypreview.Link) (*prioritypreview.Exposure, error) {
		if !available {
			return nil, nil
		}
		return &prioritypreview.Exposure{EvidenceKey: "PRIVATE_EXPOSURE_KEY_CANARY", Level: "connection", CheckedAt: time.Now().UTC().Truncate(time.Hour), ProjectName: "PRIVATE_EXPOSURE_PROJECT_CANARY"}, nil
	}
	link := prioritypreview.Link{CVE: "CVE-2026-0001", Project: "infra", Finding: "exposure", Scope: "scope"}
	options := prioritypreview.ExposureOptions{Change: &link, Confirmed: true, Binding: base.TargetBinding, Resolve: resolve}
	saved := workspaceCiphertexts(t, s)
	for _, bad := range []prioritypreview.ExposureOptions{{Change: &link, Binding: base.TargetBinding, Resolve: resolve}, {Change: &link, Confirmed: true, Binding: "stale-target", Resolve: resolve}} {
		if _, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, bad); err == nil {
			t.Fatal("unconfirmed or changed target accepted")
		}
		if !reflect.DeepEqual(saved, workspaceCiphertexts(t, s)) {
			t.Fatal("failed link changed encrypted records")
		}
	}
	// Force policy failure after the link write; both writes must roll back.
	view.Records = []epssdb.Prediction{{Row: epssdb.Row{CVE: link.CVE, Probability: math.NaN()}}}
	if _, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, options); err == nil {
		t.Fatal("failed preview committed link")
	}
	if !reflect.DeepEqual(saved, workspaceCiphertexts(t, s)) {
		t.Fatal("link and preview did not roll back together")
	}
	view.Records = nil
	report, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, options)
	if err != nil || len(report.ExposureLinks) != 1 || report.ExposureLinks[0].Status != "linked" {
		t.Fatal("link missing", err)
	}
	if !report.Results[0].Components[2].Known || report.Results[0].Components[2].Lower != 10 || report.Results[1].Components[2].Known {
		t.Fatal("exposure was mixed across CVEs")
	}
	saved = workspaceCiphertexts(t, s)
	replay, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, options)
	if err != nil || !reflect.DeepEqual(report, replay) || !reflect.DeepEqual(saved, workspaceCiphertexts(t, s)) {
		t.Fatal("repeated confirmation rewrote evidence", err)
	}
	// Derived cache eviction must never silently remove a user association.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte("state")).Bucket([]byte(recordsBucket)).Bucket([]byte("projects")).Bucket(s.projectKey("p"))
		return bucket.DeleteBucket([]byte(prioritypreview.Bucket))
	}); err != nil {
		t.Fatal(err)
	}
	refilled, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, prioritypreview.ExposureOptions{Resolve: resolve})
	if err != nil || len(refilled.ExposureLinks) != 1 || !refilled.Results[0].Components[2].Known {
		t.Fatal("cache eviction removed the association", err)
	}
	available = false
	unknown, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, prioritypreview.ExposureOptions{Resolve: resolve})
	if err != nil || unknown.Results[0].Components[2].Known || unknown.ExposureLinks[0].Status != "unavailable" || unknown.Previous == nil {
		t.Fatal("missing evidence was treated as verified", err)
	}
	raw, err := s.root.ReadFile(databaseFile)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE_EXPOSURE")) {
		t.Fatal("exposure metadata was not encrypted", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, prioritypreview.ExposureOptions{Resolve: resolve})
	if err != nil || !reflect.DeepEqual(unknown, restored) {
		t.Fatal("link failed to recover on restart", err)
	}
	unchanged, current, err := s.ReadSnapshot(version)
	if err != nil || unchanged != nil || current != version {
		t.Fatal("links changed default polling revisions", err)
	}
	after, err := s.Read()
	if err != nil || !reflect.DeepEqual(*before, after) {
		t.Fatal("links changed scores/findings", err)
	}
	if err := s.Update(func(state *model.State) error { state.Projects[0].Findings[0].Version = "new-version"; return nil }); err != nil {
		t.Fatal(err)
	}
	available = true
	changed, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, prioritypreview.ExposureOptions{Resolve: resolve})
	if err != nil || changed.ExposureLinks[0].Status != "changed" || changed.Results[0].Components[2].Known {
		t.Fatal("changed target inherited old service link", err)
	}
	removed, err := s.PreviewSoftwarePriority("p", link.CVE, "asset", lookup, prioritypreview.ExposureOptions{Change: &prioritypreview.Link{CVE: link.CVE}})
	if err != nil || len(removed.ExposureLinks) != 0 {
		t.Fatal("stale link could not be removed", err)
	}
}
