package engine

import (
	"testing"

	"vulman/internal/cvss"
	"vulman/internal/model"
)

func TestCVSSRetentionRequiresSameComponentVersionAndRepositoryEvidence(t *testing.T) {
	score := 9.8
	old := model.Finding{ID: "CVE-2026-0001", AssetID: "a", Component: "demo", Version: "1.0", ScanRepository: "github.com/example/demo", ScanPath: "web", Severity: "CRITICAL", Score: 9.8, CVSS: []cvss.Assessment{{Provider: "NVD", Source: "reported-source", Score: &score, Version: "3.1"}}}
	same := old
	same.CVSS = nil
	same.Severity = "HIGH"
	same.Score = 7.5
	current := []model.Finding{same}
	retainCVSSProvenance(current, []model.Finding{old})
	if len(current[0].CVSS) != 1 || current[0].Severity != "HIGH" || current[0].Score != 7.5 {
		t.Fatal("dated provenance lost or changed refreshed severity")
	}
	for _, change := range []func(*model.Finding){func(f *model.Finding) { f.Version = "2.0" }, func(f *model.Finding) { f.Component = "different" }, func(f *model.Finding) { f.ScanRepository = "github.com/other/repo" }, func(f *model.Finding) { f.ScanPath = "api" }, func(f *model.Finding) { f.GeneratedLockfile = true }} {
		changed := same
		change(&changed)
		current = []model.Finding{changed}
		retainCVSSProvenance(current, []model.Finding{old})
		if len(current[0].CVSS) != 0 {
			t.Fatal("provenance crossed component or repository evidence")
		}
	}
}
