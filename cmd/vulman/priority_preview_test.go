package main

import (
	"reflect"
	"testing"

	"vulman/internal/engine"
	"vulman/internal/model"
)

func TestPreviewPriorityBridgeUsesOnlySavedDataAndNeverChangesDefaultScores(t *testing.T) {
	db := newTestStore(t)
	e, err := engine.New(db)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := &Desktop{store: db, engine: e}
	defer func() {
		if d.infra != nil {
			_ = d.infra.Close()
		}
	}()
	if err := db.Update(func(state *model.State) error {
		state.Projects = []model.Project{{ID: "p", Criticality: "critical", Environment: "production", Findings: []model.Finding{{ID: "CVE-2026-0001", AssetID: "a", Match: "package", Severity: "HIGH", Score: 7.5}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	report, err := d.PreviewPriority("software", "p", "CVE-2026-0001", "a")
	if err != nil || !report.Preview || report.Policy != "priority-3" || *report.Results[0].Lower != 50 || *report.Results[0].Upper != 90 {
		t.Fatal("local bridge preview failed", err)
	}
	for _, args := range [][4]string{{"software", "another-project", "CVE-2026-0001", "a"}, {"software", "p", "CVE-2026-0001", "another-asset"}, {"anomaly", "p", "CVE-2026-0001", "a"}} {
		if _, err := d.PreviewPriority(args[0], args[1], args[2], args[3]); err == nil {
			t.Fatal("invalid scope or unsupported profile was accepted")
		}
	}
	after, err := db.Read()
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("preview changed published scores or default order", err)
	}
	stats, err := e.EPSS.Stats()
	if err != nil || stats.Running || stats.Initialized {
		t.Fatal("preview started an EPSS download", err)
	}
}
