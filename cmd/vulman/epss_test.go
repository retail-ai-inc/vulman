package main

import (
	"reflect"
	"testing"

	"vulman/internal/engine"
	"vulman/internal/model"
)

func TestEPSSLocalLookupAndStopLeaveFindingsAndPriorityUnchanged(t *testing.T) {
	db := newTestStore(t)
	e, err := engine.New(db)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := &Desktop{store: db, engine: e}
	if err := db.Update(func(st *model.State) error {
		st.Projects = []model.Project{{ID: "software", Name: "Example", Findings: []model.Finding{{ID: "CVE-2026-10000", AssetID: "a", Severity: "HIGH", Score: 7.5}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	view, err := d.EPSSForCVEs([]string{"CVE-2026-10000"})
	if err != nil || view.Initialized || len(view.Records) != 0 {
		t.Fatal("missing EPSS became a zero prediction", err)
	}
	if err := d.StopEPSSDatabaseUpdate(); err != nil {
		t.Fatal(err)
	}
	after, err := db.Read()
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("EPSS lookup rewrote findings or priority", err)
	}
	// No initial auto-download: even a due daily schedule leaves a new catalogue idle.
	stats, err := e.EPSS.Stats()
	if err != nil || stats.Running || stats.Initialized {
		t.Fatal("EPSS initialization made network requests", err)
	}
}
