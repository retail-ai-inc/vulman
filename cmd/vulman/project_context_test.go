package main

import (
	"bytes"
	"os"
	"reflect"
	"testing"

	"vulman/internal/model"
	"vulman/internal/store"
)

func TestProjectContextEncryptedSaveClearAndRestartPreserveFindings(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	d := &Desktop{store: db}
	criticality, environment := "high", "context-encryption-canary"
	p, err := d.CreateProject(ProjectInput{Name: "Example", Schedule: "off", Criticality: &criticality, Environment: &environment})
	if err != nil || p.Criticality != criticality || p.Environment != environment {
		t.Fatal("context was not created", err)
	}
	if err := db.Update(func(state *model.State) error {
		state.Projects[0].Findings = []model.Finding{{ID: "CVE-2026-0001", Severity: "HIGH", Score: 7.5}}
		state.Projects[0].Runs = []model.Run{{ID: "saved-run", Status: "interrupted"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	input := ProjectInput{Name: p.Name, Schedule: "off", Revision: p.Revision}
	p, err = d.UpdateProject(p.ID, input)
	if err != nil || p.Environment != environment || p.Criticality != criticality {
		t.Fatal("omitted context was cleared by an unrelated edit", err)
	}
	before, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	bad := "invalid"
	input.Revision, input.Criticality = p.Revision, &bad
	if _, err := d.UpdateProject(p.ID, input); err == nil {
		t.Fatal("invalid context committed")
	}
	after, err := db.Read()
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("failed context save partially changed workspace", err)
	}
	raw, err := os.ReadFile(db.Paths().Database)
	if err != nil || bytes.Contains(raw, []byte(environment)) || bytes.Contains(raw, []byte(`"criticality"`)) {
		t.Fatal("context was not encrypted", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d.store = db
	restored, err := db.Read()
	if err != nil || restored.Projects[0].Environment != environment || !reflect.DeepEqual(restored.Projects[0].Findings, before.Projects[0].Findings) || !reflect.DeepEqual(restored.Projects[0].Runs, before.Projects[0].Runs) {
		t.Fatal("reopening changed context, scores or recovery state", err)
	}
	clear := ""
	input.Criticality, input.Environment = &clear, &clear
	p, err = d.UpdateProject(p.ID, input)
	if err != nil || p.Criticality != "" || p.Environment != "" {
		t.Fatal("explicit context clearing failed", err)
	}
}
