package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"vulman/internal/infrastructure"
	"vulman/internal/store"
)

func TestInfrastructureRegistrationDoesNotRewriteSoftwareWorkspace(t *testing.T) {
	db := newTestStore(t)
	d := &Desktop{store: db}
	t.Cleanup(func() {
		if d.infra != nil {
			if err := d.infra.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	before, err := d.State()
	if err != nil {
		t.Fatal(err)
	}

	p, err := d.SaveInfrastructureProject("", infrastructure.Project{Name: "GCP production", Provider: "gcp", CloudProject: "example-project", Sources: []string{"audit"}, LookbackDays: 7, MaxEvents: 1000, MaxMiB: 8, MaxMinutes: 2})
	if err != nil {
		t.Fatal(err)
	}

	after, err := d.StateSince(before.Version)
	if err != nil || after.Version != before.Version || after.Delta != nil {
		t.Fatalf("infrastructure rewrote software records: %+v %v", after, err)
	}

	state, err := d.InfrastructureState("", p.ID)
	if err != nil || len(state.Projects) != 1 || state.Projects[0].Run != nil {
		t.Fatalf("registration started an assessment: %+v %v", state, err)
	}

	if unchanged, err := d.InfrastructureState(state.Version, p.ID); err != nil || unchanged.Projects != nil {
		t.Fatalf("idle infrastructure polling reloaded records: %+v %v", unchanged, err)
	}

	if err := d.DeleteInfrastructureProject(p.ID, p.Name); err != nil {
		t.Fatal(err)
	}

	if software, err := db.Read(); err != nil || len(software.Projects) != 0 {
		t.Fatalf("delete touched software projects: %+v %v", software, err)
	}
}

type blockingInfrastructureReader struct{ started chan struct{} }

func (r blockingInfrastructureReader) Read(ctx context.Context, _ infrastructure.Project, _ infrastructure.Run, _ string, _ int, _ int64) (infrastructure.Page, error) {
	close(r.started)
	<-ctx.Done()
	return infrastructure.Page{}, ctx.Err()
}

func TestSwitchingWorkspacesStopsInfrastructureAndFencesItsCursor(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	seedWorkspace(t, first, "First software project")
	seedWorkspace(t, second, "Second software project")
	db, software, err := openWorkspace(first, true)
	if err != nil {
		t.Fatal(err)
	}
	infra, err := db.OpenInfrastructureDatabase()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	eng := infrastructure.New(infra, func(context.Context, infrastructure.Project) (infrastructure.Reader, error) {
		return blockingInfrastructureReader{started}, nil
	})
	d := &Desktop{store: db, engine: software, infraStore: infra, infra: eng, defaultDirectory: first}
	t.Cleanup(func() {
		if err := d.close(); err != nil {
			t.Error(err)
		}
	})
	p, err := d.SaveInfrastructureProject("", infrastructure.Project{Name: "First cloud project", Provider: "gcp", CloudProject: "example-project", Sources: []string{"audit"}, LookbackDays: 3, MaxEvents: 1000, MaxMiB: 8, MaxMinutes: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AnalyzeInfrastructureProject(p.ID, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("infrastructure reader did not start")
	}
	before, err := d.InfrastructureState("", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ChangeDataDirectory(second); err != nil {
		t.Fatal(err)
	}
	after, err := d.InfrastructureState(before.Version, "")
	if err != nil || after.Projects == nil || len(after.Projects) != 0 || after.Version == before.Version {
		t.Fatalf("workspace cursor leaked old infrastructure: %+v %v", after, err)
	}
	old, err := store.OpenExisting(first)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()
	oldInfra, err := old.OpenInfrastructureDatabase()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = oldInfra.Close() }()
	state, err := oldInfra.Snapshot("", p.ID)
	if err != nil || state.Projects[0].Run.Status != "interrupted" {
		t.Fatalf("workspace switch lost recovery: %+v %v", state, err)
	}
}
