package store

import (
	"bytes"
	"errors"
	"math"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/cvss"
	"vulman/internal/model"
)

func TestCVSSProvenancePreservesLegacyEncryptionAndAtomicWorkspaceWrites(t *testing.T) {
	dir := t.TempDir()
	legacy := model.Defaults()
	legacy.Projects = []model.Project{{ID: "p", Name: "Existing workspace", Findings: []model.Finding{{ID: "CVE-2026-0001", AssetID: "a", Score: 9.8, Severity: "CRITICAL", Sources: []string{"NVD", "CVE"}}}, Runs: []model.Run{{ID: "paused", Status: "paused"}}}}
	key, _ := seedLegacyRecords(t, dir, legacy)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	read, err := s.Read()
	if err != nil || read.Projects[0].Findings[0].Score != 9.8 || len(read.Projects[0].Findings[0].CVSS) != 0 || read.Projects[0].Runs[0].Status != "paused" {
		t.Fatal("legacy values or workflow changed", err)
	}
	afterKey, err := s.root.ReadFile(keyFile)
	if err != nil || !bytes.Equal(key, afterKey) {
		t.Fatal("workspace encryption key changed", err)
	}
	before := workspaceCiphertexts(t, s)
	if _, err := s.Read(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, workspaceCiphertexts(t, s)) {
		t.Fatal("reading legacy findings rewrote ciphertexts")
	}
	score := 7.5
	assessment := cvss.Assessment{Provider: "NVD", Source: "provenance-source-canary", Advisory: "CVE-2026-0001", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", Score: &score, ScoreType: "base"}
	if err := s.Update(func(state *model.State) error {
		state.Projects[0].Findings[0].CVSS = cvss.Merge([]cvss.Assessment{assessment})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	committed := workspaceCiphertexts(t, s)
	invalid := math.NaN()
	if err := s.Update(func(state *model.State) error {
		state.Projects[0].Name = "should roll back"
		state.Projects[0].Findings[0].CVSS[0].Score = &invalid
		return nil
	}); err == nil {
		t.Fatal("invalid metadata unexpectedly committed")
	}
	if !reflect.DeepEqual(committed, workspaceCiphertexts(t, s)) {
		t.Fatal("CVSS encoding failure partially committed workspace changes")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	read, err = s.Read()
	if err != nil {
		t.Fatal(err)
	}
	f := read.Projects[0].Findings[0]
	if len(f.CVSS) != 1 || *f.CVSS[0].Score != 7.5 || f.Score != 9.8 || read.Projects[0].Runs[0].Status != "paused" || read.Projects[0].Name != "Existing workspace" {
		t.Fatal("reopen lost provenance or altered legacy data")
	}
	disk := readTestDatabase(t, dir)
	if bytes.Contains(disk, []byte(assessment.Source)) || bytes.Contains(disk, []byte(assessment.Vector)) {
		t.Fatal("CVSS metadata was not encrypted")
	}
}

func TestCVSSSchemaUpgradeIsAtomicAndLeavesPayloadCiphertextsUntouched(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(state *model.State) error { *state = recordFixture(); return nil }); err != nil {
		t.Fatal(err)
	}
	// Construct the pre-provenance schema without changing any encrypted payload.
	downgrade := func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("state")).Bucket([]byte(recordsBucket))
		var manifest recordManifest
		if err := s.readRecord(root, []byte("manifest"), "manifest", &manifest); err != nil {
			return err
		}
		manifest.Schema = 2
		return s.writeRecord(root, []byte("manifest"), "manifest", manifest)
	}
	if err := s.db.Update(downgrade); err != nil {
		t.Fatal(err)
	}
	before := workspaceCiphertexts(t, s)
	abort := errors.New("interrupted migration")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.migrateRecords(tx); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal("unexpected migration failure", err)
	}
	if !reflect.DeepEqual(before, workspaceCiphertexts(t, s)) {
		t.Fatal("interrupted upgrade changed encrypted records")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	after := workspaceCiphertexts(t, s)
	changed := 0
	for key, value := range before {
		if !bytes.Equal(value, after[key]) {
			changed++
		}
	}
	if changed != 1 || len(before) != len(after) {
		t.Fatal("upgrade rewrote payloads instead of only the encrypted manifest")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		manifest, err := s.readManifest(tx.Bucket([]byte("state")).Bucket([]byte(recordsBucket)))
		if err != nil {
			return err
		}
		if manifest.Schema != recordsSchema {
			t.Fatal("older binaries would not be fenced")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	state, err := s.Read()
	if err != nil || len(state.Projects[0].Findings) != 600 || state.Projects[0].Runs[0].Status != "running" {
		t.Fatal("upgrade changed retained findings or workflow", err)
	}
}
