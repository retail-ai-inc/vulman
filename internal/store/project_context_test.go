package store

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/model"
)

func TestProjectContextManifestUpgradeIsAtomicAndKeepsLegacyPayloads(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(state *model.State) error {
		state.Projects = []model.Project{{ID: "old", Name: "Existing", Findings: []model.Finding{{ID: "CVE-2026-0001", Severity: "HIGH", Score: 7.5}}, Runs: []model.Run{{ID: "interrupted", Status: "interrupted"}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("state")).Bucket([]byte(recordsBucket))
		manifest, err := s.readManifest(root)
		if err != nil {
			return err
		}
		manifest.Schema = 4
		return s.writeRecord(root, []byte("manifest"), "manifest", manifest)
	}); err != nil {
		t.Fatal(err)
	}
	before := workspaceCiphertexts(t, s)
	abort := errors.New("interrupted context upgrade")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.migrateRecords(tx); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, workspaceCiphertexts(t, s)) {
		t.Fatal("interrupted upgrade published partially migrated records")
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
		t.Fatal("context upgrade rewrote encrypted payloads")
	}
	got, err := s.Read()
	if err != nil || !reflect.DeepEqual(want, got) || got.Projects[0].Criticality != "" || got.Projects[0].Environment != "" {
		t.Fatal("upgrade changed legacy findings, recovery or inferred business context", err)
	}
}
