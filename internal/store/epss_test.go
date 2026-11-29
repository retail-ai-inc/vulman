package store

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/model"
)

func TestEPSSSchemaUpgradePreservesEncryptedPayloadsAndRollsBackOnInterruption(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(state *model.State) error {
		*state = recordFixture()
		state.Settings.EPSSUpdateSchedule = ""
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
		manifest.Schema = 3
		return s.writeRecord(root, []byte("manifest"), "manifest", manifest)
	}); err != nil {
		t.Fatal(err)
	}
	before := workspaceCiphertexts(t, s)
	abort := errors.New("interrupted EPSS migration")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.migrateRecords(tx); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, workspaceCiphertexts(t, s)) {
		t.Fatal("interrupted migration changed encrypted payloads")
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
		t.Fatal("migration rewrote more than the encrypted manifest")
	}
	got, err := s.Read()
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatal("migration changed existing settings, findings or recovery state", err)
	}
	if err := s.Update(func(state *model.State) error {
		state.Settings.EPSSUpdateSchedule = "off"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = s.Read()
	if err != nil || got.Settings.EPSSUpdateSchedule != "off" {
		t.Fatal("EPSS update preference did not survive reopening", err)
	}
}
