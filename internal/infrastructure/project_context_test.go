package infrastructure

import (
	"bytes"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestProjectContextUpgradePreservesEncryptedRecordsAndRecovery(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.Environment, p.Criticality = "legacy-environment-canary", "high"
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "context-recovery-cursor"}, []analyzedEvent{{Key: "kept", Findings: []Finding{{ID: "kept", Rule: "firewall", Severity: "HIGH", Score: 80}}}}); err != nil {
		t.Fatal(err)
	}
	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	before, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	ciphertexts := encryptedProjectRecords(t, s, p.ID)
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 27
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if !reflect.DeepEqual(ciphertexts, encryptedProjectRecords(t, reopened, p.ID)) {
		t.Fatal("context schema upgrade rewrote credentials, findings or checkpoints")
	}
	after, err := reopened.Snapshot("", p.ID)
	if err != nil || !reflect.DeepEqual(before.Findings, after.Findings) || after.Projects[0].Environment != p.Environment || after.Projects[0].Criticality != p.Criticality {
		t.Fatal("context upgrade changed priority or lost existing environment labels", err)
	}
	_, resumed, err := reopened.begin(p.ID, true)
	if err != nil || resumed.ID != cursor.ID || resumed.PageToken != "context-recovery-cursor" || resumed.Processed != cursor.Processed {
		t.Fatal("context upgrade broke interruption recovery", err)
	}
	raw, err := reopened.root.ReadFile(Filename)
	if err != nil || bytes.Contains(raw, []byte(p.Environment)) || bytes.Contains(raw, []byte(`"criticality"`)) {
		t.Fatal("context was stored without encryption", err)
	}
}

func TestProjectContextEditsPreservePriorityAndRejectInvalidInputAtomically(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{}, []analyzedEvent{{Key: "kept", Findings: []Finding{{ID: "kept", Rule: "firewall", Severity: "HIGH", Score: 80}}}}); err != nil {
		t.Fatal(err)
	}
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	before, _ := s.Snapshot("", p.ID)
	p.Criticality, p.Environment = "critical", "production"
	p, err = s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := s.Snapshot("", p.ID)
	if !reflect.DeepEqual(before.Findings, after.Findings) || after.Projects[0].Criticality != "critical" {
		t.Fatal("business context changed findings or priority")
	}
	ciphertexts := encryptedProjectRecords(t, s, p.ID)
	p.Criticality = "unsupported"
	if _, err := s.Save(p.ID, p); err == nil {
		t.Fatal("invalid criticality accepted")
	}
	if !reflect.DeepEqual(ciphertexts, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("invalid context partly committed")
	}
}
