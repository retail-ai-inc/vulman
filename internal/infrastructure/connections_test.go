package infrastructure

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"vulman/internal/cloudconnection"

	bolt "go.etcd.io/bbolt"
)

func TestProjectConnectionsAreIsolatedAtomicEncryptedAndDeletedTogether(t *testing.T) {
	s := testStore(t)
	p := testProject()
	a := cloudconnection.Default("gcp")
	a.Mode, a.CredentialJSON = "imported", []byte(rand.Text())
	first, err := s.SaveWithConnection("", p, a, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := a
	b.CredentialJSON = []byte(rand.Text())
	second, err := s.SaveWithConnection("", p, b, 0)
	if err != nil {
		t.Fatal(err)
	}
	storedA, _, _ := s.CloudConnection(first.ID)
	storedB, _, _ := s.CloudConnection(second.ID)
	if storedA.Owner == storedB.Owner || !bytes.Equal(storedA.CredentialJSON, a.CredentialJSON) || !bytes.Equal(storedB.CredentialJSON, b.CredentialJSON) {
		t.Fatal("projects with the same cloud ID shared credentials")
	}
	changed := first
	changed.Name = "Must roll back"
	storedA.CredentialJSON = []byte(rand.Text())
	if _, err := s.SaveWithConnection(first.ID, changed, storedA, storedA.Revision-1); err == nil {
		t.Fatal("stale connection revision was accepted")
	}
	after, project, _ := s.CloudConnection(first.ID)
	if project.Name != first.Name || !bytes.Equal(after.CredentialJSON, a.CredentialJSON) {
		t.Fatal("failed save partially committed project or credential")
	}
	if _, err := s.SaveWithConnection(first.ID, first, storedB, storedA.Revision); err == nil {
		t.Fatal("another project's credential record was accepted")
	}
	state, err := s.Snapshot("", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := json.Marshal(state)
	data, err := os.ReadFile(s.db.Path())
	if err != nil || bytes.Contains(data, a.CredentialJSON) || bytes.Contains(data, b.CredentialJSON) || bytes.Contains(public, a.CredentialJSON) {
		t.Fatal("credential material was plaintext or returned in snapshots")
	}
	dir, aead, indexKey := filepath.Dir(s.db.Path()), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if record, _, err := s.CloudConnection(first.ID); err != nil || !bytes.Equal(record.CredentialJSON, a.CredentialJSON) {
		t.Fatal("project credentials did not recover after reopening")
	}
	if err := s.Delete(first.ID, first.Name); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CloudConnection(first.ID); err == nil {
		t.Fatal("deleting a project retained credentials")
	}
	if other, _, err := s.CloudConnection(second.ID); err != nil || !bytes.Equal(other.CredentialJSON, b.CredentialJSON) {
		t.Fatal("deleting one project affected another's credentials")
	}
}

func TestLegacyConnectionMigrationIsAtomicRepeatableAndDoesNotOverwriteEdits(t *testing.T) {
	s := testStore(t)
	first, second := saveTestProject(t, s), saveTestProject(t, s)
	// Recreate pre-migration project buckets, which had no connection records.
	if err := s.update(func(b *bolt.Bucket) error {
		for _, project := range []Project{first, second} {
			p, _, err := s.project(b, project.ID)
			if err != nil {
				return err
			}
			if err := p.Delete([]byte(s.fingerprint("cloud-connection", project.ID))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	legacy := cloudconnection.Default("gcp")
	legacy.Mode, legacy.CredentialJSON = "imported", []byte(rand.Text())

	// Force failure after the first project has been visited. No credential
	// copy may survive a failed migration transaction.
	var damagedKey string
	var original []byte
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		seen := 0
		return b.ForEach(func(key, value []byte) error {
			if value != nil {
				return nil
			}
			seen++
			if seen == 2 {
				damagedKey = string(key)
				original = append([]byte(nil), b.Bucket(key).Get(key)...)
				return b.Bucket(key).Put(key, []byte("invalid ciphertext"))
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MigrateCloudConnections(legacy); err == nil {
		t.Fatal("migration accepted an unreadable project")
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		for _, project := range []Project{first, second} {
			p := b.Bucket([]byte(s.fingerprint("project", project.ID)))
			if p.Get([]byte(s.fingerprint("cloud-connection", project.ID))) != nil {
				t.Fatal("failed migration partially committed credentials")
			}
		}
		return b.Bucket([]byte(damagedKey)).Put([]byte(damagedKey), original)
	}); err != nil {
		t.Fatal(err)
	}

	if count, err := s.MigrateCloudConnections(legacy); err != nil || count != 2 {
		t.Fatal("legacy migration did not cover existing projects")
	}
	for _, project := range []Project{first, second} {
		record, _, err := s.CloudConnection(project.ID)
		if err != nil || record.Owner != project.ID || !bytes.Equal(record.CredentialJSON, legacy.CredentialJSON) {
			t.Fatal("legacy credentials were not bound to each project")
		}
	}
	updated, _, _ := s.CloudConnection(first.ID)
	newCredential := []byte(rand.Text())
	updated.CredentialJSON = newCredential
	if _, err := s.SaveWithConnection(first.ID, first, updated, updated.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MigrateCloudConnections(legacy); err != nil {
		t.Fatal(err)
	}
	if record, _, _ := s.CloudConnection(first.ID); !bytes.Equal(record.CredentialJSON, newCredential) {
		t.Fatal("retrying migration overwrote a project's newer credentials")
	}
	third := saveTestProject(t, s)
	if record, _, _ := s.CloudConnection(third.ID); len(record.CredentialJSON) != 0 || record.Mode != "" {
		t.Fatal("a new project inherited legacy secrets")
	}
}

func TestUpgradeRemovesDetectedConnectionDataAndPreservesExplicitConnectionsAndFindings(t *testing.T) {
	s := testStore(t)
	projects := []Project{saveTestProject(t, s), saveTestProject(t, s), saveTestProject(t, s)}
	_, cursor, err := s.begin(projects[0].ID, false)
	if err != nil {
		t.Fatal(err)
	}
	finding := Finding{ID: "retained", Rule: "secret", Severity: "HIGH", FirstSeen: cursor.From, LastSeen: cursor.From}
	if err := s.commit(projects[0].ID, &cursor, Page{Next: "resume-here", Bytes: 100}, []analyzedEvent{{Key: "seen", Findings: []Finding{finding}}}); err != nil {
		t.Fatal(err)
	}
	cursor.Status = "interrupted"
	if err := s.finish(projects[0].ID, cursor); err != nil {
		t.Fatal(err)
	}
	before, err := s.Snapshot("", projects[0].ID)
	if err != nil {
		t.Fatal(err)
	}

	var explicit []cloudconnection.Record
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		for i, project := range projects {
			connection := cloudconnection.Default("gcp")
			connection.Owner, connection.Project, connection.Revision = project.ID, project.CloudProject, 1
			connection.Mode = []string{"adc", "imported", "browser"}[i]
			connection.CredentialJSON, connection.OAuthClient = []byte(rand.Text()), []byte(rand.Text())
			connection.QuotaProject, connection.Impersonate = "quota-project", "reader@example-production.iam.gserviceaccount.com"
			explicit = append(explicit, connection)
			p := b.Bucket([]byte(s.fingerprint("project", project.ID)))
			if err := s.put(p, s.fingerprint("cloud-connection", project.ID), connection); err != nil {
				return err
			}
		}
		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 5
		return s.put(b, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}

	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	clean, _, err := s.CloudConnection(projects[0].ID)
	if err != nil || clean.Mode != "" || clean.Revision != 2 || len(clean.CredentialJSON) != 0 || len(clean.OAuthClient) != 0 || clean.QuotaProject != "" || clean.Impersonate != "" {
		t.Fatal("retired connection data survived the upgrade")
	}
	for i := 1; i < len(projects); i++ {
		stored, _, err := s.CloudConnection(projects[i].ID)
		got, _ := json.Marshal(stored)
		want, _ := json.Marshal(explicit[i])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("upgrade changed an explicit connection")
		}
	}
	after, err := s.Snapshot("", projects[0].ID)
	// Upgrading this old schema invalidates the findings overlay cache once.
	// Account for that revision while still comparing every saved project,
	// finding and run field below.
	for i := range before.Projects {
		before.Projects[i].NetworkMap.FindingsRevision++
	}
	want, _ := json.Marshal([]any{before.Projects, before.Findings})
	got, _ := json.Marshal([]any{after.Projects, after.Findings})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("credential cleanup changed project findings or recovery state")
	}
}

func TestDetectedConnectionCleanupRollsBackAndRetriesSafely(t *testing.T) {
	s := testStore(t)
	saveTestProject(t, s)
	saveTestProject(t, s)
	var last string
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		if err := b.ForEach(func(key, value []byte) error {
			if value != nil {
				return nil
			}
			p := b.Bucket(key)
			var project projectRecord
			if err := s.get(p, string(key), &project); err != nil {
				return err
			}
			record := cloudconnection.Default("gcp")
			record.Owner, record.Project, record.Mode, record.Revision = project.ID, project.CloudProject, "adc", 1
			last = string(key)
			return s.put(p, s.fingerprint("cloud-connection", project.ID), record)
		}); err != nil {
			return err
		}
		p := b.Bucket([]byte(last))
		var project projectRecord
		if err := s.get(p, last, &project); err != nil {
			return err
		}
		identity := s.fingerprint("cloud-connection", project.ID)
		var record cloudconnection.Record
		if err := s.get(p, identity, &record); err != nil {
			return err
		}
		record.Revision = ^uint64(0) // Fail after the first project has been reset.
		if err := s.put(p, identity, record); err != nil {
			return err
		}
		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 5
		return s.put(b, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	path, aead, indexKey := s.db.Path(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(filepath.Dir(path), aead, indexKey); err == nil {
		_ = reopened.Close()
		t.Fatal("expected credential upgrade to fail")
	}
	db, err := bolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}
		if meta.Schema != 5 {
			t.Error("failed upgrade published a new schema")
		}
		return b.ForEach(func(key, value []byte) error {
			if value != nil {
				return nil
			}
			p := b.Bucket(key)
			var project projectRecord
			if err := s.get(p, string(key), &project); err != nil {
				return err
			}
			identity := s.fingerprint("cloud-connection", project.ID)
			var record cloudconnection.Record
			if err := s.get(p, identity, &record); err != nil {
				return err
			}
			if record.Mode != "adc" {
				t.Error("failed upgrade partially cleared a connection")
			}
			record.Revision = 1
			return s.put(p, identity, record)
		})
	})
	closeErr := db.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	reopened, err := Open(filepath.Dir(path), aead, indexKey)
	if err != nil {
		t.Fatal("upgrade could not retry safely", err)
	}
	defer func() { _ = reopened.Close() }()
	state, err := reopened.Snapshot("", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, project := range state.Projects {
		if record, _, err := reopened.CloudConnection(project.ID); err != nil || record.Mode != "" || record.Revision != 2 {
			t.Fatal("retried upgrade did not remove detected credentials")
		}
	}
}
