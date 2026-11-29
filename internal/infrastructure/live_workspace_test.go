//go:build integration

package infrastructure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/cloudconnection"
)

// Only explicitly selected live tests can read a saved connection. Opening
// bbolt read-only avoids migrations, recovery writes and credential exports.
// Credential bytes leave the transaction in memory only, never in test output.
func liveWorkspaceConnection(dir, cloudProject string) (cloudconnection.Record, error) {
	if !filepath.IsAbs(dir) || !cloudProjectPattern.MatchString(cloudProject) {
		return cloudconnection.Record{}, publicError("credentials")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return cloudconnection.Record{}, publicError("credentials")
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat("vulman.key")
	if err != nil || !info.Mode().IsRegular() || info.Size() != 32 {
		return cloudconnection.Record{}, publicError("credentials")
	}
	key, err := root.ReadFile("vulman.key")
	if err != nil || len(key) != 32 {
		return cloudconnection.Record{}, publicError("credentials")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return cloudconnection.Record{}, publicError("credentials")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return cloudconnection.Record{}, publicError("credentials")
	}
	// Match the master workspace's index-key derivation, without opening it.
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("vulman-record-index-v2"))
	var indexKey [32]byte
	copy(indexKey[:], mac.Sum(nil))
	path := filepath.Join(root.Name(), Filename)
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second, OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
		if name != path {
			return nil, publicError("credentials")
		}
		return root.OpenFile(Filename, flags, mode)
	}})
	if err != nil {
		return cloudconnection.Record{}, publicError("unavailable")
	}
	defer func() { _ = db.Close() }()
	s := &Store{db: db, aead: aead, indexKey: indexKey}
	var selected cloudconnection.Record
	count := 0
	err = db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		if b == nil {
			return publicError("credentials")
		}
		return b.ForEach(func(key, value []byte) error {
			if value != nil {
				return nil
			}
			bucket := b.Bucket(key)
			var project projectRecord
			if err := s.get(bucket, string(key), &project); err != nil {
				return err
			}
			if project.Provider != "gcp" || project.CloudProject != cloudProject {
				return nil
			}
			connectionKey := s.fingerprint("cloud-connection", project.ID)
			if bucket.Get([]byte(connectionKey)) == nil {
				return nil
			}
			var connection cloudconnection.Record
			if err := s.get(bucket, connectionKey, &connection); err != nil {
				return err
			}
			if connection.Owner != project.ID || connection.Project != cloudProject || cloudconnection.Validate(connection) != nil {
				return publicError("credentials")
			}
			if connection.Mode != "" && len(connection.CredentialJSON) > 0 {
				selected = connection
				count++
			}
			return nil
		})
	})
	if err != nil || count != 1 {
		return cloudconnection.Record{}, publicError("credentials")
	}
	return selected, nil
}

func TestLiveWorkspaceCredentialReadDoesNotMigrateOrModifyData(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("vulman-record-index-v2"))
	var indexKey [32]byte
	copy(indexKey[:], mac.Sum(nil))
	s, err := Open(dir, testCipher(t, key[:]), indexKey)
	if err != nil {
		t.Fatal(err)
	}
	root := s.root
	if err := root.WriteFile("vulman.key", key[:], 0600); err != nil {
		t.Fatal(err)
	}
	p := saveTestProject(t, s)
	r := cloudconnection.Record{Provider: "gcp", Owner: p.ID, Project: p.CloudProject, Mode: "browser", CredentialJSON: []byte(rand.Text()), Revision: 7}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		bucket := b.Bucket([]byte(s.fingerprint("project", p.ID)))
		if err := s.put(bucket, s.fingerprint("cloud-connection", p.ID), r); err != nil {
			return err
		}
		return s.put(b, "metadata", metadata{Schema: 8, Revision: 3})
	}); err != nil {
		t.Fatal(err)
	}
	before, err := root.ReadFile(Filename)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := liveWorkspaceConnection(dir, p.CloudProject)
	if err != nil || string(got.CredentialJSON) != string(r.CredentialJSON) || got.Revision != r.Revision {
		t.Fatal("saved connection was not read without changing its credentials")
	}
	check, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = check.Close() }()
	after, err := check.ReadFile(Filename)
	if err != nil || !hmac.Equal(before, after) {
		t.Fatal("live credential loader modified the workspace database")
	}
	if _, err := liveWorkspaceConnection(dir, "other-project"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("unregistered cloud project acquired credentials")
	}
}
