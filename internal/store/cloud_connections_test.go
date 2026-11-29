package store

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"

	"vulman/internal/cloudconnection"

	bolt "go.etcd.io/bbolt"
)

func TestCloudConnectionsAreEncryptedIndependentAndRevisionFenced(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	credential, client := rand.Text(), rand.Text()
	r := cloudconnection.Default("gcp")
	r.Mode, r.Project, r.CredentialJSON, r.OAuthClient = "imported", "private-cloud-project", []byte(credential), []byte(client)
	r, err = s.SaveCloudConnection(r, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveCloudConnection(r, 0); err == nil {
		t.Fatal("stale cloud settings replaced current credentials")
	}
	after, _ := s.Read()
	one, _ := json.Marshal(initial)
	two, _ := json.Marshal(after)
	if !bytes.Equal(one, two) {
		t.Fatal("cloud credentials rewrote or leaked into the software workspace")
	}
	data, err := os.ReadFile(s.Paths().Database)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{credential, client, r.Project} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("cloud connection stored plaintext data")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	stored, err := s.CloudConnection("gcp")
	if err != nil || string(stored.CredentialJSON) != credential || string(stored.OAuthClient) != client || stored.Revision != 1 {
		t.Fatal("cloud credentials did not survive restart")
	}
	stored.CredentialJSON, stored.OAuthClient, stored.Mode = nil, nil, "imported"
	if _, err := s.SaveCloudConnection(stored, 1); err != nil {
		t.Fatal(err)
	}
	stored, err = s.CloudConnection("gcp")
	if err != nil || stored.CredentialJSON != nil || stored.OAuthClient != nil {
		t.Fatal("stored credentials were not removed")
	}
}

func TestOpeningWorkspaceDeletesOnlyRetiredConnectionData(t *testing.T) {
	for _, mode := range []string{"adc", "imported", "browser"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if s != nil {
					_ = s.Close()
				}
			})
			before, _ := s.Read()
			record := cloudconnection.Default("gcp")
			record.Mode, record.CredentialJSON, record.OAuthClient, record.Revision = mode, []byte(rand.Text()), []byte(rand.Text()), 2
			record.QuotaProject, record.Impersonate = "quota-project", "reader@example-production.iam.gserviceaccount.com"
			if err := s.db.Update(func(tx *bolt.Tx) error {
				b, err := tx.CreateBucketIfNotExists([]byte("cloud-connections-v1"))
				if err != nil {
					return err
				}
				data, err := json.Marshal(record)
				if err != nil {
					return err
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(data, &fields); err != nil {
					return err
				}
				fields["scc_location"] = json.RawMessage(`"eu"`)
				fields["future_setting"] = json.RawMessage(`"preserved"`)
				return s.writeRecord(b, s.projectKey("cloud-connection/gcp"), "cloud-connection/gcp", fields)
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = OpenExisting(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.CloudConnection("gcp")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "adc" {
				if got.Mode != "" || got.Revision != 0 || len(got.CredentialJSON) != 0 || len(got.OAuthClient) != 0 || got.Impersonate != "" || got.QuotaProject != "" {
					t.Fatal("retired workspace connection data remains")
				}
			} else if !bytes.Equal(got.CredentialJSON, record.CredentialJSON) || !bytes.Equal(got.OAuthClient, record.OAuthClient) || got.Revision != record.Revision || got.Mode != mode {
				t.Fatal("cleanup modified an explicit connection")
			}
			if mode != "adc" {
				if err := s.db.View(func(tx *bolt.Tx) error {
					var fields map[string]json.RawMessage
					if err := s.readRecord(tx.Bucket([]byte("cloud-connections-v1")), s.projectKey("cloud-connection/gcp"), "cloud-connection/gcp", &fields); err != nil {
						return err
					}
					if fields["scc_location"] != nil || string(fields["future_setting"]) != `"preserved"` {
						t.Fatal("retired setting remains or unrelated extension was removed")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			after, _ := s.Read()
			one, _ := json.Marshal(before)
			two, _ := json.Marshal(after)
			if !bytes.Equal(one, two) {
				t.Fatal("cleanup changed unrelated workspace data")
			}
		})
	}
}
