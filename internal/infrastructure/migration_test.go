package infrastructure

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/cloudconnection"
)

func legacySourceFixture(t *testing.T, s *Store, phase string, only bool) (Project, checkpoint) {
	t.Helper()
	p := saveTestProject(t, s)
	_, run, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	run.Status, run.Phase, run.LogStatus = "interrupted", phase, "complete"
	run.PageToken, run.TokenAt = rand.Text(), time.Now().UTC()
	run.VerificationAfter, run.ArtifactAfter = rand.Text(), rand.Text()
	run.WindowWatermark, run.WindowEpoch = time.Now().UTC(), 12
	run.Processed, run.Pages, run.Bytes, run.Findings = 99, 3, 400, 4
	run.VerificationPrepared, run.ArtifactsPrepared = true, true
	run.VerificationProcessed, run.VerificationTotal, run.ImagesProcessed, run.ImagesTotal = 1, 1, 1, 1
	err = s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint = &run
		record.Counts = map[string]int{"HIGH": 3, "MEDIUM": 1}
		record.VerificationCounts = map[string]int{"confirmed": 1}
		record.ConfirmedCounts = map[string]int{"HIGH": 1}
		fields := legacyFields(t, record)
		fields["scc_enabled"], fields["scc_location"] = json.RawMessage("true"), json.RawMessage(`"eu"`)
		fields["future_project_setting"] = json.RawMessage(`{"preserve":true}`)
		cursor := legacyFields(t, run)
		cursor["scc_only"] = json.RawMessage("false")
		if only {
			cursor["scc_only"] = json.RawMessage("true")
		}
		cursor["scc_page_token"] = json.RawMessage(`"retired-private-cursor"`)
		cursor["scc_status"], cursor["scc_findings"] = json.RawMessage(`"running"`), json.RawMessage("2")
		cursor["future_cursor"] = json.RawMessage(`"retain"`)
		fields["checkpoint"], err = json.Marshal(cursor)
		if err != nil {
			return err
		}
		if err := s.put(bucket, s.fingerprint("project", p.ID), fields); err != nil {
			return err
		}
		connection := cloudconnection.Record{Provider: "gcp", Owner: p.ID, Project: p.CloudProject, Mode: "browser", CredentialJSON: []byte(rand.Text()), OAuthClient: []byte(rand.Text()), QuotaProject: "quota-project", Impersonate: "reader@example-production.iam.gserviceaccount.com", Revision: 7}
		connectionFields := legacyFields(t, connection)
		connectionFields["scc_location"] = json.RawMessage(`"eu"`)
		connectionFields["future_connection_setting"] = json.RawMessage("1234567890123456789")
		if err := s.put(bucket, s.fingerprint("cloud-connection", p.ID), connectionFields); err != nil {
			return err
		}
		findings := bucket.Bucket([]byte("findings"))
		for _, finding := range []Finding{
			{ID: "retained-firewall", Rule: "firewall", Severity: "HIGH", Verification: &Verification{Status: "confirmed"}},
			{ID: "retained-image", Rule: "deployment_vulnerability", Severity: "MEDIUM", Artifact: &ArtifactFinding{}},
		} {
			entry := legacyFields(t, findingRecord{Finding: finding})
			entry["future_evidence"] = json.RawMessage(`{"preserve":true}`)
			if err := s.put(findings, s.fingerprint("finding", p.ID, finding.ID), entry); err != nil {
				return err
			}
		}
		for _, id := range []string{"removed-by-rule", "removed-by-evidence"} {
			entry := map[string]any{"id": id, "rule": "gke_vulnerability", "severity": "HIGH"}
			if id == "removed-by-evidence" {
				entry["rule"], entry["scc"] = "older-source", map[string]any{"advisory": "CVE-2026-12345"}
			}
			if err := s.put(findings, s.fingerprint("finding", p.ID, id), entry); err != nil {
				return err
			}
		}
		for _, name := range []string{"seen", "windows", "images"} {
			if err := s.put(bucket.Bucket([]byte(name)), "retained-key", map[string]any{"private_state": rand.Text()}); err != nil {
				return err
			}
		}
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 9
		return s.put(root, "metadata", meta)
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, run
}

func legacyFields(t *testing.T, value any) map[string]json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func encryptedProjectRecords(t *testing.T, s *Store, id string) map[string][]byte {
	t.Helper()
	result := map[string][]byte{}
	err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		var visit func(*bolt.Bucket, string) error
		visit = func(b *bolt.Bucket, prefix string) error {
			return b.ForEach(func(key, value []byte) error {
				if value == nil {
					return visit(b.Bucket(key), prefix+string(key)+"/")
				}
				result[prefix+string(key)] = bytes.Clone(value)
				return nil
			})
		}
		return visit(bucket, "")
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRetiredSourceMigrationPreservesEncryptedWork(t *testing.T) {
	for _, phase := range []string{"logs", "verification", "artifacts", "done"} {
		t.Run(phase, func(t *testing.T) {
			dir, key := t.TempDir(), []byte(rand.Text() + rand.Text())[:32]
			s, err := Open(dir, testCipher(t, key), [32]byte(key))
			if err != nil {
				t.Fatal(err)
			}
			p, run := legacySourceFixture(t, s, phase, false)
			before := encryptedProjectRecords(t, s, p.ID)
			connection, _, err := s.CloudConnection(p.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(dir, testCipher(t, key), [32]byte(key))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			after := encryptedProjectRecords(t, s, p.ID)
			for name, ciphertext := range before {
				if name == s.fingerprint("project", p.ID) || name == s.fingerprint("cloud-connection", p.ID) || name == "findings/"+s.fingerprint("finding", p.ID, "removed-by-rule") || name == "findings/"+s.fingerprint("finding", p.ID, "removed-by-evidence") {
					continue
				}
				if !bytes.Equal(ciphertext, after[name]) {
					t.Fatalf("rewrote unrelated encrypted record %s", name)
				}
			}
			gotConnection, _, err := s.CloudConnection(p.ID)
			if err != nil || !reflect.DeepEqual(connection, gotConnection) {
				t.Fatal("changed credentials or connection revision", err)
			}
			err = s.db.View(func(tx *bolt.Tx) error {
				root := tx.Bucket([]byte("infrastructure-v1"))
				b, record, err := s.project(root, p.ID)
				if err != nil {
					return err
				}
				if record.Revision != p.Revision || !reflect.DeepEqual(record.Counts, map[string]int{"HIGH": 1, "MEDIUM": 1}) || record.VerificationCounts["confirmed"] != 1 || record.ConfirmedCounts["HIGH"] != 1 {
					t.Fatal("unrelated revision/verification data changed or counts not recalculated")
				}
				if b.Bucket([]byte("findings")).Stats().KeyN != 2 || record.Checkpoint == nil {
					t.Fatal("did not remove exactly the retired findings")
				}
				expected := run
				expected.Findings = 2
				if !reflect.DeepEqual(*record.Checkpoint, expected) {
					t.Fatalf("changed unrelated resumable checkpoint: %+v", record.Checkpoint)
				}
				var fields, connectionFields map[string]json.RawMessage
				if err := s.get(b, s.fingerprint("project", p.ID), &fields); err != nil {
					return err
				}
				if err := s.get(b, s.fingerprint("cloud-connection", p.ID), &connectionFields); err != nil {
					return err
				}
				if fields["future_project_setting"] == nil || connectionFields["future_connection_setting"] == nil || !bytes.Contains(fields["checkpoint"], []byte("future_cursor")) {
					t.Fatal("discarded unrelated extension fields")
				}
				for _, fields := range []map[string]json.RawMessage{fields, connectionFields} {
					data, _ := json.Marshal(fields)
					if bytes.Contains(data, []byte("scc_")) {
						t.Fatal("retired settings or pagination data remain")
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			data, err := s.root.ReadFile(Filename)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range [][]byte{connection.CredentialJSON, connection.OAuthClient, []byte(p.CloudProject), []byte(run.PageToken), []byte("retired-private-cursor")} {
				if bytes.Contains(data, secret) {
					t.Fatal("plaintext data on disk")
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(dir, testCipher(t, key), [32]byte(key))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(after, encryptedProjectRecords(t, s, p.ID)) {
				t.Fatal("migration was not idempotent")
			}
			if phase != "done" {
				_, resumed, err := s.begin(p.ID, true)
				if err != nil || resumed.ID != run.ID || resumed.PageToken != run.PageToken || resumed.VerificationAfter != run.VerificationAfter || resumed.ArtifactAfter != run.ArtifactAfter {
					t.Fatal("could not resume preserved work", err)
				}
			}
		})
	}
}

func TestRetiredSourceFinalizesOnlyObsoleteStage(t *testing.T) {
	for _, test := range []struct {
		name, logStatus, logReason, status, reason string
		only, unknownImages, unknownVerification   bool
	}{
		{name: "mixed complete", logStatus: "complete", status: "complete"},
		{name: "image gap", logStatus: "complete", unknownImages: true, status: "partial", reason: "artifact_incomplete"},
		{name: "verification gap", logStatus: "complete", unknownVerification: true, status: "partial", reason: "verification_incomplete"},
		{name: "log limit", logStatus: "partial", logReason: "event_limit", status: "partial", reason: "event_limit"},
		{name: "unknown coverage", status: "partial", reason: "verification_incomplete"},
		{name: "obsolete only", only: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := testStore(t)
			p, _ := legacySourceFixture(t, s, "scc", test.only)
			err := s.db.Update(func(tx *bolt.Tx) error {
				b, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
				if err != nil {
					return err
				}
				var fields map[string]json.RawMessage
				if err := s.get(b, s.fingerprint("project", p.ID), &fields); err != nil {
					return err
				}
				var cursor map[string]any
				if err := json.Unmarshal(fields["checkpoint"], &cursor); err != nil {
					return err
				}
				cursor["status"], cursor["reason"] = "failed", "scc_limit"
				cursor["log_status"], cursor["log_reason"] = test.logStatus, test.logReason
				if test.unknownImages {
					cursor["images_unknown"] = 1
				}
				if test.unknownVerification {
					cursor["verification_unknown"] = 1
				}
				fields["checkpoint"], err = json.Marshal(cursor)
				if err != nil {
					return err
				}
				if err := s.put(b, s.fingerprint("project", p.ID), fields); err != nil {
					return err
				}
				return s.retireSecurityCenter(tx.Bucket([]byte("infrastructure-v1")))
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.db.View(func(tx *bolt.Tx) error {
				_, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
				if err != nil {
					return err
				}
				if test.only {
					if record.Checkpoint != nil || !record.NeedsAssessment {
						t.Fatal("obsolete-only run retained or fabricated coverage")
					}
				} else if record.Checkpoint.Phase != "done" || record.Checkpoint.Status != test.status || record.Checkpoint.Reason != test.reason || record.Checkpoint.FinishedAt.IsZero() {
					t.Fatalf("lost retained stage outcome: %+v", record.Checkpoint)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRetiredSourceMigrationRollsBackAcrossProjects(t *testing.T) {
	s := testStore(t)
	p, _ := legacySourceFixture(t, s, "logs", false)
	other, _ := legacySourceFixture(t, s, "artifacts", false)
	before := map[string]map[string][]byte{p.ID: encryptedProjectRecords(t, s, p.ID), other.ID: encryptedProjectRecords(t, s, other.ID)}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		if err := s.retireSecurityCenter(root); err != nil {
			return err
		}
		return errors.New("simulated disk failure before publishing schema")
	}); err == nil {
		t.Fatal("injected failure did not roll back")
	}
	for id, records := range before {
		if !reflect.DeepEqual(records, encryptedProjectRecords(t, s, id)) {
			t.Fatal("partial removal escaped rollback")
		}
	}
	// An unreadable later project must also roll back earlier successful cleanup.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		var last []byte
		if err := root.ForEach(func(k, v []byte) error {
			if v == nil {
				last = bytes.Clone(k)
			}
			return nil
		}); err != nil {
			return err
		}
		return root.Bucket(last).Put(last, []byte("invalid ciphertext"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error { return s.retireSecurityCenter(tx.Bucket([]byte("infrastructure-v1"))) }); err == nil {
		t.Fatal("unreadable data silently discarded")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		if meta.Schema != 9 {
			t.Fatal("published schema despite rollback")
		}
		return root.ForEach(func(k, v []byte) error {
			if v == nil && root.Bucket(k).Bucket([]byte("findings")).Stats().KeyN != 4 {
				t.Fatal("failed migration partially deleted findings")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRetiredSourceMigrationHandlesAdjacentDeletesAndZeroCounts(t *testing.T) {
	s := testStore(t)
	p, _ := legacySourceFixture(t, s, "logs", false)
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		b, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		if err := b.DeleteBucket([]byte("findings")); err != nil {
			return err
		}
		findings, err := b.CreateBucket([]byte("findings"))
		if err != nil {
			return err
		}
		for i := range 128 {
			if err := s.put(findings, fmt.Sprintf("legacy-%04d", i), map[string]any{"rule": "gke_vulnerability", "severity": "HIGH"}); err != nil {
				return err
			}
		}
		if err := s.retireSecurityCenter(root); err != nil {
			return err
		}
		_, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		if key, _ := findings.Cursor().First(); key != nil || len(record.Counts) != 0 || record.Checkpoint.Findings != 0 {
			t.Fatal("cursor skipped adjacent retired findings or retained stale counts")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRetiredSourceMigrationSurvivesProcessExit(t *testing.T) {
	if dir := os.Getenv("VULMAN_RETIRE_SOURCE_DIR"); dir != "" {
		key, err := hex.DecodeString(os.Getenv("VULMAN_RETIRE_SOURCE_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		// Open bbolt directly: normal Store.Open would finish the migration first.
		db, err := bolt.Open(filepath.Join(dir, Filename), 0600, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := &Store{db: db, aead: testCipher(t, key), indexKey: [32]byte(key)}
		if err := db.Update(func(tx *bolt.Tx) error {
			if err := s.retireSecurityCenter(tx.Bucket([]byte("infrastructure-v1"))); err != nil {
				return err
			}
			os.Exit(42) // Abrupt exit after deletion but before transaction commit.
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Fatal("crash hook not reached")
	}
	dir, key := t.TempDir(), []byte(rand.Text() + rand.Text())[:32]
	s, err := Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	p, run := legacySourceFixture(t, s, "logs", false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestRetiredSourceMigrationSurvivesProcessExit$") // #nosec G204 -- reexecutes this test binary with a fixed test selector.
	child.Env = append(os.Environ(), "VULMAN_RETIRE_SOURCE_DIR="+dir, "VULMAN_RETIRE_SOURCE_KEY="+hex.EncodeToString(key))
	err = child.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 {
		t.Fatal("unexpected child result", err)
	}
	db, err := bolt.Open(filepath.Join(dir, Filename), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := &Store{db: db, aead: testCipher(t, key), indexKey: [32]byte(key)}
	if err := db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := old.get(root, "metadata", &meta); err != nil {
			return err
		}
		b, record, err := old.project(root, p.ID)
		if err != nil {
			return err
		}
		if meta.Schema != 9 || b.Bucket([]byte("findings")).Stats().KeyN != 4 || record.Checkpoint.PageToken != run.PageToken {
			t.Fatal("uncommitted migration escaped abrupt termination")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.ID != run.ID || resumed.PageToken != run.PageToken || resumed.Findings != 2 {
		t.Fatal("retry after crash lost committed work", err)
	}
}

func TestRetiredSourceEndpointsAreRejected(t *testing.T) {
	for _, host := range []string{"securitycenter.googleapis.com", "securitycenter.us.rep.googleapis.com", "securitycenter.eu.rep.googleapis.com"} {
		if allowedGoogleRead("example-production", http.MethodGet, "https://"+host+"/v2/projects/example-production/sources/-/locations/global/findings") {
			t.Fatal("retired endpoint remains reachable")
		}
	}
	for _, permission := range GCPPermissions() {
		if strings.Contains(permission.Name, "securitycenter") {
			t.Fatal("retired permission still requested")
		}
	}
}
