package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/cvss"
)

func TestArtifactCVSSRetainsReportedScoresMetricsAndOccurrenceDates(t *testing.T) {
	uri := "https://" + testImage()
	g := configReader(t, func(*http.Request) (int, string) {
		var document map[string]any
		if err := json.Unmarshal([]byte(artifactJSON(uri, "", false)), &document); err != nil {
			t.Fatal(err)
		}
		occurrence := document["occurrences"].([]any)[0].(map[string]any)
		occurrence["createTime"] = "2026-01-01T00:00:00Z"
		occurrence["updateTime"] = "2026-01-02T00:00:00Z"
		v := occurrence["vulnerability"].(map[string]any)
		v["cvssScore"] = 9.8
		v["cvssVersion"] = "CVSS_VERSION_3"
		v["cvssv3"] = map[string]any{"baseScore": 7.5, "attackVector": "ATTACK_VECTOR_NETWORK", "rawLog": "RAW_CVSS_CANARY"}
		v["cvssV2"] = map[string]any{"baseScore": 0}
		v["extraDetails"] = "RAW_CVSS_CANARY"
		body, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return 200, string(body)
	})
	page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", maxPageBytes)
	if err != nil || len(page.Vulnerabilities) != 1 {
		t.Fatal("missing artifact result", err)
	}
	items := page.Vulnerabilities[0].CVSS
	if len(items) != 3 || items[0].Version != "3.x" || items[0].Vector != "" || *items[0].Score != 7.5 || *items[1].Score != 0 || items[0].Published != "2026-01-01T00:00:00Z" || items[0].TimestampScope != "occurrence" || items[0].Metrics["attackVector"] != "ATTACK_VECTOR_NETWORK" {
		t.Fatal("source-reported data lost or fabricated")
	}
	encoded, err := json.Marshal(page)
	if err != nil || bytes.Contains(encoded, []byte("RAW_CVSS_CANARY")) {
		t.Fatal("raw response retained in normalized artifact page", err)
	}
}

func TestArtifactCVSSRollbackRecoveryReplayAndLegacyPriority(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	aead := testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	p := saveTestProject(t, s)
	cursor := seedDeployment(t, s, p)
	work, _, err := s.nextArtifact(p.ID, cursor)
	if err != nil {
		t.Fatal(err)
	}
	legacy := fixtureVulnerability()
	if err := s.commitArtifact(p.ID, &cursor, work, artifactPage{Next: "metadata", Vulnerabilities: []artifactVulnerability{legacy}}, true); err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Findings[0].Score != 80 || len(state.Findings[0].CVSS) != 0 {
		t.Fatal("legacy priority was misrepresented as CVSS", err)
	}
	work, _, err = s.nextArtifact(p.ID, cursor)
	if err != nil {
		t.Fatal(err)
	}
	score := 9.8
	fresh := legacy
	fresh.CVSS = cvss.Merge([]cvss.Assessment{{Provider: "Artifact Analysis", Source: "CVSS_SOURCE_CANARY", Advisory: legacy.Advisory, Version: "3.x", Score: &score, ScoreType: "base"}})
	before := encryptedProjectRecords(t, s, p.ID)
	invalid := cursor
	invalid.FinishedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	page := artifactPage{Next: "last-page", Vulnerabilities: []artifactVulnerability{fresh}}
	if err := s.commitArtifact(p.ID, &invalid, work, page, true); err == nil {
		t.Fatal("expected atomic encoding failure")
	}
	for k, v := range encryptedProjectRecords(t, s, p.ID) {
		if !bytes.Equal(v, before[k]) {
			t.Fatal("CVSS update partially committed")
		}
	}
	if err := s.commitArtifact(p.ID, &cursor, work, page, true); err != nil {
		t.Fatal(err)
	}
	runID := cursor.ID
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 26
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.ID != runID {
		t.Fatal("metadata broke checkpoint recovery", err)
	}
	work, _, err = s.nextArtifact(p.ID, cursor)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitArtifact(p.ID, &cursor, work, page, true); err != nil {
		t.Fatal(err)
	}
	state, err = s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || len(state.Findings[0].CVSS) != 1 || *state.Findings[0].CVSS[0].Score != 9.8 || state.Findings[0].Score != 80 || state.Findings[0].Occurrences != 1 {
		t.Fatal("replay inflated evidence or changed priority", err)
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil || bytes.Contains(disk, []byte("CVSS_SOURCE_CANARY")) {
		t.Fatal("CVSS data not encrypted", err)
	}
	inspectReplayPrivacy(t, s, []string{"RAW_CVSS_CANARY", "rawLog", "jsonPayload"})
}
