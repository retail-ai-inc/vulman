package infrastructure

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestRuleCatalogCoversDetectorsVersionsLocalesAndRealTests(t *testing.T) {
	catalog := RuleCatalogMetadata()
	locales := map[string]map[string]string{}
	english, err := os.ReadFile("../../cmd/vulman/locales/en.json")
	if err != nil {
		t.Fatal(err)
	}
	japanese, err := os.ReadFile("../../cmd/vulman/locales/ja.json")
	if err != nil {
		t.Fatal(err)
	}
	for language, data := range map[string][]byte{"en": english, "ja": japanese} {
		var locale struct{ Messages map[string]string }
		if err := json.Unmarshal(data, &locale); err != nil {
			t.Fatal(err)
		}
		locales[language] = locale.Messages
	}

	current, versions := map[string]int{}, map[string]map[int]bool{}
	for _, rule := range catalog.Rules {
		if versions[rule.ID] == nil {
			versions[rule.ID] = map[int]bool{}
		}
		if versions[rule.ID][rule.Version] || rule.Version < 1 {
			t.Fatal("duplicate or invalid catalog version", rule.ID)
		}
		versions[rule.ID][rule.Version] = true
		if rule.Current {
			current[rule.ID]++
		}
		for language, messages := range locales {
			for _, key := range []string{"infraRule_" + rule.ID, "infraCategory_" + rule.Category, rule.EvidenceKey, rule.RationaleKey, rule.RemediationKey} {
				if strings.TrimSpace(messages[key]) == "" {
					t.Fatalf("missing %s localization: %s", language, key)
				}
			}
		}
		if len(rule.Tests) == 0 {
			t.Fatal("missing regression coverage", rule.ID)
		}
		for _, reference := range rule.Tests {
			file, name, ok := strings.Cut(reference, "#")
			if !ok || filepath.Base(file) != file {
				t.Fatal("invalid test reference", reference)
			}
			source, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, declaration := range source.Decls {
				if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name == name {
					found = true
				}
			}
			if !found {
				t.Fatal("catalog references a nonexistent test", reference)
			}
		}
	}
	for _, rule := range detectionRules {
		if current[rule.ID] != 1 || !versions[rule.ID][rule.Version] {
			t.Fatal("detector not covered by catalog", rule.ID)
		}
	}
	if len(current) != len(detectionRules)+1 || current["deployment_vulnerability"] != 1 {
		t.Fatal("catalog missing deployment vulnerability or current rules")
	}
	copy := RuleCatalogMetadata()
	copy.Rules[0].Tests[0] = "changed"
	if reflect.DeepEqual(copy, RuleCatalogMetadata()) {
		t.Fatal("catalog caller can mutate shared metadata")
	}
}

func TestCatalogReadPreservesEncryptedLegacyFindingAndRecovery(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	aead := testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	at := cursor.From.Add(time.Minute)
	commitFailures(t, s, p, &cursor, 0, 9, 16, at, "private-identity@example.invalid")
	// Preserve a legacy presentation category alongside the live threshold state.
	legacy := Finding{ID: "legacy-finding", Rule: "potential_c2_beaconing", RuleVersion: 1, Category: "suspicious_activity", Severity: "HIGH", Occurrences: 2, FirstSeen: at, LastSeen: at}
	if err := s.commit(p.ID, &cursor, Page{Next: "pending"}, []analyzedEvent{{Key: "legacy-event", Findings: []Finding{legacy}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		project, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		bucket := project.Bucket([]byte("findings"))
		key := s.fingerprint("finding", p.ID, legacy.ID)
		var stored findingRecord
		if err := s.get(bucket, key, &stored); err != nil {
			return err
		}
		stored.Category = "suspicious_activity"
		return s.put(bucket, key, stored)
	}); err != nil {
		t.Fatal(err)
	}
	before, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || state.Catalog == nil || len(state.Findings) != 1 || state.Findings[0].Category != "anomaly" || state.Findings[0].RuleVersion != 1 || state.Findings[0].Occurrences != 2 {
		t.Fatal("catalog read changed historical evidence or missed classification", err)
	}
	unchanged, err := s.Snapshot(state.Version, p.ID)
	if err != nil || unchanged.Catalog != nil || unchanged.Findings != nil {
		t.Fatal("incremental poll reloaded catalog or findings", err)
	}
	encoded, err := json.Marshal(state)
	if err != nil || !bytes.Contains(encoded, []byte(`"rule_catalog"`)) {
		t.Fatal("full snapshot did not serialize the catalog", err)
	}
	encoded, err = json.Marshal(unchanged)
	if err != nil || bytes.Contains(encoded, []byte(`"rule_catalog"`)) {
		t.Fatal("incremental snapshot serialized static catalog", err)
	}
	after, err := s.root.ReadFile(Filename)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("catalog browsing rewrote encrypted database", err)
	}
	if bytes.Contains(after, []byte("private-identity@example.invalid")) || bytes.Contains(after, []byte("legacy-finding")) {
		t.Fatal("finding or identity stored in plaintext")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil {
		t.Fatal("catalog update broke recovery", err)
	}
	batch := commitFailures(t, s, p, &cursor, 9, 1, 16, at.Add(time.Second), "private-identity@example.invalid")
	if err := s.commit(p.ID, &cursor, Page{Next: "replay"}, batch); err != nil {
		t.Fatal(err)
	}
	state, err = s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 2 || cursor.ThresholdEvaluated != 10 {
		t.Fatal("recovery lost state or replay inflated counts", err)
	}
}
