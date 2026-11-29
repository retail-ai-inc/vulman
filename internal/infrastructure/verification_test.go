package infrastructure

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/oauth2"
)

func TestGoogleReadsRejectForeignHostsProjectsAndMutationPaths(t *testing.T) {
	for _, address := range []string{
		"http://containeranalysis.googleapis.com/v1/projects/example-production/occurrences",
		"https://containeranalysis.googleapis.com.evil.test/v1/projects/example-production/occurrences",
		"https://containeranalysis.googleapis.com@evil.test/v1/projects/example-production/occurrences",
		"https://user@containeranalysis.googleapis.com/v1/projects/example-production/occurrences",
		"https://containeranalysis.googleapis.com:8443/v1/projects/example-production/occurrences",
		"https://containeranalysis.googleapis.com/v1/projects/foreign-project/occurrences",
		"https://containeranalysis.googleapis.com/v1/projects/foreign-project/locations/asia-northeast1/occurrences",
		"https://containeranalysis.googleapis.com/v1/projects/example-production/locations/../occurrences",
		"https://containeranalysis.googleapis.com/v1/projects/example-production/locations/asia-northeast1%2fother/occurrences",
		"https://cloudresourcemanager.googleapis.com/v3/projects/example-production:setIamPolicy",
		"https://compute.googleapis.com/compute/v1/projects/example-production/global/firewalls/../other",
		"https://compute.googleapis.com/compute/v1/projects/example-production/global/firewalls/a%2fb",
		"https://cloudresourcemanager.googleapis.com/v3/projects/example-production#fragment",
	} {
		g := configReader(t, func(*http.Request) (int, string) { t.Fatal("unsafe endpoint reached the network"); return 0, "" })
		_, _, _, err := g.googleRead(context.Background(), "example-production", http.MethodGet, address, nil, 1000, g.tokens)
		if err == nil {
			t.Errorf("accepted unsafe endpoint: %s", address)
		}
	}
	if allowedGoogleRead("example-production", http.MethodPost, artifactEndpoint+"example-production/occurrences") {
		t.Fatal("allowed creation of artifact metadata")
	}
	if allowedGoogleRead("example-production", http.MethodDelete, computeEndpoint+"example-production/global/firewalls/ssh") {
		t.Fatal("allowed deletion of a firewall")
	}
	for _, location := range []string{"global", "us", "eu", "asia-northeast1"} {
		address := artifactEndpoint + "example-production/locations/" + location + "/occurrences"
		if !allowedGoogleRead("example-production", http.MethodGet, address) {
			t.Fatalf("regional metadata read rejected: %s", location)
		}
		if allowedGoogleRead("example-production", http.MethodPost, address) {
			t.Fatal("regional metadata creation allowed")
		}
	}
}

func configReader(t *testing.T, respond func(*http.Request) (int, string)) *gcpReader {
	t.Helper()
	return &gcpReader{
		client: &http.Client{Transport: transportFunc(func(request *http.Request) (*http.Response, error) {
			code, body := respond(request)
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		})},
		tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: hex.EncodeToString([]byte(t.Name()))}),
	}
}

func TestCurrentFirewallVerificationIsScopedReadOnly(t *testing.T) {
	for _, tc := range []struct {
		name, body, status, reason string
		code                       int
		id                         string
	}{
		{"public", `{"name":"ssh-rule","id":"123","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}`, "confirmed", "public_sensitive_ports", 200, ""},
		{"disabled", `{"name":"ssh-rule","disabled":true}`, "not_present", "rule_not_matching", 200, ""},
		{"private", `{"name":"ssh-rule","sourceRanges":["10.0.0.0/8"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}`, "not_present", "rule_not_matching", 200, ""},
		{"https", `{"name":"ssh-rule","sourceRanges":["::/0"],"allowed":[{"IPProtocol":"tcp","ports":["443"]}]}`, "not_present", "rule_not_matching", 200, ""},
		{"default source", `{"name":"ssh-rule","allowed":[{"IPProtocol":"6","ports":["3300-3400"]}]}`, "confirmed", "public_sensitive_ports", 200, ""},
		{"recreated", `{"name":"ssh-rule","id":"456"}`, "unknown", "resource_changed", 200, "123"},
		{"bad name", `{"name":"other-rule","allowed":[{"IPProtocol":"all"}]}`, "unknown", "invalid_response", 200, ""},
		{"null", `null`, "unknown", "invalid_response", 200, ""},
		{"denied", `{"error":"private-response-canary"}`, "unknown", "permission_denied", 403, ""},
		{"missing", `{"error":"private-response-canary"}`, "not_present", "resource_missing", 404, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := configReader(t, func(request *http.Request) (int, string) {
				if request.Method != http.MethodGet || request.URL.String() != computeEndpoint+"example-production/global/firewalls/ssh-rule" {
					t.Errorf("unexpected cloud operation: %s %s", request.Method, request.URL)
				}

				return tc.code, tc.body
			})
			result, _, err := g.Verify(context.Background(), testProject(), verificationTarget{Kind: "firewall", Project: "example-production", Name: "ssh-rule", ResourceID: tc.id}, maxPageBytes)
			if err != nil || result.Status != tc.status || result.Reason != tc.reason {
				t.Fatalf("unexpected verification: %+v %v", result, err)
			}

			public, _ := json.Marshal(result)
			if bytes.Contains(public, []byte("private-response-canary")) || bytes.Contains(public, []byte("ssh-rule")) {
				t.Fatal("raw response or resource locator leaked")
			}
		})
	}
}

func TestCurrentProjectIAMRequestsConditionsAndPreservesUnknown(t *testing.T) {
	for _, tc := range []struct{ body, status, reason string }{
		{`{"version":3,"bindings":[{"role":"roles/owner","members":["allUsers"]}]}`, "confirmed", "public_privileged_binding"},
		{`{"version":3,"bindings":[{"role":"roles/editor","members":["allAuthenticatedUsers"],"condition":{"expression":"private-expression-canary"}}]}`, "conditional", "condition_not_evaluated"},
		{`{"version":1,"bindings":[{"role":"roles/owner_withcond_opaque","members":["allUsers"]}]}`, "conditional", "condition_not_evaluated"},
		{`{"version":1,"bindings":[{"role":"roles/owner","members":["user:private@example.test"]}]}`, "not_present", "binding_not_present"},
		{`{}`, "not_present", "binding_not_present"},
		{`{"bindings":"invalid"}`, "unknown", "invalid_response"},
	} {
		g := configReader(t, func(request *http.Request) (int, string) {
			if request.Method != http.MethodPost || request.URL.String() != resourceManagerEndpoint+"example-production:getIamPolicy" {
				t.Errorf("non-read IAM operation: %s %s", request.Method, request.URL)
			}

			var input struct {
				Options struct {
					Version int `json:"requestedPolicyVersion"`
				} `json:"options"`
			}

			if json.NewDecoder(request.Body).Decode(&input) != nil || input.Options.Version != 3 {
				t.Error("IAM conditions were not requested")
			}

			return 200, tc.body
		})
		result, _, err := g.Verify(context.Background(), testProject(), verificationTarget{Kind: "project_iam", Project: "example-production"}, maxPageBytes)
		if err != nil || result.Status != tc.status || result.Reason != tc.reason {
			t.Fatalf("unexpected IAM verification: %+v %v", result, err)
		}

		public, _ := json.Marshal(result)
		if bytes.Contains(public, []byte("private-expression-canary")) || bytes.Contains(public, []byte("private@example.test")) {
			t.Fatal("policy content leaked")
		}
	}
}

func TestVerificationRejectsForeignProjectsAndUntrustedResourceURLs(t *testing.T) {
	for _, ref := range []string{"https://attacker.example/projects/example-production/global/firewalls/ssh-rule", "projects/example-production/global/firewalls/../../elsewhere", "projects/example-production/global/firewalls/ssh-rule?redirect=unsafe", "//storage.googleapis.com/private-bucket"} {
		event := Event{Audit: json.RawMessage(`{"resourceName":` + strconvQuote(ref) + `}`)}
		if target := targetFromEvent("firewall", event); target != nil && target.Kind != "unsupported" {
			t.Fatalf("accepted untrusted locator: %+v", target)
		}
	}

	calls := 0
	g := configReader(t, func(request *http.Request) (int, string) {
		calls++
		if request.Method != http.MethodGet || request.URL.String() != resourceManagerEndpoint+"example-production" {
			t.Errorf("queried foreign project: %s", request.URL)
		}

		return 200, `{"name":"projects/123","projectId":"example-production","displayName":"private-project-canary"}`
	})
	for _, ref := range []string{"foreign-project", "https://attacker.example", "999"} {
		result, _, err := g.Verify(context.Background(), testProject(), verificationTarget{Kind: "project_iam", Project: ref}, maxPageBytes)
		if err != nil || result.Status != "unknown" || result.Reason != "outside_project" {
			t.Fatalf("foreign project check: %+v %v", result, err)
		}
	}

	if calls != 1 {
		t.Fatalf("unexpected metadata calls: %d", calls)
	}
}

func strconvQuote(value string) string { data, _ := json.Marshal(value); return string(data) }

func TestConfigurationVerificationRunsAfterLogIngestion(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	reads, checks := 0, 0
	r := checkingReader{
		read: func(_ context.Context, _ Project, run Run, _ string, _ int, _ int64) (Page, error) {
			reads++
			event := testEvent(run, "audit", "")
			event.LogName = "projects/example-production/logs/cloudaudit.googleapis.com%2Factivity"
			event.Audit = json.RawMessage(`{"resourceName":"projects/example-production","methodName":"SetIamPolicy","request":{"policy":{"bindings":[{"role":"roles/owner","members":["allUsers"]}]}}}`)
			return Page{Entries: []Event{event}, Bytes: 100}, nil
		},
		check: func(_ context.Context, target verificationTarget) (Verification, int64, error) {
			checks++
			if reads != 1 || target.Kind != "project_iam" {
				t.Errorf("unexpected verification order or scope: reads=%d target=%+v", reads, target)
			}

			return Verification{Status: "confirmed", Reason: "public_privileged_binding", Scope: "project_iam"}, 40, nil
		},
	}

	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	e.wg.Wait()
	if reads != 1 || checks != 1 || state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.Bytes != 140 || state.Projects[0].ConfirmedSeverityCounts["CRITICAL"] != 1 {
		t.Fatalf("automatic verification did not complete: %+v", state)
	}
}

func TestLegacyFindingsNeedResourceEvidenceRatherThanBeingMarkedAbsent(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	finding := Finding{ID: "legacy", Rule: "firewall", Severity: "HIGH", FirstSeen: cursor.From, LastSeen: cursor.From}
	if err := s.commit(p.ID, &cursor, Page{}, []analyzedEvent{{Key: "old", Findings: []Finding{finding}}}); err != nil {
		t.Fatal(err)
	}

	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}

	r := checkingReader{check: func(context.Context, verificationTarget) (Verification, int64, error) {
		t.Error("queried a resource without a validated reference")
		return Verification{}, 0, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	if err := e.VerifyCurrent(p.ID); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Findings[0].Verification.Status != "unknown" || state.Findings[0].Verification.Reason != "missing_target" || state.Projects[0].Run.Status != "partial" {
		t.Fatalf("fabricated a legacy conclusion: %+v", state)
	}
}

func TestConfigurationResponseBudgetsAndCancellation(t *testing.T) {
	t.Run("bounded body", func(t *testing.T) {
		g := configReader(t, func(*http.Request) (int, string) { return 200, strings.Repeat("x", 2000) })
		_, downloaded, err := g.Verify(context.Background(), testProject(), verificationTarget{Kind: "project_iam", Project: "example-production"}, 100)
		if !errors.Is(err, errByteLimit) || downloaded != 101 {
			t.Fatalf("unbounded configuration response: bytes=%d error=%v", downloaded, err)
		}
	})
	t.Run("cancellable retry", func(t *testing.T) {
		g := configReader(t, func(*http.Request) (int, string) { return 429, `{"error":"private-rate-limit-canary"}` })
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, _, err := g.Verify(ctx, testProject(), verificationTarget{Kind: "project_iam", Project: "example-production"}, maxPageBytes)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("retry ignored cancellation: %v", err)
		}
	})
}

type checkingReader struct {
	read  readerFunc
	check func(context.Context, verificationTarget) (Verification, int64, error)
}

func (r checkingReader) Read(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	if r.read == nil {
		return Page{}, errors.New("unexpected log read")
	}

	return r.read(ctx, p, run, token, size, budget)
}

func (r checkingReader) Verify(ctx context.Context, _ Project, target verificationTarget, _ int64) (Verification, int64, error) {
	return r.check(ctx, target)
}

func seedConfigurationFindings(t *testing.T, s *Store, p Project) checkpoint {
	t.Helper()
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	var events []analyzedEvent
	for _, name := range []string{"first-rule", "second-rule"} {
		event := testEvent(cursor.Run, name, "")
		event.LogName = "projects/example-production/logs/cloudaudit.googleapis.com%2Factivity"
		event.Audit = json.RawMessage(`{"resourceName":"projects/example-production/global/firewalls/` + name + `","methodName":"v1.compute.firewalls.insert","request":{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}}`)
		events = append(events, analyzedEvent{Key: s.eventKey(p.ID, event), Findings: s.detect(p.ID, cursor.ID, event)})
	}

	if err := s.commit(p.ID, &cursor, Page{Bytes: 100}, events); err != nil {
		t.Fatal(err)
	}

	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}

	return cursor
}

func TestVerificationOnlyCountsAndLatestFailureDoesNotAppearConfirmed(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	seedConfigurationFindings(t, s, p)
	status := "confirmed"
	r := checkingReader{check: func(context.Context, verificationTarget) (Verification, int64, error) {
		return Verification{Status: status, Reason: "public_sensitive_ports"}, 10, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	if err := e.VerifyCurrent(p.ID); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Projects[0].ConfirmedSeverityCounts["HIGH"] != 2 || state.Projects[0].Run.VerificationProcessed != 2 {
		t.Fatalf("wrong confirmation counts: %+v", state)
	}

	status = "unknown"
	if err := e.VerifyCurrent(p.ID); err != nil {
		t.Fatal(err)
	}

	state = waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Projects[0].ConfirmedSeverityCounts["HIGH"] != 0 || state.Projects[0].Run.Status != "partial" {
		t.Fatalf("failed reads looked confirmed: %+v", state.Projects[0])
	}

	for _, finding := range state.Findings {
		if finding.Verification.Status != "unknown" || finding.Verification.LastSuccessStatus != "confirmed" || finding.Verification.LastSuccessAt.IsZero() {
			t.Fatalf("lost previous successful evidence: %+v", finding)
		}
	}
}

func TestVerificationLimitResumesWithoutReadingLogs(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.MaxVerifications = 1
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}

	seedConfigurationFindings(t, s, p)
	r := checkingReader{check: func(context.Context, verificationTarget) (Verification, int64, error) {
		return Verification{Status: "confirmed"}, 1, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	if err := e.VerifyCurrent(p.ID); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.VerificationProcessed != 1 {
		t.Fatalf("limit checkpoint missing: %+v", state)
	}

	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}

	state = waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.VerificationProcessed != 2 {
		t.Fatalf("verification resume failed: %+v", state)
	}
}

func TestSeparateVerificationCannotOverwriteInterruptedLogCheckpoint(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.commit(p.ID, &cursor, Page{Next: "saved-log-cursor", Bytes: 100}, nil); err != nil {
		t.Fatal(err)
	}

	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}

	e := New(s, nil)
	if err := e.VerifyCurrent(p.ID); err == nil {
		t.Fatal("replaced an interrupted log checkpoint")
	}

	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.ID != cursor.ID || resumed.PageToken != "saved-log-cursor" {
		t.Fatalf("lost log recovery: %+v %v", resumed, err)
	}
}

func TestInfrastructureSchemaUpgradePreservesEncryptedEvidenceAndRecovery(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	cursor := seedConfigurationFindings(t, s, p)
	var ciphertext []byte
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 1
		if err := s.put(b, "metadata", meta); err != nil {
			return err
		}
		project, record, err := s.project(b, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint.Status = "running"
		record.Checkpoint.Phase = ""
		record.Checkpoint.PageToken = "legacy-cursor"
		record.Checkpoint.TokenAt = time.Now().UTC()
		if err := s.put(project, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		_, value := project.Bucket([]byte("findings")).Cursor().First()
		ciphertext = bytes.Clone(value)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, aead, index := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(dir, aead, index)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upgraded.Close() }()
	err = upgraded.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := upgraded.get(b, "metadata", &meta); err != nil {
			return err
		}
		if meta.Schema != infrastructureSchema {
			t.Error("schema marker was not upgraded")
		}
		project, record, err := upgraded.project(b, p.ID)
		if err != nil {
			return err
		}
		if record.Checkpoint.ID != cursor.ID || record.Checkpoint.PageToken != "legacy-cursor" || record.Checkpoint.Status != "interrupted" {
			t.Errorf("migration lost recovery: %+v", record.Checkpoint)
		}
		_, value := project.Bucket([]byte("findings")).Cursor().First()
		if !bytes.Equal(ciphertext, value) {
			t.Error("metadata migration rewrote encrypted findings")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInfrastructureSnapshotsDistinguishEmptyResultsFromUnchangedResults(t *testing.T) {
	empty, err := json.Marshal(Snapshot{Version: "changed", Projects: []Summary{}, Findings: []Finding{}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(empty, &decoded); err != nil {
		t.Fatal(err)
	}
	if string(decoded["projects"]) != "[]" || string(decoded["findings"]) != "[]" {
		t.Fatalf("empty results were not explicit: %s", empty)
	}
	idle, err := json.Marshal(Snapshot{Version: "unchanged"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(idle, []byte("projects")) || bytes.Contains(idle, []byte("findings")) {
		t.Fatalf("idle poll included unchanged collections: %s", idle)
	}
}

func TestVerificationCommitRollsBackFindingAndCursorTogether(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	seedConfigurationFindings(t, s, p)
	_, cursor, err := s.beginRun(p.ID, false, true)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.prepareVerification(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}

	work, found, err := s.nextVerification(p.ID, cursor)
	if err != nil || !found {
		t.Fatal("missing verification work")
	}

	cursor.FinishedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.commitVerification(p.ID, &cursor, work, Verification{Status: "confirmed"}, 10); err == nil {
		t.Fatal("expected checkpoint serialization to fail")
	}

	state, err := s.Snapshot("", p.ID)
	if err != nil || state.Projects[0].Run.VerificationProcessed != 0 || state.Projects[0].ConfirmedSeverityCounts["HIGH"] != 0 {
		t.Fatalf("partial verification commit: %+v %v", state, err)
	}

	for _, finding := range state.Findings {
		if finding.Verification != nil {
			t.Fatal("finding committed without cursor")
		}
	}
}

func TestVerificationReferencesStayEncryptedAndResponsesAreDiscarded(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	seedConfigurationFindings(t, s, p)
	g := configReader(t, func(request *http.Request) (int, string) {
		name := filepath.Base(request.URL.Path)
		return 200, `{"name":` + strconvQuote(name) + `,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"all"}],"description":"raw-config-response-canary","sourceServiceAccounts":["private-actor@example.test"]}`
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return g, nil })
	if err := e.VerifyCurrent(p.ID); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	e.wg.Wait()
	public, _ := json.Marshal(state)
	for _, text := range []string{"first-rule", "second-rule", "verification_target", "raw-config-response-canary", "private-actor@example.test"} {
		if bytes.Contains(public, []byte(text)) {
			t.Fatalf("bridge leaked %s", text)
		}
	}

	err := s.db.View(func(tx *bolt.Tx) error {
		p := tx.Bucket([]byte("infrastructure-v1")).Bucket([]byte(s.fingerprint("project", p.ID)))
		findings := p.Bucket([]byte("findings"))
		return findings.ForEach(func(key, _ []byte) error {
			var record findingRecord
			if err := s.get(findings, string(key), &record); err != nil {
				return err
			}

			if record.Target == nil || record.Target.Name == "" {
				t.Fatal("lost encrypted locator")
			}

			plain, _ := json.Marshal(record)
			if bytes.Contains(plain, []byte("raw-config-response-canary")) || bytes.Contains(plain, []byte("private-actor@example.test")) {
				t.Fatal("raw configuration stored inside encryption")
			}

			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	disk, err := os.ReadFile(filepath.Join(s.root.Name(), Filename))
	if err != nil || bytes.Contains(disk, []byte("first-rule")) || bytes.Contains(disk, []byte("second-rule")) {
		t.Fatalf("resource locator stored without encryption: %v", err)
	}
}

func TestVerificationProcessCrashResumesAfterLastCommittedFinding(t *testing.T) {
	if dir := os.Getenv("VULMAN_VERIFY_CRASH_DIR"); dir != "" {
		key, err := hex.DecodeString(os.Getenv("VULMAN_VERIFY_CRASH_KEY"))
		if err != nil {
			t.Fatal(err)
		}

		s, err := Open(dir, testCipher(t, key), [32]byte(key))
		if err != nil {
			t.Fatal(err)
		}

		calls := 0
		r := checkingReader{check: func(ctx context.Context, _ verificationTarget) (Verification, int64, error) {
			calls++
			if calls == 1 {
				return Verification{Status: "confirmed"}, 10, nil
			}

			fmt.Println("READY")
			<-ctx.Done()
			return Verification{}, 0, ctx.Err()
		}}
		e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
		if err := e.VerifyCurrent(os.Getenv("VULMAN_VERIFY_CRASH_PROJECT")); err != nil {
			t.Fatal(err)
		}

		<-e.ctx.Done()
		return
	}

	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}

	p := saveTestProject(t, s)
	seedConfigurationFindings(t, s, p)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	child := exec.Command(executable, "-test.run=^TestVerificationProcessCrashResumesAfterLastCommittedFinding$") // #nosec G204 -- reexecutes this test binary with a fixed selector.
	child.Env = append(os.Environ(), "VULMAN_VERIFY_CRASH_DIR="+dir, "VULMAN_VERIFY_CRASH_KEY="+hex.EncodeToString(key), "VULMAN_VERIFY_CRASH_PROJECT="+p.ID)
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := child.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = child.Process.Kill() })
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- strings.TrimSpace(line) }()
	select {
	case line := <-ready:
		if line != "READY" {
			t.Fatalf("child failed: %s", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("verification child did not commit progress")
	}

	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}

	_ = child.Wait()
	s, err = Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.Close() })
	state, err := s.Snapshot("", p.ID)
	if err != nil || state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.VerificationProcessed != 1 {
		t.Fatalf("crash lost verification cursor: %+v %v", state, err)
	}

	calls := 0
	r := checkingReader{check: func(context.Context, verificationTarget) (Verification, int64, error) {
		calls++
		return Verification{Status: "not_present"}, 10, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}

	state = waitRun(t, s, p.ID)
	e.wg.Wait()
	if calls != 1 || state.Projects[0].Run.VerificationProcessed != 2 || state.Projects[0].Run.VerificationConfirmed != 1 || state.Projects[0].Run.VerificationNotPresent != 1 {
		t.Fatalf("crash replayed committed checks: calls=%d state=%+v", calls, state)
	}
}
