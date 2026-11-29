package infrastructure

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	"vulman/internal/apperror"
)

func testCipher(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	return aead
}

func testStore(t *testing.T) *Store {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	s, err := Open(t.TempDir(), testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.Close() })
	return s
}

func testProject() Project {
	return Project{Name: "Production infrastructure", Provider: "gcp", CloudProject: "example-production", LookbackDays: 3, Sources: []string{"audit", "application"}, MaxEvents: 10000, MaxMiB: 64, MaxMinutes: 10}
}

func saveTestProject(t *testing.T, s *Store) Project {
	t.Helper()
	p, err := s.Save("", testProject())
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func TestRegistrationValidationRevisionAndDeletion(t *testing.T) {
	s := testStore(t)
	for _, modify := range []func(*Project){
		func(p *Project) { p.CloudProject = `example-project" OR true` },
		func(p *Project) { p.Provider = "aws" },
		func(p *Project) { p.LookbackDays = 2 },
		func(p *Project) { p.MaxEvents = 100001 },
		func(p *Project) { p.Sources = nil },
		func(p *Project) { p.Sources = []string{"invalid"} },
	} {
		p := testProject()
		modify(&p)
		if _, err := s.Save("", p); err == nil {
			t.Fatal("accepted invalid registration")
		}
	}

	p := saveTestProject(t, s)
	old := p
	p.Description = "Updated"
	p, err := s.Save(p.ID, p)
	if err != nil || p.Revision != 2 {
		t.Fatalf("update: %+v %v", p, err)
	}

	if _, err := s.Save(p.ID, old); err == nil {
		t.Fatal("accepted stale edit")
	}

	if err := s.Delete(p.ID, "wrong confirmation"); err == nil {
		t.Fatal("deleted without exact confirmation")
	}

	if err := s.Delete(p.ID, p.Name); err != nil {
		t.Fatal(err)
	}

	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Projects) != 0 || len(state.Findings) != 0 {
		t.Fatalf("project data remains: %+v %v", state, err)
	}
}

type readerFunc func(context.Context, Project, Run, string, int, int64) (Page, error)

func (f readerFunc) Read(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	return f(ctx, p, run, token, size, budget)
}

func testEvent(run Run, id, payload string) Event {
	return Event{Timestamp: run.From.Add(time.Minute), InsertID: id, LogName: "projects/example-production/logs/app", Text: payload, Resource: json.RawMessage(`{"type":"cloud_run_revision","labels":{"service_name":"private-service"}}`)}
}

func waitRun(t *testing.T, s *Store, id string) Snapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		state, err := s.Snapshot("", id)
		if err != nil {
			t.Fatal(err)
		}

		if len(state.Projects) == 1 && state.Projects[0].Run != nil && state.Projects[0].Run.Status != "running" {
			return state
		}

		time.Sleep(time.Millisecond)
	}

	t.Fatal("assessment did not finish")
	return Snapshot{}
}

func TestPaginationEmptyPagesDedupAndNoRawPersistence(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	canary := "password=" + strings.Repeat("sensitive", 5)
	reader := readerFunc(func(_ context.Context, _ Project, run Run, token string, size int, _ int64) (Page, error) {
		if size != 250 {
			t.Errorf("changed page size: %d", size)
		}

		event := testEvent(run, "one", canary)
		switch token {
		case "":
			return Page{Entries: []Event{event}, Next: "opaque-checkpoint-canary", Bytes: 500}, nil
		case "opaque-checkpoint-canary":
			return Page{Next: "third-page", Bytes: 40}, nil
		default:
			other := event
			other.InsertID = "two"
			return Page{Entries: []Event{event, other}, Bytes: 1000}, nil
		}
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	if state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.Processed != 2 || state.Projects[0].Run.Pages != 3 || len(state.Findings) != 1 || state.Findings[0].Occurrences != 2 {
		t.Fatalf("incorrect aggregation: %+v %+v", state.Projects, state.Findings)
	}

	public, _ := json.Marshal(state)
	for _, text := range []string{canary, "opaque-checkpoint-canary", "private-service", "password="} {
		if bytes.Contains(public, []byte(text)) {
			t.Fatalf("raw data leaked to bridge: %q", text)
		}
	}

	// Inspect decrypted records as well as disk bytes: encrypting raw logs would
	// still violate the no-retention contract.
	err := s.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		project := root.Bucket([]byte(s.fingerprint("project", p.ID)))
		return project.ForEach(func(key, value []byte) error {
			bucket := project
			check := func(key, _ []byte) error {
				var record any
				if err := s.get(bucket, string(key), &record); err != nil {
					return err
				}

				data, _ := json.Marshal(record)
				if bytes.Contains(data, []byte(canary)) || bytes.Contains(data, []byte("private-service")) {
					t.Fatal("raw log content persisted inside encrypted record")
				}

				return nil
			}
			if value != nil {
				return check(key, value)
			}

			if string(key) == "seen" {
				return nil
			}

			bucket = project.Bucket(key)
			return bucket.ForEach(check)
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(s.root.Name(), Filename))
	if err != nil || bytes.Contains(data, []byte(p.CloudProject)) || bytes.Contains(data, []byte(p.Name)) || bytes.Contains(data, []byte(canary)) {
		t.Fatalf("unencrypted disk record: %v", err)
	}

	unchanged, err := s.Snapshot(state.Version, p.ID)
	if err != nil || unchanged.Projects != nil || unchanged.Findings != nil {
		t.Fatal("idle polling loaded records")
	}

	// A new overlapping assessment counts occurrences within that assessment,
	// rather than accumulating the same events every time the user scans.
	e.mu.Lock()
	for len(e.jobs) != 0 {
		e.mu.Unlock()
		time.Sleep(time.Millisecond)
		e.mu.Lock()
	}
	e.mu.Unlock()
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}

	if next := waitRun(t, s, p.ID); len(next.Findings) != 1 || next.Findings[0].Occurrences != 2 {
		t.Fatalf("overlapping assessment inflated counts: %+v", next.Findings)
	}
	e.wg.Wait()
}

func TestBatchRollbackIncludesCheckpointAndSeenMarkers(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	good := Finding{ID: "one", Rule: "secret", Severity: "HIGH", FirstSeen: cursor.From, LastSeen: cursor.From}
	bad := good
	bad.ID, bad.LastSeen = "two", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	err = s.commit(p.ID, &cursor, Page{Next: "next", Bytes: 100}, []analyzedEvent{{Key: "event-one", Findings: []Finding{good}}, {Key: "event-two", Findings: []Finding{bad}}})
	if err == nil {
		t.Fatal("expected transaction rollback")
	}

	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 0 || state.Projects[0].Run.Processed != 0 || cursor.Processed != 0 {
		t.Fatalf("partially committed page: %+v %v", state, err)
	}

	if err := s.commit(p.ID, &cursor, Page{}, []analyzedEvent{{Key: "event-one", Findings: []Finding{good}}}); err != nil || cursor.Processed != 1 {
		t.Fatalf("rolled-back seen marker prevented replay: %+v %v", cursor, err)
	}
}

func TestPauseResumeAndExpiredTokenReplay(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	event := testEvent(cursor.Run, "one", "password="+strings.Repeat("private", 5))
	key := s.eventKey(p.ID, event)
	if err := s.commit(p.ID, &cursor, Page{Next: "expired", Bytes: 10}, []analyzedEvent{{Key: key, Findings: s.detect(p.ID, cursor.ID, event)}}); err != nil {
		t.Fatal(err)
	}

	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}

	reader := readerFunc(func(_ context.Context, _ Project, _ Run, token string, _ int, _ int64) (Page, error) {
		if token == "expired" {
			return Page{}, errPageToken
		}

		return Page{Entries: []Event{event}, Bytes: 10}, nil
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}

	state := waitRun(t, s, p.ID)
	if state.Projects[0].Run.Processed != 1 || state.Findings[0].Occurrences != 1 || state.Projects[0].Run.ID != cursor.ID {
		t.Fatalf("replay counted duplicate data: %+v", state)
	}
	e.wg.Wait()
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGCPReadOnlyRequestAndSanitizedErrors(t *testing.T) {
	for _, status := range []int{200, 403, 400} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client := &http.Client{Transport: transportFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.String() != loggingEndpoint || request.Method != http.MethodPost {
					t.Fatalf("unexpected cloud operation: %s %s", request.Method, request.URL)
				}

				var input map[string]any
				if json.NewDecoder(request.Body).Decode(&input) != nil || input["orderBy"] != "timestamp asc" || input["pageSize"] != float64(50) || !strings.Contains(input["filter"].(string), "timestamp <") {
					t.Fatalf("unsafe query: %+v", input)
				}

				body := `{"entries":[],"nextPageToken":"next"}`
				if status != 200 {
					body = `{"error":"upstream-private-response-canary"}`
				}

				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			g := &gcpReader{client: client, tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: hex.EncodeToString([]byte(t.Name()))})}
			page, err := g.Read(context.Background(), testProject(), Run{From: time.Now().Add(-time.Hour), To: time.Now()}, "", 50, maxPageBytes)
			if status == 200 && (err != nil || page.Next != "next") {
				t.Fatalf("read: %+v %v", page, err)
			}

			if status != 200 && (err == nil || strings.Contains(apperror.Public(err).English(), "canary")) {
				t.Fatalf("unsafe error: %v", err)
			}
		})
	}
}

func TestCredentialJSONRejectsExternalCommandsAndEndpoints(t *testing.T) {
	for _, data := range []string{
		`{"type":"external_account","credential_source":{"executable":{"command":"unsafe"}}}`,
		`{"type":"authorized_user","client_id":"id","client_secret":"value","refresh_token":"value","token_uri":"https://attacker.example/token"}`,
		`{"type":"impersonated_service_account","service_account_impersonation_url":"https://attacker.example/token"}`,
	} {
		var config map[string]json.RawMessage
		if json.Unmarshal([]byte(data), &config) != nil || validCredentialJSON(config, 0) {
			t.Fatal("accepted unsafe credential configuration")
		}
	}
}

func TestWorkflowPollingDoesNotReloadUnchangedFindings(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	event := testEvent(cursor.Run, "one", "password="+strings.Repeat("private", 5))
	if err := s.commit(p.ID, &cursor, Page{Next: "next", Bytes: 100}, []analyzedEvent{{Key: s.eventKey(p.ID, event), Findings: s.detect(p.ID, cursor.ID, event)}}); err != nil {
		t.Fatal(err)
	}
	before, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "last", Bytes: 30}, nil); err != nil {
		t.Fatal(err)
	}
	after, err := s.Snapshot(before.Version, p.ID)
	if err != nil || after.Projects == nil || after.Findings != nil || after.Version == before.Version {
		t.Fatalf("workflow poll reloaded findings: %+v %v", after, err)
	}
}

func TestEventIdentityWithoutInsertIDAndJSONFieldOrder(t *testing.T) {
	s := testStore(t)
	run := Run{From: time.Now().Add(-time.Hour)}
	a := testEvent(run, "", "one")
	b := testEvent(run, "", "two")
	if s.eventKey("p", a) == s.eventKey("p", b) {
		t.Fatal("distinct events without insertId collapsed")
	}
	a.InsertID, b.InsertID = "stable", "stable"
	a.Resource = json.RawMessage(`{"type":"service","labels":{"b":"two","a":"one"}}`)
	b.Resource = json.RawMessage(`{"labels":{"a":"one","b":"two"},"type":"service"}`)
	if s.eventKey("p", a) != s.eventKey("p", b) {
		t.Fatal("JSON field order changed stable event identity")
	}
}

func TestLimitsArePartialAndPauseRetainsCheckpoint(t *testing.T) {
	t.Run("event limit", func(t *testing.T) {
		s := testStore(t)
		p := testProject()
		p.MaxEvents = 100
		p, err := s.Save("", p)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		r := readerFunc(func(_ context.Context, _ Project, run Run, _ string, _ int, _ int64) (Page, error) {
			calls++
			page := Page{Next: "more", Bytes: 100}
			for i := range 50 {
				page.Entries = append(page.Entries, testEvent(run, strings.Repeat("x", calls)+string(rune('a'+i)), "normal message"))
			}
			return page, nil
		})
		e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
		if err := e.Start(p.ID, false); err != nil {
			t.Fatal(err)
		}
		state := waitRun(t, s, p.ID)
		e.wg.Wait()
		if state.Projects[0].Run.Status != "partial" || state.Projects[0].Run.Reason != "event_limit" || state.Projects[0].Run.Processed != 100 || calls != 2 {
			t.Fatalf("limit was not partial: %+v", state.Projects[0].Run)
		}
	})
	t.Run("pause", func(t *testing.T) {
		s := testStore(t)
		p := saveTestProject(t, s)
		blocked := make(chan struct{})
		r := readerFunc(func(ctx context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
			if token == "" {
				return Page{Entries: []Event{testEvent(run, "one", "normal message")}, Next: "resume-here", Bytes: 100}, nil
			}
			close(blocked)
			<-ctx.Done()
			return Page{}, ctx.Err()
		})
		e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
		if err := e.Start(p.ID, false); err != nil {
			t.Fatal(err)
		}
		select {
		case <-blocked:
		case <-time.After(5 * time.Second):
			t.Fatal("reader did not start")
		}
		if _, err := s.Save(p.ID, p); err == nil {
			t.Fatal("edited an active scan")
		}
		e.Pause(p.ID)
		state := waitRun(t, s, p.ID)
		e.wg.Wait()
		if state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.Processed != 1 {
			t.Fatalf("pause lost progress: %+v", state)
		}
		_, cursor, err := s.begin(p.ID, true)
		if err != nil || cursor.PageToken != "resume-here" {
			t.Fatalf("pause lost checkpoint: %+v %v", cursor, err)
		}
	})
}

func TestInitialRulesRequireAuditEvidenceAndDistinguishHTTPS(t *testing.T) {
	s := testStore(t)
	event := testEvent(Run{From: time.Now().Add(-time.Hour)}, "event", "")
	event.LogName = "projects/example-production/logs/cloudaudit.googleapis.com%2Factivity"
	for _, tc := range []struct {
		payload string
		want    bool
	}{
		{`{"methodName":"v1.compute.firewalls.insert","request":{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}}`, true},
		{`{"methodName":"v1.compute.firewalls.patch","request":{"sourceRanges":["::/0"],"alloweds":[{"IPProtocol":"6","ports":["3300-3400"]}]}}`, true},
		{`{"methodName":"v1.compute.firewalls.insert","request":{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["443"]}]}}`, false},
		{`{"methodName":"v1.compute.firewalls.insert","status":{"code":7},"request":{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"all"}]}}`, false},
		{`{"methodName":"SetIamPolicy","request":{"policy":{"bindings":[{"role":"roles/owner","members":["allUsers"]}]}}}`, true},
	} {
		event.Audit = json.RawMessage(tc.payload)
		findings := s.detect("p", "run", event)
		if (len(findings) > 0) != tc.want {
			t.Fatalf("unexpected rule result for %s: %+v", tc.payload, findings)
		}
		application := event
		application.LogName = "projects/example-production/logs/app"
		if len(s.detect("p", "run", application)) > 0 {
			t.Fatal("application payload impersonated an audit log")
		}
	}
}

func TestInfrastructureCrashRecovery(t *testing.T) {
	if dir := os.Getenv("VULMAN_INFRA_CRASH_DIR"); dir != "" {
		key, err := hex.DecodeString(os.Getenv("VULMAN_INFRA_CRASH_KEY"))
		if err != nil {
			t.Fatal(err)
		}

		s, err := Open(dir, testCipher(t, key), [32]byte(key))
		if err != nil {
			t.Fatal(err)
		}

		_ = s.update(func(b *bolt.Bucket) error {
			_, record, err := s.project(b, os.Getenv("VULMAN_INFRA_CRASH_PROJECT"))
			if err != nil {
				return err
			}

			p := b.Bucket([]byte(s.fingerprint("project", record.ID)))
			record.Checkpoint.Processed = 9999
			if err := s.put(p, s.fingerprint("project", record.ID), record); err != nil {
				return err
			}

			os.Exit(42) // Simulate SIGKILL before the transaction commits.
			return nil
		})
		t.Fatal("crash hook did not run")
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
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.commit(p.ID, &cursor, Page{Next: "resume-here", Bytes: 100}, []analyzedEvent{{Key: "one"}}); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestInfrastructureCrashRecovery$") // #nosec G204 -- reexecutes this test binary with a fixed test selector.
	child.Env = append(os.Environ(), "VULMAN_INFRA_CRASH_DIR="+dir, "VULMAN_INFRA_CRASH_KEY="+hex.EncodeToString(key), "VULMAN_INFRA_CRASH_PROJECT="+p.ID)
	err = child.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 {
		t.Fatalf("unexpected child result: %v", err)
	}

	s, err = Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	state, err := s.Snapshot("", p.ID)
	if err != nil || state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.Processed != 1 {
		t.Fatalf("crash corrupted committed progress: %+v %v", state, err)
	}

	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.PageToken != "resume-here" || resumed.ID != cursor.ID {
		t.Fatalf("lost recovery cursor: %+v %v", resumed, err)
	}
}
