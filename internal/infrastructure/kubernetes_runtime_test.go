package infrastructure

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func runtimeEvent(t *testing.T, run Run, argv ...string) Event {
	t.Helper()
	return changeRBAC(t, podExecEvent(t, run, "create"), func(p map[string]any) {
		p["request"] = map[string]any{"command": argv}
	})
}

func TestKubernetesRuntimePortableSignalsAndLimits(t *testing.T) {
	for _, tc := range []struct {
		argv     []string
		signal   string
		assessed bool
	}{
		{[]string{"nsenter", "--target=1", "--mount", "--", "/bin/sh"}, "pid1_namespace_entry", true},
		{[]string{"/usr/bin/nsenter", "-t", "1", "-m", "/bin/sh"}, "pid1_namespace_entry", true},
		{[]string{"cat", "/var/run/secrets/kubernetes.io/serviceaccount/token"}, "service_account_token_read", true},
		{[]string{"/bin/head", "--", "/run/secrets/kubernetes.io/serviceaccount/token"}, "service_account_token_read", true},
		{[]string{"setenforce", "0"}, "selinux_disable", true},
		{[]string{"/sbin/auditctl", "-e", "0"}, "audit_disable", true},
		{[]string{"echo", "nsenter --target=1 --mount"}, "", true},
		{[]string{"nsenter", "--", "echo", "--target=1", "--mount"}, "", true},
		{[]string{"cat", "--help", "/run/secrets/kubernetes.io/serviceaccount/token"}, "", true},
		{[]string{"head", "-n", "/run/secrets/kubernetes.io/serviceaccount/token"}, "", true},
		{[]string{"setenforce", "1"}, "", true},
		{[]string{"auditctl", "-s"}, "", true},
		{[]string{"nsenter", "-t", "1", "--target=2", "-m"}, "", false},
		{[]string{"sh", "-c", "setenforce 0"}, "", false},
		{[]string{"/custom/nsenter", "-t1", "-m"}, "", false},
		{[]string{"cat", strings.Repeat("x", 2049)}, "", false},
		{[]string{"cat", "private\ntext"}, "", false},
		{make([]string, 65), "", false},
		{nil, "", false},
	} {
		signal, assessed := classifyKubernetesRuntime(tc.argv)
		if signal != tc.signal || assessed != tc.assessed {
			t.Fatal("incorrect bounded command classification")
		}
	}
}

func TestKubernetesRuntimeGCPAdapterAndIndependentRules(t *testing.T) {
	s := testStore(t)
	disabled := false
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), KubernetesExec: &disabled}
	for _, tc := range []struct {
		argv  []string
		rule  string
		score int
	}{
		{[]string{"nsenter", "-t1", "-m"}, "kubernetes_runtime_namespace_entry", 70},
		{[]string{"cat", "/run/secrets/kubernetes.io/serviceaccount/token"}, "kubernetes_runtime_token_read", 75},
		{[]string{"auditctl", "-e", "0"}, "kubernetes_runtime_defense_evasion", 80},
	} {
		event := s.normalizeGCPEventForRun("project", run, runtimeEvent(t, run, tc.argv...))
		findings := s.evaluateEvent("project", "run", event)
		if !event.valid("gcp") || !event.RuntimeChecked || event.RuntimeSkipped || event.Exec != nil || len(findings) != 1 || findings[0].Rule != tc.rule || findings[0].Score != tc.score || findings[0].Runtime == nil || eligibleForVerification(findings[0]) {
			t.Fatal("runtime audit signal incorrectly normalized")
		}
		data, _ := json.Marshal(findings)
		if strings.Contains(string(data), `"`+tc.argv[0]+`"`) || strings.Contains(string(data), "private-") || strings.Contains(string(data), "/run/secrets/") {
			t.Fatal("command or raw identifiers escaped into evidence")
		}
	}
	raw := runtimeEvent(t, run, "setenforce", "0")
	for _, version := range []string{"infra-10", "infra-9", "infra-8"} {
		old := run
		old.Rules = version
		event := s.normalizeGCPEventForRun("project", old, raw)
		if event.Runtime != nil || event.RuntimeChecked || event.RuntimeSkipped {
			t.Fatal("old checkpoint acquired new detection semantics")
		}
	}
	run.KubernetesRuntime = &KubernetesRuntimeSettings{NamespaceEntry: true, TokenRead: true}
	event := s.normalizeGCPEventForRun("project", run, raw)
	if !event.RuntimeChecked || event.Runtime != nil {
		t.Fatal("disabled defense-evasion rule produced a finding")
	}
	// Generic pod-exec and runtime evidence must keep independent identities.
	run.KubernetesRuntime, run.KubernetesExec = nil, nil
	event = s.normalizeGCPEventForRun("project", run, raw)
	findings := s.evaluateEvent("project", "run", event)
	if !event.valid("gcp") || len(findings) != 2 || event.EvidenceKey == event.RuntimeKey || findings[0].ID == findings[1].ID {
		t.Fatal("generic exec and runtime identities interfered")
	}
}

func TestKubernetesRuntimeArgumentsAndUnassessedCoverage(t *testing.T) {
	s := testStore(t)
	disabled := false
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), KubernetesExec: &disabled}
	base := runtimeEvent(t, run, "setenforce", "0")
	for _, change := range []func(map[string]any){
		func(p map[string]any) { p["status"] = map[string]int{"code": 7} },
		func(p map[string]any) { delete(p, "authorizationInfo") },
		func(p map[string]any) { p["request"] = map[string]any{"command": []string{"sh", "-c", "setenforce 0"}} },
		func(p map[string]any) { p["request"] = map[string]any{"command": "setenforce 0"} },
		func(p map[string]any) { delete(p, "request") },
		func(p map[string]any) {
			p["requestMetadata"] = map[string]any{"requestAttributes": map[string]string{"query": "command=echo&command=hello"}}
		},
	} {
		event := s.normalizeGCPEventForRun("project", run, changeRBAC(t, base, change))
		if !event.valid("gcp") || !event.RuntimeSkipped || event.RuntimeChecked || event.Runtime != nil {
			t.Fatal("unassessed input was treated as clean runtime coverage")
		}
	}
	query := url.Values{"command": []string{"setenforce", "0"}}.Encode()
	raw := changeRBAC(t, base, func(p map[string]any) {
		delete(p, "request")
		p["requestMetadata"] = map[string]any{"requestAttributes": map[string]string{"query": query}}
	})
	if event := s.normalizeGCPEventForRun("project", run, raw); event.Runtime == nil || event.Runtime.Source != "exec_query" {
		t.Fatal("structured query arguments not assessed")
	}
	raw = changeRBAC(t, base, func(p map[string]any) { delete(p, "request") })
	raw.Labels = map[string]string{"command.gke.io/command": `["setenforce","0"]`}
	if event := s.normalizeGCPEventForRun("project", run, raw); event.Runtime == nil || event.Runtime.Source != "exec_label_argv" {
		t.Fatal("structured JSON label arguments not assessed")
	}
	run.KubernetesRuntime = &KubernetesRuntimeSettings{}
	if event := s.normalizeGCPEventForRun("project", run, base); event.RuntimeChecked || event.RuntimeSkipped || event.Runtime != nil {
		t.Fatal("all runtime rules disabled but input still evaluated")
	}
}

func TestKubernetesRuntimeEncryptedAtomicReplayAndFrozenSettings(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := testProject()
	disabled := false
	p.KubernetesExec = &disabled
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	if cursor.KubernetesRuntime == nil || !cursor.KubernetesRuntime.enabled() {
		t.Fatal("new assessment did not freeze exec default")
	}
	forged := cursor
	forged.KubernetesRuntime = &KubernetesRuntimeSettings{}
	if err := s.commit(p.ID, &forged, Page{}, nil); err == nil {
		t.Fatal("checkpoint accepted a changed exec policy")
	}
	raw := runtimeEvent(t, cursor.Run, "setenforce", "0")
	batch := analyzedSecurity(s, p, cursor.Run, raw)
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	invalid := *batch[0].Security
	invalid.Schema++
	bad := append(append([]analyzedEvent{}, batch...), analyzedEvent{Key: s.fingerprint("bad-runtime-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "retry"}, bad) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed page partially committed exec findings")
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-runtime"}, batch); err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-runtime"}, batch); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if cursor.RuntimeChecked != 1 || len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 {
		t.Fatal("replay inflated exec findings")
	}
	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.PageToken != "resume-runtime" || resumed.KubernetesRuntime == nil || !resumed.KubernetesRuntime.enabled() {
		t.Fatal("resume lost frozen exec policy", err)
	}
	engine := &Engine{store: s}
	if err := engine.ingest(context.Background(), p, &resumed, readerFunc(func(context.Context, Project, Run, string, int, int64) (Page, error) {
		return Page{Entries: []Event{raw}}, nil
	})); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 {
		t.Fatal("resumed ingestion duplicated exec finding")
	}
	inspectReplayPrivacy(t, s, []string{"private-actor@example.invalid", "private-exec-command", "setenforce", "private-exec-output", "private-pod", "private-cluster", "private-namespace"})
}

func TestKubernetesRuntimeMigrationPreservesRecordsAndOldCheckpoint(t *testing.T) {
	for _, explicitOptOut := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "disabled"}[explicitOptOut], func(t *testing.T) {
			dir, key := t.TempDir(), [32]byte{}
			if _, err := rand.Read(key[:]); err != nil {
				t.Fatal(err)
			}
			s, err := Open(dir, testCipher(t, key[:]), key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			p := testProject()
			if explicitOptOut {
				p.KubernetesRuntime = &KubernetesRuntimeSettings{}
			}
			p, err = s.Save("", p)
			if err != nil {
				t.Fatal(err)
			}
			_, cursor, err := s.begin(p.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			raw := podExecEvent(t, cursor.Run, "create")
			if err := s.commit(p.ID, &cursor, Page{Next: "old-runtime-cursor"}, analyzedSecurity(s, p, cursor.Run, raw)); err != nil {
				t.Fatal(err)
			}
			cursor.Rules, cursor.KubernetesRuntime = "infra-10", nil
			cursor.RuntimeChecked, cursor.RuntimeSkipped = 0, 0
			if err := s.db.Update(func(tx *bolt.Tx) error {
				root := tx.Bucket([]byte("infrastructure-v1"))
				bucket, record, err := s.project(root, p.ID)
				if err != nil {
					return err
				}
				record.Checkpoint, record.NeedsAssessment = &cursor, false
				if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
					return err
				}
				var meta metadata
				if err := s.get(root, "metadata", &meta); err != nil {
					return err
				}
				meta.Schema = 17
				return s.put(root, "metadata", meta)
			}); err != nil {
				t.Fatal(err)
			}
			before := encryptedProjectRecords(t, s, p.ID)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(dir, testCipher(t, key[:]), key)
			if err != nil {
				t.Fatal(err)
			}
			after := encryptedProjectRecords(t, s, p.ID)
			for key, value := range before {
				if key != s.fingerprint("project", p.ID) && !reflect.DeepEqual(value, after[key]) {
					t.Fatal("migration rewrote unrelated encrypted records")
				}
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || len(state.Findings) != 1 || !state.Projects[0].NeedsAssessment {
				t.Fatal("migration lost findings or fresh-assessment notice")
			}
			_, old, err := s.begin(p.ID, true)
			if err != nil || old.Rules != "infra-10" || old.KubernetesRuntime != nil || old.PageToken != "old-runtime-cursor" {
				t.Fatal("migration changed frozen old work")
			}
			positive := runtimeEvent(t, old.Run, "setenforce", "0")
			if err := s.commit(p.ID, &old, Page{}, analyzedSecurity(s, p, old.Run, positive)); err != nil || old.RuntimeChecked != 0 {
				t.Fatal("old run acquired runtime policy")
			}
			old.Status = "interrupted"
			if err := s.finish(p.ID, old); err != nil {
				t.Fatal(err)
			}
			_, fresh, err := s.begin(p.ID, false)
			if err != nil || fresh.KubernetesRuntime == nil || fresh.KubernetesRuntime.enabled() == explicitOptOut {
				t.Fatal("new run lost default or explicit opt-out")
			}
		})
	}
}
