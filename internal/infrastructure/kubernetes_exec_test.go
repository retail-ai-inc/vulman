package infrastructure

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func podExecEvent(t *testing.T, run Run, operation string) Event {
	t.Helper()
	event := rbacEvent(t, run, "Role", "create")
	event.Labels = map[string]string{"command.gke.io/command": "private-exec-command"}
	return changeRBAC(t, event, func(p map[string]any) {
		p["methodName"] = "io.k8s.core.v1.pods.exec." + operation
		p["resourceName"] = "core/v1/namespaces/private-namespace/pods/private-pod/exec"
		p["authorizationInfo"] = []any{map[string]any{"permission": p["methodName"], "granted": true}}
		p["request"] = map[string]any{"command": []string{"private-exec-command"}, "stdin": true}
		p["response"] = map[string]string{"private": "private-exec-output"}
	})
}

func TestKubernetesExecPortableClassificationAndClosedEvidence(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	for _, operation := range []string{"create", "get"} {
		for _, outcome := range []string{"authorized_request", "denied_request", "failed_request", "unknown"} {
			raw := podExecEvent(t, run, operation)
			raw = changeRBAC(t, raw, func(p map[string]any) {
				switch outcome {
				case "denied_request":
					p["status"] = map[string]int{"code": 7}
				case "failed_request":
					p["status"] = map[string]int{"code": 13}
				case "unknown":
					delete(p, "authorizationInfo")
				}
			})
			event := s.normalizeGCPEventForRun("project", run, raw)
			if !event.valid("gcp") || !event.ExecChecked || event.ExecSkipped || event.Exec == nil || event.Exec.Outcome != outcome {
				t.Fatal("incorrect exec evidence", operation, outcome)
			}
			findings := s.evaluateEvent("project", "run", event)
			if len(findings) != 1 || findings[0].Rule != "kubernetes_exec" || findings[0].Score != 40 || findings[0].Category != "administrative_activity" || eligibleForVerification(findings[0]) {
				t.Fatal("exec request misclassified as confirmed vulnerability")
			}
			data, _ := json.Marshal(findings)
			if strings.Contains(string(data), "private-") {
				t.Fatal("raw exec data escaped into evidence")
			}
		}
	}
	for _, change := range []kubernetesExecRequest{
		{Resource: "pods", Subresource: "attach", Operation: "create", Decision: "allow"},
		{Resource: "pods", Subresource: "exec", Operation: "delete", Decision: "allow"},
		{Resource: "pods", Subresource: "exec", Operation: "get", Decision: "raw-private-value"},
	} {
		if _, ok := classifyKubernetesExec(change); ok {
			t.Fatal("portable classifier accepted unsupported operation")
		}
	}
}

func TestKubernetesExecRejectsMalformedRecordsAndPreservesOldRules(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	base := podExecEvent(t, run, "create")
	for _, change := range []func(map[string]any){
		func(p map[string]any) { p["resourceName"] = "core/v1/namespaces/ns/pods/pod/attach" },
		func(p map[string]any) { p["resourceName"] = "core/v1/namespaces/ns/pods/pod/exec?command=private" },
		func(p map[string]any) { delete(p, "resourceName") },
		func(p map[string]any) { p["resourceName"] = "core/v1/namespaces/../pods/pod/exec" },
		func(p map[string]any) { p["request"] = map[string]string{"dryRun": "All"} },
		func(p map[string]any) { p["@type"] = "private-type" },
		func(p map[string]any) { p["methodName"] = "io.k8s.core.v1.pods.exec.delete" },
		func(p map[string]any) {
			p["requestMetadata"] = map[string]any{"requestAttributes": map[string]string{"query": "dryRun=All"}}
		},
	} {
		event := s.normalizeGCPEventForRun("project", run, changeRBAC(t, base, change))
		if !event.valid("gcp") || !event.ExecSkipped || event.ExecChecked || len(s.evaluateEvent("project", "run", event)) != 0 {
			t.Fatal("incomplete exec record produced finding")
		}
	}
	for _, change := range []func(*Event){
		func(e *Event) { e.Resource = json.RawMessage(`{"type":"k8s_cluster","labels":{}}`) },
		func(e *Event) { e.Labels = map[string]string{"command.gke.io/dryRun": "All"} },
	} {
		raw := base
		change(&raw)
		event := s.normalizeGCPEventForRun("project", run, raw)
		if !event.ExecSkipped || event.Exec != nil {
			t.Fatal("partial or dry-run record was assessed")
		}
	}
	for _, version := range []string{"infra-9", "infra-8", "infra-7"} {
		old := run
		old.Rules = version
		event := s.normalizeGCPEventForRun("project", old, base)
		if event.Exec != nil || event.ExecChecked || event.ExecSkipped {
			t.Fatal("new rule applied to old checkpoint")
		}
	}
	disabled := false
	run.KubernetesExec = &disabled
	if event := s.normalizeGCPEventForRun("project", run, base); event.Exec != nil || event.ExecChecked || event.ExecSkipped {
		t.Fatal("disabled rule still evaluated")
	}
}

func TestKubernetesExecAuthorizationRequiresMatchingPermissionAndTarget(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	for _, authorization := range []any{
		[]any{map[string]any{"permission": "unrelated.permission", "granted": true}},
		[]any{map[string]any{"permission": "io.k8s.core.v1.pods.exec.create", "resource": "unrelated-resource", "granted": true}},
		[]any{map[string]any{"permission": "io.k8s.core.v1.pods.exec.create"}},
	} {
		raw := changeRBAC(t, podExecEvent(t, run, "create"), func(p map[string]any) { p["authorizationInfo"] = authorization })
		event := s.normalizeGCPEventForRun("project", run, raw)
		if event.Exec == nil || event.Exec.Outcome != "unknown" {
			t.Fatal("unrelated or absent authorization was treated as granted")
		}
	}
}

func TestKubernetesExecEncryptedAtomicReplayAndFrozenSettings(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	if cursor.KubernetesExec == nil || !*cursor.KubernetesExec {
		t.Fatal("new assessment did not freeze exec default")
	}
	forged := cursor
	disabled := false
	forged.KubernetesExec = &disabled
	if err := s.commit(p.ID, &forged, Page{}, nil); err == nil {
		t.Fatal("checkpoint accepted a changed exec policy")
	}
	raw := podExecEvent(t, cursor.Run, "create")
	batch := analyzedSecurity(s, p, cursor.Run, raw)
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	invalid := *batch[0].Security
	invalid.Schema++
	bad := append(append([]analyzedEvent{}, batch...), analyzedEvent{Key: s.fingerprint("bad-exec-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "retry"}, bad) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed page partially committed exec findings")
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-exec"}, batch); err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-exec"}, batch); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if cursor.ExecChecked != 1 || len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 {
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
	if err != nil || resumed.PageToken != "resume-exec" || resumed.KubernetesExec == nil || !*resumed.KubernetesExec {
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
	inspectReplayPrivacy(t, s, []string{"private-actor@example.invalid", "private-exec-command", "private-exec-output", "private-pod", "private-cluster", "private-namespace"})
}

func TestKubernetesExecMigrationPreservesDisabledSettingAndOldCheckpoint(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	p := testProject()
	disabled := false
	p.KubernetesExec = &disabled
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	cursor.Rules, cursor.KubernetesExec = "infra-9", nil
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint = &cursor
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 16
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
	t.Cleanup(func() { _ = s.Close() })
	after := encryptedProjectRecords(t, s, p.ID)
	for k, v := range before {
		if k != s.fingerprint("project", p.ID) && !reflect.DeepEqual(v, after[k]) {
			t.Fatal("migration rewrote unrelated encrypted records")
		}
	}
	_, old, err := s.begin(p.ID, true)
	if err != nil || old.Rules != "infra-9" || old.KubernetesExec != nil {
		t.Fatal("migration changed frozen old policy", err)
	}
	old.Status = "interrupted"
	if err := s.finish(p.ID, old); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil || fresh.Rules != RulesVersion || fresh.KubernetesExec == nil || *fresh.KubernetesExec {
		t.Fatal("new policy lost explicit opt-out", err)
	}
}
