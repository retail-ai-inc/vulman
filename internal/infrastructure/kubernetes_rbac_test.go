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

func rbacEvent(t *testing.T, run Run, kind, operation string) Event {
	t.Helper()
	plural := map[string]string{"Role": "roles", "ClusterRole": "clusterroles", "RoleBinding": "rolebindings", "ClusterRoleBinding": "clusterrolebindings"}[kind]
	meta := map[string]any{"name": "private-rbac-name", "uid": "private-rbac-uid"}
	if !strings.HasPrefix(kind, "Cluster") {
		meta["namespace"] = "private-namespace"
	}
	object := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": meta}
	if strings.HasSuffix(kind, "Binding") {
		object["roleRef"] = map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}
		object["subjects"] = []map[string]string{{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "private-actor@example.invalid"}}
	} else {
		object["rules"] = []map[string]any{{"apiGroups": []string{""}, "resources": []string{"secrets"}, "verbs": []string{"get"}}}
	}
	event := auditThreatEvent(t, run, 1, "activity", map[string]any{"serviceName": "k8s.io", "methodName": "io.k8s.authorization.rbac.v1." + plural + "." + operation, "status": map[string]int{"code": 0}, "response": object, "authenticationInfo": map[string]string{"principalEmail": "private-actor@example.invalid"}})
	event.Resource = json.RawMessage(`{"type":"k8s_cluster","labels":{"project_id":"example-production","location":"private-location","cluster_name":"private-cluster"}}`)
	event = changeRBAC(t, event, func(p map[string]any) { p["serviceName"] = "k8s.io" })
	event.Timestamp = run.From.Add(time.Minute)
	return event
}

func changeRBAC(t *testing.T, event Event, fn func(map[string]any)) Event {
	t.Helper()
	var data map[string]any
	if err := json.Unmarshal(event.Audit, &data); err != nil {
		t.Fatal(err)
	}
	fn(data)
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	event.Audit = encoded
	return event
}

func TestKubernetesRBACUsesAuthoritativeObjectsAndClosedEvidence(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	for _, kind := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		for _, operation := range []string{"create", "update", "patch"} {
			event := s.normalizeGCPEventForRun("project", run, rbacEvent(t, run, kind, operation))
			if !event.valid("gcp") || !event.RBACChecked || event.RBACSkipped || event.Kubernetes == nil {
				t.Fatal("valid RBAC object was not normalized")
			}
			findings := s.evaluateEvent("project", run.ID, event)
			if len(findings) != 1 || findings[0].Rule != "kubernetes_rbac" || findings[0].Kubernetes.Kind != kind || findings[0].Score != 75 || eligibleForVerification(findings[0]) {
				t.Fatal("incorrect historical RBAC finding")
			}
			if (findings[0].Kubernetes.Scope == "cluster") != strings.HasPrefix(kind, "Cluster") {
				t.Fatal("namespace binding incorrectly called cluster-wide")
			}
			data, _ := json.Marshal(findings)
			for _, private := range []string{"private-rbac", "private-namespace", "private-cluster", "private-actor", "private-location"} {
				if strings.Contains(string(data), private) {
					t.Fatal("raw RBAC data escaped into finding")
				}
			}
		}
	}
}

func TestKubernetesRBACRejectsIncompleteFailedDryRunAndUnresolvedBindings(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour)}
	base := rbacEvent(t, run, "RoleBinding", "create")
	for _, change := range []func(map[string]any){
		func(p map[string]any) { p["status"] = map[string]int{"code": 7} },
		func(p map[string]any) { delete(p, "response") },
		func(p map[string]any) { p["request"] = map[string]any{"dryRun": []string{"All"}} },
		func(p map[string]any) {
			p["requestMetadata"] = map[string]any{"requestAttributes": map[string]string{"query": "dryRun=All"}}
		},
		func(p map[string]any) {
			p["response"].(map[string]any)["roleRef"].(map[string]any)["name"] = "custom-admin"
		},
		func(p map[string]any) { delete(p["response"].(map[string]any), "subjects") },
		func(p map[string]any) { p["response"].(map[string]any)["metadata"].(map[string]any)["uid"] = "" },
		func(p map[string]any) { p["response"].(map[string]any)["kind"] = "ClusterRole" },
	} {
		event := s.normalizeGCPEventForRun("project", run, changeRBAC(t, base, change))
		if !event.valid("gcp") || !event.RBACSkipped || event.RBACChecked || len(s.evaluateEvent("project", "run", event)) != 0 {
			t.Fatal("incomplete or unsuccessful record produced RBAC finding")
		}
	}
	for _, version := range []string{"infra-8", "infra-7"} {
		old := run
		old.Rules = version
		if s.normalizeGCPEventForRun("project", old, base).Kubernetes != nil {
			t.Fatal("legacy run gained a new detector")
		}
	}
	disabled := false
	run.KubernetesRBAC = &disabled
	if event := s.normalizeGCPEventForRun("project", run, base); event.RBACChecked || event.RBACSkipped || event.Kubernetes != nil {
		t.Fatal("disabled rule ran")
	}
}

func TestProviderNeutralKubernetesRuleClassifierIsBounded(t *testing.T) {
	rules := []kubernetesPolicyRule{{Groups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}, Verbs: []string{"escalate", "bind", "update"}}, {Groups: []string{""}, Resources: []string{"users"}, Verbs: []string{"impersonate"}}, {Groups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"create"}}}
	classes, _, ok := classifyKubernetesRules(rules)
	if !ok || !reflect.DeepEqual(classes, []string{"impersonation", "rbac_escalation", "rbac_write", "workload_control"}) {
		t.Fatal("shared rule classifications incorrect", classes)
	}
	if _, _, ok := classifyKubernetesRules(make([]kubernetesPolicyRule, 257)); ok {
		t.Fatal("unbounded role accepted")
	}
	classes, _, ok = classifyKubernetesRules([]kubernetesPolicyRule{{Groups: []string{"example.invalid"}, Resources: []string{"secrets"}, Verbs: []string{"get"}}})
	if !ok || len(classes) != 0 {
		t.Fatal("resource names from another API group matched core resources")
	}
}

func TestKubernetesRBACEncryptedAtomicReplayAndFrozenSettings(t *testing.T) {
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
	if cursor.KubernetesRBAC == nil || !*cursor.KubernetesRBAC {
		t.Fatal("new assessment did not freeze RBAC default")
	}
	raw := rbacEvent(t, cursor.Run, "ClusterRoleBinding", "create")
	batch := analyzedSecurity(s, p, cursor.Run, raw)
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	invalid := *batch[0].Security
	invalid.Schema++
	bad := append(append([]analyzedEvent{}, batch...), analyzedEvent{Key: s.fingerprint("bad-rbac-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "retry"}, bad) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed page partially committed RBAC findings")
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-rbac"}, batch); err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-rbac"}, batch); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if cursor.RBACChecked != 1 || len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 {
		t.Fatal("replay inflated RBAC findings")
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
	if err != nil || resumed.PageToken != "resume-rbac" || resumed.KubernetesRBAC == nil || !*resumed.KubernetesRBAC {
		t.Fatal("resume lost frozen RBAC policy", err)
	}
	engine := &Engine{store: s}
	if err := engine.ingest(context.Background(), p, &resumed, readerFunc(func(context.Context, Project, Run, string, int, int64) (Page, error) {
		return Page{Entries: []Event{raw}}, nil
	})); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 {
		t.Fatal("resumed ingestion duplicated RBAC finding")
	}
	inspectReplayPrivacy(t, s, []string{"private-actor@example.invalid", "private-rbac-name", "private-rbac-uid", "private-cluster", "private-namespace"})
}

func TestKubernetesRBACMigrationPreservesDisabledSettingAndOldCheckpoint(t *testing.T) {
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
	p.KubernetesRBAC = &disabled
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	cursor.Rules, cursor.KubernetesRBAC = "infra-8", nil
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
		meta.Schema = 15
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
	if err != nil || old.Rules != "infra-8" || old.KubernetesRBAC != nil {
		t.Fatal("migration changed frozen old policy", err)
	}
	old.Status = "interrupted"
	if err := s.finish(p.ID, old); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil || fresh.Rules != RulesVersion || fresh.KubernetesRBAC == nil || *fresh.KubernetesRBAC {
		t.Fatal("new policy lost explicit opt-out", err)
	}
}
