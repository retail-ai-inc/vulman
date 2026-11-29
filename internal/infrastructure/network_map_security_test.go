package infrastructure

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestMapSecurityExactIdentityCaptureRejectsForeignAndAmbiguousLocators(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	raw := podExecEvent(t, run, "create")
	ref := "//container.googleapis.com/projects/example-production/locations/private-location/clusters/private-cluster/k8s/namespaces/private-namespace/pods/private-pod"
	identity := s.mapEventIdentity("owner", raw)
	if identity == "" || identity != s.mapResourceIdentity("owner", "example-production", ref) || identity == s.mapResourceIdentity("another-owner", "example-production", ref) {
		t.Fatal("exact identity lost owner or canonical resource scope")
	}
	normalized := s.normalizeGCPEventForRun("owner", run, raw)
	findings := s.evaluateEvent("owner", "run", normalized)
	if len(findings) == 0 || findings[0].mapIdentity != identity {
		t.Fatal("direct detector lost identity")
	}
	encoded, _ := json.Marshal(findings[0])
	if bytes.Contains(encoded, []byte(identity)) || bytes.Contains(encoded, []byte("private-pod")) {
		t.Fatal("private binding leaked into finding DTO")
	}
	for _, mutate := range []func(*Event){
		func(e *Event) { e.LogName = strings.Replace(e.LogName, "example-production", "foreign-project", 1) },
		func(e *Event) {
			e.Resource = json.RawMessage(`{"type":"k8s_cluster","labels":{"project_id":"foreign-project","location":"private-location","cluster_name":"private-cluster"}}`)
		},
		func(e *Event) {
			e.Audit = json.RawMessage(`{"serviceName":"k8s.io","resourceName":"core/v1/namespaces/../pods/private-pod/exec"}`)
		},
		func(e *Event) { e.Audit = json.RawMessage(`{"serviceName":"k8s.io","resourceName":"private-pod"}`) },
	} {
		altered := raw
		mutate(&altered)
		if s.mapEventIdentity("owner", altered) != "" {
			t.Fatal("foreign or incomplete identity accepted")
		}
	}
	cloud := testEvent(run, "numeric-id", "")
	cloud.Resource = json.RawMessage(`{"type":"gce_instance","labels":{"project_id":"example-production","zone":"private-location","instance_id":"12345"}}`)
	if s.mapEventIdentity("owner", cloud) != "" {
		t.Fatal("numeric VM ID guessed from a name")
	}
	aggregate := s.findingForRule("owner", "run", normalized, RuleDefinition{ID: "authentication_failures", Window: time.Minute}, "aggregate")
	if aggregate.mapIdentity != "" {
		t.Fatal("aggregate finding inherited a single resource")
	}
}

func TestMapSecurityAtomicReadRecoveryPrivacyAndScores(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	at := time.Now().UTC()
	ref := "//container.googleapis.com/projects/example-production/locations/private-location/clusters/private-cluster/k8s/namespaces/private-namespace/pods/private-pod"
	pod := s.mapResource("pod", ref, "private", at)
	other := s.mapResource("pod", strings.Replace(ref, "private-cluster/", "other-cluster/", 1), "private", at)
	publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{pod, other}}, "")
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	raw := podExecEvent(t, cursor.Run, "create")
	event := s.normalizeGCPEventForRun(p.ID, cursor.Run, raw)
	detections := s.evaluateEvent(p.ID, cursor.ID, event)
	legacy := Finding{ID: "legacy", Rule: "secret", Severity: "HIGH", Score: 71, Resource: pod.Name}
	absent := Finding{ID: "absent", Rule: "secret", Severity: "HIGH", Score: 72, mapIdentity: s.mapResourceIdentity(p.ID, p.CloudProject, strings.Replace(ref, "private-pod", "missing-pod", 1))}
	batch := []analyzedEvent{{Key: s.eventKey(p.ID, raw), Findings: append(detections, legacy, absent), Security: &event}}
	if err = s.commit(p.ID, &cursor, Page{Next: "kept-overlay-cursor"}, batch); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	overlay, err := s.NetworkMapSecurity(p.ID)
	if err != nil || overlay.Matched != 1 || overlay.Unmatched != 2 {
		t.Fatal("unexpected exact match coverage", err, overlay.Matched, overlay.Unmatched)
	}
	for _, entry := range overlay.Findings {
		switch entry.Finding.ID {
		case detections[0].ID:
			if entry.Node != pod.ID || entry.Reason != "exact_resource" || entry.Finding.Score != detections[0].Score || !reflect.DeepEqual(entry.Finding.Priority, detections[0].Priority) {
				t.Fatal("association changed scores or inferred another cluster")
			}
		case "legacy":
			if entry.Node != "" || entry.Reason != "identity_unavailable" {
				t.Fatal("legacy short name was guessed")
			}
		case "absent":
			if entry.Node != "" || entry.Reason != "resource_not_mapped" {
				t.Fatal("absent resource was assigned to neighbor")
			}
		}
	}
	if !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("overlay read rewrote encrypted records")
	}
	prior := cursor
	bad := event
	bad.Schema = -1
	if s.commit(p.ID, &cursor, Page{Next: "bad-page"}, []analyzedEvent{{Key: "uncommitted-binding", Findings: detections}, {Key: "bad", Security: &bad}}) == nil || !reflect.DeepEqual(prior, cursor) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("identity and cursor failed to roll back atomically")
	}
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	s.Close()
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	recovered, err := s.NetworkMapSecurity(p.ID)
	if err != nil || recovered.Revision != overlay.Revision || !reflect.DeepEqual(recovered.Findings, overlay.Findings) {
		t.Fatal("overlay binding changed after recovery", err)
	}
	snapshot, err := s.Snapshot("", p.ID)
	if err != nil || snapshot.Projects[0].NetworkMap.FindingsRevision != overlay.FindingsRevision || snapshot.Projects[0].Run.Status != "interrupted" {
		t.Fatal("overlay revision or recovery checkpoint unavailable", err)
	}
	data, err := s.root.ReadFile(Filename)
	for _, canary := range []string{"private-exec-command", "private-exec-output", "private-pod", event.mapIdentity} {
		if err != nil || bytes.Contains(data, []byte(canary)) {
			t.Fatal("plaintext/raw binding data leaked", err)
		}
	}
}

func TestMapSecurityArtifactBindingAndLegacyUpgrade(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	at := time.Now().UTC()
	ref := "//container.googleapis.com/projects/example-production/locations/private-location/clusters/private-cluster/k8s/namespaces/private-namespace/apps/deployments/private-app"
	node := s.mapResource("workload", ref, "private", at)
	publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{node}}, "")
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	raw := podExecEvent(t, cursor.Run, "create")
	raw.Audit = json.RawMessage(`{"serviceName":"k8s.io","methodName":"io.k8s.apps.v1.deployments.patch","resourceName":"apps/v1/namespaces/private-namespace/deployments/private-app","status":{"code":0},"response":{"spec":{"template":{"spec":{"containers":[{"image":"` + testImage() + `","env":[{"value":"RAW_OVERLAY_MANIFEST"}]}]}}}}}`)
	images := s.deploymentImages(p, cursor.ID, raw)
	if len(images) != 1 || images[0].MapIdentity != s.mapResourceIdentity(p.ID, p.CloudProject, ref) {
		t.Fatal("deployment did not retain exact workload identity")
	}
	if err = s.commit(p.ID, &cursor, Page{}, []analyzedEvent{{Key: s.eventKey(p.ID, raw), Images: images}}); err != nil {
		t.Fatal(err)
	}
	cursor.Status = "complete"
	if err = s.prepareVerification(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	if err = s.prepareArtifacts(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	work, found, err := s.nextArtifact(p.ID, cursor)
	if err != nil || !found {
		t.Fatal("artifact work unavailable", err)
	}
	if err = s.commitArtifact(p.ID, &cursor, work, artifactPage{Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}, true); err != nil {
		t.Fatal(err)
	}
	overlay, err := s.NetworkMapSecurity(p.ID)
	if err != nil || overlay.Matched != 1 || overlay.Findings[0].Node != node.ID || overlay.Findings[0].Finding.Artifact == nil {
		t.Fatal("artifact findings not linked to exact workload", err)
	}
	// Simulate an old workspace. Its finding payload and checkpoint survive an
	// atomic schema-only upgrade, but an absent identity is never fabricated.
	if err = s.update(func(root *bolt.Bucket) error {
		project, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		findings := project.Bucket([]byte("findings"))
		key, _ := findings.Cursor().First()
		var stored findingRecord
		if err = s.get(findings, string(key), &stored); err != nil {
			return err
		}
		stored.MapIdentity = ""
		if err = s.put(findings, string(key), stored); err != nil {
			return err
		}
		var meta metadata
		if err = s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 32
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	s.Close()
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	legacy, err := s.NetworkMapSecurity(p.ID)
	if err != nil || legacy.Matched != 0 || legacy.Unmatched != 1 || legacy.Findings[0].Reason != "identity_unavailable" {
		t.Fatal("legacy artifact identity was guessed", err)
	}
	// Only recovery may rewrite the checkpoint/project. Findings themselves stay
	// byte-identical during upgrade, and no raw manifests enter the database.
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range before {
		if strings.Contains(key, "findings/") && !bytes.Equal(value, after[key]) {
			t.Fatal("legacy encrypted finding rewritten")
		}
	}
	data, _ := s.root.ReadFile(Filename)
	if bytes.Contains(data, []byte("RAW_OVERLAY_MANIFEST")) {
		t.Fatal("raw manifest persisted")
	}
}
