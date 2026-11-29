package infrastructure

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/epssdb"
	"vulman/internal/prioritypreview"
)

func TestPriorityExposureEvidenceLevelsFreshnessAndScope(t *testing.T) {
	now := time.Now().UTC()
	p := projectRecord{Project: Project{ID: "p"}, Checkpoint: &checkpoint{Run: Run{ID: "run", Rules: RulesVersion}}}
	for _, test := range []struct{ source, reachability, level string }{{"firewall", "firewall_allowed", "configuration"}, {"vpc_flow", "tcp_handshake_reported", "connection"}, {"http_lb", "http_response", "service"}} {
		f := Finding{Rule: "public_port_exposure", ObservedRun: "run", LastSeen: now, Exposure: &ExposureEvidence{Source: test.source, Protocol: "tcp", Reachability: test.reachability, Service: "web", PeerPublic: true, TLS: "unknown"}}
		if got := priorityExposureLevel(p, f, now); got != test.level {
			t.Fatal("incorrect exposure strength", got)
		}
		for _, bad := range []string{"old", "future", "run", "invalid", "revision"} {
			changed := f
			pp := p
			e := *f.Exposure
			changed.Exposure = &e
			switch bad {
			case "old":
				changed.LastSeen = now.Add(-24 * time.Hour)
			case "future":
				changed.LastSeen = now.Add(time.Hour)
			case "run":
				changed.ObservedRun = "previous"
			case "invalid":
				e.PeerPublic = false
			case "revision":
				pp.Revision++
			}
			if priorityExposureLevel(pp, changed, now) != "" {
				t.Fatal("unusable evidence accepted", bad)
			}
		}
	}
}

func TestPriorityExposurePartialCoverageRetainsOnlyCurrentPositiveEvidence(t *testing.T) {
	now := time.Now().UTC()
	p := projectRecord{Project: Project{ID: "p", Revision: 3, NeedsAssessment: true}, Checkpoint: &checkpoint{Run: Run{ID: "partial-run", Revision: 3, Rules: RulesVersion, Status: "partial"}}}
	f := Finding{Rule: "public_port_exposure", ObservedRun: "partial-run", LastSeen: now, Exposure: &ExposureEvidence{Source: "http_lb", Protocol: "tcp", Reachability: "http_response", Service: "web", PeerPublic: true, TLS: "unknown"}}
	if priorityExposureLevel(p, f, now) != "service" {
		t.Fatal("partial coverage discarded an observed service response")
	}
	p.Checkpoint.Revision = 2
	if priorityExposureLevel(p, f, now) != "" {
		t.Fatal("old settings retained verified exposure")
	}
	p.Checkpoint.Revision = 3
	p.Checkpoint.Rules = "infra-previous"
	if priorityExposureLevel(p, f, now) != "" {
		t.Fatal("obsolete rules retained verified exposure")
	}
}

func TestDeploymentExposureLinksKeepEncryptedFindingsAndArtifactRecovery(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.Criticality = "critical"
	p.Environment = "production"
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	cursor := seedDeployment(t, s, p)
	work, _, err := s.nextArtifact(p.ID, cursor)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitArtifact(p.ID, &cursor, work, artifactPage{Next: "keep-artifact-cursor", Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}, true); err != nil {
		t.Fatal(err)
	}
	// Publish a genuine normalized HTTP observation; its raw envelope is discarded.
	raw := httpExposureEvent(t, cursor.Run)
	raw.Timestamp = time.Now().UTC().Add(-time.Minute)
	normalized := s.normalizeGCPEventForRun(p.ID, cursor.Run, raw)
	detections := s.evaluateEvent(p.ID, cursor.ID, normalized)
	if len(detections) == 0 {
		t.Fatal("fixture did not establish exposure")
	}
	if err := s.update(func(root *bolt.Bucket) error {
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		if err := newFindingPublisher(s, bucket.Bucket([]byte("findings")), &record, cursor.ID).publish(detections); err != nil {
			return err
		}
		record.NeedsAssessment = false
		return s.put(bucket, s.fingerprint("project", p.ID), record)
	}); err != nil {
		t.Fatal(err)
	}
	before, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var target Finding
	for _, f := range before.Findings {
		if f.Artifact != nil {
			target = f
		}
	}
	lookup := func([]string) (epssdb.View, error) { return epssdb.View{}, nil }
	base, err := s.PreviewDeploymentPriority(p.ID, target.ID, lookup)
	if err != nil {
		t.Fatal(err)
	}
	choices, err := s.PriorityExposureOptions()
	if err != nil || len(choices) == 0 {
		t.Fatal("saved exposure missing", err)
	}
	link := choices[0].Link
	link.CVE = target.Artifact.Advisory
	options := prioritypreview.ExposureOptions{Change: &link, Confirmed: true, Binding: base.TargetBinding}
	original := encryptedProjectRecords(t, s, p.ID)
	linked, err := s.PreviewDeploymentPriority(p.ID, target.ID, lookup, options)
	if err != nil || !linked.Results[0].Components[2].Known || linked.Results[0].Components[2].Lower != 15 {
		t.Fatal("deployment exposure not linked", err)
	}
	if len(linked.ExposureLinks) != 1 || linked.ExposureLinks[0].ProjectName != p.Name {
		t.Fatal("association provenance missing")
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range original {
		if bytes.Contains([]byte(key), []byte(prioritypreview.Bucket)) {
			continue
		}
		if !bytes.Equal(value, after[key]) {
			t.Fatal("link changed published data or checkpoint", key)
		}
	}
	snapshot, err := s.Snapshot(before.Version, p.ID)
	if err != nil || snapshot.Version != before.Version || snapshot.Findings != nil {
		t.Fatal("default ordering or revisions changed", err)
	}
	bad := link
	bad.Scope = "different-cloud-project"
	if _, err := s.PreviewDeploymentPriority(p.ID, target.ID, lookup, prioritypreview.ExposureOptions{Change: &bad, Confirmed: true, Binding: base.TargetBinding}); err == nil {
		t.Fatal("scope mismatch linked")
	}
	if !reflect.DeepEqual(after, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed source validation changed records")
	}
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	restored, err := reopened.PreviewDeploymentPriority(p.ID, target.ID, lookup)
	if err != nil || !reflect.DeepEqual(linked, restored) {
		t.Fatal("linked preview did not recover", err)
	}
	// Expired observations cannot be refreshed by loading a preview.
	if err := reopened.db.Update(func(tx *bolt.Tx) error {
		bucket, _, err := reopened.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		findings := bucket.Bucket([]byte("findings"))
		key := reopened.fingerprint("finding", p.ID, link.Finding)
		var f findingRecord
		if err := reopened.get(findings, key, &f); err != nil {
			return err
		}
		f.LastSeen = time.Now().Add(-25 * time.Hour)
		return reopened.put(findings, key, f)
	}); err != nil {
		t.Fatal(err)
	}
	unknown, err := reopened.PreviewDeploymentPriority(p.ID, target.ID, lookup)
	if err != nil || unknown.Results[0].Components[2].Known || unknown.ExposureLinks[0].Status != "unavailable" {
		t.Fatal("expired evidence remained verified", err)
	}
	work, _, err = reopened.nextArtifact(p.ID, cursor)
	if err != nil || work.Record.PageToken != "keep-artifact-cursor" {
		t.Fatal("artifact recovery changed", err)
	}
	data, err := reopened.root.ReadFile(Filename)
	if err != nil || bytes.Contains(data, []byte("PRIVATE_EXPOSURE_RAW_LOG")) || bytes.Contains(data, []byte(p.Name)) || bytes.Contains(data, []byte("private-query-canary")) {
		t.Fatal("raw logs or unencrypted link metadata persisted", err)
	}
}

func TestPriorityExposureOptionsBoundedOrderingDoesNotInvalidateSavedSelections(t *testing.T) {
	s := testStore(t)
	p, err := s.Save("", testProject())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var oldest prioritypreview.Link
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		record.NeedsAssessment = false
		record.Checkpoint = &checkpoint{Run: Run{ID: "run", Status: "complete", Revision: p.Revision, Rules: RulesVersion}}
		for i := range 205 {
			id := s.fingerprint("observation-fixture", time.Unix(int64(i), 0).String())
			f := findingRecord{Finding: Finding{ID: id, Rule: "public_port_exposure", ObservedRun: "run", LastSeen: now.Add(-time.Duration(i) * time.Second), Exposure: &ExposureEvidence{Source: "http_lb", Protocol: "tcp", Reachability: "http_response", Service: "web", PeerPublic: true, TLS: "unknown"}}}
			if err := s.put(bucket.Bucket([]byte("findings")), s.fingerprint("finding", p.ID, id), f); err != nil {
				return err
			}
			oldest = prioritypreview.Link{Project: p.ID, Finding: id, Scope: s.exposureScope(record)}
		}
		return s.put(bucket, s.fingerprint("project", p.ID), record)
	}); err != nil {
		t.Fatal(err)
	}
	options, err := s.PriorityExposureOptions()
	if err != nil || len(options) != 200 {
		t.Fatal("unbounded picker", len(options), err)
	}
	for i, option := range options {
		if !option.CheckedAt.Equal(now.Add(-time.Duration(i) * time.Second)) {
			t.Fatal("newest observations not first")
		}
	}
	evidence, err := s.PriorityExposure(oldest)
	if err != nil || evidence == nil || evidence.Level != "service" {
		t.Fatal("option list truncation invalidated direct selection", err)
	}
}
