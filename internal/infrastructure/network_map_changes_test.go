package infrastructure

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func publishChangesFixture(t *testing.T, s *Store, p Project, batch mapBatch, logReason string) mapRecord {
	t.Helper()
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitMap(p.ID, &cursor, batch, "", 1, nil, ""); err != nil {
		t.Fatal(err)
	}
	if cursor.Status == "running" {
		if err = s.commitMap(p.ID, &cursor, mapBatch{}, "", 1, nil, logReason); err != nil {
			t.Fatal(err)
		}
	}
	return cursor
}

func TestMapChangesCompareEvidenceAndIgnoreSampleCounters(t *testing.T) {
	s := testStore(t)
	p := testProject()
	at := time.Now().UTC()
	coverage := newMapCoverage(p, Run{From: at.Add(-time.Hour), To: at})
	coverage.Stop = "complete"
	snap := &MapSnapshot{PublishedAt: at, From: coverage.From, To: at, Input: s.mapComparisonInput(p), Inventory: "complete", Logs: "complete", Coverage: coverage}
	a := s.mapResource("instance", "//compute.googleapis.com/projects/example-production/zones/a/instances/api", "private", at)
	b := s.mapResource("database", "//sqladmin.googleapis.com/projects/example-production/instances/db", "private", at)
	e := s.mapLink(a, b, "observed", "packet", "vpc_flow", at)
	e.Protocol, e.Port, e.Records = "tcp", 443, 1
	changed := a
	changed.IP, changed.Public = "8.8.8.8", true
	changed.AsOf = at.Add(time.Minute)
	sample := e
	sample.Records, sample.Bytes = 100, 900
	sample.LastSeen = at.Add(time.Minute)
	diff := compareMapSnapshots(snap, snap, []MapNode{a, b}, []MapEdge{e}, []MapNode{changed, b}, []MapEdge{sample})
	if len(diff.Nodes) != 1 || diff.Nodes[0].Status != "changed" || !diff.Nodes[0].Comparable || !slices.Equal(diff.Nodes[0].Fields, []string{"ip", "public"}) || len(diff.Edges) != 0 {
		t.Fatal("sample counters became topology changes", diff)
	}
	newNode, ok := s.mapEndpoint("public", "8.8.4.4", at)
	if !ok {
		t.Fatal("invalid endpoint fixture")
	}
	portChange := e
	portChange.Port = 80
	diff = compareMapSnapshots(snap, snap, []MapNode{a, b}, []MapEdge{e}, []MapNode{a, b, newNode}, []MapEdge{portChange})
	if len(diff.Nodes) != 1 || diff.Nodes[0].Status != "first_observed" || !diff.Nodes[0].Comparable || len(diff.Edges) != 1 || !slices.Equal(diff.Edges[0].Fields, []string{"port"}) {
		t.Fatal("new observations or changed port evidence missing", diff)
	}

	partial := *snap
	partial.Logs = "limit"
	diff = compareMapSnapshots(snap, &partial, []MapNode{a, b}, []MapEdge{e}, []MapNode{a}, nil)
	if !diff.InventoryComparable || diff.LogsComparable || len(diff.Edges) != 1 || diff.Edges[0].Status != "not_observed" || diff.Edges[0].Comparable || diff.Nodes[0].Status != "not_observed" {
		t.Fatal("partial sample asserted a deletion or complete coverage", diff)
	}
	other := *snap
	p.LookbackDays = 7
	other.Input = s.mapComparisonInput(p)
	diff = compareMapSnapshots(snap, &other, []MapNode{a}, nil, nil, nil)
	if diff.Status != "settings_changed" || len(diff.Nodes) != 0 {
		t.Fatal("unlike lookbacks were compared")
	}
	p.LookbackDays = 3
	p.Sources = []string{"application", "audit"}
	if other.Input == s.mapComparisonInput(p) || snap.Input != s.mapComparisonInput(p) {
		t.Fatal("source order changed comparison identity")
	}
	partial = *snap
	partial.Coverage = nil
	if compareMapSnapshots(snap, &partial, nil, nil, nil, nil).InventoryComparable {
		t.Fatal("legacy coverage was invented")
	}
}

func TestMapChangesPublishRecoverRetainAndRetireAtomically(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	original := encryptedProjectRecords(t, s, p.ID)
	at := time.Now().UTC()
	a := s.mapResource("instance", "//compute.googleapis.com/projects/example-production/zones/a/instances/CHANGE_PRIVATE_CANARY", "private", at)
	b := s.mapResource("database", "//sqladmin.googleapis.com/projects/example-production/instances/db", "private", at)
	e := s.mapLink(a, b, "configured", "backend", "inventory", at)
	e.From, e.To = a.Resource, b.Resource
	first := publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{a, b}, Edges: []MapEdge{e}}, "")
	view, err := s.NetworkMap(p.ID)
	if err != nil || view.Changes == nil || view.Changes.Status != "baseline_unavailable" {
		t.Fatal("first publication invented baseline", err)
	}
	old := a
	a.Name = "updated-name"
	second := publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{a}}, "limit")
	view, err = s.NetworkMap(p.ID)
	if err != nil || view.Changes.Status != "compared" || len(view.Changes.Nodes) != 2 || len(view.Changes.Edges) != 1 {
		t.Fatal("missing bounded before/after changes", err)
	}
	if second.Previous != first.Active || view.Changes.Previous.PublishedAt != first.PublishedAt || view.Changes.Current.PublishedAt != second.PublishedAt {
		t.Fatal("wrong baseline")
	}
	if !slices.ContainsFunc(view.Changes.Nodes, func(c MapNodeChange) bool {
		return c.ID == a.ID && c.Before != nil && c.Before.Name == old.Name && c.After.Name == a.Name
	}) {
		t.Fatal("before/after evidence lost")
	}
	frozen := view.Changes
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	failed := errors.New("force transaction rollback")
	if err = s.update(func(root *bolt.Bucket) error {
		project, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		next, err := s.networkMap(project, p.ID)
		if err != nil {
			return err
		}
		next.Inventory, next.Logs = "complete", "complete"
		if err = s.publishMap(project, &next); err != nil {
			return err
		}
		if err = s.put(project, s.fingerprint("network-map", p.ID), next); err != nil {
			return err
		}
		return failed
	}); !errors.Is(err, failed) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("publication rotated generations outside transaction", err)
	}
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	view, err = s.NetworkMap(p.ID)
	if err != nil || view.Summary.Status != "interrupted" || !reflect.DeepEqual(frozen, view.Changes) {
		t.Fatal("interruption changed published comparison", err)
	}
	_, cursor, err = s.beginMap(p.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitMap(p.ID, &cursor, mapBatch{Nodes: []MapNode{a, b}, Edges: []MapEdge{e}}, "", 1, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err = s.commitMap(p.ID, &cursor, mapBatch{}, "", 1, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err = s.db.View(func(tx *bolt.Tx) error {
		project, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		if project.Bucket([]byte(first.Active)) != nil || project.Bucket([]byte(second.Active)) == nil || project.Bucket([]byte(cursor.Active)) == nil {
			t.Fatal("retention is not exactly latest two publications")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for k, v := range original {
		if !bytes.Equal(v, after[k]) {
			t.Fatal("unrelated encrypted record changed", k)
		}
	}
	data, err := s.root.ReadFile(Filename)
	if err != nil || bytes.Contains(data, []byte("CHANGE_PRIVATE_CANARY")) || bytes.Contains(data, []byte("updated-name")) {
		t.Fatal("snapshot plaintext leaked", err)
	}
	p.CloudProject = "another-project"
	if _, err = s.Save(p.ID, p); err != nil {
		t.Fatal(err)
	}
	if err = s.db.View(func(tx *bolt.Tx) error {
		project, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		for _, generation := range []string{second.Active, cursor.Active} {
			if project.Bucket([]byte(generation)) != nil {
				t.Fatal("scope reset retained previous snapshot")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMapChangesLegacyUpgradeKeepsGraphAndEstablishesNewBaseline(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	at := time.Now().UTC()
	node := s.mapResource("network", "//compute.googleapis.com/projects/example-production/global/networks/private", "", at)
	first := publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{node}}, "")
	if err := s.update(func(root *bolt.Bucket) error {
		project, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		legacy := first
		legacy.Snapshot, legacy.Baseline = nil, nil
		legacy.Previous, legacy.Input = "", ""
		if err = s.put(project, s.fingerprint("network-map", p.ID), legacy); err != nil {
			return err
		}
		var meta metadata
		if err = s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 31
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	s.Close()
	var err error
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	view, err := s.NetworkMap(p.ID)
	if err != nil || len(view.Nodes) != 1 || view.Changes.Status != "baseline_unavailable" {
		t.Fatal("upgrade lost legacy encrypted graph", err)
	}
	publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{node}}, "")
	view, err = s.NetworkMap(p.ID)
	if err != nil || view.Changes.Status != "baseline_unavailable" {
		t.Fatal("legacy metadata became invented baseline", err)
	}
	publishChangesFixture(t, s, p, mapBatch{Nodes: []MapNode{node}}, "")
	view, err = s.NetworkMap(p.ID)
	if err != nil || view.Changes.Status != "compared" || len(view.Changes.Nodes) != 0 {
		t.Fatal("new baseline failed", err)
	}
}
