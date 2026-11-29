package infrastructure

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestMapUnknownBackendIsOnlyAClientToValidatedLoadBalancerObservation(t *testing.T) {
	s := testStore(t)
	run := Run{From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC(), Rules: RulesVersion}
	raw := changeHTTPExposure(t, httpExposureEvent(t, run), func(request map[string]any) { delete(request, "serverIp") })
	batch := s.mapFlowBatch("project", run, raw)
	if batch.Skipped != 0 || !batch.UnknownBackend || len(batch.Nodes) != 2 || len(batch.Edges) != 1 {
		t.Fatal("valid frontend observation lost")
	}
	edge := batch.Edges[0]
	if edge.Kind != "observed" || edge.Relation != "http_frontend" || edge.Port != 0 || edge.Role != "unknown" || batch.Nodes[1].Kind != "forwarding_rule" || batch.Nodes[1].IP != "" {
		t.Fatal("frontend observation invented backend identity or transport")
	}
	if slices.ContainsFunc(batch.Edges, func(edge MapEdge) bool { return edge.Relation == "handles" || edge.Relation == "backend" }) {
		t.Fatal("unknown backend acquired an inferred route")
	}
	encoded, _ := json.Marshal(batch)
	for _, secret := range []string{"private-query-canary", "PRIVATE_EXPOSURE_RAW_LOG", "requestUrl", "httpRequest"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("raw data escaped normalization")
		}
	}
	raw = changeHTTPExposure(t, raw, func(request map[string]any) { request["serverIp"] = "invalid" })
	bad := s.mapFlowBatch("project", run, raw)
	if bad.SkipReason != "invalid_server_address" || bad.Skipped != 1 || bad.UnknownBackend {
		t.Fatal("malformed backend address acquired a fallback")
	}
	raw.LogName = "projects/other-project/logs/requests"
	if s.mapHTTPBatch("project", raw).Skipped != 1 {
		t.Fatal("foreign envelope became a frontend observation")
	}
}

func TestMapCoverageCountersCommitAtomicallyAndDeduplicateAcrossRecovery(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	asset := mapFixtureAsset(t, "compute.googleapis.com/Network", "//compute.googleapis.com/projects/example-production/global/networks/private", `{}`, cursor.Run.To)
	page := mapBatch{Assets: []mapInventoryAsset{{Key: "inventory-resource", Nodes: asset.Nodes, Edges: asset.Edges}, {Key: "bad-asset", SkipReason: "inventory_data"}}}
	if err := s.commitMap(p.ID, &cursor, page, "next-inventory", 100, nil, "partial"); err != nil {
		t.Fatal(err)
	}
	if err := s.resetMapToken(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.commitMap(p.ID, &cursor, page, "", 100, nil, ""); err != nil {
		t.Fatal(err)
	}
	if count := cursor.Coverage.Sources["inventory"]; count.Read != 2 || count.Mapped != 1 || count.Skipped != 1 || cursor.Progress.Skipped != 1 {
		t.Fatal("inventory replay inflated coverage")
	}
	unknown := changeHTTPExposure(t, httpExposureEvent(t, cursor.Run), func(request map[string]any) { delete(request, "serverIp") })
	unknown.Timestamp = cursor.Run.To.Add(-time.Minute)
	invalid := changeHTTPExposure(t, unknown, func(request map[string]any) { request["serverIp"] = "invalid" })
	invalid.InsertID = "invalid-server"
	before, prior := encryptedProjectRecords(t, s, p.ID), cursor
	foreign := unknown
	foreign.LogName = "projects/other-project/logs/requests"
	if s.commitMap(p.ID, &cursor, mapBatch{}, "rollback", 100, []Event{unknown, foreign}, "") == nil || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) || !reflect.DeepEqual(prior, cursor) {
		t.Fatal("failed page changed coverage or graph")
	}
	if err := s.commitMap(p.ID, &cursor, mapBatch{}, "next-logs", 100, []Event{unknown, invalid}, ""); err != nil {
		t.Fatal(err)
	}
	dir, aead, key, runID, stage := s.root.Name(), s.aead, s.indexKey, cursor.Run.ID, cursor.Stage
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, cursor, err = s.beginMap(p.ID, true)
	if err != nil || cursor.Run.ID != runID || cursor.Stage != stage || cursor.Token != "next-logs" {
		t.Fatal("coverage recovery lost continuation", err)
	}
	if err := s.resetMapToken(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.commitMap(p.ID, &cursor, mapBatch{}, "", 100, []Event{unknown, invalid}, ""); err != nil {
		t.Fatal(err)
	}
	view, err := s.NetworkMap(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	count := view.Summary.Coverage.Sources["http_lb"]
	if count.Read != 2 || count.Mapped != 1 || count.Skipped != 1 || count.UnknownBackend != 1 || view.Summary.Progress.Records != 2 || view.Summary.Coverage.Skips["invalid_server_address"] != 1 || view.Summary.Coverage.Stop != "skipped_entries" {
		t.Fatal("log replay inflated or misclassified coverage")
	}
	// Legacy maps remain readable with explicitly unavailable detailed coverage.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		record, err := s.networkMap(bucket, p.ID)
		if err != nil {
			return err
		}
		record.Coverage = nil
		return s.put(bucket, s.fingerprint("network-map", p.ID), record)
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := s.NetworkMap(p.ID)
	if err != nil || legacy.Summary.Coverage != nil || !reflect.DeepEqual(legacy.Nodes, view.Nodes) || !reflect.DeepEqual(legacy.Edges, view.Edges) {
		t.Fatal("legacy map was rewritten or assigned invented counters", err)
	}
}
