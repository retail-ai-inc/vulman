package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"vulman/internal/cloudconnection"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/oauth2"
)

func mapFixtureAsset(t *testing.T, kind, name, data string, at time.Time) mapBatch {
	t.Helper()
	a := mapAsset{Name: name, Type: kind}
	a.Resource.Data = json.RawMessage(data)
	batch, ok := normalizeMapAsset("example-production", a, at)
	if !ok {
		t.Fatal("fixture asset rejected")
	}
	return batch
}

func TestMapInventoryNormalizesRelationshipsWithoutManifestsOrSecrets(t *testing.T) {
	s := testStore(t)
	at := time.Now().UTC()
	name := "//compute.googleapis.com/projects/example-production/zones/asia-northeast1-a/instances/api"
	batch := s.mapInventoryIDs(mapFixtureAsset(t, "compute.googleapis.com/Instance", name, `{"metadata":{"items":[{"key":"startup-script","value":"PRIVATE_VM_SECRET"}]},"networkInterfaces":[{"networkIP":"10.2.0.4","network":"https://www.googleapis.com/compute/v1/projects/example-production/global/networks/private","subnetwork":"projects/example-production/regions/asia-northeast1/subnetworks/app","accessConfigs":[{"natIP":"8.8.8.8"}]}]}`, at))
	if len(batch.Nodes) != 5 || len(batch.Edges) != 4 {
		t.Fatal("missing normalized topology", len(batch.Nodes), len(batch.Edges))
	}
	for _, n := range batch.Nodes {
		if !validMapNode(n) {
			t.Fatal("invalid normalized node")
		}
	}
	for _, e := range batch.Edges {
		if !validMapEdge(e) || e.Kind != "configured" {
			t.Fatal("inventory became traffic evidence")
		}
	}
	data, _ := json.Marshal(batch)
	if bytes.Contains(data, []byte("PRIVATE_VM_SECRET")) || bytes.Contains(data, []byte("metadata")) {
		t.Fatal("raw resource fields retained")
	}
	pod := s.mapInventoryIDs(mapFixtureAsset(t, "k8s.io/Pod", "//container.googleapis.com/projects/example-production/zones/asia-northeast1-a/clusters/payments/k8s/namespaces/prod/pods/api-123", `{"spec":{"containers":[{"env":[{"name":"TOKEN","value":"PRIVATE_POD_SECRET"}]}]},"status":{"podIP":"10.4.0.2"}}`, at))
	if pod.Nodes[0].Namespace != "prod" || !strings.Contains(pod.Nodes[0].Cluster, "/locations/") {
		t.Fatal("Kubernetes hierarchy missing")
	}
	data, _ = json.Marshal(pod)
	if bytes.Contains(data, []byte("PRIVATE_POD_SECRET")) {
		t.Fatal("pod environment was retained")
	}
	if mapCanonical("example-production", "//compute.googleapis.com/projects/other-project/global/networks/private") != "" || mapCanonical("example-production", "//compute.googleapis.com/projects/example-production/global/networks/../private") != "" {
		t.Fatal("foreign or traversing resource accepted")
	}
}

func TestMapReadAllowlistRejectsMutationsAndScopeChanges(t *testing.T) {
	at := time.Now().UTC()
	query := url.Values{"contentType": {"RESOURCE"}, "pageSize": {strconv.Itoa(mapAssetPageSize)}, "assetTypes": mapAssetTypes, "fields": {mapAssetFields}, "readTime": {at.Format(time.RFC3339Nano)}}
	address := func(q url.Values) string {
		return "https://cloudasset.googleapis.com/v1/projects/example-production/assets?" + q.Encode()
	}
	if !allowedGoogleRead("example-production", http.MethodGet, address(query)) {
		t.Fatal("scoped inventory read rejected")
	}
	for _, key := range []string{"contentType", "assetTypes", "fields", "readTime", "pageSize", "unexpected"} {
		changed := url.Values{}
		for k, values := range query {
			changed[k] = slices.Clone(values)
		}
		changed.Set(key, "unsafe")
		if allowedGoogleRead("example-production", http.MethodGet, address(changed)) {
			t.Fatal("unsafe inventory query accepted", key)
		}
	}
	for _, test := range []struct{ project, method, address string }{{"other-project", http.MethodGet, address(query)}, {"example-production", http.MethodPost, address(query)}, {"example-production", http.MethodGet, strings.Replace(address(query), "cloudasset.googleapis.com", "evil.example", 1)}} {
		if allowedGoogleRead(test.project, test.method, test.address) {
			t.Fatal("unsafe endpoint allowed")
		}
	}
	if slices.Contains(mapAssetTypes, "k8s.io/Secret") {
		t.Fatal("secret inventory requested")
	}
	p := testProject()
	run := Run{From: at.Add(-time.Hour), To: at}
	p.Sources = []string{"audit"}
	if networkMapLogFilter(p, run) != "" {
		t.Fatal("map ignored log source selection")
	}
	p.Sources = []string{"firewall"}
	filter := networkMapLogFilter(p, run)
	if !strings.Contains(filter, "compute.googleapis.com/firewall") || strings.Contains(filter, "vpc_flows") || strings.Contains(filter, "http_load_balancer") {
		t.Fatal("map widened selected logs")
	}
}

func TestMapInventorySeparatesComputeAndKubernetesStatusSchemas(t *testing.T) {
	at := time.Now().UTC()
	for _, test := range []struct{ kind, name, data, node, ip string }{
		{"compute.googleapis.com/Instance", "//compute.googleapis.com/projects/example-production/zones/asia-northeast1-a/instances/app", `{"status":"RUNNING","networkInterfaces":[{"network":"projects/example-production/global/networks/private","networkIP":"10.2.0.4"}],"metadata":{"items":[{"key":"secret","value":"RAW_COMPUTE_SECRET"}]}}`, "instance", "10.2.0.4"},
		{"compute.googleapis.com/Address", "//compute.googleapis.com/projects/example-production/regions/asia-northeast1/addresses/public", `{"status":"IN_USE","address":"8.8.8.8"}`, "address", "8.8.8.8"},
		{"compute.googleapis.com/GlobalAddress", "//compute.googleapis.com/projects/example-production/global/addresses/public", `{"status":"RESERVED","address":"8.8.4.4"}`, "address", "8.8.4.4"},
		{"container.googleapis.com/Cluster", "//container.googleapis.com/projects/example-production/locations/asia-northeast1/clusters/main", `{"status":"RUNNING","network":"private"}`, "cluster", ""},
		{"k8s.io/Pod", "//container.googleapis.com/projects/example-production/locations/asia-northeast1/clusters/main/k8s/namespaces/prod/pods/app", `{"status":{"phase":"Running","podIPs":[{"ip":"10.3.0.4"}]},"spec":{"containers":[{"env":[{"value":"RAW_POD_SECRET"}]}]}}`, "pod", "10.3.0.4"},
		{"k8s.io/Service", "//container.googleapis.com/projects/example-production/locations/asia-northeast1/clusters/main/k8s/namespaces/prod/services/app", `{"spec":{"clusterIPs":["10.4.0.4"]},"status":{"loadBalancer":{}}}`, "service", "10.4.0.4"},
	} {
		t.Run(test.kind, func(t *testing.T) {
			batch := mapFixtureAsset(t, test.kind, test.name, test.data, at)
			if batch.Nodes[0].Kind != test.node || test.ip != "" && !slices.ContainsFunc(batch.Nodes, func(n MapNode) bool { return n.IP == test.ip }) {
				t.Fatal("resource identity or kind-specific address was lost")
			}
			encoded, _ := json.Marshal(batch)
			for _, forbidden := range []string{"RAW_COMPUTE_SECRET", "RAW_POD_SECRET", `"status"`, `"spec"`, `"metadata"`} {
				if bytes.Contains(encoded, []byte(forbidden)) {
					t.Fatal("raw resource data escaped normalization")
				}
			}
		})
	}
	for _, test := range []struct{ kind, data string }{
		{"k8s.io/Pod", `{"status":"RUNNING"}`},
		{"k8s.io/Pod", `{"status":{"podIPs":"invalid"}}`},
		{"k8s.io/Service", `{"spec":"invalid"}`},
		{"k8s.io/Service", `{"spec":{"clusterIPs":"invalid"}}`},
	} {
		asset := mapAsset{Type: test.kind, Name: "//container.googleapis.com/projects/example-production/locations/asia-northeast1/clusters/main/k8s/namespaces/prod/pods/app"}
		asset.Resource.Data = json.RawMessage(test.data)
		if _, ok := normalizeMapAsset("example-production", asset, at); ok {
			t.Fatal("malformed kind-specific topology accepted")
		}
	}
	for _, kind := range []string{"k8s.io/Pod", "k8s.io/Service"} {
		// Missing and explicitly null projections retain resource identity while
		// supplying no addresses, as in the previous decoder.
		batch := mapFixtureAsset(t, kind, "//container.googleapis.com/projects/example-production/locations/asia-northeast1/clusters/main/k8s/namespaces/prod/pods/app", `{"status":null,"spec":null}`, at)
		if slices.ContainsFunc(batch.Nodes, func(n MapNode) bool { return n.Kind == "endpoint" }) {
			t.Fatal("null topology invented an address")
		}
	}
}

func TestMapFlowsKeepPacketEvidenceSeparateFromOwnershipAndInitiation(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	raw := Event{Timestamp: run.From.Add(time.Minute), InsertID: "live-like-map-event", LogName: "projects/example-production/logs/compute.googleapis.com%2Fvpc_flows", Resource: json.RawMessage(`{"type":"gce_subnetwork","labels":{"project_id":"example-production"}}`), JSON: json.RawMessage(`{"connection":{"src_ip":"10.2.0.4","dest_ip":"8.8.8.8","dest_port":443,"protocol":6},"reporter":"SRC","src_vpc":{"project_id":"example-production","vpc_name":"private"},"bytes_sent":"1234","ignored":"PRIVATE_FLOW_CANARY","src_gke_details":{"cluster":{"cluster_name":"payments","cluster_location":"asia-northeast1"},"pod":{"pod_name":"api-123","pod_namespace":"prod"}}}`)}
	batch := s.mapFlowBatch("project", run, raw)
	if len(batch.Edges) < 2 || batch.Edges[0].Role != "unknown" || batch.Edges[0].Bytes != 1234 || batch.Edges[0].Relation != "packet" {
		t.Fatal("map invented initiation or lost counters")
	}
	for _, e := range batch.Edges[1:] {
		if e.Kind != "inferred" {
			t.Fatal("GKE annotations became verified ownership")
		}
	}
	data, _ := json.Marshal(batch)
	if bytes.Contains(data, []byte("PRIVATE_FLOW_CANARY")) || bytes.Contains(data, []byte("jsonPayload")) {
		t.Fatal("raw payload retained")
	}
	other := raw
	other.JSON = json.RawMessage(strings.Replace(string(raw.JSON), `"vpc_name":"private"`, `"vpc_name":"other"`, 1))
	changed := s.mapFlowBatch("project", run, other)
	if changed.Nodes[0].ID == batch.Nodes[0].ID {
		t.Fatal("overlapping private IPs merged across VPCs")
	}
	httpRaw := httpExposureEvent(t, run)
	httpBatch := s.mapFlowBatch("project", run, httpRaw)
	if len(httpBatch.Edges) == 0 || httpBatch.Edges[0].Relation != "http_response" || httpBatch.Edges[0].Port != 0 {
		t.Fatal("HTTP evidence lost or port inferred from URL")
	}
	data, _ = json.Marshal(httpBatch)
	if bytes.Contains(data, []byte("private-path")) || bytes.Contains(data, []byte("private-query-canary")) {
		t.Fatal("URL retained")
	}
}

func TestMapHTTPResponsesRemainTrafficEvidenceWithoutChangingExposure(t *testing.T) {
	s := testStore(t)
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	for _, status := range []int{101, 204, 302, 403, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			raw := changeHTTPExposure(t, httpExposureEvent(t, run), func(request map[string]any) { request["status"] = status })
			batch := s.mapHTTPBatch("map-project", raw)
			if batch.Skipped != 0 || len(batch.Edges) != 2 || batch.Edges[0].Kind != "observed" || batch.Edges[0].Relation != "http_response" || batch.Edges[0].Port != 0 || batch.Edges[0].Role != "" || batch.Edges[1].Kind != "inferred" {
				t.Fatal("valid response was lost or promoted beyond traffic evidence")
			}
			var exposure SecurityEvent
			s.normalizeGCPHTTPExposure("map-project", raw, &exposure, ExposureSettings{true, true, true})
			if (status < 200 || status >= 300) && exposure.Exposure != nil {
				t.Fatal("non-success traffic changed verified exposure eligibility")
			}
			data, _ := json.Marshal(batch)
			for _, forbidden := range []string{"private-path", "private-query-canary", "PRIVATE_EXPOSURE_RAW_LOG", `"status"`, `"tls"`} {
				if bytes.Contains(data, []byte(forbidden)) {
					t.Fatal("raw HTTP data or TLS claim retained")
				}
			}
		})
	}
	for _, regional := range []bool{false, true} {
		raw := httpExposureEvent(t, run)
		var resource map[string]any
		_ = json.Unmarshal(raw.Resource, &resource)
		labels := resource["labels"].(map[string]any)
		labels["region"] = "global"
		fragment := "/global/forwardingRules/"
		if regional {
			resource["type"] = "http_external_regional_lb_rule"
			labels["region"] = "asia-northeast1"
			raw.LogName = "projects/example-production/logs/loadbalancing.googleapis.com%2Fexternal_regional_requests"
			fragment = "/regions/asia-northeast1/forwardingRules/"
		}
		raw.Resource, _ = json.Marshal(resource)
		batch := s.mapHTTPBatch("map-project", raw)
		if batch.Skipped != 0 || !slices.ContainsFunc(batch.Nodes, func(n MapNode) bool {
			return n.Kind == "forwarding_rule" && strings.Contains(n.Resource, fragment) && !strings.Contains(n.Resource, "/regions/global/")
		}) {
			t.Fatal("load-balancer location was not canonicalized")
		}
	}
	for _, mutate := range []func(*Event){
		func(e *Event) { e.LogName = "projects/other-project/logs/requests" },
		func(e *Event) { e.LogName = "projects/example-production/logs/untrusted" },
		func(e *Event) { e.HTTP = json.RawMessage(`{"status":101,"remoteIp":"8.8.8.8","serverIp":"invalid"}`) },
		func(e *Event) { e.HTTP = json.RawMessage(`{"status":600,"remoteIp":"8.8.8.8","serverIp":"1.1.1.1"}`) },
		func(e *Event) { e.Resource = json.RawMessage(`{"type":"generic_node"}`) },
		func(e *Event) { e.JSON = json.RawMessage(`{"@type":"untrusted"}`) },
	} {
		raw := httpExposureEvent(t, run)
		mutate(&raw)
		if s.mapHTTPBatch("map-project", raw).Skipped != 1 {
			t.Fatal("untrusted or incomplete HTTP evidence accepted")
		}
	}
}

func TestMapStagingAtomicReplayRecoveryAndScopeRetirement(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	original := encryptedProjectRecords(t, s, p.ID)
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	batch := mapFixtureAsset(t, "compute.googleapis.com/Network", "//compute.googleapis.com/projects/example-production/global/networks/private", `{}`, cursor.Run.To)
	if err := s.commitMap(p.ID, &cursor, batch, "", 10, nil, ""); err != nil {
		t.Fatal(err)
	}
	raw := httpExposureEvent(t, cursor.Run)
	raw.Timestamp = cursor.Run.To.Add(-time.Minute)
	if err := s.commitMap(p.ID, &cursor, mapBatch{}, "continue-token", 10, []Event{raw}, ""); err != nil {
		t.Fatal(err)
	}
	unpublished, err := s.NetworkMap(p.ID)
	if err != nil || len(unpublished.Nodes) != 0 || unpublished.Summary.Progress.Records != 1 {
		t.Fatal("staging graph was published early", err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	prior := cursor
	bad := raw
	bad.LogName = "projects/other-project/logs/requests"
	if s.commitMap(p.ID, &cursor, mapBatch{}, "invalid-token", 10, []Event{raw, bad}, "") == nil || !reflect.DeepEqual(prior, cursor) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("invalid page partially committed")
	}
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	view, err := s.NetworkMap(p.ID)
	if err != nil || view.Summary.Status != "interrupted" || !view.Summary.CanResume {
		t.Fatal("map did not recover", err)
	}
	_, cursor, err = s.beginMap(p.ID, true)
	if err != nil || cursor.Token != "continue-token" || cursor.Run.ID != prior.Run.ID {
		t.Fatal("frozen cursor lost", err)
	}
	if err := s.resetMapToken(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.commitMap(p.ID, &cursor, mapBatch{}, "", 10, []Event{raw}, ""); err != nil {
		t.Fatal(err)
	}
	view, err = s.NetworkMap(p.ID)
	if err != nil || !view.Summary.Complete || view.Summary.Progress.Records != 1 || len(view.Edges) == 0 {
		t.Fatal("replay inflated records or failed publication", err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range original {
		if !bytes.Equal(value, after[key]) {
			t.Fatal("map rewrote findings, credentials or assessment checkpoint", key)
		}
	}
	published := view
	_, cursor, err = s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	still, err := s.NetworkMap(p.ID)
	if err != nil || !reflect.DeepEqual(published.Nodes, still.Nodes) || !reflect.DeepEqual(published.Edges, still.Edges) {
		t.Fatal("refresh erased active map")
	}
	if err := s.interruptMap(p.ID, cursor, "interrupted"); err != nil {
		t.Fatal(err)
	}
	p.CloudProject = "another-project"
	if _, err := s.Save(p.ID, p); err != nil {
		t.Fatal(err)
	}
	retired, err := s.NetworkMap(p.ID)
	if err != nil || len(retired.Nodes) != 0 || retired.Summary.Status != "not_checked" {
		t.Fatal("scope change retained topology", err)
	}
	data, err := s.root.ReadFile(Filename)
	if err != nil || bytes.Contains(data, []byte("private-query-canary")) || bytes.Contains(data, []byte("\"network-map\"")) {
		t.Fatal("unencrypted graph or raw URL persisted", err)
	}
}

func TestMapGenerationCiphertextsCannotMoveBetweenProjects(t *testing.T) {
	s := testStore(t)
	first := saveTestProject(t, s)
	second, err := s.Save("", testProject())
	if err != nil {
		t.Fatal(err)
	}
	var stage1, stage2 string
	for _, p := range []Project{first, second} {
		_, cursor, err := s.beginMap(p.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		batch := mapFixtureAsset(t, "compute.googleapis.com/Network", "//compute.googleapis.com/projects/example-production/global/networks/private", `{}`, cursor.Run.To)
		if err := s.commitMap(p.ID, &cursor, batch, "", 1, nil, ""); err != nil {
			t.Fatal(err)
		}
		if p.ID == first.ID {
			stage1 = cursor.Stage
		} else {
			stage2 = cursor.Stage
		}
		if err := s.commitMap(p.ID, &cursor, mapBatch{}, "", 1, nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		a, _, err := s.project(root, first.ID)
		if err != nil {
			return err
		}
		b, _, err := s.project(root, second.ID)
		if err != nil {
			return err
		}
		from, to := a.Bucket([]byte(stage1)).Bucket([]byte("nodes")), b.Bucket([]byte(stage2)).Bucket([]byte("nodes"))
		k, v := from.Cursor().First()
		return to.Put(k, v)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NetworkMap(second.ID); err == nil {
		t.Fatal("foreign-generation ciphertext accepted")
	}
}

type mapTestReader struct {
	inventory func(context.Context, Project, time.Time, string, int64) (mapInventoryPage, error)
	logs      func(context.Context, Project, Run, string, int64) (Page, error)
}

func (r mapTestReader) Read(context.Context, Project, Run, string, int, int64) (Page, error) {
	return Page{}, errors.New("ordinary ingestion was not expected")
}
func (r mapTestReader) ReadMapInventory(ctx context.Context, p Project, at time.Time, token string, budget int64) (mapInventoryPage, error) {
	return r.inventory(ctx, p, at, token, budget)
}
func (r mapTestReader) ReadMapLogs(ctx context.Context, p Project, run Run, token string, budget int64) (Page, error) {
	return r.logs(ctx, p, run, token, budget)
}

func TestMapEngineMissingInventoryStillPublishesObservedEvidence(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	p.Sources = []string{"application"}
	p, err := s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	reader := mapTestReader{inventory: func(context.Context, Project, time.Time, string, int64) (mapInventoryPage, error) {
		return mapInventoryPage{}, verificationError("permission_denied")
	}, logs: func(_ context.Context, _ Project, run Run, token string, _ int64) (Page, error) {
		reads++
		raw := httpExposureEvent(t, run)
		raw.Timestamp = run.To.Add(-time.Minute)
		return Page{Entries: []Event{raw}, Bytes: 100}, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	defer func() { _ = e.Close() }()
	if err := e.RefreshNetworkMap(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	view, err := s.NetworkMap(p.ID)
	if err != nil || view.Summary.Status != "partial" || view.Summary.Inventory != "permission_denied" || len(view.Edges) == 0 || reads != 1 {
		t.Fatal("missing inventory erased valid observations", err)
	}
}

func TestMapByteLimitPublishesCommittedGraphWithoutOverflowPage(t *testing.T) {
	for _, mib := range []int{1, mapByteLimit >> 20} {
		t.Run(strconv.Itoa(mib), func(t *testing.T) {
			s := testStore(t)
			p := saveTestProject(t, s)
			p.MaxMiB = mib
			p, err := s.Save(p.ID, p)
			if err != nil {
				t.Fatal(err)
			}
			before := encryptedProjectRecords(t, s, p.ID)
			reads := 0
			reader := mapTestReader{inventory: func(_ context.Context, _ Project, at time.Time, _ string, _ int64) (mapInventoryPage, error) {
				return mapInventoryPage{mapBatch: mapFixtureAsset(t, "compute.googleapis.com/Network", "//compute.googleapis.com/projects/example-production/global/networks/private", `{}`, at), Bytes: 100}, nil
			}, logs: func(_ context.Context, _ Project, run Run, _ string, remaining int64) (Page, error) {
				reads++
				raw := httpExposureEvent(t, run)
				raw.Timestamp = run.To.Add(-time.Second)
				if reads == 1 {
					return Page{Entries: []Event{raw}, Next: "overflow-page", Bytes: 100}, nil
				}
				raw.InsertID = "uncommitted-overflow-event"
				raw = changeHTTPExposure(t, raw, func(request map[string]any) { request["remoteIp"] = "9.9.9.9" })
				return Page{Entries: []Event{raw}, Bytes: remaining + 1}, errByteLimit
			}}
			e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
			defer func() { _ = e.Close() }()
			if err := e.RefreshNetworkMap(p.ID, false); err != nil {
				t.Fatal(err)
			}
			e.wg.Wait()
			view, err := s.NetworkMap(p.ID)
			if err != nil || view.Summary.Status != "partial" || view.Summary.CanResume || view.Summary.Inventory != "complete" || view.Summary.Logs != "limit" || view.Summary.Progress.Records != 1 || view.Summary.Progress.Bytes != int64(mib)<<20 || reads != 2 {
				t.Fatal("byte-boundary overflow did not publish committed partial coverage", err)
			}
			if slices.ContainsFunc(view.Nodes, func(n MapNode) bool { return n.IP == "9.9.9.9" }) {
				t.Fatal("incomplete page entered the published graph")
			}
			after := encryptedProjectRecords(t, s, p.ID)
			for key, value := range before {
				if !bytes.Equal(value, after[key]) {
					t.Fatal("byte boundary changed unrelated records")
				}
			}
			dir, aead, key := s.root.Name(), s.aead, s.indexKey
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(dir, aead, key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reopened.Close() }()
			restored, err := reopened.NetworkMap(p.ID)
			if err != nil || !reflect.DeepEqual(restored, view) {
				t.Fatal("partial graph was not durable at the byte boundary", err)
			}
		})
	}
}

func TestMapConnectorDiscardsRawAssetFieldsAndUsesExactReadMasks(t *testing.T) {
	p := testProject()
	at := time.Now().UTC()
	g := &gcpReader{tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fixture"}), artifactTokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fixture"}), client: &http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
		if !allowedMapInventoryRead(p.CloudProject, req.Method, req.URL.String()) {
			t.Fatal("unsafe inventory request")
		}
		data := `{"readTime":"` + at.Format(time.RFC3339Nano) + `","assets":[{"name":"//compute.googleapis.com/projects/example-production/global/networks/private","assetType":"compute.googleapis.com/Network","resource":{"data":{"ignored":"PRIVATE_ASSET_BODY"}}}]}`
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data))}, nil
	})}}
	page, err := g.ReadMapInventory(context.Background(), p, at, "", 1<<20)
	if err != nil || len(page.Nodes) != 1 {
		t.Fatal("inventory read failed", err)
	}
	data, _ := json.Marshal(page)
	if bytes.Contains(data, []byte("PRIVATE_ASSET_BODY")) {
		t.Fatal("raw inventory response retained")
	}
}

func TestMapGCPReadsLargeInventoryInBoundedPagesAndAcceptsDynamicPayloads(t *testing.T) {
	p := testProject()
	at := time.Now().UTC()
	run := Run{ID: "map-read-regression", Rules: RulesVersion, From: at.Add(-time.Minute), To: at}
	p.Sources = []string{"application"}
	reads := 0
	g := &gcpReader{tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fixture"}), artifactTokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fixture"})}
	g.client = &http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
		var body []byte
		if req.URL.Host == "cloudasset.googleapis.com" {
			// Twenty-five resource specifications of this size exceed the fixed
			// response cap. The connector must paginate rather than relax it.
			size, _ := strconv.Atoi(req.URL.Query().Get("pageSize"))
			assets := make([]map[string]any, size)
			for i := range assets {
				assets[i] = map[string]any{"name": "//compute.googleapis.com/projects/example-production/global/networks/network-" + strconv.Itoa(i), "assetType": "compute.googleapis.com/Network", "resource": map[string]any{"data": map[string]string{"ignored": strings.Repeat("RAW_ASSET_CANARY", 5000)}}}
			}
			body, _ = json.Marshal(map[string]any{"readTime": at, "assets": assets, "nextPageToken": "next-inventory-page"})
		} else {
			reads++
			selector := req.URL.Query().Get("fields")
			if !strings.Contains(selector, ",jsonPayload,") || strings.Contains(selector, "jsonPayload(") {
				return &http.Response{StatusCode: 400, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"Invalid field selection connection"}}`))}, nil
			}
			body, _ = json.Marshal(map[string]any{"entries": []map[string]any{{"timestamp": at.Add(-time.Second), "insertId": "map-flow", "logName": "projects/example-production/logs/compute.googleapis.com%2Fvpc_flows", "resource": map[string]any{"type": "gce_subnetwork"}, "jsonPayload": map[string]any{"connection": map[string]any{"src_ip": "10.2.0.4", "dest_ip": "8.8.8.8", "dest_port": 443, "protocol": 6}, "ignored": "RAW_LOG_CANARY"}}}})
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	page, err := g.ReadMapInventory(context.Background(), p, at, "", 2<<20)
	if err != nil || page.Bytes >= 1<<20 || len(page.Nodes) != mapAssetPageSize || page.Next != "next-inventory-page" {
		t.Fatal("large inventory did not retain a bounded continuation", err)
	}
	logs, err := g.ReadMapLogs(context.Background(), p, run, "", 1<<20)
	if err != nil || reads != 1 || len(logs.Entries) != 1 {
		t.Fatal("Cloud Logging dynamic payload selector rejected", err)
	}
	batch := testStore(t).mapFlowBatch("map-project", run, logs.Entries[0])
	data, _ := json.Marshal(batch)
	if len(batch.Edges) == 0 || bytes.Contains(data, []byte("RAW_LOG_CANARY")) {
		t.Fatal("dynamic payload was not reduced to normalized map evidence")
	}
}

func TestMapExpiredLogCursorReplaysWithoutInflatingAggregates(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.Sources = []string{"application"}
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	reader := mapTestReader{inventory: func(context.Context, Project, time.Time, string, int64) (mapInventoryPage, error) {
		return mapInventoryPage{}, nil
	}, logs: func(_ context.Context, _ Project, run Run, token string, _ int64) (Page, error) {
		calls++
		raw := httpExposureEvent(t, run)
		raw.Timestamp = run.To.Add(-time.Minute)
		if calls == 1 {
			return Page{Entries: []Event{raw}, Next: "expired", Bytes: 100}, nil
		}
		if calls == 2 {
			if token != "expired" {
				t.Fatal("cursor missing")
			}
			return Page{}, errPageToken
		}
		if token != "" {
			t.Fatal("expired token was not reset")
		}
		return Page{Entries: []Event{raw}, Bytes: 100}, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	defer func() { _ = e.Close() }()
	if err := e.RefreshNetworkMap(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	view, err := s.NetworkMap(p.ID)
	if err != nil || !view.Summary.Complete || view.Summary.Progress.Records != 1 || calls != 3 {
		t.Fatal("expired cursor inflated records", err)
	}
	for _, edge := range view.Edges {
		if edge.Kind == "observed" && edge.Records != 1 {
			t.Fatal("replay inflated traffic edge")
		}
	}
}

func TestMapCapacityRollsBackPageAndDisabledSourcesNeverReadLogs(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	batch := mapBatch{}
	for i := range mapNodeLimit + 1 {
		node := s.mapResource("network", "//compute.googleapis.com/projects/example-production/global/networks/n"+strconv.Itoa(i), "", cursor.Run.To)
		node.ID = ""
		batch.Nodes = append(batch.Nodes, node)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	prior := cursor
	if !errors.Is(s.commitMap(p.ID, &cursor, batch, "", 100, nil, ""), errMapCapacity) || !reflect.DeepEqual(prior, cursor) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("capacity failure partially wrote page")
	}
	if err := s.interruptMap(p.ID, cursor, "interrupted"); err != nil {
		t.Fatal(err)
	}
	p.Sources = []string{"audit"}
	p, err = s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	reader := mapTestReader{inventory: func(context.Context, Project, time.Time, string, int64) (mapInventoryPage, error) {
		return mapInventoryPage{}, nil
	}, logs: func(context.Context, Project, Run, string, int64) (Page, error) {
		t.Fatal("disabled log sources were read")
		return Page{}, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	defer func() { _ = e.Close() }()
	if err := e.RefreshNetworkMap(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	view, err := s.NetworkMap(p.ID)
	if err != nil || view.Summary.Logs != "disabled" || view.Summary.Status != "partial" {
		t.Fatal("disabled sources claimed full coverage", err)
	}
}

func TestMapMissingLogAccessKeepsConfiguredResourcesAndAdapterInput(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.Sources = []string{"application"}
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	reader := mapTestReader{inventory: func(_ context.Context, _ Project, at time.Time, _ string, _ int64) (mapInventoryPage, error) {
		raw := mapFixtureAsset(t, "compute.googleapis.com/Network", "//compute.googleapis.com/projects/example-production/global/networks/private", `{}`, at)
		before, _ := json.Marshal(raw)
		s.mapInventoryIDs(raw)
		after, _ := json.Marshal(raw)
		if !bytes.Equal(before, after) {
			t.Fatal("normalization mutated retryable provider input")
		}
		return mapInventoryPage{mapBatch: raw}, nil
	}, logs: func(context.Context, Project, Run, string, int64) (Page, error) { return Page{}, publicError("access") }}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	defer func() { _ = e.Close() }()
	if err := e.RefreshNetworkMap(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	view, err := s.NetworkMap(p.ID)
	if err != nil || view.Summary.Status != "partial" || view.Summary.Logs != "permission_denied" || len(view.Nodes) != 1 {
		t.Fatal("log access failure hid configured resources", err)
	}
}

func TestMapSchemaUpgradePreservesEncryptedFindingsCredentialsAndCheckpoints(t *testing.T) {
	for _, previousSchema := range []int{28, 29, 30} {
		t.Run(strconv.Itoa(previousSchema), func(t *testing.T) {
			s := testStore(t)
			connection := cloudconnection.Default("gcp")
			connection.Mode, connection.CredentialJSON = "imported", []byte("synthetic-project-credential")
			p, err := s.SaveWithConnection("", testProject(), connection, 0)
			if err != nil {
				t.Fatal(err)
			}
			cursor := seedConfigurationFindings(t, s, p)
			cursor.Status = "interrupted"
			if err := s.finish(p.ID, cursor); err != nil {
				t.Fatal(err)
			}
			before := encryptedProjectRecords(t, s, p.ID)
			var revision uint64
			if err := s.db.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket([]byte("infrastructure-v1"))
				var meta metadata
				if err := s.get(b, "metadata", &meta); err != nil {
					return err
				}
				meta.Schema = previousSchema
				revision = meta.FindingsRevision
				return s.put(b, "metadata", meta)
			}); err != nil {
				t.Fatal(err)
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
			if !reflect.DeepEqual(before, encryptedProjectRecords(t, reopened, p.ID)) {
				t.Fatal("map schema upgrade rewrote encrypted project records")
			}
			credential, _, err := reopened.CloudConnection(p.ID)
			if err != nil || !bytes.Equal(credential.CredentialJSON, connection.CredentialJSON) {
				t.Fatal("upgrade changed project credentials", err)
			}
			if err := reopened.db.View(func(tx *bolt.Tx) error {
				var meta metadata
				if err := reopened.get(tx.Bucket([]byte("infrastructure-v1")), "metadata", &meta); err != nil {
					return err
				}
				if meta.Schema != infrastructureSchema || meta.FindingsRevision != revision {
					t.Fatal("map upgrade changed findings revision or failed its version guard")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMapUpgradeResumesLegacyCheckpointAcrossFormerByteCap(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	batch := mapFixtureAsset(t, "compute.googleapis.com/Network", "//compute.googleapis.com/projects/example-production/global/networks/private", `{}`, cursor.Run.To)
	if err := s.commitMap(p.ID, &cursor, batch, "", 31<<20, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 29
		return s.put(b, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	dir, aead, key, prior := s.root.Name(), s.aead, s.indexKey, cursor
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, cursor, err = s.beginMap(p.ID, true)
	if err != nil || cursor.Stage != prior.Stage || cursor.Run.ID != prior.Run.ID || cursor.Progress.Bytes != 31<<20 {
		t.Fatal("legacy encrypted continuation was not preserved", err)
	}
	raw := httpExposureEvent(t, cursor.Run)
	raw.Timestamp = cursor.Run.To.Add(-time.Second)
	if err := s.commitMap(p.ID, &cursor, mapBatch{}, "past-former-cap", 2<<20, []Event{raw}, ""); err != nil {
		t.Fatal(err)
	}
	before, saved := encryptedProjectRecords(t, s, p.ID), cursor
	if s.commitMap(p.ID, &cursor, mapBatch{}, "too-large", mapByteLimit, []Event{raw}, "") == nil || !reflect.DeepEqual(saved, cursor) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("new hard-cap overflow did not roll back atomically")
	}
	if err := s.interruptMap(p.ID, cursor, "interrupted"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.beginMap(p.ID, true)
	if err != nil || cursor.Token != "past-former-cap" || cursor.Progress.Bytes != 33<<20 || cursor.Progress.Records != 1 {
		t.Fatal("checkpoint beyond the former byte cap could not recover", err)
	}
	if err := s.resetMapToken(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.commitMap(p.ID, &cursor, mapBatch{}, "", 1<<20, []Event{raw}, ""); err != nil {
		t.Fatal(err)
	}
	view, err := s.NetworkMap(p.ID)
	if err != nil || !view.Summary.Complete || view.Summary.Progress.Bytes != 34<<20 || view.Summary.Progress.Records != 1 || len(view.Edges) == 0 {
		t.Fatal("recovered page replay inflated or lost graph data", err)
	}
}
