//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// This diagnostic permits only token exchange, the map's fixed inventory reads,
// its exact frozen log query, and bounded firewall-direction lookups. Discovered
// addresses are never contacted. Neither raw responses nor credentials are logged.
type liveMapTransport struct {
	project     Project
	run         Run
	impersonate string
	counts      *liveReadGuard
}

func (g liveMapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	operation := ""
	if u.Scheme == "https" && u.User == nil && u.Fragment == "" && u.RawPath == "" {
		switch {
		case (networkConfigGuard{impersonate: g.impersonate}).permitted(req):
			operation = "credential_token"
		case allowedMapInventoryRead(g.project.CloudProject, req.Method, u.String()) && (req.Body == nil || req.Body == http.NoBody) && u.Query().Get("readTime") == g.run.To.Format(time.RFC3339Nano):
			operation = "map_inventory"
		case allowedFirewallDirectionRead(g.project.CloudProject, req.Method, u.String()) && (req.Body == nil || req.Body == http.NoBody):
			operation = "firewall_direction"
		case req.Method == http.MethodPost && u.Host == "logging.googleapis.com" && u.Path == "/v2/entries:list" && len(u.Query()) == 1 && slices.Equal(u.Query()["fields"], []string{mapLogFields}):
			data, err := io.ReadAll(io.LimitReader(req.Body, (64<<10)+1))
			_ = req.Body.Close()
			var body struct {
				Resources []string `json:"resourceNames"`
				Filter    string   `json:"filter"`
				Order     string   `json:"orderBy"`
				Size      int      `json:"pageSize"`
				Token     string   `json:"pageToken"`
			}
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.DisallowUnknownFields()
			if err == nil && len(data) <= 64<<10 && decoder.Decode(&body) == nil && decoder.Decode(new(any)) == io.EOF && slices.Equal(body.Resources, []string{"projects/" + g.project.CloudProject}) && body.Filter == networkMapLogFilter(g.project, g.run) && body.Order == "timestamp asc" && body.Size == 250 && len(body.Token) <= 16384 {
				req = req.Clone(req.Context())
				req.Body = io.NopCloser(bytes.NewReader(data))
				req.ContentLength = int64(len(data))
				operation = "map_logs"
			}
		}
	}
	if operation == "" {
		g.counts.record("refused_operation")
		return nil, errors.New("network map live test refused an operation outside its read-only scope")
	}
	response, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		g.counts.record(operation + "_network_error")
	} else {
		g.counts.record(operation + "_http_" + strconv.Itoa(response.StatusCode))
		if operation == "map_inventory" && response.StatusCode == http.StatusOK {
			data, readErr := io.ReadAll(io.LimitReader(response.Body, (8<<20)+1))
			_ = response.Body.Close()
			if readErr != nil || len(data) > 8<<20 {
				clear(data)
				return nil, errors.New("inventory diagnostic response exceeded its bound")
			}
			if len(data) > 1<<20 {
				g.counts.record("inventory_response_over_one_mib")
				var envelope struct {
					Assets []json.RawMessage `json:"assets"`
				}
				if json.Unmarshal(data, &envelope) == nil {
					for _, asset := range envelope.Assets {
						if len(asset) > 1<<20 {
							g.counts.record("individual_asset_over_one_mib")
						}
					}
				}
			}
			var inventory struct {
				Assets []mapAsset `json:"assets"`
			}
			if json.Unmarshal(data, &inventory) == nil {
				for _, asset := range inventory.Assets {
					kind := mapAssetKind(asset.Type)
					if kind == "" {
						kind = "unknown"
					}
					if _, ok := normalizeMapAsset(g.project.CloudProject, asset, g.run.To); ok {
						g.counts.record("mapped_inventory_" + kind)
					} else {
						reason := "data_shape"
						if mapCanonical(g.project.CloudProject, asset.Name) == "" {
							reason = "resource_name"
						}
						var shape struct {
							Status json.RawMessage `json:"status"`
						}
						if reason == "data_shape" && json.Unmarshal(asset.Resource.Data, &shape) == nil && len(shape.Status) > 0 && shape.Status[0] == '"' {
							reason = "status_string"
						}
						g.counts.record("unmapped_inventory_" + kind + "_" + reason)
					}
					clear(asset.Resource.Data)
				}
			}
			response.Body = io.NopCloser(bytes.NewReader(data))
		}
		if response.StatusCode == http.StatusBadRequest {
			data, readErr := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
			_ = response.Body.Close()
			if readErr != nil || len(data) > 64<<10 {
				clear(data)
				return nil, errors.New("bounded map diagnostic error inspection failed")
			}
			var problem struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			_ = json.Unmarshal(data, &problem)
			// Only fixed classifiers leave RAM; provider messages can be private.
			for _, term := range []string{"Invalid field selection", "asset type", "readTime"} {
				if strings.Contains(problem.Error.Message, term) {
					g.counts.record(operation + "_invalid_" + strings.ReplaceAll(term, " ", "_"))
				}
			}
			response.Body = io.NopCloser(bytes.NewReader(data))
		}
	}
	return response, err
}

type liveMapReader struct {
	*gcpReader
	privacy    map[string]bool
	normalizer *Store
	counts     *liveReadGuard
}

func (r liveMapReader) ReadMapLogs(ctx context.Context, p Project, run Run, token string, budget int64) (Page, error) {
	page, err := r.gcpReader.ReadMapLogs(ctx, p, run, token, budget)
	for _, raw := range page.Entries {
		if r.normalizer != nil && r.counts != nil && networkLogKind(raw.LogName) == "" && r.normalizer.mapFlowBatch(p.ID, run, raw).Skipped == 0 {
			var response struct {
				Status int `json:"status"`
			}
			if json.Unmarshal(raw.HTTP, &response) == nil && response.Status >= 100 && response.Status < 200 {
				r.counts.record("mapped_http_status_" + strconv.Itoa(response.Status))
			}
		}
		if r.normalizer != nil && r.counts != nil && r.normalizer.mapFlowBatch(p.ID, run, raw).Skipped > 0 {
			kind, reason := networkLogKind(raw.LogName), "shape"
			if kind == "" {
				kind = "http"
				var httpShape struct {
					Status int    `json:"status"`
					Remote string `json:"remoteIp"`
					Server string `json:"serverIp"`
				}
				if json.Unmarshal(raw.HTTP, &httpShape) == nil {
					if httpShape.Status >= 100 && httpShape.Status <= 599 {
						reason = "status_" + strconv.Itoa(httpShape.Status/100) + "xx"
					}
					if _, ok := exposureAddress(httpShape.Remote); !ok {
						reason = "client_address"
					}
					if _, ok := exposureAddress(httpShape.Server); !ok {
						reason = "server_address"
					}
				}
			} else {
				var networkShape struct {
					Connection struct {
						Protocol int `json:"protocol"`
						Port     int `json:"dest_port"`
					} `json:"connection"`
				}
				if json.Unmarshal(raw.JSON, &networkShape) == nil {
					if !slices.Contains([]int{6, 17}, networkShape.Connection.Protocol) {
						reason = "unsupported_protocol"
					} else if networkShape.Connection.Port < 1 || networkShape.Connection.Port > 65535 {
						reason = "invalid_port"
					}
				}
			}
			r.counts.record("unmapped_log_" + kind + "_" + reason)
		}
		// Addresses and canonical resource locators are intentional normalized map
		// data. Probe whole payloads and URLs instead, only in bounded RAM.
		for _, value := range []string{string(raw.JSON), string(raw.HTTP), string(raw.Audit), raw.Text} {
			if len(value) > 8 && len(r.privacy) < 512 {
				r.privacy[value] = true
			}
		}
		var request struct {
			URL string `json:"requestUrl"`
		}
		_ = json.Unmarshal(raw.HTTP, &request)
		if len(request.URL) > 8 && len(r.privacy) < 512 {
			r.privacy[request.URL] = true
		}
	}
	return page, err
}

func inspectLiveMapPrivacy(t *testing.T, s *Store, probes map[string]bool) {
	t.Helper()
	forbidden := []string{"textPayload", "jsonPayload", "protoPayload", "httpRequest", "requestUrl", "metadata", "containers", "env", "private_key", "refresh_token", "access_token"}
	var inspect func(any)
	inspect = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for key, item := range v {
				if slices.Contains(forbidden, key) {
					t.Fatal("raw log, manifest or credential structure retained")
				}
				inspect(item)
			}
		case []any:
			for _, item := range v {
				inspect(item)
			}
		case string:
			for probe := range probes {
				if strings.Contains(v, probe) {
					t.Fatal("raw payload or URL retained in encrypted data")
				}
			}
		}
	}
	var visit func(*bolt.Bucket) error
	visit = func(b *bolt.Bucket) error {
		return b.ForEach(func(key, value []byte) error {
			if value == nil {
				return visit(b.Bucket(key))
			}
			var decoded any
			if err := s.get(b, string(key), &decoded); err != nil {
				return err
			}
			inspect(decoded)
			return nil
		})
	}
	if err := s.db.View(func(tx *bolt.Tx) error { return visit(tx.Bucket([]byte("infrastructure-v1"))) }); err != nil {
		t.Fatal("encrypted map record inspection failed")
	}
}

// A narrowly opted-in diagnostic isolates the original sample's unmapped log
// shapes. Payloads stay in RAM; only closed classifications leave the test.
func TestLiveGCPNetworkMapUnmappedLogs(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_MAP_UNMAPPED") != "1" {
		t.Skip("explicit read-only unmapped map diagnostic opt-in required")
	}
	workspace, cloud := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	at, err := time.Parse(time.RFC3339Nano, os.Getenv("VULMAN_LIVE_GCP_MAP_TO"))
	if workspace == "" || cloud != "emoney-phase2-prod" || err != nil || at.After(time.Now()) || time.Since(at) > 24*time.Hour {
		t.Fatal("approved project, workspace and bounded sample required")
	}
	before, err := liveInventoryWorkspaceFingerprint(workspace)
	if err != nil {
		t.Fatal("workspace fingerprint unavailable")
	}
	t.Cleanup(func() {
		after, err := liveInventoryWorkspaceFingerprint(workspace)
		if err != nil || before != after {
			t.Error("source workspace changed")
		}
	})
	connection, err := liveWorkspaceConnection(workspace, cloud)
	if err != nil {
		t.Fatal("saved connection unavailable: " + liveErrorCode(err))
	}
	defer clear(connection.CredentialJSON)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("credential initialization failed: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	p := Project{ID: "map-diagnostic", CloudProject: cloud, Sources: []string{"application"}}
	run := Run{ID: "map-diagnostic", Rules: RulesVersion, From: at.UTC().Add(-2 * time.Minute), To: at.UTC()}
	counts := &liveReadGuard{project: cloud, counts: map[string]int{}}
	g.client.Transport = liveMapTransport{project: p, run: run, impersonate: connection.Impersonate, counts: counts}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("ephemeral key unavailable")
	}
	defer clear(key[:])
	normalizer, err := Open(t.TempDir(), testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal("isolated encrypted store unavailable")
	}
	defer func() { _ = normalizer.Close() }()
	probe := liveMapReader{gcpReader: g, privacy: map[string]bool{}, normalizer: normalizer, counts: counts}
	defer func() { printLiveJSON(t, "LIVE_MAP_UNMAPPED_LOG_SHAPES", counts.snapshot()) }()
	token, downloaded, records := "", int64(0), 0
	for pages := 0; pages < 16 && records < 2000 && downloaded < 16<<20; pages++ {
		page, err := probe.ReadMapLogs(ctx, p, run, token, (16<<20)-downloaded)
		if err != nil {
			t.Fatal("bounded traffic diagnostic failed: " + liveErrorCode(err))
		}
		downloaded += page.Bytes
		records += len(page.Entries)
		token = page.Next
		if token == "" {
			break
		}
	}
	inspectLiveMapPrivacy(t, normalizer, probe.privacy)
}

func TestLiveGCPNetworkMap(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_NETWORK_MAP") != "1" {
		t.Skip("explicit read-only network map live opt-in required")
	}
	workspace, cloud := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if workspace == "" || cloud != "emoney-phase2-prod" {
		t.Fatal("explicit saved workspace and approved cloud project required")
	}
	before, err := liveInventoryWorkspaceFingerprint(workspace)
	if err != nil {
		t.Fatal("source workspace fingerprint unavailable")
	}
	t.Cleanup(func() {
		after, err := liveInventoryWorkspaceFingerprint(workspace)
		if err != nil || before != after {
			t.Error("source workspace changed during read-only test")
		}
	})
	connection, err := liveWorkspaceConnection(workspace, cloud)
	if err != nil {
		t.Fatal("saved connection unavailable: " + liveErrorCode(err))
	}
	defer clear(connection.CredentialJSON)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("credential initialization failed: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("ephemeral key unavailable")
	}
	defer clear(key[:])
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal("isolated encrypted store unavailable")
	}
	var engine *Engine
	defer func() {
		if engine != nil {
			_ = engine.Close()
		} else if s != nil {
			_ = s.Close()
		}
	}()
	p, err := s.Save("", Project{Name: "Read-only network map test", Provider: "gcp", CloudProject: cloud, Sources: []string{"application"}, LookbackDays: 1, MaxEvents: mapEventLimit, MaxMiB: mapByteLimit >> 20, MaxMinutes: 5})
	if err != nil {
		t.Fatal("isolated project registration failed")
	}
	byteBudget := min(int64(p.MaxMiB)<<20, int64(mapByteLimit))
	baseline := encryptedProjectRecords(t, s, p.ID)
	_, cursor, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal("map staging failed")
	}
	// Freeze a two-minute diagnostic sample before the first cloud request. This
	// changes only the disposable encrypted checkpoint, never the saved project.
	cursor.Run.From = cursor.Run.To.Add(-2 * time.Minute)
	if sampleTo := os.Getenv("VULMAN_LIVE_GCP_MAP_TO"); sampleTo != "" {
		at, err := time.Parse(time.RFC3339Nano, sampleTo)
		if err != nil || at.After(time.Now()) || time.Since(at) > 24*time.Hour {
			t.Fatal("diagnostic sample must be within the previous day")
		}
		cursor.Run.To, cursor.Run.From = at.UTC(), at.UTC().Add(-2*time.Minute)
	}
	if cursor.Coverage != nil {
		cursor.Coverage.From, cursor.Coverage.To = cursor.Run.From, cursor.Run.To
	}
	if err := s.update(func(root *bolt.Bucket) error {
		bucket, _, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		return s.put(bucket, s.fingerprint("network-map", p.ID), cursor)
	}); err != nil {
		t.Fatal("bounded sample checkpoint failed")
	}
	guard := &liveReadGuard{project: cloud, counts: map[string]int{}}
	g.client.Transport = liveMapTransport{project: p, run: cursor.Run, impersonate: connection.Impersonate, counts: guard}
	defer func() { printLiveJSON(t, "LIVE_NETWORK_MAP_REQUESTS", guard.snapshot()) }()
	privacy := map[string]bool{}
	probe := liveMapReader{gcpReader: g, privacy: privacy, normalizer: s, counts: guard}
	page, readErr := probe.ReadMapInventory(ctx, p, cursor.Run.To, "", byteBudget)
	reason := ""
	if readErr != nil {
		reason = "unavailable"
		var coded verificationError
		if errors.As(readErr, &coded) {
			reason = inventoryReason(string(coded))
		}
		printLiveJSON(t, "LIVE_NETWORK_MAP_INVENTORY_ERROR", map[string]string{"reason": reason, "code": liveErrorCode(readErr)})
	} else if page.Partial {
		reason = "partial"
	}
	// A valid live batch followed by an invalid node must roll back completely.
	unchanged, prior := encryptedProjectRecords(t, s, p.ID), cursor
	bad := page.mapBatch
	bad.Nodes = append(slices.Clone(bad.Nodes), MapNode{Kind: "invalid"})
	if len(bad.Assets) > 0 {
		bad.Assets = slices.Clone(bad.Assets)
		bad.Assets[0].Nodes = append(slices.Clone(bad.Assets[0].Nodes), MapNode{Kind: "invalid"})
	}
	if s.commitMap(p.ID, &cursor, bad, page.Next, page.Bytes, nil, reason) == nil || !reflect.DeepEqual(prior, cursor) || !reflect.DeepEqual(unchanged, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("invalid map page did not roll back atomically")
	}
	if err := s.commitMap(p.ID, &cursor, page.mapBatch, page.Next, page.Bytes, nil, reason); err != nil {
		t.Fatal("live inventory checkpoint failed: " + liveErrorCode(err))
	}
	// Close while running: startup must recover the same encrypted generation,
	// frozen timestamps and continuation without publishing partial staging data.
	checkpoint := cursor
	if err := s.Close(); err != nil {
		t.Fatal("checkpoint close failed")
	}
	s = nil
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal("encrypted checkpoint recovery failed")
	}
	view, err := s.NetworkMap(p.ID)
	if err != nil || view.Summary.Status != "interrupted" || !view.Summary.CanResume || len(view.Nodes) != 0 {
		t.Fatal("running map did not recover privately")
	}
	_, cursor, err = s.beginMap(p.ID, true)
	if err != nil || cursor.Stage != checkpoint.Stage || cursor.Token != checkpoint.Token || !reflect.DeepEqual(cursor.Run, checkpoint.Run) {
		t.Fatal("recovery changed frozen map continuation")
	}
	// Reach the first log page manually so a real continuation can be replayed.
	for cursor.Progress.Phase == "inventory" && cursor.Status == "running" {
		page, err := probe.ReadMapInventory(ctx, p, cursor.Run.To, cursor.Token, byteBudget-cursor.Progress.Bytes)
		if err != nil {
			t.Fatalf("inventory continuation failed: %s; bounded bytes read: %d", liveErrorCode(err), page.Bytes)
		}
		reason := ""
		if page.Partial {
			reason = "partial"
		}
		if err := s.commitMap(p.ID, &cursor, page.mapBatch, page.Next, page.Bytes, nil, reason); err != nil {
			t.Fatal("inventory page commit failed: " + liveErrorCode(err))
		}
		if cursor.Progress.Pages%25 == 0 {
			printLiveJSON(t, "LIVE_NETWORK_MAP_INVENTORY_PROGRESS", cursor.Progress)
		}
	}
	replayVerified := false
	if cursor.Status == "running" {
		logs, err := probe.ReadMapLogs(ctx, p, cursor.Run, cursor.Token, byteBudget-cursor.Progress.Bytes)
		if err != nil {
			t.Fatal("bounded live traffic read failed: " + liveErrorCode(err))
		}
		if err := s.commitMap(p.ID, &cursor, mapBatch{}, logs.Next, logs.Bytes, logs.Entries, ""); err != nil {
			t.Fatal("live traffic checkpoint failed: " + liveErrorCode(err))
		}
		if cursor.Status == "running" && len(logs.Entries) > 0 {
			progress := cursor.Progress
			if err := s.resetMapToken(p.ID, &cursor); err != nil {
				t.Fatal("replay reset failed")
			}
			if err := s.commitMap(p.ID, &cursor, mapBatch{}, logs.Next, logs.Bytes, logs.Entries, ""); err != nil {
				t.Fatal("live page replay failed")
			}
			if cursor.Progress.Records != progress.Records || cursor.Progress.Nodes != progress.Nodes || cursor.Progress.Edges != progress.Edges {
				t.Fatal("replay inflated map aggregates")
			}
			replayVerified = true
		}
	}
	if cursor.Status == "running" {
		if err := s.interruptMap(p.ID, cursor, "interrupted"); err != nil {
			t.Fatal("map pause failed")
		}
		engine = New(s, func(context.Context, Project) (Reader, error) { return probe, nil })
		if err := engine.RefreshNetworkMap(p.ID, true); err != nil {
			t.Fatal("engine could not resume live map")
		}
		waitLiveInventory(t, engine, p.ID)
	}
	view, err = s.NetworkMap(p.ID)
	if err != nil {
		t.Fatal("published map unavailable")
	}
	printLiveJSON(t, "LIVE_NETWORK_MAP_COVERAGE", view.Summary)
	if view.Summary.Status != "complete" && view.Summary.Status != "partial" {
		t.Fatal("live map did not publish a bounded result")
	}
	if len(view.Nodes) == 0 {
		t.Fatal("live map contained no normalized resources or observations")
	}
	nodes, edges := map[string]int{}, map[string]int{}
	ids := map[string]bool{}
	for _, node := range view.Nodes {
		nodes[node.Kind]++
		ids[node.ID] = true
	}
	for _, edge := range view.Edges {
		if !ids[edge.From] || !ids[edge.To] {
			t.Fatal("map edge references missing node")
		}
		edges[edge.Kind]++
		edges["source_"+edge.Source]++
	}
	// A new interrupted refresh must keep the last published generation intact.
	_, retry, err := s.beginMap(p.ID, false)
	if err != nil {
		t.Fatal("retained graph refresh failed")
	}
	if err := s.interruptMap(p.ID, retry, "interrupted"); err != nil {
		t.Fatal("refresh interruption failed")
	}
	retained, err := s.NetworkMap(p.ID)
	if err != nil || !reflect.DeepEqual(retained.Nodes, view.Nodes) || !reflect.DeepEqual(retained.Edges, view.Edges) || retained.Summary.PublishedAt != view.Summary.PublishedAt {
		t.Fatal("interruption replaced published graph")
	}
	if engine != nil {
		err = engine.Close()
		engine = nil
	} else {
		err = s.Close()
	}
	s = nil
	if err != nil {
		t.Fatal("populated map close failed")
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal("populated map encrypted reopen failed")
	}
	restored, err := s.NetworkMap(p.ID)
	if err != nil || !reflect.DeepEqual(restored.Nodes, view.Nodes) || !reflect.DeepEqual(restored.Edges, view.Edges) {
		t.Fatal("encrypted reopen changed graph")
	}
	for name, value := range baseline {
		if !bytes.Equal(value, encryptedProjectRecords(t, s, p.ID)[name]) {
			t.Fatal("map rewrote unrelated project data")
		}
	}
	inspectLiveMapPrivacy(t, s, privacy)
	disk, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal("encrypted file inspection failed")
	}
	for _, node := range view.Nodes {
		for _, value := range []string{node.IP, node.Resource} {
			if len(value) > 5 && bytes.Contains(disk, []byte(value)) {
				t.Fatal("map identity persisted in plaintext")
			}
		}
	}
	if bytes.Contains(disk, connection.CredentialJSON) || len(checkpoint.Token) > 5 && bytes.Contains(disk, []byte(checkpoint.Token)) {
		t.Fatal("credential or continuation persisted in plaintext")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != Filename {
		t.Fatal("unexpected persisted test data")
	}
	printLiveJSON(t, "LIVE_NETWORK_MAP_RESULT", map[string]any{
		"project": cloud, "sample_seconds": 120, "event_budget": p.MaxEvents, "byte_budget": byteBudget, "summary": view.Summary, "node_kinds": nodes, "edge_evidence": edges,
		"atomic_rollback_verified": true, "interruption_resume_verified": true, "live_page_replay_verified": replayVerified,
		"encrypted_reopen_verified": true, "previous_graph_retained_verified": true, "unrelated_records_unchanged": true,
		"encrypted_records_inspected": true, "cloud_writes": false, "active_probes_sent": false, "raw_logs_stored": false,
		"raw_api_responses_stored": false, "production_database_opened_writable": false,
	})
	if guard.snapshot()["refused_operation"] != 0 {
		t.Fatal("connector attempted an operation outside the live allowlist")
	}
	if os.Getenv("VULMAN_LIVE_GCP_MAP_UI") == "1" {
		verifyLiveNetworkMapUI(t, view)
	}
}

// The browser receives normalized map data over stdin only. Credentials, raw
// payloads and production encryption keys never leave the Go test process.
func verifyLiveNetworkMapUI(t *testing.T, view NetworkMapView) {
	t.Helper()
	data, err := json.Marshal(view)
	if err != nil || len(data) > 16<<20 {
		t.Fatal("normalized UI input exceeded its bound")
	}
	defer clear(data)
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal("UI test source unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "node", filepath.Join(root, "scripts", "test-live-network-map-ui.cjs"))
	command.Dir, command.Stdin, command.Stderr = root, bytes.NewReader(data), io.Discard
	output, runErr := command.Output()
	defer clear(output)
	var report struct {
		OK              bool   `json:"ok"`
		Phase           string `json:"phase"`
		Layouts         int    `json:"layouts"`
		ResourceDialogs int    `json:"resourceDialogs"`
		RelatedLinks    int    `json:"relatedLinks"`
		GroupedDialogs  int    `json:"groupedDialogs"`
		HelpDialogs     int    `json:"helpDialogs"`
		ConsoleErrors   int    `json:"consoleErrors"`
		Nodes           int    `json:"nodes"`
		Links           int    `json:"links"`
		ResourceKinds   int    `json:"resourceKinds"`
	}
	if len(output) > 4096 || json.Unmarshal(output, &report) != nil {
		t.Fatal("live browser UI result unavailable")
	}
	if !slices.Contains([]string{"input", "browser", "layout", "resource_dialog", "related_links", "grouped_dialog", "help_dialog", "complete"}, report.Phase) {
		t.Fatal("invalid browser UI result")
	}
	printLiveJSON(t, "LIVE_NETWORK_MAP_UI", report)
	if runErr != nil || !report.OK || report.Layouts != 6 || report.ResourceDialogs != 6*report.ResourceKinds || report.GroupedDialogs != 6 || report.HelpDialogs != 6 || report.ConsoleErrors != 0 || report.Nodes != len(view.Nodes) || report.Links != len(view.Edges) {
		t.Fatal("live-data Network map browser verification failed")
	}
}
