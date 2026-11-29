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
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

const liveCombinedKubernetesFilter = ` AND (log_id("cloudaudit.googleapis.com/activity") OR log_id("cloudaudit.googleapis.com/data_access")) AND protoPayload.serviceName="k8s.io" AND (protoPayload.methodName=~"^io\\.k8s\\.authorization\\.rbac\\.v(1|1beta1)\\.(roles|clusterroles|rolebindings|clusterrolebindings)\\.(create|update|patch)$" OR protoPayload.methodName=~"^io\\.k8s\\.core\\.v1\\.pods\\.exec($|\\.)")`
const liveCombinedHTTPFilter = ` AND ((resource.type="http_load_balancer" AND log_id("requests")) OR (resource.type="http_external_regional_lb_rule" AND log_id("loadbalancing.googleapis.com/external_regional_requests")))`

type liveCombinedTransport struct {
	guard       *liveReadGuard
	project     Project
	run         Run
	filter      string
	impersonate string
	base        http.RoundTripper
	pageSize    int
	order       string
	flowFields  bool
}

func (g liveCombinedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	u := request.URL
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawPath != "" {
		return nil, errors.New("combined test refused endpoint")
	}
	operation := ""
	if request.Method == http.MethodPost && u.RawQuery == "" && (u.String() == "https://oauth2.googleapis.com/token" || u.String() == "https://accounts.google.com/o/oauth2/token" || g.impersonate != "" && u.String() == "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"+g.impersonate+":generateAccessToken") {
		operation = "credential_token"
	} else if request.Method == http.MethodGet && u.RawQuery == "" && allowedGoogleRead(g.project.CloudProject, request.Method, u.String()) && (strings.HasPrefix(u.String(), computeEndpoint+g.project.CloudProject+"/global/firewalls/") || u.String() == resourceManagerEndpoint+g.project.CloudProject) {
		operation = "scoped_configuration_read"
	} else if request.Method == http.MethodPost && u.Host == "logging.googleapis.com" && u.Path == "/v2/entries:list" {
		var body struct {
			Resources []string `json:"resourceNames"`
			Filter    string   `json:"filter"`
			Order     string   `json:"orderBy"`
			Size      int      `json:"pageSize"`
			Token     string   `json:"pageToken"`
		}
		if json.NewDecoder(io.LimitReader(request.Body, 64<<10)).Decode(&body) != nil || !slices.Equal(body.Resources, []string{"projects/" + g.project.CloudProject}) || len(body.Token) > 16384 {
			return nil, errors.New("combined test refused log scope")
		}
		_ = request.Body.Close()
		if u.RawQuery == "" {
			size, order := g.pageSize, g.order
			if size == 0 {
				size = 50
			}
			if order == "" {
				order = "timestamp asc"
			}
			if body.Filter != logFilter(g.project, g.run) || body.Order != "timestamp asc" || body.Size != size || size < 1 || size > 500 || order != "timestamp asc" && order != "timestamp desc" {
				return nil, errors.New("combined test refused unbounded main query")
			}
			body.Filter += g.filter
			body.Order = order
			if g.flowFields {
				copyURL := *request.URL
				copyURL.RawQuery = (url.Values{"fields": {liveHandshakeFields}}).Encode()
				request = request.Clone(request.Context())
				request.URL = &copyURL
			}
			operation = "log_read"
		} else {
			run, project := g.run, g.project
			run.From, run.To = run.From.Add(-tcpPrefetchLookback), run.From
			project.Sources = []string{"vpc_flow"}
			if g.filter != "" || u.RawQuery != (url.Values{"fields": {tcpPrefetchFields}}).Encode() || body.Filter != logFilter(project, run)+tcpInitiationLogFilter || body.Order != "timestamp desc" || body.Size != tcpPrefetchPageSize {
				return nil, errors.New("combined test refused unbounded prefetch query")
			}
			operation = "tcp_prefetch_read"
		}
		data, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("combined query encoding failed")
		}
		request = request.Clone(request.Context())
		request.Body = io.NopCloser(bytes.NewReader(data))
		request.ContentLength = int64(len(data))
	}
	if operation == "" {
		return nil, errors.New("combined test refused cloud mutation or unsupported read")
	}
	base := g.base
	if base == nil {
		base = http.DefaultTransport
	}
	response, err := base.RoundTrip(request)
	if err != nil {
		g.guard.record(operation + "_network_error")
	} else {
		g.guard.record(operation + "_http_" + strconv.Itoa(response.StatusCode))
	}
	return response, err
}

// Capture bounded privacy probes in RAM only; summaries contain closed counters.
func captureCombinedLivePrivacy(values map[string]bool, raw Event) {
	add := func(value string) {
		if len(value) >= 6 && len(values) < 512 {
			values[value] = true
		}
	}
	for _, value := range []string{raw.Text, string(raw.JSON), string(raw.HTTP), string(raw.Audit), string(raw.Resource), raw.Labels["command.gke.io/command"]} {
		add(value)
	}
	var payload struct {
		Connection struct {
			Source      string `json:"src_ip"`
			Destination string `json:"dest_ip"`
		} `json:"connection"`
	}
	_ = json.Unmarshal(raw.JSON, &payload)
	add(payload.Connection.Source)
	add(payload.Connection.Destination)
	var request struct {
		URL    string `json:"requestUrl"`
		Remote string `json:"remoteIp"`
		Server string `json:"serverIp"`
	}
	_ = json.Unmarshal(raw.HTTP, &request)
	add(request.URL)
	add(request.Remote)
	add(request.Server)
	var audit struct {
		Resource string `json:"resourceName"`
		Auth     struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
		Request struct {
			Command json.RawMessage `json:"command"`
		} `json:"request"`
	}
	_ = json.Unmarshal(raw.Audit, &audit)
	add(audit.Resource)
	add(audit.Auth.Email)
	add(audit.Auth.Subject)
	add(string(audit.Request.Command))
}

func inspectCombinedLivePrivacy(t *testing.T, s *Store, values map[string]bool) {
	t.Helper()
	liveInspectPrivacy(t, s, values)
	forbidden := []string{"textPayload", "jsonPayload", "protoPayload", "httpRequest", "src_ip", "dest_ip", "src_port", "dest_port", "requestUrl", "remoteIp", "serverIp", "principalEmail", "principalSubject", "command", "roleRef", "subjects", "apiVersion", "resourceName", "labels"}
	var inspect func(any)
	inspect = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for key, item := range v {
				if slices.Contains(forbidden, key) {
					t.Fatal("raw log structure retained in an encrypted record")
				}
				inspect(item)
			}
		case []any:
			for _, item := range v {
				inspect(item)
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
		t.Fatal("encrypted record inspection failed")
	}
}

type liveCombinedReader struct {
	*gcpReader
	privacy map[string]bool
}

func (r liveCombinedReader) ReadTCPHandshakes(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	page, err := r.gcpReader.ReadTCPHandshakes(ctx, p, run, token, size, budget)
	for _, raw := range page.Entries {
		captureCombinedLivePrivacy(r.privacy, raw)
	}
	return page, err
}

func TestLiveGCPCombinedDetection(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_COMBINED") != "1" {
		t.Skip("explicit live combined opt-in required")
	}
	workspace := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE")
	cloudProject := os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if workspace == "" || cloudProject != "emoney-phase2-prod" {
		t.Fatal("explicit saved workspace and approved project required")
	}
	before, err := liveRBACWorkspaceHash(workspace)
	if err != nil {
		t.Fatal("saved connection database fingerprint unavailable")
	}
	connection, err := liveWorkspaceConnection(workspace, cloudProject)
	if err != nil {
		t.Fatal("saved read-only connection unavailable: " + liveErrorCode(err))
	}
	defer clear(connection.CredentialJSON)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	to := time.Now().UTC().Truncate(5 * time.Minute)
	profiles := []struct {
		name                string
		duration            time.Duration
		sources             []string
		filter              string
		records, mib, pages int
	}{
		{"kubernetes", 7 * 24 * time.Hour, []string{"audit"}, liveCombinedKubernetesFilter, 500, 8, 20},
		{"public_exposure", 24 * time.Hour, []string{"application"}, liveCombinedHTTPFilter, 500, 8, 20},
		{"network_traffic", time.Hour, []string{"vpc_flow", "firewall"}, "", 3000, 24, 65},
	}
	var results []map[string]any
	for _, profile := range profiles {
		t.Run(profile.name, func(t *testing.T) {
			profileCtx, stop := context.WithTimeout(ctx, 150*time.Second)
			defer stop()
			reader, err := NewProjectGCPReader(profileCtx, connection)
			if err != nil {
				t.Fatal("credential initialization failed: " + liveErrorCode(err))
			}
			g := reader.(*gcpReader)
			key := [32]byte{}
			if _, err := rand.Read(key[:]); err != nil {
				t.Fatal("ephemeral encryption key unavailable")
			}
			dir, aead := t.TempDir(), testCipher(t, key[:])
			s, err := Open(dir, aead, key)
			if err != nil {
				t.Fatal("isolated encrypted store unavailable")
			}
			t.Cleanup(func() {
				if s != nil {
					_ = s.Close()
				}
			})
			p := Project{Name: "Read-only combined " + profile.name, Provider: "gcp", CloudProject: cloudProject, LookbackDays: 7, Sources: profile.sources, MaxEvents: profile.records, MaxMiB: profile.mib, MaxMinutes: 3, MaxVerifications: 20}
			windows := effectiveWindowRules(nil)
			windows.AuthenticationFailures.Enabled = false
			windows.AuthorizationDenials.Enabled = false
			windows.PolicyDenials.Enabled = false
			windows.PortScan.Enabled = profile.name == "network_traffic"
			p.WindowRules = &windows
			p, err = s.Save("", p)
			if err != nil {
				t.Fatal("isolated registration failed")
			}
			_, cursor, err := s.begin(p.ID, false)
			if err != nil {
				t.Fatal("isolated checkpoint unavailable")
			}
			cursor.From, cursor.To = to.Add(-profile.duration), to
			if err := s.commit(p.ID, &cursor, Page{Next: "initializing"}, nil); err != nil {
				t.Fatal("fixed diagnostic window failed")
			}
			cursor.PageToken = ""
			// Persist the initial empty cursor without claiming end-of-input.
			if err := s.commit(p.ID, &cursor, Page{Next: ""}, nil); err != nil {
				t.Fatal("initial diagnostic cursor failed")
			}
			guard := &liveReadGuard{project: cloudProject, counts: map[string]int{}}
			g.client.Transport = liveCombinedTransport{guard: guard, project: p, run: cursor.Run, filter: profile.filter, impersonate: connection.Impersonate}
			privacy := map[string]bool{}
			if profile.name == "network_traffic" {
				e := &Engine{store: s}
				if err := e.prefetchTCP(profileCtx, p, &cursor, liveCombinedReader{g, privacy}); err != nil {
					t.Fatal("bounded TCP prefetch failed: " + liveErrorCode(err))
				}
			}
			pages := 0
			var downloaded int64
			if cursor.TCPPrefetch != nil {
				downloaded = cursor.TCPPrefetch.Bytes
			}
			rollback, reopen, replay, withRecords := false, false, false, false
			shapes := map[string]int{}
			var first, last time.Time
			for {
				if profileCtx.Err() != nil {
					cursor.Status, cursor.Reason = "partial", "time_limit"
					break
				}
				page, readErr := g.Read(profileCtx, p, cursor.Run, cursor.PageToken, 50, (int64(p.MaxMiB)<<20)-cursor.Bytes)
				downloaded += page.Bytes
				if readErr != nil {
					if errors.Is(readErr, errByteLimit) || profileCtx.Err() != nil {
						cursor.Status, cursor.Reason = "partial", "sample_limit"
					} else {
						cursor.Status, cursor.Reason = "failed", liveErrorCode(readErr)
						t.Error("bounded read failed: " + liveErrorCode(readErr))
					}
					break
				}
				pages++
				for _, raw := range page.Entries {
					if raw.Timestamp.Before(cursor.From) || !raw.Timestamp.Before(cursor.To) || !strings.HasPrefix(raw.LogName, "projects/"+cloudProject+"/logs/") {
						t.Fatal("live record escaped the fixed project/time scope")
					}
					captureCombinedLivePrivacy(privacy, raw)
					if first.IsZero() || raw.Timestamp.Before(first) {
						first = raw.Timestamp
					}
					if raw.Timestamp.After(last) {
						last = raw.Timestamp
					}
					captureCombinedLiveShape(shapes, raw)
				}
				batch := analyzedSecurity(s, p, cursor.Run, page.Entries...)
				for _, item := range batch {
					if item.Security.Traffic != nil {
						if item.Security.Traffic.Beacon {
							shapes["beacon_eligible"]++
						}
						if item.Security.Traffic.Volume {
							shapes["volume_eligible"]++
						}
					}
				}
				if !rollback && (len(batch) > 0 || page.Next == "") {
					before, records := cursor, encryptedProjectRecords(t, s, p.ID)
					invalid := SecurityEvent{Schema: eventSchemaVersion + 1, Provider: "gcp", Time: cursor.From.Add(time.Second), ResourceKey: s.fingerprint("invalid-live-combined")}
					rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("invalid-live-combined-page"), Security: &invalid})
					if s.commit(p.ID, &cursor, page, rejected) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
						t.Fatal("rejected live page partially committed")
					}
					rollback = true
				}
				if err := s.commit(p.ID, &cursor, page, batch); err != nil {
					t.Fatal("atomic live page failed: " + liveErrorCode(err))
				}
				if !reopen && (len(batch) > 0 || page.Next == "") {
					inspectCombinedLivePrivacy(t, s, privacy)
					before := cursor
					if err := s.Close(); err != nil {
						t.Fatal("isolated close failed")
					}
					s = nil
					s, err = Open(dir, aead, key)
					if err != nil {
						t.Fatal("encrypted reopen failed")
					}
					state, err := s.Snapshot("", p.ID)
					if err != nil || state.Projects[0].Run.Status != "interrupted" {
						t.Fatal("checkpoint recovery failed")
					}
					_, cursor, err = s.begin(p.ID, true)
					if err != nil || !reflect.DeepEqual(before, cursor) {
						t.Fatal("frozen recovery checkpoint changed")
					}
					reopen, withRecords = true, len(batch) > 0
					if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.Processed != before.Processed || cursor.TrafficChecked != before.TrafficChecked || cursor.ExposureChecked != before.ExposureChecked || cursor.ExecChecked != before.ExecChecked || cursor.RBACChecked != before.RBACChecked {
						t.Fatal("live page replay changed detector counters")
					}
					replay = true
				}
				if page.Next == "" {
					cursor.Status = "complete"
					break
				}
				if cursor.Processed >= p.MaxEvents || cursor.Bytes >= int64(p.MaxMiB)<<20 || pages >= profile.pages {
					cursor.Status, cursor.Reason = "partial", "sample_limit"
					break
				}
				if pages%5 == 0 {
					printLiveJSON(t, "LIVE_COMBINED_PROGRESS", map[string]any{"profile": profile.name, "records": cursor.Processed, "pages": pages, "bytes": downloaded})
				}
			}
			if err := s.finish(p.ID, cursor); err != nil {
				t.Fatal("final isolated checkpoint failed")
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil {
				t.Fatal("isolated results unavailable")
			}
			inspectCombinedLivePrivacy(t, s, privacy)
			findings := map[string]int{}
			scores := map[string]int{}
			for _, finding := range state.Findings {
				findings[finding.Rule]++
				scores[finding.Rule] = finding.Score
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != Filename {
				t.Fatal("test created an unexpected local data file")
			}
			result := map[string]any{"profile": profile.name, "project": cloudProject, "rules": cursor.Rules, "from": cursor.From, "to": cursor.To, "status": cursor.Status, "reason": cursor.Reason, "max_records": p.MaxEvents, "max_mib": p.MaxMiB, "records": cursor.Processed, "pages": pages, "downloaded_bytes": downloaded, "first_record": first, "last_record": last, "findings_by_rule": findings, "priority_scores": scores, "shapes": shapes, "rbac_checked": cursor.RBACChecked, "rbac_skipped": cursor.RBACSkipped, "exec_checked": cursor.ExecChecked, "exec_skipped": cursor.ExecSkipped, "runtime_checked": cursor.RuntimeChecked, "runtime_skipped": cursor.RuntimeSkipped, "exposure_checked": cursor.ExposureChecked, "exposure_skipped": cursor.ExposureSkipped, "tls_unassessed": cursor.TLSUnassessed, "traffic_checked": cursor.TrafficChecked, "traffic_skipped": cursor.TrafficSkipped, "beacon_unassessed": cursor.BeaconUnassessed, "volume_unassessed": cursor.VolumeUnassessed, "baseline_warmup_windows": cursor.TrafficWarmup, "state_limited": cursor.TrafficLimited, "late_records": cursor.TrafficLate, "tcp_prefetch": cursor.TCPPrefetch, "atomic_rollback_verified": rollback, "encrypted_reopen_verified": reopen, "committed_page_replay_verified": replay, "recovery_with_live_records": withRecords, "privacy_values_probed": len(privacy), "raw_structure_checks": true, "raw_logs_stored": false, "requests": guard.snapshot()}
			results = append(results, result)
			printLiveJSON(t, "LIVE_COMBINED_PROFILE", result)
		})
	}
	after, err := liveRBACWorkspaceHash(workspace)
	if err != nil || before != after {
		t.Fatal("saved connection database changed during test")
	}
	printLiveJSON(t, "LIVE_COMBINED_RESULT", map[string]any{"profiles": results, "saved_connection_database_unchanged": true, "saved_workspace_opened_read_only": true, "cloud_writes": false, "raw_logs_stored": false, "synthetic_events_in_live_counts": false})
}

func captureCombinedLiveShape(counts map[string]int, raw Event) {
	if kind := networkLogKind(raw.LogName); kind != "" {
		counts[kind]++
		captureLiveTCPMetadata(counts, raw)
		return
	}
	var resource struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(raw.Resource, &resource)
	if resource.Type == "http_load_balancer" || resource.Type == "http_external_regional_lb_rule" {
		counts["external_http_record"]++
		var request struct {
			URL      string `json:"requestUrl"`
			Protocol string `json:"protocol"`
			Status   int    `json:"status"`
		}
		_ = json.Unmarshal(raw.HTTP, &request)
		if u, err := url.Parse(request.URL); err == nil {
			if u.Scheme == "https" {
				counts["https_requested"]++
			} else if u.Scheme == "http" {
				counts["http_requested"]++
			} else {
				counts["scheme_unrecognized"]++
			}
		}
		if request.Status >= 200 && request.Status < 300 {
			counts["successful_http"]++
		} else if request.Status >= 300 && request.Status < 400 {
			counts["http_redirect"]++
		} else {
			counts["other_http_status"]++
		}
		return
	}
	var audit struct {
		Service string `json:"serviceName"`
		Method  string `json:"methodName"`
	}
	_ = json.Unmarshal(raw.Audit, &audit)
	if audit.Service == "k8s.io" {
		if strings.Contains(audit.Method, ".pods.exec") {
			counts["pod_exec_record"]++
		} else {
			counts["rbac_record"]++
		}
		if args, source, ok := gcpRuntimeArguments(raw); ok && len(args) > 0 {
			counts["arguments_"+source]++
		} else {
			counts["arguments_unavailable"]++
		}
	}
}

func TestLiveCombinedGuardRejectsWritesAndChangedScope(t *testing.T) {
	p := testProject()
	p.Sources = []string{"audit"}
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	for _, change := range []string{"valid", "project", "filter", "size", "order", "method", "write", "query", "foreign_host", "long_token"} {
		body := map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(p, run), "orderBy": "timestamp asc", "pageSize": 50}
		address, method := loggingEndpoint, http.MethodPost
		switch change {
		case "project":
			body["resourceNames"] = []string{"projects/other-project"}
		case "filter":
			body["filter"] = "timestamp >= 0"
		case "size":
			body["pageSize"] = 5000
		case "order":
			body["orderBy"] = "timestamp desc"
		case "method":
			method = http.MethodDelete
		case "write":
			address = "https://logging.googleapis.com/v2/entries:write"
		case "query":
			address += "?fields=arbitrary"
		case "foreign_host":
			address = "https://logging.googleapis.com.evil.example/v2/entries:list"
		case "long_token":
			body["pageToken"] = strings.Repeat("x", 16385)
		}
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(method, address, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		called := false
		guard := liveCombinedTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, filter: liveCombinedKubernetesFilter, base: transportFunc(func(request *http.Request) (*http.Response, error) {
			called = true
			var actual struct {
				Filter string `json:"filter"`
			}
			if json.NewDecoder(request.Body).Decode(&actual) != nil || actual.Filter != logFilter(p, run)+liveCombinedKubernetesFilter {
				t.Fatal("fixed cohort filter changed")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
		})}
		response, err := guard.RoundTrip(request)
		if change == "valid" && (err != nil || !called) || change != "valid" && (err == nil || called) {
			t.Fatal("combined allowlist accepted an unsafe query or rejected the fixed read")
		}
		if response != nil {
			_ = response.Body.Close()
		}
	}
}
