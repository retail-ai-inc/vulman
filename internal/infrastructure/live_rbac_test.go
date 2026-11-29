//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const liveRBACFilter = ` AND log_id("cloudaudit.googleapis.com/activity") AND protoPayload.serviceName="k8s.io" AND protoPayload.methodName=~"^io\\.k8s\\.authorization\\.rbac\\.v(1|1beta1)\\.(roles|clusterroles|rolebindings|clusterrolebindings)\\.(create|update|patch)$"`

type liveRBACTransport struct {
	guard        *liveReadGuard
	project      Project
	run          Run
	impersonate  string
	base         http.RoundTripper
	availability bool
}

func (g liveRBACTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || request.URL.User != nil || request.URL.RawQuery != "" || request.URL.Fragment != "" || request.URL.RawPath != "" {
		return nil, errors.New("RBAC test refused endpoint")
	}
	if request.Method == http.MethodPost && (request.URL.String() == "https://oauth2.googleapis.com/token" || request.URL.String() == "https://accounts.google.com/o/oauth2/token" || g.impersonate != "" && request.URL.String() == "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"+g.impersonate+":generateAccessToken") {
		return g.guard.RoundTrip(request)
	}
	if request.Method != http.MethodPost || request.URL.String() != loggingEndpoint {
		return nil, errors.New("RBAC test refused operation outside log reads")
	}
	var body struct {
		Resources []string `json:"resourceNames"`
		Filter    string   `json:"filter"`
		Order     string   `json:"orderBy"`
		Size      int      `json:"pageSize"`
		Token     string   `json:"pageToken"`
	}
	if json.NewDecoder(io.LimitReader(request.Body, 64<<10)).Decode(&body) != nil || !slices.Equal(body.Resources, []string{"projects/" + g.project.CloudProject}) || body.Filter != logFilter(g.project, g.run) || body.Order != "timestamp asc" || body.Size != 50 || len(body.Token) > 16384 {
		return nil, errors.New("RBAC test refused unbounded query")
	}
	_ = request.Body.Close()
	if g.availability {
		body.Filter += ` AND log_id("cloudaudit.googleapis.com/activity") AND protoPayload.serviceName="k8s.io"`
	} else {
		body.Filter += liveRBACFilter
	}
	body.Order = "timestamp desc"
	data, err := json.Marshal(body)
	if err != nil {
		return nil, errors.New("RBAC query encoding failed")
	}
	request = request.Clone(request.Context())
	request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
	base := g.base
	if base == nil {
		base = http.DefaultTransport
	}
	response, err := base.RoundTrip(request)
	if err != nil {
		g.guard.record("rbac_log_read_network_error")
	} else {
		g.guard.record("rbac_log_read_http_" + strconv.Itoa(response.StatusCode))
	}
	return response, err
}

func liveRBACWorkspaceHash(dir string) ([32]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(Filename)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func TestLiveGCPKubernetesRBAC(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_RBAC") != "1" {
		t.Skip("explicit live RBAC opt-in required")
	}
	workspace := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE")
	p := Project{Name: "Read-only live RBAC test", Provider: "gcp", CloudProject: os.Getenv("VULMAN_LIVE_GCP_PROJECT"), Sources: []string{"audit"}, LookbackDays: 7, MaxEvents: 500, MaxMiB: 16, MaxMinutes: 2}
	availability := os.Getenv("VULMAN_LIVE_GCP_RBAC_AVAILABILITY") == "1"
	if availability {
		p.MaxEvents, p.MaxMiB = 100, 2
	}
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures.Enabled = false
	settings.AuthorizationDenials.Enabled = false
	settings.PolicyDenials.Enabled = false
	settings.PortScan.Enabled = false
	p.WindowRules = &settings
	if Validate(&p) != nil || workspace == "" {
		t.Fatal("explicit valid project and saved workspace required")
	}
	beforeHash, err := liveRBACWorkspaceHash(workspace)
	if err != nil {
		t.Fatal("saved workspace fingerprint unavailable")
	}
	connection, err := liveWorkspaceConnection(workspace, p.CloudProject)
	if err != nil {
		t.Fatal("read-only saved connection unavailable: " + liveErrorCode(err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("credential initialization failed: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("ephemeral key initialization failed")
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
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal("test project registration failed")
	}
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal("test assessment failed to begin")
	}
	guard := &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}
	g.client.Transport = liveRBACTransport{guard: guard, project: p, run: cursor.Run, impersonate: connection.Impersonate, availability: availability}
	t.Cleanup(func() { printLiveJSON(t, "LIVE_RBAC_REQUESTS", guard.snapshot()) })
	privacy := map[string]bool{}
	shapes, classes := map[string]int{}, map[string]int{}
	pages := 0
	var downloaded int64
	rollback, reopen, replay := false, false, false
	for {
		page, readErr := g.Read(ctx, p, cursor.Run, cursor.PageToken, 50, (int64(p.MaxMiB)<<20)-cursor.Bytes)
		downloaded += page.Bytes
		if readErr != nil {
			if errors.Is(readErr, errByteLimit) || ctx.Err() != nil {
				cursor.Status, cursor.Reason = "partial", "sample_limit"
				break
			}
			t.Fatal("bounded RBAC log read failed: " + liveErrorCode(readErr))
		}
		pages++
		batch := analyzedSecurity(s, p, cursor.Run, page.Entries...)
		for n, raw := range page.Entries {
			if raw.Timestamp.Before(cursor.From) || !raw.Timestamp.Before(cursor.To) || auditLogKind(raw.LogName) != "activity" {
				t.Fatal("response outside fixed RBAC time/category scope")
			}
			liveRBACShape(shapes, privacy, raw)
			for _, finding := range batch[n].Findings {
				if finding.Rule != "kubernetes_rbac" {
					t.Fatal("unexpected finding outside RBAC rule")
				}
				for _, class := range finding.Kubernetes.Classes {
					classes[class]++
				}
			}
		}
		if !rollback {
			before, records := cursor, encryptedProjectRecords(t, s, p.ID)
			bad := SecurityEvent{Schema: eventSchemaVersion + 1, Provider: "gcp", Time: cursor.From.Add(time.Second), ResourceKey: s.fingerprint("invalid-rbac-live")}
			rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("bad-rbac-live-page"), Security: &bad})
			if s.commit(p.ID, &cursor, page, rejected) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
				t.Fatal("rejected page partially committed")
			}
			rollback = true
		}
		if err := s.commit(p.ID, &cursor, page, batch); err != nil {
			t.Fatal("atomic RBAC commit failed: " + liveErrorCode(err))
		}
		if !reopen {
			liveInspectPrivacy(t, s, privacy)
			before := cursor
			records := encryptedProjectRecords(t, s, p.ID)
			if err := s.Close(); err != nil {
				t.Fatal("test store close failed")
			}
			s = nil
			s, err = Open(dir, aead, key)
			if err != nil {
				t.Fatal("encrypted RBAC recovery failed")
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Projects[0].Run.Status != "interrupted" {
				t.Fatal("running checkpoint was not recovered")
			}
			_, cursor, err = s.begin(p.ID, true)
			if err != nil || !reflect.DeepEqual(before, cursor) {
				t.Fatal("fixed RBAC checkpoint was not preserved")
			}
			after := encryptedProjectRecords(t, s, p.ID)
			for name, data := range records {
				if strings.HasPrefix(name, "findings/") && !bytes.Equal(data, after[name]) {
					t.Fatal("recovery rewrote encrypted findings")
				}
			}
			reopen = true
			if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.Processed != before.Processed || cursor.RBACChecked != before.RBACChecked || cursor.RBACSkipped != before.RBACSkipped {
				t.Fatal("replay changed RBAC counters")
			}
			replay = true
		}
		if page.Next == "" {
			cursor.Status = "complete"
			break
		}
		if cursor.Processed >= p.MaxEvents || cursor.Bytes >= int64(p.MaxMiB)<<20 || pages >= 10 || availability && pages >= 1 {
			cursor.Status, cursor.Reason = "partial", "sample_limit"
			break
		}
	}
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal("final RBAC checkpoint failed")
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal("test results unavailable")
	}
	liveInspectPrivacy(t, s, privacy)
	afterHash, err := liveRBACWorkspaceHash(workspace)
	if err != nil || beforeHash != afterHash {
		t.Fatal("production workspace changed during read-only test")
	}
	label := "LIVE_RBAC_RESULT"
	maxRecords := 500
	if availability {
		label = "LIVE_GKE_AUDIT_AVAILABILITY_RESULT"
		maxRecords = 50
	}
	printLiveJSON(t, label, map[string]any{"project": p.CloudProject, "from": cursor.From, "to": cursor.To, "lookback_days": 7, "max_records": maxRecords, "max_mib": p.MaxMiB, "max_seconds": 90, "status": cursor.Status, "reason": cursor.Reason, "records": cursor.Processed, "pages": pages, "bytes": downloaded, "checkpoint_accounted_bytes": cursor.Bytes, "assessed": cursor.RBACChecked, "unverified": cursor.RBACSkipped, "findings": len(state.Findings), "risk_classes": classes, "response_shapes": shapes, "atomic_rollback_verified": rollback, "encrypted_reopen_resume_verified": reopen, "page_replay_verified": replay, "encrypted_records_inspected": true, "production_workspace_unchanged": true, "cloud_writes": false, "raw_logs_stored": false})
}

func TestLiveRBACGuardRejectsMutationsAndUnboundedReads(t *testing.T) {
	p := testProject()
	p.Sources = []string{"audit"}
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	for _, change := range []string{"valid", "project", "filter", "size", "order", "endpoint", "method", "query"} {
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
		case "endpoint":
			address = "https://logging.googleapis.com/v2/entries:write"
		case "method":
			method = http.MethodDelete
		case "query":
			address += "?extra=1"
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
		g := liveRBACTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, base: transportFunc(func(request *http.Request) (*http.Response, error) {
			called = true
			var query map[string]any
			if json.NewDecoder(request.Body).Decode(&query) != nil || query["filter"] != logFilter(p, run)+liveRBACFilter || query["orderBy"] != "timestamp desc" {
				t.Fatal("narrowed query lost its fixed scope")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
		})}
		response, err := g.RoundTrip(request)
		if change == "valid" && (err != nil || !called) || change != "valid" && (err == nil || called) {
			t.Fatal("RBAC guard allowlist failed", change)
		}
		if response != nil {
			_ = response.Body.Close()
		}
	}
}

func TestLiveRBACFilterMatchesOnlySupportedMutationMethods(t *testing.T) {
	_, quoted, ok := strings.Cut(liveRBACFilter, `protoPayload.methodName=~`)
	if !ok {
		t.Fatal("missing fixed method filter")
	}
	pattern, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"v1", "v1beta1"} {
		for _, kind := range []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"} {
			for _, action := range []string{"create", "update", "patch"} {
				if !matcher.MatchString("io.k8s.authorization.rbac." + version + "." + kind + "." + action) {
					t.Fatal("supported RBAC mutation excluded")
				}
			}
		}
	}
	for _, method := range []string{"io.k8s.authorization.rbac.v1.roles.delete", "io.k8s.authorization.rbac.v1.roles.get", "io.k8s.authorization.rbac.v1.pods.create", "xio.k8s.authorization.rbac.v1.roles.create", "io.k8s.authorization.rbac.v1.roles.create.extra"} {
		if matcher.MatchString(method) {
			t.Fatal("unsupported method entered filter")
		}
	}
}

func liveRBACShape(counts map[string]int, privacy map[string]bool, raw Event) {
	var audit struct {
		Method   string             `json:"methodName"`
		Service  string             `json:"serviceName"`
		Status   struct{ Code int } `json:"status"`
		Response json.RawMessage    `json:"response"`
		Request  json.RawMessage    `json:"request"`
		Auth     struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
	}
	if json.Unmarshal(raw.Audit, &audit) != nil {
		counts["malformed_audit"]++
		return
	}
	if audit.Status.Code == 0 {
		counts["successful"]++
	} else {
		counts["failed_request"]++
	}
	if strings.HasPrefix(audit.Method, "io.k8s.authorization.rbac.") {
		counts["rbac_api_record"]++
	} else {
		counts["other_kubernetes_api_record"]++
	}
	var object struct {
		Kind    string `json:"kind"`
		Version string `json:"apiVersion"`
		Meta    struct {
			Name      string `json:"name"`
			UID       string `json:"uid"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Rules    json.RawMessage `json:"rules"`
		Subjects json.RawMessage `json:"subjects"`
		Type     string          `json:"@type"`
	}
	if len(audit.Response) == 0 || string(audit.Response) == "null" {
		counts["response_absent"]++
	} else if json.Unmarshal(audit.Response, &object) != nil {
		counts["response_not_object"]++
	} else {
		counts["response_object"]++
		for _, field := range []struct{ name, value string }{{"kind", object.Kind}, {"api_version", object.Version}, {"uid", object.Meta.UID}} {
			if field.value == "" {
				counts[field.name+"_absent"]++
			} else {
				counts[field.name+"_present"]++
			}
		}
		if object.Type != "" {
			counts["typed_response_present"]++
		}
		if len(object.Rules) > 0 {
			counts["rules_present"]++
		}
		if len(object.Subjects) > 0 {
			counts["subjects_present"]++
		}
	}
	for _, v := range []string{audit.Auth.Email, audit.Auth.Subject, object.Meta.Name, object.Meta.UID, object.Meta.Namespace, string(audit.Response), string(audit.Request), string(raw.Audit), string(raw.Resource)} {
		if len(v) >= 6 {
			privacy[v] = true
		}
	}
}
