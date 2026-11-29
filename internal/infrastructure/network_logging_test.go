package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func readinessReader(t *testing.T, change func(*http.Request) (int, string, bool)) *gcpReader {
	t.Helper()
	g := configReader(t, func(request *http.Request) (int, string) {
		if !allowedNetworkLoggingRead("example-production", request.Method, request.URL.String()) {
			t.Error("readiness used an operation outside its fixed read-only scope")
			return 403, `{}`
		}
		if change != nil {
			if status, body, handled := change(request); handled {
				return status, body
			}
		}
		switch {
		case strings.HasSuffix(request.URL.Path, "/aggregated/subnetworks"):
			return 200, `{"items":{"regions/private":{"subnetworks":[{"enableFlowLogs":false},{"logConfig":{"enable":false}}]}}}`
		case strings.HasSuffix(request.URL.Path, "/global/firewalls"):
			return 200, `{"items":[{"logConfig":{"enable":false}},{"disabled":true,"logConfig":{"enable":true}}]}`
		case strings.HasSuffix(request.URL.Path, "/getXpnHost"):
			return 204, ""
		default:
			return 200, `{}`
		}
	})
	g.verificationTokens, g.artifactTokens = g.tokens, g.tokens
	return g
}

func TestNetworkReadinessDistinguishesDisabledFromNoLogsAndUnknown(t *testing.T) {
	for _, test := range []struct {
		name                string
		change              func(*http.Request) (int, string, bool)
		configuration, logs string
		partial             bool
	}{
		{"disabled", nil, "disabled", "none", false},
		{"enabled without logs", func(r *http.Request) (int, string, bool) {
			if strings.HasSuffix(r.URL.Path, "/aggregated/subnetworks") {
				return 200, `{"items":{"regions/private":{"subnetworks":[{"logConfig":{"enable":true}}]}}}`, true
			}
			return 0, "", false
		}, "enabled", "none", false},
		{"permission denied", func(r *http.Request) (int, string, bool) {
			if r.URL.Host == "networkmanagement.googleapis.com" {
				return 403, `{"error":{"message":"PRIVATE_ERROR_DO_NOT_STORE"}}`, true
			}
			return 0, "", false
		}, "unknown", "none", true},
		{"partial scopes", func(r *http.Request) (int, string, bool) {
			if strings.HasSuffix(r.URL.Path, "/aggregated/subnetworks") {
				return 200, `{"items":{"regions/private":{"warning":{"code":"UNREACHABLE"}}}}`, true
			}
			return 0, "", false
		}, "unknown", "none", true},
		{"incomplete pagination", func(r *http.Request) (int, string, bool) {
			if r.URL.Host == "networkmanagement.googleapis.com" {
				return 200, `{"nextPageToken":"private-next"}`, true
			}
			return 0, "", false
		}, "unknown", "none", true},
		{"incomplete log search", func(r *http.Request) (int, string, bool) {
			if r.URL.Host == "logging.googleapis.com" {
				return 200, `{"nextPageToken":"private-log-page"}`, true
			}
			return 0, "", false
		}, "disabled", "unknown", false},
		{"other Shared VPC", func(r *http.Request) (int, string, bool) {
			if strings.HasSuffix(r.URL.Path, "/getXpnHost") {
				return 200, `{"name":"other-project"}`, true
			}
			return 0, "", false
		}, "unknown", "none", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := readinessReader(t, test.change)
			r, err := g.CheckNetworkLogging(context.Background(), testProject())
			if err != nil || r.Flow.Configuration != test.configuration || r.Flow.Logs != test.logs || r.Flow.Partial != test.partial {
				t.Fatalf("incorrect readiness status: %+v %v", r.Flow, err)
			}
			data, _ := json.Marshal(r)
			for _, value := range []string{"PRIVATE_ERROR_DO_NOT_STORE", "private-next", "private-log-page", "regions/private", "other-project"} {
				if bytes.Contains(data, []byte(value)) {
					t.Fatal("private API metadata escaped into the readiness report")
				}
			}
		})
	}
}

func TestNetworkReadinessReadsOnlyLogNamesAndKeepsHistoricLogsSeparate(t *testing.T) {
	g := readinessReader(t, func(r *http.Request) (int, string, bool) {
		if r.URL.Host != "logging.googleapis.com" {
			return 0, "", false
		}
		if r.URL.Query().Get("fields") != "entries(logName),nextPageToken" {
			t.Error("log payload fields were requested")
		}
		var query struct {
			Resources []string `json:"resourceNames"`
			Filter    string   `json:"filter"`
			Size      int      `json:"pageSize"`
		}
		if json.NewDecoder(r.Body).Decode(&query) != nil || query.Size != 1 || !slices.Equal(query.Resources, []string{"projects/example-production"}) {
			t.Error("log presence request lost project/sample bounds")
		}
		kind := "firewall"
		if strings.Contains(query.Filter, "vpc_flows") {
			kind = "vpc_flows"
		}
		return 200, `{"entries":[{"logName":"projects/example-production/logs/compute.googleapis.com%2F` + kind + `"}]}`, true
	})
	r, err := g.CheckNetworkLogging(context.Background(), testProject())
	if err != nil || r.Flow.Logs != "present" || r.Firewall.Logs != "present" || r.Flow.Configuration != "disabled" {
		t.Fatal("historical logs were confused with current logging settings", err)
	}
}

type fakeNetworkReadiness struct {
	Reader
	check func(context.Context, Project) (NetworkLoggingReport, error)
}

func (r fakeNetworkReadiness) CheckNetworkLogging(ctx context.Context, p Project) (NetworkLoggingReport, error) {
	return r.check(ctx, p)
}

func readinessReport(p Project) NetworkLoggingReport {
	now := time.Now().UTC()
	return NetworkLoggingReport{TCPConnection: &NetworkLogStatus{Configuration: "disabled", Inspected: 2, Disabled: 2, Logs: "none"}, Project: p.CloudProject, ProjectRevision: p.Revision, CheckedAt: now, From: now.Add(-24 * time.Hour), To: now, Flow: NetworkLogStatus{Configuration: "disabled", Inspected: 49, Disabled: 49, Logs: "none"}, Firewall: NetworkLogStatus{Configuration: "disabled", Inspected: 15, Disabled: 15, Logs: "none"}}
}

func TestNetworkReadinessPersistsEncryptedIndependentRecords(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	if err := s.commit(p.ID, &cursor, Page{Next: "private-assessment-cursor"}, []analyzedEvent{{Key: "retained", Findings: []Finding{{ID: "retained", Rule: "secret", Severity: "HIGH"}}}}); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	version, _ := s.Snapshot("", p.ID)
	e := New(s, func(context.Context, Project) (Reader, error) {
		return fakeNetworkReadiness{check: func(_ context.Context, p Project) (NetworkLoggingReport, error) { return readinessReport(p), nil }}, nil
	})
	t.Cleanup(e.cancel)
	r, err := e.CheckNetworkLogging(p.ID)
	if err != nil || r.Flow.Disabled != 49 {
		t.Fatal("readiness check could not commit", err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range before {
		if !bytes.Equal(value, after[key]) {
			t.Fatal("readiness check rewrote credentials, findings or assessment state")
		}
	}
	delta, err := s.Snapshot(version.Version, p.ID)
	if err != nil || delta.Projects[0].NetworkLogging == nil || delta.Findings != nil {
		t.Fatal("readiness polling unnecessarily reloaded findings or lost the report", err)
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil || bytes.Contains(disk, []byte(`"network_logging"`)) || bytes.Contains(disk, []byte(`"configuration"`)) {
		t.Fatal("readiness metadata was not encrypted")
	}
	// A status check must leave the running assessment and its edit lock intact.
	p.CloudProject = "different-project"
	if _, err := s.Save(p.ID, p); err == nil {
		t.Fatal("a running assessment unexpectedly allowed a project edit")
	}
}

func TestNetworkReadinessFencesEditsAndCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		s := testStore(t)
		p := saveTestProject(t, s)
		started, release := make(chan struct{}), make(chan struct{})
		e := New(s, func(context.Context, Project) (Reader, error) {
			return fakeNetworkReadiness{check: func(ctx context.Context, p Project) (NetworkLoggingReport, error) {
				close(started)
				select {
				case <-ctx.Done():
					return NetworkLoggingReport{}, ctx.Err()
				case <-release:
					return readinessReport(p), nil
				}
			}}, nil
		})
		result := make(chan error, 1)
		go func() { _, err := e.CheckNetworkLogging(p.ID); result <- err }()
		<-started
		if cancelled {
			e.CancelNetworkLogging(p.ID)
		} else {
			p.Description = "changed while checking"
			if _, err := s.Save(p.ID, p); err != nil {
				t.Fatal(err)
			}
			close(release)
		}
		if err := <-result; err == nil {
			t.Fatal("stale or cancelled readiness was saved")
		}
		state, _ := s.Snapshot("", p.ID)
		if state.Projects[0].NetworkLogging != nil {
			t.Fatal("discarded readiness changed project state")
		}
		e.cancel()
	}
}

func TestNetworkReadinessReportValidationAndScopeDeletion(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	connection, _, _ := s.CloudConnection(p.ID)
	r := readinessReport(p)
	if err := s.saveNetworkLogging(p.ID, connection.Revision, r); err != nil {
		t.Fatal(err)
	}
	if err := s.saveNetworkLogging(p.ID, connection.Revision+1, r); err == nil {
		t.Fatal("stale credential revision accepted")
	}
	r.Flow.Reason = "PRIVATE_API_BODY"
	if err := s.saveNetworkLogging(p.ID, connection.Revision, r); err == nil {
		t.Fatal("unclassified error body entered the database")
	}
	p.CloudProject = "different-project"
	if _, err := s.Save(p.ID, p); err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if state.Projects[0].NetworkLogging != nil {
		t.Fatal("scope edit retained the previous project's readiness data")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		if bucket.Get([]byte(s.fingerprint("network-logging", p.ID))) != nil {
			return errors.New("readiness record survived scope change")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkReadinessShutdownRetainsPreviousResultAndCheckpoints(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "pending-assessment-page"}, nil); err != nil {
		t.Fatal(err)
	}
	connection, _, err := s.CloudConnection(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveNetworkLogging(p.ID, connection.Revision, readinessReport(p)); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	started := make(chan struct{})
	e := New(s, func(context.Context, Project) (Reader, error) {
		return fakeNetworkReadiness{check: func(ctx context.Context, _ Project) (NetworkLoggingReport, error) {
			close(started)
			<-ctx.Done()
			return NetworkLoggingReport{}, ctx.Err()
		}}, nil
	})
	result := make(chan error, 1)
	go func() { _, err := e.CheckNetworkLogging(p.ID); result <- err }()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- e.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("engine shutdown did not cancel its readiness check")
	}
	if err := <-result; err == nil {
		t.Fatal("shutdown readiness check reported success")
	}
	reopened, err := Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	after := encryptedProjectRecords(t, reopened, p.ID)
	key := reopened.fingerprint("network-logging", p.ID)
	if !bytes.Equal(before[key], after[key]) {
		t.Fatal("interrupted check changed saved readiness")
	}
	_, resumed, err := reopened.begin(p.ID, true)
	if err != nil || resumed.ID != cursor.ID || resumed.PageToken != "pending-assessment-page" {
		t.Fatal("shutdown readiness check changed assessment recovery", err)
	}
	if _, err := e.CheckNetworkLogging(p.ID); err == nil {
		t.Fatal("closed engine accepted a new readiness check")
	}
}

func TestNetworkReadinessSurvivesRestartWithoutChangingRecovery(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	if err := s.commit(p.ID, &cursor, Page{Next: "preserved-page"}, []analyzedEvent{{Key: "seen"}}); err != nil {
		t.Fatal(err)
	}
	connection, _, _ := s.CloudConnection(p.ID)
	if err := s.saveNetworkLogging(p.ID, connection.Revision, readinessReport(p)); err != nil {
		t.Fatal(err)
	}
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	state, err := reopened.Snapshot("", p.ID)
	if err != nil || state.Projects[0].NetworkLogging == nil || state.Projects[0].NetworkLogging.Flow.Disabled != 49 {
		t.Fatal("encrypted readiness did not survive restart", err)
	}
	_, resumed, err := reopened.begin(p.ID, true)
	if err != nil || resumed.ID != cursor.ID || resumed.PageToken != "preserved-page" || resumed.Processed != cursor.Processed {
		t.Fatal("readiness changed the assessment's restart cursor", err)
	}
}

func TestCompletedNetworkCheckSurvivesEditorSaveAndEngineRestart(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	e := New(s, func(context.Context, Project) (Reader, error) {
		return fakeNetworkReadiness{check: func(_ context.Context, p Project) (NetworkLoggingReport, error) {
			return readinessReport(p), nil
		}}, nil
	})
	t.Cleanup(func() { _ = e.Close() })
	report, err := e.CheckNetworkLogging(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	connection, _, err := s.CloudConnection(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	p.Name = "Edited display name"
	if _, err := s.SaveWithConnection(p.ID, p, connection, connection.Revision); err != nil {
		t.Fatal(err)
	}
	key := s.fingerprint("network-logging", p.ID)
	if !bytes.Equal(before[key], encryptedProjectRecords(t, s, p.ID)[key]) {
		t.Fatal("saving the editor changed the completed network check")
	}
	dir, aead, indexKey := s.root.Name(), s.aead, s.indexKey
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, indexKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	state, err := reopened.Snapshot("", p.ID)
	if err != nil || len(state.Projects) != 1 || !reflect.DeepEqual(state.Projects[0].NetworkLogging, &report) {
		t.Fatal("completed check did not survive a save and restart", err)
	}
	if state.Projects[0].Name != p.Name || state.Projects[0].Revision == report.ProjectRevision {
		t.Fatal("saved report lost its original project revision or blocked project edits")
	}
}

func TestNetworkReadinessAllowlistRejectsWritesAndPrivateScopes(t *testing.T) {
	for _, endpoint := range []string{"https://compute.googleapis.com/compute/v1/projects/example-production/global/firewalls?fields=items(disabled,logConfig(enable)),nextPageToken", "https://logging.googleapis.com/v2/entries:list?fields=entries(logName),nextPageToken"} {
		method := http.MethodGet
		if strings.Contains(endpoint, "entries:list") {
			method = http.MethodPost
		}
		if !allowedGoogleRead("example-production", method, endpoint) {
			t.Fatal("fixed read operation not allowed")
		}
		if allowedGoogleRead("other-project", method, endpoint) && method == http.MethodGet {
			t.Fatal("foreign project allowed")
		}
		if allowedGoogleRead("example-production", http.MethodPatch, endpoint) {
			t.Fatal("write operation allowed")
		}
	}
	if allowedNetworkLoggingRead("example-production", http.MethodPost, loggingEndpoint+"?fields=entries") {
		t.Fatal("raw log payload projection allowed")
	}
}
