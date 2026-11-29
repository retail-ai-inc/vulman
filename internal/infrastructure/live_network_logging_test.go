//go:build integration

package infrastructure

import (
	"context"
	"errors"
	"net/http"
	"os"
	"reflect"
	"testing"
)

// Reuse the saved connection in memory only. The production workspace opens
// read-only; the new readiness record is written to a disposable encrypted DB.
func TestLiveGCPNetworkLoggingReadiness(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_NETWORK_READINESS") != "1" {
		t.Skip("explicit live network-readiness opt-in required")
	}
	p := testProject()
	p.CloudProject, p.LookbackDays = os.Getenv("VULMAN_LIVE_GCP_PROJECT"), 1
	if Validate(&p) != nil {
		t.Fatal("explicit valid GCP project required")
	}
	connection, err := liveWorkspaceConnection(os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), p.CloudProject)
	if err != nil {
		t.Fatal("saved connection unavailable: " + liveErrorCode(err))
	}
	s := testStore(t)
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal("isolated project could not be saved")
	}
	counts := &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}
	e := New(s, func(ctx context.Context, _ Project) (Reader, error) {
		reader, err := NewProjectGCPReader(ctx, connection)
		if err != nil {
			return nil, err
		}
		g := reader.(*gcpReader)
		g.client.Transport = readinessLiveTransport{project: p.CloudProject, impersonate: connection.Impersonate, counts: counts}
		return g, nil
	})
	defer func() { _ = e.Close() }()
	report, err := e.CheckNetworkLogging(p.ID)
	if err != nil {
		t.Fatal("readiness check failed: " + liveErrorCode(err))
	}
	snapshot, err := s.Snapshot("", p.ID)
	if err != nil || len(snapshot.Projects) != 1 || snapshot.Projects[0].NetworkLogging == nil || !reflect.DeepEqual(report, *snapshot.Projects[0].NetworkLogging) {
		t.Fatal("encrypted readiness record did not round-trip")
	}
	printLiveJSON(t, "LIVE_NETWORK_READINESS", report)
	printLiveJSON(t, "LIVE_NETWORK_READINESS_REQUESTS", counts.snapshot())
	if report.Flow.Partial || report.Firewall.Partial || report.Flow.Logs == "unknown" || report.Firewall.Logs == "unknown" {
		t.Fatal("live check did not cover all configured metadata and log-presence queries")
	}
}

type readinessLiveTransport struct {
	project     string
	impersonate string
	counts      *liveReadGuard
}

func (g readinessLiveTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	auth := networkConfigGuard{impersonate: g.impersonate}
	if !allowedNetworkLoggingRead(g.project, request.Method, request.URL.String()) && !auth.permitted(request) {
		return nil, errors.New("live readiness test refused an operation outside the read-only metadata scope")
	}
	response, err := http.DefaultTransport.RoundTrip(request)
	if response != nil {
		g.counts.record(request.URL.Host + ":" + http.StatusText(response.StatusCode))
	}
	return response, err
}
