//go:build integration

package infrastructure

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestLiveGCPAccessDiagnostics(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_ACCESS") != "1" {
		t.Skip("explicit live access-check opt-in required")
	}
	p := testProject()
	p.CloudProject = os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if !cloudProjectPattern.MatchString(p.CloudProject) || os.Getenv("VULMAN_LIVE_GCP_CREDENTIAL_FILE") == "" {
		t.Fatal("explicit valid project and credential file path required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	reader, err := newLiveGCPReader(ctx, p)
	if err != nil {
		t.Fatal("could not prepare read-only credentials")
	}
	g := reader.(*gcpReader)
	guard := &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}
	g.client.Transport = liveAccessTransport{reader: g, guard: guard}
	report, err := CheckGCPPermissions(ctx, reader, p.CloudProject)
	if err != nil {
		t.Fatal("bounded access check did not complete")
	}
	permissions := map[string]string{}
	for _, permission := range report.Permissions {
		permissions[permission.Name] = permission.Status
	}
	apis := map[string]string{}
	for _, api := range report.APIs {
		apis[api.Name] = api.Status
	}
	printLiveJSON(t, "LIVE_GCP_ACCESS", map[string]any{"project": p.CloudProject, "authenticated": report.Authenticated, "reason": report.Reason, "permissions": permissions, "apis": apis, "raw_logs_read_or_stored": false, "credentials_imported_into_workspace": false})
	printLiveJSON(t, "LIVE_GCP_ACCESS_REQUESTS", guard.snapshot())
}

type liveAccessTransport struct {
	reader *gcpReader
	guard  *liveReadGuard
}

func (g liveAccessTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host == "serviceusage.googleapis.com" && g.reader.allowedServiceRead(g.guard.project, request.Method, request.URL.String()) {
		response, err := http.DefaultTransport.RoundTrip(request)
		if err == nil {
			g.guard.record("api_state_read_http_" + strconv.Itoa(response.StatusCode))
		}
		return response, err
	}
	switch request.URL.Host {
	case "cloudresourcemanager.googleapis.com", "oauth2.googleapis.com", "accounts.google.com", "iamcredentials.googleapis.com":
		return g.guard.RoundTrip(request)
	default:
		return nil, errors.New("access-check test refused a non-diagnostic data source")
	}
}
