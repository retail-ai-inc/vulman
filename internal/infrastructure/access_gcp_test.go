package infrastructure

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCloudAccessChecksOnlyPermissionsAndAPIs(t *testing.T) {
	var operations []string
	g := configReader(t, func(request *http.Request) (int, string) {
		operations = append(operations, request.Method+" "+request.URL.Host+request.URL.Path)
		switch request.URL.Host {
		case "cloudresourcemanager.googleapis.com":
			if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, ":testIamPermissions") {
				var query struct{ Permissions []string }
				if json.NewDecoder(request.Body).Decode(&query) != nil || len(query.Permissions) != len(GCPPermissions()) {
					t.Fatal("permission test scope changed")
				}
				return 200, `{"permissions":["logging.logEntries.list","compute.firewalls.get","serviceusage.services.get","resourcemanager.projects.get","serviceusage.services.enable"]}`
			}
			if request.Method == http.MethodGet && request.URL.Path == "/v3/projects/example-production" {
				return 200, `{"name":"projects/123","projectId":"example-production","secret":"DO_NOT_STORE"}`
			}
		case "serviceusage.googleapis.com":
			if request.Method != http.MethodGet || !strings.HasPrefix(request.URL.Path, "/v1/projects/123/services/") {
				t.Fatal("unbound API status request")
			}
			return 200, `{"state":"ENABLED","secret":"DO_NOT_STORE"}`

		}
		t.Fatal("unexpected cloud operation")
		return 500, ""
	})
	g.artifactTokens = g.tokens
	report, err := CheckGCPPermissions(context.Background(), g, "example-production")
	if err != nil || !report.Authenticated || len(report.APIs) != len(gcpCheckServices) || len(operations) != 2+len(gcpCheckServices) {
		t.Fatalf("incomplete access report: %+v %v", report, err)
	}
	for _, permission := range report.Permissions {
		if permission.Name == "logging.logEntries.list" && permission.Status != "granted" || permission.Name == "containeranalysis.occurrences.list" && permission.Status != "missing" {
			t.Fatal("granted/missing permissions conflated")
		}
	}
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), "DO_NOT_STORE") {
		t.Fatal("raw metadata leaked in the permission report")
	}
	if g.allowedServiceRead("other-project", http.MethodGet, "https://serviceusage.googleapis.com/v1/projects/123/services/logging.googleapis.com") || g.allowedServiceRead("example-production", http.MethodPost, "https://serviceusage.googleapis.com/v1/projects/123/services/logging.googleapis.com:enable") {
		t.Fatal("API diagnostics allowed an unbound project or write")
	}
}

func TestCloudAccessUnknownIsNotMissingAndProjectNumbersAreVerified(t *testing.T) {
	g := configReader(t, func(request *http.Request) (int, string) {
		if request.URL.Host == "serviceusage.googleapis.com" {
			t.Fatal("foreign project number was trusted")
		}
		if request.Method == http.MethodGet && request.URL.Host == "cloudresourcemanager.googleapis.com" {
			return 200, `{"name":"projects/999","projectId":"other-project"}`
		}
		return 403, `{"error":{"details":[{"domain":"googleapis.com","reason":"SERVICE_DISABLED"}],"message":"DO_NOT_STORE"}}`
	})
	g.artifactTokens = g.tokens
	report, err := CheckGCPPermissions(context.Background(), g, "example-production")
	if err != nil || report.Reason != "api_disabled" {
		t.Fatalf("access errors were not sanitized: %+v %v", report, err)
	}
	for _, permission := range report.Permissions {
		if permission.Status != "unknown" {
			t.Fatal("an unsuccessful permission check claimed a grant or absence")
		}
	}
}

func TestQuotaPermissionIsCheckedInTheConfiguredQuotaProject(t *testing.T) {
	g := configReader(t, func(request *http.Request) (int, string) {
		if request.URL.Path == "/v3/projects/quota-project:testIamPermissions" {
			data, _ := io.ReadAll(request.Body)
			if string(data) != `{"permissions":["serviceusage.services.use"]}` {
				t.Fatal("quota check scope widened")
			}
			return 200, `{"permissions":["serviceusage.services.use"]}`
		}
		if request.Method == http.MethodPost {
			return 200, `{"permissions":[]}`
		}
		return 403, `{}`
	})
	g.artifactTokens, g.quota = g.tokens, "quota-project"
	report, err := CheckGCPPermissions(context.Background(), g, "example-production")
	if err != nil {
		t.Fatal(err)
	}
	for _, permission := range report.Permissions {
		if permission.Feature == "quota" && (permission.Project != "quota-project" || permission.Status != "granted") {
			t.Fatal("quota-project permissions were reported for the wrong project")
		}
	}
}
