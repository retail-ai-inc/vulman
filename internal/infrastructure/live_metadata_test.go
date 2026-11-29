//go:build integration

package infrastructure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Diagnose metadata location and image ownership without persisting audit logs
// or printing image paths, resource names, credentials, or API response bodies.
func TestLiveGCPArtifactMetadataCoverage(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" {
		t.Skip("explicit live GCP opt-in required")
	}
	project := os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if !cloudProjectPattern.MatchString(project) || os.Getenv("VULMAN_LIVE_GCP_CREDENTIAL_FILE") == "" {
		t.Fatal("explicit project and credential file path required")
	}
	p := testProject()
	p.CloudProject, p.LookbackDays, p.Sources = project, 7, []string{"audit"}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	reader, err := newLiveGCPReader(ctx, p)
	if err != nil {
		t.Fatal("Credential initialization: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	guard := &liveReadGuard{project: project, counts: map[string]int{}}
	g.client.Transport = guard
	remaining := int64(4 << 20)
	for _, location := range []string{"legacy", "global", "asia-northeast1"} {
		for _, kind := range []string{"DISCOVERY", "VULNERABILITY"} {
			parent := project + "/occurrences"
			if location != "legacy" {
				parent = project + "/locations/" + location + "/occurrences"
			}
			query := url.Values{"pageSize": {"20"}, "filter": {`kind="` + kind + `"`}, "fields": {"occurrences(name,kind,resourceUri,noteName),nextPageToken,unreachable"}}
			status, data, downloaded, err := g.googleRead(ctx, project, http.MethodGet, artifactEndpoint+parent+"?"+query.Encode(), nil, remaining, g.artifactTokens)
			remaining -= downloaded
			var result struct {
				Occurrences []struct {
					Kind string `json:"kind"`
				} `json:"occurrences"`
				Next        string   `json:"nextPageToken"`
				Unreachable []string `json:"unreachable"`
			}
			parsed := status == http.StatusOK && json.Unmarshal(data, &result) == nil
			printLiveJSON(t, "LIVE_METADATA_LOCATION", map[string]any{"project": project, "location": location, "kind": kind, "http_status": status, "error_code": liveErrorCode(err), "parsed": parsed, "records": len(result.Occurrences), "has_more_pages": result.Next != "", "unreachable_regions": len(result.Unreachable), "bytes": downloaded})
			if remaining <= 0 {
				t.Fatal("diagnostic response budget exhausted")
			}
		}
	}
	now := time.Now().UTC()
	window := Run{From: now.Add(-7 * 24 * time.Hour), To: now}
	r := liveDeploymentReader{gcpReader: g, guard: guard}
	token := ""
	images := map[string]bool{}
	for range 4 {
		page, err := r.Read(ctx, p, window, token, 50, remaining)
		remaining -= page.Bytes
		if err != nil {
			t.Fatal("bounded audit diagnostic: " + liveErrorCode(err))
		}
		for _, event := range page.Entries {
			var audit struct {
				Request  deploymentBody `json:"request"`
				Response deploymentBody `json:"response"`
			}
			if json.Unmarshal(event.Audit, &audit) != nil {
				continue
			}
			containers := audit.Response.containers()
			if len(containers) == 0 {
				containers = audit.Request.containers()
			}
			for _, container := range containers {
				uri, _, reason := canonicalImage(container.Image, project)
				if reason == "" {
					images[uri] = true
				}
			}
		}
		if page.Next == "" {
			break
		}
		token = page.Next
	}
	owners := map[string]int{}
	providerImage, providerProject := "", ""
	for image := range images {
		name := strings.TrimPrefix(image, "https://")
		_, path, _ := strings.Cut(name, "/")
		owner, _, _ := strings.Cut(path, "/")
		switch owner {
		case "gke-release", "gke-release-staging":
			owners["google_gke_release"]++
			if providerImage == "" {
				providerImage, providerProject = image, owner
			}
		case project:
			owners["registered_project"]++
		default:
			owners["other_redacted"]++
		}
	}
	printLiveJSON(t, "LIVE_METADATA_IMAGE_OWNERS", map[string]any{"unique_immutable_images": len(images), "owner_classes": owners, "raw_logs_stored": false})
	if os.Getenv("VULMAN_LIVE_GCP_PROVIDER_PROBE") == "1" && providerImage != "" {
		// A separate, explicit opt-in permits two reads for one observed image
		// in a known Google publishing project. Application scope is unchanged.
		// Verify the quota header against the registered project first, so a
		// provider access denial is not confused with a quota-project failure.
		control := &gcpReader{client: g.client, quota: project, wait: g.wait}
		controlQuery := url.Values{"pageSize": {"1"}, "filter": {`resourceUrl="` + providerImage + `" AND (kind="VULNERABILITY" OR kind="DISCOVERY")`}, "fields": {"occurrences(kind),nextPageToken"}}
		controlStatus, _, controlBytes, controlErr := control.googleRead(ctx, project, http.MethodGet, artifactEndpoint+project+"/locations/asia-northeast1/occurrences?"+controlQuery.Encode(), nil, min(remaining, int64(64<<10)), g.artifactTokens)
		remaining -= controlBytes
		printLiveJSON(t, "LIVE_METADATA_QUOTA_CONTROL", map[string]any{"http_status": controlStatus, "error_code": liveErrorCode(controlErr), "quota_project_is_registered_project": true})
		client := *g.client
		providerGuard := &liveReadGuard{project: providerProject, counts: map[string]int{}}
		client.Transport = providerGuard
		provider := &gcpReader{client: &client, artifactTokens: g.artifactTokens, quota: project, wait: g.wait}
		for _, location := range []string{"legacy", "asia-northeast1"} {
			parent := providerProject + "/occurrences"
			if location != "legacy" {
				parent = providerProject + "/locations/" + location + "/occurrences"
			}
			query := url.Values{"pageSize": {"1"}, "filter": {`resourceUrl="` + providerImage + `" AND (kind="VULNERABILITY" OR kind="DISCOVERY")`}, "fields": {"occurrences(kind),nextPageToken"}}
			before := providerGuard.snapshot()
			status, data, downloaded, err := provider.googleRead(ctx, providerProject, http.MethodGet, artifactEndpoint+parent+"?"+query.Encode(), nil, min(remaining, int64(64<<10)), g.artifactTokens)
			remaining -= downloaded
			var result struct {
				Occurrences []struct {
					Kind string `json:"kind"`
				} `json:"occurrences"`
				Next string `json:"nextPageToken"`
			}
			parsed := status == http.StatusOK && json.Unmarshal(data, &result) == nil
			observedStatus := status
			if status == 0 {
				after := providerGuard.snapshot()
				if after["artifact_occurrences_read_http_403"] > before["artifact_occurrences_read_http_403"] {
					observedStatus = 403
				}
				if after["artifact_occurrences_read_http_401"] > before["artifact_occurrences_read_http_401"] {
					observedStatus = 401
				}
			}
			printLiveJSON(t, "LIVE_METADATA_PROVIDER_ACCESS", map[string]any{"provider_project": providerProject, "location": location, "http_status": observedStatus, "error_code": liveErrorCode(err), "records": len(result.Occurrences), "parsed": parsed, "has_more_pages": result.Next != ""})
		}
		printLiveJSON(t, "LIVE_METADATA_PROVIDER_REQUESTS", providerGuard.snapshot())
	}
	printLiveJSON(t, "LIVE_METADATA_REQUESTS", guard.snapshot())
}
