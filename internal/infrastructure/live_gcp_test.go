//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vulman/internal/apperror"
)

// This test is opt-in even with the integration build tag. It uses only the
// explicitly selected credential file/project and a disposable encrypted test database.
// The transport narrows audit reads to deployment changes and rejects cloud
// mutation endpoints. Neither raw logs, API bodies nor credentials are printed.
func TestLiveGCPDeploymentImages(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" {
		t.Skip("set VULMAN_LIVE_GCP=1 and VULMAN_LIVE_GCP_PROJECT to enable real read-only GCP requests")
	}
	cloudProject := os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if !cloudProjectPattern.MatchString(cloudProject) || os.Getenv("VULMAN_LIVE_GCP_CREDENTIAL_FILE") == "" {
		t.Fatal("live testing requires an explicit valid project ID and credential file path")
	}
	days := 1
	if configured := os.Getenv("VULMAN_LIVE_GCP_DAYS"); configured != "" {
		var err error
		days, err = strconv.Atoi(configured)
		if err != nil {
			t.Fatal("invalid live lookback")
		}
	}
	p := Project{Name: "Read-only live deployment test", Provider: "gcp", CloudProject: cloudProject, LookbackDays: days, Sources: []string{"audit"}, MaxEvents: 1000, MaxMiB: 10, MaxMinutes: 2, MaxVerifications: 20}
	if err := Validate(&p); err != nil {
		t.Fatal(apperror.Public(err).Code)
	}
	guard := &liveReadGuard{project: cloudProject, counts: map[string]int{}}
	readerFactory := func(ctx context.Context, project Project) (Reader, error) {
		reader, err := newLiveGCPReader(ctx, project)
		if err != nil {
			return nil, err
		}
		g := reader.(*gcpReader)
		g.client.Transport = guard
		return g, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	probeReader, err := readerFactory(ctx, p)
	if err != nil {
		t.Fatal("Credential initialization: " + apperror.Public(err).Code)
	}
	g := probeReader.(*gcpReader)
	query := url.Values{"pageSize": {"20"}, "filter": {`kind="DISCOVERY"`}}
	status, data, _, err := g.googleRead(ctx, cloudProject, http.MethodGet, artifactEndpoint+cloudProject+"/occurrences?"+query.Encode(), nil, 1<<20, g.artifactTokens)
	if err != nil || status != http.StatusOK {
		printLiveJSON(t, "LIVE_GCP_ACCESS", guard.snapshot())
		t.Fatal("Artifact Analysis preflight failed: " + liveErrorCode(err))
	}
	var probe struct {
		Occurrences []struct {
			URI  string `json:"resourceUri"`
			Kind string `json:"kind"`
		} `json:"occurrences"`
	}
	if json.Unmarshal(data, &probe) != nil {
		t.Fatal("invalid Artifact Analysis discovery response")
	}
	discoveryCount := len(probe.Occurrences)
	vulnerabilityCount := -1
	if len(probe.Occurrences) == 0 {
		query.Set("filter", `kind="VULNERABILITY"`)
		status, data, _, err = g.googleRead(ctx, cloudProject, http.MethodGet, artifactEndpoint+cloudProject+"/occurrences?"+query.Encode(), nil, 1<<20, g.artifactTokens)
		if err != nil || status != http.StatusOK || json.Unmarshal(data, &probe) != nil {
			t.Fatal("Artifact Analysis vulnerability probe failed: " + liveErrorCode(err))
		}
		vulnerabilityCount = len(probe.Occurrences)
	}
	if len(probe.Occurrences) == 0 {
		query.Del("filter")
		status, data, _, err = g.googleRead(ctx, cloudProject, http.MethodGet, artifactEndpoint+cloudProject+"/occurrences?"+query.Encode(), nil, 1<<20, g.artifactTokens)
		if err != nil || status != http.StatusOK || json.Unmarshal(data, &probe) != nil {
			t.Fatal("Artifact Analysis fallback probe failed: " + liveErrorCode(err))
		}
	}
	kinds := map[string]int{}
	var probeURI string
	for _, occurrence := range probe.Occurrences {
		switch occurrence.Kind {
		case "DISCOVERY", "VULNERABILITY", "IMAGE", "BUILD", "DEPLOYMENT", "PACKAGE", "ATTESTATION", "SBOM_REFERENCE":
			kinds[occurrence.Kind]++
		default:
			kinds["other"]++
		}
		if uri, _, reason := canonicalImage(occurrence.URI, cloudProject); reason == "" && uri == occurrence.URI && probeURI == "" {
			probeURI = uri
		}
	}
	printLiveJSON(t, "LIVE_GCP_ACCESS", map[string]any{"project": cloudProject, "artifact_http_status": status, "discovery_sample_count": discoveryCount, "vulnerability_sample_count": vulnerabilityCount, "occurrence_sample_size": len(probe.Occurrences), "sample_kinds": kinds, "eligible_digest_available": probeURI != ""})
	s := testStore(t)
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(apperror.Public(err).Code)
	}
	e := New(s, func(ctx context.Context, p Project) (Reader, error) {
		reader, err := readerFactory(ctx, p)
		if err != nil {
			return nil, err
		}
		return liveDeploymentReader{gcpReader: reader.(*gcpReader), guard: guard}, nil
	})
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(apperror.Public(err).Code)
	}
	deadline := time.NewTimer(130 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	previous := ""
	var result Snapshot
	for result.Projects == nil || result.Projects[0].Run == nil || result.Projects[0].Run.Status == "running" {
		select {
		case <-deadline.C:
			e.Pause(p.ID)
			e.wg.Wait()
			t.Fatal("bounded live assessment did not stop within its deadline")
		case <-poll.C:
			result, err = s.Snapshot("", p.ID)
			if err != nil {
				t.Fatal(apperror.Public(err).Code)
			}
			run := result.Projects[0].Run
			if run != nil {
				progress, _ := json.Marshal(map[string]any{"phase": run.Phase, "status": run.Status, "events": run.Processed, "bytes": run.Bytes, "image_checks": run.ImagesProcessed, "images": run.ImagesTotal})
				if string(progress) != previous {
					t.Log("LIVE_GCP_PROGRESS " + string(progress))
					previous = string(progress)
				}
			}
		}
	}
	e.wg.Wait()
	if result.Projects[0].Run.Status == "interrupted" && result.Projects[0].Run.Reason == "artifact_limit" {
		before := guard.snapshot()["deployment_log_read_http_200"]
		if err := e.Start(p.ID, true); err != nil {
			t.Fatal("live resume: " + liveErrorCode(err))
		}
		resumeDeadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(resumeDeadline) {
			result, err = s.Snapshot("", p.ID)
			if err != nil {
				t.Fatal(liveErrorCode(err))
			}
			if result.Projects[0].Run.Status != "running" {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		e.Pause(p.ID)
		e.wg.Wait()
		result, err = s.Snapshot("", p.ID)
		if err != nil {
			t.Fatal(liveErrorCode(err))
		}
		if guard.snapshot()["deployment_log_read_http_200"] != before {
			t.Error("artifact resume re-read logs")
		}
		printLiveJSON(t, "LIVE_GCP_RESUME", map[string]any{"log_reads_repeated": false, "images_processed": result.Projects[0].Run.ImagesProcessed})
	}
	run := result.Projects[0].Run
	imageReasons := map[string]int{}
	for _, image := range result.Images {
		reason := image.Reason
		if reason == "" {
			reason = image.Status
		}
		imageReasons[reason]++
	}
	matched := 0
	for _, finding := range result.Findings {
		if finding.Artifact != nil {
			matched++
		}
	}
	printLiveJSON(t, "LIVE_GCP_RESULT", map[string]any{"project": cloudProject, "lookback_days": days, "deployment_events_analyzed": run.Processed, "bytes": run.Bytes, "pages": run.Pages, "status": run.Status, "reason": run.Reason, "images": len(result.Images), "image_statuses": imageReasons, "matched_vulnerability_findings": matched, "severity_counts": result.Projects[0].SeverityCounts, "artifact_pages": run.ArtifactRequests, "deployment_correlation_exercised": run.ArtifactRequests > 0, "failure": run.Failure})
	// If the deployment sample has no immutable digest, still exercise the real
	// Artifact Analysis parser against one existing image. This probe is clearly
	// separate from deployment correlation and is never saved as deployment data.
	if run.ArtifactRequests == 0 && probeURI != "" {
		probeCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		reader, err := readerFactory(probeCtx, p)
		if err != nil {
			t.Fatal("image probe credentials: " + liveErrorCode(err))
		}
		page, err := reader.(*gcpReader).ReadArtifacts(probeCtx, p, probeURI, "", 1<<20)
		printLiveJSON(t, "LIVE_GCP_IMAGE_PROBE", map[string]any{"deployment_correlated": false, "bytes": page.Bytes, "normalized_findings_on_first_page": len(page.Vulnerabilities), "discovery_status": page.Discovery, "has_more_pages": page.Next != "", "reason": page.Reason, "error_code": liveErrorCode(err)})
		if err != nil || page.Reason != "" {
			t.Error("live image parser probe could not be verified")
		}
	}
	printLiveJSON(t, "LIVE_GCP_REQUESTS", guard.snapshot())
	if run.Status == "failed" {
		t.Fatal("live deployment assessment failed; see sanitized summary")
	}
}

func printLiveJSON(t *testing.T, label string, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal("could not encode sanitized live summary")
	}
	t.Log(label + " " + string(encoded))
}

func liveErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var safe verificationError
	if errors.As(err, &safe) {
		return string(safe)
	}
	return apperror.Public(err).Code
}

type liveReadGuard struct {
	mu      sync.Mutex
	project string
	counts  map[string]int
}

type liveDeploymentReader struct {
	*gcpReader
	guard *liveReadGuard
}

func (r liveDeploymentReader) Read(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	page, err := r.gcpReader.Read(ctx, p, run, token, size, budget)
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
			r.guard.record("image_references_observed")
			name, digest, hasDigest := strings.Cut(strings.TrimPrefix(container.Image, "https://"), "@")
			if hasDigest {
				r.guard.record("image_reference_has_digest")
			}
			if digestPattern.MatchString(digest) {
				r.guard.record("image_reference_valid_sha256")
			}
			if strings.LastIndex(name, ":") > strings.LastIndex(name, "/") {
				r.guard.record("image_reference_has_tag")
			}
			if hasDigest && strings.LastIndex(name, ":") > strings.LastIndex(name, "/") {
				r.guard.record("image_reference_tag_and_digest")
			}
			host, path, _ := strings.Cut(name, "/")
			switch host {
			case "gke.gcr.io", "registry.k8s.io", "k8s.gcr.io", "marketplace.gcr.io", "mirror.gcr.io", "gcr.io", "us.gcr.io", "eu.gcr.io", "asia.gcr.io", "docker.io", "ghcr.io", "quay.io", "mcr.microsoft.com":
				r.guard.record("image_registry_" + host)
			default:
				if registryHostPattern.MatchString(host) {
					r.guard.record("image_registry_artifact_registry")
				} else if containerRegistryHostPattern.MatchString(host) {
					// These are validated Google-owned DNS hosts, not repository
					// paths or private application identifiers.
					r.guard.record("image_registry_" + host)
				} else {
					r.guard.record("image_registry_other_redacted")
					switch {
					case !strings.ContainsAny(host, ".:") && host != "":
						r.guard.record("image_registry_implicit_docker_hub")
					case strings.HasSuffix(host, ".gcr.io"):
						r.guard.record("image_registry_other_google_container")
					case strings.HasSuffix(host, ".pkg.dev"):
						r.guard.record("image_registry_other_google_artifact")
					case strings.HasSuffix(host, ".amazonaws.com"):
						r.guard.record("image_registry_aws_ecr")
					case strings.HasSuffix(host, ".ecr.aws"):
						r.guard.record("image_registry_aws_public_ecr")
					case strings.HasSuffix(host, ".azurecr.io"):
						r.guard.record("image_registry_azure")
					default:
						r.guard.record("image_registry_other_explicit_host")
					}
				}
			}
			if strings.Count(path, "/") == 0 {
				r.guard.record("image_reference_single_repository_component")
			}
			owner, _, _ := strings.Cut(path, "/")
			switch owner {
			case p.CloudProject:
				r.guard.record("image_reference_same_project")
			case "gke-release", "gke-release-staging":
				r.guard.record("image_namespace_google_gke_release")
			default:
				r.guard.record("image_namespace_other_redacted")
			}
		}
	}
	return page, err
}

func (g *liveReadGuard) snapshot() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	result := map[string]int{}
	for key, value := range g.counts {
		result[key] = value
	}
	return result
}

func (g *liveReadGuard) record(label string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.counts[label]++
}

func (g *liveReadGuard) RoundTrip(request *http.Request) (*http.Response, error) {
	operation := ""
	if request.URL.Scheme != "https" {
		return nil, errors.New("live test refused non-HTTPS request")
	}
	switch request.URL.Host {
	case "logging.googleapis.com":
		if request.Method == http.MethodPost && request.URL.Path == "/v2/entries:list" {
			operation = "deployment_log_read"
			var input struct {
				Resources []string `json:"resourceNames"`
				Filter    string   `json:"filter"`
				Order     string   `json:"orderBy"`
				Size      int      `json:"pageSize"`
				Token     string   `json:"pageToken"`
			}
			if json.NewDecoder(io.LimitReader(request.Body, 64<<10)).Decode(&input) != nil || len(input.Resources) != 1 || input.Resources[0] != "projects/"+g.project {
				return nil, errors.New("live test refused unexpected logging scope")
			}
			_ = request.Body.Close()
			input.Filter += ` AND ((protoPayload.serviceName="run.googleapis.com" AND (protoPayload.methodName="google.cloud.run.v1.Services.CreateService" OR protoPayload.methodName="google.cloud.run.v1.Services.ReplaceService" OR protoPayload.methodName="google.cloud.run.v2.Services.CreateService" OR protoPayload.methodName="google.cloud.run.v2.Services.UpdateService")) OR (protoPayload.serviceName="k8s.io" AND (protoPayload.methodName="io.k8s.apps.v1.deployments.create" OR protoPayload.methodName="io.k8s.apps.v1.deployments.update" OR protoPayload.methodName="io.k8s.apps.v1.deployments.patch")))`
			encoded, err := json.Marshal(input)
			if err != nil {
				return nil, errors.New("live test could not build bounded log filter")
			}
			request = request.Clone(request.Context())
			request.Body = io.NopCloser(bytes.NewReader(encoded))
			request.ContentLength = int64(len(encoded))
		}
	case "containeranalysis.googleapis.com":
		if allowedGoogleRead(g.project, request.Method, request.URL.String()) {
			operation = "artifact_occurrences_read"
		}
	case "compute.googleapis.com":
		if request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/compute/v1/projects/"+g.project+"/global/firewalls/") {
			operation = "firewall_read"
		}
	case "cloudresourcemanager.googleapis.com":
		if request.Method == http.MethodGet && request.URL.Path == "/v3/projects/"+g.project {
			operation = "project_metadata_read"
		}
		if request.Method == http.MethodPost && request.URL.Path == "/v3/projects/"+g.project+":getIamPolicy" {
			operation = "iam_policy_read"
		}
		if request.Method == http.MethodPost && request.URL.Path == "/v3/projects/"+g.project+":testIamPermissions" {
			operation = "iam_permissions_test"
		}
	case "oauth2.googleapis.com":
		if request.Method == http.MethodPost && request.URL.Path == "/token" {
			operation = "oauth_token"
		}
	case "accounts.google.com":
		if request.Method == http.MethodPost && request.URL.Path == "/o/oauth2/token" {
			operation = "oauth_token"
		}
	case "iamcredentials.googleapis.com":
		if request.Method == http.MethodPost && strings.HasPrefix(request.URL.Path, "/v1/projects/-/serviceAccounts/") && strings.HasSuffix(request.URL.Path, ":generateAccessToken") {
			operation = "impersonation_token"
		}
	}
	if operation == "" {
		g.record("refused_operation")
		return nil, errors.New("live test refused operation outside its read-only allowlist")
	}
	response, err := http.DefaultTransport.RoundTrip(request)
	if err != nil {
		g.record(operation + "_network_error")
		return nil, err
	}
	g.record(operation + "_http_" + strconv.Itoa(response.StatusCode))
	return response, nil
}
