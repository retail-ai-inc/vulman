package infrastructure

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/oauth2"
)

func TestArtifactProcessCrashResumesAtLastCommittedPage(t *testing.T) {
	if dir := os.Getenv("VULMAN_IMAGE_CRASH_DIR"); dir != "" {
		key, err := hex.DecodeString(os.Getenv("VULMAN_IMAGE_CRASH_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir, testCipher(t, key), [32]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		r := imageReader{artifacts: func(ctx context.Context, _ Project, _, token string, _ int64) (artifactPage, error) {
			if token == "" {
				return artifactPage{Next: "private-second-page", Bytes: 10, Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}, nil
			}
			fmt.Println("READY")
			<-ctx.Done()
			return artifactPage{}, ctx.Err()
		}}
		e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
		if err := e.Start(os.Getenv("VULMAN_IMAGE_CRASH_PROJECT"), true); err != nil {
			t.Fatal(err)
		}
		<-e.ctx.Done()
		return
	}
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	p := saveTestProject(t, s)
	seedDeployment(t, s, p)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestArtifactProcessCrashResumesAtLastCommittedPage$") // #nosec G204 -- reexecutes this test binary with a fixed selector.
	child.Env = append(os.Environ(), "VULMAN_IMAGE_CRASH_DIR="+dir, "VULMAN_IMAGE_CRASH_KEY="+hex.EncodeToString(key), "VULMAN_IMAGE_CRASH_PROJECT="+p.ID)
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill() })
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- strings.TrimSpace(line) }()
	select {
	case line := <-ready:
		if line != "READY" {
			t.Fatalf("child failed: %s", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not commit first artifact page")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	s, err = Open(dir, testCipher(t, key), [32]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.Phase != "artifacts" || len(state.Findings) != 1 {
		t.Fatalf("lost committed artifact page: %+v %v", state, err)
	}
	calls := 0
	r := imageReader{artifacts: func(_ context.Context, _ Project, _, token string, _ int64) (artifactPage, error) {
		calls++
		if token != "private-second-page" {
			t.Errorf("wrong recovered cursor: %s", token)
		}
		return artifactPage{Bytes: 10, Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}, Discovery: "FINISHED_SUCCESS", DiscoveryAt: time.Now().UTC(), ScanAt: time.Now().UTC()}, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}
	state = waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.ArtifactRequests != 2 || state.Images[0].Findings != 1 || len(state.Findings) != 1 || calls != 1 {
		t.Fatalf("bad crash recovery: %+v calls=%d", state, calls)
	}
}

func TestArtifactExpiredTokensReplayWithoutDuplicatingFindings(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprint(expired), func(t *testing.T) {
			s := testStore(t)
			p := saveTestProject(t, s)
			cursor := seedDeployment(t, s, p)
			work, _, _ := s.nextArtifact(p.ID, cursor)
			if err := s.commitArtifact(p.ID, &cursor, work, artifactPage{Next: "expired", Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}, true); err != nil {
				t.Fatal(err)
			}
			if expired {
				if err := s.update(func(b *bolt.Bucket) error {
					p, _, err := s.project(b, p.ID)
					if err != nil {
						return err
					}
					images := p.Bucket([]byte("images"))
					var image imageRecord
					if err := s.get(images, work.Key, &image); err != nil {
						return err
					}
					image.TokenAt = time.Now().Add(-24 * time.Hour)
					return s.put(images, work.Key, image)
				}); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			r := imageReader{artifacts: func(_ context.Context, _ Project, _, token string, _ int64) (artifactPage, error) {
				calls++
				if token == "expired" {
					return artifactPage{Bytes: 2}, errPageToken
				}
				if token != "" {
					t.Errorf("unexpected replay token %s", token)
				}
				return artifactPage{Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}, Discovery: "FINISHED_SUCCESS", DiscoveryAt: time.Now().UTC(), ScanAt: time.Now().UTC()}, nil
			}}
			e := New(s, nil)
			if err := e.matchArtifacts(context.Background(), p, &cursor, r); err != nil {
				t.Fatal(err)
			}
			if err := s.finish(p.ID, cursor); err != nil {
				t.Fatal(err)
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || len(state.Findings) != 1 || state.Images[0].Findings != 1 || state.Images[0].Status != "complete" || calls > 2 {
				t.Fatalf("bad replay: %+v calls=%d %v", state, calls, err)
			}
		})
	}
}

func TestArtifactReadsHonorByteBudgetAndCancellableRetry(t *testing.T) {
	uri := "https://" + testImage()
	g := configReader(t, func(*http.Request) (int, string) { return 200, strings.Repeat("x", 100) })
	if _, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", 10); !errors.Is(err, errByteLimit) {
		t.Fatalf("byte budget ignored: %v", err)
	}
	g = configReader(t, func(*http.Request) (int, string) { return 429, `{"error":"not retained"}` })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := g.ReadArtifacts(ctx, testProject(), uri, "", 1000); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("retry was not cancelled: %v", err)
	}
}

func testImage() string {
	return "us-docker.pkg.dev/example-production/images/private-service@sha256:" + strings.Repeat("a", 64)
}

func TestTaggedDigestsUseImmutableRepositoryIdentity(t *testing.T) {
	base := testImage()
	canonical, expectedDigest, reason := canonicalImage(base, "example-production")
	if reason != "" {
		t.Fatal(reason)
	}
	for _, tag := range []string{"latest", "v1.2.3", "Build_123"} {
		image := strings.Replace(base, "@", ":"+tag+"@", 1)
		uri, digest, reason := canonicalImage(image, "example-production")
		if reason != "" || uri != canonical || digest != expectedDigest {
			t.Fatalf("tagged digest was not canonicalized: %s %s", tag, reason)
		}
	}
	foreign := strings.Replace(strings.Replace(base, "@", ":release@", 1), "example-production", "foreign-project", 1)
	if uri, _, reason := canonicalImage(foreign, "example-production"); uri == "" || reason != "" {
		t.Fatal("foreign registry namespace was confused with the metadata project")
	}
	if uri, _, reason := canonicalImage(strings.Replace(base, "@", ":bad?query@", 1), "example-production"); uri != "" || reason != "unsupported_image" {
		t.Fatal("malformed tag accepted")
	}
}

func TestAdditionalGoogleRegistriesReadOnlyRegisteredProjectMetadata(t *testing.T) {
	for _, reference := range []string{
		"gke.gcr.io/pause:3.5",
		"mirror.gcr.io/library/nginx:1.2",
		"marketplace.gcr.io/vendor/sidecar:v1",
		"asia-northeast1.gcr.io/vendor-project/sidecar:v1",
		"asia-northeast1-artifactregistry.gcr.io/vendor-project/images/sidecar:v1",
		"us-docker.pkg.dev/vendor-project/images/sidecar:v1",
	} {
		t.Run(reference, func(t *testing.T) {
			image := reference + "@sha256:" + strings.Repeat("c", 64)
			uri, digest, reason := canonicalImage(image, "example-production")
			if reason != "" || uri == "" || digest != "sha256:"+strings.Repeat("c", 64) {
				t.Fatalf("valid registry reference rejected: %s", reason)
			}
			calls := 0
			g := configReader(t, func(request *http.Request) (int, string) {
				calls++
				if request.Method != http.MethodGet || request.URL.Host != "containeranalysis.googleapis.com" || request.URL.Path != "/v1/projects/example-production/occurrences" {
					t.Fatal("registry reference changed the network destination or metadata project")
				}
				if !strings.Contains(request.URL.Query().Get("filter"), `resourceUrl="`+uri+`"`) {
					t.Fatal("digest was not queried exactly")
				}
				return 200, artifactJSON(uri, "", true)
			})
			page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", maxPageBytes)
			if err != nil || page.Reason != "" || len(page.Vulnerabilities) != 1 || calls != 1 {
				t.Fatalf("scoped metadata lookup failed: %+v %v", page, err)
			}
		})
	}
	for _, host := range []string{"gke.gcr.io.evil.test", "user@gke.gcr.io", "gke.gcr.io:443", "gke%2egcr.io", "-bad.gcr.io"} {
		if uri, _, reason := canonicalImage(host+"/pause@sha256:"+strings.Repeat("c", 64), "example-production"); uri != "" || reason != "unsupported_image" {
			t.Errorf("unsafe registry accepted: %s", host)
		}
	}
}

func TestReobservedUnsupportedImageUpgradesAtomicallyWithoutDuplicates(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	event := deploymentEvent(cursor.Run)
	event.Audit = json.RawMessage(strings.Replace(string(event.Audit), testImage(), "gke.gcr.io/pause:3.5@sha256:"+strings.Repeat("d", 64), 1))
	images := s.deploymentImages(p, cursor.ID, event)
	if len(images) != 1 || images[0].URI == "" || images[0].legacyID == images[0].ID {
		t.Fatal("missing upgrade identity")
	}
	old := imageRecord{DeploymentImage: DeploymentImage{ID: images[0].legacyID, Resource: images[0].Resource, Status: "unknown", Reason: "unsupported_image", FirstSeen: event.Timestamp.Add(-time.Hour), LastSeen: event.Timestamp}}
	if err := s.update(func(b *bolt.Bucket) error {
		p, _, err := s.project(b, p.ID)
		if err != nil {
			return err
		}
		return s.put(p.Bucket([]byte("images")), s.fingerprint("image", old.ID), old)
	}); err != nil {
		t.Fatal(err)
	}
	cursor.FinishedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	analyzed := []analyzedEvent{{Key: s.eventKey(p.ID, event), Images: images}}
	if err := s.commit(p.ID, &cursor, Page{}, analyzed); err == nil {
		t.Fatal("expected checkpoint serialization failure")
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Images) != 1 || state.Images[0].ID != old.ID {
		t.Fatal("failed upgrade partially deleted old image")
	}
	cursor.FinishedAt = time.Time{}
	if err := s.commit(p.ID, &cursor, Page{}, analyzed); err != nil {
		t.Fatal(err)
	}
	state, err = s.Snapshot("", p.ID)
	if err != nil || len(state.Images) != 1 || state.Images[0].ID != images[0].ID || !state.Images[0].FirstSeen.Equal(old.FirstSeen) || state.Images[0].Status != "not_checked" {
		t.Fatalf("image upgrade lost history or duplicated evidence: %+v %v", state.Images, err)
	}
}

func deploymentEvent(run Run) Event {
	event := testEvent(run, "deployment", "")
	event.LogName = "projects/example-production/logs/cloudaudit.googleapis.com%2Factivity"
	event.Audit = json.RawMessage(`{"serviceName":"run.googleapis.com","methodName":"google.cloud.run.v2.Services.UpdateService","resourceName":"projects/example-production/locations/us-central1/services/private-service","response":{"template":{"containers":[{"image":"` + testImage() + `","env":[{"name":"PASSWORD","value":"private-manifest-canary"}]}]}}}`)
	return event
}

func TestDeploymentExtractionAcceptsOnlyScopedAuditSchemas(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.ID = "registered-project"
	run := Run{From: time.Now().Add(-time.Hour)}
	event := deploymentEvent(run)
	images := s.deploymentImages(p, "run", event)
	if len(images) != 1 || images[0].URI != "https://"+testImage() || images[0].Digest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("missing digest: %+v", images)
	}
	for _, tc := range []struct{ old, replacement string }{
		{"run.googleapis.com", "unknown.googleapis.com"},
		{"Services.UpdateService", "Services.DeleteService"},
		{`"response":`, `"status":{"code":7},"response":`},
		{"projects/example-production/locations", "projects/foreign-project/locations"},
	} {
		changed := event
		changed.Audit = json.RawMessage(strings.Replace(string(event.Audit), tc.old, tc.replacement, 1))
		if len(s.deploymentImages(p, "run", changed)) != 0 {
			t.Errorf("accepted invalid deployment: %s", tc.replacement)
		}
	}
	foreign := event
	foreign.LogName = "projects/foreign-project/logs/audit"
	if len(s.deploymentImages(p, "run", foreign)) != 0 {
		t.Fatal("accepted foreign log")
	}
	event.Audit = json.RawMessage(`{"serviceName":"k8s.io","methodName":"io.k8s.apps.v1.deployments.patch","resourceName":"apps/v1/namespaces/default/deployments/private-service","response":{"spec":{"template":{"spec":{"containers":[{"image":"` + testImage() + `"}],"initContainers":[{"image":"gcr.io/example-production/init:latest"}]}}}}}`)
	event.Resource = json.RawMessage(`{"labels":{"project_id":"example-production"}}`)
	images = s.deploymentImages(p, "run", event)
	if len(images) != 2 || images[1].Reason != "unresolved_digest" || images[1].URI != "" {
		t.Fatalf("GKE extraction: %+v", images)
	}
	event.Audit = json.RawMessage(`{"serviceName":"run.googleapis.com","methodName":"google.cloud.run.v1.Services.ReplaceService","resourceName":"namespaces/example-production/services/private-service","request":{"service":{"spec":{"template":{"spec":{"containers":[{"image":"` + testImage() + `"}]}}}}}}`)
	if len(s.deploymentImages(p, "run", event)) != 1 {
		t.Fatal("Cloud Run v1 request was not recognized")
	}
}

func TestMalformedImageReferencesCannotRedirectRequests(t *testing.T) {
	for _, image := range []string{
		"http://" + testImage(), "https://evil.test/" + testImage(), "us-docker.pkg.dev.evil.test/" + testImage(),
		strings.Replace(testImage(), "@sha256:", "?q=@sha256:", 1),
		strings.Replace(testImage(), "/images/", "/../", 1), testImage() + "#fragment", testImage() + "?q=x",
		strings.Replace(testImage(), "/images/", "/%2e%2e/", 1), "gcr.io/example-production/service:latest",
	} {
		if uri, _, reason := canonicalImage(image, "example-production"); uri != "" || reason == "" {
			t.Errorf("accepted %s", image)
		}
		g := configReader(t, func(*http.Request) (int, string) { t.Fatal("network call for unsupported image"); return 0, "" })
		page, err := g.ReadArtifacts(context.Background(), testProject(), image, "", maxPageBytes)
		if err != nil || page.Reason == "" {
			t.Fatalf("unsafe reference result: %+v %v", page, err)
		}
	}
}

func artifactJSON(uri, next string, discovery bool) string {
	entries := []any{map[string]any{"name": "projects/example-production/occurrences/vulnerability", "resourceUri": uri, "kind": "VULNERABILITY", "noteName": "projects/goog-vulnz/notes/CVE-2026-12345", "vulnerability": map[string]any{"effectiveSeverity": "HIGH", "shortDescription": "private-api-canary", "packageIssue": []any{map[string]any{"affectedPackage": "openssl", "affectedVersion": map[string]string{"name": "3.0.0"}, "fixedVersion": map[string]string{"name": "3.0.1"}, "fixAvailable": true, "fileLocation": []any{map[string]string{"filePath": "/private-file-canary"}}}}}}}
	if discovery {
		entries = append(entries, map[string]any{"name": "projects/example-production/occurrences/discovery", "resourceUri": uri, "kind": "DISCOVERY", "noteName": "projects/goog-analysis/notes/PACKAGE_VULNERABILITY", "updateTime": time.Now().UTC(), "discovery": map[string]any{"analysisStatus": "FINISHED_SUCCESS", "continuousAnalysis": "ACTIVE", "lastScanTime": time.Now().UTC(), "analysisCompleted": map[string]any{"analysisType": []string{"PACKAGE_VULNERABILITY"}}}})
	}
	data, _ := json.Marshal(map[string]any{"occurrences": entries, "nextPageToken": next})
	return string(data)
}

func TestArtifactReadsAreGetOnlyAndMatchEveryDigest(t *testing.T) {
	uri := "https://" + testImage()
	g := configReader(t, func(request *http.Request) (int, string) {
		if request.Method != http.MethodGet || request.URL.Host != "containeranalysis.googleapis.com" || request.URL.Path != "/v1/projects/example-production/occurrences" || request.ContentLength != 0 {
			t.Errorf("unexpected cloud request: %s %s", request.Method, request.URL)
		}
		query := request.URL.Query()
		if query.Get("pageSize") != "100" || query.Get("pageToken") != "next" || query.Get("returnPartialSuccess") != "false" || query.Get("filter") != `resourceUrl="`+uri+`" AND (kind="VULNERABILITY" OR kind="DISCOVERY")` {
			t.Errorf("wrong digest filter: %v", query)
		}
		if request.Header.Get("Authorization") != "Bearer artifact-fixture-access" || request.Header.Get("X-Goog-User-Project") != "example-production" {
			t.Error("wrong credential source or quota project")
		}
		return 200, artifactJSON(uri, "", true)
	})
	g.artifactTokens = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "artifact-fixture-access"})
	g.quota = "example-production"
	page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "next", maxPageBytes)
	if err != nil || page.Reason != "" || len(page.Vulnerabilities) != 1 || page.Discovery != "FINISHED_SUCCESS" || !page.Vulnerabilities[0].FixAvailable {
		t.Fatalf("missing normalized result: %+v %v", page, err)
	}
	for _, tc := range []struct{ name, old, value string }{
		{"wrong digest", strings.Repeat("a", 64), strings.Repeat("b", 64)},
		{"foreign occurrence", "projects/example-production/occurrences/", "projects/foreign-project/occurrences/"},
		{"untrusted provider", "projects/goog-vulnz/notes/", "projects/user-notes/notes/"},
		{"bad metadata", "openssl", "<SCRIPT>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := configReader(t, func(*http.Request) (int, string) {
				return 200, strings.Replace(artifactJSON(uri, "", true), tc.old, tc.value, 1)
			})
			page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", maxPageBytes)
			if err != nil || page.Reason != "invalid_response" {
				t.Fatalf("accepted inconsistent response: %+v %v", page, err)
			}
		})
	}
	for _, code := range []int{403, 404, 302} {
		g := configReader(t, func(*http.Request) (int, string) { return code, `{"error":"private-api-canary"}` })
		page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", maxPageBytes)
		if err != nil || page.Reason == "" || strings.Contains(page.Reason, "canary") {
			t.Fatalf("cloud failure became clean: %+v %v", page, err)
		}
	}
}

func TestRegionalGoogleNotesRemainTrustedAndDigestBound(t *testing.T) {
	uri := "https://" + testImage()
	regional := strings.ReplaceAll(artifactJSON(uri, "", true), "/occurrences/", "/locations/asia-northeast1/occurrences/")
	regional = strings.ReplaceAll(regional, "/notes/", "/locations/asia-northeast1/notes/")
	g := configReader(t, func(*http.Request) (int, string) { return 200, regional })
	page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", maxPageBytes)
	if err != nil || page.Reason != "" || len(page.Vulnerabilities) != 1 || page.Discovery != "FINISHED_SUCCESS" {
		t.Fatalf("regional notes were not parsed: %+v %v", page, err)
	}
	for _, bad := range []string{
		strings.Replace(regional, "projects/goog-vulnz/", "projects/untrusted-vendor/", 1),
		strings.Replace(regional, "projects/goog-analysis/", "projects/untrusted-vendor/", 1),
		strings.ReplaceAll(regional, "/locations/asia-northeast1/notes/", "/locations/../notes/"),
		strings.Replace(regional, strings.Repeat("a", 64), strings.Repeat("b", 64), 1),
	} {
		g := configReader(t, func(*http.Request) (int, string) { return 200, bad })
		page, err := g.ReadArtifacts(context.Background(), testProject(), uri, "", maxPageBytes)
		if err != nil || page.Reason != "invalid_response" {
			t.Fatal("untrusted regional metadata was accepted")
		}
	}
}

func TestProviderMetadataGapNeverBecomesACleanScan(t *testing.T) {
	for _, tc := range []struct {
		name, reason, discovery, want string
		findings                      bool
	}{
		{"empty", "", "", "provider_metadata_unavailable", false},
		{"denied", "permission_denied", "", "permission_denied", false},
		{"pending", "", "SCANNING", "scan_pending", false},
		{"findings_without_discovery", "", "", "scan_unavailable", true},
		{"successful_scan", "", "FINISHED_SUCCESS", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			p := saveTestProject(t, s)
			cursor := seedDeploymentReference(t, s, p, "asia-northeast1-artifactregistry.gcr.io/gke-release/images/sidecar:v1@sha256:"+strings.Repeat("e", 64))
			work, found, err := s.nextArtifact(p.ID, cursor)
			if err != nil || !found {
				t.Fatal("missing image")
			}
			page := artifactPage{Reason: tc.reason, Discovery: tc.discovery, ScanAt: time.Now().UTC(), DiscoveryAt: time.Now().UTC()}
			if tc.findings {
				page.Vulnerabilities = []artifactVulnerability{fixtureVulnerability()}
			}
			if err := s.commitArtifact(p.ID, &cursor, work, page, true); err != nil {
				t.Fatal(err)
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Images[0].Reason != tc.want {
				t.Fatalf("incorrect provider coverage: %+v %v", state.Images, err)
			}
			if tc.discovery != "FINISHED_SUCCESS" && state.Images[0].Status == "complete" {
				t.Fatal("incomplete provider metadata reported as a clean scan")
			}
			if tc.findings && len(state.Findings) != 1 {
				t.Fatal("positive finding was discarded because discovery metadata was absent")
			}
		})
	}
}

type imageReader struct {
	logs      func(context.Context, Project, Run, string, int, int64) (Page, error)
	artifacts func(context.Context, Project, string, string, int64) (artifactPage, error)
}

func (r imageReader) Read(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	if r.logs == nil {
		return Page{}, errors.New("unexpected log read during artifact recovery")
	}
	return r.logs(ctx, p, run, token, size, budget)
}

func (r imageReader) ReadArtifacts(ctx context.Context, p Project, uri, token string, budget int64) (artifactPage, error) {
	return r.artifacts(ctx, p, uri, token, budget)
}

func seedDeployment(t *testing.T, s *Store, p Project) checkpoint {
	return seedDeploymentReference(t, s, p, testImage())
}

func seedDeploymentReference(t *testing.T, s *Store, p Project, reference string) checkpoint {
	t.Helper()
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	event := deploymentEvent(cursor.Run)
	event.Audit = json.RawMessage(strings.Replace(string(event.Audit), testImage(), reference, 1))
	if err := s.commit(p.ID, &cursor, Page{}, []analyzedEvent{{Key: s.eventKey(p.ID, event), Images: s.deploymentImages(p, cursor.ID, event)}}); err != nil {
		t.Fatal(err)
	}
	cursor.Status = "complete"
	if err := s.prepareVerification(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.prepareArtifacts(p.ID, &cursor); err != nil {
		t.Fatal(err)
	}
	return cursor
}

func fixtureVulnerability() artifactVulnerability {
	return artifactVulnerability{ArtifactFinding: ArtifactFinding{Advisory: "CVE-2026-12345", Package: "openssl", Version: "3.0.0", FixedVersion: "3.0.1", FixAvailable: true}, Severity: "HIGH"}
}

func TestArtifactPaginationResumesWithoutLogsAndDeduplicates(t *testing.T) {
	s := testStore(t)
	p := testProject()
	p.MaxVerifications = 1
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	r := imageReader{logs: func(_ context.Context, _ Project, run Run, _ string, _ int, _ int64) (Page, error) {
		reads++
		return Page{Entries: []Event{deploymentEvent(run)}}, nil
	}, artifacts: func(_ context.Context, _ Project, _, token string, _ int64) (artifactPage, error) {
		page := artifactPage{Bytes: 10, Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}
		switch token {
		case "":
			page.Next = "encrypted-private-cursor"
		case "encrypted-private-cursor":
			page.Discovery = "FINISHED_SUCCESS"
			page.ScanAt = time.Now().UTC()
			page.DiscoveryAt = page.ScanAt
		default:
			t.Errorf("wrong checkpoint: %s", token)
		}
		return page, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}
	state := waitRun(t, s, p.ID)
	if state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.Phase != "artifacts" || len(state.Findings) != 1 || state.Images[0].Findings != 1 {
		t.Fatalf("bad first page: %+v", state)
	}
	// The final database write precedes removal from the active-jobs map.
	e.wg.Wait()
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}
	state = waitRun(t, s, p.ID)
	e.wg.Wait()
	if state.Projects[0].Run.Status != "complete" || reads != 1 || len(state.Findings) != 1 || state.Images[0].Findings != 1 || state.Projects[0].SeverityCounts["HIGH"] != 1 || state.Projects[0].Run.ImagesProcessed != 1 {
		t.Fatalf("bad recovery or duplicated result: %+v logs=%d", state, reads)
	}
	public, _ := json.Marshal(state)
	for _, forbidden := range []string{"image_uri", "private-service", "encrypted-private-cursor"} {
		if bytes.Contains(public, []byte(forbidden)) {
			t.Fatalf("private locator leaked: %s", forbidden)
		}
	}
	unchanged, err := s.Snapshot(state.Version, p.ID)
	if err != nil || unchanged.Images != nil || unchanged.Findings != nil {
		t.Fatal("unchanged polling reloaded image or finding records")
	}
}

func TestEmptyArtifactResultsRequireRecentSuccessfulScanEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, discovery, reason, status string
		age                             time.Duration
		bad                             bool
	}{
		{"missing", "", "scan_unavailable", "unknown", 0, false},
		{"pending", "SCANNING", "scan_pending", "unknown", 0, false},
		{"unsupported", "FINISHED_UNSUPPORTED", "scan_unavailable", "unknown", 0, false},
		{"failed", "FINISHED_FAILED", "scan_unavailable", "unknown", 0, false},
		{"stale", "FINISHED_SUCCESS", "scan_stale", "unknown", 8 * 24 * time.Hour, false},
		{"errors", "COMPLETE", "scan_unavailable", "unknown", 0, true},
		{"recent", "FINISHED_SUCCESS", "", "complete", time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			p := saveTestProject(t, s)
			cursor := seedDeployment(t, s, p)
			work, found, err := s.nextArtifact(p.ID, cursor)
			if err != nil || !found {
				t.Fatal("missing image")
			}
			page := artifactPage{Discovery: tc.discovery, DiscoveryAt: time.Now().UTC(), ScanAt: time.Now().UTC().Add(-tc.age), DiscoveryBad: tc.bad}
			if err := s.commitArtifact(p.ID, &cursor, work, page, true); err != nil {
				t.Fatal(err)
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || len(state.Findings) != 0 || state.Images[0].Status != tc.status || state.Images[0].Reason != tc.reason {
				t.Fatalf("false clean result: %+v %v", state, err)
			}
		})
	}
}

func TestArtifactFindingAndCheckpointRollBackTogether(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	cursor := seedDeployment(t, s, p)
	work, _, err := s.nextArtifact(p.ID, cursor)
	if err != nil {
		t.Fatal(err)
	}
	cursor.FinishedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.commitArtifact(p.ID, &cursor, work, artifactPage{Next: "next", Vulnerabilities: []artifactVulnerability{fixtureVulnerability()}}, true); err == nil {
		t.Fatal("expected checkpoint encoding failure")
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 0 || state.Images[0].Status != "not_checked" || state.Projects[0].Run.ArtifactRequests != 0 {
		t.Fatalf("partial transaction: %+v %v", state, err)
	}
}

func TestArtifactResponsesAreDiscardedAndLaterFailuresRetainFindings(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	cursor := seedDeployment(t, s, p)
	work, _, _ := s.nextArtifact(p.ID, cursor)
	g := configReader(t, func(*http.Request) (int, string) { return 200, artifactJSON("https://"+testImage(), "", true) })
	page, err := g.ReadArtifacts(context.Background(), p, "https://"+testImage(), "", maxPageBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitArtifact(p.ID, &cursor, work, page, true); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		p, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		for _, bucket := range []string{"images", "findings"} {
			b := p.Bucket([]byte(bucket))
			if err := b.ForEach(func(key, _ []byte) error {
				var value json.RawMessage
				if err := s.get(b, string(key), &value); err != nil {
					return err
				}
				for _, canary := range []string{"private-api-canary", "private-manifest-canary", "private-file-canary", "protoPayload", "fileLocation"} {
					if bytes.Contains(value, []byte(canary)) {
						return fmt.Errorf("retained raw data: %s", canary)
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(s.db.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{testImage(), "openssl", "CVE-2026-12345"} {
		if bytes.Contains(disk, []byte(plain)) {
			t.Fatal("plaintext infrastructure data on disk")
		}
	}
	cursor.Status, cursor.Phase = "complete", "done"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	cursor = seedDeployment(t, s, p)
	work, _, _ = s.nextArtifact(p.ID, cursor)
	if err := s.commitArtifact(p.ID, &cursor, work, artifactPage{Reason: "permission_denied"}, true); err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Images[0].Status != "unknown" || state.Images[0].Findings != 0 || state.Projects[0].SeverityCounts["HIGH"] != 1 {
		t.Fatalf("later failure erased evidence: %+v %v", state, err)
	}
}
