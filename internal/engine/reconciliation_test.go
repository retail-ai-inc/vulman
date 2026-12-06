package engine

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"vulman/internal/apperror"
	"vulman/internal/model"
)

func TestPartialAssessmentRefreshesSuccessfulDiscoveryWithoutResurrectingOldInventory(t *testing.T) {
	for _, tc := range []struct {
		name       string
		empty      bool
		failNVD    bool
		cveFailure bool
	}{
		{name: "OSV setup missing"},
		{name: "successful empty discovery", empty: true},
		{name: "CVE enrichment unavailable", cveFailure: true},
		{name: "discovery failed", failNVD: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			prior := []model.Finding{
				{ID: "CVE-old-php", AssetID: "a", Component: "PHP", Version: "8.3.31", Sources: []string{"NVD", "CVE"}, Severity: "CRITICAL"},
				{ID: "CVE-old-go", AssetID: "a", Component: "GO", Version: "1.26.11", Sources: []string{"NVD"}, Severity: "HIGH"},
				{ID: "GHSA-unassessed", AssetID: "a", Component: "GO", Version: "1.26.11", Sources: []string{"OSV"}, Severity: "HIGH"},
				{ID: "CVE-other", AssetID: "b", Component: "other", Version: "1", Sources: []string{"NVD"}, Severity: "HIGH"},
				{ID: "CVE-scanner", AssetID: "code:old", Match: "scanner", Sources: []string{"Trivy"}, Severity: "HIGH"},
			}
			if err := s.Update(func(st *model.State) error {
				st.Settings.Sources = map[string]bool{"nvd": true, "osv": !tc.cveFailure, "cve": tc.cveFailure}
				st.Settings.NVDURL, st.Settings.CVEURL = "https://nvd.test/query", "https://cve.test/cve"
				st.Settings.Tokens = map[string]string{"nvd": "fixture"}
				st.Projects = []model.Project{{ID: "p", Revision: 2, AssessedRevision: 1,
					Assets:   []model.Asset{{ID: "a", Name: "GO", Version: "1.26.11", NeedsAssessment: true}, {ID: "b", Name: "other", Version: "2", NeedsAssessment: true}},
					Findings: prior, Runs: []model.Run{{ID: "earlier", Status: "complete", Count: len(prior)}},
				}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			e, err := New(s)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(e.Close)
			e.Sources.HTTP.Transport = controlTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "nvd.test" && r.URL.Query().Get("keywordSearch") == "GO" && !tc.failNVD {
					if tc.empty {
						return controlResponse(`{"totalResults":0,"vulnerabilities":[]}`), nil
					}
					return controlResponse(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`), nil
				}
				response := controlResponse(`{}`)
				response.StatusCode = http.StatusBadRequest
				return response, nil
			})
			if err := e.Start("p", "manual"); err != nil {
				t.Fatal(err)
			}
			project := awaitRun(t, s)
			want := []string{"CVE-other", "CVE-scanner", "GHSA-unassessed"}
			if tc.failNVD {
				want = append(want, "CVE-old-php", "CVE-old-go")
			} else if !tc.empty {
				want = append(want, "CVE-2026-0001")
			}
			var got []string
			for _, finding := range project.Findings {
				got = append(got, finding.ID)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("partial discovery retained refreshed findings or discarded unassessed findings: got %v, want %v", got, want)
			}
			if !tc.failNVD && !tc.empty {
				for _, finding := range project.Findings {
					if finding.ID == "CVE-2026-0001" && (finding.Component != "GO" || finding.Version != "1.26.11") {
						t.Fatal("fresh discovery used the previous inventory identity")
					}
				}
			}
			if project.AssessedRevision != 1 || !project.Assets[0].NeedsAssessment || len(project.Runs) != 2 || project.Runs[1].ID != "earlier" {
				t.Fatal("partial discovery marked coverage complete or discarded assessment history")
			}
			if tc.failNVD && project.Runs[0].Status != "failed" || !tc.failNVD && project.Runs[0].Status != "partial" {
				t.Fatalf("unexpected assessment status %q", project.Runs[0].Status)
			}
		})
	}
}

func TestStaleLocalDiscoveryReplacesObsoleteInventoryButPreservesCurrentCoverage(t *testing.T) {
	s := testStore(t)
	if err := s.Update(func(st *model.State) error {
		st.Settings.Sources = map[string]bool{"nvd": true, "osv": true, "cve": false}
		st.Settings.NVDUpdateSchedule = "off"
		st.Projects = []model.Project{{ID: "p", Revision: 2, AssessedRevision: 1,
			Assets: []model.Asset{{ID: "a", Name: "Go", Version: "1.26.0", NeedsAssessment: true}},
			Findings: []model.Finding{
				{ID: "old-inventory", AssetID: "a", Component: "PHP", Version: "8", Sources: []string{"NVD"}},
				{ID: "current-unrefreshed", AssetID: "a", Component: "Go", Version: "1.26.0", Sources: []string{"NVD"}},
			},
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	nvd, meta := queueFeed(t, `{"totalResults":1,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","descriptions":[{"lang":"en","value":"Go advisory"}]}}]}`, false)
	cpe, cpeMeta := queueFeed(t, `{"totalResults":1,"resultsPerPage":1,"products":[{"cpe":{"cpeNameId":"test-cpe-id","cpeName":"`+queueCPE+`"}}]}`, true)
	oldDate := "lastModifiedDate:" + time.Now().Add(-72*time.Hour).UTC().Format(time.RFC3339Nano)
	meta = oldDate + meta[strings.Index(meta, "\n"):]
	cpeMeta = oldDate + cpeMeta[strings.Index(cpeMeta, "\n"):]
	e.NVD.HTTP.Transport = controlTransport(func(r *http.Request) (*http.Response, error) {
		body := nvd
		metadata := meta
		if strings.Contains(r.URL.Path, "/cpe/") {
			body, metadata = cpe, cpeMeta
		}
		if strings.HasSuffix(r.URL.Path, ".meta") {
			body = []byte(metadata)
		}
		return controlResponse(string(body)), nil
	})
	if err := e.NVD.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		stats, err := e.NVD.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if !stats.Running {
			if !stats.Initialized || stats.Error != "" {
				t.Fatalf("local fixture import: %+v", stats)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("local fixture import timed out")
		}
		time.Sleep(time.Millisecond)
	}
	e.Sources.HTTP.Transport = controlTransport(func(r *http.Request) (*http.Response, error) {
		t.Errorf("local assessment attempted a network request to %s", r.URL.Host)
		return nil, errors.New("unexpected network request")
	})
	if err := e.Start("p", "manual"); err != nil {
		t.Fatal(err)
	}
	project := awaitRun(t, s)
	var ids []string
	for _, finding := range project.Findings {
		ids = append(ids, finding.ID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"CVE-2026-0001", "current-unrefreshed"}) {
		t.Fatalf("stale discovery mixed inventory or discarded current coverage: %v", ids)
	}
	if project.Runs[0].Status != "partial" || !project.Assets[0].NeedsAssessment || project.AssessedRevision != 1 {
		t.Fatal("stale discovery was presented as a complete fresh assessment")
	}
}

func TestIncompleteDiscoveryCannotRetireOldInventory(t *testing.T) {
	for _, err := range []error{
		apperror.New("timeout", "timeout"),
		apperror.New("nvd_result_limit_reached_narrow_the_query_using_an_exact_cpe", "limited"),
		errors.Join(apperror.New("local_nvd_data_is_stale_update_the_nvd_database", "stale"), apperror.New("nvd_local_match_uncertain", "uncertain")),
	} {
		coverage := discoveryCoverage{}
		coverage.record("a", "NVD", err)
		prior := []model.Finding{{ID: "old", AssetID: "a", Component: "old", Version: "1", Sources: []string{"NVD"}}}
		if got := coverage.unassessed(prior, []model.Asset{{ID: "a", Name: "new", Version: "2"}}, map[string]bool{"nvd": true}); len(got) != 1 {
			t.Fatalf("incomplete discovery discarded previous findings: %v", err)
		}
	}
}

func TestDiscoveryCoverageRetainsUnassessedProvenanceConservatively(t *testing.T) {
	coverage := discoveryCoverage{}
	coverage.record("a", "NVD", nil)
	assets := []model.Asset{{ID: "a", Name: "Go", Version: "2"}}
	prior := []model.Finding{
		{ID: "nvd", AssetID: "a", Component: "Go", Version: "2", Sources: []string{"NVD", "CVE"}},
		{ID: "osv", AssetID: "a", Component: "Go", Version: "2", Sources: []string{"OSV"}},
		{ID: "merged", AssetID: "a", Component: "Go", Version: "2", Sources: []string{"NVD", "OSV"}},
		{ID: "legacy", AssetID: "a", Component: "Go", Version: "2"},
		{ID: "unknown", AssetID: "missing", Sources: []string{"NVD"}},
	}
	for _, osvEnabled := range []bool{true, false} {
		retained := coverage.unassessed(prior, assets, map[string]bool{"nvd": true, "osv": osvEnabled})
		var ids []string
		for _, finding := range retained {
			ids = append(ids, finding.ID)
		}
		want := []string{"osv", "merged"}
		if osvEnabled {
			want = append(want, "legacy")
		}
		want = append(want, "unknown")
		if !slices.Equal(ids, want) {
			t.Fatalf("osv enabled %v: got %v, want %v", osvEnabled, ids, want)
		}
	}
	coverage.record("a", "OSV", nil)
	retained := coverage.unassessed(prior, assets, map[string]bool{"nvd": true, "osv": true})
	if len(retained) != 1 || retained[0].ID != "unknown" {
		t.Fatalf("complete discovery did not retire assessed records: %v", retained)
	}
}
