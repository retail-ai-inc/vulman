package sources

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"vulman/internal/apperror"
	"vulman/internal/cvedb"
	"vulman/internal/cvss"
	"vulman/internal/model"
	"vulman/internal/nvddb"
	"vulman/internal/osvdb"
	"vulman/internal/store"
)

type Client struct {
	LocalOSV    *osvdb.Store
	LocalNVD    *nvddb.Store
	LocalCVE    *cvedb.Store
	HTTP        *http.Client
	mu          sync.Mutex
	nextNVD     time.Time
	Cache       *store.Store
	flightsMu   sync.Mutex
	flights     map[string]*flight
	gatesMu     sync.Mutex
	gates       map[string]*providerGate
	retryBase   time.Duration
	gapOverride map[string]time.Duration
}

func New(caches ...*store.Store) *Client {
	c := &Client{HTTP: &http.Client{Timeout: 45 * time.Second}, flights: map[string]*flight{}, gates: map[string]*providerGate{}, retryBase: time.Second}
	if len(caches) > 0 {
		c.Cache = caches[0]
	}
	return c
}

func notify(reports []func(model.SyncProgress), p model.SyncProgress) {
	for _, report := range reports {
		if report != nil {
			report(p)
		}
	}
}

func (c *Client) pace(ctx context.Context, key string, reports ...func(model.SyncProgress)) error {
	c.mu.Lock()
	delay := time.Until(c.nextNVD)
	if delay < 0 {
		delay = 0
	}
	gap := 6100 * time.Millisecond
	if key != "" {
		gap = 650 * time.Millisecond
	}
	c.nextNVD = time.Now().Add(delay + gap)
	c.mu.Unlock()
	if delay == 0 {
		return nil
	}
	notify(reports, model.SyncProgress{Phase: "waiting", WaitSeconds: int((delay + time.Second - 1) / time.Second)})
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type nvdRecord = nvddb.Record

func (c *Client) fetchNVD(ctx context.Context, a model.Asset, s model.Settings, reports ...func(model.SyncProgress)) ([]model.Finding, error) {
	out := []model.Finding{}
	start := 0
	for page := 0; page < 50; page++ {
		notify(reports, model.SyncProgress{Phase: "request"})
		u, err := url.Parse(s.NVDURL)
		if err != nil {
			return out, err
		}
		q := u.Query()
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", fmt.Sprint(start))
		q.Set("noRejected", "")
		match := "review"
		if a.CPE != "" {
			q.Set("cpeName", a.CPE)
			q.Set("isVulnerable", "")
			match = "cpe"
		} else {
			q.Set("keywordSearch", a.Name)
			q.Set("keywordExactMatch", "")
		}
		u.RawQuery = q.Encode()
		var data struct {
			TotalResults    *int `json:"totalResults"`
			Vulnerabilities []struct {
				CVE nvdRecord `json:"cve"`
			} `json:"vulnerabilities"`
		}
		headers := map[string]string{}
		if s.Tokens["nvd"] != "" {
			headers["apiKey"] = s.Tokens["nvd"]
		}
		if err = c.request(ctx, "GET", u.String(), nil, headers, &data); err != nil {
			return out, err
		}
		if data.TotalResults == nil || *data.TotalResults < 0 {
			return out, apperror.New("nvd_returned_an_invalid_result_envelope", "NVD returned an invalid result envelope")
		}
		for _, item := range data.Vulnerabilities {
			v := item.CVE
			if v.ID == "" {
				return out, apperror.New("nvd_returned_an_advisory_without_an_identifier", "NVD returned an advisory without an identifier")
			}
			if strings.EqualFold(v.VulnStatus, "Rejected") {
				continue
			}
			f := nvdFinding(v, a, match)
			out = append(out, f)
		}
		start += len(data.Vulnerabilities)
		notify(reports, model.SyncProgress{Phase: "page", Processed: start, Total: *data.TotalResults, Found: len(out)})
		if start >= *data.TotalResults {
			return out, nil
		}
		if len(data.Vulnerabilities) == 0 {
			return out, apperror.New("nvd_pagination_stopped_before_all_results_were_returned", "NVD pagination stopped before all results were returned")
		}
	}
	return out, apperror.New("nvd_result_limit_reached_narrow_the_query_using_an_exact_cpe", "NVD result limit reached; narrow the query using an exact CPE")
}

func nvdFinding(v nvdRecord, a model.Asset, match string) model.Finding {
	f := model.Finding{ID: v.ID, AssetID: a.ID, Component: a.Name, Version: a.Version, Severity: "UNKNOWN", Sources: []string{"NVD"}, Match: match, References: []string{}, FixedVersions: []string{}}
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			f.Description = d.Value
			break
		}
	}
	f.Title = f.Description
	if len(f.Title) > 180 {
		f.Title = truncate(f.Title, 180) + "…"
	}
	scoreSelected := false
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		for _, metric := range v.Metrics[k] {
			f.CVSS = cvss.Merge(f.CVSS, cvss.FromData("NVD", v.ID, metric.Source, metric.Type, map[string]string{"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}[k], v.Published, v.LastModified, metric.CVSSData))
		}
		if ms := v.Metrics[k]; !scoreSelected && len(ms) > 0 && ms[0].CVSSData.BaseScore != nil {
			if score := *ms[0].CVSSData.BaseScore; score >= 0 && score <= 10 {
				scoreSelected = true
				f.Score = score
				f.Severity = model.Severity(score)
			}
		}
	}
	for _, r := range v.References {
		f.References = Unique(f.References, r.URL)
	}
	return f
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

type cveContainer struct {
	cvss.CVEContainer
	Title        string                         `json:"title"`
	Descriptions []struct{ Lang, Value string } `json:"descriptions"`
	References   []struct{ URL string }         `json:"references"`
	Solutions    []struct{ Lang, Value string } `json:"solutions"`
}

// CVE enriches identifiers discovered through NVD/OSV with the CNA record.
// It deliberately preserves match confidence: an advisory is not proof of exposure.
func (c *Client) fetchCVE(ctx context.Context, id string, s model.Settings) (string, []string, []cvss.Assessment, error) {
	var data struct {
		CVEMetadata struct {
			State     string
			ID        string `json:"cveId"`
			Published string `json:"datePublished"`
			Modified  string `json:"dateUpdated"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA cveContainer   `json:"cna"`
			ADP []cveContainer `json:"adp"`
		} `json:"containers"`
	}
	if !strings.HasPrefix(id, "CVE-") {
		return "", nil, nil, nil
	}
	if err := c.request(ctx, "GET", strings.TrimRight(s.CVEURL, "/")+"/"+url.PathEscape(id), nil, nil, &data); err != nil {
		return "", nil, nil, err
	}
	if data.CVEMetadata.ID != "" && data.CVEMetadata.ID != id {
		return "", nil, nil, apperror.Newf("cve_invalid_record_id", "CVE returned an invalid record for %s", id)
	}
	if data.CVEMetadata.State == "REJECTED" {
		return "", nil, nil, ErrRejected
	}
	if data.CVEMetadata.State != "PUBLISHED" {
		return "", nil, nil, apperror.New("cve_returned_an_invalid_record", "CVE returned an invalid record")
	}
	refs := []string{}
	var assessments []cvss.Assessment
	for index, container := range append([]cveContainer{data.Containers.CNA}, data.Containers.ADP...) {
		kind := "CNA"
		if index > 0 {
			kind = "ADP"
		}
		assessments = cvss.Merge(assessments, cvss.FromCVE(id, data.CVEMetadata.Published, data.CVEMetadata.Modified, kind, container.CVEContainer))
		for _, r := range container.References {
			refs = Unique(refs, r.URL)
		}
	}
	return data.Containers.CNA.Title, refs, assessments, nil
}

type osvRecord = osvdb.Record

func (c *Client) fetchOSV(ctx context.Context, a model.Asset, s model.Settings, reports ...func(model.SyncProgress)) ([]model.Finding, error) {
	out := []model.Finding{}
	if a.Ecosystem == "" {
		return out, apperror.New("osv_skipped_ecosystem_is_required", "OSV skipped: ecosystem is required")
	}
	token := ""
	seen := map[string]bool{}
	for page := 0; page < 100; page++ {
		notify(reports, model.SyncProgress{Phase: "request"})
		var data struct {
			Vulns []osvRecord `json:"vulns"`
			Next  string      `json:"next_page_token"`
			Error any         `json:"error"`
		}
		payload := map[string]any{"package": map[string]string{"name": a.Name, "ecosystem": a.Ecosystem}, "version": a.Version, "page_token": token}
		if err := c.request(ctx, "POST", s.OSVURL, payload, nil, &data); err != nil {
			return out, err
		}
		if data.Error != nil {
			return out, apperror.New("osv_returned_an_error_response", "OSV returned an error response")
		}
		for _, v := range data.Vulns {
			if v.ID == "" {
				return out, apperror.New("osv_returned_an_advisory_without_an_identifier", "OSV returned an advisory without an identifier")
			}
			if v.Withdrawn != "" {
				continue
			}
			f := osvFinding(v, a)
			out = append(out, f)
		}
		notify(reports, model.SyncProgress{Phase: "page", Processed: len(out), Found: len(out)})
		if data.Next == "" {
			return out, nil
		}
		if seen[data.Next] {
			return out, apperror.New("osv_repeated_a_pagination_token", "OSV repeated a pagination token")
		}
		seen[data.Next] = true
		token = data.Next
	}
	return out, apperror.New("osv_pagination_limit_reached", "OSV pagination limit reached")
}

func osvFinding(v osvRecord, a model.Asset) model.Finding {
	return OSVFinding(v, a)
}

// OSVFinding shares advisory normalization with native lockfile scanners.
func OSVFinding(v osvdb.Record, a model.Asset) model.Finding {
	sev := strings.ToUpper(v.DatabaseSpecific.Severity)
	f := model.Finding{ID: v.ID, AssetID: a.ID, Component: a.Name, Version: a.Version, Title: v.Summary, Description: v.Details, Severity: sev, Sources: []string{"OSV"}, Match: "package", Aliases: v.Aliases, References: []string{}, FixedVersions: []string{}}
	f.CVSS = cvss.FromOSV("OSV", v.ID, v.Published, v.Modified.Format(time.RFC3339Nano), "advisory", v.Severity)
	if f.Title == "" {
		f.Title = truncate(v.Details, 180)
	}
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			f.ID = alias
			break
		}
	}
	for _, r := range v.References {
		f.References = Unique(f.References, r.URL)
	}
	for _, a2 := range v.Affected {
		if osvdb.PackageName(a.Ecosystem, a2.Package.Name) != osvdb.PackageName(a.Ecosystem, a.Name) || a2.Package.Ecosystem != a.Ecosystem {
			continue
		}
		f.CVSS = cvss.Merge(f.CVSS, cvss.FromOSV("OSV", v.ID, v.Published, v.Modified.Format(time.RFC3339Nano), a2.Package.Ecosystem+":"+a2.Package.Name, a2.Severity))
		if f.Severity == "" {
			f.Severity = strings.ToUpper(a2.EcosystemSpecific.Severity)
		}
		for _, r := range a2.Ranges {
			if r.Type == "GIT" {
				continue
			}
			for _, e := range r.Events {
				if e.Fixed != "" {
					f.FixedVersions = Unique(f.FixedVersions, e.Fixed)
				}
			}
		}
	}
	if f.Severity == "MODERATE" {
		f.Severity = "MEDIUM"
	}
	if model.Rank(f.Severity) == 1 {
		f.Severity = "UNKNOWN"
	}

	return f
}

func Unique(values []string, more ...string) []string {
	for _, v := range more {
		if v == "" {
			continue
		}
		found := false
		for _, old := range values {
			if old == v {
				found = true
				break
			}
		}
		if !found {
			values = append(values, v)
		}
	}
	return values
}

func Merge(all []model.Finding) []model.Finding {
	out := []model.Finding{}
	index := map[string]int{}
	for _, f := range all {
		key := f.AssetID + "/" + f.ID
		if i, ok := index[key]; ok {
			old := &out[i]
			// Preserve evidence from supplied lockfiles when reports are combined.
			old.GeneratedLockfile = old.GeneratedLockfile && f.GeneratedLockfile
			old.CVSS = cvss.Merge(old.CVSS, f.CVSS)
			old.Sources = Unique(old.Sources, f.Sources...)
			old.References = Unique(old.References, f.References...)
			old.FixedVersions = Unique(old.FixedVersions, f.FixedVersions...)
			old.Aliases = Unique(old.Aliases, f.Aliases...)
			if model.Rank(f.Severity) > model.Rank(old.Severity) {
				old.Severity = f.Severity
			}
			if f.Score > old.Score {
				old.Score = f.Score
			}
			if old.Match == "review" && f.Match != "review" {
				old.Match = f.Match
			}
			if old.Title == "" {
				old.Title = f.Title
			}
		} else {
			index[key] = len(out)
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if model.Rank(out[i].Severity) != model.Rank(out[j].Severity) {
			return model.Rank(out[i].Severity) > model.Rank(out[j].Severity)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// notifyIssue carries a public message through progress snapshots and run logs.
func notifyIssue(reports []func(model.SyncProgress), err error) {
	message := apperror.Public(err)
	notify(reports, model.SyncProgress{Phase: "cache_error", Item: message.English(), Message: message})
}
