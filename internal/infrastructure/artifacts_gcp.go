package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"vulman/internal/cvss"
)

// Container Analysis has no read-only OAuth scope. Restrict IAM to
// containeranalysis.occurrences.list; the connector performs only fixed GETs.
const artifactReadScope = "https://www.googleapis.com/auth/cloud-platform"
const artifactEndpoint = "https://containeranalysis.googleapis.com/v1/projects/"

var artifactLocationPattern = regexp.MustCompile(`^(?:global|us|eu|asia|[a-z]+(?:-[a-z]+)+[0-9])$`)

type artifactReader interface {
	ReadArtifacts(context.Context, Project, string, string, int64) (artifactPage, error)
}

type artifactVulnerability struct {
	ArtifactFinding
	Severity string
	CVSS     []cvss.Assessment
}

type artifactPage struct {
	Next            string
	Bytes           int64
	Reason          string
	Vulnerabilities []artifactVulnerability
	Discovery       string
	DiscoveryAt     time.Time
	ScanAt          time.Time
	DiscoveryBad    bool
}

type artifactOccurrence struct {
	Name      string    `json:"name"`
	URI       string    `json:"resourceUri"`
	Note      string    `json:"noteName"`
	Kind      string    `json:"kind"`
	Updated   time.Time `json:"updateTime"`
	Created   time.Time `json:"createTime"`
	Discovery *struct {
		Status     string            `json:"analysisStatus"`
		Continuous string            `json:"continuousAnalysis"`
		ScanAt     time.Time         `json:"lastScanTime"`
		Errors     []json.RawMessage `json:"analysisError"`
		Error      json.RawMessage   `json:"analysisStatusError"`
		Completed  struct {
			Types []string `json:"analysisType"`
		} `json:"analysisCompleted"`
	} `json:"discovery"`
	Vulnerability *struct {
		CVSSScore   *float64      `json:"cvssScore"`
		CVSSVersion string        `json:"cvssVersion"`
		CVSSV3      *artifactCVSS `json:"cvssv3"`
		CVSSV2      *artifactCVSS `json:"cvssV2"`
		Severity    string        `json:"severity"`
		Effective   string        `json:"effectiveSeverity"`
		Fix         bool          `json:"fixAvailable"`
		Packages    []struct {
			Package  string `json:"affectedPackage"`
			Affected struct {
				Name string `json:"name"`
			} `json:"affectedVersion"`
			Fixed struct {
				Name string `json:"name"`
			} `json:"fixedVersion"`
			Fix bool `json:"fixAvailable"`
		} `json:"packageIssue"`
	} `json:"vulnerability"`
}

var occurrenceNamePattern = regexp.MustCompile(`^projects/([a-z][a-z0-9-]{4,28}[a-z0-9])/(?:locations/[a-z][a-z0-9-]{0,62}/)?occurrences/[a-zA-Z0-9_-]{1,128}$`)

var advisoryPattern = regexp.MustCompile(`^(?:CVE-[0-9]{4}-[0-9]{4,19}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$`)
var packageMetadataPattern = regexp.MustCompile(`^[a-zA-Z0-9@][a-zA-Z0-9@._+:/~(),=-]{0,199}$`)

func artifactMetadata(value string) bool {
	return value == "" || packageMetadataPattern.MatchString(value)
}

// Google notes may be global legacy names or include the metadata location.
// The trusted provider remains fixed in both formats.
func artifactNoteID(name, provider string) (string, bool) {
	parts := strings.Split(name, "/")
	if len(parts) < 4 || parts[0] != "projects" || parts[1] != provider {
		return "", false
	}
	if len(parts) == 4 && parts[2] == "notes" {
		return parts[3], true
	}
	if len(parts) == 6 && parts[2] == "locations" && artifactLocationPattern.MatchString(parts[3]) && parts[4] == "notes" {
		return parts[5], true
	}
	return "", false
}

func (g *gcpReader) ReadArtifacts(ctx context.Context, project Project, uri, token string, budget int64) (page artifactPage, resultErr error) {
	canonical, _, reason := canonicalImage(uri, project.CloudProject)
	if reason != "" || canonical != uri || len(token) > 16384 {
		page.Reason = "unsupported_image"
		return page, nil
	}
	query := url.Values{"filter": {`resourceUrl="` + uri + `" AND (kind="VULNERABILITY" OR kind="DISCOVERY")`}, "pageSize": {"100"}, "returnPartialSuccess": {"false"}}
	if token != "" {
		query.Set("pageToken", token)
	}
	source := g.artifactTokens
	if source == nil {
		source = g.tokens
	}
	status, data, downloaded, err := g.googleRead(ctx, project.CloudProject, http.MethodGet, artifactEndpoint+project.CloudProject+"/occurrences?"+query.Encode(), nil, budget, source)
	page.Bytes = downloaded
	if err != nil {
		if errors.Is(err, errByteLimit) || ctx.Err() != nil {
			return page, err
		}
		var safe verificationError
		page.Reason = "request_failed"
		if errors.As(err, &safe) {
			page.Reason = string(safe)
		}
		return page, nil
	}
	if status == http.StatusBadRequest && token != "" {
		return page, errPageToken
	}
	if status != http.StatusOK {
		page.Reason = "request_failed"
		return page, nil
	}
	var response struct {
		Occurrences []artifactOccurrence `json:"occurrences"`
		Next        string               `json:"nextPageToken"`
		Unreachable []string             `json:"unreachable"`
	}
	if json.Unmarshal(data, &response) != nil || len(response.Unreachable) > 0 || len(response.Occurrences) > 100 || len(response.Next) > 16384 || (response.Next != "" && response.Next == token) {
		page.Reason = "invalid_response"
		return page, nil
	}
	// Validate the whole page before returning any finding. A foreign digest,
	// provider note, or malformed record must never produce a completed scan.
	for _, occurrence := range response.Occurrences {
		name := occurrenceNamePattern.FindStringSubmatch(occurrence.Name)
		if len(name) != 2 || name[1] != project.CloudProject || occurrence.URI != uri {
			page.Reason = "invalid_response"
			return page, nil
		}
		switch occurrence.Kind {
		case "DISCOVERY":
			d := occurrence.Discovery
			note, trusted := artifactNoteID(occurrence.Note, "goog-analysis")
			if d == nil || !trusted || note != "PACKAGE_VULNERABILITY" {
				page.Reason = "invalid_response"
				return page, nil
			}
			if page.DiscoveryAt.IsZero() || !occurrence.Updated.Before(page.DiscoveryAt) {
				page.Discovery, page.DiscoveryAt, page.ScanAt = d.Status, occurrence.Updated, d.ScanAt
				page.DiscoveryBad = len(d.Errors) > 0 || (len(d.Error) > 0 && string(d.Error) != "null" && string(d.Error) != "{}") || d.Continuous == "INACTIVE" || (len(d.Completed.Types) > 0 && !slices.Contains(d.Completed.Types, "VULNERABILITY") && !slices.Contains(d.Completed.Types, "PACKAGE_VULNERABILITY"))
			}
		case "VULNERABILITY":
			v := occurrence.Vulnerability
			advisory, trusted := artifactNoteID(occurrence.Note, "goog-vulnz")
			if v == nil || !trusted || !advisoryPattern.MatchString(advisory) {
				page.Reason = "invalid_response"
				return page, nil
			}
			severity := v.Effective
			if severity == "" || severity == "SEVERITY_UNSPECIFIED" {
				severity = v.Severity
			}
			if severity == "MINIMAL" {
				severity = "LOW"
			}
			if !slices.Contains([]string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}, severity) {
				severity = "UNKNOWN"
			}
			assessments := artifactCVSSAssessments(advisory, occurrence)
			if len(v.Packages) == 0 {
				page.Vulnerabilities = append(page.Vulnerabilities, artifactVulnerability{ArtifactFinding: ArtifactFinding{Advisory: advisory, FixAvailable: v.Fix}, Severity: severity, CVSS: assessments})
			}
			for _, issue := range v.Packages {
				if !artifactMetadata(issue.Package) || !artifactMetadata(issue.Affected.Name) || !artifactMetadata(issue.Fixed.Name) {
					page.Reason = "invalid_response"
					return page, nil
				}
				page.Vulnerabilities = append(page.Vulnerabilities, artifactVulnerability{ArtifactFinding: ArtifactFinding{Advisory: advisory, Package: issue.Package, Version: issue.Affected.Name, FixedVersion: issue.Fixed.Name, FixAvailable: issue.Fix}, Severity: severity, CVSS: assessments})
			}
		default:
			page.Reason = "invalid_response"
			return page, nil
		}
	}
	page.Next = response.Next
	return page, nil
}

// Artifact Analysis supplies structured base metrics, but no vector string or
// v3 minor version. Preserve that distinction instead of reconstructing either.
type artifactCVSS struct {
	BaseScore             *float64 `json:"baseScore"`
	AttackVector          string   `json:"attackVector"`
	AttackComplexity      string   `json:"attackComplexity"`
	Authentication        string   `json:"authentication"`
	PrivilegesRequired    string   `json:"privilegesRequired"`
	UserInteraction       string   `json:"userInteraction"`
	Scope                 string   `json:"scope"`
	ConfidentialityImpact string   `json:"confidentialityImpact"`
	IntegrityImpact       string   `json:"integrityImpact"`
	AvailabilityImpact    string   `json:"availabilityImpact"`
}

func artifactCVSSAssessments(advisory string, occurrence artifactOccurrence) []cvss.Assessment {
	v := occurrence.Vulnerability
	var out []cvss.Assessment
	add := func(score *float64, version, kind string, metrics map[string]string) {
		severity := ""
		if kind == "reported" {
			severity = v.Severity
		}
		out = cvss.Merge(out, []cvss.Assessment{{Provider: "Artifact Analysis", Severity: severity, Advisory: advisory, Source: "goog-vulnz", SourceType: "note_provider", Version: version, Score: score, ScoreType: kind, Published: occurrence.Created.Format(time.RFC3339Nano), Modified: occurrence.Updated.Format(time.RFC3339Nano), TimestampScope: "occurrence", Metrics: metrics}})
	}
	for _, entry := range []struct {
		version string
		data    *artifactCVSS
	}{{"3.x", v.CVSSV3}, {"2.0", v.CVSSV2}} {
		if c := entry.data; c != nil {
			add(c.BaseScore, entry.version, "base", map[string]string{"attackVector": c.AttackVector, "attackComplexity": c.AttackComplexity, "authentication": c.Authentication, "privilegesRequired": c.PrivilegesRequired, "userInteraction": c.UserInteraction, "scope": c.Scope, "confidentialityImpact": c.ConfidentialityImpact, "integrityImpact": c.IntegrityImpact, "availabilityImpact": c.AvailabilityImpact})
		}
	}
	version := map[string]string{"CVSS_VERSION_2": "2.0", "CVSS_VERSION_3": "3.x"}[v.CVSSVersion]
	if v.CVSSScore != nil {
		add(v.CVSSScore, version, "reported", nil)
	}
	return out
}
