// Package prioritypreview implements an informational, versioned policy. It
// never changes published scores, finding severity, or default ordering.
package prioritypreview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"vulman/internal/cvss"
	"vulman/internal/epssdb"
)

const Policy = "priority-3"
const Profile = "vulnerability-preview-1"
const Bucket = "priority-preview-v1"

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

type Candidate struct {
	CVE      string `json:"cve"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
}

type Exposure struct {
	CVE         string    `json:"cve"`
	Asset       string    `json:"asset"`
	EvidenceKey string    `json:"evidence_key"`
	Level       string    `json:"level"`
	CheckedAt   time.Time `json:"checked_at"`
	ProjectName string    `json:"project_name,omitempty"`
	Resource    string    `json:"resource,omitempty"`
}

type Input struct {
	Kind          string      `json:"kind"`
	Revision      string      `json:"revision"`
	Asset         string      `json:"asset"`
	Criticality   string      `json:"criticality"`
	Environment   string      `json:"environment"`
	Candidates    []Candidate `json:"candidates"`
	Applicable    bool        `json:"applicable"`
	ReviewReason  string      `json:"review_reason,omitempty"`
	EvidenceAt    time.Time   `json:"evidence_at"`
	EvidenceKind  string      `json:"evidence_kind"`
	NeedsAnalysis bool        `json:"needs_analysis"`
	Exposure      *Exposure   `json:"exposure,omitempty"`
	Exposures     []Exposure  `json:"exposures,omitempty"`
	ExposureLinks []LinkState `json:"exposure_links,omitempty"`
}

type Component struct {
	Code   string    `json:"code"`
	Value  string    `json:"value"`
	Lower  int       `json:"lower"`
	Upper  int       `json:"upper"`
	Known  bool      `json:"known"`
	Source string    `json:"source,omitempty"`
	AsOf   time.Time `json:"as_of"`
}

type Result struct {
	CVE        string             `json:"cve"`
	Status     string             `json:"status"`
	Lower      *int               `json:"lower,omitempty"`
	Upper      *int               `json:"upper,omitempty"`
	Band       string             `json:"band,omitempty"`
	Components []Component        `json:"components"`
	EPSS       *epssdb.Prediction `json:"epss,omitempty"`
}

type Summary struct {
	CVE         string    `json:"cve"`
	Lower       *int      `json:"lower,omitempty"`
	Upper       *int      `json:"upper,omitempty"`
	EvaluatedAt time.Time `json:"evaluated_at"`
}

type Report struct {
	TargetBinding   string      `json:"target_binding"`
	Policy          string      `json:"policy"`
	Profile         string      `json:"profile"`
	Preview         bool        `json:"preview"`
	InputHash       string      `json:"input_hash"`
	EvaluatedAt     time.Time   `json:"evaluated_at"`
	RevalidateAt    time.Time   `json:"revalidate_at"`
	Revalidation    bool        `json:"revalidation"`
	ReviewReason    string      `json:"review_reason,omitempty"`
	EvidenceMissing bool        `json:"evidence_missing"`
	Selected        int         `json:"selected"`
	Results         []Result    `json:"results"`
	Previous        *Summary    `json:"previous,omitempty"`
	ExposureLinks   []LinkState `json:"exposure_links,omitempty"`
}

// Record is committed separately from findings. One prior summary is retained;
// repeated reads of identical inputs never rewrite ciphertext or timestamps.
type Record struct {
	Schema int         `json:"schema"`
	Input  Input       `json:"input"`
	EPSS   epssdb.View `json:"epss"`
	Report Report      `json:"report"`
}

func CVEs(ids ...string) []string {
	var result []string
	for _, id := range ids {
		if cvePattern.MatchString(id) && !slices.Contains(result, id) && len(result) < 64 {
			result = append(result, id)
		}
	}
	slices.Sort(result)
	return result
}

func Candidates(primary string, aliases []string, severity, source string, assessments []cvss.Assessment) []Candidate {
	if len(source) > 400 {
		source = source[:400]
	}
	ids := CVEs(append([]string{primary}, aliases...)...)
	var result []Candidate
	for _, id := range ids {
		c := Candidate{CVE: id}
		if id == primary || len(ids) == 1 {
			c.Severity, c.Source = severity, source
		} else {
			// Never borrow CVE A's severity for CVE B in a grouped advisory.
			for _, a := range assessments {
				if a.Advisory != id || a.Severity == "" {
					continue
				}
				points, known := severityPoints(a.Severity)
				previous, already := severityPoints(c.Severity)
				if known && (!already || points > previous) {
					c.Severity, c.Source = a.Severity, a.Provider+":"+a.Source
				}
			}
		}
		result = append(result, c)
	}
	return result
}

func IDs(input Input) []string {
	ids := make([]string, 0, len(input.Candidates))
	for _, c := range input.Candidates {
		ids = append(ids, c.CVE)
	}
	return ids
}

func severityPoints(severity string) (int, bool) {
	p, ok := map[string]int{"CRITICAL": 40, "HIGH": 30, "MEDIUM": 20, "LOW": 10, "NONE": 0, "INFORMATIONAL": 0}[strings.ToUpper(severity)]
	return p, ok
}

func epssPoints(p float64) int {
	switch {
	case p >= .5:
		return 25
	case p >= .1:
		return 20
	case p >= .01:
		return 15
	case p >= .001:
		return 5
	default:
		return 0
	}
}

func band(points int) string {
	switch {
	case points >= 80:
		return "P1"
	case points >= 60:
		return "P2"
	case points >= 40:
		return "P3"
	default:
		return "P4"
	}
}

func unknown(code string, maximum int) Component {
	return Component{Code: code, Value: "unknown", Upper: maximum}
}

func mapped(code, value string, points map[string]int, maximum int) Component {
	if p, ok := points[value]; ok {
		return Component{Code: code, Value: value, Lower: p, Upper: p, Known: true}
	}
	return unknown(code, maximum)
}

func Update(input Input, view epssdb.View, previous *Record, now time.Time) (Record, bool, error) {
	encoded, err := json.Marshal(struct {
		Policy, Profile string
		Input           Input
		EPSS            epssdb.View
	}{Policy, Profile, input, view})
	if err != nil {
		return Record{}, false, err
	}
	digest := sha256.Sum256(encoded)
	hash := hex.EncodeToString(digest[:])
	if previous != nil && previous.Schema == 1 && previous.Report.Policy == Policy && previous.Report.Profile == Profile && previous.Report.InputHash == hash && previous.Report.TargetBinding == binding(input) {
		return *previous, false, nil
	}
	r := Report{Policy: Policy, Profile: Profile, Preview: true, InputHash: hash, EvaluatedAt: now.UTC(), Selected: -1, ReviewReason: input.ReviewReason, EvidenceMissing: input.EvidenceAt.IsZero() || input.NeedsAnalysis, ExposureLinks: input.ExposureLinks}
	r.TargetBinding = binding(input)
	expiry := func(at time.Time, lifetime time.Duration) {
		if at.IsZero() || at.After(now.Add(5*time.Minute)) {
			r.EvidenceMissing = true
			return
		}
		when := at.Add(lifetime)
		if r.RevalidateAt.IsZero() || when.Before(r.RevalidateAt) {
			r.RevalidateAt = when
		}
	}
	expiry(input.EvidenceAt, 7*24*time.Hour)
	for _, candidate := range input.Candidates {
		result := Result{CVE: candidate.CVE, Status: "unrated"}
		base := unknown("severity", 40)
		points, rated := severityPoints(candidate.Severity)
		if rated {
			base = Component{Code: "severity", Value: candidate.Severity, Lower: points, Upper: points, Known: true, Source: candidate.Source}
		}
		epss := unknown("epss", 25)
		for _, prediction := range view.Records {
			date, err := time.Parse("2006-01-02", prediction.ScoreDate)
			if prediction.CVE != candidate.CVE || err != nil || date.After(now.Add(24*time.Hour)) || prediction.Model == "" || math.IsNaN(prediction.Probability) || math.IsInf(prediction.Probability, 0) || prediction.Probability < 0 || prediction.Probability > 1 {
				continue
			}
			result.EPSS = &prediction
			p := epssPoints(prediction.Probability)
			epss = Component{Code: "epss", Value: "reported", Lower: p, Upper: p, Known: true, Source: prediction.Source, AsOf: date}
			expiry(date, 2*24*time.Hour)
			break
		}
		exposure := unknown("exposure", 15)
		evidence := slices.Clone(input.Exposures)
		if input.Exposure != nil {
			evidence = append(evidence, *input.Exposure)
		}
		for _, e := range evidence {
			if e.CVE != candidate.CVE || e.Asset != input.Asset || e.Asset == "" || e.EvidenceKey == "" || e.CheckedAt.IsZero() || e.CheckedAt.After(now.Add(5*time.Minute)) {
				continue
			}
			contribution := mapped("exposure", e.Level, map[string]int{"configuration": 5, "connection": 10, "service": 15}, 15)
			if contribution.Known && (!exposure.Known || contribution.Lower > exposure.Lower) {
				exposure = contribution
				exposure.Source, exposure.AsOf = e.EvidenceKey, e.CheckedAt
				expiry(e.CheckedAt, 24*time.Hour)
			}
		}
		result.Components = []Component{base, epss, exposure,
			mapped("criticality", input.Criticality, map[string]int{"low": 0, "normal": 5, "high": 10, "critical": 15}, 15),
			mapped("environment", input.Environment, map[string]int{"development": 0, "staging": 2, "production": 5}, 5)}
		for _, component := range result.Components {
			if !component.Known {
				r.EvidenceMissing = true
			}
		}
		if rated && input.Applicable {
			lower, upper := 0, 0
			for _, c := range result.Components {
				lower, upper = lower+c.Lower, upper+c.Upper
			}
			result.Lower, result.Upper = &lower, &upper
			result.Status = "provisional"
			if lower == upper {
				result.Status = "rated"
				result.Band = band(lower)
			}
		} else if !input.Applicable {
			result.Status = "review"
		}
		r.Results = append(r.Results, result)
		index := len(r.Results) - 1
		if r.Selected < 0 || higher(result, r.Results[r.Selected]) {
			r.Selected = index
		}
	}
	if previous != nil && previous.Report.Selected >= 0 && previous.Report.Selected < len(previous.Report.Results) {
		p := previous.Report.Results[previous.Report.Selected]
		r.Previous = &Summary{CVE: p.CVE, Lower: p.Lower, Upper: p.Upper, EvaluatedAt: previous.Report.EvaluatedAt}
	}
	return Record{Schema: 1, Input: input, EPSS: view, Report: r}, true, nil
}

func higher(a, b Result) bool {
	if a.Upper == nil {
		return b.Upper == nil && a.CVE < b.CVE
	}
	if b.Upper == nil || *a.Upper != *b.Upper {
		return b.Upper == nil || *a.Upper > *b.Upper
	}
	if *a.Lower != *b.Lower {
		return *a.Lower > *b.Lower
	}
	return a.CVE < b.CVE
}

func At(report Report, now time.Time) Report {
	report.Revalidation = report.EvidenceMissing || !report.RevalidateAt.IsZero() && !now.Before(report.RevalidateAt)
	return report
}
