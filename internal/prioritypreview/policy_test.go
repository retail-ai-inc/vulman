package prioritypreview

import (
	"math"
	"reflect"
	"testing"
	"time"

	"vulman/internal/cvss"
	"vulman/internal/epssdb"
)

func fixture() (Input, epssdb.View, time.Time) {
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	input := Input{Kind: "software", Asset: "asset", Applicable: true, EvidenceAt: now, Criticality: "critical", Environment: "production", Candidates: []Candidate{{CVE: "CVE-2026-0001", Severity: "HIGH", Source: "NVD"}},
		Exposure: &Exposure{CVE: "CVE-2026-0001", Asset: "asset", EvidenceKey: "keyed-evidence", Level: "service", CheckedAt: now}}
	view := epssdb.View{Initialized: true, Version: "generation", Records: []epssdb.Prediction{{Row: epssdb.Row{CVE: "CVE-2026-0001", Probability: .12, Percentile: .98}, ScoreDate: "2026-01-05", Model: "model", Source: "FIRST EPSS"}}}
	return input, view, now
}

func TestPolicyWeightsBoundariesZeroAndUnresolvedRanges(t *testing.T) {
	input, view, now := fixture()
	for _, test := range []struct {
		probability float64
		points      int
	}{{0, 0}, {.000999, 0}, {.001, 5}, {.009999, 5}, {.01, 15}, {.099999, 15}, {.1, 20}, {.499999, 20}, {.5, 25}, {1, 25}} {
		view.Records[0].Probability = test.probability
		record, _, err := Update(input, view, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		result := record.Report.Results[0]
		if result.Status != "rated" || *result.Lower != 65+test.points || *result.Upper > 100 || result.Components[1].Lower != test.points || !result.Components[1].Known {
			t.Fatal("policy boundary or reported zero changed", test)
		}
		if result.EPSS.Probability != test.probability || result.EPSS.Percentile != .98 {
			t.Fatal("published EPSS values changed")
		}
	}
	input.Exposure = nil
	view.Records[0].Probability = .12
	record, _, err := Update(input, view, nil, now)
	if err != nil || *record.Report.Results[0].Lower != 70 || *record.Report.Results[0].Upper != 85 || record.Report.Results[0].Band != "" {
		t.Fatal("missing exposure did not produce a provisional range", err)
	}
	view.Records = nil
	record, _, err = Update(input, view, nil, now)
	if err != nil || record.Report.Results[0].Components[1].Known || *record.Report.Results[0].Lower != 50 || *record.Report.Results[0].Upper != 90 {
		t.Fatal("missing EPSS became a reported zero", err)
	}
	input.Criticality, input.Environment = "", "custom environment"
	record, _, err = Update(input, view, nil, now)
	if err != nil || *record.Report.Results[0].Lower != 30 || *record.Report.Results[0].Upper != 90 {
		t.Fatal("unset business context was invented", err)
	}
}

func TestAgingNeverSubtractsPointsAndReplayPreservesTheOriginalAssessment(t *testing.T) {
	input, view, now := fixture()
	beforeInput, beforeView := input, view
	record, changed, err := Update(input, view, nil, now)
	if err != nil || !changed || *record.Report.Results[0].Lower != 85 {
		t.Fatal(err)
	}
	for _, later := range []time.Time{now.Add(25 * time.Hour), now.Add(8 * 24 * time.Hour)} {
		replayed, changed, err := Update(input, view, &record, later)
		if err != nil || changed || !reflect.DeepEqual(record, replayed) {
			t.Fatal("replay rewrote or inflated the assessment", err)
		}
		aged := At(replayed.Report, later)
		if !aged.Revalidation || *aged.Results[0].Lower != 85 {
			t.Fatal("aging reduced the last-known priority")
		}
	}
	if !reflect.DeepEqual(input, beforeInput) || !reflect.DeepEqual(view, beforeView) {
		t.Fatal("policy mutated its source inputs")
	}
	view.Records = nil
	next, changed, err := Update(input, view, &record, now)
	if err != nil || !changed || next.Report.Previous == nil || *next.Report.Previous.Lower != 85 {
		t.Fatal("last complete summary was discarded", err)
	}
}

func TestApplicabilitySeverityAndExposureIdentityMustBeEstablished(t *testing.T) {
	input, view, now := fixture()
	for _, mismatch := range []string{"asset", "cve", "evidence", "future"} {
		copy := *input.Exposure
		switch mismatch {
		case "asset":
			copy.Asset = "unrelated"
		case "cve":
			copy.CVE = "CVE-2026-9999"
		case "evidence":
			copy.EvidenceKey = ""
		case "future":
			copy.CheckedAt = now.Add(time.Hour)
		}
		input.Exposure = &copy
		record, _, err := Update(input, view, nil, now)
		if err != nil || record.Report.Results[0].Components[2].Known {
			t.Fatal("unbound exposure affected priority", err)
		}
	}
	input.Applicable = false
	record, _, err := Update(input, view, nil, now)
	if err != nil || record.Report.Results[0].Lower != nil || record.Report.Results[0].Status != "review" {
		t.Fatal("candidate received a confirmed priority", err)
	}
	input.Applicable, input.Candidates[0].Severity = true, "UNKNOWN"
	record, _, err = Update(input, view, nil, now)
	if err != nil || record.Report.Results[0].Lower != nil || record.Report.Results[0].Status != "unrated" {
		t.Fatal("business context invented a source severity", err)
	}
	view.Records[0].Probability = math.NaN()
	if _, _, err := Update(input, view, nil, now); err == nil {
		t.Fatal("invalid EPSS snapshot was accepted")
	}
}

func TestGroupedCVEsNeverBorrowSeverityOrAddProbabilities(t *testing.T) {
	input, view, now := fixture()
	input.Candidates = Candidates("GHSA-example", []string{"CVE-2026-0001", "CVE-2026-0002"}, "CRITICAL", "group", []cvss.Assessment{{Advisory: "CVE-2026-0001", Severity: "LOW", Provider: "NVD"}, {Advisory: "CVE-2026-0002", Severity: "HIGH", Provider: "CVE"}})
	view.Records = append(view.Records, epssdb.Prediction{Row: epssdb.Row{CVE: "CVE-2026-0002", Probability: .01}, ScoreDate: "2026-01-05", Model: "model"})
	input.Exposure = nil
	record, _, err := Update(input, view, nil, now)
	if err != nil || record.Report.Results[record.Report.Selected].CVE != "CVE-2026-0002" {
		t.Fatal("per-CVE priority selection failed", err)
	}
	if record.Report.Results[0].Components[0].Value != "LOW" || *record.Report.Results[0].Upper != 65 || *record.Report.Results[1].Upper != 80 {
		t.Fatal("group severity or multiple probabilities contaminated the score")
	}
	input.Candidates = Candidates("GHSA-example", []string{"CVE-2026-0001", "CVE-2026-0002"}, "CRITICAL", "group", nil)
	record, _, err = Update(input, view, nil, now)
	if err != nil || record.Report.Results[0].Lower != nil || record.Report.Results[1].Lower != nil {
		t.Fatal("missing per-CVE severity was invented", err)
	}
}
