package cvss

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestReportedZeroMissingScoreAndVectorOnlyRemainDistinct(t *testing.T) {
	var data Data
	if err := json.Unmarshal([]byte(`{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`), &data); err != nil {
		t.Fatal(err)
	}
	items := FromData("OSV", "GHSA-example", "", "", "3.1", "", "", data)
	if len(items) != 1 || items[0].Score != nil {
		t.Fatal("vector was converted to an invented score")
	}
	zero := 0.0
	data.BaseScore = &zero
	items = FromData("NVD", "CVE-2026-0001", "nvd@nist.gov", "Primary", "3.1", "2026-01-01T00:00:00", "2026-01-02T00:00:00Z", data)
	if len(items) != 1 || items[0].Score == nil || *items[0].Score != 0 || items[0].Published != "2026-01-01T00:00:00Z" {
		t.Fatal("reported zero or source dates lost")
	}
	items[0].Score = new(float64)
	*items[0].Score = 7
	if *data.BaseScore != 0 {
		t.Fatal("normalization aliased source score")
	}
	for _, value := range []float64{-1, 11, math.NaN(), math.Inf(1)} {
		result, ok := Normalize(Assessment{Provider: "test", Score: &value})
		if ok || result.Score != nil {
			t.Fatal("invalid numeric score retained")
		}
	}
}

func TestMergeKeepsConflictingIssuersAndCoalescesRepeatedObservations(t *testing.T) {
	score := 9.8
	first := Assessment{Provider: "NVD", Source: "vendor", Advisory: "CVE-2026-0001", Version: "3.1", Score: &score, Modified: "2026-01-01T00:00:00Z"}
	next := first
	next.Modified = "2026-01-02T00:00:00Z"
	other := first
	other.Source = "nist"
	merged := Merge([]Assessment{first, next, other})
	if len(merged) != 2 || merged[0].Modified != next.Modified {
		t.Fatal("lost issuer or duplicated a repeated assessment")
	}
	for n := 0; n < 100; n++ {
		merged = Merge(merged, []Assessment{next, first, other})
	}
	if len(merged) != 2 || merged[0].Modified != next.Modified {
		t.Fatal("replay grew metadata or replaced newer evidence")
	}
	changed := next
	value := 7.5
	changed.Score = &value
	if len(Merge(merged, []Assessment{changed})) != 3 {
		t.Fatal("conflicting published scores collapsed")
	}
}

func TestNormalizationBoundsContextAndNeverKeepsUnknownPayloadFields(t *testing.T) {
	value := 7.0
	if _, ok := Normalize(Assessment{Provider: "test", Score: &value, Scenario: strings.Repeat("x", 1001)}); ok {
		t.Fatal("oversized scenario silently became a global assessment")
	}
	a, ok := Normalize(Assessment{Provider: "Artifact Analysis", Score: &value, Version: "3.x", Metrics: map[string]string{"attackVector": "ATTACK_VECTOR_NETWORK", "rawLog": "PRIVATE_PAYLOAD", "attackComplexity": "PRIVATE_PAYLOAD"}})
	if !ok || len(a.Metrics) != 1 || a.Vector != "" || a.Version != "3.x" {
		t.Fatal("structured metrics lost or invented a vector/minor version")
	}
	encoded, _ := json.Marshal(a)
	if strings.Contains(string(encoded), "PRIVATE_PAYLOAD") {
		t.Fatal("unknown payload retained")
	}
}
