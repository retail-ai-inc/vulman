// Package cvss retains bounded, source-reported scoring metadata. It never
// calculates scores, infers missing issuers, or changes finding priority.
package cvss

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

type Assessment struct {
	SourceModified string            `json:"source_modified,omitempty"`
	Severity       string            `json:"severity,omitempty"`
	Metrics        map[string]string `json:"metrics,omitempty"`
	Provider       string            `json:"provider"`
	Advisory       string            `json:"advisory,omitempty"`
	Source         string            `json:"source,omitempty"`
	SourceType     string            `json:"source_type,omitempty"`
	Version        string            `json:"version,omitempty"`
	Vector         string            `json:"vector,omitempty"`
	Score          *float64          `json:"score,omitempty"`
	ScoreType      string            `json:"score_type,omitempty"`
	Published      string            `json:"published,omitempty"`
	Modified       string            `json:"modified,omitempty"`
	TimestampScope string            `json:"timestamp_scope,omitempty"`
	Scope          string            `json:"scope,omitempty"`
	Scenario       string            `json:"scenario,omitempty"`
}

// Data is the shared CVSS JSON shape used by NVD and CVE records. Pointer scores
// distinguish a reported 0.0 from an absent value, including in old catalogues.
type Data struct {
	Version      string   `json:"version,omitempty"`
	Vector       string   `json:"vectorString,omitempty"`
	BaseScore    *float64 `json:"baseScore,omitempty"`
	BaseSeverity string   `json:"baseSeverity,omitempty"`
}

// Closed Google base-metric classifications; unknown response strings are not
// copied into infrastructure records.
var metricValues = map[string][]string{
	"attackVector":          {"ATTACK_VECTOR_UNSPECIFIED", "ATTACK_VECTOR_NETWORK", "ATTACK_VECTOR_ADJACENT", "ATTACK_VECTOR_LOCAL", "ATTACK_VECTOR_PHYSICAL"},
	"attackComplexity":      {"ATTACK_COMPLEXITY_UNSPECIFIED", "ATTACK_COMPLEXITY_LOW", "ATTACK_COMPLEXITY_HIGH", "ATTACK_COMPLEXITY_MEDIUM"},
	"authentication":        {"AUTHENTICATION_UNSPECIFIED", "AUTHENTICATION_NONE", "AUTHENTICATION_SINGLE", "AUTHENTICATION_MULTIPLE"},
	"privilegesRequired":    {"PRIVILEGES_REQUIRED_UNSPECIFIED", "PRIVILEGES_REQUIRED_NONE", "PRIVILEGES_REQUIRED_LOW", "PRIVILEGES_REQUIRED_HIGH"},
	"userInteraction":       {"USER_INTERACTION_UNSPECIFIED", "USER_INTERACTION_NONE", "USER_INTERACTION_REQUIRED"},
	"scope":                 {"SCOPE_UNSPECIFIED", "SCOPE_UNCHANGED", "SCOPE_CHANGED"},
	"confidentialityImpact": {"IMPACT_UNSPECIFIED", "IMPACT_NONE", "IMPACT_LOW", "IMPACT_HIGH", "IMPACT_PARTIAL", "IMPACT_COMPLETE"},
	"integrityImpact":       {"IMPACT_UNSPECIFIED", "IMPACT_NONE", "IMPACT_LOW", "IMPACT_HIGH", "IMPACT_PARTIAL", "IMPACT_COMPLETE"},
	"availabilityImpact":    {"IMPACT_UNSPECIFIED", "IMPACT_NONE", "IMPACT_LOW", "IMPACT_HIGH", "IMPACT_PARTIAL", "IMPACT_COMPLETE"},
}

var vectorCharacters = regexp.MustCompile(`^[A-Za-z0-9:/.()_-]+$`)

func text(value string, limit int) string {
	if len(value) > limit || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return ""
	}
	return value
}

func Timestamp(value string) string {
	if value == "" {
		return ""
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if stamp, err := time.Parse(layout, value); err == nil && !stamp.IsZero() {
			return stamp.UTC().Format(time.RFC3339Nano)
		}
	}
	return ""
}

func VectorVersion(vector string) string {
	for _, version := range []string{"4.0", "3.1", "3.0"} {
		if strings.HasPrefix(vector, "CVSS:"+version+"/") {
			return version
		}
	}
	if strings.HasPrefix(vector, "AV:") || strings.HasPrefix(vector, "(AV:") || strings.HasPrefix(vector, "CVSS:2.0/") {
		return "2.0"
	}
	return ""
}

func Normalize(a Assessment) (Assessment, bool) {
	if !slices.Contains([]string{"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}, a.Severity) {
		a.Severity = ""
	}
	metrics := map[string]string{}
	for _, key := range []string{"attackVector", "attackComplexity", "authentication", "privilegesRequired", "userInteraction", "scope", "confidentialityImpact", "integrityImpact", "availabilityImpact"} {
		if value := a.Metrics[key]; slices.Contains(metricValues[key], value) {
			metrics[key] = value
		}
	}
	a.Metrics = nil
	if len(metrics) > 0 {
		a.Metrics = metrics
	}
	a.Provider = text(a.Provider, 100)
	a.Advisory = text(a.Advisory, 200)
	a.Source = text(a.Source, 200)
	a.SourceType = text(a.SourceType, 80)
	scope, scenario := text(a.Scope, 200), text(a.Scenario, 1000)
	if a.Scope != "" && scope == "" || a.Scenario != "" && scenario == "" {
		return Assessment{}, false
	}
	a.Scope, a.Scenario = scope, scenario
	if !slices.Contains([]string{"", "2.0", "3.0", "3.1", "4.0", "3.x"}, a.Version) {
		a.Version = ""
	}
	if len(a.Vector) > 512 || !vectorCharacters.MatchString(a.Vector) || VectorVersion(a.Vector) == "" {
		a.Vector = ""
	}
	if a.Vector != "" && (a.Version == "" || a.Version == "3.x" && strings.HasPrefix(VectorVersion(a.Vector), "3.")) {
		a.Version = VectorVersion(a.Vector)
	}
	if a.Score != nil {
		score := *a.Score
		if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 10 {
			a.Score = nil
		} else {
			a.Score = &score
		}
	}
	if !slices.Contains([]string{"base", "reported"}, a.ScoreType) {
		a.ScoreType = "reported"
	}
	a.SourceModified = Timestamp(a.SourceModified)
	a.Published = Timestamp(a.Published)
	a.Modified = Timestamp(a.Modified)
	if !slices.Contains([]string{"advisory", "occurrence"}, a.TimestampScope) {
		a.TimestampScope = ""
	}
	return a, a.Provider != "" && (a.Score != nil || a.Vector != "" || len(a.Metrics) > 0)
}

// Merge preserves conflicting source assessments instead of selecting a maximum
// and losing its issuer. Reobserving identical scoring data retains its latest
// known source timestamp rather than growing a copy on every image scan.
func Merge(groups ...[]Assessment) []Assessment {
	var out []Assessment
	seen := map[string]int{}
	for _, group := range groups {
		for _, a := range group {
			a, ok := Normalize(a)
			if !ok {
				continue
			}
			identity := a
			identity.Published, identity.Modified, identity.SourceModified = "", "", ""
			encoded, _ := json.Marshal(identity)
			key := string(encoded)
			if index, found := seen[key]; found {
				old, _ := time.Parse(time.RFC3339Nano, out[index].Modified)
				next, _ := time.Parse(time.RFC3339Nano, a.Modified)
				if next.After(old) || next.Equal(old) && out[index].Published == "" && a.Published != "" {
					out[index] = a
				} else {
					oldSource, _ := time.Parse(time.RFC3339Nano, out[index].SourceModified)
					nextSource, _ := time.Parse(time.RFC3339Nano, a.SourceModified)
					if nextSource.After(oldSource) {
						out[index].SourceModified = a.SourceModified
					}
				}
				continue
			}
			seen[key] = len(out)
			out = append(out, a)
		}
	}
	return out
}

func FromData(provider, advisory, source, sourceType, version, published, modified string, data Data) []Assessment {
	if data.Version != "" {
		version = data.Version
	}
	return Merge([]Assessment{{Provider: provider, Advisory: advisory, Source: source, SourceType: sourceType, Version: version, Vector: data.Vector, Severity: data.BaseSeverity, Score: data.BaseScore, ScoreType: "base", Published: published, Modified: modified, TimestampScope: "advisory"}})
}

// OSV severity.score is a vector, not a numeric score. Keep it as published;
// do not calculate a score or confuse a database-specific severity with CVSS.
type OSVSeverity struct {
	Type   string `json:"type"`
	Score  string `json:"score"`
	Source string `json:"source,omitempty"`
}

func FromOSV(provider, id, published, modified, scope string, entries []OSVSeverity) []Assessment {
	var out []Assessment
	for _, entry := range entries {
		version := VectorVersion(entry.Score)
		if version == "" || entry.Type != "CVSS_V"+string(version[0]) {
			continue
		}
		out = Merge(out, []Assessment{{Provider: provider, Advisory: id, Source: entry.Source, Version: version, Vector: entry.Score, ScoreType: "base", Published: published, Modified: modified, TimestampScope: "advisory", Scope: scope}})
	}
	return out
}

type CVEContainer struct {
	ProviderMetadata struct {
		ShortName string `json:"shortName"`
		OrgID     string `json:"orgId"`
		Modified  string `json:"dateUpdated"`
	} `json:"providerMetadata"`
	Metrics []struct {
		V40       *Data `json:"cvssV4_0"`
		V31       *Data `json:"cvssV3_1"`
		V30       *Data `json:"cvssV3_0"`
		V2        *Data `json:"cvssV2_0"`
		Scenarios []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"scenarios"`
	} `json:"metrics"`
}

func FromCVE(id, published, modified, kind string, c CVEContainer) []Assessment {
	source := c.ProviderMetadata.ShortName
	if source == "" {
		source = c.ProviderMetadata.OrgID
	}
	var out []Assessment
	for _, metric := range c.Metrics {
		scenario := ""
		for _, item := range metric.Scenarios {
			if scenario != "" {
				scenario += "; "
			}
			if item.Lang != "" && item.Lang != "en" {
				scenario += item.Lang + ": "
			}
			scenario += item.Value
		}
		for _, item := range []struct {
			version string
			data    *Data
		}{{"4.0", metric.V40}, {"3.1", metric.V31}, {"3.0", metric.V30}, {"2.0", metric.V2}} {
			if item.data == nil {
				continue
			}
			values := FromData("CVE", id, source, kind, item.version, published, modified, *item.data)
			for i := range values {
				values[i].Scenario = scenario
				values[i].SourceModified = c.ProviderMetadata.Modified
			}
			out = Merge(out, values)
		}
	}
	return out
}
