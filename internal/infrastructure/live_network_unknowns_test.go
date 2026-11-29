//go:build integration

package infrastructure

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// Diagnostic state contains only keyed tuples, fixed classifications and times.
// It stays in memory; only aggregate counts leave this helper.
type liveUnknownFlow struct {
	at                         time.Time
	forward, reverse, metadata string
	event                      SecurityEvent
	collector, interval        string
}

type liveNetworkUnknownAnalysis struct {
	pairs     map[string]int
	confirmed map[string][]time.Time
	unknown   []liveUnknownFlow
}

func (a *liveNetworkUnknownAnalysis) observe(raw Event, event *SecurityEvent, unknown bool) {
	if event == nil || !event.NetworkChecked || event.Network.Source != "vpc_flow" {
		return
	}
	if a.pairs == nil {
		a.pairs = map[string]int{}
	}
	if a.confirmed == nil {
		a.confirmed = map[string][]time.Time{}
	}
	var payload struct {
		Reporter  string          `json:"reporter"`
		Direction json.RawMessage `json:"connection_direction"`
		Start     string          `json:"start_time"`
		End       string          `json:"end_time"`
	}
	_ = json.Unmarshal(raw.JSON, &payload)
	direction, reporter, metadata := "absent", payload.Reporter, "none"
	if !slices.Contains([]string{"SRC", "DEST", "SRC_GATEWAY", "DEST_GATEWAY"}, reporter) {
		reporter = "other"
	}
	if len(payload.Direction) > 0 {
		var value string
		if json.Unmarshal(payload.Direction, &value) != nil {
			direction, metadata = "other_type", "invalid_type"
		} else if value == "" {
			direction = "empty"
		} else if slices.Contains([]string{"EGRESS", "INGRESS", "UNKNOWN", "UNSPECIFIED", "CONNECTION_DIRECTION_UNSPECIFIED", "INBOUND", "OUTBOUND"}, value) {
			direction = value
		} else {
			direction = "other_value"
		}
	}
	a.pairs[direction+"_"+reporter]++
	if event.networkReplyHint {
		metadata = "reversed_metadata_without_confirmation"
	}
	if event.networkRoleConflict {
		if metadata == "none" {
			metadata = "unsupported_direction"
		}
		if slices.Contains([]string{"EGRESS", "INGRESS"}, direction) {
			metadata = "reporter_direction_mismatch"
		}
	}
	if event.Network.Role == "request" && !unknown && event.NetworkFlowKey != "" {
		a.confirmed[event.NetworkFlowKey] = append(a.confirmed[event.NetworkFlowKey], event.Time)
	}
	if unknown {
		collector := "other"
		if strings.Contains(raw.LogName, "networkmanagement.googleapis.com") {
			collector = "network_management"
		} else if strings.Contains(raw.LogName, "compute.googleapis.com") {
			collector = "legacy_compute"
		}
		interval := "missing_or_invalid"
		start, startErr := time.Parse(time.RFC3339Nano, payload.Start)
		end, endErr := time.Parse(time.RFC3339Nano, payload.End)
		if startErr == nil && endErr == nil && !end.Before(start) {
			interval = "valid_packet_aggregation"
		}
		a.unknown = append(a.unknown, liveUnknownFlow{at: event.Time, forward: event.NetworkFlowKey, reverse: event.NetworkReverseKey, metadata: metadata, event: liveNetworkEvidenceOnly(*event), collector: collector, interval: interval})
	}
}

func (a *liveNetworkUnknownAnalysis) reason(event liveUnknownFlow, window time.Duration) string {
	reason := event.metadata
	if reason == "none" {
		reason = "no_confirmation_in_sample"
		if event.forward == "" || event.reverse == "" {
			reason = "missing_tuple"
		} else {
			for _, key := range []string{event.forward, event.reverse} {
				for _, at := range a.confirmed[key] {
					switch {
					case !at.After(event.at) && at.After(event.at.Add(-window)):
						if at.Equal(event.at) {
							reason = "confirmation_at_same_timestamp"
						} else {
							reason = "confirmation_present_but_unresolved"
						}
					case at.After(event.at) && !at.After(event.at.Add(window)):
						if reason != "confirmation_present_but_unresolved" && reason != "confirmation_at_same_timestamp" {
							reason = "confirmation_later_in_sample"
						}
					case !at.After(event.at) && reason == "no_confirmation_in_sample":
						reason = "confirmation_expired"
					}
				}
			}
		}
	}
	return reason
}

func (a *liveNetworkUnknownAnalysis) summary(window time.Duration) map[string]any {
	reasons := map[string]int{}
	details := map[string]map[string]int{}
	corroborated := map[string]int{}
	for _, event := range a.unknown {
		if event.metadata == "reporter_direction_mismatch" {
			for _, at := range a.confirmed[event.reverse] {
				if !at.After(event.at) && at.After(event.at.Add(-window)) {
					corroborated["reverse_confirmation_at_or_before_record"]++
					break
				}
			}
		}
		reason := a.reason(event, window)
		reasons[reason]++
		if details[reason] == nil {
			details[reason] = map[string]int{}
		}
		details[reason]["collector_"+event.collector]++
		details[reason]["interval_"+event.interval]++
	}
	return map[string]any{"direction_reporter_pairs": a.pairs, "unknown_reasons": reasons, "unknown_details": details, "unknown_records": len(a.unknown), "reversed_metadata_corroboration": corroborated}
}

func TestLiveUnknownAnalysisReturnsOnlyClosedCategories(t *testing.T) {
	s := testStore(t)
	raw := networkEvent(t, 1, 443, time.Now().UTC(), "vpc_flow")
	event := s.normalizeGCPEvent("project", raw)
	var a liveNetworkUnknownAnalysis
	a.observe(raw, &event, false)
	raw = changeNetwork(t, raw, func(p map[string]any) { p["connection_direction"] = "PRIVATE_DIRECTION_CANARY" })
	event = s.normalizeGCPEvent("project", raw)
	a.observe(raw, &event, true)
	data, err := json.Marshal(a.summary(time.Minute))
	if err != nil || json.Valid(data) == false {
		t.Fatal("invalid aggregate diagnostic")
	}
	if string(data) == "" || a.summary(time.Minute)["unknown_records"] != 1 {
		t.Fatal("missing unknown diagnostic")
	}
	for _, value := range []string{"PRIVATE_DIRECTION_CANARY", "192.0.2.45", "10.23.45.67"} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("private diagnostic value escaped")
		}
	}
}

func TestLiveUnknownAnalysisIncludesExpiredPrefetchEvidence(t *testing.T) {
	s := testStore(t)
	raw := withoutHandshake(t, networkEvent(t, 1, 443, time.Now().UTC(), "vpc_flow"))
	event := s.normalizeGCPEvent("project", raw)
	a := liveNetworkUnknownAnalysis{confirmed: map[string][]time.Time{event.NetworkFlowKey: {event.Time.Add(-time.Minute)}}}
	a.observe(raw, &event, true)
	reasons := a.summary(time.Minute)["unknown_reasons"].(map[string]int)
	if reasons["confirmation_expired"] != 1 || reasons["no_confirmation_in_sample"] != 0 {
		t.Fatal("prefetch evidence was discarded from the unknown reason breakdown")
	}
}
