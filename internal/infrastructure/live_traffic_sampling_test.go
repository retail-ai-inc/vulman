//go:build integration

package infrastructure

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Discover endpoint cohorts, then exhaust each fixed 45-minute query in order.
// Never join sparse time slices into a supposedly continuous traffic baseline.
const liveTrafficDiscoveryFilter = ` AND jsonPayload.reporter="SRC" AND jsonPayload.connection.protocol=6 AND NOT ip_in_net(jsonPayload.connection.dest_ip,"10.0.0.0/8") AND NOT ip_in_net(jsonPayload.connection.dest_ip,"172.16.0.0/12") AND NOT ip_in_net(jsonPayload.connection.dest_ip,"192.168.0.0/16")`

type liveTrafficCohort struct {
	source, destination netip.Addr
	port                int
	anchors, records    int
	beacon, volume      int
	beaconAnchors       int
	volumeAnchors       int
}

func trafficCohort(raw Event) (liveTrafficCohort, bool) {
	var payload struct {
		Connection struct {
			Source      string `json:"src_ip"`
			Destination string `json:"dest_ip"`
			Port        int    `json:"dest_port"`
			Protocol    int    `json:"protocol"`
		} `json:"connection"`
		Reporter string `json:"reporter"`
	}
	if json.Unmarshal(raw.JSON, &payload) != nil || payload.Reporter != "SRC" || payload.Connection.Protocol != 6 || payload.Connection.Port < 1 || payload.Connection.Port > 65535 {
		return liveTrafficCohort{}, false
	}
	src, srcErr := netip.ParseAddr(payload.Connection.Source)
	dst, dstErr := netip.ParseAddr(payload.Connection.Destination)
	if srcErr != nil || dstErr != nil || src.Zone() != "" || dst.Zone() != "" || !src.IsGlobalUnicast() || !exposurePublicIP(dst.Unmap()) {
		return liveTrafficCohort{}, false
	}
	return liveTrafficCohort{source: src.Unmap(), destination: dst.Unmap(), port: payload.Connection.Port}, true
}

func (c liveTrafficCohort) filter() string {
	// Values originate from parsed addresses and a bounded integer; raw log text
	// cannot become query syntax. These selectors and identities remain in RAM.
	return ` AND jsonPayload.reporter="SRC" AND jsonPayload.connection.protocol=6 AND jsonPayload.connection.src_ip="` + c.source.String() + `" AND jsonPayload.connection.dest_ip="` + c.destination.String() + `" AND jsonPayload.connection.dest_port=` + strconv.Itoa(c.port)
}

func captureTrafficSamplingShape(counts map[string]int, raw Event, e SecurityEvent, run Run) {
	var payload map[string]json.RawMessage
	_ = json.Unmarshal(raw.JSON, &payload)
	for _, field := range []string{"start_time", "end_time"} {
		var at time.Time
		if len(payload[field]) == 0 {
			counts[field+"_missing"]++
		} else if json.Unmarshal(payload[field], &at) != nil || at.IsZero() {
			counts[field+"_unsupported"]++
		} else {
			counts[field+"_supported"]++
		}
	}
	if len(payload["bytes_sent"]) == 0 {
		counts["byte_metric_missing"]++
		for _, field := range []string{"packets_sent", "rtt_msec", "round_trip_time", "disposition", "drop_reason"} {
			if _, present := payload[field]; present {
				counts["missing_bytes_with_"+field]++
			}
		}
		if _, present := payload["packets_sent"]; !present {
			counts["missing_bytes_and_packets"]++
		}
		if e.Network != nil && e.Network.RoleSource == "tcp_connection" && e.Network.Role == "request" {
			counts["missing_bytes_with_explicit_initiation"]++
		}
		if !validFingerprint(e.NetworkFlowKey) {
			counts["missing_bytes_without_valid_flow_identity"]++
		}
	}
	var start, end time.Time
	if json.Unmarshal(payload["start_time"], &start) == nil && json.Unmarshal(payload["end_time"], &end) == nil && !start.IsZero() && !end.IsZero() {
		if len(payload["bytes_sent"]) == 0 && start.Equal(end) {
			counts["missing_bytes_instantaneous_interval"]++
		}
		if len(payload["bytes_sent"]) == 0 && start.Before(run.From) {
			counts["missing_bytes_measurement_before_assessment"]++
		}
		if end.Sub(start) > 5*time.Second {
			counts["interval_over_five_seconds"]++
		}
		if start.Unix()/300 != raw.Timestamp.Unix()/300 || end.Unix()/300 != raw.Timestamp.Unix()/300 {
			counts["delivery_window_differs"]++
		}
		if start.Unix()/300 != end.Unix()/300 {
			counts["measurement_interval_spans_windows"]++
			switch duration := end.Sub(start); {
			case duration <= time.Minute:
				counts["spanning_duration_up_to_one_minute"]++
			case duration <= 5*time.Minute:
				counts["spanning_duration_up_to_five_minutes"]++
			default:
				counts["spanning_duration_over_five_minutes"]++
			}
			if end.Equal(end.Truncate(5 * time.Minute)) {
				counts["spanning_ends_exactly_at_boundary"]++
			}
			if start.Unix()/600 == end.Unix()/600 {
				counts["spanning_fits_ten_minute_window"]++
			}
		}
		if delay := raw.Timestamp.Sub(end); delay >= 5*time.Minute {
			counts["measurement_delay_at_least_five_minutes"]++
		} else if delay >= time.Minute {
			counts["measurement_delay_one_to_five_minutes"]++
		} else if delay < 0 {
			counts["measurement_ends_after_record_timestamp"]++
		} else {
			counts["measurement_delay_under_one_minute"]++
		}
	}
	if e.Traffic != nil {
		if e.Traffic.ConnectionOnly {
			counts["connection_only_not_a_volume_measurement"]++
		}
		if e.Traffic.VolumeBounded {
			counts["volume_interval_bounded"]++
		}
		if e.Traffic.Beacon {
			counts["beacon_eligible"]++
		}
		if e.Traffic.Volume {
			counts["volume_eligible"]++
		}
		if e.Traffic.VolumeGap {
			counts["volume_gap"]++
		}
	}
}

// Inspect only normalized encrypted state. No endpoint identity is reported.
func trafficSamplingCoverage(t *testing.T, s *Store, id string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	if err := s.db.View(func(tx *bolt.Tx) error {
		p, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		b := p.Bucket([]byte("traffic"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(key, value []byte) error {
			var state trafficState
			if err := s.get(b, string(key), &state); err != nil {
				return err
			}
			counts["groups"]++
			counts["max_adjacent_baselines"] = max(counts["max_adjacent_baselines"], len(state.History))
			if len(state.History) >= effectiveTraffic(nil).Volume.BaselineWindows {
				counts["groups_with_ready_baseline"]++
			}
			counts["max_connection_samples"] = max(counts["max_connection_samples"], len(state.Connections))
			return nil
		})
	}); err != nil {
		t.Fatal("normalized traffic coverage inspection failed")
	}
	return counts
}

func TestLiveGCPTrafficTimeCoverage(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_TRAFFIC") != "1" {
		t.Skip("explicit live traffic opt-in required")
	}
	workspace, cloud := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if workspace == "" || cloud != "emoney-phase2-prod" {
		t.Fatal("explicit workspace and approved project required")
	}
	before, err := liveRBACWorkspaceHash(workspace)
	if err != nil {
		t.Fatal("saved database fingerprint unavailable")
	}
	connection, err := liveWorkspaceConnection(workspace, cloud)
	if err != nil {
		t.Fatal("saved read-only connection unavailable: " + liveErrorCode(err))
	}
	defer clear(connection.CredentialJSON)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("credential initialization failed: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	guard := &liveReadGuard{project: cloud, counts: map[string]int{}}
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("ephemeral encryption key unavailable")
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal("isolated encrypted store unavailable")
	}
	defer func() {
		if s != nil {
			_ = s.Close()
		}
	}()
	windows := effectiveWindowRules(nil)
	windows.AuthenticationFailures.Enabled, windows.AuthorizationDenials.Enabled = false, false
	windows.PolicyDenials.Enabled, windows.PortScan.Enabled = false, false
	p, err := s.Save("", Project{Name: "Read-only traffic coverage", Provider: "gcp", CloudProject: cloud, LookbackDays: 1, Sources: []string{"vpc_flow"}, MaxEvents: 20000, MaxMiB: 48, MaxMinutes: 5, MaxVerifications: 1, WindowRules: &windows, Exposure: &ExposureSettings{}})
	if err != nil {
		t.Fatal("isolated registration failed")
	}
	// Allow ingestion delay and align all six five-minute volume windows.
	to := time.Now().UTC().Add(-15 * time.Minute).Truncate(5 * time.Minute)
	if frozen := os.Getenv("VULMAN_LIVE_GCP_TRAFFIC_TO"); frozen != "" {
		parsed, err := time.Parse(time.RFC3339, frozen)
		if err != nil || parsed.After(to) || parsed.Before(to.Add(-7*24*time.Hour)) || !parsed.Equal(parsed.Truncate(5*time.Minute)) {
			t.Fatal("frozen diagnostic end time must be aligned and within the past week")
		}
		to = parsed.UTC()
	}
	run := Run{Rules: RulesVersion, From: to.Add(-45 * time.Minute), To: to, Traffic: p.Traffic, WindowRules: p.WindowRules}
	reference := os.Getenv("VULMAN_LIVE_GCP_TRAFFIC_REFERENCE")
	if reference != "" && reference != "infra-14" && reference != "infra-15" {
		t.Fatal("only fixed prior traffic policies are supported")
	}
	var referenceProject Project
	if reference != "" {
		referenceProject = p
		referenceProject.ID = ""
		referenceProject.Name = "Read-only reference traffic policy"
		referenceProject, err = s.Save("", referenceProject)
		if err != nil {
			t.Fatal("isolated reference registration failed")
		}
	}
	privacy, discoveryShapes := map[string]bool{}, map[string]int{}
	cohorts := map[liveTrafficCohort]*liveTrafficCohort{}
	var totalBytes int64
	discoveryRecords, discoveryPages := 0, 0
	for _, offset := range []time.Duration{2 * time.Minute, 22 * time.Minute, 42 * time.Minute} {
		probe := run
		probe.From, probe.To = run.From.Add(offset), run.From.Add(offset+time.Minute)
		g.client.Transport = liveCombinedTransport{guard: guard, project: p, run: probe, filter: liveTrafficDiscoveryFilter, impersonate: connection.Impersonate, pageSize: 500, flowFields: true}
		token, anchorSeen := "", map[liveTrafficCohort]bool{}
		beaconSeen, volumeSeen := map[liveTrafficCohort]bool{}, map[liveTrafficCohort]bool{}
		for pageIndex := 0; pageIndex < 2; pageIndex++ {
			page, err := g.Read(ctx, p, probe, token, 500, (12<<20)-totalBytes)
			totalBytes += page.Bytes
			if err != nil {
				t.Fatal("bounded cohort discovery failed: " + liveErrorCode(err))
			}
			discoveryPages++
			for _, raw := range page.Entries {
				if networkLogKind(raw.LogName) != "vpc_flow" || raw.Timestamp.Before(probe.From) || !raw.Timestamp.Before(probe.To) || !strings.HasPrefix(raw.LogName, "projects/"+cloud+"/logs/") {
					t.Fatal("discovery record escaped fixed scope")
				}
				discoveryRecords++
				captureCombinedLivePrivacy(privacy, raw)
				selectionRun := run
				if reference != "" {
					// Keep discovery/ranking identical to the earlier frozen run.
					selectionRun.Rules = reference
				}
				event := s.normalizeGCPEventForRun(p.ID, selectionRun, raw)
				captureTrafficSamplingShape(discoveryShapes, raw, event, selectionRun)
				if c, ok := trafficCohort(raw); ok && event.Traffic != nil {
					if cohorts[c] == nil {
						copy := c
						cohorts[c] = &copy
					}
					cohorts[c].records++
					if event.Traffic.Beacon {
						cohorts[c].beacon++
						if !beaconSeen[c] {
							cohorts[c].beaconAnchors++
							beaconSeen[c] = true
						}
					}
					if event.Traffic.Volume {
						cohorts[c].volume++
						if !volumeSeen[c] {
							cohorts[c].volumeAnchors++
							volumeSeen[c] = true
						}
					}
					if !anchorSeen[c] {
						cohorts[c].anchors++
						anchorSeen[c] = true
					}
				}
			}
			if page.Next == "" {
				break
			}
			if page.Next == token {
				t.Fatal("discovery pagination did not advance")
			}
			token = page.Next
		}
		printLiveJSON(t, "LIVE_TRAFFIC_DISCOVERY_PROGRESS", map[string]any{"records": discoveryRecords, "pages": discoveryPages, "bytes": totalBytes})
	}
	candidates := make([]liveTrafficCohort, 0, len(cohorts))
	for _, c := range cohorts {
		candidates = append(candidates, *c)
	}
	selected := selectTrafficCohorts(candidates)
	printLiveJSON(t, "LIVE_TRAFFIC_DISCOVERY", map[string]any{"records": discoveryRecords, "pages": discoveryPages, "bytes": totalBytes, "candidates": len(cohorts), "selected": len(selected), "shapes": discoveryShapes, "from": run.From, "to": run.To})
	var results []map[string]any
	for index, cohort := range selected {
		_, cursor, err := s.begin(p.ID, false)
		if err != nil {
			t.Fatal("isolated checkpoint unavailable")
		}
		cursor.From, cursor.To = run.From, run.To
		if err := s.commit(p.ID, &cursor, Page{Next: "initializing"}, nil); err != nil {
			t.Fatal("fixed cohort checkpoint failed")
		}
		g.client.Transport = liveCombinedTransport{guard: guard, project: p, run: cursor.Run, filter: cohort.filter(), impersonate: connection.Impersonate, pageSize: 100, flowFields: true}
		cursor.PageToken = ""
		var referenceCursor checkpoint
		if reference != "" {
			_, referenceCursor, err = s.begin(referenceProject.ID, false)
			if err != nil {
				t.Fatal("isolated reference checkpoint unavailable")
			}
			referenceCursor.Rules, referenceCursor.From, referenceCursor.To = reference, cursor.From, cursor.To
			if err := s.update(func(root *bolt.Bucket) error {
				bucket, record, err := s.project(root, referenceProject.ID)
				if err != nil {
					return err
				}
				record.Checkpoint = &referenceCursor
				return s.put(bucket, s.fingerprint("project", referenceProject.ID), record)
			}); err != nil {
				t.Fatal("fixed reference policy checkpoint failed")
			}
		}
		pages, shapes, coverage := 0, map[string]int{}, map[string]int{}
		referencePeak := 0
		seenTokens := map[string]bool{}
		var first, last time.Time
		verified := false
		cohortCtx, stop := context.WithTimeout(ctx, 5*time.Minute)
		for {
			page, readErr := g.Read(cohortCtx, p, cursor.Run, cursor.PageToken, 100, (int64(p.MaxMiB)<<20)-cursor.Bytes)
			totalBytes += page.Bytes
			if readErr != nil {
				cursor.Status, cursor.Reason = "partial", "sample_limit"
				if !errors.Is(readErr, errByteLimit) && cohortCtx.Err() == nil {
					t.Error("bounded cohort read failed: " + liveErrorCode(readErr))
				}
				break
			}
			pages++
			for _, raw := range page.Entries {
				c, ok := trafficCohort(raw)
				if !ok || c.source != cohort.source || c.destination != cohort.destination || c.port != cohort.port || networkLogKind(raw.LogName) != "vpc_flow" || raw.Timestamp.Before(cursor.From) || !raw.Timestamp.Before(cursor.To) || !strings.HasPrefix(raw.LogName, "projects/"+cloud+"/logs/") || !last.IsZero() && raw.Timestamp.Before(last) {
					t.Fatal("cohort record escaped fixed ordered scope")
				}
				if first.IsZero() {
					first = raw.Timestamp
				}
				last = raw.Timestamp
				captureCombinedLivePrivacy(privacy, raw)
			}
			batch := analyzedSecurity(s, p, cursor.Run, page.Entries...)
			if reference != "" {
				if err := s.commit(referenceProject.ID, &referenceCursor, page, analyzedSecurity(s, referenceProject, referenceCursor.Run, page.Entries...)); err != nil {
					t.Fatal("isolated reference page failed")
				}
				referencePeak = max(referencePeak, trafficSamplingCoverage(t, s, referenceProject.ID)["max_connection_samples"])
			}
			for i, event := range batch {
				captureTrafficSamplingShape(shapes, page.Entries[i], *event.Security, cursor.Run)
			}
			if !verified && len(batch) > 0 {
				before, records := cursor, encryptedProjectRecords(t, s, p.ID)
				bad := SecurityEvent{Schema: eventSchemaVersion + 1, Provider: "gcp", Time: cursor.From, ResourceKey: s.fingerprint("invalid-live-cohort")}
				rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("invalid-live-cohort-page"), Security: &bad})
				if s.commit(p.ID, &cursor, page, rejected) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
					t.Fatal("rejected cohort page partially committed")
				}
			}
			if err := s.commit(p.ID, &cursor, page, batch); err != nil {
				t.Fatal("atomic cohort page failed: " + liveErrorCode(err))
			}
			if !verified && len(batch) > 0 {
				before, coverageBefore := cursor, trafficSamplingCoverage(t, s, p.ID)
				if err := s.Close(); err != nil {
					t.Fatal("isolated close failed")
				}
				s = nil
				s, err = Open(dir, aead, key)
				if err != nil {
					t.Fatal("encrypted reopen failed")
				}
				state, err := s.Snapshot("", p.ID)
				if err != nil || state.Projects[0].Run.Status != "interrupted" {
					t.Fatal("cohort interruption recovery failed")
				}
				_, cursor, err = s.begin(p.ID, true)
				if err != nil || !reflect.DeepEqual(before, cursor) {
					t.Fatal("cohort recovery checkpoint changed")
				}
				if reference != "" {
					beforeReference := referenceCursor
					_, referenceCursor, err = s.begin(referenceProject.ID, true)
					if err != nil || !reflect.DeepEqual(beforeReference, referenceCursor) {
						t.Fatal("reference recovery checkpoint changed")
					}
				}
				if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.Processed != before.Processed || cursor.TrafficChecked != before.TrafficChecked || cursor.Findings != before.Findings || cursor.BeaconEvaluated != before.BeaconEvaluated || cursor.BeaconComparisons != before.BeaconComparisons || cursor.BeaconPending != before.BeaconPending || cursor.BeaconExcluded != before.BeaconExcluded || !reflect.DeepEqual(coverageBefore, trafficSamplingCoverage(t, s, p.ID)) {
					t.Fatal("cohort replay double counted live input")
				}
				verified = true
			}
			for name, value := range trafficSamplingCoverage(t, s, p.ID) {
				coverage[name] = max(coverage[name], value)
			}
			if page.Next == "" {
				cursor.Status = "complete"
				break
			}
			if seenTokens[page.Next] {
				t.Fatal("cohort pagination did not advance")
			}
			seenTokens[page.Next] = true
			if cursor.Processed >= p.MaxEvents || cursor.Bytes >= int64(p.MaxMiB)<<20 || pages >= 220 || cohortCtx.Err() != nil {
				cursor.Status, cursor.Reason = "partial", "sample_limit"
				break
			}
			if pages%5 == 0 {
				printLiveJSON(t, "LIVE_TRAFFIC_PROGRESS", map[string]any{"cohort": index + 1, "records": cursor.Processed, "bytes": cursor.Bytes, "pages": pages, "first": first, "last": last, "shapes": shapes, "coverage": coverage})
			}
		}
		stop()
		if err := s.finish(p.ID, cursor); err != nil {
			t.Fatal("cohort final checkpoint failed")
		}
		if reference != "" {
			referenceCursor.Status, referenceCursor.Reason = cursor.Status, cursor.Reason
			if err := s.finish(referenceProject.ID, referenceCursor); err != nil {
				t.Fatal("reference final checkpoint failed")
			}
		}
		inspectCombinedLivePrivacy(t, s, privacy)
		state, err := s.Snapshot("", p.ID)
		if err != nil {
			t.Fatal("cohort results unavailable")
		}
		findings := map[string]int{}
		for _, f := range state.Findings {
			if f.ObservedRun == cursor.ID {
				findings[f.Rule]++
			}
		}
		result := map[string]any{"cohort": index + 1, "discovery_anchors": cohort.anchors, "from": cursor.From, "to": cursor.To, "first_record": first, "last_record": last, "status": cursor.Status, "reason": cursor.Reason, "records": cursor.Processed, "pages": pages, "bytes": cursor.Bytes, "shapes": shapes, "coverage": coverage, "findings_by_rule": findings, "warmup_windows": cursor.TrafficWarmup, "state_limited": cursor.TrafficLimited, "late_records": cursor.TrafficLate, "volume_unassessed": cursor.VolumeUnassessed, "beacon_unassessed": cursor.BeaconUnassessed, "atomic_rollback_verified": verified, "encrypted_reopen_verified": verified, "page_replay_verified": verified, "privacy_probes": len(privacy)}
		span := time.Duration(0)
		if !first.IsZero() && !last.IsZero() {
			span = last.Sub(first)
		}
		settings := effectiveTraffic(cursor.Traffic)
		required := max(settings.Beacon.WindowSeconds, (settings.Volume.BaselineWindows+1)*settings.Volume.WindowSeconds)
		if measurementTrafficRun(cursor.Rules) {
			required += int(trafficVolumeHorizon(cursor.Run, settings.Volume) / time.Second)
		}
		result["completed_volume_windows"] = cursor.TrafficVolumeWindows
		result["volume_comparisons"] = cursor.TrafficVolumeComparisons
		result["delayed_measurements_accepted"] = cursor.TrafficDelayed
		result["bounded_intervals_accepted"] = cursor.TrafficBounded
		result["connection_only_records"] = cursor.TrafficConnectionOnly
		result["beacon_measurements_evaluated"] = cursor.BeaconEvaluated
		result["beacon_window_comparisons"] = cursor.BeaconComparisons
		result["beacon_peak_window_connections"] = cursor.BeaconPeak
		result["beacon_delayed_queued"] = cursor.BeaconDelayed
		result["beacon_pending"] = cursor.BeaconPending
		result["beacon_excluded"] = cursor.BeaconExcluded
		if reference != "" {
			result["reference_policy"] = map[string]any{"rules": reference, "records": referenceCursor.Processed, "completed_volume_windows": referenceCursor.TrafficVolumeWindows, "volume_comparisons": referenceCursor.TrafficVolumeComparisons, "volume_unassessed": referenceCursor.VolumeUnassessed, "beacon_peak_retained_connections": referencePeak}
		}
		result["observed_span_seconds"] = span.Seconds()
		result["required_span_seconds"] = required
		result["time_coverage_sufficient"] = cursor.Status == "complete" && span >= time.Duration(required)*time.Second
		result["baseline_observed_ready"] = coverage["groups_with_ready_baseline"] > 0 || cursor.TrafficVolumeComparisons > 0
		result["beacon_minimum_samples_observed"] = max(coverage["max_connection_samples"], cursor.BeaconPeak) >= settings.Beacon.Connections
		results = append(results, result)
		printLiveJSON(t, "LIVE_TRAFFIC_COHORT", result)
	}
	after, err := liveRBACWorkspaceHash(workspace)
	if err != nil || before != after {
		t.Fatal("saved connection database changed")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != Filename {
		t.Fatal("unexpected local data file")
	}
	printLiveJSON(t, "LIVE_TRAFFIC_RESULT", map[string]any{"project": cloud, "from": run.From, "to": run.To, "cohorts": results, "discovery_records": discoveryRecords, "discovery_shapes": discoveryShapes, "downloaded_bytes": totalBytes, "requests": guard.snapshot(), "saved_database_unchanged": true, "cloud_writes": false, "raw_logs_stored": false, "synthetic_events_in_live_counts": false})
}

func selectTrafficCohorts(candidates []liveTrafficCohort) []liveTrafficCohort {
	var selected []liveTrafficCohort
	// Prefer evidence usable by each detector, not just a quiet long-lived flow.
	// Selection is diagnostic and biased; it is not a project-wide prevalence estimate.
	for _, beacon := range []bool{true, false} {
		ranked := slices.Clone(candidates)
		slices.SortFunc(ranked, func(a, b liveTrafficCohort) int {
			// Temporal recurrence comes first: one recent eligible record cannot
			// stand in for a recurring cohort spanning a baseline and comparison.
			if a.anchors != b.anchors {
				return b.anchors - a.anchors
			}
			aa, ba, ac, bc := a.volumeAnchors, b.volumeAnchors, a.volume, b.volume
			if beacon {
				aa, ba, ac, bc = a.beaconAnchors, b.beaconAnchors, a.beacon, b.beacon
			}
			if aa != ba {
				return ba - aa
			}
			// Prefer a high usable fraction before count, keeping partial/invalid
			// intervals in the eventual full query so gaps cannot be hidden.
			if ratio := ac*b.records - bc*a.records; ratio != 0 {
				return -ratio
			}
			if ac != bc {
				return bc - ac
			}
			return strings.Compare(a.filter(), b.filter())
		})
		for _, c := range ranked {
			if c.anchors < 2 && (beacon && c.beacon == 0 || !beacon && c.volume == 0) {
				continue
			}
			if slices.ContainsFunc(selected, func(other liveTrafficCohort) bool {
				return c.source == other.source && c.destination == other.destination && c.port == other.port
			}) {
				continue
			}
			selected = append(selected, c)
			break
		}
	}
	return selected
}

func TestTrafficCohortFilterAndProjection(t *testing.T) {
	c := liveTrafficCohort{source: netip.MustParseAddr("10.0.0.4"), destination: netip.MustParseAddr("8.8.8.8"), port: 443}
	if strings.Contains(c.filter(), "src_port") || !strings.Contains(c.filter(), `dest_port=443`) {
		t.Fatal("cohort filter changed destination grouping")
	}
	p := testProject()
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-45 * time.Minute), To: time.Now().UTC()}
	for _, order := range []string{"timestamp asc", "timestamp desc"} {
		body, err := json.Marshal(map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(p, run), "orderBy": "timestamp asc", "pageSize": 500})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPost, loggingEndpoint, strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		guard := liveCombinedTransport{guard: &liveReadGuard{counts: map[string]int{}}, project: p, run: run, filter: c.filter(), pageSize: 500, order: order, flowFields: true, base: transportFunc(func(r *http.Request) (*http.Response, error) {
			var actual struct{ Filter, OrderBy string }
			if json.NewDecoder(r.Body).Decode(&actual) != nil || actual.Filter != logFilter(p, run)+c.filter() || actual.OrderBy != order || r.URL.RawQuery != (url.Values{"fields": {liveHandshakeFields}}).Encode() {
				t.Fatal("fixed cohort scope, ordering or projection changed")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
		})}
		response, err := guard.RoundTrip(request)
		if err != nil {
			t.Fatal("fixed cohort read rejected")
		}
		_ = response.Body.Close()
	}
}

func TestTrafficCohortRejectsUnsafeIdentities(t *testing.T) {
	for _, change := range []string{"valid", "injected_source", "injected_destination", "private_destination", "invalid_port", "ingress", "unsupported_protocol"} {
		connection := map[string]any{"src_ip": "10.0.0.4", "dest_ip": "8.8.8.8", "dest_port": 443, "protocol": 6}
		reporter := "SRC"
		switch change {
		case "injected_source":
			connection["src_ip"] = `10.0.0.4" OR timestamp>=0`
		case "injected_destination":
			connection["dest_ip"] = `8.8.8.8" OR timestamp>=0`
		case "private_destination":
			connection["dest_ip"] = "10.0.0.5"
		case "invalid_port":
			connection["dest_port"] = 65536
		case "ingress":
			reporter = "DEST"
		case "unsupported_protocol":
			connection["protocol"] = 1
		}
		payload, err := json.Marshal(map[string]any{"connection": connection, "reporter": reporter})
		if err != nil {
			t.Fatal(err)
		}
		_, valid := trafficCohort(Event{JSON: payload})
		if valid != (change == "valid") {
			t.Fatal("cohort accepted unsafe or unsupported identity")
		}
	}
}

func TestTrafficSamplingPrefersUsableContinuousCohorts(t *testing.T) {
	base := liveTrafficCohort{source: netip.MustParseAddr("10.0.0.4"), destination: netip.MustParseAddr("8.8.8.8"), port: 443, anchors: 3, records: 10}
	quiet := base
	quiet.port, quiet.records = 80, 3
	beacon := base
	beacon.beacon, beacon.beaconAnchors = 6, 3
	volume := base
	volume.port, volume.volume, volume.volumeAnchors = 8443, 10, 3
	bursty := base
	bursty.port, bursty.records, bursty.volume, bursty.volumeAnchors = 9443, 1000, 500, 1
	selected := selectTrafficCohorts([]liveTrafficCohort{quiet, bursty, volume, beacon})
	if len(selected) != 2 || selected[0].port != beacon.port || selected[1].port != volume.port {
		t.Fatal("sampling favored sparse or unusable traffic over continuous detector evidence")
	}
}
