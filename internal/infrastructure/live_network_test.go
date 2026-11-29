//go:build integration

package infrastructure

import (
	"bytes"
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

// Reads existing network telemetry only. The production workspace supplies its
// connection through a read-only transaction; all analysis uses a disposable
// encrypted database with a fresh in-memory key. Raw records never reach disk.
func TestLiveGCPNetworkPortScan(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_NETWORK") != "1" {
		t.Skip("explicit live network-test opt-in required")
	}
	days := 1
	if value := os.Getenv("VULMAN_LIVE_GCP_DAYS"); value != "" {
		var err error
		days, err = strconv.Atoi(value)
		if err != nil {
			t.Fatal("invalid live lookback")
		}
	}
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures.Enabled, settings.AuthorizationDenials.Enabled, settings.PolicyDenials.Enabled = false, false, false
	p := Project{Name: "Read-only live network test", Provider: "gcp", CloudProject: os.Getenv("VULMAN_LIVE_GCP_PROJECT"), LookbackDays: days, Sources: []string{"vpc_flow", "firewall"}, MaxEvents: 1000, MaxMiB: 16, MaxMinutes: 3, MaxVerifications: 20, WindowRules: &settings}
	if source := os.Getenv("VULMAN_LIVE_GCP_NETWORK_SOURCE"); source != "" {
		if !slices.Contains([]string{"vpc_flow", "firewall"}, source) {
			t.Fatal("unsupported network diagnostic source")
		}
		p.Sources = []string{source}
	}
	initiationOnly := os.Getenv("VULMAN_LIVE_GCP_NETWORK_INITIATION_ONLY") == "1"
	if value := os.Getenv("VULMAN_LIVE_GCP_NETWORK_INITIATION_ONLY"); value != "" && value != "1" || initiationOnly && !slices.Equal(p.Sources, []string{"vpc_flow"}) {
		t.Fatal("initiation-only diagnostics require an explicit VPC flow source")
	}
	earlierHandshakes := os.Getenv("VULMAN_LIVE_GCP_NETWORK_EARLIER_HANDSHAKES") == "1"
	if value := os.Getenv("VULMAN_LIVE_GCP_NETWORK_EARLIER_HANDSHAKES"); value != "" && value != "1" || earlierHandshakes && (initiationOnly || !slices.Equal(p.Sources, []string{"vpc_flow"}) || os.Getenv("VULMAN_LIVE_GCP_NETWORK_TRIAGE") != "") {
		t.Fatal("earlier-handshake diagnostics require a dedicated mixed VPC flow sample")
	}
	prefetch := os.Getenv("VULMAN_LIVE_GCP_NETWORK_PREFETCH") == "1"
	if value := os.Getenv("VULMAN_LIVE_GCP_NETWORK_PREFETCH"); value != "" && value != "1" || prefetch && (earlierHandshakes || initiationOnly || os.Getenv("VULMAN_LIVE_GCP_NETWORK_TRIAGE") != "" || !slices.Equal(p.Sources, []string{"vpc_flow"})) {
		t.Fatal("production prefetch regression requires a dedicated mixed VPC flow sample")
	}
	if configured := os.Getenv("VULMAN_LIVE_GCP_NETWORK_MAX_EVENTS"); configured != "" {
		limit, err := strconv.Atoi(configured)
		if err != nil || limit > 1000 {
			t.Fatal("invalid network diagnostic sample limit")
		}
		p.MaxEvents = limit
	}
	if Validate(&p) != nil {
		t.Fatal("explicit valid GCP project and lookback required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(p.MaxMinutes)*time.Minute)
	defer cancel()
	var reader Reader
	var err error
	workspace := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE")
	impersonate := ""
	if workspace != "" {
		connection, loadErr := liveWorkspaceConnection(workspace, p.CloudProject)
		if loadErr != nil {
			t.Fatal("saved read-only connection could not be loaded: " + liveErrorCode(loadErr))
		}
		impersonate = connection.Impersonate
		reader, err = NewProjectGCPReader(ctx, connection)
	} else {
		reader, err = newLiveGCPReader(ctx, p)
	}
	if err != nil {
		t.Fatal("credential initialization: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("isolated encryption key could not be initialized")
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal("isolated encrypted database could not open")
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal("isolated project could not be registered")
	}
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal("isolated assessment could not start")
	}
	if configured := os.Getenv("VULMAN_LIVE_GCP_NETWORK_RECENT_MINUTES"); configured != "" {
		minutes, err := strconv.Atoi(configured)
		if err != nil || minutes < 1 || minutes > 60 {
			t.Fatal("invalid recent network diagnostic window")
		}
		// Freeze the narrower diagnostic interval in the disposable encrypted
		// checkpoint before any read, so restart and replay use the same window.
		cursor.From = cursor.To.Add(-time.Duration(minutes) * time.Minute)
		if err := s.commit(p.ID, &cursor, Page{}, nil); err != nil {
			t.Fatal("isolated diagnostic interval could not commit")
		}
	}
	if from, to := os.Getenv("VULMAN_LIVE_GCP_NETWORK_FROM"), os.Getenv("VULMAN_LIVE_GCP_NETWORK_TO"); from != "" || to != "" {
		start, startErr := time.Parse(time.RFC3339Nano, from)
		end, endErr := time.Parse(time.RFC3339Nano, to)
		if startErr != nil || endErr != nil || !start.Before(end) || end.Sub(start) > 24*time.Hour || end.After(time.Now().UTC()) {
			t.Fatal("invalid fixed network diagnostic interval")
		}
		cursor.From, cursor.To = start.UTC(), end.UTC()
		if err := s.commit(p.ID, &cursor, Page{}, nil); err != nil {
			t.Fatal("fixed diagnostic interval could not commit")
		}
	}
	guard := &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}
	g.client.Transport = liveNetworkTransport{guard: guard, project: p, run: cursor.Run, impersonate: impersonate, initiationOnly: initiationOnly, allowTCPPrefetch: prefetch}
	t.Cleanup(func() { printLiveJSON(t, "LIVE_NETWORK_REQUESTS", guard.snapshot()) })
	counts := map[string]int{"vpc_flow": 0, "firewall": 0}
	parsed := map[string]int{"vpc_flow": 0, "firewall": 0}
	privacy := map[string]bool{}
	shapes := map[string]int{}
	tcpMetadata := map[string]int{}
	unknownAnalysis := liveNetworkUnknownAnalysis{}
	triage := newLiveNetworkTriage()
	if os.Getenv("VULMAN_LIVE_GCP_NETWORK_TRIAGE") == "1" {
		triage.loadInventory(t, ctx, g, s, p, guard, impersonate)
		g.client.Transport = liveNetworkTransport{guard: guard, project: p, run: cursor.Run, impersonate: impersonate, initiationOnly: initiationOnly}
	}
	reference := livePortReference{rules: cursor.Rules, groups: map[string]map[string]time.Time{}, peaks: map[string]int{"vpc_flow": 0, "firewall": 0}, seen: map[string]bool{}}
	if prefetch {
		observer := &liveTCPPrefetchReader{gcpReader: g, store: s, id: p.ID}
		if err := (&Engine{store: s}).prefetchTCP(ctx, p, &cursor, observer); err != nil || cursor.TCPPrefetch.Status != "complete" {
			t.Fatal("bounded production handshake prefetch could not complete")
		}
		reference.connections = map[string]time.Time{}
		unknownAnalysis.confirmed = map[string][]time.Time{}
		for _, proof := range observer.proofs {
			unknownAnalysis.confirmed[proof.Forward] = append(unknownAnalysis.confirmed[proof.Forward], proof.At)
			if proof.At.After(reference.connections[proof.Forward]) {
				reference.connections[proof.Forward] = proof.At
			}
		}
		state, err := s.Snapshot("", p.ID)
		if err != nil || cursor.Processed != 0 || cursor.NetworkParsed != 0 || len(state.Findings) != 0 {
			t.Fatal("prefetch published an analyzed event or finding")
		}
		printLiveJSON(t, "LIVE_TCP_PREFETCH", cursor.TCPPrefetch)
	}
	pages := 0
	recovered, replayed, rolledBack := false, false, false
	var downloaded int64
	type referenceInput struct {
		event analyzedEvent
		raw   Event
	}
	var referenceGroup []referenceInput
	observeReference := func(event analyzedEvent, raw Event) {
		beforeUnknown := reference.unknown
		reference.observe(s, p, event, raw)
		unknownAnalysis.observe(raw, event.Security, reference.unknown > beforeUnknown)
		if os.Getenv("VULMAN_LIVE_GCP_NETWORK_TRIAGE") == "1" {
			triage.observe(s, p, raw, event, &reference)
		}
	}
	flushReference := func() {
		if len(referenceGroup) == 0 {
			return
		}
		batch := make([]analyzedEvent, len(referenceGroup))
		for n, input := range referenceGroup {
			batch[n] = input.event
		}
		reference.preparePage(batch)
		for _, input := range referenceGroup {
			observeReference(input.event, input.raw)
		}
		referenceGroup = nil
	}
	for {
		page, readErr := g.Read(ctx, p, cursor.Run, cursor.PageToken, 50, (int64(p.MaxMiB)<<20)-cursor.Bytes)
		downloaded += page.Bytes
		if readErr != nil {
			if pages > 0 && (errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(readErr, errByteLimit)) {
				cursor.Status, cursor.Reason = "partial", "sample_limit"
				break
			}
			t.Fatal("bounded network-log read failed: " + liveErrorCode(readErr))
		}
		pages++
		batch := analyzedSecurity(s, p, cursor.Run, page.Entries...)
		if cursor.Rules != RulesVersion {
			reference.preparePage(batch)
		}
		for index, event := range page.Entries {
			kind := networkLogKind(event.LogName)
			if kind == "" || event.Timestamp.Before(cursor.From) || !event.Timestamp.Before(cursor.To) {
				t.Fatal("Cloud Logging returned an event outside the fixed network scope")
			}
			counts[kind]++
			if batch[index].Security.NetworkChecked {
				parsed[kind]++
			} else {
				captureLiveNetworkShape(shapes, event)
			}
			captureLiveTCPMetadata(tcpMetadata, event)
			captureLiveNetworkPrivacy(privacy, event)
			if cursor.Rules == RulesVersion {
				if len(referenceGroup) > 0 && !referenceGroup[0].raw.Timestamp.Equal(event.Timestamp) {
					flushReference()
				}
				if len(referenceGroup) >= maxPendingNetworkEvents {
					t.Fatal("live diagnostic exceeded its bounded timestamp group")
				}
				referenceGroup = append(referenceGroup, referenceInput{event: batch[index], raw: event})
			} else {
				observeReference(batch[index], event)
			}
		}
		if !rolledBack && len(batch) > 0 {
			before := cursor
			windows := liveWindowState(t, s, p.ID)
			connections := liveNetworkConnectionState(t, s, p.ID)
			pending := livePendingNetworkState(t, s, p.ID)
			invalid := *batch[0].Security
			invalid.Schema++
			rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("network-live-rollback", p.ID), Security: &invalid})
			if s.commit(p.ID, &cursor, page, rejected) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(windows, liveWindowState(t, s, p.ID)) || !reflect.DeepEqual(connections, liveNetworkConnectionState(t, s, p.ID)) || !reflect.DeepEqual(pending, livePendingNetworkState(t, s, p.ID)) {
				t.Fatal("rejected network page changed durable state")
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Projects[0].Run.Processed != 0 || len(state.Findings) != 0 {
				t.Fatal("rejected network page partially published findings")
			}
			rolledBack = true
		}
		if err := s.commit(p.ID, &cursor, page, batch); err != nil {
			t.Fatal("atomic network page commit failed: " + liveErrorCode(err))
		}
		if !recovered && len(batch) > 0 {
			liveInspectPrivacy(t, s, privacy)
			before := cursor
			windows := liveWindowState(t, s, p.ID)
			connections := liveNetworkConnectionState(t, s, p.ID)
			pending := livePendingNetworkState(t, s, p.ID)
			findings, err := s.Snapshot("", p.ID)
			if err != nil {
				t.Fatal("committed network findings could not be inspected")
			}
			if err := s.Close(); err != nil {
				t.Fatal("isolated database could not close")
			}
			s = nil
			s, err = Open(dir, aead, key)
			if err != nil {
				t.Fatal("encrypted network checkpoints could not recover")
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Projects[0].Run.Status != "interrupted" || !reflect.DeepEqual(findings.Findings, state.Findings) || !reflect.DeepEqual(windows, liveWindowState(t, s, p.ID)) || !reflect.DeepEqual(connections, liveNetworkConnectionState(t, s, p.ID)) || !reflect.DeepEqual(pending, livePendingNetworkState(t, s, p.ID)) {
				t.Fatal("network evidence or windows changed after reopen")
			}
			_, cursor, err = s.begin(p.ID, true)
			if err != nil || !reflect.DeepEqual(before, cursor) {
				t.Fatal("network resume lost its committed page cursor")
			}
			recovered = true
			if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.Processed != before.Processed || cursor.NetworkParsed != before.NetworkParsed || cursor.NetworkDirectionRecovered != before.NetworkDirectionRecovered || cursor.NetworkRequests != before.NetworkRequests || cursor.NetworkReplies != before.NetworkReplies || cursor.NetworkUnknown != before.NetworkUnknown || cursor.NetworkPending != before.NetworkPending || !reflect.DeepEqual(windows, liveWindowState(t, s, p.ID)) || !reflect.DeepEqual(connections, liveNetworkConnectionState(t, s, p.ID)) || !reflect.DeepEqual(pending, livePendingNetworkState(t, s, p.ID)) {
				t.Fatal("committed network page replay inflated detector state")
			}
			replayed = true
		}
		printLiveJSON(t, "LIVE_NETWORK_PROGRESS", map[string]any{"pages": pages, "events": cursor.Processed, "network_parsed": cursor.NetworkParsed, "network_skipped": cursor.NetworkSkipped, "has_more_pages": page.Next != ""})
		if page.Next == "" {
			cursor.Status = "complete"
			break
		}
		if cursor.Processed >= p.MaxEvents || cursor.Bytes >= int64(p.MaxMiB)<<20 || pages >= 100 {
			cursor.Status, cursor.Reason = "partial", "sample_limit"
			break
		}
	}
	flushReference()
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal("final network result could not commit")
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal("network results could not be inspected")
	}
	cursor.Run = *state.Projects[0].Run
	if cursor.ThresholdEvaluated != reference.evaluated || cursor.ThresholdSkipped != reference.skipped || cursor.NetworkRequests != reference.requests || cursor.NetworkReplies != reference.replies || cursor.NetworkUnknown != reference.unknown || cursor.NetworkPending != 0 || cursor.NetworkGroupingSkipped != 0 {
		t.Fatal("live threshold coverage differs from the independent reference")
	}
	findings := map[string]int{"vpc_flow": 0, "firewall": 0}
	for _, finding := range state.Findings {
		if finding.Rule != "port_scan" || finding.Network == nil || !finding.Network.valid() || finding.Threshold == nil || finding.Threshold.Metric != "distinct_destination_ports" || finding.Threshold.Count < settings.PortScan.Threshold || finding.Score != 70 || finding.Priority == nil || !slices.Equal(finding.Priority.Components, []PriorityComponent{{Code: "rule_base", Points: 70}}) || !reference.triggered[finding.ID] {
			t.Fatal("unexpected live finding or incorrect network priority evidence")
		}
		findings[finding.Network.Source]++
	}
	if len(state.Findings) != len(reference.triggered) {
		t.Fatal("live port-scan detections differ from the independent reference")
	}
	liveInspectPrivacy(t, s, privacy)
	if cursor.Status == "complete" && (len(liveWindowState(t, s, p.ID)) != 0 || len(liveNetworkConnectionState(t, s, p.ID)) != 0) {
		t.Fatal("completed network sample retained temporary windows")
	}
	printLiveJSON(t, "LIVE_NETWORK_RESULT", map[string]any{
		"project": p.CloudProject, "lookback_days": days, "rules": cursor.Rules, "status": cursor.Status, "reason": cursor.Reason,
		"unknown_analysis":                   unknownAnalysis.summary(time.Duration(max(60, settings.PortScan.WindowSeconds)) * time.Second),
		"unknown_analysis_includes_prefetch": prefetch,
		"tcp_prefetch":                       cursor.TCPPrefetch,
		"requested_sources":                  p.Sources, "skipped_record_shapes": shapes, "tcp_initiation_metadata": tcpMetadata, "initiation_only": initiationOnly,
		"sample_from": cursor.From, "sample_to": cursor.To,
		"events": cursor.Processed, "pages": pages, "downloaded_bytes": downloaded, "events_by_source": counts, "parsed_by_source": parsed,
		"network_skipped": cursor.NetworkSkipped, "threshold_evaluated": cursor.ThresholdEvaluated, "threshold_skipped": cursor.ThresholdSkipped,
		"network_direction_recovered": cursor.NetworkDirectionRecovered,
		"request_records":             cursor.NetworkRequests, "replies_excluded": cursor.NetworkReplies, "initiator_unknown_excluded": cursor.NetworkUnknown,
		"unknown_unresolved": cursor.NetworkUnresolved, "unknown_conflicting": cursor.NetworkConflicting,
		"network_pending": cursor.NetworkPending, "network_grouping_skipped": cursor.NetworkGroupingSkipped,
		"peak_distinct_ports_per_group": reference.peaks, "findings_by_source": findings, "threshold": settings.PortScan.Threshold, "window_seconds": settings.PortScan.WindowSeconds,
		"positive_threshold_observed": len(state.Findings) > 0, "independent_reference_matches": true, "checkpoint_reopen_verified": recovered, "committed_page_replay_verified": replayed, "atomic_rollback_verified": rolledBack,
		"encrypted_records_inspected": true, "raw_logs_stored": false, "cloud_writes": false, "active_probes_sent": false, "production_workspace_modified": false,
	})
	if os.Getenv("VULMAN_LIVE_GCP_NETWORK_TRIAGE") == "1" {
		triage.readFirewallRequests(t, ctx, g, s, p, cursor.Run, guard, impersonate, state.Findings)
		printLiveJSON(t, "LIVE_NETWORK_TRIAGE", triage.summaries(state.Findings))
	}
	if earlierHandshakes {
		liveEarlierHandshakes(t, ctx, s, g, p, cursor.Run, guard, impersonate, &unknownAnalysis)
		liveInspectPrivacy(t, s, privacy)
	}
}

func livePendingNetworkState(t *testing.T, s *Store, id string) map[string][]byte {
	t.Helper()
	result := map[string][]byte{}
	for key, value := range encryptedProjectRecords(t, s, id) {
		if strings.HasPrefix(key, "network-pending/") {
			result[key] = value
		}
	}
	return result
}

// Record public classifications only, never arbitrary values from log payloads.
func captureLiveTCPMetadata(counts map[string]int, event Event) {
	if networkLogKind(event.LogName) != "vpc_flow" {
		return
	}
	var payload struct {
		Reporter   string          `json:"reporter"`
		Direction  json.RawMessage `json:"connection_direction"`
		Connection struct {
			Protocol int `json:"protocol"`
		} `json:"connection"`
	}
	if json.Unmarshal(event.JSON, &payload) != nil {
		counts["malformed_payload"]++
		return
	}
	if payload.Connection.Protocol != 6 {
		counts["non_tcp"]++
		return
	}
	counts["tcp_records"]++
	var direction string
	err := json.Unmarshal(payload.Direction, &direction)
	switch {
	case len(payload.Direction) == 0 || err == nil && direction == "":
		counts["initiation_metadata_absent"]++
	case err == nil && direction == "EGRESS" && payload.Reporter == "SRC":
		counts["outbound_syn"]++
	case err == nil && direction == "INGRESS" && payload.Reporter == "DEST":
		counts["acknowledged_inbound"]++
	default:
		counts["unsupported_initiation_metadata"]++
	}
}

func TestLiveTCPMetadataSummaryKeepsOnlyClosedCounters(t *testing.T) {
	counts := map[string]int{}
	base := networkEvent(t, 1, 6379, time.Now().UTC(), "vpc_flow")
	for _, event := range []Event{base, withoutHandshake(t, base), changeNetwork(t, base, func(p map[string]any) { p["reporter"], p["connection_direction"] = "SRC", "EGRESS" }), changeNetwork(t, base, func(p map[string]any) { p["connection_direction"] = "PRIVATE_META_DO_NOT_STORE" })} {
		captureLiveTCPMetadata(counts, event)
	}
	if !reflect.DeepEqual(counts, map[string]int{"tcp_records": 4, "initiation_metadata_absent": 1, "outbound_syn": 1, "acknowledged_inbound": 1, "unsupported_initiation_metadata": 1}) {
		t.Fatal("incorrect initiation metadata summary")
	}
}

// Classify schemas with fixed labels only; never print values from cloud logs.
func captureLiveNetworkShape(counts map[string]int, event Event) {
	var payload, resource map[string]any
	if json.Unmarshal(event.JSON, &payload) != nil || json.Unmarshal(event.Resource, &resource) != nil {
		counts["malformed_json"]++
		return
	}
	resourceType, _ := resource["type"].(string)
	if !slices.Contains([]string{"gce_subnetwork", "vpc_flow_logs_config", "gce_instance"}, resourceType) {
		resourceType = "other"
	}
	counts["resource_type_"+resourceType]++
	connection, _ := payload["connection"].(map[string]any)
	for _, key := range []string{"src_ip", "dest_ip", "dest_port", "protocol"} {
		kind := "other"
		switch connection[key].(type) {
		case nil:
			kind = "missing"
		case string:
			kind = "string"
		case float64:
			kind = "number"
		}
		counts[key+"_type_"+kind]++
	}
	for _, key := range []string{"vpc", "src_vpc", "dest_vpc"} {
		vpc, _ := payload[key].(map[string]any)
		project, _ := vpc["project_id"].(string)
		name, _ := vpc["vpc_name"].(string)
		if cloudProjectPattern.MatchString(project) && unredactedIdentity(name) && len(name) <= 256 {
			counts[key+"_scope_present"]++
		}
	}
	rule, _ := payload["rule_details"].(map[string]any)
	if rule == nil {
		counts["rule_details_missing"]++
	} else {
		counts["rule_details_present"]++
	}
	for label, raw := range map[string]any{"rule_direction": rule["direction"], "payload_direction": payload["direction"], "flattened_rule_direction": payload["rule_details.direction"]} {
		classification := "other_type"
		switch value := raw.(type) {
		case nil:
			classification = "absent"
		case string:
			classification = "unsupported_string"
			switch strings.ToUpper(strings.TrimSpace(value)) {
			case "":
				classification = "empty"
			case "INGRESS", "EGRESS", "INBOUND", "OUTBOUND", "DIRECTION_INGRESS", "DIRECTION_EGRESS":
				classification = strings.ToLower(strings.TrimSpace(value))
			}
		case float64:
			classification = "number"
		}
		counts[label+"_"+classification]++
	}
	for _, key := range []string{"reference", "action", "priority", "source_range", "destination_range", "ip_port_info"} {
		if value, found := rule[key]; found && value != nil {
			counts["rule_"+key+"_present"]++
		}
	}
	direction, _ := rule["direction"].(string)
	direction = strings.ToLower(direction)
	if !slices.Contains([]string{"ingress", "egress"}, direction) {
		direction = "missing_or_unsupported"
	}
	counts["direction_"+direction]++
	disposition, _ := payload["disposition"].(string)
	disposition = strings.ToLower(disposition)
	if !slices.Contains([]string{"allowed", "denied", "dropped"}, disposition) {
		disposition = "missing_or_unsupported"
	}
	counts["disposition_"+disposition]++
	reporter, _ := payload["reporter"].(string)
	if !slices.Contains([]string{"SRC", "DEST", "SRC_GATEWAY", "DEST_GATEWAY"}, reporter) {
		reporter = "missing_or_unsupported"
	}
	counts["reporter_"+reporter]++
}

type liveNetworkTransport struct {
	guard             *liveReadGuard
	project           Project
	run               Run
	impersonate       string
	base              http.RoundTripper
	initiationOnly    bool
	proofProjection   bool
	allowTCPPrefetch  bool
	redisRequestsOnly bool
	redisPeers        []liveTriagePeer
}

func (g liveNetworkTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || request.URL.User != nil || request.URL.Fragment != "" || request.URL.RawPath != "" {
		return nil, errors.New("live network test refused an unexpected endpoint")
	}
	if request.Method == http.MethodPost && request.URL.RawQuery == "" && (request.URL.Host == "oauth2.googleapis.com" && request.URL.Path == "/token" || request.URL.Host == "accounts.google.com" && request.URL.Path == "/o/oauth2/token" || g.impersonate != "" && request.URL.Host == "iamcredentials.googleapis.com" && request.URL.Path == "/v1/projects/-/serviceAccounts/"+g.impersonate+":generateAccessToken") {
		return g.guard.RoundTrip(request)
	}
	if allowedFirewallDirectionRead(g.project.CloudProject, request.Method, request.URL.String()) {
		base := g.base
		if base == nil {
			base = http.DefaultTransport
		}
		response, err := base.RoundTrip(request)
		if response != nil {
			g.guard.record("firewall_direction_read_http_" + strconv.Itoa(response.StatusCode))
		}
		return response, err
	}
	prefetch := g.allowTCPPrefetch && request.URL.String() == loggingEndpoint+"?"+url.Values{"fields": {tcpPrefetchFields}}.Encode() && tcpPrefetchEligible(g.project, g.run) && !g.initiationOnly && !g.proofProjection && !g.redisRequestsOnly
	if request.Method != http.MethodPost || request.URL.String() != loggingEndpoint && !prefetch {
		return nil, errors.New("live network test refused an operation outside its log-read allowlist")
	}
	var input struct {
		Resources []string `json:"resourceNames"`
		Filter    string   `json:"filter"`
		Order     string   `json:"orderBy"`
		Size      int      `json:"pageSize"`
		Token     string   `json:"pageToken"`
	}
	size := 50
	filter, order := logFilter(g.project, g.run), "timestamp asc"
	if g.proofProjection {
		size = liveHandshakePageSize
	}
	if prefetch {
		scope, window := g.project, g.run
		scope.Sources = []string{"vpc_flow"}
		window.From, window.To = window.From.Add(-tcpPrefetchLookback), window.From
		filter, order, size = logFilter(scope, window)+tcpInitiationLogFilter, "timestamp desc", tcpPrefetchPageSize
	}
	if json.NewDecoder(io.LimitReader(request.Body, 64<<10)).Decode(&input) != nil || !slices.Equal(input.Resources, []string{"projects/" + g.project.CloudProject}) || input.Filter != filter || input.Order != order || input.Size != size || len(input.Token) > 16384 {
		return nil, errors.New("live network test refused an unbounded network query")
	}
	_ = request.Body.Close()
	if g.proofProjection && (!g.initiationOnly || g.redisRequestsOnly || !slices.Equal(g.project.Sources, []string{"vpc_flow"}) || g.run.To.Sub(g.run.From) != liveHandshakeLookback || !g.run.From.Before(g.run.To)) {
		return nil, errors.New("handshake projection refused an unsupported query")
	}
	if g.initiationOnly {
		if !slices.Equal(g.project.Sources, []string{"vpc_flow"}) || g.redisRequestsOnly {
			return nil, errors.New("initiation diagnostic refused an unsupported source")
		}
		input.Filter += tcpInitiationLogFilter
	}
	if g.proofProjection {
		// Spend the fixed sample budget on the nearest earlier handshakes first.
		input.Order = "timestamp desc"
	}
	if g.redisRequestsOnly {
		if !slices.Equal(g.project.Sources, []string{"firewall"}) {
			return nil, errors.New("triage refused an unsupported source")
		}
		input.Filter += ` AND jsonPayload.connection.protocol=6 AND jsonPayload.connection.dest_port=6379`
		var clauses []string
		for _, peer := range g.redisPeers {
			client, clientErr := netip.ParseAddr(peer.client)
			server, serverErr := netip.ParseAddr(peer.server)
			if clientErr != nil || serverErr != nil || client.Zone() != "" || server.Zone() != "" {
				return nil, errors.New("triage refused invalid peer metadata")
			}
			clauses = append(clauses, `(jsonPayload.connection.src_ip=`+strconv.Quote(client.String())+` AND jsonPayload.connection.dest_ip=`+strconv.Quote(server.String())+`)`)
		}
		if len(clauses) > 16 {
			return nil, errors.New("triage refused excessive peer scope")
		}
		if len(clauses) > 0 {
			input.Filter += ` AND (` + strings.Join(clauses, " OR ") + `)`
		}
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		return nil, errors.New("live network query could not be bounded")
	}
	request = request.Clone(request.Context())
	if g.proofProjection {
		address := *request.URL
		query := address.Query()
		query.Set("fields", liveHandshakeFields)
		address.RawQuery = query.Encode()
		request.URL = &address
	}
	request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(encoded)), int64(len(encoded))
	base := g.base
	if base == nil {
		base = http.DefaultTransport
	}
	response, err := base.RoundTrip(request)
	counter := "network_log_read"
	if prefetch {
		counter = "tcp_handshake_prefetch_read"
	}
	if err != nil {
		g.guard.record(counter + "_network_error")
	} else {
		g.guard.record(counter + "_http_" + strconv.Itoa(response.StatusCode))
	}
	return response, err
}

// Only keyed proof identities and times survive each diagnostic read. The
// reference reads canonical direction from raw input independently in memory.
type liveTCPPrefetchReader struct {
	*gcpReader
	store  *Store
	id     string
	proofs []tcpHandshakeProof
}

func (r *liveTCPPrefetchReader) ReadTCPHandshakes(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	page, err := r.gcpReader.ReadTCPHandshakes(ctx, p, run, token, size, budget)
	if err != nil {
		return page, err
	}
	for _, raw := range page.Entries {
		var payload struct {
			Reporter   string `json:"reporter"`
			Direction  string `json:"connection_direction"`
			Connection struct {
				Protocol int `json:"protocol"`
			} `json:"connection"`
		}
		if json.Unmarshal(raw.JSON, &payload) != nil || payload.Connection.Protocol != 6 || !(payload.Reporter == "SRC" && payload.Direction == "EGRESS" || payload.Reporter == "DEST" && payload.Direction == "INGRESS") {
			continue
		}
		event := r.store.normalizeGCPEventForRun(r.id, run, raw)
		if event.NetworkFlowKey != "" && event.NetworkReverseKey != "" {
			r.proofs = append(r.proofs, tcpHandshakeProof{At: raw.Timestamp, Forward: event.NetworkFlowKey, Reverse: event.NetworkReverseKey})
		}
	}
	return page, nil
}

type livePortReference struct {
	rules                      string
	sameTime                   map[int64]map[string]bool
	groups                     map[string]map[string]time.Time
	seen                       map[string]bool
	peaks                      map[string]int
	watermark                  time.Time
	evaluated, skipped         int
	triggered                  map[string]bool
	connections                map[string]time.Time
	requests, replies, unknown int
}

func (r *livePortReference) preparePage(events []analyzedEvent) {
	if r.rules == "infra-6" {
		return
	}
	r.sameTime = map[int64]map[string]bool{}
	for _, event := range events {
		security := event.Security
		if r.seen[event.Key] || security == nil || security.Network == nil || security.Network.Role != "request" || security.NetworkFlowKey == "" {
			continue
		}
		stamp := security.Time.UnixNano()
		if r.sameTime[stamp] == nil {
			r.sameTime[stamp] = map[string]bool{}
		}
		r.sameTime[stamp][security.NetworkFlowKey] = true
	}
}

func (r *livePortReference) observe(s *Store, p Project, event analyzedEvent, raw ...Event) {
	if r.seen[event.Key] {
		return
	}
	r.seen[event.Key] = true
	security := event.Security
	if security.Time.After(r.watermark) {
		r.watermark = security.Time
	}
	eligible := slices.Contains(security.Facts, "port_scan")
	if security.NetworkChecked && security.Network.Role != "" {
		// Independent, in-memory reference; no use of the production resolver or
		// its encrypted index. Direct evidence is re-read from the original payload.
		explicit, conflict := security.Network.Role == "request", security.networkRoleConflict
		replyHint := security.networkReplyHint
		if len(raw) > 0 {
			var payload struct {
				Reporter   string `json:"reporter"`
				Direction  string `json:"connection_direction"`
				Connection struct {
					Protocol int `json:"protocol"`
				} `json:"connection"`
			}
			_ = json.Unmarshal(raw[0].JSON, &payload)
			explicit = networkLogKind(raw[0].LogName) == "firewall" || payload.Connection.Protocol == 6 && (payload.Reporter == "SRC" && payload.Direction == "EGRESS" || payload.Reporter == "DEST" && payload.Direction == "INGRESS")
			replyHint = r.rules != "infra-6" && payload.Connection.Protocol == 6 && (payload.Reporter == "DEST" && payload.Direction == "EGRESS" || payload.Reporter == "SRC" && payload.Direction == "INGRESS")
			conflict = !explicit && payload.Direction != "" && !replyHint
		}
		if r.connections == nil {
			r.connections = map[string]time.Time{}
		}
		for key := range r.sameTime[security.Time.UnixNano()] {
			r.connections[key] = security.Time
		}
		delete(r.sameTime, security.Time.UnixNano())
		retention := time.Duration(max(60, p.WindowRules.PortScan.WindowSeconds)) * time.Second
		for key, at := range r.connections {
			if !at.After(r.watermark.Add(-retention)) {
				delete(r.connections, key)
			}
		}
		known := func(key string) bool {
			at, ok := r.connections[key]
			return ok && !at.After(security.Time) && at.After(security.Time.Add(-retention))
		}
		forward, reverse := known(security.NetworkFlowKey), known(security.NetworkReverseKey)
		if explicit && security.NetworkFlowKey != "" {
			r.connections[security.NetworkFlowKey] = security.Time
		}
		switch {
		case conflict || forward && reverse || explicit && reverse || replyHint && forward:
			r.unknown++
			eligible = false
		case explicit || forward:
			r.requests++
			eligible = true
		case reverse:
			r.replies++
			eligible = false
		default:
			r.unknown++
			eligible = false
		}
	}
	if !eligible {
		return
	}
	window := time.Duration(p.WindowRules.PortScan.WindowSeconds) * time.Second
	if !security.Time.After(r.watermark.Add(-window)) {
		r.skipped++
		return
	}
	r.evaluated++
	domain := "network-window-group"
	if security.Network.Role != "" {
		domain = "network-request-window-group"
		if r.rules != "infra-6" {
			domain = "network-request-window-group-v3"
		}
	}
	key := s.fingerprint(domain, p.ID, "port_scan", security.NetworkKey, security.SourceKey, security.Network.DestinationKey, security.ServiceKey)
	ports := r.groups[key]
	if ports == nil {
		ports = map[string]time.Time{}
		r.groups[key] = ports
	}
	for port, at := range ports {
		if !at.After(r.watermark.Add(-window)) {
			delete(ports, port)
		}
	}
	if security.Time.After(ports[security.PortKey]) {
		ports[security.PortKey] = security.Time
	}
	r.peaks[security.Network.Source] = max(r.peaks[security.Network.Source], len(ports))
	if len(ports) >= p.WindowRules.PortScan.Threshold {
		if r.triggered == nil {
			r.triggered = map[string]bool{}
		}
		r.triggered[s.fingerprint("rule", p.ID, "port_scan", key, "")] = true
	}
}

func liveNetworkConnectionState(t *testing.T, s *Store, id string) map[string]string {
	t.Helper()
	result := map[string]string{}
	err := s.db.View(func(tx *bolt.Tx) error {
		p, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil || p.Bucket([]byte("network-connections")) == nil {
			return err
		}
		root := p.Bucket([]byte("network-connections"))
		return root.ForEach(func(key, value []byte) error {
			if value != nil {
				return errors.New("invalid correlation bucket")
			}
			return root.Bucket(key).ForEach(func(identity, value []byte) error { result[string(key)+string(identity)] = string(value); return nil })
		})
	})
	if err != nil {
		t.Fatal("could not inspect encrypted correlation state")
	}
	return result
}

func captureLiveNetworkPrivacy(values map[string]bool, event Event) {
	for _, raw := range []string{event.Text, string(event.JSON), string(event.Resource), string(event.Audit), event.LogName} {
		if len(raw) >= 6 {
			values[raw] = true
		}
	}
	var inspect func(any)
	inspect = func(value any) {
		switch object := value.(type) {
		case map[string]any:
			for key, child := range object {
				if slices.Contains([]string{"src_ip", "dest_ip", "nat_ip", "vm_name", "vpc_name", "subnetwork_name", "host_name"}, key) {
					if text, ok := child.(string); ok && len(text) >= 6 {
						values[text] = true
					}
				}
				inspect(child)
			}
		case []any:
			for _, child := range object {
				inspect(child)
			}
		}
	}
	var payload any
	if json.Unmarshal(event.JSON, &payload) == nil {
		inspect(payload)
	}
}

func TestLiveNetworkGuardAllowsOnlyFixedProjectNetworkReads(t *testing.T) {
	p := testProject()
	p.Sources = []string{"vpc_flow", "firewall"}
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	query := map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(p, run), "orderBy": "timestamp asc", "pageSize": 50, "pageToken": ""}
	for _, test := range []struct {
		method, address string
		change          func(map[string]any)
	}{
		{http.MethodPost, "https://logging.googleapis.com/v2/entries:write", nil},
		{http.MethodDelete, loggingEndpoint, nil},
		{http.MethodGet, "https://compute.googleapis.com/compute/v1/projects/example-production/global/firewalls", nil},
		{http.MethodPost, "http://logging.googleapis.com/v2/entries:list", nil},
		{http.MethodPost, loggingEndpoint, func(q map[string]any) { q["resourceNames"] = []string{"projects/other-project"} }},
		{http.MethodPost, loggingEndpoint, func(q map[string]any) { q["filter"] = "timestamp >= 0" }},
		{http.MethodPost, loggingEndpoint, func(q map[string]any) { q["pageSize"] = 1000 }},
	} {
		input := map[string]any{}
		for key, value := range query {
			input[key] = value
		}
		if test.change != nil {
			test.change(input)
		}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(test.method, test.address, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		guard := liveNetworkTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, base: transportFunc(func(*http.Request) (*http.Response, error) {
			t.Error("refused operation reached HTTP transport")
			return nil, errors.New("unexpected")
		})}
		if response, err := guard.RoundTrip(request); err == nil || response != nil {
			t.Fatal("guard allowed an operation outside the live network scope")
		}
	}
	query["unused_parameter"] = "must-be-removed"
	data, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, loggingEndpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	called := false
	guard := liveNetworkTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, base: transportFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		body, err := io.ReadAll(request.Body)
		if err != nil || bytes.Contains(body, []byte("unused_parameter")) {
			t.Error("unvalidated fields were sent to GCP")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
	})}
	response, err := guard.RoundTrip(request)
	if err != nil || response == nil || !called {
		t.Fatal("guard refused its fixed bounded network query")
	}
	_ = response.Body.Close()
}

func TestLiveNetworkShapeSummaryNeverReturnsRawFieldValues(t *testing.T) {
	event := Event{Resource: json.RawMessage(`{"type":"PRIVATE_RESOURCE_TYPE"}`), JSON: json.RawMessage(`{"connection":{"src_ip":"PRIVATE_SOURCE_IP","dest_ip":"PRIVATE_DESTINATION_IP","dest_port":443,"protocol":6},"disposition":"PRIVATE_DISPOSITION","reporter":"PRIVATE_REPORTER","rule_details":{"direction":"PRIVATE_DIRECTION"},"private_key":"PRIVATE_VALUE"}`)}
	counts := map[string]int{}
	captureLiveNetworkShape(counts, event)
	data, err := json.Marshal(counts)
	if err != nil || bytes.Contains(data, []byte("PRIVATE")) || counts["direction_missing_or_unsupported"] != 1 || counts["resource_type_other"] != 1 || counts["dest_port_type_number"] != 1 || counts["rule_details_present"] != 1 {
		t.Fatal("schema summary leaked raw values or lost fixed classifications")
	}
	captureLiveNetworkShape(counts, Event{JSON: json.RawMessage(`{invalid`), Resource: json.RawMessage(`{}`)})
	if counts["malformed_json"] != 1 {
		t.Fatal("malformed schema was not classified safely")
	}
}

func TestLiveInitiationOnlyGuardKeepsProjectWindowAndSampleBounds(t *testing.T) {
	p := testProject()
	p.Sources = []string{"vpc_flow"}
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Minute), To: time.Now().UTC()}
	input := map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(p, run), "orderBy": "timestamp asc", "pageSize": 50}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, loggingEndpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	called := false
	guard := liveNetworkTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, initiationOnly: true, base: transportFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		var query struct {
			Resources []string `json:"resourceNames"`
			Filter    string   `json:"filter"`
			Order     string   `json:"orderBy"`
			Size      int      `json:"pageSize"`
		}
		if json.NewDecoder(request.Body).Decode(&query) != nil || !slices.Equal(query.Resources, []string{"projects/" + p.CloudProject}) || query.Filter != logFilter(p, run)+tcpInitiationLogFilter || query.Size != 50 || query.Order != "timestamp asc" {
			t.Error("initiation query lost its fixed read-only scope")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
	})}
	response, err := guard.RoundTrip(request)
	if err != nil || response == nil || !called {
		t.Fatal("fixed initiation query rejected", err)
	}
	_ = response.Body.Close()
}
