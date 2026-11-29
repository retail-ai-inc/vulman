//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type liveTriageTuple struct {
	key, reverse string
	at           time.Time
}

type liveTriageGroup struct {
	first, last                                                  time.Time
	sourcePorts, destinationPorts                                map[string]bool
	services                                                     map[string]int
	endpointClasses                                              map[string]int
	connectionDirections                                         map[string]int
	sourceWorkloads                                              map[string]int
	tuples                                                       []liveTriageTuple
	peak, highDestinationPorts                                   int
	records, sourceGKE, destGKE                                  int
	sourceRedisWorkload, sourceVerifiedVM, destinationVerifiedVM int
	pair                                                         string
	peer                                                         liveTriagePeer
}

type liveTriagePeer struct{ client, server string }

type liveNetworkTriage struct {
	groups           map[string]*liveTriageGroup
	tuples           map[string][]time.Time
	seen             map[string]bool
	instances        map[string]liveTriageInstance
	firewall         map[string][]liveTriageFirewall
	metadataComplete bool
}

type liveTriageInstance struct {
	Created time.Time
	Running bool
}
type liveTriageFirewall struct {
	At          time.Time
	Disposition string
}

func newLiveNetworkTriage() *liveNetworkTriage {
	return &liveNetworkTriage{groups: map[string]*liveTriageGroup{}, tuples: map[string][]time.Time{}, seen: map[string]bool{}, instances: map[string]liveTriageInstance{}, firewall: map[string][]liveTriageFirewall{}}
}

func triageService(port int) string {
	switch port {
	case 53:
		return "dns"
	case 80:
		return "http"
	case 443:
		return "https"
	case 5432:
		return "postgresql"
	case 3306:
		return "mysql"
	case 6379:
		return "redis"
	case 9100, 9090:
		return "metrics"
	case 10250:
		return "kubelet"
	default:
		if port >= 32768 {
			return "high_port"
		}
		return "other_port"
	}
}

func triageAddressClass(value string) string {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "unknown"
	}
	if address.IsPrivate() {
		return "private"
	}
	if address.IsGlobalUnicast() {
		return "public"
	}
	return "other"
}

// Only keyed tuples and fixed categories enter summaries. Peer addresses for
// the narrowly scoped companion query stay in unexported, in-memory fields;
// event payloads and workload names are never persisted.
func (r *liveNetworkTriage) observe(s *Store, p Project, raw Event, event analyzedEvent, reference *livePortReference) {
	if r.seen[event.Key] || event.Security == nil || !event.Security.NetworkChecked || len(r.seen) >= 1000 {
		return
	}
	r.seen[event.Key] = true
	security := event.Security
	var payload struct {
		Connection struct {
			Source      string `json:"src_ip"`
			Destination string `json:"dest_ip"`
			SourcePort  int    `json:"src_port"`
			DestPort    int    `json:"dest_port"`
			Protocol    int    `json:"protocol"`
		} `json:"connection"`
		ConnectionDirection string          `json:"connection_direction"`
		SourceGKE           json.RawMessage `json:"src_gke_details"`
		DestGKE             json.RawMessage `json:"dest_gke_details"`
		SourceInstance      struct {
			Project string `json:"project_id"`
			Name    string `json:"vm_name"`
		} `json:"src_instance"`
		DestInstance struct {
			Project string `json:"project_id"`
			Name    string `json:"vm_name"`
		} `json:"dest_instance"`
	}
	if json.Unmarshal(raw.JSON, &payload) != nil {
		return
	}
	domain := "network-window-group"
	if security.Network.Role != "" {
		domain = "network-request-window-group-v3"
	}
	groupKey := s.fingerprint(domain, p.ID, "port_scan", security.NetworkKey, security.SourceKey, security.Network.DestinationKey, security.ServiceKey)
	id := s.fingerprint("rule", p.ID, "port_scan", groupKey, "")
	group := r.groups[id]
	if group == nil {
		group = &liveTriageGroup{first: raw.Timestamp, sourcePorts: map[string]bool{}, destinationPorts: map[string]bool{}, services: map[string]int{}, endpointClasses: map[string]int{}, connectionDirections: map[string]int{}, sourceWorkloads: map[string]int{}}
		r.groups[id] = group
	}
	group.pair = s.fingerprint("triage-pair", security.NetworkKey, payload.Connection.Source, payload.Connection.Destination, strconv.Itoa(payload.Connection.Protocol))
	group.peer = liveTriagePeer{client: payload.Connection.Destination, server: payload.Connection.Source}
	group.records++
	group.last = raw.Timestamp
	group.peak = max(group.peak, len(reference.groups[groupKey]))
	group.sourcePorts[s.fingerprint("triage-port", strconv.Itoa(payload.Connection.SourcePort))] = true
	port := s.fingerprint("triage-port", strconv.Itoa(payload.Connection.DestPort))
	if !group.destinationPorts[port] && payload.Connection.DestPort >= 32768 {
		group.highDestinationPorts++
	}
	group.destinationPorts[port] = true
	group.services[triageService(payload.Connection.SourcePort)]++
	group.endpointClasses[triageAddressClass(payload.Connection.Source)+"_to_"+triageAddressClass(payload.Connection.Destination)]++
	direction := payload.ConnectionDirection
	if !slices.Contains([]string{"INGRESS", "EGRESS"}, direction) {
		direction = "not_observed"
	}
	group.connectionDirections[direction]++
	if len(payload.SourceGKE) > 2 && string(payload.SourceGKE) != "null" {
		group.sourceGKE++
		var details struct {
			Pod struct {
				Workload struct {
					Type string `json:"workload_type"`
					Name string `json:"workload_name"`
				} `json:"workload"`
			} `json:"pod"`
		}
		if json.Unmarshal(payload.SourceGKE, &details) == nil {
			kind := details.Pod.Workload.Type
			if !slices.Contains([]string{"DEPLOYMENT", "REPLICA_SET", "STATEFUL_SET", "DAEMON_SET", "JOB", "CRON_JOB", "REPLICATION_CONTROLLER"}, kind) {
				kind = "not_observed"
			}
			group.sourceWorkloads[kind]++
			if strings.Contains(strings.ToLower(details.Pod.Workload.Name), "redis") {
				group.sourceRedisWorkload++
			}
		}
	}
	if len(payload.DestGKE) > 2 && string(payload.DestGKE) != "null" {
		group.destGKE++
	}
	if instance, ok := r.instances[s.fingerprint("triage-instance", p.ID, payload.SourceInstance.Name)]; ok && payload.SourceInstance.Project == p.CloudProject && !raw.Timestamp.Before(instance.Created) && instance.Running {
		group.sourceVerifiedVM++
	}
	if instance, ok := r.instances[s.fingerprint("triage-instance", p.ID, payload.DestInstance.Name)]; ok && payload.DestInstance.Project == p.CloudProject && !raw.Timestamp.Before(instance.Created) && instance.Running {
		group.destinationVerifiedVM++
	}
	key := s.fingerprint("triage-tuple", security.NetworkKey, payload.Connection.Source, payload.Connection.Destination, strconv.Itoa(payload.Connection.SourcePort), strconv.Itoa(payload.Connection.DestPort), strconv.Itoa(payload.Connection.Protocol))
	reverse := s.fingerprint("triage-tuple", security.NetworkKey, payload.Connection.Destination, payload.Connection.Source, strconv.Itoa(payload.Connection.DestPort), strconv.Itoa(payload.Connection.SourcePort), strconv.Itoa(payload.Connection.Protocol))
	group.tuples = append(group.tuples, liveTriageTuple{key: key, reverse: reverse, at: raw.Timestamp})
	r.tuples[key] = append(r.tuples[key], raw.Timestamp)
}

func (r *liveNetworkTriage) summaries(findings []Finding) []map[string]any {
	ordered := slices.Clone(findings)
	slices.SortFunc(ordered, func(a, b Finding) int { return a.FirstSeen.Compare(b.FirstSeen) })
	var summaries []map[string]any
	pairs := map[string]int{}
	for _, finding := range ordered {
		group := r.groups[finding.ID]
		if group == nil || finding.Network == nil {
			continue
		}
		reversed := 0
		firewallAllowed, firewallDenied := 0, 0
		for _, tuple := range group.tuples {
			if slices.ContainsFunc(r.tuples[tuple.reverse], func(at time.Time) bool { return at.Sub(tuple.at).Abs() <= 60*time.Second }) {
				reversed++
			}
			if slices.ContainsFunc(r.firewall[tuple.reverse], func(f liveTriageFirewall) bool {
				return f.Disposition == "allowed" && f.At.Sub(tuple.at).Abs() <= 60*time.Second
			}) {
				firewallAllowed++
			}
			if slices.ContainsFunc(r.firewall[tuple.reverse], func(f liveTriageFirewall) bool {
				return f.Disposition == "denied" && f.At.Sub(tuple.at).Abs() <= 60*time.Second
			}) {
				firewallDenied++
			}
		}
		if pairs[group.pair] == 0 {
			pairs[group.pair] = len(pairs) + 1
		}
		summaries = append(summaries, map[string]any{
			"case": len(summaries) + 1, "source": finding.Network.Source, "protocol": finding.Network.Protocol, "reporter_direction": finding.Network.Direction, "disposition": finding.Network.Disposition,
			"first_event": group.first, "last_event": group.last, "records": group.records, "peak_distinct_destination_ports_60s": group.peak,
			"distinct_source_ports": len(group.sourcePorts), "distinct_destination_ports": len(group.destinationPorts), "high_destination_ports": group.highDestinationPorts,
			"source_port_service_classes": group.services, "endpoint_classes": group.endpointClasses, "source_gke_annotations": group.sourceGKE, "destination_gke_annotations": group.destGKE,
			"connection_direction_evidence": group.connectionDirections, "records_with_reverse_tuple_within_60s": reversed,
			"traffic_pair": pairs[group.pair], "source_workload_types": group.sourceWorkloads, "source_redis_workload_annotations": group.sourceRedisWorkload,
			"source_vm_currently_running_and_created_before_event": group.sourceVerifiedVM, "destination_vm_currently_running_and_created_before_event": group.destinationVerifiedVM, "inventory_complete": r.metadataComplete,
			"records_with_reverse_firewall_allowed_within_60s": firewallAllowed, "records_with_reverse_firewall_denied_within_60s": firewallDenied,
		})
	}
	return summaries
}

func (r *liveNetworkTriage) loadInventory(t *testing.T, ctx context.Context, g *gcpReader, s *Store, p Project, requests *liveReadGuard, impersonate string) {
	t.Helper()
	defer func() {
		printLiveJSON(t, "TRIAGE_INVENTORY", map[string]any{"complete": r.metadataComplete, "instances": len(r.instances)})
	}()
	probe := networkConfigProbe{"instances", "https://compute.googleapis.com/compute/v1/projects/" + p.CloudProject + "/aggregated/instances", url.Values{"maxResults": {"100"}, "returnPartialSuccess": {"true"}, "fields": {"items/*/instances(name,status,creationTimestamp),items/*/warning(code),nextPageToken,unreachables"}}, true}
	guard := networkConfigGuard{probes: []networkConfigProbe{probe}, counts: requests, impersonate: impersonate}
	g.client.Transport = guard
	budget := int64(2 << 20)
	token := ""
	for page := 0; page < 4; page++ {
		if budget <= 0 || ctx.Err() != nil {
			return
		}
		query := probe.Query.Clone()
		if token != "" {
			query.Set("pageToken", token)
		}
		status, data, size, err := readNetworkConfiguration(ctx, g, guard, probe.Endpoint+"?"+query.Encode(), g.verificationTokens, budget)
		budget -= size
		if err != nil || status != http.StatusOK {
			return
		}
		var body struct {
			Items map[string]struct {
				Instances []struct {
					Name    string    `json:"name"`
					Status  string    `json:"status"`
					Created time.Time `json:"creationTimestamp"`
				} `json:"instances"`
				Warning struct {
					Code string `json:"code"`
				} `json:"warning"`
			} `json:"items"`
			Next        string   `json:"nextPageToken"`
			Unreachable []string `json:"unreachables"`
		}
		if json.Unmarshal(data, &body) != nil {
			t.Fatal("invalid scoped workload metadata")
		}
		if len(body.Unreachable) > 0 {
			return
		}
		for _, scope := range body.Items {
			if scope.Warning.Code != "" && scope.Warning.Code != "NO_RESULTS_ON_PAGE" {
				return
			}
			for _, instance := range scope.Instances {
				if !instance.Created.IsZero() {
					r.instances[s.fingerprint("triage-instance", p.ID, instance.Name)] = liveTriageInstance{Created: instance.Created, Running: instance.Status == "RUNNING"}
				}
			}
		}
		token = body.Next
		if token == "" {
			r.metadataComplete = true
			break
		}
	}
}

func (r *liveNetworkTriage) readFirewallRequests(t *testing.T, ctx context.Context, g *gcpReader, s *Store, p Project, run Run, requests *liveReadGuard, impersonate string, findings []Finding) {
	t.Helper()
	p.Sources = []string{"firewall"}
	run.From = run.From.Add(-time.Minute)
	run.To = run.To.Add(time.Minute)
	var peers []liveTriagePeer
	seen := map[string]bool{}
	for _, finding := range findings {
		if group := r.groups[finding.ID]; group != nil && group.services["redis"] == group.records && !seen[group.pair] {
			peers = append(peers, group.peer)
			seen[group.pair] = true
		}
	}
	if len(peers) == 0 || len(peers) > 16 {
		return
	}
	g.client.Transport = liveNetworkTransport{guard: requests, project: p, run: run, impersonate: impersonate, redisRequestsOnly: true, redisPeers: peers}
	token := ""
	budget := int64(4 << 20)
	count := 0
	complete := false
	for page := 0; page < 20; page++ {
		result, err := g.Read(ctx, p, run, token, 50, budget)
		budget -= result.Bytes
		if err != nil {
			printLiveJSON(t, "TRIAGE_FIREWALL", map[string]any{"complete": false, "records": count, "reason": liveErrorCode(err)})
			return
		}
		for _, event := range result.Entries {
			count++
			security := s.normalizeGCPEvent(p.ID, event)
			if !security.NetworkChecked {
				continue
			}
			var payload struct {
				Connection struct {
					Source      string `json:"src_ip"`
					Destination string `json:"dest_ip"`
					SourcePort  int    `json:"src_port"`
					DestPort    int    `json:"dest_port"`
					Protocol    int    `json:"protocol"`
				} `json:"connection"`
			}
			if json.Unmarshal(event.JSON, &payload) != nil {
				continue
			}
			scope := security.NetworkKey
			if event.firewallDirection != nil {
				if network, _, valid := firewallLogReference(event.firewallDirection.reference); valid {
					scope = s.fingerprint("network-vpc", p.ID, p.CloudProject, network)
				}
			}
			key := s.fingerprint("triage-tuple", scope, payload.Connection.Source, payload.Connection.Destination, strconv.Itoa(payload.Connection.SourcePort), strconv.Itoa(payload.Connection.DestPort), strconv.Itoa(payload.Connection.Protocol))
			r.firewall[key] = append(r.firewall[key], liveTriageFirewall{At: event.Timestamp, Disposition: security.Network.Disposition})
		}
		token = result.Next
		if token == "" {
			complete = true
			break
		}
	}
	printLiveJSON(t, "TRIAGE_FIREWALL", map[string]any{"complete": complete, "records": count, "matched_tuple_groups": len(r.firewall), "target_pairs": len(peers), "from": run.From, "to": run.To})
}

func TestLiveNetworkTriageDiscardsRawFieldsAndFindsReverseFlows(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 2, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.To.Add(-time.Minute)
	triage := newLiveNetworkTriage()
	reference := livePortReference{groups: map[string]map[string]time.Time{}, seen: map[string]bool{}, peaks: map[string]int{}}
	for i, port := range []int{40001, 40002} {
		event := changeNetwork(t, networkEvent(t, i, port, at.Add(time.Duration(i)*time.Second), "vpc_flow"), func(p map[string]any) { p["connection"].(map[string]any)["src_port"] = 5432 })
		batch := analyzedSecurity(s, p, cursor.Run, event)[0]
		reference.observe(s, p, batch)
		triage.observe(s, p, event, batch, &reference)
		if err := s.commit(p.ID, &cursor, Page{}, []analyzedEvent{batch}); err != nil {
			t.Fatal(err)
		}
	}
	reverse := changeNetwork(t, networkEvent(t, 3, 5432, at.Add(2*time.Second), "vpc_flow"), func(p map[string]any) {
		connection := p["connection"].(map[string]any)
		connection["src_ip"], connection["dest_ip"], connection["src_port"] = connection["dest_ip"], connection["src_ip"], 40001
		p["reporter"], p["src_vpc"] = "SRC", p["dest_vpc"]
	})
	batch := analyzedSecurity(s, p, cursor.Run, reverse)[0]
	reference.observe(s, p, batch)
	triage.observe(s, p, reverse, batch, &reference)
	state, _ := s.Snapshot("", p.ID)
	summaries := triage.summaries(state.Findings)
	data, _ := json.Marshal(summaries)
	if len(summaries) != 1 || summaries[0]["distinct_source_ports"] != 1 || summaries[0]["high_destination_ports"] != 2 || summaries[0]["source_port_service_classes"].(map[string]int)["postgresql"] != 2 || summaries[0]["records_with_reverse_tuple_within_60s"] != 1 {
		t.Fatal("incorrect fixed traffic classifications")
	}
	for _, raw := range []string{"192.0.2.45", "10.23.45.67", "private-network", "5432", "40001", "RAW_NETWORK"} {
		if strings.Contains(string(data), raw) {
			t.Fatal("raw log field entered the triage report")
		}
	}
}

func TestLiveNetworkTriageCompanionQueryRemainsScopedAndRejectsUnsafePeers(t *testing.T) {
	p := testProject()
	p.Sources = []string{"firewall"}
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	excessive := make([]liveTriagePeer, 17)
	for index := range excessive {
		excessive[index] = liveTriagePeer{client: "192.0.2.1", server: "10.23.45.67"}
	}
	for _, test := range []struct {
		name    string
		peers   []liveTriagePeer
		source  string
		allowed bool
	}{
		{"targeted", []liveTriagePeer{{client: "192.0.2.1", server: "10.23.45.67"}}, "firewall", true},
		{"invalid peer", []liveTriagePeer{{client: `192.0.2.1" OR true`, server: "10.23.45.67"}}, "firewall", false},
		{"scoped address", []liveTriagePeer{{client: "fe80::1%private-interface", server: "10.23.45.67"}}, "firewall", false},
		{"excessive pairs", excessive, "firewall", false},
		{"wrong source", []liveTriagePeer{{client: "192.0.2.1", server: "10.23.45.67"}}, "vpc_flow", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			project := p
			project.Sources = []string{test.source}
			input := map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(project, run), "orderBy": "timestamp asc", "pageSize": 50, "pageToken": ""}
			body, _ := json.Marshal(input)
			request, err := http.NewRequest(http.MethodPost, loggingEndpoint, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			called := false
			guard := liveNetworkTransport{guard: &liveReadGuard{counts: map[string]int{}}, project: project, run: run, redisRequestsOnly: true, redisPeers: test.peers, base: transportFunc(func(request *http.Request) (*http.Response, error) {
				called = true
				data, err := io.ReadAll(request.Body)
				if err != nil {
					t.Fatal(err)
				}
				var query struct {
					Resources []string `json:"resourceNames"`
					Filter    string   `json:"filter"`
					Size      int      `json:"pageSize"`
				}
				if json.Unmarshal(data, &query) != nil || !slices.Equal(query.Resources, []string{"projects/" + p.CloudProject}) || query.Size != 50 || !strings.HasPrefix(query.Filter, logFilter(project, run)+` AND jsonPayload.connection.protocol=6 AND jsonPayload.connection.dest_port=6379`) {
					t.Error("companion query lost its project, interval, service or size restrictions")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})}
			response, err := guard.RoundTrip(request)
			if called != test.allowed || (err == nil) != test.allowed {
				t.Fatal("unexpected scoped-query guard result")
			}
			if response != nil {
				_ = response.Body.Close()
			}
		})
	}
}
