package infrastructure

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// One mixed stream exercises shared pagination, pending network groups, traffic
// baselines and encrypted findings. The reader has no cloud or filesystem I/O.
func TestCombinedDetectionRecoveryReplayAndPrivacy(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := testProject()
	p.Sources = []string{"audit", "application", "vpc_flow", "firewall"}
	windows := effectiveWindowRules(nil)
	windows.PortScan.Threshold = 2
	p.WindowRules = &windows
	traffic := effectiveTraffic(nil)
	traffic.Volume.MinMiB = 1
	p.Traffic = &traffic
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	frozen := cursor.Run
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
	var events []Event
	add := func(event Event, offset time.Duration, identity string) {
		event.Timestamp, event.InsertID = start.Add(offset), identity
		events = append(events, event)
	}
	add(rbacEvent(t, cursor.Run, "ClusterRoleBinding", "create"), 2*time.Second, "mixed-rbac")
	add(runtimeEvent(t, cursor.Run, "echo", "benign"), 3*time.Second, "mixed-exec")
	add(runtimeEvent(t, cursor.Run, "nsenter", "-t1", "-m"), 4*time.Second, "mixed-namespace")
	add(runtimeEvent(t, cursor.Run, "cat", "/run/secrets/kubernetes.io/serviceaccount/token"), 5*time.Second, "mixed-token")
	add(runtimeEvent(t, cursor.Run, "auditctl", "-e", "0"), 6*time.Second, "mixed-audit")
	add(httpExposureEvent(t, cursor.Run), 8*time.Second, "mixed-http")
	https := changeHTTPExposure(t, httpExposureEvent(t, cursor.Run), func(request map[string]any) {
		request["requestUrl"] = "https://private-endpoint.example.invalid/private-tls-path"
	})
	add(https, 9*time.Second, "mixed-https")
	firewall := changeNetwork(t, networkEvent(t, 100, 3389, start, "firewall"), func(payload map[string]any) {
		connection := payload["connection"].(map[string]any)
		connection["src_ip"], connection["dest_ip"] = "8.8.4.4", "1.1.1.1"
		payload["disposition"] = "ALLOWED"
	})
	add(firewall, 10*time.Second, "mixed-firewall")
	add(testEvent(cursor.Run, "mixed-benign", "benign"), 15*time.Second, "mixed-benign")
	for n, port := range []int{22, 23} {
		incoming := changeNetwork(t, networkEvent(t, n, port, start, "vpc_flow"), func(payload map[string]any) {
			payload["connection"].(map[string]any)["src_ip"] = "8.8.4.4"
		})
		add(incoming, 20*time.Second, "mixed-ingress-"+strconv.Itoa(n))
	}
	for n := 0; n < 7; n++ {
		events = append(events, trafficEvent(t, n, start.Add(time.Duration(n)*30*time.Second), 1024))
	}
	for n := 0; n < 4; n++ {
		bytes := uint64(1 << 20)
		if n == 3 {
			bytes = 8 << 20
		}
		volume := changeNetwork(t, trafficEvent(t, 100+n, start.Add(time.Duration(n)*5*time.Minute+10*time.Second), bytes), func(payload map[string]any) {
			connection := payload["connection"].(map[string]any)
			connection["dest_ip"], connection["dest_port"] = "8.8.4.4", 8443
		})
		volume.InsertID = "mixed-volume-" + strconv.Itoa(n)
		events = append(events, volume)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Timestamp.Before(events[j].Timestamp) })
	const pageSize = 4
	const stopAt = 16
	reads := 0
	readPage := func(project Project, run Run, token string, size int, budget int64) (Page, error) {
		reads++
		if project.ID != p.ID || project.CloudProject != "example-production" || run.ID != frozen.ID || !run.From.Equal(frozen.From) || !run.To.Equal(frozen.To) || size != 250 || budget <= 0 || reads > 30 {
			t.Fatal("combined reader escaped its frozen read-only bounds")
		}
		index := 0
		if token != "" {
			var err error
			index, err = strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(events) || index%pageSize != 0 {
				t.Fatal("unexpected replay cursor")
			}
		}
		end := min(index+pageSize, len(events))
		data, err := json.Marshal(events[index:end])
		if err != nil || int64(len(data)) > budget {
			t.Fatal("synthetic page exceeded its read budget")
		}
		page := Page{Entries: events[index:end], Bytes: int64(len(data))}
		if end < len(events) {
			page.Next = strconv.Itoa(end)
		}
		return page, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	firstReader := readerFunc(func(_ context.Context, project Project, run Run, token string, size int, budget int64) (Page, error) {
		if token == strconv.Itoa(stopAt) {
			cancel()
			return Page{}, ctx.Err()
		}
		return readPage(project, run, token, size, budget)
	})
	engine := &Engine{store: s}
	if err := engine.ingest(ctx, p, &cursor, firstReader); err != context.Canceled || cursor.Processed != stopAt || cursor.PageToken != strconv.Itoa(stopAt) {
		t.Fatal("combined ingestion did not stop at the committed checkpoint")
	}
	canaries := []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "10.23.45.67", "192.0.2.45", "private-actor@example.invalid", "private-rbac-name", "private-rbac-uid", "private-cluster", "private-namespace", "private-network-canary", "private-rule-canary", "private-subnet-canary", "private-query-canary", "private-path", "private-endpoint.example.invalid", "private-forwarding-rule", "private-target-proxy", "private-exec-output", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "PRIVATE_EXPOSURE_RAW_LOG", "/run/secrets/kubernetes.io/serviceaccount/token", `"command"`, `"src_ip"`, `"dest_port"`}
	inspectReplayPrivacy(t, s, canaries)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.ID != frozen.ID || cursor.PageToken != strconv.Itoa(stopAt) || cursor.Rules != frozen.Rules || !reflect.DeepEqual(cursor.Traffic, frozen.Traffic) || !reflect.DeepEqual(cursor.Exposure, frozen.Exposure) || !reflect.DeepEqual(cursor.KubernetesRuntime, frozen.KubernetesRuntime) {
		t.Fatal("mixed checkpoint lost its frozen rules or recovery cursor")
	}
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	batch := analyzedSecurity(s, p, cursor.Run, events[stopAt:min(stopAt+pageSize, len(events))]...)
	invalid := *batch[0].Security
	invalid.Schema++
	batch = append(batch, analyzedEvent{Key: s.fingerprint("mixed-invalid-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "invalid"}, batch) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("mixed findings, baselines and checkpoint did not roll back together")
	}
	expired := false
	secondReader := readerFunc(func(_ context.Context, project Project, run Run, token string, size int, budget int64) (Page, error) {
		if !expired {
			expired = true
			if token != strconv.Itoa(stopAt) {
				t.Fatal("recovery did not use the committed cursor")
			}
			return Page{}, errPageToken
		}
		return readPage(project, run, token, size, budget)
	})
	engine.store = s
	if err := engine.ingest(context.Background(), p, &cursor, secondReader); err != nil || !expired || cursor.Status != "complete" || cursor.Processed != len(events) {
		t.Fatal("expired-cursor replay failed or duplicated mixed input")
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, finding := range state.Findings {
		counts[finding.Rule]++
		if eligibleForVerification(finding) || finding.Priority == nil || !finding.Priority.Rated {
			t.Fatal("observed evidence became a configuration confirmation or lost priority")
		}
		if finding.Rule == "kubernetes_exec" && finding.Occurrences != 4 {
			t.Fatal("mixed exec records were lost or counted again on replay")
		}
		if finding.Traffic != nil && finding.Occurrences != 1 {
			t.Fatal("traffic episodes inflated on replay")
		}
	}
	expected := map[string]int{"kubernetes_rbac": 1, "kubernetes_exec": 1, "kubernetes_runtime_namespace_entry": 1, "kubernetes_runtime_token_read": 1, "kubernetes_runtime_defense_evasion": 1, "public_ip_exposure": 2, "public_port_exposure": 5, "missing_tls_exposure": 1, "potential_c2_beaconing": 1, "egress_volume_anomaly": 1, "port_scan": 1}
	if !reflect.DeepEqual(counts, expected) {
		t.Fatalf("mixed detector counts differ: got %v, want %v", counts, expected)
	}
	severityTotal := 0
	for _, count := range state.Projects[0].SeverityCounts {
		severityTotal += count
	}
	if severityTotal != len(state.Findings) {
		t.Fatal("shared severity counts disagree with mixed findings")
	}
	inspectReplayPrivacy(t, s, canaries)
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		for _, name := range []string{"traffic", "windows", "network-connections", "network-pending", "tcp-prefetch"} {
			if bucket.Bucket([]byte(name)) != nil {
				t.Fatal("completed combined analysis retained transient state")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	final, err := s.Snapshot("", p.ID)
	if err != nil || !reflect.DeepEqual(state.Findings, final.Findings) || final.Projects[0].NeedsAssessment {
		t.Fatal("cleanup changed mixed findings or completion status")
	}
	inspectReplayPrivacy(t, s, canaries)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != Filename {
		t.Fatal("combined replay created unexpected local data files")
	}
}
