package infrastructure

import (
	"crypto/rand"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func trafficEvent(t *testing.T, number int, at time.Time, bytes uint64) Event {
	t.Helper()
	raw := networkEvent(t, number, 443, at.Add(time.Second), "vpc_flow")
	return changeNetwork(t, raw, func(p map[string]any) {
		c := p["connection"].(map[string]any)
		c["src_ip"], c["dest_ip"], c["src_port"] = "10.23.45.67", "8.8.8.8", 50000+number
		p["reporter"], p["connection_direction"] = "SRC", "EGRESS"
		p["src_vpc"] = map[string]string{"project_id": "example-production", "vpc_name": "private-network-canary"}
		p["start_time"], p["end_time"] = at.UTC().Format(time.RFC3339Nano), at.Add(time.Second).UTC().Format(time.RFC3339Nano)
		p["bytes_sent"] = fmt.Sprint(bytes)
	})
}

func trafficProject(t *testing.T, s *Store) Project {
	t.Helper()
	p := testProject()
	p.Sources = []string{"vpc_flow"}
	window := effectiveWindowRules(nil)
	window.PortScan.Enabled = false
	p.WindowRules = &window
	var err error
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func trafficFindings(t *testing.T, s *Store, id string) []Finding {
	t.Helper()
	state, err := s.Snapshot("", id)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(state.Findings, func(f Finding) bool { return f.Traffic == nil })
}

func TestTrafficBeaconRequiresDistinctRegularShortConnections(t *testing.T) {
	for _, mode := range []string{"regular", "irregular", "same_tuple", "unknown_initiation", "long_flow"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			p := trafficProject(t, s)
			_, cursor, _ := s.begin(p.ID, false)
			start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
			var events []Event
			for n := 0; n < 7; n++ {
				at := start.Add(time.Duration(n) * 30 * time.Second)
				if mode == "irregular" && n >= 3 {
					at = at.Add(15 * time.Second)
				}
				raw := trafficEvent(t, n, at, 1000)
				if mode == "same_tuple" {
					raw = changeNetwork(t, raw, func(p map[string]any) { p["connection"].(map[string]any)["src_port"] = 50000 })
				}
				if mode == "unknown_initiation" {
					raw = changeNetwork(t, raw, func(p map[string]any) { delete(p, "connection_direction") })
				}
				if mode == "long_flow" {
					raw = changeNetwork(t, raw, func(p map[string]any) { p["end_time"] = at.Add(10 * time.Second).Format(time.RFC3339Nano) })
				}
				events = append(events, raw)
			}
			batch := analyzedSecurity(s, p, cursor.Run, events...)
			if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
				t.Fatal(err)
			}
			findings := trafficFindings(t, s, p.ID)
			if mode == "regular" {
				if len(findings) != 1 || findings[0].Rule != "potential_c2_beaconing" || findings[0].Score != 70 || findings[0].Occurrences != 1 || findings[0].Traffic.Samples != 6 || findings[0].Traffic.MedianMillis != 30000 {
					t.Fatal("periodicity evidence or episode count incorrect")
				}
			} else if len(findings) != 0 {
				t.Fatal("aggregation, reuse or irregular traffic produced beacon signal")
			}
			before := cursor
			if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil || cursor.TrafficChecked != before.TrafficChecked {
				t.Fatal("page replay inflated traffic counters")
			}
		})
	}
}

func TestTrafficVolumeUsesAdjacentCompletedBaselineWindows(t *testing.T) {
	for _, mode := range []string{"complete", "missing_window", "missing_bytes", "late_record"} {
		s := testStore(t)
		p := trafficProject(t, s)
		config := effectiveTraffic(p.Traffic)
		config.Beacon.Enabled = false
		config.Volume.MinMiB = 1
		p.Traffic = &config
		p, _ = s.Save(p.ID, p)
		_, cursor, _ := s.begin(p.ID, false)
		start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
		var events []Event
		for n := 0; n < 4; n++ {
			at := start.Add(time.Duration(n)*5*time.Minute + 10*time.Second)
			if mode == "missing_window" && n == 3 {
				at = at.Add(5 * time.Minute)
			}
			bytes := uint64(1 << 20)
			if n == 3 {
				bytes = 8 << 20
			}
			events = append(events, trafficEvent(t, n, at, bytes))
			if mode == "missing_bytes" && n == 1 {
				gap := trafficEvent(t, 50, at.Add(10*time.Second), 0)
				gap = changeNetwork(t, gap, func(p map[string]any) { delete(p, "bytes_sent") })
				events = append(events, gap)
			}
			if mode == "late_record" && n == 2 {
				events = append(events, trafficEvent(t, 51, start.Add(5*time.Minute+20*time.Second), 1024))
			}
		}
		batch := analyzedSecurity(s, p, cursor.Run, events...)
		if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
			t.Fatal(err)
		}
		findings := trafficFindings(t, s, p.ID)
		if mode != "complete" {
			if len(findings) != 0 {
				t.Fatal("missing baseline window was treated as zero traffic")
			}
		} else {
			if len(findings) != 1 || findings[0].Rule != "egress_volume_anomaly" || findings[0].Score != 65 || findings[0].Traffic.Bytes != 8<<20 || findings[0].Traffic.BaselineBytes != 1<<20 || findings[0].Traffic.BaselineWindows != 3 {
				t.Fatal("completed-window baseline comparison incorrect")
			}
		}
		if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
			t.Fatal(err)
		}
		if again := trafficFindings(t, s, p.ID); len(again) != len(findings) || len(again) > 0 && again[0].Occurrences != 1 {
			t.Fatal("EOF replay inflated anomaly count")
		}
	}
}

func TestTrafficAdapterBoundsMissingMetricsAndOldVersions(t *testing.T) {
	s := testStore(t)
	p := trafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	base := trafficEvent(t, 1, cursor.From.Truncate(5*time.Minute).Add(time.Hour), 1024)
	for _, change := range []func(map[string]any){
		func(p map[string]any) { p["bytes_sent"] = "-1" },
		func(p map[string]any) { p["bytes_sent"] = "18446744073709551615" },
		func(p map[string]any) { delete(p, "bytes_sent") },
	} {
		event := s.normalizeGCPEventForRun(p.ID, cursor.Run, changeNetwork(t, base, change))
		if !event.valid("gcp") || !event.VolumeUnassessed || event.Traffic != nil && event.Traffic.Volume {
			t.Fatal("invalid bytes became a volume measurement")
		}
	}
	for _, version := range []string{"infra-12", "infra-11", "infra-10"} {
		old := cursor.Run
		old.Rules = version
		if e := s.normalizeGCPEventForRun(p.ID, old, base); e.Traffic != nil || e.TrafficChecked || e.TrafficSkipped {
			t.Fatal("older run acquired traffic rules")
		}
	}
	invalid := effectiveTraffic(nil)
	invalid.Beacon.Connections = 3
	p.Traffic = &invalid
	if _, err := s.Save("", p); err == nil {
		t.Fatal("invalid bounded threshold accepted")
	}
}

func TestTrafficVolumeDeduplicationOverlapAndStateBounds(t *testing.T) {
	s := testStore(t)
	p := trafficProject(t, s)
	settings := effectiveTraffic(p.Traffic)
	settings.Beacon.Enabled = false
	settings.Volume.MinMiB = 1
	p.Traffic = &settings
	p, _ = s.Save(p.ID, p)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour + 10*time.Second)
	first := trafficEvent(t, 1, start, 1<<20)
	duplicate := first
	duplicate.InsertID = "duplicate-volume-record"
	if err := s.commit(p.ID, &cursor, Page{Next: "more"}, analyzedSecurity(s, p, cursor.Run, first, duplicate)); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		project, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		return project.Bucket([]byte("traffic")).ForEach(func(key, value []byte) error {
			var state trafficState
			if err := s.get(project.Bucket([]byte("traffic")), string(key), &state); err != nil {
				return err
			}
			if len(state.Pending) != 1 || state.Pending[0].Bytes != 1<<20 || len(state.Pending[0].Keys) != 1 {
				t.Fatal("repeated interval inflated sampled volume")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	overlap := trafficEvent(t, 1, start.Add(500*time.Millisecond), 1<<20)
	overlap.InsertID = "overlapping-record"
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, overlap)); err != nil || cursor.VolumeUnassessed == 0 {
		t.Fatal("overlap was used as a clean volume window")
	}
	if len(trafficFindings(t, s, p.ID)) != 0 {
		t.Fatal("overlap created an anomaly")
	}
	// A separate assessment bounds endpoint state, without unbounded eviction
	// or interpreting untracked endpoints as a clean result.
	p2 := trafficProject(t, s)
	_, second, _ := s.begin(p2.ID, false)
	var many []Event
	for n := 0; n <= maxTrafficGroups; n++ {
		raw := trafficEvent(t, n, start, 10)
		raw = changeNetwork(t, raw, func(p map[string]any) {
			p["connection"].(map[string]any)["dest_ip"] = fmt.Sprintf("8.8.%d.%d", n/250, n%250+1)
		})
		many = append(many, raw)
	}
	if err := s.commit(p2.ID, &second, Page{Next: "more"}, analyzedSecurity(s, p2, second.Run, many...)); err != nil || second.TrafficLimited != 1 {
		t.Fatal("endpoint-state limit not enforced")
	}
	p3 := delayedTrafficProject(t, s)
	_, third, _ := s.begin(p3.ID, false)
	var dense []Event
	for n := 0; n <= maxTrafficVolumeRecords; n++ {
		dense = append(dense, trafficEvent(t, n, start.Add(time.Duration(n)*time.Millisecond), 10))
	}
	if err := s.commit(p3.ID, &third, Page{}, analyzedSecurity(s, p3, third.Run, dense...)); err != nil || third.TrafficLimited != 1 || third.VolumeUnassessed == 0 {
		t.Fatal("per-window record cap did not invalidate the volume window")
	}
}

func TestTrafficCompletionClearsTransientStateAndKeepsFindings(t *testing.T) {
	s := testStore(t)
	p := trafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < 6; n++ {
		events = append(events, trafficEvent(t, n, start.Add(time.Duration(n)*30*time.Second), 1024))
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil {
		t.Fatal(err)
	}
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		if bucket.Bucket([]byte("traffic")) != nil {
			t.Fatal("completed analysis retained transient traffic state")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(trafficFindings(t, s, p.ID)) != 1 {
		t.Fatal("traffic cleanup deleted findings")
	}
}

func TestTrafficEncryptedAtomicRecoveryAndFrozenSettings(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := trafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < 6; n++ {
		events = append(events, trafficEvent(t, n, start.Add(time.Duration(n)*30*time.Second), 1024))
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "resume-traffic"}, analyzedSecurity(s, p, cursor.Run, events[:3]...)); err != nil {
		t.Fatal(err)
	}
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	batch := analyzedSecurity(s, p, cursor.Run, events[3:]...)
	bad := *batch[0].Security
	bad.Schema++
	invalid := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("bad-traffic"), Security: &bad})
	if s.commit(p.ID, &cursor, Page{Next: "bad"}, invalid) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("traffic state/finding/cursor failed atomic rollback")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.PageToken != "resume-traffic" || cursor.Traffic == nil {
		t.Fatal("traffic checkpoint not recovered")
	}
	forged := cursor
	changed := *cursor.Traffic
	changed.Beacon.JitterPercent++
	forged.Traffic = &changed
	if err := s.commit(p.ID, &forged, Page{}, nil); err == nil {
		t.Fatal("frozen traffic settings were mutable")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events[3:]...)); err != nil {
		t.Fatal(err)
	}
	if f := trafficFindings(t, s, p.ID); len(f) != 1 || f[0].Occurrences != 1 {
		t.Fatal("recovery lost periodicity or duplicated findings")
	}
	inspectReplayPrivacy(t, s, []string{"8.8.8.8", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "src_ip", "dest_ip", "bytes_sent"})
}

func TestTrafficMigrationPreservesPriorRecordsAndCheckpoint(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := trafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	raw := httpExposureEvent(t, cursor.Run)
	if err := s.commit(p.ID, &cursor, Page{Next: "prior-traffic-policy"}, analyzedSecurity(s, p, cursor.Run, raw)); err != nil {
		t.Fatal(err)
	}
	cursor.Rules, cursor.Traffic = "infra-12", nil
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint, record.NeedsAssessment = &cursor, false
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 19
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for key, value := range before {
		if key != s.fingerprint("project", p.ID) && !reflect.DeepEqual(value, after[key]) {
			t.Fatal("migration rewrote unrelated encrypted records")
		}
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 3 || !state.Projects[0].NeedsAssessment {
		t.Fatal("migration lost findings or assessment notice")
	}
	_, old, err := s.begin(p.ID, true)
	if err != nil || old.Rules != "infra-12" || old.Traffic != nil || old.PageToken != "prior-traffic-policy" {
		t.Fatal("migration changed prior frozen rules")
	}
}

func TestTrafficVolumeClosureRejectsInvalidNumericBounds(t *testing.T) {
	for _, change := range []func(*VolumeSettings){
		func(v *VolumeSettings) { v.BaselineWindows = 0 },
		func(v *VolumeSettings) { v.MinMiB = -1 },
		func(v *VolumeSettings) { v.Multiplier = -1 },
		func(v *VolumeSettings) { v.WindowSeconds = 0 },
	} {
		settings := effectiveTraffic(nil)
		change(&settings.Volume)
		state := trafficState{Version: 1, Volume: &trafficVolume{Epoch: 1, Bytes: 1}}
		before := state
		evaluator := trafficEvaluator{settings: settings}
		if evaluator.closeVolume("", &state) == nil || !reflect.DeepEqual(before, state) {
			t.Fatal("invalid numeric settings reached volume conversion or mutated state")
		}
	}
}
