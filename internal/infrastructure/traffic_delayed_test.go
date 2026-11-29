package infrastructure

import (
	"crypto/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func delayedTrafficEvent(t *testing.T, number int, at time.Time, delay time.Duration, bytes uint64) Event {
	t.Helper()
	raw := trafficEvent(t, number, at, bytes)
	raw.Timestamp = at.Add(time.Second + delay)
	return raw
}

func delayedTrafficProject(t *testing.T, s *Store) Project {
	t.Helper()
	p := trafficProject(t, s)
	settings := effectiveTraffic(p.Traffic)
	settings.Beacon.Enabled, settings.Volume.MinMiB = false, 1
	p.Traffic = &settings
	p, err := s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTrafficDelayedMeasurementsBuildBaselineInMeasurementOrder(t *testing.T) {
	for _, mode := range []string{"ordered", "reordered", "missing_window", "missing_metric", "overlap", "conflicting_duplicate", "spanning_interval", "too_late", "truncated", "tail_horizon"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			p := delayedTrafficProject(t, s)
			_, cursor, err := s.begin(p.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
			if mode == "tail_horizon" {
				cursor.To = start.Add(25 * time.Minute)
			}
			var events []Event
			for n := 0; n < 4; n++ {
				if mode == "missing_window" && n == 1 {
					continue
				}
				at := start.Add(time.Duration(n)*5*time.Minute + 10*time.Second)
				delay := 6 * time.Minute
				if mode == "reordered" && n == 0 {
					at = start.Add(4*time.Minute + 50*time.Second)
					delay = 9 * time.Minute
				}
				if mode == "too_late" && n == 1 {
					delay = 11 * time.Minute
				}
				bytes := uint64(1 << 20)
				if n == 3 {
					bytes = 8 << 20
				}
				raw := delayedTrafficEvent(t, n, at, delay, bytes)
				if mode == "missing_metric" && n == 1 {
					raw = changeNetwork(t, raw, func(p map[string]any) { delete(p, "bytes_sent") })
				}
				if mode == "spanning_interval" && n == 1 {
					raw = changeNetwork(t, raw, func(p map[string]any) {
						p["start_time"] = start.Add(4*time.Minute + 59*time.Second).Format(time.RFC3339Nano)
					})
				}
				events = append(events, raw)
				if n == 1 && mode == "overlap" {
					overlap := delayedTrafficEvent(t, n, at.Add(500*time.Millisecond), delay, bytes)
					overlap.InsertID = "overlap-delayed"
					events = append(events, overlap)
				}
				if n == 1 && mode == "conflicting_duplicate" {
					duplicate := changeNetwork(t, raw, func(p map[string]any) { p["bytes_sent"] = "9999999" })
					duplicate.InsertID = "conflicting-delayed"
					events = append(events, duplicate)
				}
			}
			slices.SortStableFunc(events, func(a, b Event) int { return a.Timestamp.Compare(b.Timestamp) })
			page := Page{}
			if mode == "truncated" {
				page.Next = "more-deliveries"
			}
			batch := analyzedSecurity(s, p, cursor.Run, events...)
			if err := s.commit(p.ID, &cursor, page, batch); err != nil {
				t.Fatal(err)
			}
			findings := trafficFindings(t, s, p.ID)
			positive := mode == "ordered" || mode == "reordered" || mode == "spanning_interval"
			if positive {
				baseline := uint64(1 << 20)
				if mode == "spanning_interval" {
					baseline = (4<<20 + 2) / 3
				}
				if len(findings) != 1 || findings[0].Rule != "egress_volume_anomaly" || findings[0].RuleVersion != 3 || findings[0].Score != 65 || findings[0].Traffic.BaselineBytes != baseline || findings[0].Traffic.Bytes != 8<<20 || cursor.TrafficVolumeWindows != 4 || cursor.TrafficVolumeComparisons != 1 || cursor.TrafficDelayed != 4 || findings[0].Traffic.ConservativeBounds != (mode == "spanning_interval") {
					t.Fatal("delayed/reordered measurements lost the baseline or changed priority evidence")
				}
			} else if len(findings) > 0 || cursor.TrafficVolumeComparisons != 0 {
				t.Fatal("incomplete, conflicting or late measurements created a clean comparison")
			}
			before := cursor
			if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.TrafficVolumeWindows != before.TrafficVolumeWindows || cursor.TrafficVolumeComparisons != before.TrafficVolumeComparisons || cursor.VolumeUnassessed != before.VolumeUnassessed || cursor.TrafficDelayed != before.TrafficDelayed {
				t.Fatal("delivery replay inflated volume counters")
			}
			inspectReplayPrivacy(t, s, []string{"8.8.8.8", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "src_ip", "dest_ip", "bytes_sent"})
		})
	}
}

func TestTrafficDelayedPendingWindowsRecoverAtomically(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := delayedTrafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < 4; n++ {
		bytes := uint64(1 << 20)
		if n == 3 {
			bytes = 16 << 20
		}
		events = append(events, delayedTrafficEvent(t, n, start.Add(time.Duration(n)*5*time.Minute+10*time.Second), 4*time.Minute, bytes))
	}
	spanAt := start.Add(4*time.Minute + 59*time.Second)
	span := delayedTrafficEvent(t, 50, spanAt, 6*time.Minute, 2<<20)
	span = changeNetwork(t, span, func(p map[string]any) { p["end_time"] = spanAt.Add(2 * time.Second).Format(time.RFC3339Nano) })
	span.Timestamp = spanAt.Add(2*time.Second + 6*time.Minute)
	events = append(events, span)
	slices.SortStableFunc(events, func(a, b Event) int { return a.Timestamp.Compare(b.Timestamp) })
	if err := s.commit(p.ID, &cursor, Page{Next: "recover-delayed"}, analyzedSecurity(s, p, cursor.Run, events[:3]...)); err != nil {
		t.Fatal(err)
	}
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	batch := analyzedSecurity(s, p, cursor.Run, events[3:]...)
	invalid := *batch[0].Security
	invalid.Schema++
	rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("bad-delayed-page"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{}, rejected) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("pending measurements, baseline, finding and cursor failed atomic rollback")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for name, value := range records {
		if strings.HasPrefix(name, "traffic/") && !reflect.DeepEqual(value, after[name]) {
			t.Fatal("recovery rewrote pending measurement ciphertext")
		}
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || !reflect.DeepEqual(before, cursor) {
		t.Fatal("recovery changed the frozen measurement policy or checkpoint")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil || cursor.Processed != 5 || cursor.TrafficVolumeComparisons != 1 || cursor.TrafficBounded != 1 || len(trafficFindings(t, s, p.ID)) != 1 {
		t.Fatal("recovery/page replay lost the delayed baseline or duplicated a finding")
	}
}

func TestTrafficDelayedPendingRecordCapIsBoundedAndIncomplete(t *testing.T) {
	s := testStore(t)
	p := delayedTrafficProject(t, s)
	settings := *p.Traffic
	settings.Volume.WindowSeconds = 60
	p.Traffic = &settings
	p, err := s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < maxTrafficPendingRecords+20; n++ {
		at := start.Add(time.Duration(n%10)*time.Minute + 10*time.Second)
		raw := trafficEvent(t, n, at, 1)
		raw.Timestamp = start.Add(10 * time.Minute)
		events = append(events, raw)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "bounded-delayed"}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil || cursor.TrafficLimited != 20 {
		t.Fatal("pending record cap did not exclude excess measurements")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		b := bucket.Bucket([]byte("traffic"))
		return b.ForEach(func(key, value []byte) error {
			var state trafficState
			if err := s.get(b, string(key), &state); err != nil {
				return err
			}
			count, incomplete := 0, 0
			for _, pending := range state.Pending {
				count += len(pending.Keys)
				if pending.Incomplete {
					incomplete++
				}
			}
			if !state.valid() || count != maxTrafficPendingRecords || len(state.Pending) > maxTrafficPendingWindows || incomplete == 0 {
				t.Fatal("pending measurement state exceeded its bound or hid incomplete coverage")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficDelayedWindowMigrationPreservesFrozenLegacyRun(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := delayedTrafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	cursor.Rules = "infra-13"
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
		meta.Schema = 20
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
	raw := trafficEvent(t, 1, start.Add(10*time.Second), 1<<20)
	if err := s.commit(p.ID, &cursor, Page{Next: "legacy-volume"}, analyzedSecurity(s, p, cursor.Run, raw)); err != nil {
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
	for name, value := range before {
		if name != s.fingerprint("project", p.ID) && !reflect.DeepEqual(value, after[name]) {
			t.Fatal("measurement-policy migration rewrote unrelated encrypted records")
		}
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || !state.Projects[0].NeedsAssessment {
		t.Fatal("policy migration did not request a fresh assessment")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-13" || cursor.PageToken != "legacy-volume" {
		t.Fatal("legacy rule/cursor did not survive migration")
	}
	delayed := delayedTrafficEvent(t, 2, start.Add(5*time.Minute+10*time.Second), 6*time.Minute, 1<<20)
	legacy := s.normalizeGCPEventForRun(p.ID, cursor.Run, delayed)
	if legacy.Traffic.Volume || !legacy.VolumeUnassessed {
		t.Fatal("legacy resumed run acquired measurement-time semantics")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, delayed)); err != nil {
		t.Fatal("legacy single-window state cannot resume")
	}
}
