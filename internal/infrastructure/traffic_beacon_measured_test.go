package infrastructure

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func measuredBeaconProject(t *testing.T, s *Store) Project {
	t.Helper()
	p := trafficProject(t, s)
	settings := *p.Traffic
	settings.Volume.Enabled = false
	p.Traffic = &settings
	p, err := s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTrafficMeasuredBeaconMigrationPreservesInfra15AndCredentials(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := measuredBeaconProject(t, s)
	connection, _, err := s.CloudConnection(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	connection.Mode, connection.CredentialJSON = "imported", []byte(rand.Text())
	p, err = s.SaveWithConnection(p.ID, p, connection, connection.Revision)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	cursor.Rules = "infra-15"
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
		meta.Schema = 22
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	start := cursor.From.Truncate(time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < 6; n++ {
		events = append(events, delayedTrafficEvent(t, n, start.Add(time.Duration(n)*120*time.Second), 6*time.Minute, 1024))
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "preserve-beacon-policy"}, analyzedSecurity(s, p, cursor.Run, events[:3]...)); err != nil {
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
	for name, ciphertext := range before {
		if name != s.fingerprint("project", p.ID) && !reflect.DeepEqual(ciphertext, after[name]) {
			t.Fatal("beacon migration rewrote credentials, findings or unrelated encrypted state")
		}
	}
	stored, _, err := s.CloudConnection(p.ID)
	if err != nil || !bytes.Equal(stored.CredentialJSON, connection.CredentialJSON) {
		t.Fatal("beacon migration changed saved credentials")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-15" || cursor.PageToken != "preserve-beacon-policy" {
		t.Fatal("beacon migration changed the frozen run")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil || cursor.BeaconEvaluated != 0 || len(trafficFindings(t, s, p.ID)) != 0 {
		t.Fatal("resumed infra-15 run acquired measurement-time beacon semantics")
	}
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	_, current, err := s.begin(p.ID, false)
	if err != nil || current.Rules != RulesVersion {
		t.Fatal("fresh run did not adopt the current beacon policy")
	}
	if err := s.commit(p.ID, &current, Page{}, analyzedSecurity(s, p, current.Run, events...)); err != nil || current.BeaconEvaluated != 6 || len(trafficFindings(t, s, p.ID)) != 1 {
		t.Fatal("fresh assessment did not recover the delayed measurement-time pattern")
	}
}

func TestTrafficMeasuredBeaconRetainsTheEntireMeasurementWindow(t *testing.T) {
	s := testStore(t)
	p := measuredBeaconProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < 6; n++ {
		events = append(events, delayedTrafficEvent(t, n, start.Add(time.Duration(n)*120*time.Second), 6*time.Minute, 1024))
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil {
		t.Fatal(err)
	}
	findings := trafficFindings(t, s, p.ID)
	if len(findings) != 1 || findings[0].Traffic.MedianMillis != 120000 || findings[0].Traffic.Samples != 6 || cursor.BeaconPeak != 6 {
		t.Fatal("delivery delay removed eligible connections at the measurement-window boundary")
	}
}

func TestTrafficMeasuredBeaconPendingStateRecoversAtomically(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := measuredBeaconProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n < 6; n++ {
		events = append(events, delayedTrafficEvent(t, n, start.Add(time.Duration(n)*120*time.Second), 6*time.Minute, 1024))
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "recover-measured-beacons"}, analyzedSecurity(s, p, cursor.Run, events[:3]...)); err != nil || cursor.BeaconPending != 2 || cursor.BeaconEvaluated != 1 {
		t.Fatal("eligible measurements did not remain pending")
	}
	before, encrypted := cursor, encryptedProjectRecords(t, s, p.ID)
	batch := analyzedSecurity(s, p, cursor.Run, events[3:]...)
	bad := *batch[0].Security
	bad.Schema++
	rejected := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("bad-measured-beacon"), Security: &bad})
	if s.commit(p.ID, &cursor, Page{}, rejected) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(encrypted, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("pending measurements, findings or checkpoint escaped atomic rollback")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	after := encryptedProjectRecords(t, s, p.ID)
	for name, value := range encrypted {
		if strings.HasPrefix(name, "traffic/") && !reflect.DeepEqual(value, after[name]) {
			t.Fatal("recovery rewrote pending connection ciphertext")
		}
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || !reflect.DeepEqual(before, cursor) {
		t.Fatal("measurement-time beacon checkpoint did not recover")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil || cursor.BeaconEvaluated != 6 || cursor.BeaconPending != 0 || cursor.Processed != 6 || len(trafficFindings(t, s, p.ID)) != 1 {
		t.Fatal("resume/replay lost measurement times or duplicated beacon evidence")
	}
	inspectReplayPrivacy(t, s, []string{"8.8.8.8", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "src_ip", "dest_ip"})
}

func TestTrafficMeasuredBeaconCapsDoNotSelectARegularSubset(t *testing.T) {
	s := testStore(t)
	p := measuredBeaconProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(time.Minute).Add(time.Hour)
	var events []Event
	for n := 0; n <= maxTrafficSamples; n++ {
		events = append(events, delayedTrafficEvent(t, n, start.Add(time.Duration(n)*time.Millisecond), 6*time.Minute, 1024))
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, events...)); err != nil || cursor.TrafficLimited != 1 || cursor.BeaconExcluded != maxTrafficSamples+1 || cursor.BeaconPending != 0 || len(trafficFindings(t, s, p.ID)) != 0 {
		t.Fatal("bounded pending-state overflow fabricated periodicity or hid exclusions")
	}
}

func TestTrafficMeasuredBeaconHandlesDeliveryDelayWithoutFalsePeriodicity(t *testing.T) {
	for _, mode := range []string{"delayed_regular", "reordered_regular", "delivery_only_regular", "late_intervening_connection", "duplicate_tuple", "too_late", "future_measurement", "missing_time", "truncated", "incomplete_tail", "boundary_tail"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			p := measuredBeaconProject(t, s)
			_, cursor, _ := s.begin(p.ID, false)
			start := cursor.From.Truncate(time.Minute).Add(time.Hour)
			if mode == "incomplete_tail" {
				cursor.To = start.Add(10 * time.Minute)
			}
			if mode == "boundary_tail" {
				cursor.To = start.Add(12*time.Minute + 30*time.Second)
			}
			var events []Event
			for n := 0; n < 6; n++ {
				at, delay := start.Add(time.Duration(n)*30*time.Second), 7*time.Minute
				if mode == "reordered_regular" {
					delay = time.Duration(9-n) * time.Minute
				}
				if mode == "delivery_only_regular" {
					at = at.Add(time.Duration(n%2) * 13 * time.Second)
				}
				if mode == "too_late" && n == 3 {
					delay = 11 * time.Minute
				}
				raw := delayedTrafficEvent(t, n, at, delay, 1024)
				if mode == "delivery_only_regular" {
					raw.Timestamp = start.Add(7*time.Minute + time.Duration(n)*30*time.Second)
				}
				if mode == "duplicate_tuple" {
					raw = changeNetwork(t, raw, func(p map[string]any) { p["connection"].(map[string]any)["src_port"] = 50000 })
				}
				if mode == "future_measurement" && n == 3 {
					raw = changeNetwork(t, raw, func(p map[string]any) {
						p["start_time"] = raw.Timestamp.Add(time.Second).Format(time.RFC3339Nano)
						p["end_time"] = raw.Timestamp.Add(2 * time.Second).Format(time.RFC3339Nano)
					})
				}
				if mode == "missing_time" && n == 3 {
					raw = changeNetwork(t, raw, func(p map[string]any) { delete(p, "start_time") })
				}
				events = append(events, raw)
			}
			if mode == "late_intervening_connection" {
				events = append(events, delayedTrafficEvent(t, 80, start.Add(75*time.Second), 9*time.Minute, 1024))
			}
			slices.SortStableFunc(events, func(a, b Event) int { return a.Timestamp.Compare(b.Timestamp) })
			for _, raw := range events {
				if err := s.commit(p.ID, &cursor, Page{Next: "beacon-deliveries"}, analyzedSecurity(s, p, cursor.Run, raw)); err != nil {
					t.Fatal(err)
				}
				if len(trafficFindings(t, s, p.ID)) > 0 {
					t.Fatal("connection timing was assessed before the delivery watermark")
				}
			}
			if mode != "truncated" {
				if err := s.commit(p.ID, &cursor, Page{}, nil); err != nil {
					t.Fatal(err)
				}
			}
			findings := trafficFindings(t, s, p.ID)
			positive := mode == "delayed_regular" || mode == "reordered_regular"
			if positive {
				if len(findings) != 1 || findings[0].Rule != "potential_c2_beaconing" || findings[0].RuleVersion != 2 || findings[0].Score != 70 || findings[0].Occurrences != 1 || findings[0].Traffic.MedianMillis != 30000 || !findings[0].LastSeen.Equal(start.Add(150*time.Second)) || cursor.BeaconEvaluated != 6 || cursor.BeaconComparisons != 1 || cursor.BeaconPeak != 6 {
					t.Fatal("delayed/reordered measurement periodicity or priority evidence is incorrect")
				}
			} else if len(findings) > 0 {
				t.Fatal("delivery cadence, ambiguity or incomplete measurements created a beacon signal")
			}
			before := cursor
			page := Page{}
			if mode == "truncated" {
				page.Next = "beacon-deliveries"
			}
			if err := s.commit(p.ID, &cursor, page, analyzedSecurity(s, p, cursor.Run, events...)); err != nil || cursor.BeaconEvaluated != before.BeaconEvaluated || cursor.BeaconComparisons != before.BeaconComparisons || cursor.BeaconPending != before.BeaconPending || cursor.BeaconExcluded != before.BeaconExcluded {
				t.Fatal("page replay inflated measurement-time beacon counters")
			}
			inspectReplayPrivacy(t, s, []string{"8.8.8.8", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "src_ip", "dest_ip"})
		})
	}
}

func TestTrafficMeasuredBeaconKeepsWatermarkTimestampTiesAcrossPages(t *testing.T) {
	s := testStore(t)
	p := measuredBeaconProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	start := cursor.From.Truncate(time.Minute).Add(time.Hour)
	var regular []Event
	for n := 0; n < 6; n++ {
		raw := trafficEvent(t, n, start.Add(time.Duration(n)*30*time.Second), 1024)
		raw.Timestamp = start.Add(10 * time.Minute)
		regular = append(regular, raw)
	}
	if err := s.commit(p.ID, &cursor, Page{Next: "same-delivery-time"}, analyzedSecurity(s, p, cursor.Run, regular...)); err != nil || cursor.BeaconEvaluated != 0 {
		t.Fatal("a maximum-delay timestamp tie was finalized before its later page")
	}
	irregular := trafficEvent(t, 80, start.Add(75*time.Second), 1024)
	irregular.Timestamp = start.Add(10 * time.Minute)
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, irregular)); err != nil || len(trafficFindings(t, s, p.ID)) > 0 || cursor.BeaconEvaluated != 7 {
		t.Fatal("same-delivery-time page ordering created false periodicity")
	}
}
