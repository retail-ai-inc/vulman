package infrastructure

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/cloudconnection"
)

func TestTrafficSpanningBoundsNeverGuessByteAllocation(t *testing.T) {
	for _, mode := range []string{"upper_baseline_blocks_false_spike", "lower_bound_proves_spike", "current_upper_alone_is_not_spike", "unknown_bytes", "overlapping_spans", "round_upper_baseline_up"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			p := delayedTrafficProject(t, s)
			_, cursor, _ := s.begin(p.ID, false)
			start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
			var events []Event
			for n := 0; n < 4; n++ {
				bytes := uint64(1 << 20)
				if mode == "round_upper_baseline_up" && n == 2 {
					bytes++
				}
				if n == 3 {
					bytes = 8 << 20
					if mode == "lower_bound_proves_spike" {
						bytes = 12 << 20
					}
					if mode == "current_upper_alone_is_not_spike" {
						bytes = 1 << 20
					}
					if mode == "round_upper_baseline_up" {
						bytes = 4<<20 + 1
					}
				}
				events = append(events, delayedTrafficEvent(t, n, start.Add(time.Duration(n)*5*time.Minute+10*time.Second), 6*time.Minute, bytes))
			}
			if mode != "round_upper_baseline_up" {
				at, bytes := start.Add(9*time.Minute+59*time.Second), uint64(2<<20)
				if mode == "current_upper_alone_is_not_spike" {
					at, bytes = start.Add(19*time.Minute+59*time.Second), 64<<20
				}
				span := delayedTrafficEvent(t, 50, at, 6*time.Minute, bytes)
				span = changeNetwork(t, span, func(p map[string]any) { p["end_time"] = at.Add(2 * time.Second).Format(time.RFC3339Nano) })
				span.Timestamp = at.Add(2*time.Second + 6*time.Minute)
				if mode == "unknown_bytes" {
					span = changeNetwork(t, span, func(p map[string]any) { delete(p, "bytes_sent") })
				}
				events = append(events, span)
				if mode == "overlapping_spans" {
					overlap := changeNetwork(t, span, func(p map[string]any) {
						p["start_time"] = at.Add(time.Second).Format(time.RFC3339Nano)
						p["end_time"] = at.Add(3 * time.Second).Format(time.RFC3339Nano)
					})
					overlap.InsertID = "overlapping-bounded-interval"
					overlap.Timestamp = span.Timestamp.Add(time.Second)
					events = append(events, overlap)
				}
			}
			slices.SortStableFunc(events, func(a, b Event) int { return a.Timestamp.Compare(b.Timestamp) })
			batch := analyzedSecurity(s, p, cursor.Run, events...)
			if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil {
				t.Fatal(err)
			}
			findings := trafficFindings(t, s, p.ID)
			if mode == "lower_bound_proves_spike" {
				if len(findings) != 1 || findings[0].RuleVersion != 3 || findings[0].Score != 65 || !findings[0].Traffic.ConservativeBounds || findings[0].Traffic.Bytes != 12<<20 || findings[0].Traffic.BytesUpper != 12<<20 || findings[0].Traffic.BaselineBytes != (7<<20+2)/3 {
					t.Fatal("conservative lower-current/upper-baseline proof or priority is incorrect")
				}
			} else if len(findings) != 0 {
				t.Fatal("uncertain allocation, missing data, overlap or downward rounding created a spike")
			}
			before := cursor
			if err := s.commit(p.ID, &cursor, Page{}, batch); err != nil || cursor.TrafficBounded != before.TrafficBounded || cursor.TrafficDelayed != before.TrafficDelayed || cursor.TrafficVolumeComparisons != before.TrafficVolumeComparisons || cursor.VolumeUnassessed != before.VolumeUnassessed {
				t.Fatal("replay inflated bounded observations or comparisons")
			}
			inspectReplayPrivacy(t, s, []string{"8.8.8.8", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "src_ip", "dest_ip", "bytes_sent"})
		})
	}
}

func TestTrafficBoundsMigrationPreservesInfra14PendingStateAndCredentials(t *testing.T) {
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
	previous, _, err := s.CloudConnection(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	connection := cloudconnection.Default("gcp")
	connection.Owner, connection.Project = p.ID, p.CloudProject
	connection.Mode, connection.CredentialJSON = "imported", []byte(rand.Text())
	p, err = s.SaveWithConnection(p.ID, p, connection, previous.Revision)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	cursor.Rules = "infra-14"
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
		meta.Schema = 21
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	start := cursor.From.Truncate(5 * time.Minute).Add(time.Hour)
	first := delayedTrafficEvent(t, 1, start.Add(10*time.Second), 6*time.Minute, 1<<20)
	if err := s.commit(p.ID, &cursor, Page{Next: "preserve-measured-state"}, analyzedSecurity(s, p, cursor.Run, first)); err != nil {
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
			t.Fatal("bounds migration rewrote pending intervals, credentials or unrelated encrypted records")
		}
	}
	stored, _, err := s.CloudConnection(p.ID)
	if err != nil || !bytes.Equal(stored.CredentialJSON, connection.CredentialJSON) {
		t.Fatal("bounds migration changed the saved connection")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-14" || cursor.PageToken != "preserve-measured-state" {
		t.Fatal("bounds migration changed the frozen checkpoint")
	}
	at := start.Add(9*time.Minute + 59*time.Second)
	span := delayedTrafficEvent(t, 2, at, 6*time.Minute, 1<<20)
	span = changeNetwork(t, span, func(p map[string]any) { p["end_time"] = at.Add(2 * time.Second).Format(time.RFC3339Nano) })
	span.Timestamp = at.Add(2*time.Second + 6*time.Minute)
	legacy := s.normalizeGCPEventForRun(p.ID, cursor.Run, span)
	if legacy.Traffic == nil || legacy.Traffic.VolumeBounded || legacy.Traffic.Volume || !legacy.VolumeUnassessed {
		t.Fatal("infra-14 acquired a new byte-allocation policy on resume")
	}
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, span)); err != nil {
		t.Fatal("legacy pending measurement windows could not resume")
	}
}

func TestTrafficConnectionOnlyRecordsDoNotInventZeroByteSamples(t *testing.T) {
	for _, mode := range []string{"strict_connection_event", "packets_present", "null_bytes", "rtt_present", "unknown_initiation", "non_instantaneous", "too_late"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			p := delayedTrafficProject(t, s)
			_, cursor, _ := s.begin(p.ID, false)
			at := cursor.From.Truncate(5 * time.Minute).Add(time.Hour + 10*time.Second)
			raw := delayedTrafficEvent(t, 1, at, 6*time.Minute, 0)
			raw = changeNetwork(t, raw, func(p map[string]any) {
				delete(p, "bytes_sent")
				p["end_time"] = at.Format(time.RFC3339Nano)
				switch mode {
				case "packets_present":
					p["packets_sent"] = "0"
				case "null_bytes":
					p["bytes_sent"] = nil
				case "rtt_present":
					p["rtt_msec"] = "0"
				case "unknown_initiation":
					delete(p, "connection_direction")
				case "non_instantaneous":
					p["end_time"] = at.Add(time.Second).Format(time.RFC3339Nano)
				}
			})
			if mode == "too_late" {
				raw.Timestamp = at.Add(11 * time.Minute)
			}
			e := s.normalizeGCPEventForRun(p.ID, cursor.Run, raw)
			if !e.valid("gcp") || e.Traffic == nil || e.Traffic.ConnectionOnly != (mode == "strict_connection_event") || e.Traffic.Volume || e.VolumeUnassessed == (mode == "strict_connection_event") {
				t.Fatal("missing metrics became an invented zero-byte observation or a false connection-only classification")
			}
			if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, raw)); err != nil || cursor.TrafficVolumeWindows != 0 || cursor.TrafficVolumeComparisons != 0 {
				t.Fatal("connection evidence became a throughput baseline")
			}
		})
	}
}

func TestTrafficBoundedIntervalsRespectSpanBudgetAndStateCap(t *testing.T) {
	s := testStore(t)
	p := delayedTrafficProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Truncate(5 * time.Minute).Add(time.Hour + 4*time.Minute + 59*time.Second)
	for _, duration := range []time.Duration{2 * time.Second, 5 * time.Minute, 5*time.Minute + time.Second} {
		raw := trafficEvent(t, 1, at, 100)
		raw = changeNetwork(t, raw, func(p map[string]any) { p["end_time"] = at.Add(duration).Format(time.RFC3339Nano) })
		raw.Timestamp = at.Add(duration + 6*time.Minute)
		e := s.normalizeGCPEventForRun(p.ID, cursor.Run, raw)
		if !e.valid("gcp") || e.Traffic == nil || e.Traffic.VolumeBounded != (duration <= 5*time.Minute) || e.Traffic.Volume != (duration <= 5*time.Minute) {
			t.Fatal("spanning observation escaped its bounded interval allowance")
		}
	}
	for _, value := range []uint64{0, 1, maxTrafficBytes} {
		evidence := TrafficEvidence{Kind: "egress_volume", Samples: 1, Seconds: 300, Bytes: value, BytesUpper: value, BaselineBytes: 1, BaselineWindows: 3, Multiplier: 4, ConservativeBounds: true}
		if !evidence.valid() {
			t.Fatalf("valid numeric bound rejected: %d", value)
		}
		if value < maxTrafficBytes {
			evidence.Bytes = value + 1
			if evidence.valid() {
				t.Fatal("lower bound exceeded upper bound")
			}
		}
	}
}
