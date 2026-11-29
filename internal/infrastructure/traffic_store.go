package infrastructure

import (
	"slices"
	"sort"
	"time"

	bolt "go.etcd.io/bbolt"
)

const maxTrafficGroups = 512
const maxTrafficSamples = 128
const maxTrafficVolumeRecords = 256
const maxTrafficPendingWindows = 12
const maxTrafficPendingRecords = 1024

type trafficConnection struct {
	Key string    `json:"key"`
	At  time.Time `json:"at"`
}

type trafficVolume struct {
	Epoch      int64             `json:"epoch"`
	Bytes      uint64            `json:"bytes"`
	Keys       []string          `json:"keys"`
	Intervals  []trafficInterval `json:"intervals"`
	Incomplete bool              `json:"incomplete"`
	Upper      uint64            `json:"upper_bytes,omitempty"`
	Bounded    bool              `json:"bounded,omitempty"`
}

type trafficInterval struct {
	Flow  string    `json:"flow"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Bytes uint64    `json:"bytes,omitempty"`
}

type trafficBaseline struct {
	Epoch   int64  `json:"epoch"`
	Bytes   uint64 `json:"bytes"`
	Bounded bool   `json:"bounded,omitempty"`
}

type trafficState struct {
	Version              int                 `json:"version"`
	Group                string              `json:"group"`
	At                   time.Time           `json:"at"`
	Connections          []trafficConnection `json:"connections"`
	Above                bool                `json:"above"`
	Volume               *trafficVolume      `json:"volume,omitempty"`
	History              []trafficBaseline   `json:"history"`
	Closed               *int64              `json:"closed,omitempty"`
	Pending              []trafficVolume     `json:"pending,omitempty"`
	InvalidThrough       *int64              `json:"invalid_through,omitempty"`
	PendingBeacon        []trafficConnection `json:"beacon_pending,omitempty"`
	BeaconClosed         time.Time           `json:"beacon_closed,omitempty"`
	BeaconInvalidThrough time.Time           `json:"beacon_invalid_through,omitempty"`
}

func (s trafficState) valid() bool {
	if s.Version < 1 || s.Version > 4 || s.At.IsZero() || !validFingerprint(s.Group) || len(s.Connections) > maxTrafficSamples || len(s.History) > 12 || len(s.Pending) > maxTrafficPendingWindows || s.Version == 1 && (len(s.Pending) > 0 || s.InvalidThrough != nil) || s.Version >= 2 && s.Volume != nil || len(s.PendingBeacon) > maxTrafficSamples || s.Version < 4 && (len(s.PendingBeacon) > 0 || !s.BeaconClosed.IsZero() || !s.BeaconInvalidThrough.IsZero()) {
		return false
	}
	keys := map[string]bool{}
	for n, c := range s.Connections {
		if !validFingerprint(c.Key) || c.At.IsZero() || keys[c.Key] || n > 0 && c.At.Before(s.Connections[n-1].At) {
			return false
		}
		keys[c.Key] = true
	}
	keys = map[string]bool{}
	for n, c := range s.PendingBeacon {
		if !validFingerprint(c.Key) || c.At.IsZero() || keys[c.Key] || c.At.Before(s.BeaconClosed) || n > 0 && c.At.Before(s.PendingBeacon[n-1].At) {
			return false
		}
		keys[c.Key] = true
	}
	for n, h := range s.History {
		if h.Bytes > maxTrafficBytes || s.Version < 3 && h.Bounded || n > 0 && h.Epoch != s.History[n-1].Epoch+1 {
			return false
		}
	}
	if s.Volume != nil {
		if s.Volume.Bytes > maxTrafficBytes || len(s.Volume.Keys) > maxTrafficVolumeRecords || len(s.Volume.Intervals) != len(s.Volume.Keys) || s.Closed != nil && s.Volume.Epoch <= *s.Closed {
			return false
		}
		for _, interval := range s.Volume.Intervals {
			if !validFingerprint(interval.Flow) || interval.Start.IsZero() || interval.End.Before(interval.Start) {
				return false
			}
		}
		keys = map[string]bool{}
		for _, key := range s.Volume.Keys {
			if !validFingerprint(key) || keys[key] {
				return false
			}
			keys[key] = true
		}
	}
	count := 0
	for i, v := range s.Pending {
		if s.Closed != nil && v.Epoch <= *s.Closed || i > 0 && v.Epoch <= s.Pending[i-1].Epoch || v.Bytes > maxTrafficBytes || len(v.Keys) > maxTrafficVolumeRecords || len(v.Keys) != len(v.Intervals) || s.Version < 3 && (v.Upper != 0 || v.Bounded) || s.Version >= 3 && (v.Upper < v.Bytes || v.Upper > maxTrafficBytes || !v.Bounded && v.Upper != v.Bytes) {
			return false
		}
		seen := map[string]bool{}
		var total uint64
		for j, interval := range v.Intervals {
			if !validFingerprint(v.Keys[j]) || seen[v.Keys[j]] || !validFingerprint(interval.Flow) || interval.Start.IsZero() || interval.End.Before(interval.Start) || interval.Bytes > maxTrafficBytes-total {
				return false
			}
			seen[v.Keys[j]] = true
			total += interval.Bytes
		}
		if s.Version < 3 && total != v.Bytes || s.Version >= 3 && total != v.Upper {
			return false
		}
		count += len(v.Keys)
	}
	return count <= maxTrafficPendingRecords
}

type trafficEvaluator struct {
	store     *Store
	root      *bolt.Bucket
	cursor    *checkpoint
	project   string
	provider  string
	settings  TrafficSettings
	publisher *findingPublisher
	groups    int
	loaded    bool
}

func (t *trafficEvaluator) publish(group, ruleID string, at time.Time, evidence TrafficEvidence, continuing bool) error {
	if !evidence.valid() {
		return publicError("response")
	}
	rule, _ := detectionRule(ruleID)
	if measurementTrafficRun(t.cursor.Rules) && ruleID == "egress_volume_anomaly" {
		rule.Version = 2
		if boundedTrafficRun(t.cursor.Rules) {
			rule.Version = 3
		}
	}
	if t.cursor.Rules == RulesVersion && ruleID == "potential_c2_beaconing" {
		rule.Version = 2
	}
	event := SecurityEvent{Time: at, ResourceKey: group}
	finding := t.store.findingForRule(t.project, t.cursor.ID, event, rule, "")
	finding.Traffic = &evidence
	if continuing {
		finding.Occurrences = 0
	}
	return t.publisher.publish([]Finding{finding})
}

func (t *trafficEvaluator) evaluate(event SecurityEvent) error {
	if !event.valid(t.provider) {
		return publicError("response")
	}
	if event.Traffic == nil {
		return nil
	}
	if event.Traffic.ConnectionOnly && !event.Traffic.Beacon && !event.Traffic.BeaconGap {
		return nil
	}
	if t.root == nil || validateTraffic(t.settings) != nil {
		return publicError("unavailable")
	}
	if !t.loaded {
		t.groups = t.root.Stats().KeyN
		t.loaded = true
	}
	o := event.Traffic
	key := t.store.fingerprint("traffic-state", t.project, t.cursor.ID, o.GroupKey)
	version := 1
	if measurementTrafficRun(t.cursor.Rules) {
		version = 2
	}
	if boundedTrafficRun(t.cursor.Rules) {
		version = 3
	}
	if t.cursor.Rules == RulesVersion {
		version = 4
	}
	state := trafficState{Version: version, Group: o.GroupKey}
	if t.root.Get([]byte(key)) != nil {
		if err := t.store.get(t.root, key, &state); err != nil {
			return err
		}
		if !state.valid() || state.Version != version || state.Group != o.GroupKey {
			return publicError("unavailable")
		}
	} else {
		if t.groups >= maxTrafficGroups {
			t.cursor.TrafficLimited++
			return nil
		}
		t.groups++
	}
	if !state.At.IsZero() && o.At.Before(state.At) {
		t.cursor.TrafficLate++
		// A late observation can change a prior baseline or interval pattern.
		// Relearn conservatively rather than compare against known gaps.
		state.History, state.Connections, state.Above = nil, nil, false
		if state.Volume != nil {
			state.Volume.Incomplete = true
		}
		for i := range state.Pending {
			state.Pending[i].Incomplete = true
		}
		if version >= 2 {
			t.invalidateDelayedVolumes(&state, state.At.Unix()/int64(t.settings.Volume.WindowSeconds))
		}
		if version == 4 {
			t.invalidateBeacon(&state, state.At)
		}
		return t.store.put(t.root, key, state)
	}
	state.At = o.At
	if version == 4 && t.settings.Beacon.Enabled {
		if err := t.measuredBeacon(&state, *o); err != nil {
			return err
		}
	} else if o.Beacon && t.settings.Beacon.Enabled {
		if err := t.beacon(o.GroupKey, &state, *o); err != nil {
			return err
		}
	}
	if version >= 2 {
		if err := t.delayedVolume(&state, *o); err != nil {
			return err
		}
		return t.store.put(t.root, key, state)
	}
	if o.VolumeGap {
		state.History = nil
		if state.Volume != nil {
			state.Volume.Incomplete = true
		}
	}
	if (o.Volume || o.VolumeGap) && t.settings.Volume.Enabled {
		epoch := o.At.Unix() / int64(t.settings.Volume.WindowSeconds)
		if state.Closed != nil && epoch <= *state.Closed {
			t.cursor.TrafficLate++
			return t.store.put(t.root, key, state)
		}
		if state.Volume != nil && state.Volume.Epoch != epoch {
			if err := t.closeVolume(o.GroupKey, &state); err != nil {
				return err
			}
		}
		if state.Volume == nil {
			state.Volume = &trafficVolume{Epoch: epoch}
		}
		v := state.Volume
		if o.VolumeGap {
			v.Incomplete = true
			return t.store.put(t.root, key, state)
		}
		if !slices.Contains(v.Keys, o.SampleKey) {
			for _, interval := range v.Intervals {
				if interval.Flow == o.ConnectionKey && o.Start.Before(interval.End) && interval.Start.Before(o.End) {
					v.Incomplete = true
					t.cursor.VolumeUnassessed++
					return t.store.put(t.root, key, state)
				}
			}
			if len(v.Keys) >= maxTrafficVolumeRecords || o.Bytes > maxTrafficBytes-v.Bytes {
				v.Incomplete = true
				t.cursor.TrafficLimited++
			} else {
				v.Keys = append(v.Keys, o.SampleKey)
				v.Intervals = append(v.Intervals, trafficInterval{Flow: o.ConnectionKey, Start: o.Start, End: o.End})
				v.Bytes += o.Bytes
			}
		}
	}
	return t.store.put(t.root, key, state)
}

func (t *trafficEvaluator) beacon(group string, state *trafficState, o TrafficObservation) error {
	config := t.settings.Beacon
	cutoff := o.At.Add(-time.Duration(config.WindowSeconds) * time.Second)
	state.Connections = slices.DeleteFunc(state.Connections, func(c trafficConnection) bool {
		if t.cursor.Rules == RulesVersion {
			return c.At.Before(cutoff)
		}
		return !c.At.After(cutoff)
	})
	if slices.ContainsFunc(state.Connections, func(c trafficConnection) bool { return c.Key == o.ConnectionKey }) {
		return nil
	}
	if t.cursor.Rules == RulesVersion && len(state.Connections) >= maxTrafficSamples {
		t.cursor.TrafficLimited++
		t.cursor.BeaconExcluded++
		t.invalidateBeacon(state, state.At)
		return nil
	}
	state.Connections = append(state.Connections, trafficConnection{o.ConnectionKey, o.Start})
	if t.cursor.Rules == RulesVersion {
		t.cursor.BeaconEvaluated++
		t.cursor.BeaconPeak = max(t.cursor.BeaconPeak, len(state.Connections))
	}
	sort.Slice(state.Connections, func(i, j int) bool { return state.Connections[i].At.Before(state.Connections[j].At) })
	if len(state.Connections) > maxTrafficSamples {
		state.Connections = state.Connections[len(state.Connections)-maxTrafficSamples:]
	}
	wasAbove := state.Above
	state.Above = false
	if len(state.Connections) < config.Connections {
		return nil
	}
	if t.cursor.Rules == RulesVersion {
		t.cursor.BeaconComparisons++
	}
	samples := state.Connections[len(state.Connections)-config.Connections:]
	if samples[0].At.Before(cutoff) {
		return nil
	}
	var gaps []int64
	for i := 1; i < len(samples); i++ {
		gap := samples[i].At.Sub(samples[i-1].At).Nanoseconds()
		if gap < int64(time.Duration(config.MinIntervalSeconds)*time.Second) {
			return nil
		}
		gaps = append(gaps, gap)
	}
	ordered := slices.Clone(gaps)
	slices.Sort(ordered)
	median := ordered[len(ordered)/2]
	for _, gap := range gaps {
		delta := gap - median
		if delta < 0 {
			delta = -delta
		}
		if delta*100 > median*int64(config.JitterPercent) {
			return nil
		}
	}
	state.Above = true
	evidence := TrafficEvidence{Kind: "periodic_outbound", Samples: len(samples), Seconds: config.WindowSeconds, MedianMillis: int(median / int64(time.Millisecond)), JitterPercent: config.JitterPercent}
	evidence.MeasurementTime = t.cursor.Rules == RulesVersion
	return t.publish(group, "potential_c2_beaconing", o.At, evidence, wasAbove)
}

func (t *trafficEvaluator) closeVolume(group string, state *trafficState) error {
	v := state.Volume
	if v == nil {
		return nil
	}
	config := t.settings.Volume
	windows, minimum, multiplier := config.BaselineWindows, config.MinMiB, config.Multiplier
	// Validate locally as well as at project/run boundaries: EOF closure also
	// reaches this path, and the conversions and arithmetic must remain bounded.
	if windows < 2 || windows > 12 || minimum < 1 || minimum > 1048576 || multiplier < 2 || multiplier > 20 || config.WindowSeconds < 60 || config.WindowSeconds > 3600 {
		return publicError("unavailable")
	}
	state.Closed = &v.Epoch
	state.Volume = nil
	start := time.Unix(v.Epoch*int64(config.WindowSeconds), 0).UTC()
	end := start.Add(time.Duration(config.WindowSeconds) * time.Second)
	if v.Incomplete || start.Before(t.cursor.From) || end.After(t.cursor.To) {
		state.History = nil
		t.cursor.VolumeUnassessed++
		return nil
	}
	if measurementTrafficRun(t.cursor.Rules) {
		t.cursor.TrafficVolumeWindows++
	}
	if len(state.History) > 0 && state.History[len(state.History)-1].Epoch+1 != v.Epoch {
		state.History = nil
	}
	if len(state.History) >= config.BaselineWindows {
		var total uint64
		bounded := v.Bounded
		for _, h := range state.History[len(state.History)-config.BaselineWindows:] {
			total += h.Bytes
			bounded = bounded || h.Bounded
		}
		baseline := total / uint64(windows)
		if boundedTrafficRun(t.cursor.Rules) && total%uint64(windows) != 0 {
			// Round an upper baseline upward, never toward a smaller threshold.
			baseline++
		}
		if measurementTrafficRun(t.cursor.Rules) && baseline > 0 {
			t.cursor.TrafficVolumeComparisons++
		}
		if baseline == 0 {
			t.cursor.TrafficWarmup++
		}
		if baseline > 0 && v.Bytes >= uint64(minimum)<<20 && v.Bytes >= baseline*uint64(multiplier) {
			evidence := TrafficEvidence{Kind: "egress_volume", Samples: len(v.Keys), Seconds: config.WindowSeconds, Bytes: v.Bytes, BaselineBytes: baseline, BaselineWindows: config.BaselineWindows, Multiplier: config.Multiplier}
			if boundedTrafficRun(t.cursor.Rules) && bounded {
				evidence.ConservativeBounds, evidence.BytesUpper = true, v.Upper
			}
			if err := t.publish(group, "egress_volume_anomaly", end, evidence, false); err != nil {
				return err
			}
		}
	} else {
		t.cursor.TrafficWarmup++
	}
	upper := v.Bytes
	if boundedTrafficRun(t.cursor.Rules) {
		upper = v.Upper
	}
	state.History = append(state.History, trafficBaseline{Epoch: v.Epoch, Bytes: upper, Bounded: v.Bounded})
	if len(state.History) > config.BaselineWindows {
		state.History = state.History[len(state.History)-config.BaselineWindows:]
	}
	return nil
}

// End-of-input closes only fully elapsed, bounded windows. A truncated input
// does not turn a partial window into a clean observation or a baseline.
func (t *trafficEvaluator) finish() error {
	if t.root == nil {
		return nil
	}
	var keys [][]byte
	if err := t.root.ForEach(func(key, value []byte) error {
		if value == nil {
			return publicError("unavailable")
		}
		if len(keys) >= maxTrafficGroups {
			return publicError("unavailable")
		}
		keys = append(keys, slices.Clone(key))
		return nil
	}); err != nil {
		return err
	}
	for _, key := range keys {
		var state trafficState
		if err := t.store.get(t.root, string(key), &state); err != nil {
			return err
		}
		if !state.valid() {
			return publicError("unavailable")
		}
		if measurementTrafficRun(t.cursor.Rules) {
			version := 2
			if boundedTrafficRun(t.cursor.Rules) {
				version = 3
			}
			if t.cursor.Rules == RulesVersion {
				version = 4
			}
			if state.Version != version {
				return publicError("unavailable")
			}
			if t.cursor.Rules == RulesVersion && t.settings.Beacon.Enabled {
				if err := t.flushBeacons(&state, t.cursor.To.Add(-trafficMeasurementDelay)); err != nil {
					return err
				}
				t.cursor.BeaconUnassessed += len(state.PendingBeacon)
				t.cursor.BeaconExcluded += len(state.PendingBeacon)
				t.cursor.BeaconPending -= len(state.PendingBeacon)
				state.PendingBeacon = nil
			}
			if err := t.flushDelayedVolumes(&state, t.cursor.To.Add(-trafficVolumeHorizon(t.cursor.Run, t.settings.Volume))); err != nil {
				return err
			}
			// The final delivery horizon is incomplete. Never treat its pending
			// measurement windows as completed baselines or clean comparisons.
			t.cursor.VolumeUnassessed += len(state.Pending)
			state.Pending = nil
			if err := t.store.put(t.root, string(key), state); err != nil {
				return err
			}
			continue
		}
		if state.Volume == nil {
			continue
		}
		if err := t.closeVolume(state.Group, &state); err != nil {
			return err
		}
		if err := t.store.put(t.root, string(key), state); err != nil {
			return err
		}
	}
	return nil
}
