package infrastructure

import (
	"slices"
	"sort"
	"time"
)

// Only keyed five-tuples and measurement times enter encrypted pending state.
// Finalize strictly before the delivery watermark: records with the same log
// timestamp can span pages, and an exactly-at-budget connection may still arrive.
func (t *trafficEvaluator) measuredBeacon(state *trafficState, o TrafficObservation) error {
	if o.BeaconGap {
		t.cursor.BeaconExcluded++
		t.invalidateBeacon(state, o.At)
		return nil
	}
	watermark := o.At.Add(-trafficMeasurementDelay)
	if o.Beacon {
		if !validFingerprint(o.ConnectionKey) || o.Start.Before(t.cursor.From) || !o.Start.Before(t.cursor.To) || o.End.Before(o.Start) || o.End.After(o.At) || o.End.Sub(o.Start) > 5*time.Second || o.At.Sub(o.Start) > trafficMeasurementDelay {
			return publicError("response")
		}
		if o.Start.Before(state.BeaconClosed) {
			t.cursor.BeaconExcluded++
			t.cursor.BeaconUnassessed++
			t.invalidateBeacon(state, o.At)
			return nil
		}
		if !state.BeaconInvalidThrough.IsZero() && !o.Start.After(state.BeaconInvalidThrough) {
			t.cursor.BeaconExcluded++
			t.cursor.BeaconUnassessed++
			return nil
		}
	}
	if err := t.flushBeacons(state, watermark); err != nil {
		return err
	}
	if !o.Beacon {
		return nil
	}
	cutoff := o.Start.Add(-time.Duration(t.settings.Beacon.WindowSeconds) * time.Second)
	if slices.ContainsFunc(state.Connections, func(c trafficConnection) bool { return c.Key == o.ConnectionKey && !c.At.Before(cutoff) }) {
		return nil
	}
	if index := slices.IndexFunc(state.PendingBeacon, func(c trafficConnection) bool { return c.Key == o.ConnectionKey }); index >= 0 {
		// Retransmissions/duplicate exports cannot create distinct connections.
		// Before finalization, keep the earliest supported initiation time.
		if o.Start.Before(state.PendingBeacon[index].At) {
			state.PendingBeacon[index].At = o.Start
			sortPendingBeacons(state)
		}
		return nil
	}
	if len(state.PendingBeacon) >= maxTrafficSamples {
		t.cursor.TrafficLimited++
		t.cursor.BeaconExcluded++
		t.cursor.BeaconUnassessed++
		t.invalidateBeacon(state, o.At)
		return nil
	}
	state.PendingBeacon = append(state.PendingBeacon, trafficConnection{Key: o.ConnectionKey, At: o.Start})
	sortPendingBeacons(state)
	t.cursor.BeaconPending++
	if o.Start.Before(o.At) {
		t.cursor.BeaconDelayed++
	}
	return nil
}

func sortPendingBeacons(state *trafficState) {
	sort.Slice(state.PendingBeacon, func(i, j int) bool {
		if state.PendingBeacon[i].At.Equal(state.PendingBeacon[j].At) {
			return state.PendingBeacon[i].Key < state.PendingBeacon[j].Key
		}
		return state.PendingBeacon[i].At.Before(state.PendingBeacon[j].At)
	})
}

func (t *trafficEvaluator) invalidateBeacon(state *trafficState, through time.Time) {
	t.cursor.BeaconExcluded += len(state.PendingBeacon)
	t.cursor.BeaconUnassessed += len(state.PendingBeacon)
	t.cursor.BeaconPending -= len(state.PendingBeacon)
	state.PendingBeacon, state.Connections, state.Above = nil, nil, false
	if through.After(state.BeaconInvalidThrough) {
		state.BeaconInvalidThrough = through
	}
}

func (t *trafficEvaluator) flushBeacons(state *trafficState, watermark time.Time) error {
	for len(state.PendingBeacon) > 0 && state.PendingBeacon[0].At.Before(watermark) {
		connection := state.PendingBeacon[0]
		state.PendingBeacon = state.PendingBeacon[1:]
		t.cursor.BeaconPending--
		if err := t.beacon(state.Group, state, TrafficObservation{ConnectionKey: connection.Key, Start: connection.At, At: connection.At}); err != nil {
			return err
		}
	}
	if watermark.After(state.BeaconClosed) {
		state.BeaconClosed = watermark
	}
	return nil
}
