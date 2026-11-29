package infrastructure

import (
	"slices"
	"sort"
	"time"
)

// New runs retain a bounded set of measurement-time windows, inside the same
// encrypted page transaction as findings and the delivery-order checkpoint.
// infra-13 keeps its original single delivery-time window on resume.
func (t *trafficEvaluator) delayedVolume(state *trafficState, o TrafficObservation) error {
	if !t.settings.Volume.Enabled || !o.Volume && !o.VolumeGap {
		return nil
	}
	seconds := int64(t.settings.Volume.WindowSeconds)
	known := !o.Start.IsZero() && !o.End.Before(o.Start) && !o.End.After(o.At)
	bounded := boundedTrafficRun(t.cursor.Rules) && o.VolumeBounded
	if o.Volume && (!known || o.Start.Before(t.cursor.From) || !o.End.Before(t.cursor.To) || o.At.Sub(o.End) > trafficMeasurementDelay || o.Start.Unix()/seconds != o.End.Unix()/seconds && !bounded || bounded && o.End.Sub(o.Start) > trafficSpanAllowance(t.settings.Volume)) {
		return publicError("response")
	}
	if !known || o.At.Sub(o.End) > trafficMeasurementDelay {
		if known {
			t.cursor.TrafficLate++
		}
		t.invalidateDelayedVolumes(state, o.At.Unix()/seconds)
		return t.flushDelayedVolumes(state, o.At.Add(-trafficVolumeHorizon(t.cursor.Run, t.settings.Volume)))
	}
	if o.End.Before(t.cursor.From) {
		// This interval precedes the measured assessment range entirely.
		return nil
	}
	first, last := max(o.Start.Unix()/seconds, t.cursor.From.Unix()/seconds), o.End.Unix()/seconds
	if state.Closed != nil && first <= *state.Closed {
		// A sample outside the accepted delivery horizon cannot repair already
		// finalized state. Relearn rather than compare against a known omission.
		t.cursor.TrafficLate++
		t.invalidateDelayedVolumes(state, o.At.Unix()/seconds)
		return nil
	}
	// Stage spanning bounds before closing windows: the earlier part of a
	// valid measurement can be older than the end-based delivery watermark.
	if o.Volume && !bounded {
		if err := t.flushDelayedVolumes(state, o.At.Add(-trafficVolumeHorizon(t.cursor.Run, t.settings.Volume))); err != nil {
			return err
		}
	}
	if last < first || last-first >= maxTrafficPendingWindows {
		t.cursor.TrafficLimited++
		t.invalidateDelayedVolumes(state, o.At.Unix()/seconds)
		return nil
	}
	added := false
	// A spanning measurement contributes zero guaranteed bytes and at most its
	// full count to each affected window. Never assume a uniform rate or divide
	// bytes among windows. Unknown metrics still invalidate the affected windows.
	for epoch := first; epoch <= last; epoch++ {
		v := t.pendingVolume(state, epoch)
		if v == nil {
			t.cursor.TrafficLimited++
			t.invalidateDelayedVolumes(state, o.At.Unix()/seconds)
			return nil
		}
		if o.VolumeGap || first != last && !bounded || o.Start.Before(t.cursor.From) {
			v.Incomplete = true
			continue
		}
		if state.InvalidThrough != nil && epoch <= *state.InvalidThrough {
			v.Incomplete = true
		}
		if index := slices.Index(v.Keys, o.SampleKey); index >= 0 {
			if v.Intervals[index].Bytes != o.Bytes {
				v.Incomplete = true
				t.cursor.VolumeUnassessed++
			}
			continue
		}
		for _, interval := range v.Intervals {
			if interval.Flow == o.ConnectionKey && o.Start.Before(interval.End) && interval.Start.Before(o.End) {
				v.Incomplete = true
				t.cursor.VolumeUnassessed++
				return nil
			}
		}
		count := 0
		for _, pending := range state.Pending {
			count += len(pending.Keys)
		}
		upper := v.Bytes
		if boundedTrafficRun(t.cursor.Rules) {
			upper = v.Upper
		}
		if len(v.Keys) >= maxTrafficVolumeRecords || count >= maxTrafficPendingRecords || o.Bytes > maxTrafficBytes-upper {
			v.Incomplete = true
			t.cursor.TrafficLimited++
			continue
		}
		v.Keys = append(v.Keys, o.SampleKey)
		v.Intervals = append(v.Intervals, trafficInterval{Flow: o.ConnectionKey, Start: o.Start, End: o.End, Bytes: o.Bytes})
		if !bounded {
			v.Bytes += o.Bytes
		}
		if boundedTrafficRun(t.cursor.Rules) {
			v.Upper += o.Bytes
			v.Bounded = v.Bounded || bounded
		}
		added = true
	}
	if added && o.End.Unix()/seconds != o.At.Unix()/seconds {
		t.cursor.TrafficDelayed++
	}
	if added && bounded {
		t.cursor.TrafficBounded++
	}
	return t.flushDelayedVolumes(state, o.At.Add(-trafficVolumeHorizon(t.cursor.Run, t.settings.Volume)))
}

func (t *trafficEvaluator) invalidateDelayedVolumes(state *trafficState, through int64) {
	state.History = nil
	if state.InvalidThrough == nil || through > *state.InvalidThrough {
		state.InvalidThrough = &through
	}
	for i := range state.Pending {
		state.Pending[i].Incomplete = true
	}
}

func (t *trafficEvaluator) pendingVolume(state *trafficState, epoch int64) *trafficVolume {
	for i := range state.Pending {
		if state.Pending[i].Epoch == epoch {
			return &state.Pending[i]
		}
	}
	if len(state.Pending) >= maxTrafficPendingWindows {
		return nil
	}
	v := trafficVolume{Epoch: epoch}
	if state.InvalidThrough != nil && epoch <= *state.InvalidThrough {
		v.Incomplete = true
	}
	state.Pending = append(state.Pending, v)
	sort.Slice(state.Pending, func(i, j int) bool { return state.Pending[i].Epoch < state.Pending[j].Epoch })
	for i := range state.Pending {
		if state.Pending[i].Epoch == epoch {
			return &state.Pending[i]
		}
	}
	return nil
}

func (t *trafficEvaluator) flushDelayedVolumes(state *trafficState, watermark time.Time) error {
	seconds := int64(t.settings.Volume.WindowSeconds)
	for len(state.Pending) > 0 {
		v := state.Pending[0]
		end := time.Unix((v.Epoch+1)*seconds, 0).UTC()
		if end.After(watermark) {
			break
		}
		state.Pending = state.Pending[1:]
		state.Volume = &v
		if err := t.closeVolume(state.Group, state); err != nil {
			return err
		}
	}
	return nil
}
