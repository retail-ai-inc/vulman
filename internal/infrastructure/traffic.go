package infrastructure

import (
	"encoding/json"
	"strconv"
	"time"

	"vulman/internal/apperror"
)

type BeaconSettings struct {
	Enabled            bool `json:"enabled"`
	Connections        int  `json:"connections"`
	WindowSeconds      int  `json:"window_seconds"`
	MinIntervalSeconds int  `json:"min_interval_seconds"`
	JitterPercent      int  `json:"jitter_percent"`
}

type VolumeSettings struct {
	Enabled         bool `json:"enabled"`
	WindowSeconds   int  `json:"window_seconds"`
	MinMiB          int  `json:"min_mib"`
	Multiplier      int  `json:"multiplier"`
	BaselineWindows int  `json:"baseline_windows"`
}

type TrafficSettings struct {
	Beacon BeaconSettings `json:"beacon"`
	Volume VolumeSettings `json:"volume"`
}

func effectiveTraffic(settings *TrafficSettings) TrafficSettings {
	if settings == nil {
		return TrafficSettings{BeaconSettings{true, 6, 600, 10, 20}, VolumeSettings{true, 300, 100, 4, 3}}
	}
	return *settings
}

func validateTraffic(settings TrafficSettings) error {
	b, v := settings.Beacon, settings.Volume
	if b.Connections < 4 || b.Connections > 32 || b.WindowSeconds < 60 || b.WindowSeconds > 3600 || b.MinIntervalSeconds < 5 || b.MinIntervalSeconds > 300 || (b.Connections-1)*b.MinIntervalSeconds > b.WindowSeconds || b.JitterPercent < 0 || b.JitterPercent > 50 || v.WindowSeconds < 60 || v.WindowSeconds > 3600 || v.MinMiB < 1 || v.MinMiB > 1048576 || v.Multiplier < 2 || v.Multiplier > 20 || v.BaselineWindows < 2 || v.BaselineWindows > 12 {
		return apperror.New("infra_traffic_rules_invalid", "Choose valid bounded beacon and traffic-volume thresholds.")
	}
	return nil
}

// Provider-neutral observations contain keyed identities, times and numerical
// measurements only. No address, port, DNS name or payload enters rule state.
type TrafficObservation struct {
	GroupKey       string
	ConnectionKey  string
	SampleKey      string
	At             time.Time
	Start          time.Time
	End            time.Time
	Bytes          uint64
	Beacon         bool
	Volume         bool
	VolumeGap      bool
	VolumeBounded  bool
	ConnectionOnly bool
	BeaconGap      bool
}

const maxTrafficBytes uint64 = 1 << 50

// A bounded tolerance, not a provider delivery guarantee. Later measurements
// invalidate coverage rather than being silently treated as complete windows.
const trafficMeasurementDelay = 10 * time.Minute

func trafficRun(version string) bool {
	return measurementTrafficRun(version) || version == "infra-13"
}

func measurementTrafficRun(version string) bool {
	return boundedTrafficRun(version) || version == "infra-14"
}

func boundedTrafficRun(version string) bool {
	return version == RulesVersion || version == "infra-15"
}

func trafficSpanAllowance(settings VolumeSettings) time.Duration {
	return min(time.Duration(settings.WindowSeconds)*time.Second, 5*time.Minute)
}

func trafficVolumeHorizon(run Run, settings VolumeSettings) time.Duration {
	if boundedTrafficRun(run.Rules) {
		return trafficMeasurementDelay + trafficSpanAllowance(settings)
	}
	return trafficMeasurementDelay
}

func (o TrafficObservation) valid() bool {
	if !validFingerprint(o.GroupKey) || o.At.IsZero() {
		return false
	}
	if o.VolumeGap && o.Volume {
		return false
	}
	if o.VolumeBounded && !o.Volume || o.ConnectionOnly && (o.Volume || o.VolumeGap || o.VolumeBounded || o.Bytes != 0) {
		return false
	}
	if (o.VolumeGap || o.BeaconGap) && !o.Beacon && !o.Volume {
		return o.Bytes == 0
	}
	return validFingerprint(o.GroupKey) && validFingerprint(o.ConnectionKey) && validFingerprint(o.SampleKey) && !o.At.IsZero() && !o.Start.IsZero() && !o.End.Before(o.Start) && o.Bytes <= maxTrafficBytes && (o.Beacon || o.Volume || o.ConnectionOnly)
}

type TrafficEvidence struct {
	Kind               string `json:"kind"`
	Samples            int    `json:"samples"`
	Seconds            int    `json:"seconds"`
	MedianMillis       int    `json:"median_millis,omitempty"`
	JitterPercent      int    `json:"jitter_percent,omitempty"`
	Bytes              uint64 `json:"sampled_bytes,omitempty"`
	BaselineBytes      uint64 `json:"baseline_bytes,omitempty"`
	BaselineWindows    int    `json:"baseline_windows,omitempty"`
	Multiplier         int    `json:"multiplier,omitempty"`
	ConservativeBounds bool   `json:"conservative_bounds,omitempty"`
	BytesUpper         uint64 `json:"sampled_bytes_upper,omitempty"`
	MeasurementTime    bool   `json:"measurement_time,omitempty"`
}

func (e TrafficEvidence) valid() bool {
	if e.Seconds < 60 || e.Seconds > 3600 || e.Samples < 1 || e.Samples > maxTrafficVolumeRecords {
		return false
	}
	if e.ConservativeBounds && (e.Kind != "egress_volume" || e.BytesUpper < e.Bytes || e.BytesUpper > maxTrafficBytes) || !e.ConservativeBounds && e.BytesUpper != 0 {
		return false
	}
	if e.MeasurementTime && e.Kind != "periodic_outbound" {
		return false
	}
	switch e.Kind {
	case "periodic_outbound":
		return e.Samples >= 4 && e.Samples <= 32 && e.MedianMillis >= 5000 && e.MedianMillis <= 3600000 && e.JitterPercent >= 0 && e.JitterPercent <= 50 && e.Bytes == 0 && e.BaselineBytes == 0
	case "egress_volume":
		return e.Bytes <= maxTrafficBytes && e.BaselineBytes > 0 && e.BaselineBytes <= maxTrafficBytes && e.BaselineWindows >= 2 && e.BaselineWindows <= 12 && e.Multiplier >= 2 && e.Multiplier <= 20
	}
	return false
}

// GCP reports estimated bytes aggregated over sampled intervals, not packets
// or independent connections per record. Require explicit initiation metadata
// for beaconing; byte anomalies describe outbound sampled traffic, not C2.
// https://docs.cloud.google.com/vpc/docs/about-flow-logs-records
func (s *Store) normalizeGCPTraffic(project string, run Run, raw Event, event *SecurityEvent, settings TrafficSettings) {
	if !settings.Beacon.Enabled && !settings.Volume.Enabled || networkLogKind(raw.LogName) != "vpc_flow" {
		return
	}
	event.TrafficSkipped = true
	if event.Network == nil || !event.NetworkChecked {
		return
	}
	if event.Network.Direction != "egress" || event.Network.Disposition != "observed" {
		event.TrafficChecked, event.TrafficSkipped = true, false
		return
	}
	var payload struct {
		Connection struct {
			Destination string `json:"dest_ip"`
		} `json:"connection"`
		Start      json.RawMessage `json:"start_time"`
		End        json.RawMessage `json:"end_time"`
		Bytes      json.RawMessage `json:"bytes_sent"`
		Packets    json.RawMessage `json:"packets_sent"`
		RTT        json.RawMessage `json:"rtt_msec"`
		RoundTrip  json.RawMessage `json:"round_trip_time"`
		DropReason json.RawMessage `json:"drop_reason"`
	}
	if json.Unmarshal(raw.JSON, &payload) != nil {
		return
	}
	destination, valid := exposureAddress(payload.Connection.Destination)
	if !valid {
		return
	}
	if !exposurePublicIP(destination) {
		event.TrafficChecked, event.TrafficSkipped = true, false
		return
	}
	event.BeaconUnassessed, event.VolumeUnassessed = settings.Beacon.Enabled, settings.Volume.Enabled
	observation := TrafficObservation{At: raw.Timestamp, VolumeGap: settings.Volume.Enabled}
	observation.GroupKey = s.fingerprint("traffic-group", project, event.NetworkKey, event.Network.SourceKey, event.Network.DestinationKey, event.PortKey, event.Network.Protocol)
	var start, end time.Time
	parsed := json.Unmarshal(payload.Start, &start) == nil && json.Unmarshal(payload.End, &end) == nil && !start.IsZero() && !end.Before(start)
	connectionRequest := event.Network.Protocol == "tcp" && event.Network.Role == "request" && event.Network.RoleSource == "tcp_connection"
	if run.Rules == RulesVersion && settings.Beacon.Enabled && connectionRequest && (!parsed || end.Sub(start) <= 5*time.Second) {
		// Bad times cannot be silently removed from an otherwise regular
		// sequence. Measurements wholly before this assessment are out of scope.
		observation.BeaconGap = (!parsed || !validFingerprint(event.NetworkFlowKey) || end.After(raw.Timestamp) || raw.Timestamp.Sub(start) > trafficMeasurementDelay) && (!parsed || !end.Before(run.From))
	}
	if measurementTrafficRun(run.Rules) && parsed {
		// Gap observations also retain bounded measurement times so one bad
		// interval invalidates the affected windows, not its delivery window.
		observation.Start, observation.End = start, end
	}
	if !parsed || start.Before(run.From) || !end.Before(run.To) || !validFingerprint(event.NetworkFlowKey) {
		if observation.VolumeGap || observation.BeaconGap {
			event.Traffic = &observation
			event.TrafficChecked, event.TrafficSkipped = true, false
		}
		return
	}
	observation.Start, observation.End, observation.ConnectionKey = start, end, event.NetworkFlowKey
	observation.SampleKey = s.fingerprint("traffic-sample", project, event.NetworkFlowKey, start.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano))
	observation.Beacon = settings.Beacon.Enabled && event.Network.Protocol == "tcp" && event.Network.Role == "request" && event.Network.RoleSource == "tcp_connection" && !start.After(raw.Timestamp) && end.Sub(start) <= 5*time.Second
	if run.Rules == RulesVersion {
		observation.Beacon = observation.Beacon && !end.After(raw.Timestamp) && raw.Timestamp.Sub(start) <= trafficMeasurementDelay
	}
	// A strictly identified connection-only event carries initiation evidence,
	// not a throughput measurement. Do not invent zero bytes or poison a byte
	// baseline merely because this documented record type has no byte metric.
	observation.ConnectionOnly = boundedTrafficRun(run.Rules) && start.Equal(end) && !end.After(raw.Timestamp) && raw.Timestamp.Sub(end) <= trafficMeasurementDelay && event.Network.Protocol == "tcp" && event.Network.Role == "request" && event.Network.RoleSource == "tcp_connection" && len(payload.Bytes) == 0 && len(payload.Packets) == 0 && len(payload.RTT) == 0 && len(payload.RoundTrip) == 0 && len(payload.DropReason) == 0
	if settings.Volume.Enabled && len(payload.Bytes) > 0 && len(payload.Bytes) <= 32 {
		var value string
		if payload.Bytes[0] == '"' {
			_ = json.Unmarshal(payload.Bytes, &value)
		} else {
			value = string(payload.Bytes)
		}
		bytes, err := strconv.ParseUint(value, 10, 64)
		seconds := int64(settings.Volume.WindowSeconds)
		aligned := seconds > 0 && start.Unix()/seconds == raw.Timestamp.Unix()/seconds && end.Unix()/seconds == raw.Timestamp.Unix()/seconds
		if measurementTrafficRun(run.Rules) {
			aligned = seconds > 0 && start.Unix()/seconds == end.Unix()/seconds && !end.After(raw.Timestamp) && raw.Timestamp.Sub(end) <= trafficMeasurementDelay
		}
		if boundedTrafficRun(run.Rules) && seconds > 0 && !end.After(raw.Timestamp) && raw.Timestamp.Sub(end) <= trafficMeasurementDelay {
			first, last := start.Unix()/seconds, end.Unix()/seconds
			aligned = last >= first && last-first < maxTrafficPendingWindows
			observation.VolumeBounded = aligned && first != last && end.Sub(start) <= trafficSpanAllowance(settings.Volume)
			aligned = aligned && (first == last || observation.VolumeBounded)
		}
		if err == nil && bytes <= maxTrafficBytes && aligned {
			observation.Bytes, observation.Volume = bytes, true
		} else {
			observation.VolumeBounded = false
		}
	}
	event.BeaconUnassessed = settings.Beacon.Enabled && !observation.Beacon
	event.VolumeUnassessed = settings.Volume.Enabled && !observation.Volume && !observation.ConnectionOnly
	observation.VolumeGap = event.VolumeUnassessed
	event.TrafficChecked, event.TrafficSkipped = true, false
	if observation.Beacon || observation.Volume || observation.VolumeGap || observation.ConnectionOnly || observation.BeaconGap {
		event.Traffic = &observation
	}
}
