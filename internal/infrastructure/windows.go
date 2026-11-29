package infrastructure

import (
	"errors"
	"slices"
	"sort"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

const maxWindowGroups = 2048

var errWindowLimit = errors.New("infrastructure window state limit")

// Only the most recent threshold-sized set of timestamps is needed to prove
// a crossing. Counts are explicitly lower bounds, not estimated event totals.
// Both identities and bucket names are keyed; values use the normal AEAD path.
type windowState struct {
	Version int               `json:"version"`
	Times   []int64           `json:"times"`
	Above   bool              `json:"above"`
	Ports   []portObservation `json:"ports,omitempty"`
}

type portObservation struct {
	Key  string `json:"key"`
	Time int64  `json:"time"`
}

type windowEvaluator struct {
	store         *Store
	root          *bolt.Bucket
	cursor        *checkpoint
	project       string
	provider      string
	current       *bolt.Bucket
	previous      *bolt.Bucket
	groups        int
	rules         []RuleDefinition
	bucketSeconds int64
}

func (w *windowEvaluator) bucketKey(epoch int64) []byte {
	return []byte(w.store.fingerprint("window-minute", w.project, w.cursor.ID, strconv.FormatInt(epoch, 10)))
}

func (w *windowEvaluator) rotate() error {
	epoch := w.cursor.WindowWatermark.Unix() / w.bucketSeconds
	if w.current != nil && epoch == w.cursor.WindowEpoch {
		return nil
	}

	for _, old := range []int64{w.cursor.WindowEpoch, w.cursor.WindowEpoch - 1} {
		if old == epoch || old == epoch-1 || w.root.Bucket(w.bucketKey(old)) == nil {
			continue
		}

		if err := w.root.DeleteBucket(w.bucketKey(old)); err != nil {
			return err
		}
	}
	current, err := w.root.CreateBucketIfNotExists(w.bucketKey(epoch))
	if err != nil {
		return err
	}
	w.current, w.previous, w.cursor.WindowEpoch = current, w.root.Bucket(w.bucketKey(epoch-1)), epoch
	w.groups = current.Stats().KeyN
	if w.previous != nil {
		w.groups += w.previous.Stats().KeyN
	}

	return nil
}

func (w *windowEvaluator) evaluate(event SecurityEvent) ([]Finding, error) {
	if !event.valid(w.provider) {
		return nil, publicError("response")
	}

	if event.Time.After(w.cursor.WindowWatermark) {
		w.cursor.WindowWatermark = event.Time
	}

	var findings []Finding
	for _, rule := range w.rules {
		if !slices.Contains(event.Facts, rule.ID) {
			continue
		}

		if event.ServiceKey == "" || event.ActorKey == "" && event.SourceKey == "" || !event.Time.After(w.cursor.WindowWatermark.Add(-rule.Window)) {
			w.cursor.ThresholdSkipped++
			continue
		}
		w.cursor.ThresholdEvaluated++
		if err := w.rotate(); err != nil {
			return nil, err
		}

		key := w.store.fingerprint("window-group", w.project, rule.ID, event.ActorKey, event.SourceKey, event.ServiceKey)
		if rule.ID == "port_scan" {
			domain := "network-window-group"
			if rule.Version >= 3 {
				domain = "network-request-window-group-v3"
			} else if rule.Version == 2 {
				domain = "network-request-window-group"
			}
			key = w.store.fingerprint(domain, w.project, rule.ID, event.NetworkKey, event.SourceKey, event.Network.DestinationKey, event.ServiceKey)
		}
		state, err := w.advance(key, event, rule)
		if err != nil {
			return nil, err
		}

		if !state.Above {
			continue
		}
		// The group represents an anonymized identity/source/service, rather than
		// one target resource. This also correlates attempts across target names.
		grouped := event
		grouped.ResourceKey, grouped.Time = key, w.cursor.WindowWatermark
		finding := w.store.findingForRule(w.project, w.cursor.ID, grouped, rule, "")
		finding.Threshold = &ThresholdEvidence{Count: len(state.Times), Limit: rule.Threshold, Seconds: int(rule.Window / time.Second), From: grouped.Time.Add(-rule.Window), To: grouped.Time}

		if rule.ID == "port_scan" {
			finding.Threshold.Count, finding.Threshold.Metric = len(state.Ports), "distinct_destination_ports"
		}
		// advance reports whether this is a continuing burst by setting the
		// ephemeral occurrence count; encrypted state contains no alert payload.
		if state.continuing {
			finding.Occurrences = 0
		}

		findings = append(findings, finding)
	}

	return findings, nil
}

type advancedWindow struct {
	windowState
	continuing bool
}

func (w *windowEvaluator) advance(key string, event SecurityEvent, rule RuleDefinition) (advancedWindow, error) {
	var state advancedWindow
	oldBucket := w.current
	if oldBucket.Get([]byte(key)) == nil && w.previous != nil {
		oldBucket = w.previous
	}

	if oldBucket.Get([]byte(key)) != nil {
		if err := w.store.get(oldBucket, key, &state.windowState); err != nil {
			return state, err
		}

		if state.Version != rule.Version || len(state.Times) > rule.Threshold || !slices.IsSorted(state.Times) || !validPortState(state.windowState, rule) {
			return state, publicError("unavailable")
		}
	} else {
		if w.groups >= maxWindowGroups {
			return state, errWindowLimit
		}
		w.groups++
	}

	cutoff := w.cursor.WindowWatermark.Add(-rule.Window).UnixNano()
	if rule.ID == "port_scan" {
		state.advancePorts(event, rule, cutoff)
	} else {
		first := sort.Search(len(state.Times), func(i int) bool { return state.Times[i] > cutoff })
		state.Times = state.Times[first:]
		wasAbove := state.Above && len(state.Times) > 0
		at := event.Time.UnixNano()
		index := sort.Search(len(state.Times), func(i int) bool { return state.Times[i] >= at })
		state.Times = slices.Insert(state.Times, index, at)
		if len(state.Times) > rule.Threshold {
			state.Times = state.Times[len(state.Times)-rule.Threshold:]
		}
		state.Version, state.Above = rule.Version, len(state.Times) >= rule.Threshold
		state.continuing = wasAbove && state.Above
	}

	if oldBucket != w.current {
		if err := oldBucket.Delete([]byte(key)); err != nil {
			return state, err
		}
	}

	return state, w.store.put(w.current, key, state.windowState)
}

func validPortState(state windowState, rule RuleDefinition) bool {
	if rule.ID != "port_scan" {
		return len(state.Ports) == 0
	}

	if len(state.Times) != 0 || len(state.Ports) > rule.Threshold {
		return false
	}

	seen := make(map[string]bool, len(state.Ports))
	for index, port := range state.Ports {
		if !validFingerprint(port.Key) || seen[port.Key] || index > 0 && state.Ports[index-1].Time > port.Time {
			return false
		}
		seen[port.Key] = true
	}

	return true
}

func (state *advancedWindow) advancePorts(event SecurityEvent, rule RuleDefinition, cutoff int64) {
	state.Ports = slices.DeleteFunc(state.Ports, func(port portObservation) bool { return port.Time <= cutoff })
	wasAbove := state.Above && len(state.Ports) > 0
	index := slices.IndexFunc(state.Ports, func(port portObservation) bool { return port.Key == event.PortKey })
	if index < 0 {
		state.Ports = append(state.Ports, portObservation{Key: event.PortKey, Time: event.Time.UnixNano()})
	} else {
		state.Ports[index].Time = max(state.Ports[index].Time, event.Time.UnixNano())
	}
	sort.Slice(state.Ports, func(i, j int) bool {
		if state.Ports[i].Time == state.Ports[j].Time {
			return state.Ports[i].Key < state.Ports[j].Key
		}

		return state.Ports[i].Time < state.Ports[j].Time
	})
	if len(state.Ports) > rule.Threshold {
		state.Ports = state.Ports[len(state.Ports)-rule.Threshold:]
	}
	state.Version, state.Above = rule.Version, len(state.Ports) >= rule.Threshold
	state.continuing = wasAbove && state.Above
}
