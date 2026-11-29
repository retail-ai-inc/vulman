package infrastructure

import (
	"slices"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

const maxNetworkConnections = 2048

func validNetworkRole(role, source string) bool {
	switch role {
	case "": // Findings from the original all-flow rule retain their provenance.
		return source == ""
	case "request":
		return slices.Contains([]string{"firewall_connection", "tcp_connection", "correlated_request"}, source)
	case "reply":
		return source == "correlated_reply"
	case "unknown":
		return slices.Contains([]string{"unresolved", "conflicting_evidence"}, source)
	}
	return false
}

// This bounded, run-scoped index stores only keyed five-tuples and timestamps.
// It is encrypted and committed with windows, findings, deduplication markers
// and the page cursor. Two time buckets expire it without a full-record scan.
// Cache exhaustion or missing/out-of-order evidence reduces coverage; it must
// never promote an unproven flow to a request.
type networkConnectionState struct {
	At       int64 `json:"at"`
	Conflict bool  `json:"conflict,omitempty"`
}

type networkRoleResolver struct {
	store                   *Store
	project                 *bolt.Bucket
	run                     string
	seconds                 int64
	watermark               time.Time
	root, current, previous *bolt.Bucket
	epoch                   int64
	count                   int
}

func (r *networkRoleResolver) prepare(at time.Time) error {
	if at.After(r.watermark) {
		r.watermark = at
	}
	epoch := r.watermark.Unix() / r.seconds
	if r.current != nil && r.epoch == epoch {
		return nil
	}
	var err error
	r.root, err = r.project.CreateBucketIfNotExists([]byte("network-connections"))
	if err != nil {
		return err
	}
	key := func(bucket int64) []byte {
		return []byte(r.store.fingerprint("network-connection-bucket", r.run, strconv.FormatInt(bucket, 10)))
	}
	current, previous := key(epoch), key(epoch-1)
	var expired [][]byte
	if err := r.root.ForEach(func(k, value []byte) error {
		if value != nil {
			return publicError("response")
		}
		if string(k) != string(current) && string(k) != string(previous) {
			expired = append(expired, slices.Clone(k))
		}
		return nil
	}); err != nil {
		return err
	}
	for _, k := range expired {
		if err := r.root.DeleteBucket(k); err != nil {
			return err
		}
	}
	r.current, err = r.root.CreateBucketIfNotExists(current)
	if err != nil {
		return err
	}
	r.previous, r.epoch = r.root.Bucket(previous), epoch
	r.count = r.current.Stats().KeyN
	if r.previous != nil {
		r.count += r.previous.Stats().KeyN
	}
	return nil
}

func (r *networkRoleResolver) known(key string, at time.Time) (bool, bool, error) {
	if key == "" {
		return false, false, nil
	}
	for _, bucket := range []*bolt.Bucket{r.current, r.previous} {
		if bucket == nil || bucket.Get([]byte(key)) == nil {
			continue
		}
		var state networkConnectionState
		if err := r.store.get(bucket, key, &state); err != nil {
			return false, false, err
		}
		when := time.Unix(0, state.At)
		if !when.After(at) && when.After(at.Add(-time.Duration(r.seconds)*time.Second)) {
			return true, state.Conflict, nil
		}
	}
	return false, false, nil
}

func (r *networkRoleResolver) resolve(event SecurityEvent) (SecurityEvent, error) {
	if !event.valid("gcp") {
		return SecurityEvent{}, publicError("response")
	}
	if event.Network == nil || !event.NetworkChecked {
		return event, nil
	}
	// Never mutate adapter inputs: rollback and replay must see the same facts.
	evidence := *event.Network
	event.Network = &evidence
	event.Facts = slices.DeleteFunc(slices.Clone(event.Facts), func(fact string) bool { return fact == "port_scan" })
	if err := r.prepare(event.Time); err != nil {
		return SecurityEvent{}, err
	}
	forward, forwardConflict, err := r.known(event.NetworkFlowKey, event.Time)
	if err != nil {
		return SecurityEvent{}, err
	}
	reverse, reverseConflict, err := r.known(event.NetworkReverseKey, event.Time)
	if err != nil {
		return SecurityEvent{}, err
	}
	explicit := evidence.Role == "request"
	if explicit {
		if err := r.remember(event.NetworkFlowKey, event.NetworkReverseKey, event.Time, forwardConflict, reverseConflict, reverse); err != nil {
			return SecurityEvent{}, err
		}
	}
	switch {
	case event.networkRoleConflict || forwardConflict || reverseConflict || forward && reverse || explicit && reverse || event.networkReplyHint && forward:
		evidence.Role, evidence.RoleSource = "unknown", "conflicting_evidence"
	case explicit:
		// Preserve the direct firewall/TCP evidence label.
	case forward:
		evidence.Role, evidence.RoleSource = "request", "correlated_request"
	case reverse:
		evidence.Role, evidence.RoleSource = "reply", "correlated_reply"
	default:
		evidence.Role, evidence.RoleSource = "unknown", "unresolved"
	}
	if evidence.Role == "request" {
		event.Facts = append(event.Facts, "port_scan")
	}
	return event, nil
}

// A prefetched proof establishes direction only. It never evaluates a rule,
// creates a finding, or advances the analyzed-event watermark or counters.
func (r *networkRoleResolver) seed(proof tcpHandshakeProof) error {
	if !validFingerprint(proof.Forward) || !validFingerprint(proof.Reverse) || proof.At.IsZero() {
		return publicError("response")
	}
	if err := r.prepare(proof.At); err != nil {
		return err
	}
	_, forwardConflict, err := r.known(proof.Forward, proof.At)
	if err != nil {
		return err
	}
	reverse, reverseConflict, err := r.known(proof.Reverse, proof.At)
	if err != nil {
		return err
	}
	return r.remember(proof.Forward, proof.Reverse, proof.At, forwardConflict, reverseConflict, reverse)
}

func (r *networkRoleResolver) remember(forwardKey, reverseKey string, at time.Time, forwardConflict, reverseConflict, reverse bool) error {
	if forwardKey != "" && at.After(r.watermark.Add(-time.Duration(r.seconds)*time.Second)) {
		// Retain both orientations if they conflict, so subsequent records also
		// remain ambiguous. No endpoint role is inferred from a port number.
		if r.current.Get([]byte(forwardKey)) != nil || r.count < maxNetworkConnections {
			if r.current.Get([]byte(forwardKey)) == nil {
				r.count++
			}
			if err := r.store.put(r.current, forwardKey, networkConnectionState{At: at.UnixNano(), Conflict: forwardConflict || reverseConflict || reverse}); err != nil {
				return err
			}
		}
	}
	if reverse {
		// Mark the existing orientation too, including when the cache is full.
		for _, bucket := range []*bolt.Bucket{r.current, r.previous} {
			if bucket != nil && bucket.Get([]byte(reverseKey)) != nil {
				if err := r.store.put(bucket, reverseKey, networkConnectionState{At: at.UnixNano(), Conflict: true}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Only confirmations with the identical event timestamp may be shared within
// this atomic page. Evidence from later timestamps, already-seen records or
// records beyond the run's event budget must not influence earlier packets.
func sameTimeConnectionProofs(events []analyzedEvent, seen *bolt.Bucket, remaining int, provider string, from, to time.Time) (map[int64][]SecurityEvent, error) {
	proofs := map[int64][]SecurityEvent{}
	pending := map[string]bool{}
	for _, event := range events {
		if seen.Get([]byte(event.Key)) != nil || pending[event.Key] {
			continue
		}
		if remaining <= 0 {
			break
		}
		remaining--
		pending[event.Key] = true
		security := event.Security
		if security == nil || security.Network == nil || security.Network.Role != "request" || !slices.Contains([]string{"tcp_connection", "firewall_connection"}, security.Network.RoleSource) || security.NetworkFlowKey == "" {
			continue
		}
		if !security.valid(provider) || security.Time.Before(from) || !security.Time.Before(to) {
			return nil, publicError("response")
		}
		proofs[security.Time.UnixNano()] = append(proofs[security.Time.UnixNano()], *security)
	}
	return proofs, nil
}
