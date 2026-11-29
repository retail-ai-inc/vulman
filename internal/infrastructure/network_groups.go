package infrastructure

import (
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

const maxPendingNetworkEvents = 2048

// Only a single timestamp group is retained. Its contents are fixed evidence,
// keyed identities and times: no raw log, address, port, or verification target.
type pendingNetworkEvent struct {
	Event     SecurityEvent `json:"event"`
	ReplyHint bool          `json:"reply_hint,omitempty"`
	Conflict  bool          `json:"conflict,omitempty"`
}

func networkEventForGroup(event SecurityEvent) pendingNetworkEvent {
	copy := SecurityEvent{
		Schema: event.Schema, Provider: event.Provider, Time: event.Time, ResourceKey: event.ResourceKey,
		SourceKey: event.SourceKey, ServiceKey: event.ServiceKey, NetworkKey: event.NetworkKey, PortKey: event.PortKey,
		NetworkFlowKey: event.NetworkFlowKey, NetworkReverseKey: event.NetworkReverseKey, NetworkChecked: true,
	}
	if event.Network != nil {
		evidence := *event.Network
		copy.Network = &evidence
	}
	return pendingNetworkEvent{Event: copy, ReplyHint: event.networkReplyHint, Conflict: event.networkRoleConflict}
}

type networkGroupEvaluator struct {
	store     *Store
	project   *bolt.Bucket
	cursor    *checkpoint
	roles     *networkRoleResolver
	windows   *windowEvaluator
	publisher *findingPublisher
}

func (g *networkGroupEvaluator) before(at time.Time) error {
	if !g.cursor.NetworkPendingAt.IsZero() && at.After(g.cursor.NetworkPendingAt) {
		return g.flush()
	}
	return nil
}

func (g *networkGroupEvaluator) records() ([]SecurityEvent, error) {
	if g.cursor.NetworkPending < 0 || g.cursor.NetworkPending > maxPendingNetworkEvents {
		return nil, publicError("unavailable")
	}
	records := make([]SecurityEvent, 0, g.cursor.NetworkPending)
	bucket := g.project.Bucket([]byte("network-pending"))
	if bucket != nil {
		if err := bucket.ForEach(func(key, value []byte) error {
			if value == nil || len(records) >= maxPendingNetworkEvents {
				return publicError("unavailable")
			}
			var record pendingNetworkEvent
			if err := g.store.get(bucket, string(key), &record); err != nil {
				return err
			}
			event := record.Event
			event.networkReplyHint, event.networkRoleConflict = record.ReplyHint, record.Conflict
			if !event.valid("gcp") || event.Network == nil || !event.NetworkChecked || !event.Time.Equal(g.cursor.NetworkPendingAt) || len(event.Facts) != 0 {
				return publicError("unavailable")
			}
			records = append(records, event)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	if len(records) != g.cursor.NetworkPending {
		return nil, publicError("unavailable")
	}
	return records, nil
}

func (g *networkGroupEvaluator) clear() error {
	if g.project.Bucket([]byte("network-pending")) != nil {
		if err := g.project.DeleteBucket([]byte("network-pending")); err != nil {
			return err
		}
	}
	g.cursor.NetworkPending = 0
	return nil
}

func countNetworkRole(cursor *checkpoint, event SecurityEvent) {
	switch event.Network.Role {
	case "request":
		cursor.NetworkRequests++
	case "reply":
		cursor.NetworkReplies++
	default:
		cursor.NetworkUnknown++
		if groupedNetworkRun(cursor.Rules) || cursor.Rules == "infra-7" {
			if event.Network.RoleSource == "conflicting_evidence" {
				cursor.NetworkConflicting++
			} else {
				cursor.NetworkUnresolved++
			}
		}
	}
}

func (g *networkGroupEvaluator) skip(event SecurityEvent) {
	if event.Network.Role == "request" {
		g.cursor.ThresholdSkipped++
	}
	evidence := *event.Network
	event.Network = &evidence
	evidence.Role, evidence.RoleSource = "unknown", "unresolved"
	if event.networkRoleConflict {
		evidence.RoleSource = "conflicting_evidence"
	}
	countNetworkRole(g.cursor, event)
	g.cursor.NetworkGroupingSkipped++
}

func (g *networkGroupEvaluator) stage(key string, event SecurityEvent) error {
	if !event.valid("gcp") || event.Network == nil || !event.NetworkChecked {
		return publicError("response")
	}
	if g.cursor.NetworkPending < 0 || g.cursor.NetworkPending > maxPendingNetworkEvents {
		return publicError("unavailable")
	}
	if event.Time.Before(g.cursor.WindowWatermark) {
		// Out-of-order records cannot reopen an already published timestamp.
		g.skip(event)
		return nil
	}
	if g.cursor.NetworkPendingAt.IsZero() {
		g.cursor.NetworkPendingAt = event.Time
	}
	if !g.cursor.NetworkPendingAt.Equal(event.Time) {
		return publicError("conflict")
	}
	if g.cursor.NetworkPending == maxPendingNetworkEvents {
		records, err := g.records()
		if err != nil {
			return err
		}
		// A truncated timestamp could hide an opposing handshake. Keep the
		// entire group unclassified instead of publishing a false positive.
		for _, pending := range records {
			g.skip(pending)
		}
		if err := g.clear(); err != nil {
			return err
		}
		g.cursor.NetworkGroupLimited = true
	}
	if g.cursor.NetworkGroupLimited {
		g.skip(event)
		return nil
	}

	bucket, err := g.project.CreateBucketIfNotExists([]byte("network-pending"))
	if err != nil {
		return err
	}
	identity := g.store.fingerprint("network-pending-event", g.cursor.ID, key)
	if bucket.Get([]byte(identity)) != nil {
		return publicError("conflict")
	}
	if err := g.store.put(bucket, identity, networkEventForGroup(event)); err != nil {
		return err
	}
	g.cursor.NetworkPending++
	return nil
}

// Flush only when the stream advances to a different timestamp or the sampled
// input ends. All same-time proofs, including those on later pages, are visible
// together. A later timestamp can never supply initiation evidence to this one.
func (g *networkGroupEvaluator) flush() error {
	if g.cursor.NetworkPendingAt.IsZero() {
		return nil
	}
	records, err := g.records()
	if err != nil {
		return err
	}
	if len(records) > 0 && g.windows.root == nil {
		return publicError("unavailable")
	}
	g.roles.watermark = g.cursor.WindowWatermark
	for _, event := range records {
		if event.Network.Role == "request" && slices.Contains([]string{"tcp_connection", "firewall_connection"}, event.Network.RoleSource) {
			if _, err := g.roles.resolve(event); err != nil {
				return err
			}
		}
	}
	for _, event := range records {
		resolved, err := g.roles.resolve(event)
		if err != nil {
			return err
		}
		countNetworkRole(g.cursor, resolved)
		detections, err := g.windows.evaluate(resolved)
		if err != nil {
			return err
		}
		if err := g.publisher.publish(detections); err != nil {
			return err
		}
	}
	if err := g.clear(); err != nil {
		return err
	}
	g.cursor.NetworkPendingAt, g.cursor.NetworkGroupLimited = time.Time{}, false
	return nil
}
