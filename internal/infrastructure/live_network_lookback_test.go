//go:build integration

package infrastructure

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

const liveHandshakeLookback = 5 * time.Minute
const liveHandshakeMaxRecords = 10000
const liveHandshakeMaxBytes int64 = 32 << 20
const liveHandshakePageSize = 500
const liveHandshakeMaxPages = 20

// jsonPayload is a dynamic Struct: the API rejects selectors for its arbitrary
// keys. Keep that payload ephemeral and omit text, audit and unrelated fields.
const liveHandshakeFields = "entries(timestamp,insertId,logName,resource(type,labels),jsonPayload),nextPageToken"

// Diagnostic inputs contain only fixed evidence, keyed identities and times.
// In particular, no verification target, raw payload or resource name survives.
func liveNetworkEvidenceOnly(event SecurityEvent) SecurityEvent {
	result := SecurityEvent{
		Schema: event.Schema, Provider: event.Provider, Time: event.Time, ResourceKey: event.ResourceKey,
		SourceKey: event.SourceKey, ServiceKey: event.ServiceKey, NetworkFlowKey: event.NetworkFlowKey, NetworkReverseKey: event.NetworkReverseKey,
		NetworkKey: event.NetworkKey, PortKey: event.PortKey, NetworkChecked: event.NetworkChecked, NetworkSkipped: event.NetworkSkipped,
		networkRoleConflict: event.networkRoleConflict, networkReplyHint: event.networkReplyHint,
	}
	if slices.Contains(event.Facts, "port_scan") {
		result.Facts = []string{"port_scan"}
	}
	if event.Network != nil {
		value := *event.Network
		result.Network = &value
	}
	return result
}

type liveHandshakeRead struct {
	Records  int       `json:"records"`
	Proofs   int       `json:"valid_proofs"`
	Skipped  int       `json:"unusable_records"`
	Pages    int       `json:"pages"`
	Bytes    int64     `json:"downloaded_bytes"`
	Complete bool      `json:"complete"`
	Limit    string    `json:"limit,omitempty"`
	Newest   time.Time `json:"newest_record,omitempty"`
	Oldest   time.Time `json:"oldest_record,omitempty"`
}

// No checkpoint is advanced here. An interrupted diagnostic can restart this
// fixed bounded read; it cannot partially publish analysis or retain raw logs.
func readLiveHandshakeProofs(ctx context.Context, s *Store, reader Reader, p Project, run Run) (result liveHandshakeRead, proofs []SecurityEvent, resultErr error) {
	defer func() {
		slices.SortStableFunc(proofs, func(a, b SecurityEvent) int { return a.Time.Compare(b.Time) })
	}()
	if !slices.Equal(p.Sources, []string{"vpc_flow"}) || run.To.Sub(run.From) != liveHandshakeLookback {
		return result, nil, errors.New("invalid handshake lookback scope")
	}
	var last time.Time
	token := ""
	seenTokens := map[string]bool{}
	for result.Pages < liveHandshakeMaxPages && result.Records < liveHandshakeMaxRecords && result.Bytes < liveHandshakeMaxBytes {
		if err := ctx.Err(); err != nil {
			result.Limit = "time_or_cancellation"
			return result, proofs, err
		}
		page, err := reader.Read(ctx, p, run, token, liveHandshakePageSize, liveHandshakeMaxBytes-result.Bytes)
		result.Bytes += page.Bytes
		if err != nil {
			if errors.Is(err, errByteLimit) {
				result.Limit = "bytes"
			} else if ctx.Err() != nil {
				result.Limit = "time_or_cancellation"
			}
			return result, proofs, err
		}
		if page.Bytes < 0 || result.Bytes > liveHandshakeMaxBytes || len(page.Entries) > liveHandshakePageSize || result.Records+len(page.Entries) > liveHandshakeMaxRecords || len(page.Next) > 16384 {
			return result, nil, errors.New("unbounded handshake response")
		}
		result.Pages++
		for _, raw := range page.Entries {
			if err := ctx.Err(); err != nil {
				result.Limit = "time_or_cancellation"
				return result, proofs, err
			}
			if networkLogKind(raw.LogName) != "vpc_flow" || raw.Timestamp.Before(run.From) || !raw.Timestamp.Before(run.To) || !last.IsZero() && raw.Timestamp.After(last) {
				return result, nil, errors.New("handshake outside frozen ordered scope")
			}
			last = raw.Timestamp
			if result.Records == 0 {
				result.Newest = raw.Timestamp
			}
			result.Oldest = raw.Timestamp
			result.Records++
			event := s.normalizeGCPEventForRun(p.ID, run, raw)
			if event.NetworkChecked && event.Network != nil && event.Network.Protocol == "tcp" && event.Network.Role == "request" && event.Network.RoleSource == "tcp_connection" && event.NetworkFlowKey != "" && event.NetworkReverseKey != "" {
				proofs = append(proofs, liveNetworkEvidenceOnly(event))
				result.Proofs++
			} else {
				result.Skipped++
			}
		}
		if page.Next == "" {
			result.Complete = true
			return result, proofs, nil
		}
		if seenTokens[page.Next] {
			return result, nil, errors.New("repeated handshake page token")
		}
		seenTokens[page.Next], token = true, page.Next
	}
	result.Limit = "records_or_pages"
	if result.Bytes >= liveHandshakeMaxBytes {
		result.Limit = "bytes"
	}
	return result, proofs, nil
}

type liveHandshakeMatch struct {
	Seconds         int  `json:"correlation_seconds"`
	Requests        int  `json:"requests"`
	Replies         int  `json:"replies"`
	Unresolved      int  `json:"unresolved"`
	Conflicting     int  `json:"conflicting"`
	CacheAtCapacity bool `json:"cache_reached_capacity"`
}

var errLiveHandshakeRollback = errors.New("rollback diagnostic handshake analysis")

// Exercise the actual encrypted resolver, but deliberately roll back every
// change. Findings, window counters and the durable cursor are never updated.
func probeLiveHandshakeMatches(ctx context.Context, s *Store, p Project, run Run, proofs, targets []SecurityEvent, seconds int) (liveHandshakeMatch, error) {
	result := liveHandshakeMatch{Seconds: seconds}
	if seconds < 60 || seconds > int(liveHandshakeLookback/time.Second) || len(proofs) > liveHandshakeMaxRecords || len(targets) > 1000 {
		return result, errors.New("unbounded handshake analysis")
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		if bucket.Bucket([]byte("network-connections")) != nil {
			if err := bucket.DeleteBucket([]byte("network-connections")); err != nil {
				return err
			}
		}
		roles := networkRoleResolver{store: s, project: bucket, run: run.ID, seconds: int64(seconds)}
		var last time.Time
		for _, proof := range proofs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if proof.Time.Before(run.From.Add(-liveHandshakeLookback)) || !proof.Time.Before(run.From) || proof.Time.Before(last) || proof.Network == nil || proof.Network.Role != "request" || proof.Network.RoleSource != "tcp_connection" {
				return errors.New("invalid earlier handshake proof")
			}
			last = proof.Time
			if _, err := roles.resolve(proof); err != nil {
				return err
			}
			result.CacheAtCapacity = result.CacheAtCapacity || roles.count >= maxNetworkConnections
		}
		for _, event := range targets {
			if err := ctx.Err(); err != nil {
				return err
			}
			if event.Time.Before(run.From) || !event.Time.Before(run.To) || event.Time.Before(last) || event.Network == nil || event.Network.Role != "unknown" {
				return errors.New("invalid unknown handshake target")
			}
			last = event.Time
			resolved, err := roles.resolve(event)
			if err != nil {
				return err
			}
			switch resolved.Network.Role {
			case "request":
				result.Requests++
			case "reply":
				result.Replies++
			default:
				if resolved.Network.RoleSource == "conflicting_evidence" {
					result.Conflicting++
				} else {
					result.Unresolved++
				}
			}
		}
		return errLiveHandshakeRollback
	})
	if errors.Is(err, errLiveHandshakeRollback) {
		return result, nil
	}
	// Never publish partial classifications after interruption or invalid input.
	return liveHandshakeMatch{Seconds: seconds}, err
}

func liveEarlierHandshakes(t *testing.T, ctx context.Context, s *Store, g *gcpReader, p Project, run Run, guard *liveReadGuard, impersonate string, analysis *liveNetworkUnknownAnalysis) {
	t.Helper()
	seconds := max(60, effectiveWindowRules(p.WindowRules).PortScan.WindowSeconds)
	var targets []SecurityEvent
	for _, event := range analysis.unknown {
		if analysis.reason(event, time.Duration(seconds)*time.Second) == "no_confirmation_in_sample" {
			targets = append(targets, event.event)
		}
	}
	before := encryptedProjectRecords(t, s, p.ID)
	lookback := run
	lookback.From, lookback.To = run.From.Add(-liveHandshakeLookback), run.From
	original := g.client.Transport
	g.client.Transport = liveNetworkTransport{guard: guard, project: p, run: lookback, impersonate: impersonate, initiationOnly: true, proofProjection: true}
	defer func() { g.client.Transport = original }()
	readCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	read, proofs, err := readLiveHandshakeProofs(readCtx, s, g, p, lookback)
	if err != nil && !errors.Is(err, errByteLimit) && readCtx.Err() == nil {
		t.Fatal("bounded earlier-handshake read failed: " + liveErrorCode(err))
	}
	var matches []liveHandshakeMatch
	windows := []int{seconds, 180, 300}
	slices.Sort(windows)
	for _, window := range slices.Compact(windows) {
		match, err := probeLiveHandshakeMatches(ctx, s, p, run, proofs, targets, window)
		if err != nil {
			t.Fatal("rollback-only handshake analysis failed: " + liveErrorCode(err))
		}
		matches = append(matches, match)
	}
	if !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("diagnostic changed encrypted baseline findings or checkpoints")
	}
	printLiveJSON(t, "LIVE_EARLIER_HANDSHAKES_RESULT", map[string]any{
		"sample_from": run.From, "sample_to": run.To, "lookback_from": lookback.From, "lookback_to": lookback.To,
		"lookback_seconds": int(liveHandshakeLookback / time.Second), "max_records": liveHandshakeMaxRecords, "max_bytes": liveHandshakeMaxBytes, "max_seconds": 45,
		"target_reason": "no_confirmation_in_sample", "target_records": len(targets), "read": read,
		"current_policy_seconds": seconds, "matches_by_retention": matches, "longer_retention_is_candidate_only": true,
		"existing_cache_capacity": maxNetworkConnections,
		"raw_logs_stored":         false, "production_workspace_modified": false, "cloud_writes": false,
		"rollback_only_analysis": true, "encrypted_baseline_unchanged": true, "restart_from_frozen_window": true,
	})
}
