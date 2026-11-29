package infrastructure

import (
	"context"
	"errors"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/apperror"
)

const tcpPrefetchLookback = time.Minute
const tcpPrefetchMaxRecords = 2000
const tcpPrefetchMaxBytes int64 = 8 << 20
const tcpPrefetchMaxTime = 15 * time.Second
const tcpPrefetchPageSize = 250
const tcpPrefetchMaxPages = 16

// Dynamic jsonPayload keys cannot be selected individually by the Logging API.
// Payloads stay in memory; text, audit and unrelated entry fields are omitted.
const tcpPrefetchFields = "entries(timestamp,insertId,logName,resource(type,labels),jsonPayload),nextPageToken"

type tcpHandshakeReader interface {
	ReadTCPHandshakes(context.Context, Project, Run, string, int, int64) (Page, error)
}

// Only aggregate progress reaches the desktop interface. Tokens and elapsed
// budget live in the encrypted checkpoint, not in this public progress record.
type TCPPrefetchProgress struct {
	Status          string            `json:"status"`
	Reason          string            `json:"reason,omitempty"`
	Records         int               `json:"records"`
	Proofs          int               `json:"proofs"`
	Pages           int               `json:"pages"`
	Bytes           int64             `json:"bytes"`
	CacheAtCapacity bool              `json:"cache_at_capacity,omitempty"`
	Failure         *apperror.Message `json:"failure,omitempty"`
}

// A connection proof contains no address, port number, resource name, raw log,
// verification target or credential. Five-tuples already include network scope.
type tcpHandshakeProof struct {
	At      time.Time `json:"at"`
	Forward string    `json:"forward"`
	Reverse string    `json:"reverse"`
}

func tcpPrefetchEligible(p Project, run Run) bool {
	return p.Provider == "gcp" && (groupedNetworkRun(run.Rules) || run.Rules == "infra-7") && !run.VerificationOnly && !run.From.IsZero() && run.From.Before(run.To) &&
		effectiveWindowRules(run.WindowRules).PortScan.Enabled && (slices.Contains(p.Sources, "vpc_flow") || slices.Contains(p.Sources, "application"))
}

func tcpPrefetchDone(progress *TCPPrefetchProgress) bool {
	return progress == nil || slices.Contains([]string{"complete", "limited", "unavailable"}, progress.Status)
}

func tcpPrefetchByteBudget(p Project) int64 {
	// Reserve at least three quarters of the shared budget for actual analysis.
	return min(tcpPrefetchMaxBytes, (int64(p.MaxMiB)<<20)/4)
}

type tcpPrefetchCommit struct {
	Next    string
	Bytes   int64
	Records int
	Proofs  []tcpHandshakeProof
	Elapsed time.Duration
	Advance bool
	Reset   bool
	Status  string
	Reason  string
	Failure *apperror.Message
}

// Every successful page stages encrypted keyed proofs with its encrypted token
// in one transaction. Terminal commits sort and seed those proofs atomically,
// then delete staging. A crash can expose neither half a page nor half a seed.
func (s *Store) commitTCPPrefetch(id string, cursor *checkpoint, input tcpPrefetchCommit) error {
	if cursor.TCPPrefetch == nil || tcpPrefetchDone(cursor.TCPPrefetch) || !slices.Contains([]string{"running", "complete", "limited", "unavailable"}, input.Status) ||
		input.Bytes < 0 || input.Elapsed < 0 || input.Records < 0 || input.Records > tcpPrefetchPageSize || len(input.Proofs) > input.Records || len(input.Next) > 16384 ||
		!input.Advance && (input.Records != 0 || len(input.Proofs) != 0) {
		return publicError("conflict")
	}

	next := *cursor
	progress := *cursor.TCPPrefetch
	next.TCPPrefetch = &progress
	err := s.update(func(root *bolt.Bucket) error {
		bucket, record, err := s.project(root, id)
		if err != nil {
			return err
		}

		saved := record.Checkpoint
		if saved == nil || saved.ID != cursor.ID || saved.Status != "running" || saved.Revision != record.Revision || saved.TCPPrefetch == nil ||
			!tcpPrefetchEligible(record.Project, cursor.Run) || saved.TCPPrefetchToken != cursor.TCPPrefetchToken || saved.TCPPrefetchElapsed != cursor.TCPPrefetchElapsed ||
			saved.TCPPrefetch.Records != progress.Records || saved.TCPPrefetch.Proofs != progress.Proofs || saved.TCPPrefetch.Bytes != progress.Bytes || saved.TCPPrefetch.Pages != progress.Pages || saved.TCPPrefetch.Status != progress.Status ||
			progress.Records+input.Records > tcpPrefetchMaxRecords || progress.Pages >= tcpPrefetchMaxPages && input.Advance {
			return publicError("conflict")
		}
		available := max(int64(0), min(tcpPrefetchByteBudget(record.Project)-progress.Bytes, (int64(record.MaxMiB)<<20)-cursor.Bytes))
		if input.Bytes > available+1 {
			return publicError("response")
		}

		staging, err := bucket.CreateBucketIfNotExists([]byte("tcp-prefetch"))
		if err != nil {
			return err
		}

		for _, proof := range input.Proofs {
			if !validFingerprint(proof.Forward) || !validFingerprint(proof.Reverse) || proof.At.Before(cursor.From.Add(-tcpPrefetchLookback)) || !proof.At.Before(cursor.From) {
				return publicError("response")
			}

			key := s.fingerprint("tcp-prefetch-proof", cursor.ID, proof.Forward, proof.Reverse, proof.At.UTC().Format(time.RFC3339Nano))
			if staging.Get([]byte(key)) != nil {
				continue
			}

			if err := s.put(staging, key, proof); err != nil {
				return err
			}
			progress.Proofs++
		}

		progress.Status, progress.Reason, progress.Failure = input.Status, input.Reason, input.Failure
		progress.Records += input.Records
		progress.Bytes += input.Bytes
		next.Bytes += input.Bytes
		next.TCPPrefetchElapsed = min(tcpPrefetchMaxTime, next.TCPPrefetchElapsed+min(input.Elapsed, tcpPrefetchMaxTime))
		if input.Advance {
			progress.Pages++
			next.TCPPrefetchToken, next.TCPPrefetchTokenAt = input.Next, time.Now().UTC()
		}
		if input.Reset {
			next.TCPPrefetchToken, next.TCPPrefetchTokenAt = "", time.Time{}
		}

		if tcpPrefetchDone(&progress) {
			proofs := make([]tcpHandshakeProof, 0, progress.Proofs)
			if err := staging.ForEach(func(key, value []byte) error {
				if value == nil || len(proofs) >= tcpPrefetchMaxRecords {
					return publicError("unavailable")
				}
				var proof tcpHandshakeProof
				if err := s.get(staging, string(key), &proof); err != nil {
					return err
				}
				if proof.At.Before(cursor.From.Add(-tcpPrefetchLookback)) || !proof.At.Before(cursor.From) {
					return publicError("unavailable")
				}
				proofs = append(proofs, proof)
				return nil
			}); err != nil {
				return err
			}
			if len(proofs) != progress.Proofs {
				return publicError("unavailable")
			}

			// The API reads newest first to prioritize a capped sample. Restore
			// chronology before using the existing conflict and expiry policy.
			slices.SortFunc(proofs, func(a, b tcpHandshakeProof) int { return a.At.Compare(b.At) })
			roles := networkRoleResolver{store: s, project: bucket, run: cursor.ID, seconds: max(60, windowBucketSeconds(windowRuleDefinitionsForRun(cursor.Run)))}
			for _, proof := range proofs {
				if err := roles.seed(proof); err != nil {
					return err
				}
				progress.CacheAtCapacity = progress.CacheAtCapacity || roles.count >= maxNetworkConnections
			}

			if err := bucket.DeleteBucket([]byte("tcp-prefetch")); err != nil {
				return err
			}
			next.TCPPrefetchToken, next.TCPPrefetchTokenAt = "", time.Time{}
		}

		record.Checkpoint = &next
		return s.put(bucket, s.fingerprint("project", id), record)
	})
	if err == nil {
		*cursor = next
	}

	return err
}

func (e *Engine) prefetchTCP(ctx context.Context, project Project, cursor *checkpoint, reader Reader) error {
	// A missing marker is an older frozen run, not a request to add a new phase.
	if tcpPrefetchDone(cursor.TCPPrefetch) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	collector, supported := reader.(tcpHandshakeReader)
	if !supported {
		return e.store.commitTCPPrefetch(project.ID, cursor, tcpPrefetchCommit{Status: "unavailable", Reason: "unsupported"})
	}

	remainingTime := tcpPrefetchMaxTime - cursor.TCPPrefetchElapsed
	if remainingTime <= 0 {
		return e.store.commitTCPPrefetch(project.ID, cursor, tcpPrefetchCommit{Status: "limited", Reason: "time_limit"})
	}

	prefetchCtx, cancel := context.WithTimeout(ctx, remainingTime)
	defer cancel()
	resetToken := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		progress := cursor.TCPPrefetch
		remaining := min(tcpPrefetchByteBudget(project)-progress.Bytes, (int64(project.MaxMiB)<<20)-cursor.Bytes)
		limit := ""
		switch {
		case prefetchCtx.Err() != nil:
			limit = "time_limit"
		case progress.Records >= tcpPrefetchMaxRecords:
			limit = "event_limit"
		case progress.Pages >= tcpPrefetchMaxPages:
			limit = "page_limit"
		case remaining <= 0:
			limit = "byte_limit"
		}
		if limit != "" {
			return e.store.commitTCPPrefetch(project.ID, cursor, tcpPrefetchCommit{Status: "limited", Reason: limit})
		}

		started := time.Now()
		page, readErr := collector.ReadTCPHandshakes(prefetchCtx, project, cursor.Run, cursor.TCPPrefetchToken, tcpPrefetchPageSize, remaining)
		input := tcpPrefetchCommit{Bytes: page.Bytes, Elapsed: time.Since(started), Status: "running"}
		if err := ctx.Err(); err != nil {
			// Charge a canceled attempt, but discard its uncommitted raw page.
			if commitErr := e.store.commitTCPPrefetch(project.ID, cursor, input); commitErr != nil {
				return commitErr
			}
			return err
		}
		if errors.Is(readErr, errPageToken) && cursor.TCPPrefetchToken != "" && !resetToken {
			input.Reset, resetToken = true, true
			if err := e.store.commitTCPPrefetch(project.ID, cursor, input); err != nil {
				return err
			}
			continue
		}

		if readErr == nil {
			if len(page.Entries) > tcpPrefetchPageSize || len(page.Next) > 16384 || page.Bytes < 0 || page.Bytes > remaining || page.Next != "" && page.Next == cursor.TCPPrefetchToken {
				readErr = publicError("response")
			} else {
				input.Advance, input.Next = true, page.Next
				input.Records = min(len(page.Entries), tcpPrefetchMaxRecords-progress.Records)
				for _, raw := range page.Entries[:input.Records] {
					if networkLogKind(raw.LogName) != "vpc_flow" || raw.Timestamp.Before(cursor.From.Add(-tcpPrefetchLookback)) || !raw.Timestamp.Before(cursor.From) {
						readErr = publicError("response")
						break
					}

					event := e.store.normalizeGCPEventForRun(project.ID, cursor.Run, raw)
					if event.NetworkChecked && event.Network != nil && event.Network.Protocol == "tcp" && event.Network.Role == "request" && event.Network.RoleSource == "tcp_connection" && event.NetworkFlowKey != "" && event.NetworkReverseKey != "" {
						input.Proofs = append(input.Proofs, tcpHandshakeProof{At: event.Time, Forward: event.NetworkFlowKey, Reverse: event.NetworkReverseKey})
					}
				}
			}
		}

		switch {
		case errors.Is(readErr, errByteLimit):
			input.Status, input.Reason = "limited", "byte_limit"
		case prefetchCtx.Err() != nil:
			input.Status, input.Reason = "limited", "time_limit"
		case readErr != nil:
			input.Status, input.Reason, input.Failure = "unavailable", "read_failed", apperror.Public(readErr)
		case input.Records < len(page.Entries):
			input.Status, input.Reason = "limited", "event_limit"
		case page.Next == "":
			input.Status = "complete"
		}
		if readErr != nil {
			input.Advance, input.Records, input.Proofs = false, 0, nil
		}
		if err := e.store.commitTCPPrefetch(project.ID, cursor, input); err != nil {
			return err
		}
		if tcpPrefetchDone(cursor.TCPPrefetch) {
			return nil
		}
	}
}
