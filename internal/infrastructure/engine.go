package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"vulman/internal/apperror"
)

type ReaderFactory func(context.Context, Project) (Reader, error)

type Engine struct {
	store         *Store
	factory       ReaderFactory
	mu            sync.Mutex
	jobs          map[string]context.CancelFunc
	networkChecks map[string]context.CancelFunc
	inventoryJobs map[string]context.CancelFunc
	mapJobs       map[string]context.CancelFunc
	tcpJobs       map[string]context.CancelFunc
	tcpDial       tcpDialFunc
	closed        bool
	wg            sync.WaitGroup
	ctx           context.Context
	cancel        context.CancelFunc
}

func New(s *Store, factory ReaderFactory) *Engine {
	if factory == nil {
		factory = func(ctx context.Context, project Project) (Reader, error) {
			record, _, err := s.CloudConnection(project.ID)
			if err != nil {
				return nil, err
			}

			return NewProjectGCPReader(ctx, record)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{store: s, factory: factory, jobs: map[string]context.CancelFunc{}, networkChecks: map[string]context.CancelFunc{}, ctx: ctx, cancel: cancel}
}

func (e *Engine) Start(id string, resume bool) error {
	return e.start(id, resume, false)
}

func (e *Engine) VerifyCurrent(id string) error {
	return e.start(id, false, true)
}

func (e *Engine) start(id string, resume, verificationOnly bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return publicError("unavailable")
	}

	if len(e.jobs) >= 2 || e.jobs[id] != nil || e.mapJobs[id] != nil {
		return publicError("busy")
	}

	project, cursor, err := e.store.beginRun(id, resume, verificationOnly)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(e.ctx, time.Duration(project.MaxMinutes)*time.Minute)
	e.jobs[id] = cancel
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		defer func() {
			e.mu.Lock()
			delete(e.jobs, id)
			e.mu.Unlock()
		}()

		e.analyze(ctx, project, cursor)
	}()
	return nil
}

func (e *Engine) Pause(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel := e.jobs[id]; cancel != nil {
		cancel()
	}
}

func (e *Engine) Active() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.jobs) != 0 || len(e.inventoryJobs) != 0 || len(e.tcpJobs) != 0 || len(e.mapJobs) != 0
}

func (e *Engine) ActiveProject(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.jobs[id] != nil || e.inventoryJobs[id] != nil || e.tcpJobs[id] != nil || e.mapJobs[id] != nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	e.closed = true
	e.cancel()
	for _, cancel := range e.jobs {
		cancel()
	}
	e.mu.Unlock()
	e.wg.Wait()
	return e.store.Close()
}

func (e *Engine) Check(ctx context.Context, project Project) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return publicError("unavailable")
	}

	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(e.ctx, cancel)
	defer stop()
	defer cancel()

	if err := Validate(&project); err != nil {
		return err
	}

	reader, err := e.factory(ctx, project)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	_, err = reader.Read(ctx, project, Run{From: now.Add(-24 * time.Hour), To: now}, "", 1, maxPageBytes)
	return err
}

func (e *Engine) analyze(ctx context.Context, project Project, cursor checkpoint) {
	reader, err := e.factory(ctx, project)
	if err == nil && (cursor.Phase == "logs" || cursor.Phase == "") {
		err = e.prefetchTCP(ctx, project, &cursor, reader)
	}
	if err == nil && (cursor.Phase == "logs" || cursor.Phase == "") {
		err = e.ingest(ctx, project, &cursor, reader)
	}
	if err == nil && (cursor.Phase == "logs" || cursor.Phase == "" || cursor.Phase == "verification") {
		err = e.verifyCurrent(ctx, project, &cursor, reader)
	}
	if err == nil && !cursor.VerificationOnly && cursor.Status != "interrupted" {
		err = e.matchArtifacts(ctx, project, &cursor, reader)
	}
	if err != nil {
		cursor.Status = "failed"
		cursor.Failure = apperror.Public(err)
		if errors.Is(ctx.Err(), context.Canceled) {
			cursor.Status = "interrupted"
			cursor.Failure = apperror.Public(publicError("interrupted"))
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			cursor.Status, cursor.Reason, cursor.Failure = "interrupted", "time_limit", nil
		} else if errors.Is(err, errByteLimit) {
			cursor.Status, cursor.Reason, cursor.Failure = "partial", "byte_limit", nil
		} else if errors.Is(err, errFindingLimit) {
			cursor.Status, cursor.Reason, cursor.Failure = "partial", "finding_limit", nil
		} else if errors.Is(err, errWindowLimit) {
			cursor.Status, cursor.Reason, cursor.Failure = "partial", "window_state_limit", nil
		}
	}

	// If this write fails (disk full or abrupt termination), the last durable
	// running checkpoint is recovered as interrupted when the database reopens.
	_ = e.store.finish(project.ID, cursor)
}

// Pagination parameters belong to a run. Legacy checkpoints keep their original
// 50-entry requests, including when an expired token replays the fixed window.
func logPageSize(run Run) int {
	if run.LogPageSize == 250 {
		return 250
	}
	return 50
}

func (e *Engine) ingest(ctx context.Context, project Project, cursor *checkpoint, reader Reader) error {
	resetToken := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		if cursor.Processed >= project.MaxEvents {
			cursor.Status, cursor.Reason = "partial", "event_limit"
			return nil
		}

		remaining := int64(project.MaxMiB)<<20 - cursor.Bytes
		if remaining <= 0 {
			return errByteLimit
		}

		// Keep query parameters and page size unchanged while following tokens.
		page, err := reader.Read(ctx, project, cursor.Run, cursor.PageToken, logPageSize(cursor.Run), remaining)
		if err != nil {
			cursor.Bytes += page.Bytes
		}
		if errors.Is(err, errPageToken) && cursor.PageToken != "" && !resetToken {
			// Tokens expire. Replay the fixed window; encrypted keyed event IDs
			// prevent already committed events from being counted twice.
			cursor.PageToken = ""
			resetToken = true
			continue
		}

		if err != nil {
			return err
		}

		events := make([]analyzedEvent, 0, len(page.Entries))
		for _, event := range page.Entries {
			if event.Timestamp.IsZero() || event.Timestamp.Before(cursor.From) || !event.Timestamp.Before(cursor.To) {
				return publicError("response")
			}

			key := e.store.eventKeyForRun(project.ID, cursor.Run, event)
			normalized := e.store.normalizeGCPEventForRun(project.ID, cursor.Run, event)
			events = append(events, analyzedEvent{Key: key, Findings: e.store.evaluateEvent(project.ID, cursor.ID, normalized), Images: e.store.deploymentImages(project, cursor.ID, event), Security: &normalized})
		}

		if err := e.store.commit(project.ID, cursor, page, events); err != nil {
			cursor.Bytes += page.Bytes
			return err
		}

		if cursor.Reason == "event_limit" {
			cursor.Status, cursor.Reason = "partial", "event_limit"
			return nil
		}

		// An empty page with a continuation token is not end-of-stream.
		if page.Next == "" {
			cursor.Status = "complete"
			return nil
		}
	}
}

func (e *Engine) verifyCurrent(ctx context.Context, project Project, cursor *checkpoint, reader Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := e.store.prepareVerification(project.ID, cursor); err != nil {
		return err
	}
	checker, available := reader.(verifier)
	limit := project.MaxVerifications
	if limit == 0 {
		limit = 200
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		work, found, err := e.store.nextVerification(project.ID, *cursor)
		if err != nil {
			return err
		}
		if !found {
			cursor.Phase = "done"
			cursor.Status, cursor.Reason = cursor.LogStatus, cursor.LogReason
			if cursor.Status == "" {
				cursor.Status = "complete"
			}
			if cursor.VerificationUnknown > 0 && cursor.Status == "complete" {
				cursor.Status, cursor.Reason = "partial", "verification_incomplete"
			}
			return nil
		}
		if attempt >= limit {
			cursor.Status, cursor.Reason = "interrupted", "verification_limit"
			return nil
		}
		remaining := int64(project.MaxMiB)<<20 - cursor.Bytes
		if remaining <= 0 {
			return errByteLimit
		}
		result := Verification{Status: "unknown", Reason: "missing_target", CheckedAt: time.Now().UTC()}
		var downloaded int64
		target := work.Record.Target
		if target != nil {
			result.Reason = "unsupported_target"
			if target.Kind == "firewall" || target.Kind == "project_iam" {
				if available {
					result, downloaded, err = checker.Verify(ctx, project, *target, remaining)
				} else {
					result.Reason = "connector_unavailable"
				}
			}
		}
		if err != nil {
			cursor.Bytes += downloaded
			return err
		}
		switch result.Status {
		case "confirmed", "not_present", "conditional", "unknown":
		default:
			result = Verification{Status: "unknown", Reason: "invalid_response", CheckedAt: time.Now().UTC()}
		}
		if err := e.store.commitVerification(project.ID, cursor, work, result, downloaded); err != nil {
			cursor.Bytes += downloaded
			return err
		}
	}
}

func canonicalJSON(raw json.RawMessage) string {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return "null"
	}

	data, _ := json.Marshal(value)
	return string(data)
}

func (s *Store) eventKeyForRun(project string, run Run, event Event) string {
	// Older checkpoints were created before HTTP request fields were decoded.
	// Preserve their fallback identities when an expired token replays a page.
	switch run.Rules {
	case "gcp-1", "infra-2", "infra-3", "infra-4", "infra-5", "infra-6", "infra-7", "infra-8", "infra-9", "infra-10", "infra-11":
		event.HTTP = nil
	}
	return s.eventKey(project, event)
}

func (s *Store) eventKey(project string, event Event) string {
	if event.InsertID != "" {
		return s.fingerprint("event-id", project, event.LogName, event.Timestamp.UTC().Format(time.RFC3339Nano), event.InsertID, canonicalJSON(event.Resource))
	}

	event.Resource = json.RawMessage(canonicalJSON(event.Resource))
	event.JSON = json.RawMessage(canonicalJSON(event.JSON))
	event.Audit = json.RawMessage(canonicalJSON(event.Audit))
	if len(event.HTTP) != 0 {
		event.HTTP = json.RawMessage(canonicalJSON(event.HTTP))
	}
	data, _ := json.Marshal(event)
	return s.fingerprint("event-payload", project, string(data))
}
