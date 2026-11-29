package infrastructure

import (
	"context"
	"errors"
	"time"

	"vulman/internal/apperror"
)

func (e *Engine) RefreshNetworkMap(id string, resume bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return publicError("unavailable")
	}
	if e.mapJobs == nil {
		e.mapJobs = map[string]context.CancelFunc{}
	}
	if len(e.mapJobs) >= 2 || e.mapJobs[id] != nil || e.jobs[id] != nil || e.inventoryJobs[id] != nil || e.tcpJobs[id] != nil {
		return publicError("busy")
	}
	project, cursor, err := e.store.beginMap(id, resume)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, time.Duration(min(project.MaxMinutes, 5))*time.Minute)
	e.mapJobs[id] = cancel
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		defer func() { e.mu.Lock(); delete(e.mapJobs, id); e.mu.Unlock() }()
		reader, err := e.factory(ctx, project)
		connector, ok := reader.(networkMapReader)
		if err != nil || !ok {
			_ = e.store.interruptMap(id, cursor, "credentials")
			return
		}
		resetToken := false
		for cursor.Status == "running" {
			if ctx.Err() != nil {
				_ = e.store.interruptMap(id, cursor, mapContextStop(ctx))
				return
			}
			remaining := min(int64(project.MaxMiB)<<20, int64(mapByteLimit)) - cursor.Progress.Bytes
			var batch mapBatch
			var token string
			var size int64
			var events []Event
			reason := ""
			if remaining <= 0 {
				reason = "byte_limit"
			} else if cursor.Progress.Phase == "inventory" {
				page, readErr := connector.ReadMapInventory(ctx, project, cursor.Run.To, cursor.Token, remaining)
				batch, token, size, err = page.mapBatch, page.Next, page.Bytes, readErr
				if page.Partial {
					reason = "partial"
				}
			} else {
				page, readErr := connector.ReadMapLogs(ctx, project, cursor.Run, cursor.Token, remaining)
				events, token, size, err = page.Entries, page.Next, page.Bytes, readErr
			}
			if ctx.Err() != nil {
				_ = e.store.interruptMap(id, cursor, mapContextStop(ctx))
				return
			}
			if errors.Is(err, errPageToken) && cursor.Token != "" && !resetToken {
				if resetErr := e.store.resetMapToken(id, &cursor); resetErr != nil {
					_ = e.store.interruptMap(id, cursor, "unavailable")
					return
				}
				resetToken = true
				continue
			}
			if err != nil {
				if errors.Is(err, errByteLimit) {
					reason = "byte_limit"
					// Bounded readers consume one lookahead byte to detect overflow.
					// Discard that incomplete page and saturate budget accounting so
					// the committed graph can publish atomically as partial coverage.
					size = min(size, remaining)
				} else if cursor.Progress.Phase == "inventory" {
					reason = "unavailable"
					var coded verificationError
					if errors.As(err, &coded) {
						reason = inventoryReason(string(coded))
					}
				} else if apperror.Public(err).Code == "infra_access" {
					reason = "permission_denied"
				} else {
					_ = e.store.interruptMap(id, cursor, "unavailable")
					return
				}
				batch, events, token = mapBatch{}, nil, ""
			}
			if mapLimitReason(reason) {
				batch, events, token = mapBatch{}, nil, ""
			}
			if err = e.store.commitMap(id, &cursor, batch, token, size, events, reason); err != nil {
				if errors.Is(err, errMapCapacity) {
					limit := "limit"
					if errors.Is(err, errMapNodeLimit) {
						limit = "node_limit"
					} else if errors.Is(err, errMapEdgeLimit) {
						limit = "edge_limit"
					}
					err = e.store.commitMap(id, &cursor, mapBatch{}, "", size, nil, limit)
				}
				if err != nil {
					_ = e.store.interruptMap(id, cursor, "unavailable")
					return
				}
			}
		}
	}()
	return nil
}

func (e *Engine) CancelNetworkMap(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel := e.mapJobs[id]; cancel != nil {
		cancel()
	}
}

func mapContextStop(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "time_limit"
	}
	return "cancelled"
}
