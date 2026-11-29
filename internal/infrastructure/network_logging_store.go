package infrastructure

import (
	"context"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/apperror"
)

type networkLoggingRecord struct {
	Report             NetworkLoggingReport `json:"report"`
	ConnectionRevision uint64               `json:"connection_revision"`
}

func (s *Store) saveNetworkLogging(id string, connectionRevision uint64, report NetworkLoggingReport) error {
	return s.update(func(root *bolt.Bucket) error {
		bucket, p, err := s.project(root, id)
		if err != nil {
			return err
		}
		var connection struct {
			Revision uint64 `json:"revision"`
		}
		if err := s.get(bucket, s.fingerprint("cloud-connection", id), &connection); err != nil {
			return err
		}
		if !report.valid(p.Project) || connection.Revision != connectionRevision {
			return publicError("conflict")
		}
		return s.put(bucket, s.fingerprint("network-logging", id), networkLoggingRecord{Report: report, ConnectionRevision: connectionRevision})
	})
}

func (e *Engine) CheckNetworkLogging(id string) (NetworkLoggingReport, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return NetworkLoggingReport{}, publicError("unavailable")
	}
	if len(e.networkChecks) >= 2 || e.networkChecks[id] != nil {
		e.mu.Unlock()
		return NetworkLoggingReport{}, publicError("busy")
	}
	ctx, cancel := context.WithTimeout(e.ctx, 90*time.Second)
	e.networkChecks[id] = cancel
	e.wg.Add(1)
	e.mu.Unlock()
	defer func() {
		cancel()
		e.mu.Lock()
		delete(e.networkChecks, id)
		e.mu.Unlock()
		e.wg.Done()
	}()
	connection, p, err := e.store.CloudConnection(id)
	if err != nil {
		return NetworkLoggingReport{}, err
	}
	reader, err := e.factory(ctx, p)
	if err != nil {
		return NetworkLoggingReport{}, err
	}
	checker, ok := reader.(networkLoggingReader)
	if !ok {
		return NetworkLoggingReport{}, apperror.New("infra_network_logging_unavailable", "This cloud connection cannot check network logging readiness.")
	}
	report, err := checker.CheckNetworkLogging(ctx, p)
	if ctx.Err() != nil {
		return NetworkLoggingReport{}, apperror.New("infra_network_logging_interrupted", "The network logging check was cancelled or timed out. Earlier results are retained.")
	}
	if err != nil {
		return NetworkLoggingReport{}, err
	}
	if err := e.store.saveNetworkLogging(id, connection.Revision, report); err != nil {
		return NetworkLoggingReport{}, err
	}
	return report, nil
}

func (e *Engine) CancelNetworkLogging(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel := e.networkChecks[id]; cancel != nil {
		cancel()
	}
}
