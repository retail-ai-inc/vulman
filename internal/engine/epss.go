package engine

import (
	"time"
	"vulman/internal/apperror"
	"vulman/internal/model"
)

func (e *Engine) UpdateEPSSDatabase(rebuild bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return apperror.New("application_is_stopping", "application is stopping")
	}
	e.lastEPSSAttempt = time.Now()
	return e.EPSS.Start(e.ctx, rebuild)
}

func (e *Engine) updateEPSSDue(now time.Time, settings model.Settings) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || now.Sub(e.lastEPSSAttempt) < 15*time.Minute {
		return
	}
	schedule := settings.EPSSUpdateSchedule
	if schedule == "" {
		schedule = "daily"
	}
	if schedule != "daily" {
		return
	}
	stats, err := e.EPSS.Stats()
	if err != nil || stats.Running || !stats.Initialized && !stats.Resumable {
		return
	}
	if !stats.Resumable && now.Sub(stats.CheckedAt) < 24*time.Hour {
		return
	}
	// First download is explicit. Interrupted updates resume only after the
	// configured interval, avoiding a hot retry loop on network/provider errors.
	if stats.Resumable && !e.lastEPSSAttempt.IsZero() && now.Sub(e.lastEPSSAttempt) < 24*time.Hour {
		return
	}
	e.lastEPSSAttempt = now
	_ = e.EPSS.Start(e.ctx, false)
}
