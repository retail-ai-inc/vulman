package main

import (
	"vulman/internal/apperror"
	"vulman/internal/epssdb"
)

func (d *Desktop) EPSSForCVEs(ids []string) (_ epssdb.View, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed || d.engine == nil {
		return epssdb.View{}, apperror.New("application_is_stopping", "application is stopping")
	}
	return d.engine.EPSS.Lookup(ids)
}

func (d *Desktop) UpdateEPSSDatabase() (resultErr error) { return d.updateEPSS(false) }

func (d *Desktop) RebuildEPSSDatabase() (resultErr error) { return d.updateEPSS(true) }

func (d *Desktop) updateEPSS(rebuild bool) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed || d.engine == nil {
		return apperror.New("application_is_stopping", "application is stopping")
	}
	return d.engine.UpdateEPSSDatabase(rebuild)
}

func (d *Desktop) StopEPSSDatabaseUpdate() (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed || d.engine == nil {
		return apperror.New("application_is_stopping", "application is stopping")
	}
	d.engine.EPSS.Stop()
	return nil
}
