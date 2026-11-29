package main

import (
	"context"
	"strconv"
	"strings"

	"vulman/internal/apperror"
	"vulman/internal/infrastructure"
)

// Called with the desktop lock held. The independent database is opened lazily
// so unrelated software-project operations do not read infrastructure records.
func (d *Desktop) infrastructure() error {
	if d.closed {
		return apperror.New("application_is_stopping", "application is stopping")
	}

	if d.infra != nil {
		return nil
	}

	db, err := d.store.OpenInfrastructureDatabase()
	if err != nil {
		return err
	}

	legacy, err := d.store.CloudConnection("gcp")
	if err != nil {
		_ = db.Close()
		return err
	}
	count, err := db.MigrateCloudConnections(legacy)
	if err == nil && count > 0 && legacy.Revision > 0 {
		err = d.store.RetireLegacyCloudConnection("gcp", legacy.Revision)
	}
	if err != nil {
		_ = db.Close()
		return err
	}
	d.infraStore, d.infra = db, infrastructure.New(db, func(ctx context.Context, project infrastructure.Project) (infrastructure.Reader, error) {
		record, _, err := db.CloudConnection(project.ID)
		if err != nil {
			return nil, err
		}
		return infrastructure.NewProjectGCPReader(ctx, record)
	})
	return nil
}

func (d *Desktop) InfrastructureState(since, selected string) (_ infrastructure.Snapshot, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.Snapshot{}, err
	}

	prefix := strconv.FormatUint(d.workspaceGeneration, 10) + ":"
	version, _ := strings.CutPrefix(since, prefix)
	result, err := d.infraStore.Snapshot(version, selected)
	result.Version = prefix + result.Version
	return result, err
}

func (d *Desktop) PublicExposureInventory(id string, page int, search string) (_ infrastructure.PublicInventoryView, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.PublicInventoryView{}, err
	}
	return d.infraStore.PublicInventory(id, page, search)
}

func (d *Desktop) RefreshPublicExposureInventory(id string, resume bool) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}
	return d.infra.RefreshPublicInventory(id, resume)
}

func (d *Desktop) CancelPublicExposureInventory(id string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.infra != nil {
		d.infra.CancelPublicInventory(id)
	}
}

func (d *Desktop) PublicTCPScanOptions(id string, resume bool) (_ infrastructure.TCPScanOptions, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.TCPScanOptions{}, err
	}
	return d.infraStore.TCPScanOptions(id, resume)
}

func (d *Desktop) StartPublicTCPScan(id string, input infrastructure.TCPScanInput, resume bool) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}
	return d.infra.StartTCPScan(id, input, resume)
}

func (d *Desktop) CancelPublicTCPScan(id string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.infra != nil {
		d.infra.CancelTCPScan(id)
	}
}

func (d *Desktop) PublicTCPScanResults(id string, page int, search string) (_ infrastructure.TCPScanView, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.TCPScanView{}, err
	}
	return d.infraStore.TCPScanResults(id, page, search)
}

func (d *Desktop) SaveInfrastructureProject(id string, input infrastructure.Project) (_ infrastructure.Project, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.Project{}, err
	}

	return d.infraStore.Save(id, input)
}

func (d *Desktop) SaveInfrastructureProjectWithConnection(id string, input infrastructure.Project, connection CloudConnectionInput) (_ infrastructure.Project, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.Project{}, err
	}
	if connection.ProjectID != id {
		return infrastructure.Project{}, cloudDraftChanged()
	}
	draft, record, err := d.cloudInput(connection)
	if err != nil {
		return infrastructure.Project{}, err
	}
	if record.Project != strings.TrimSpace(input.CloudProject) {
		return infrastructure.Project{}, cloudDraftChanged()
	}
	if record.Mode != "" && len(record.CredentialJSON) > 0 {
		if _, err := infrastructure.NewProjectGCPReader(context.Background(), record); err != nil {
			return infrastructure.Project{}, err
		}
	}
	project, err := d.infraStore.SaveWithConnection(id, input, record, draft.BaseRevision)
	if err == nil {
		delete(d.cloudDrafts, draft.ID)
	}
	return project, err
}

func (d *Desktop) DeleteInfrastructureProject(id, name string) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}

	if err := d.infraStore.Delete(id, name); err != nil {
		return err
	}
	for draftID, draft := range d.cloudDrafts {
		if draft.ProjectID == id {
			if draftID == d.cloudOperationDraft {
				d.cancelCloudOperationLocked()
			}
			delete(d.cloudDrafts, draftID)
		}
	}
	return nil
}

func (d *Desktop) AnalyzeInfrastructureProject(id string, resume bool) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}

	return d.infra.Start(id, resume)
}

func (d *Desktop) PauseInfrastructureProject(id string) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}

	d.infra.Pause(id)
	return nil
}

func (d *Desktop) VerifyInfrastructureProject(id string) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}
	return d.infra.VerifyCurrent(id)
}

func (d *Desktop) CheckInfrastructureNetworkLogging(id string) (_ infrastructure.NetworkLoggingReport, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	if err := d.infrastructure(); err != nil {
		d.mu.Unlock()
		return infrastructure.NetworkLoggingReport{}, err
	}
	engine := d.infra
	d.mu.Unlock()
	return engine.CheckNetworkLogging(id)
}

func (d *Desktop) CancelInfrastructureNetworkLogging(id string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.infra != nil {
		d.infra.CancelNetworkLogging(id)
	}
}

func (d *Desktop) NetworkMap(id string) (_ infrastructure.NetworkMapView, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.NetworkMapView{}, err
	}
	return d.infraStore.NetworkMap(id)
}

func (d *Desktop) NetworkMapSecurity(id string) (_ infrastructure.MapSecurityView, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return infrastructure.MapSecurityView{}, err
	}

	return d.infraStore.NetworkMapSecurity(id)
}

func (d *Desktop) RefreshNetworkMap(id string, resume bool) (resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return err
	}
	return d.infra.RefreshNetworkMap(id, resume)
}

func (d *Desktop) CancelNetworkMap(id string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.infra != nil {
		d.infra.CancelNetworkMap(id)
	}
}
