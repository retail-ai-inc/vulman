package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"
	"vulman/internal/infrastructure"
	"vulman/internal/model"
)

type CloudConnectionInput struct {
	Provider     string `json:"provider"`
	ProjectID    string `json:"project_id"`
	DraftID      string `json:"draft_id"`
	Mode         string `json:"mode"`
	Project      string `json:"project"`
	QuotaProject string `json:"quota_project"`
	Impersonate  string `json:"impersonate"`
	Version      string `json:"version"`
}

type cloudDraft struct {
	ID           string
	ProjectID    string
	Record       cloudconnection.Record
	BaseRevision uint64
	Revision     uint64
	UpdatedAt    time.Time
}

func (d *Desktop) cloudVersion(draft *cloudDraft) string {
	return fmt.Sprintf("%d:%s:%d", d.workspaceGeneration, draft.ID, draft.Revision)
}

// Only the public application's OAuth client can be shared. Account tokens and
// optional custom clients remain in the individual project's encrypted record.
func (d *Desktop) cloudOAuthClient(record cloudconnection.Record) ([]byte, string, error) {
	if len(record.OAuthClient) > 0 {
		_, err := infrastructure.GCPDesktopClient(record.OAuthClient)
		return record.OAuthClient, "project", err
	}
	load := d.applicationOAuthClient
	if load == nil {
		load = infrastructure.ApplicationGCPDesktopClient
	}
	data, err := load()
	if err == nil {
		_, err = infrastructure.GCPDesktopClient(data)
	}
	return data, "application", err
}

func (d *Desktop) cloudSummary(draft *cloudDraft) cloudconnection.Summary {
	record := draft.Record
	summary := cloudconnection.Summary{ProjectID: draft.ProjectID, DraftID: draft.ID, Provider: record.Provider, Mode: record.Mode, Project: record.Project, QuotaProject: record.QuotaProject, Impersonate: record.Impersonate, CustomOAuthConfigured: len(record.OAuthClient) > 0, Version: d.cloudVersion(draft)}
	if _, source, err := d.cloudOAuthClient(record); err == nil {
		summary.OAuthConfigured, summary.OAuthSource = true, source
	}
	info, err := infrastructure.InspectGCPIdentity(record.CredentialJSON)
	summary.Configured = err == nil
	summary.CredentialKind, summary.Principal = info.Kind, info.Principal
	if record.Impersonate != "" {
		summary.Principal = record.Impersonate
	}
	legacy, readErr := d.store.CloudConnection("gcp")
	summary.LegacyAvailable = readErr == nil && legacy.Revision > 0
	return summary
}

// Draft credentials stay in backend memory until the one Save project action.
// Opening or cancelling an editor never creates a project or saves a key.
func (d *Desktop) BeginCloudConnection(projectID string) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return cloudconnection.Summary{}, err
	}
	if d.cloudDrafts == nil {
		d.cloudDrafts = map[string]*cloudDraft{}
	}
	for id, draft := range d.cloudDrafts {
		if time.Since(draft.UpdatedAt) > 30*time.Minute && id != d.cloudOperationDraft {
			delete(d.cloudDrafts, id)
		}
	}
	if len(d.cloudDrafts) >= 16 {
		return cloudconnection.Summary{}, apperror.New("cloud_connection_busy", "Close another project editor before opening a new connection draft.")
	}
	record := cloudconnection.Default("gcp")
	if projectID != "" {
		var err error
		record, _, err = d.infraStore.CloudConnection(projectID)
		if err != nil {
			return cloudconnection.Summary{}, err
		}
	}
	draft := &cloudDraft{ID: model.NewID(), ProjectID: projectID, Record: record, BaseRevision: record.Revision, Revision: 1, UpdatedAt: time.Now()}
	d.cloudDrafts[draft.ID] = draft
	return d.cloudSummary(draft), nil
}

func (d *Desktop) CloudConnectionState(draftID string) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.RLock()
	defer d.mu.RUnlock()
	draft := d.cloudDrafts[draftID]
	if d.closed || draft == nil {
		return cloudconnection.Summary{}, cloudDraftChanged()
	}
	return d.cloudSummary(draft), nil
}

func cloudDraftChanged() error {
	return apperror.New("cloud_connection_changed", "Cloud connection settings changed. Reload before trying again.")
}

func (d *Desktop) cloudInput(in CloudConnectionInput) (*cloudDraft, cloudconnection.Record, error) {
	draft := d.cloudDrafts[in.DraftID]
	if d.closed || draft == nil || draft.ProjectID != in.ProjectID || in.Provider != draft.Record.Provider || in.Version != d.cloudVersion(draft) {
		return nil, cloudconnection.Record{}, cloudDraftChanged()
	}
	if d.infra != nil && d.infra.ActiveProject(draft.ProjectID) || d.cloudCancel != nil {
		return nil, cloudconnection.Record{}, apperror.New("cloud_connection_busy", "Pause this project's active analysis and cancel any ongoing cloud setup before changing its connection.")
	}
	if draft.ProjectID != "" {
		current, _, err := d.infraStore.CloudConnection(draft.ProjectID)
		if err != nil {
			return nil, cloudconnection.Record{}, err
		}
		if current.Revision != draft.BaseRevision {
			return nil, cloudconnection.Record{}, cloudDraftChanged()
		}
	}
	record := draft.Record
	record.Mode, record.Project, record.QuotaProject = in.Mode, strings.TrimSpace(in.Project), strings.TrimSpace(in.QuotaProject)
	record.Impersonate = strings.TrimSpace(in.Impersonate)
	if err := cloudconnection.Validate(record); err != nil {
		return nil, record, err
	}
	if err := infrastructure.ValidateGCPConnection(record.Project, record.QuotaProject, record.Impersonate); err != nil {
		return nil, record, err
	}
	return draft, record, nil
}

func (d *Desktop) stageCloudRecord(draft *cloudDraft, record cloudconnection.Record) cloudconnection.Summary {
	draft.Record = record
	draft.Revision++
	draft.UpdatedAt = time.Now()
	return d.cloudSummary(draft)
}

func (d *Desktop) SaveCloudConnection(in CloudConnectionInput) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	draft, record, err := d.cloudInput(in)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	return d.stageCloudRecord(draft, record), nil
}

func readCloudJSON(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, apperror.New("cloud_file_invalid", "Choose a readable JSON file no larger than 128 KiB.")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, apperror.New("cloud_file_invalid", "Choose a readable JSON file no larger than 128 KiB.")
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, apperror.New("cloud_file_invalid", "Choose a readable JSON file no larger than 128 KiB.")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<10 {
		return nil, apperror.New("cloud_file_invalid", "Choose a readable JSON file no larger than 128 KiB.")
	}
	data, err := io.ReadAll(io.LimitReader(file, (128<<10)+1))
	if err != nil || len(data) > 128<<10 {
		return nil, apperror.New("cloud_file_invalid", "Choose a readable JSON file no larger than 128 KiB.")
	}
	return data, nil
}

// The native chooser reads keys directly into the project editor's draft.
func (d *Desktop) ImportCloudJSON(in CloudConnectionInput, purpose string) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	_, _, err := d.cloudInput(in)
	choose, generation := d.chooseJSONFile, d.workspaceGeneration
	d.mu.Unlock()
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	if choose == nil || purpose != "credential" && purpose != "oauth_client" {
		return cloudconnection.Summary{}, apperror.New("cloud_file_picker_unavailable", "The JSON file picker is unavailable.")
	}
	title := "Choose Service account JSON file"
	if purpose == "oauth_client" {
		title = "Choose Google Desktop OAuth client JSON file"
	}
	path, err := choose(title)
	if err != nil {
		return cloudconnection.Summary{}, apperror.New("cloud_file_invalid", "Choose a readable JSON file no larger than 128 KiB.")
	}
	var data []byte
	if path != "" {
		data, err = readCloudJSON(path)
		if err == nil && purpose == "credential" {
			_, err = infrastructure.InspectGCPIdentity(data)
		} else if err == nil {
			_, err = infrastructure.GCPDesktopClient(data)
		}
		if err != nil {
			return cloudconnection.Summary{}, err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if generation != d.workspaceGeneration {
		return cloudconnection.Summary{}, cloudDraftChanged()
	}
	draft, record, err := d.cloudInput(in)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	if path == "" {
		return d.cloudSummary(draft), nil
	}
	if purpose == "credential" {
		record.CredentialJSON, record.Mode = data, "imported"
	} else {
		record = draft.Record
		record.OAuthClient = data
	}
	return d.stageCloudRecord(draft, record), nil
}

func (d *Desktop) ClearCloudCredentials(in CloudConnectionInput) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	draft, record, err := d.cloudInput(in)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	record.CredentialJSON, record.OAuthClient, record.Impersonate, record.Mode = nil, nil, "", ""
	return d.stageCloudRecord(draft, record), nil
}

func (d *Desktop) UseLegacyCloudConnection(in CloudConnectionInput) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	draft, record, err := d.cloudInput(in)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	legacy, err := d.store.CloudConnection(in.Provider)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	if legacy.Revision == 0 {
		return cloudconnection.Summary{}, cloudDraftChanged()
	}
	legacy.Owner, legacy.Project = record.Owner, record.Project
	return d.stageCloudRecord(draft, legacy), nil
}

func (d *Desktop) cancelCloudOperationLocked() {
	if d.cloudCancel != nil {
		d.cloudCancel()
		d.cloudCancel = nil
		d.cloudOperationID++
		d.cloudOperationDraft = ""
	}
}

func (d *Desktop) CancelCloudSetup(draftID string) cloudconnection.Summary {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cloudOperationDraft == draftID {
		d.cancelCloudOperationLocked()
	}
	if draft := d.cloudDrafts[draftID]; draft != nil && !d.closed {
		return d.cloudSummary(draft)
	}
	return cloudconnection.Summary{}
}

func (d *Desktop) DiscardCloudConnection(draftID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cloudOperationDraft == draftID {
		d.cancelCloudOperationLocked()
	}
	delete(d.cloudDrafts, draftID)
}

func (d *Desktop) clearCloudDraftsLocked() { d.cancelCloudOperationLocked(); d.cloudDrafts = nil }

func (d *Desktop) cloudOperation(in CloudConnectionInput, timeout time.Duration) (*cloudDraft, cloudconnection.Record, context.Context, uint64, error) {
	draft, record, err := d.cloudInput(in)
	if err != nil {
		return draft, record, nil, 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	d.cloudCancel = cancel
	d.cloudOperationID++
	d.cloudOperationDraft = draft.ID
	return draft, record, ctx, d.cloudOperationID, nil
}

func (d *Desktop) endCloudOperation(id uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cloudOperationID == id {
		d.cancelCloudOperationLocked()
	}
}

func (d *Desktop) SignInGCP(in CloudConnectionInput) (_ cloudconnection.Summary, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	draft, record, ctx, id, err := d.cloudOperation(in, 5*time.Minute)
	open, generation := d.openBrowser, d.workspaceGeneration
	d.mu.Unlock()
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	defer d.endCloudOperation(id)
	client, _, err := d.cloudOAuthClient(record)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	data, err := infrastructure.SignInGCP(ctx, client, open)
	if err != nil {
		return cloudconnection.Summary{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || d.closed || generation != d.workspaceGeneration || d.cloudOperationID != id || d.cloudDrafts[in.DraftID] != draft || in.Version != d.cloudVersion(draft) {
		return cloudconnection.Summary{}, cloudDraftChanged()
	}
	record.CredentialJSON, record.Mode = data, "browser"
	return d.stageCloudRecord(draft, record), nil
}

func (d *Desktop) CheckCloudAccess(in CloudConnectionInput) (_ infrastructure.GCPAccessReport, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	_, record, ctx, id, err := d.cloudOperation(in, 2*time.Minute)
	d.mu.Unlock()
	if err != nil {
		return infrastructure.GCPAccessReport{}, err
	}
	defer d.endCloudOperation(id)
	reader, err := infrastructure.NewProjectGCPReader(ctx, record)
	if err != nil {
		return infrastructure.GCPAccessReport{}, err
	}
	report, err := infrastructure.CheckGCPPermissions(ctx, reader, record.Project)
	if err != nil {
		return report, apperror.New("cloud_access_interrupted", "The access check was cancelled or interrupted. No cloud configuration was changed.")
	}
	return report, nil
}
