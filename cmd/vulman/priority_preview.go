package main

import (
	"vulman/internal/apperror"
	"vulman/internal/infrastructure"
	"vulman/internal/prioritypreview"
)

// IDs select saved findings; scores and evidence supplied by the UI are never
// accepted. All inputs come from authenticated local workspace/catalogue data.
func (d *Desktop) PreviewPriority(kind, project, finding, asset string) (_ prioritypreview.Report, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.previewPriority(kind, project, finding, asset, prioritypreview.ExposureOptions{})
}

func (d *Desktop) previewPriority(kind, project, finding, asset string, options prioritypreview.ExposureOptions) (prioritypreview.Report, error) {
	if d.closed || d.engine == nil {
		return prioritypreview.Report{}, apperror.New("application_is_stopping", "Application is stopping.")
	}
	if len(project) > 200 || len(finding) > 300 || len(asset) > 300 || project == "" || finding == "" {
		return prioritypreview.Report{}, apperror.New("priority_preview_finding_missing", "Select an available finding for the priority preview.")
	}
	switch kind {
	case "software":
		if err := d.infrastructure(); err != nil {
			return prioritypreview.Report{}, err
		}
		options.Resolve = d.infraStore.PriorityExposure
		return d.store.PreviewSoftwarePriority(project, finding, asset, d.engine.EPSS.Lookup, options)
	case "deployment_image":
		if err := d.infrastructure(); err != nil {
			return prioritypreview.Report{}, err
		}
		return d.infraStore.PreviewDeploymentPriority(project, finding, d.engine.EPSS.Lookup, options)
	default:
		return prioritypreview.Report{}, apperror.New("priority_preview_cve_required", "Priority-3 preview supports software and deployment-image CVE findings.")
	}
}

// Only scoped IDs and an explicit association confirmation cross the bridge.
// Scores, timestamps, evidence levels and cloud responses are never accepted.
func (d *Desktop) LinkPriorityExposure(kind, project, finding, asset, binding string, link prioritypreview.Link, confirmed bool) (_ prioritypreview.Report, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.previewPriority(kind, project, finding, asset, prioritypreview.ExposureOptions{Change: &link, Confirmed: confirmed, Binding: binding})
}

func (d *Desktop) PriorityExposureOptions() (_ []infrastructure.PriorityExposureOption, resultErr error) {
	defer func() { resultErr = apperror.Expose(resultErr) }()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.infrastructure(); err != nil {
		return nil, err
	}
	return d.infraStore.PriorityExposureOptions()
}
