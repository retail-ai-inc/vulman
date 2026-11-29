package infrastructure

import (
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/apperror"
	"vulman/internal/epssdb"
	"vulman/internal/prioritypreview"
)

func (s *Store) PreviewDeploymentPriority(projectID, findingID string, lookup func([]string) (epssdb.View, error), exposureOptions ...prioritypreview.ExposureOptions) (prioritypreview.Report, error) {
	var report prioritypreview.Report
	// Do not use s.update: derived previews must not bump workflow revisions.
	err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, p, err := s.project(tx.Bucket([]byte("infrastructure-v1")), projectID)
		if err != nil {
			return err
		}
		key := s.fingerprint("finding", projectID, findingID)
		findings := bucket.Bucket([]byte("findings"))
		if findings == nil || findings.Get([]byte(key)) == nil {
			return apperror.New("priority_preview_finding_missing", "This finding is no longer available. Reopen its details.")
		}
		var stored findingRecord
		if err := s.get(findings, key, &stored); err != nil {
			return err
		}
		f := stored.Finding
		if f.ID != findingID || f.Rule != "deployment_vulnerability" || f.Artifact == nil {
			return apperror.New("priority_preview_cve_required", "Priority-3 preview requires a deployment-image CVE finding.")
		}
		input := prioritypreview.Input{Kind: "deployment_image", Asset: f.Artifact.ImageID, Criticality: p.Criticality, Environment: p.Environment,
			Revision:   fmt.Sprintf("%d:%s:%s", p.Revision, f.ObservedRun, f.LastSeen.UTC().Format(time.RFC3339Nano)),
			Candidates: prioritypreview.Candidates(f.Artifact.Advisory, nil, f.Severity, "Artifact Analysis", f.CVSS), EvidenceKind: "deployment_scan", NeedsAnalysis: p.NeedsAssessment}
		images := bucket.Bucket([]byte("images"))
		imageKey := s.fingerprint("image", f.Artifact.ImageID)
		if images != nil && images.Get([]byte(imageKey)) != nil {
			var image imageRecord
			if err := s.get(images, imageKey, &image); err != nil {
				return err
			}
			input.Applicable = image.ID == f.Artifact.ImageID && image.Digest == f.Artifact.Digest && digestPattern.MatchString(image.Digest)
			// Retain the older deployment/scan evidence time. Fetching metadata
			// again does not prove an old image is still running or freshly scanned.
			if !image.LastSeen.IsZero() && !image.ScanAt.IsZero() {
				input.EvidenceAt = image.LastSeen
				if image.ScanAt.Before(input.EvidenceAt) {
					input.EvidenceAt = image.ScanAt
				}
			}
		}
		if !input.Applicable {
			input.ReviewReason = "image_identity"
		}
		if len(input.Candidates) == 0 {
			return apperror.New("priority_preview_cve_required", "Priority-3 preview requires a valid CVE identity.")
		}
		view, err := lookup(prioritypreview.IDs(input))
		if err != nil {
			return err
		}
		cache, err := bucket.CreateBucketIfNotExists([]byte(prioritypreview.Bucket))
		if err != nil {
			return err
		}
		cacheKey := s.fingerprint("priority-preview", projectID, findingID)
		var options prioritypreview.ExposureOptions
		if len(exposureOptions) > 0 {
			options = exposureOptions[0]
		}
		// Resolve in this transaction: opening another read transaction while
		// holding the writer could deadlock during a database mmap growth.
		options.Resolve = func(link prioritypreview.Link) (*prioritypreview.Exposure, error) {
			return s.exposureSource(tx, link)
		}
		linkKey := s.fingerprint("priority-exposure-link", projectID, findingID)
		if err := prioritypreview.ApplyLinks(bucket, []byte(linkKey), &input, options,
			func(b *bolt.Bucket, k []byte, v any) error { return s.get(b, string(k), v) },
			func(b *bolt.Bucket, k []byte, v any) error { return s.put(b, string(k), v) }); err != nil {
			return err
		}
		var previous *prioritypreview.Record
		if cache.Get([]byte(cacheKey)) != nil {
			previous = &prioritypreview.Record{}
			if err := s.get(cache, cacheKey, previous); err != nil {
				return err
			}
			if previous.Schema != 1 || previous.Report.Policy != prioritypreview.Policy || previous.Report.Profile != prioritypreview.Profile {
				return apperror.New("priority_preview_storage", "Could not read the priority preview safely.")
			}
		}
		now := time.Now().UTC()
		next, changed, err := prioritypreview.Update(input, view, previous, now)
		if err != nil {
			return err
		}
		if changed {
			if err := s.put(cache, cacheKey, next); err != nil {
				return err
			}
			if err := prioritypreview.Trim(cache, []byte(cacheKey)); err != nil {
				return err
			}
		}
		report = prioritypreview.At(next.Report, now)
		return nil
	})
	return report, err
}
