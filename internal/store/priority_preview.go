package store

import (
	"fmt"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/apperror"
	"vulman/internal/epssdb"
	"vulman/internal/model"
	"vulman/internal/prioritypreview"
)

// PreviewSoftwarePriority reads one project's metadata and finding chunks, then
// commits only an independent encrypted preview. No workspace revision changes.
// lookup is a local EPSS snapshot read; it must never perform network requests.
func (s *Store) PreviewSoftwarePriority(projectID, findingID, assetID string, lookup func([]string) (epssdb.View, error), exposureOptions ...prioritypreview.ExposureOptions) (prioritypreview.Report, error) {
	var report prioritypreview.Report
	err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("state")).Bucket([]byte(recordsBucket))
		key := s.projectKey(projectID)
		bucket := root.Bucket([]byte("projects")).Bucket(key)
		if bucket == nil {
			return apperror.New("project_not_found", "Project not found.")
		}
		identity := fmt.Sprintf("projects/%x", key)
		p, err := s.readProject(bucket, identity, projectID, false)
		if err != nil {
			return err
		}
		var finding *model.Finding
		for offset, index := 0, uint64(0); offset < p.Findings; index++ {
			var chunk []model.Finding
			if err := s.readRecord(bucket.Bucket([]byte("findings")), uintBytes(index), fmt.Sprintf("%s/findings/%d", identity, index), &chunk); err != nil {
				return err
			}
			if len(chunk) != min(findingChunkSize, p.Findings-offset) {
				return errInvalidRecords
			}
			for _, f := range chunk {
				if f.ID == findingID && f.AssetID == assetID {
					finding = &f
					break
				}
			}
			if finding != nil {
				break
			}
			offset += len(chunk)
		}
		if finding == nil {
			return apperror.New("priority_preview_finding_missing", "This finding is no longer available. Reopen its details.")
		}
		f := *finding
		input := prioritypreview.Input{Kind: "software", Asset: assetID, Criticality: p.Project.Criticality, Environment: p.Project.Environment,
			Revision: fmt.Sprintf("%d:%d", p.MetadataRevision, p.FindingsRevision), EvidenceKind: "finding_check_unavailable",
			Applicable: slices.Contains([]string{"package", "cpe", "scanner"}, f.Match),
			Candidates: prioritypreview.Candidates(f.ID, f.Aliases, f.Severity, strings.Join(f.Sources, "+"), f.CVSS)}
		if !input.Applicable {
			input.ReviewReason = "applicability"
		}
		if f.GeneratedLockfile {
			input.Applicable, input.ReviewReason = false, "generated_lockfile"
		}
		for _, asset := range p.Project.Assets {
			if asset.ID == assetID && asset.NeedsAssessment {
				input.NeedsAnalysis = true
			}
		}
		// Project-level data_checked_at does not establish a finding-specific
		// scan time. Repositories and unrelated public assets prove no exposure.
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
		cacheKey := s.projectKey(fmt.Sprintf("%d:%s%d:%s", len(findingID), findingID, len(assetID), assetID))
		cacheIdentity := fmt.Sprintf("%s/priority-preview/%x", identity, cacheKey)
		var options prioritypreview.ExposureOptions
		if len(exposureOptions) > 0 {
			options = exposureOptions[0]
		}
		linkIdentity := fmt.Sprintf("%s/priority-exposure/%x", identity, cacheKey)
		if err := prioritypreview.ApplyLinks(bucket, cacheKey, &input, options,
			func(b *bolt.Bucket, k []byte, v any) error { return s.readRecord(b, k, linkIdentity, v) },
			func(b *bolt.Bucket, k []byte, v any) error { return s.writeRecord(b, k, linkIdentity, v) }); err != nil {
			return err
		}
		var previous *prioritypreview.Record
		if cache.Get(cacheKey) != nil {
			previous = &prioritypreview.Record{}
			if err := s.readRecord(cache, cacheKey, cacheIdentity, previous); err != nil {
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
			if err := s.writeRecord(cache, cacheKey, cacheIdentity, next); err != nil {
				return err
			}
			if err := prioritypreview.Trim(cache, cacheKey); err != nil {
				return err
			}
		}
		report = prioritypreview.At(next.Report, now)
		return nil
	})
	return report, err
}
