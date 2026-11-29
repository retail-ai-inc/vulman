package infrastructure

import (
	"context"
	"errors"
	"time"

	"vulman/internal/cvss"

	bolt "go.etcd.io/bbolt"
)

const maxDeploymentImages = 500

func (s *Store) commitImages(p *bolt.Bucket, images []imageRecord) error {
	b, err := p.CreateBucketIfNotExists([]byte("images"))
	if err != nil {
		return err
	}
	count := b.Stats().KeyN
	for _, image := range images {
		if image.MapIdentity != "" && !validFingerprint(image.MapIdentity) {
			return mapError()
		}
		key := s.fingerprint("image", image.ID)
		// Fresh log evidence can upgrade a previously rejected reference without
		// storing its raw event or leaving a duplicate unverified image behind.
		if image.URI != "" && image.legacyID != "" && image.legacyID != image.ID {
			oldKey := s.fingerprint("image", image.legacyID)
			if b.Get([]byte(oldKey)) != nil {
				var old imageRecord
				if err := s.get(b, oldKey, &old); err != nil {
					return err
				}
				if old.URI == "" && old.Findings == 0 {
					if old.FirstSeen.Before(image.FirstSeen) {
						image.FirstSeen = old.FirstSeen
					}
					if old.LastSeen.After(image.LastSeen) {
						image.LastSeen = old.LastSeen
					}
					if err := b.Delete([]byte(oldKey)); err != nil {
						return err
					}
					count--
				}
			}
		}
		if b.Get([]byte(key)) != nil {
			var prior imageRecord
			if err := s.get(b, key, &prior); err != nil {
				return err
			}
			if image.FirstSeen.Before(prior.FirstSeen) {
				prior.FirstSeen = image.FirstSeen
			}
			if image.LastSeen.After(prior.LastSeen) {
				prior.LastSeen = image.LastSeen
			}
			prior.ObservedRun = image.ObservedRun
			if image.MapIdentity != "" {
				prior.MapIdentity = image.MapIdentity
			}
			image = prior
		} else {
			if count >= maxDeploymentImages {
				return errFindingLimit
			}
			count++
		}
		if err := s.put(b, key, image); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) prepareArtifacts(id string, cursor *checkpoint) error {
	if cursor.ArtifactsPrepared {
		return nil
	}
	next := *cursor
	err := s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}
		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID || record.Checkpoint.Status != "running" {
			return publicError("conflict")
		}
		images, err := p.CreateBucketIfNotExists([]byte("images"))
		if err != nil {
			return err
		}
		next.Phase, next.Status, next.Reason = "artifacts", "running", ""
		next.ArtifactsPrepared = true
		next.ImagesTotal = images.Stats().KeyN
		record.Checkpoint = &next
		return s.put(p, s.fingerprint("project", id), record)
	})
	if err == nil {
		*cursor = next
	}
	return err
}

type artifactWork struct {
	Key    string
	Record imageRecord
}

func (s *Store) nextArtifact(id string, cursor checkpoint) (work artifactWork, found bool, resultErr error) {
	resultErr = s.db.View(func(tx *bolt.Tx) error {
		p, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID {
			return publicError("conflict")
		}
		iterator := p.Bucket([]byte("images")).Cursor()
		key, _ := iterator.Seek([]byte(cursor.ArtifactAfter))
		if string(key) == cursor.ArtifactAfter {
			key, _ = iterator.Next()
		}
		if key == nil {
			return nil
		}
		work.Key, found = string(key), true
		return s.get(p.Bucket([]byte("images")), work.Key, &work.Record)
	})
	return work, found, resultErr
}

// Findings, image coverage, pagination and revisions commit in one transaction.
// Existing findings are retained when a later query is incomplete or empty.
func (s *Store) commitArtifact(id string, cursor *checkpoint, work artifactWork, page artifactPage, requested bool) error {
	next := *cursor
	err := s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}
		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID || record.Checkpoint.Status != "running" || record.Checkpoint.ArtifactAfter != cursor.ArtifactAfter {
			return publicError("conflict")
		}
		images, findings := p.Bucket([]byte("images")), p.Bucket([]byte("findings"))
		findingCount := findings.Stats().KeyN
		var image imageRecord
		if err := s.get(images, work.Key, &image); err != nil {
			return err
		}
		if image.MapIdentity != "" && !validFingerprint(image.MapIdentity) {
			return mapError()
		}
		if image.Attempt != work.Record.Attempt || image.PageToken != work.Record.PageToken {
			return publicError("conflict")
		}
		if image.Attempt != cursor.ID {
			image.Attempt, image.Findings, image.Pages = cursor.ID, 0, 0
			image.Discovery, image.DiscoveryAt, image.ScanAt, image.DiscoveryBad = "", time.Time{}, time.Time{}, false
		}
		now := time.Now().UTC()
		// An error page is deliberately all-or-nothing, including discoveries.
		if page.Reason == "" {
			if page.Discovery != "" && (image.DiscoveryAt.IsZero() || !page.DiscoveryAt.Before(image.DiscoveryAt)) {
				image.Discovery, image.DiscoveryAt, image.ScanAt, image.DiscoveryBad = page.Discovery, page.DiscoveryAt, page.ScanAt, page.DiscoveryBad
			}
			for _, vulnerability := range page.Vulnerabilities {
				info := vulnerability.ArtifactFinding
				info.ImageID, info.Digest = image.ID, image.Digest
				findingID := s.fingerprint("artifact-finding", id, image.ID, info.Advisory, info.Package, info.Version)
				key := s.fingerprint("finding", id, findingID)
				finding := Finding{ID: findingID, Rule: "deployment_vulnerability", Severity: vulnerability.Severity, Confidence: "high", Resource: image.Resource, FirstSeen: image.FirstSeen, LastSeen: now, Occurrences: 1, ObservedRun: cursor.ID, Artifact: &info, CVSS: cvss.Merge(vulnerability.CVSS)}
				refreshPriority(&finding)
				if findings.Get([]byte(key)) != nil {
					var old findingRecord
					if err := s.get(findings, key, &old); err != nil {
						return err
					}
					finding.CVSS = cvss.Merge(vulnerability.CVSS, old.CVSS)
					finding.FirstSeen = old.FirstSeen
					if old.ObservedRun != cursor.ID {
						image.Findings++
					}
					if old.Severity != finding.Severity {
						record.Counts[old.Severity]--
						record.Counts[finding.Severity]++
					}
				} else {
					if findingCount >= maxFindings {
						return errFindingLimit
					}
					findingCount++
					record.Counts[finding.Severity]++
					image.Findings++
				}
				if err := s.put(findings, key, findingRecord{Finding: finding, MapIdentity: image.MapIdentity}); err != nil {
					return err
				}
			}
		}
		image.PageToken, image.TokenAt = page.Next, now
		image.Pages++
		image.Status, image.Reason, image.CheckedAt = "checking", "", now
		if page.Reason != "" || page.Next == "" {
			image.Status, image.Reason = "unknown", page.Reason
			if image.Reason == "" {
				image.Reason = "scan_unavailable"
				if image.Discovery == "" && image.Findings == 0 && googleGKEProviderImage(image.URI) {
					image.Reason = "provider_metadata_unavailable"
				}
				if image.Discovery == "PENDING" || image.Discovery == "SCANNING" {
					image.Reason = "scan_pending"
				}
				if (image.Discovery == "FINISHED_SUCCESS" || image.Discovery == "COMPLETE") && !image.DiscoveryBad {
					if image.ScanAt.IsZero() || now.Sub(image.ScanAt) > 7*24*time.Hour || image.ScanAt.After(now.Add(5*time.Minute)) {
						image.Reason = "scan_stale"
					} else {
						image.Status, image.Reason = "complete", ""
					}
				}
			}
			image.PageToken = ""
			next.ArtifactAfter = work.Key
			next.ImagesProcessed++
			if image.Status != "complete" {
				next.ImagesUnknown++
			}
		}
		next.Bytes += page.Bytes
		if requested {
			next.ArtifactRequests++
		}
		next.Findings = 0
		for _, count := range record.Counts {
			next.Findings += count
		}
		record.Checkpoint = &next
		if err := s.put(images, work.Key, image); err != nil {
			return err
		}
		if err := s.touchFindings(b); err != nil {
			return err
		}
		return s.put(p, s.fingerprint("project", id), record)
	})
	if err == nil {
		*cursor = next
	}
	return err
}

func (e *Engine) matchArtifacts(ctx context.Context, project Project, cursor *checkpoint, reader Reader) error {
	if err := e.store.prepareArtifacts(project.ID, cursor); err != nil {
		return err
	}
	checker, available := reader.(artifactReader)
	reset := map[string]bool{}
	replayed := map[string]bool{}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		work, found, err := e.store.nextArtifact(project.ID, *cursor)
		if err != nil {
			return err
		}
		if !found {
			cursor.Phase, cursor.Status, cursor.Reason = "done", cursor.LogStatus, cursor.LogReason
			if cursor.Status == "" {
				cursor.Status = "complete"
			}
			if cursor.VerificationUnknown > 0 && cursor.Status == "complete" {
				cursor.Status, cursor.Reason = "partial", "verification_incomplete"
			}
			if cursor.ImagesUnknown > 0 && cursor.Status == "complete" {
				cursor.Status, cursor.Reason = "partial", "artifact_incomplete"
			}
			return nil
		}
		if attempt >= max(1, project.MaxVerifications) {
			cursor.Status, cursor.Reason = "interrupted", "artifact_limit"
			return nil
		}
		remaining := int64(project.MaxMiB)<<20 - cursor.Bytes
		if remaining <= 0 {
			return errByteLimit
		}
		page := artifactPage{Reason: work.Record.Reason}
		requested := false
		if work.Record.URI != "" {
			page.Reason = "connector_unavailable"
			if available {
				page.Reason = "artifact_page_limit"
				if work.Record.Attempt != cursor.ID || work.Record.Pages < 100 {
					token := ""
					if work.Record.Attempt == cursor.ID && time.Since(work.Record.TokenAt) < 23*time.Hour {
						token = work.Record.PageToken
					}
					if reset[work.Key] {
						token = ""
					}
					page, err = checker.ReadArtifacts(ctx, project, work.Record.URI, token, remaining)
					requested = true
					if errors.Is(err, errPageToken) && token != "" && !replayed[work.Key] {
						cursor.Bytes += page.Bytes
						reset[work.Key], replayed[work.Key] = true, true
						continue
					}
					delete(reset, work.Key)
					if errors.Is(err, errPageToken) {
						page.Reason, err = "invalid_response", nil
					}
					if err != nil {
						cursor.Bytes += page.Bytes
						return err
					}
				}
			}
		}
		if page.Reason == "" && work.Record.URI == "" {
			page.Reason = "unsupported_image"
		}
		if err := e.store.commitArtifact(project.ID, cursor, work, page, requested); err != nil {
			cursor.Bytes += page.Bytes
			return err
		}
	}
}
