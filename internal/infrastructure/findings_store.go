package infrastructure

import (
	bolt "go.etcd.io/bbolt"
)

// A page and a completed network timestamp group publish findings through the
// same transaction and accounting path. No cloud reads occur while it is open.
type findingPublisher struct {
	store   *Store
	bucket  *bolt.Bucket
	record  *projectRecord
	run     string
	count   int
	changed bool
}

func newFindingPublisher(s *Store, bucket *bolt.Bucket, record *projectRecord, run string) *findingPublisher {
	publisher := &findingPublisher{store: s, bucket: bucket, record: record, run: run}
	for _, count := range record.Counts {
		publisher.count += count
	}
	return publisher
}

func (p *findingPublisher) publish(detections []Finding) error {
	for _, finding := range detections {
		p.changed = true
		key := p.store.fingerprint("finding", p.record.ID, finding.ID)
		if finding.mapIdentity != "" && !validFingerprint(finding.mapIdentity) {
			return mapError()
		}
		stored := findingRecord{Finding: finding, Target: finding.target, MapIdentity: finding.mapIdentity}
		if p.bucket.Get([]byte(key)) != nil {
			var prior findingRecord
			if err := p.store.get(p.bucket, key, &prior); err != nil {
				return err
			}
			old := prior.Finding

			if finding.FirstSeen.Before(old.FirstSeen) {
				old.FirstSeen = finding.FirstSeen
			}
			if finding.LastSeen.After(old.LastSeen) {
				old.LastSeen = finding.LastSeen
			}
			if old.ObservedRun == p.run {
				if finding.Threshold != nil || finding.Traffic != nil {
					old.Occurrences += finding.Occurrences
				} else {
					old.Occurrences++
				}
			} else {
				old.Occurrences, old.ObservedRun = 1, p.run
			}
			old.Threshold, old.Audit, old.Network = finding.Threshold, finding.Audit, finding.Network
			old.Kubernetes = finding.Kubernetes
			old.Exec = finding.Exec
			old.Runtime = finding.Runtime
			old.Exposure = finding.Exposure
			old.Traffic = finding.Traffic
			stored.Finding = old
			if stored.MapIdentity == "" {
				stored.MapIdentity = prior.MapIdentity
			}
			if stored.Target == nil {
				stored.Target = prior.Target
			}
		} else {
			if p.count >= maxFindings {
				return errFindingLimit
			}
			p.record.Counts[finding.Severity]++
			if eligibleForVerification(finding) && p.record.VerificationCounts != nil {
				p.record.VerificationCounts["not_checked"]++
			}
			p.count++
		}

		refreshPriority(&stored.Finding)
		if err := p.store.put(p.bucket, key, stored); err != nil {
			return err
		}
	}
	return nil
}
