package infrastructure

import (
	"time"

	bolt "go.etcd.io/bbolt"
)

func eligibleForVerification(finding Finding) bool {
	return finding.Rule == "firewall" || finding.Rule == "public_iam"
}

func verificationStatus(finding Finding) string {
	if finding.Verification == nil {
		return "not_checked"
	}

	return finding.Verification.Status
}

func (s *Store) prepareVerification(id string, cursor *checkpoint) error {
	if cursor.VerificationPrepared {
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

		if !cursor.VerificationOnly {
			next.LogStatus, next.LogReason = cursor.Status, cursor.Reason
		}

		next.Status, next.Reason, next.Phase = "running", "", "verification"
		next.VerificationPrepared = true
		record.VerificationCounts = map[string]int{}
		record.ConfirmedCounts = map[string]int{}
		findings := p.Bucket([]byte("findings"))
		if err := findings.ForEach(func(key, _ []byte) error {
			var finding Finding
			if err := s.get(findings, string(key), &finding); err != nil {
				return err
			}

			if !eligibleForVerification(finding) {
				return nil
			}

			next.VerificationTotal++
			status := verificationStatus(finding)
			record.VerificationCounts[status]++
			if status == "confirmed" {
				record.ConfirmedCounts[finding.Severity]++
			}

			return nil
		}); err != nil {
			return err
		}

		record.Checkpoint = &next
		return s.put(p, s.fingerprint("project", id), record)
	})
	if err == nil {
		*cursor = next
	}

	return err
}

type verificationWork struct {
	Key    string
	Record findingRecord
}

// Only one redacted finding and its encrypted locator leave this short read
// transaction. Cloud reads always happen after the transaction is closed.
func (s *Store) nextVerification(id string, cursor checkpoint) (work verificationWork, found bool, resultErr error) {
	resultErr = s.db.View(func(tx *bolt.Tx) error {
		p, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}

		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID {
			return publicError("conflict")
		}

		findings := p.Bucket([]byte("findings"))
		iterator := findings.Cursor()
		key, _ := iterator.Seek([]byte(cursor.VerificationAfter))
		if string(key) == cursor.VerificationAfter {
			key, _ = iterator.Next()
		}

		for ; key != nil; key, _ = iterator.Next() {
			var entry findingRecord
			if err := s.get(findings, string(key), &entry); err != nil {
				return err
			}

			if eligibleForVerification(entry.Finding) {
				work = verificationWork{Key: string(key), Record: entry}
				found = true
				break
			}
		}

		return nil
	})
	return work, found, resultErr
}

// The conclusion and verification cursor commit together. Replaying a read
// after a crash is safe; a committed finding is never counted a second time.
func (s *Store) commitVerification(id string, cursor *checkpoint, work verificationWork, result Verification, downloaded int64) error {
	next := *cursor
	err := s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}

		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID || record.Checkpoint.Status != "running" || record.Checkpoint.VerificationAfter != cursor.VerificationAfter {
			return publicError("conflict")
		}

		findings := p.Bucket([]byte("findings"))
		var entry findingRecord
		if err := s.get(findings, work.Key, &entry); err != nil {
			return err
		}

		previous := verificationStatus(entry.Finding)
		if record.ConfirmedCounts == nil {
			record.ConfirmedCounts = map[string]int{}
		}

		if record.VerificationCounts == nil {
			record.VerificationCounts = map[string]int{}
		}

		if entry.Verification != nil {
			result.LastSuccessAt, result.LastSuccessStatus = entry.Verification.LastSuccessAt, entry.Verification.LastSuccessStatus
		}

		if result.CheckedAt.IsZero() {
			result.CheckedAt = time.Now().UTC()
		}

		if result.Status == "confirmed" || result.Status == "not_present" {
			result.LastSuccessAt, result.LastSuccessStatus = result.CheckedAt, result.Status
		}

		if previous == "confirmed" {
			record.ConfirmedCounts[entry.Severity]--
		}

		if result.Status == "confirmed" {
			record.ConfirmedCounts[entry.Severity]++
		}

		if record.VerificationCounts[previous] > 0 {
			record.VerificationCounts[previous]--
		}

		record.VerificationCounts[result.Status]++
		entry.Verification = &result
		refreshPriority(&entry.Finding)
		if err := s.put(findings, work.Key, entry); err != nil {
			return err
		}

		next.VerificationAfter = work.Key
		next.VerificationProcessed++
		next.Bytes += downloaded
		switch result.Status {
		case "confirmed":
			next.VerificationConfirmed++
		case "not_present":
			next.VerificationNotPresent++
		default:
			next.VerificationUnknown++
		}

		record.Checkpoint = &next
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
