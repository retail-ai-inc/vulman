package infrastructure

import (
	"encoding/json"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Retired source identifiers exist only here for upgrading older workspaces.
// The caller owns one write transaction covering every project, credential,
// finding, checkpoint and the schema marker. Any error rolls back all changes.
func (s *Store) retireSecurityCenter(root *bolt.Bucket) error {
	return root.ForEach(func(key, value []byte) error {
		if value != nil {
			return nil
		}

		project := root.Bucket(key)
		var fields map[string]json.RawMessage
		var record projectRecord
		if err := s.get(project, string(key), &fields); err != nil {
			return err
		}
		if fields == nil {
			return publicError("unavailable")
		}
		if err := s.get(project, string(key), &record); err != nil {
			return err
		}

		connectionKey := s.fingerprint("cloud-connection", record.ID)
		if project.Get([]byte(connectionKey)) != nil {
			var connection map[string]json.RawMessage
			if err := s.get(project, connectionKey, &connection); err != nil {
				return err
			}
			if connection == nil {
				return publicError("unavailable")
			}
			if stripRetiredFields(connection) {
				if err := s.put(project, connectionKey, connection); err != nil {
					return err
				}
			}
		}

		counts := map[string]int{}
		removed, retained := 0, 0
		if findings := project.Bucket([]byte("findings")); findings != nil {
			var obsolete []string
			cursor := findings.Cursor()
			for k, v := cursor.First(); k != nil; k, v = cursor.Next() {
				if v == nil {
					return publicError("unavailable")
				}
				var finding struct {
					Rule     string          `json:"rule"`
					Severity string          `json:"severity"`
					SCC      json.RawMessage `json:"scc"`
				}
				if err := s.get(findings, string(k), &finding); err != nil {
					return err
				}
				if finding.Rule == "gke_vulnerability" || len(finding.SCC) > 0 && string(finding.SCC) != "null" {
					obsolete = append(obsolete, string(k))
					removed++
					continue
				}
				retained++
				counts[finding.Severity]++
			}
			// Mutation shifts in-memory leaf positions. Finish the bounded scan
			// before deleting, so adjacent records cannot be skipped by Next.
			for _, key := range obsolete {
				if err := findings.Delete([]byte(key)); err != nil {
					return err
				}
			}
		}

		changed := stripRetiredFields(fields)
		if removed > 0 {
			data, err := json.Marshal(counts)
			if err != nil {
				return err
			}
			fields["counts"] = data
			changed = true
		}
		if record.Checkpoint != nil {
			var checkpointFields map[string]json.RawMessage
			if err := json.Unmarshal(fields["checkpoint"], &checkpointFields); err != nil {
				return err
			}
			var only bool
			if data := checkpointFields["scc_only"]; data != nil {
				if err := json.Unmarshal(data, &only); err != nil {
					return err
				}
			}
			if only {
				// This run has no log, configuration or image work to resume.
				// Keep all unrelated buckets and require a fresh assessment.
				delete(fields, "checkpoint")
				fields["needs_assessment"] = json.RawMessage("true")
				changed = true
			} else {
				checkpointChanged := stripRetiredFields(checkpointFields)
				if removed > 0 {
					data, err := json.Marshal(retained)
					if err != nil {
						return err
					}
					checkpointFields["findings"] = data
					checkpointChanged = true
				}
				previous := record.Checkpoint
				if previous.Phase == "scc" || previous.Reason == "scc_incomplete" || previous.Reason == "scc_limit" {
					// All retained stages finished before entering the retired one.
					// Their original limits and incomplete coverage still apply.
					status, reason := previous.LogStatus, previous.LogReason
					if status == "" {
						status, reason = "partial", "verification_incomplete"
					}
					if status == "complete" && previous.VerificationUnknown > 0 {
						status, reason = "partial", "verification_incomplete"
					}
					if status == "complete" && previous.ImagesUnknown > 0 {
						status, reason = "partial", "artifact_incomplete"
					}
					finished := previous.FinishedAt
					if finished.IsZero() {
						finished = time.Now().UTC()
					}
					for name, value := range map[string]any{"phase": "done", "status": status, "reason": reason, "finished_at": finished} {
						data, err := json.Marshal(value)
						if err != nil {
							return err
						}
						checkpointFields[name] = data
					}
					delete(checkpointFields, "failure")
					checkpointChanged = true
				}
				if checkpointChanged {
					data, err := json.Marshal(checkpointFields)
					if err != nil {
						return err
					}
					fields["checkpoint"] = data
					changed = true
				}
			}
		}
		if changed {
			return s.put(project, string(key), fields)
		}
		return nil
	})
}

func stripRetiredFields(fields map[string]json.RawMessage) bool {
	changed := false
	for name := range fields {
		if strings.HasPrefix(name, "scc_") {
			delete(fields, name)
			changed = true
		}
	}
	return changed
}
