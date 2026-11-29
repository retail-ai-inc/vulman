package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Controlled synthetic audit events exercise the production engine locally.
// The injected reader has no HTTP client, tokens, or cloud configuration. Raw
// fixtures and the fresh encryption key exist only in memory during the test.
func TestControlledWindowReplay(t *testing.T) {
	for _, tc := range []struct {
		rule                   string
		code, threshold, score int
	}{
		{"authentication_failures", 16, 10, 70},
		{"authorization_denials", 7, 20, 50},
		{"policy_denials", 9, 5, 60},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			key := [32]byte{}
			if _, err := rand.Read(key[:]); err != nil {
				t.Fatal("could not initialize the isolated replay key")
			}
			dir, aead := t.TempDir(), testCipher(t, key[:])
			s, err := Open(dir, aead, key)
			if err != nil {
				t.Fatal("could not open the isolated encrypted replay database")
			}
			var engine *Engine
			t.Cleanup(func() {
				if engine != nil {
					_ = engine.Close()
				} else if s != nil {
					_ = s.Close()
				}
			})
			p := testProject()
			p.Name = "Controlled local replay"
			p, err = s.Save("", p)
			if err != nil {
				t.Fatal("could not register the isolated replay project")
			}
			base := time.Now().UTC().Add(-time.Hour).Truncate(time.Minute)
			actor, other := rand.Text()+"@example.invalid", rand.Text()+"@example.invalid"
			failure := func(number int, at time.Time, identity string) Event {
				event := failureEvent(t, Run{}, number, at, tc.code, identity, "192.0.2.45", "storage.googleapis.com")
				if tc.rule == "policy_denials" {
					event.LogName = "projects/example-production/logs/cloudaudit.googleapis.com%2Fpolicy"
				}
				return event
			}
			var initial []Event
			for n := 0; n < tc.threshold-1; n++ {
				for group, identity := range []string{actor, other} {
					initial = append(initial, failure(2*n+group, base.Add(time.Duration(n)*time.Second), identity))
				}
			}
			// Successful calls do not contribute to either failure threshold.
			initial = append(initial, failureEvent(t, Run{}, 100, base.Add(25*time.Second), 0, actor, "192.0.2.45", "storage.googleapis.com"))
			trigger := failure(101, base.Add(30*time.Second), actor)
			continuation := failure(102, base.Add(31*time.Second), actor)
			second := make([]Event, 0, tc.threshold)
			for n := 0; n < tc.threshold; n++ {
				second = append(second, failure(200+n, base.Add(3*time.Minute+time.Duration(n)*time.Second), actor))
			}

			blocked := make(chan struct{})
			var once sync.Once
			reader := readerFunc(func(ctx context.Context, _ Project, _ Run, token string, _ int, _ int64) (Page, error) {
				if token == "" {
					return Page{Entries: initial, Next: "threshold-page", Bytes: 100}, nil
				}
				if token != "threshold-page" {
					return Page{}, errors.New("unexpected local replay page")
				}
				once.Do(func() { close(blocked) })
				<-ctx.Done()
				return Page{}, ctx.Err()
			})
			engine = New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
			if err := engine.Start(p.ID, false); err != nil {
				t.Fatal("could not start controlled replay")
			}
			select {
			case <-blocked:
			case <-time.After(5 * time.Second):
				t.Fatal("controlled replay did not reach its committed pause point")
			}
			engine.Pause(p.ID)
			engine.wg.Wait()
			before, err := s.Snapshot("", p.ID)
			if err != nil || len(before.Findings) != 0 || before.Projects[0].Run.Status != "interrupted" || before.Projects[0].Run.ThresholdEvaluated != 2*(tc.threshold-1) || before.Projects[0].Run.Processed != len(initial) {
				t.Fatal("below-threshold or separate-identity controls produced a finding")
			}
			canaries := []string{actor, other, "192.0.2.45", "storage.googleapis.com", "private-method-canary", "private-resource-canary", "private-instance-canary", "raw-request-canary"}
			inspectReplayPrivacy(t, s, canaries)
			if err := engine.Close(); err != nil {
				t.Fatal("could not close the interrupted replay")
			}
			engine, s = nil, nil
			s, err = Open(dir, aead, key)
			if err != nil {
				t.Fatal("could not recover the encrypted replay database")
			}
			var cursor checkpoint
			if err := s.db.View(func(tx *bolt.Tx) error {
				bucket, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
				if err != nil {
					return err
				}
				cursor = *record.Checkpoint
				groups := 0
				if err := bucket.Bucket([]byte("windows")).ForEach(func(key, _ []byte) error {
					return bucket.Bucket([]byte("windows")).Bucket(key).ForEach(func(identity, _ []byte) error {
						var window windowState
						if err := s.get(bucket.Bucket([]byte("windows")).Bucket(key), string(identity), &window); err != nil {
							return err
						}
						if len(window.Times) != tc.threshold-1 || window.Above {
							return errors.New("recovered replay window changed")
						}
						groups++
						return nil
					})
				}); err != nil {
					return err
				}
				if groups != 2 || cursor.PageToken != "threshold-page" || cursor.ID != before.Projects[0].Run.ID {
					return errors.New("recovered replay cursor or group count changed")
				}
				return nil
			}); err != nil {
				t.Fatal("encrypted detector windows did not survive reopening")
			}

			checks := make(chan int, 3)
			reader = readerFunc(func(_ context.Context, _ Project, _ Run, token string, _ int, _ int64) (Page, error) {
				switch token {
				case "threshold-page":
					return Page{Entries: append(slices.Clone(initial), trigger), Next: "continued-burst", Bytes: 100}, nil
				case "continued-burst":
					if !replayFindingMatches(s, p.ID, tc.rule, tc.threshold, tc.score, 1) {
						return Page{}, errors.New("threshold crossing did not create the expected scored finding")
					}
					checks <- 1
					return Page{Entries: append(append(slices.Clone(initial), trigger), continuation), Next: "later-burst", Bytes: 100}, nil
				case "later-burst":
					if !replayFindingMatches(s, p.ID, tc.rule, tc.threshold, tc.score, 1) {
						return Page{}, errors.New("duplicate pages or adjacent events inflated the burst count")
					}
					checks <- 2
					return Page{Entries: second, Next: "finish", Bytes: 100}, nil
				case "finish":
					if !replayFindingMatches(s, p.ID, tc.rule, tc.threshold, tc.score, 2) {
						return Page{}, errors.New("a later burst duplicated the finding or changed its score")
					}
					checks <- 3
					return Page{}, nil
				default:
					return Page{}, errors.New("resume did not start at the saved local replay cursor")
				}
			})
			engine = New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
			if err := engine.Start(p.ID, true); err != nil {
				t.Fatal("could not resume controlled replay")
			}
			engine.wg.Wait()
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.ID != cursor.ID || state.Projects[0].Run.Processed != 3*tc.threshold+1 || state.Projects[0].Run.ThresholdEvaluated != 3*tc.threshold || state.Projects[0].Run.ThresholdSkipped != 0 || len(checks) != 3 || !replayFindingMatches(s, p.ID, tc.rule, tc.threshold, tc.score, 2) {
				t.Fatal("controlled replay did not complete with exact deduplicated counts and scores")
			}
			inspectReplayPrivacy(t, s, canaries)
			if err := s.db.View(func(tx *bolt.Tx) error {
				bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
				if err != nil {
					return err
				}
				if bucket.Bucket([]byte("windows")) != nil {
					return errors.New("completed replay retained temporary detector state")
				}
				return nil
			}); err != nil {
				t.Fatal("completed replay did not clear temporary detector state")
			}
			if err := engine.Close(); err != nil {
				t.Fatal("could not close the completed replay")
			}
			engine, s = nil, nil
			s, err = Open(dir, aead, key)
			if err != nil || !replayFindingMatches(s, p.ID, tc.rule, tc.threshold, tc.score, 2) {
				t.Fatal("completed findings or score components did not survive reopening")
			}
			inspectReplayPrivacy(t, s, canaries)
			result, err := json.Marshal(map[string]any{
				"source": "controlled_synthetic_local_replay", "rule": tc.rule, "threshold": tc.threshold, "window_seconds": 60,
				"findings": 1, "bursts": 2, "priority": tc.score, "priority_components": state.Findings[0].Priority.Components,
				"unique_events": state.Projects[0].Run.Processed, "threshold_events_evaluated": state.Projects[0].Run.ThresholdEvaluated,
				"below_threshold_controls_passed": true, "separate_identity_controls_passed": true, "saved_cursor_resumed": true,
				"encrypted_groups_recovered": 2, "duplicate_pages_deduplicated": true, "score_preserved_after_reopen": true,
				"temporary_detector_state_cleared": true, "raw_log_storage": false, "network_requests": 0, "gcp_changes": false,
			})
			if err != nil {
				t.Fatal("could not encode the aggregate replay result")
			}
			t.Log("LOCAL_REPLAY_RESULT " + string(result))
		})
	}
}

func replayFindingMatches(s *Store, project, rule string, limit, score, bursts int) bool {
	state, err := s.Snapshot("", project)
	if err != nil || len(state.Findings) != 1 {
		return false
	}
	finding := state.Findings[0]
	return finding.Rule == rule && finding.RuleVersion == 1 && finding.Category == "attack_attempt" && finding.Occurrences == bursts && finding.Score == score && finding.Verification == nil && finding.Threshold != nil && finding.Threshold.Count == limit && finding.Threshold.Limit == limit && finding.Threshold.Seconds == 60 && finding.Priority != nil && finding.Priority.Rated && finding.Priority.Version == priorityVersion && slices.Equal(finding.Priority.Components, []PriorityComponent{{Code: "rule_base", Points: score}})
}

func inspectReplayPrivacy(t *testing.T, s *Store, canaries []string) {
	t.Helper()
	var inspect func(*bolt.Bucket) error
	inspect = func(bucket *bolt.Bucket) error {
		return bucket.ForEach(func(key, value []byte) error {
			if value == nil {
				return inspect(bucket.Bucket(key))
			}
			var decoded any
			if err := s.get(bucket, string(key), &decoded); err != nil {
				return err
			}
			plain, err := json.Marshal(decoded)
			if err != nil {
				return err
			}
			for _, canary := range canaries {
				if bytes.Contains(plain, []byte(canary)) {
					return errors.New("raw replay field persisted inside encrypted records")
				}
			}
			return nil
		})
	}
	if err := s.db.View(func(tx *bolt.Tx) error { return inspect(tx.Bucket([]byte("infrastructure-v1"))) }); err != nil {
		t.Fatal("record authentication or raw-field retention check failed")
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal("could not inspect encrypted replay bytes")
	}
	for _, canary := range append(slices.Clone(canaries), `"priority"`, `"cloud_project"`, `"window_watermark"`, `"window_rules"`, `"audit_evidence"`) {
		if bytes.Contains(disk, []byte(canary)) {
			t.Fatal("raw replay fields or plaintext records were written to disk")
		}
	}
}
