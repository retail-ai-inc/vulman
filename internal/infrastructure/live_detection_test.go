//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// This opt-in test reads existing failure audit events only. Its disposable
// database uses a fresh in-memory encryption key; no user workspace is opened.
// Raw events and privacy probes remain in memory and never enter test output.
func TestLiveGCPWindowRules(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_WINDOWS") != "1" {
		t.Skip("explicit live window-rule opt-in required")
	}

	days := 1
	if configured := os.Getenv("VULMAN_LIVE_GCP_DAYS"); configured != "" {
		var err error
		days, err = strconv.Atoi(configured)
		if err != nil {
			t.Fatal("invalid live lookback")
		}
	}
	p := Project{Name: "Read-only live window-rule test", Provider: "gcp", CloudProject: os.Getenv("VULMAN_LIVE_GCP_PROJECT"), LookbackDays: days, Sources: []string{"audit"}, MaxEvents: 1000, MaxMiB: 16, MaxMinutes: 3, MaxVerifications: 20}
	if Validate(&p) != nil || os.Getenv("VULMAN_LIVE_GCP_CREDENTIAL_FILE") == "" {
		t.Fatal("explicit valid project, lookback, and credential path required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	reader, err := newLiveGCPReader(ctx, p)
	if err != nil {
		t.Fatal("credential initialization: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	guard := &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}
	g.client.Transport = liveWindowTransport{guard}
	t.Cleanup(func() { printLiveJSON(t, "LIVE_WINDOW_REQUESTS", guard.snapshot()) })

	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("test key initialization failed")
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal("isolated encrypted store could not open")
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal("isolated project registration failed")
	}
	_, cursor, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal("isolated assessment could not start")
	}

	privacy := map[string]bool{}
	statusCounts := map[string]int{"authentication_failures": 0, "authorization_denials": 0, "policy_denials": 0}
	reference := liveWindowReference{groups: map[string]*liveReferenceGroup{}, seen: map[string]bool{}, peaks: map[string]int{"authentication_failures": 0, "authorization_denials": 0, "policy_denials": 0}}
	recovered, replayed, rolledBack := false, false, false
	actualPages, recoveredGroups := 0, 0
	var downloaded int64
	for {
		page, err := g.Read(ctx, p, cursor.Run, cursor.PageToken, 50, (int64(p.MaxMiB)<<20)-cursor.Bytes)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) && actualPages > 0 {
				cursor.Status, cursor.Reason = "partial", "time_limit"
				break
			}
			t.Fatal("bounded Cloud Logging read failed: " + liveErrorCode(err))
		}
		actualPages++
		downloaded += page.Bytes
		batch := analyzedSecurity(s, p, cursor.Run, page.Entries...)
		for index, event := range page.Entries {
			if event.Timestamp.Before(cursor.From) || !event.Timestamp.Before(cursor.To) {
				t.Fatal("Cloud Logging returned an event outside the fixed test window")
			}
			var audit struct {
				Status   struct{ Code int } `json:"status"`
				Identity struct {
					Email   string `json:"principalEmail"`
					Subject string `json:"principalSubject"`
				} `json:"authenticationInfo"`
				Metadata struct {
					IP string `json:"callerIp"`
				} `json:"requestMetadata"`
			}
			if json.Unmarshal(event.Audit, &audit) != nil || audit.Status.Code != 7 && audit.Status.Code != 16 && auditLogKind(event.LogName) != "policy" {
				t.Fatal("Cloud Logging returned an event outside the failure filter")
			}
			for _, fact := range batch[index].Security.Facts {
				if _, known := statusCounts[fact]; !known {
					t.Fatal("an unexpected rule matched outside the bounded failure sample")
				}
				statusCounts[fact]++
			}
			for _, value := range []string{audit.Identity.Email, audit.Identity.Subject, audit.Metadata.IP, event.Text, string(event.Audit), string(event.JSON), string(event.Resource)} {
				if len(value) >= 6 {
					privacy[value] = true
				}
			}
			reference.observe(s, p, batch[index])
		}

		if !rolledBack && len(batch) > 0 {
			before := cursor
			windowsBefore := liveWindowState(t, s, p.ID)
			invalid := *batch[0].Security
			invalid.Schema++
			invalidBatch := append(slices.Clone(batch), analyzedEvent{Key: s.fingerprint("live-rollback", p.ID), Security: &invalid})
			if s.commit(p.ID, &cursor, page, invalidBatch) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(windowsBefore, liveWindowState(t, s, p.ID)) {
				t.Fatal("rejected page did not leave its checkpoint unchanged")
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Projects[0].Run.Processed != 0 || len(state.Findings) != 0 {
				t.Fatal("rejected live page partially committed findings or counters")
			}
			rolledBack = true
		}
		if err := s.commit(p.ID, &cursor, page, batch); err != nil {
			t.Fatal("atomic live page commit failed: " + liveErrorCode(err))
		}

		if !recovered && len(batch) > 0 {
			liveInspectPrivacy(t, s, privacy)
			before := cursor
			findingsBefore, err := s.Snapshot("", p.ID)
			if err != nil {
				t.Fatal("could not inspect committed findings")
			}
			windowsBefore := liveWindowState(t, s, p.ID)
			recoveredGroups = len(windowsBefore)
			// Close without finishing the running checkpoint, as after a process
			// exit between a committed page and the terminal status transaction.
			if err := s.Close(); err != nil {
				t.Fatal("test store could not close")
			}
			s = nil
			s, err = Open(dir, aead, key)
			if err != nil {
				t.Fatal("encrypted test database could not recover")
			}
			state, err := s.Snapshot("", p.ID)
			if err != nil || state.Projects[0].Run.Status != "interrupted" || !reflect.DeepEqual(findingsBefore.Findings, state.Findings) || !reflect.DeepEqual(windowsBefore, liveWindowState(t, s, p.ID)) {
				t.Fatal("reopen did not preserve committed findings and detector windows")
			}
			_, cursor, err = s.begin(p.ID, true)
			if err != nil || !reflect.DeepEqual(before, cursor) {
				t.Fatal("resume changed the fixed window, counters, or page cursor")
			}
			recovered = true
			if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.Processed != before.Processed || cursor.ThresholdEvaluated != before.ThresholdEvaluated || cursor.ThresholdSkipped != before.ThresholdSkipped || !reflect.DeepEqual(windowsBefore, liveWindowState(t, s, p.ID)) {
				t.Fatal("replaying a committed live page changed detector counts")
			}
			replayed = true
		}
		printLiveJSON(t, "LIVE_WINDOW_PROGRESS", map[string]any{"log_pages": actualPages, "events": cursor.Processed, "threshold_evaluated": cursor.ThresholdEvaluated, "threshold_skipped": cursor.ThresholdSkipped, "has_more_pages": page.Next != ""})
		if page.Next == "" {
			cursor.Status = "complete"
			break
		}
		if cursor.Processed >= p.MaxEvents || cursor.Bytes >= int64(p.MaxMiB)<<20 {
			cursor.Status, cursor.Reason = "partial", "sample_limit"
			break
		}
	}

	if cursor.ThresholdEvaluated != reference.evaluated || cursor.ThresholdSkipped != reference.skipped {
		t.Fatal("persisted live coverage differs from the in-memory reference")
	}
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal("assessment completion could not commit")
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal("could not inspect live results")
	}
	scores := map[string]int{}
	findings := map[string]int{"authentication_failures": 0, "authorization_denials": 0, "policy_denials": 0}
	bursts := map[string]int{"authentication_failures": 0, "authorization_denials": 0, "policy_denials": 0}
	for _, finding := range state.Findings {
		expected, limit := 70, 10
		switch finding.Rule {
		case "authentication_failures":
		case "authorization_denials":
			expected, limit = 50, 20
		case "policy_denials":
			expected, limit = 60, 5
		default:
			t.Fatal("unexpected finding outside the failure-only test scope")
		}
		total := 0
		if finding.Priority == nil || !finding.Priority.Rated || finding.Priority.Version != priorityVersion {
			t.Fatal("live finding has no transparent priority policy")
		}
		for _, component := range finding.Priority.Components {
			total += component.Points
		}
		if total != finding.Score || finding.Score != expected || finding.RuleVersion != 1 || finding.Category != "attack_attempt" || finding.Threshold == nil || finding.Threshold.Limit != limit || finding.Threshold.Count < limit || finding.Threshold.Seconds != 60 || reference.findings[finding.ID] != finding.Occurrences {
			t.Fatal("live evidence, burst count, or priority differs from the reference")
		}
		findings[finding.Rule]++
		bursts[finding.Rule] += finding.Occurrences
		scores[finding.Rule] = finding.Score
	}
	if len(state.Findings) != len(reference.findings) {
		t.Fatal("live findings differ from the independent window reference")
	}
	liveInspectPrivacy(t, s, privacy)
	if cursor.Status == "complete" && len(liveWindowState(t, s, p.ID)) != 0 {
		t.Fatal("completed assessment retained temporary detector windows")
	}
	printLiveJSON(t, "LIVE_WINDOW_RESULT", map[string]any{
		"project": p.CloudProject, "lookback_days": days, "rules": cursor.Rules, "priority_policy": priorityVersion,
		"status": cursor.Status, "reason": cursor.Reason, "events": cursor.Processed, "log_pages": actualPages, "bytes_downloaded": downloaded,
		"events_by_rule": statusCounts, "threshold_evaluated": cursor.ThresholdEvaluated, "threshold_skipped": cursor.ThresholdSkipped,
		"peak_events_per_group_in_60s": reference.peaks,
		"findings_by_rule":             findings, "bursts_by_rule": bursts, "priority_scores": scores, "positive_threshold_observed": len(state.Findings) > 0,
		"independent_window_reference_matches": true, "checkpoint_reopen_verified": recovered, "committed_page_replay_verified": replayed, "atomic_rollback_verified": rolledBack,
		"encrypted_window_groups_recovered": recoveredGroups,
		"encrypted_records_inspected":       true, "raw_logs_stored": false, "cloud_writes": false, "production_workspace_opened": false,
	})
}

// No configuration probes, scans, writes, or cross-project reads are allowed.
type liveWindowTransport struct{ guard *liveReadGuard }

func TestLiveWindowGuardRejectsWritesAndOtherProjects(t *testing.T) {
	for _, tc := range []struct {
		method, endpoint, body string
	}{
		{http.MethodPost, "https://logging.googleapis.com/v2/entries:write", `{}`},
		{http.MethodDelete, "https://logging.googleapis.com/v2/entries:list", `{}`},
		{http.MethodGet, "https://compute.googleapis.com/compute/v1/projects/example-production/global/firewalls", ""},
		{http.MethodPost, "http://logging.googleapis.com/v2/entries:list", `{}`},
		{http.MethodPost, loggingEndpoint, `{"resourceNames":["projects/other-project"],"pageSize":50,"orderBy":"timestamp asc","filter":"timestamp >= 0"}`},
		{http.MethodPost, loggingEndpoint, `{"resourceNames":["projects/example-production"],"pageSize":1000,"orderBy":"timestamp asc","filter":"timestamp >= 0"}`},
	} {
		request, err := http.NewRequest(tc.method, tc.endpoint, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal("could not construct guard test request")
		}
		guard := liveWindowTransport{&liveReadGuard{project: "example-production", counts: map[string]int{}}}
		response, err := guard.RoundTrip(request)
		if err == nil || response != nil {
			t.Fatal("live test transport accepted an operation outside the bounded read scope")
		}
	}
}

func (g liveWindowTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || request.URL.User != nil || request.URL.RawQuery != "" {
		return nil, errors.New("live window test refused an unexpected endpoint")
	}
	if request.URL.Host == "oauth2.googleapis.com" && request.Method == http.MethodPost && request.URL.Path == "/token" || request.URL.Host == "accounts.google.com" && request.Method == http.MethodPost && request.URL.Path == "/o/oauth2/token" {
		return g.guard.RoundTrip(request)
	}
	if request.URL.Host != "logging.googleapis.com" || request.Method != http.MethodPost || request.URL.Path != "/v2/entries:list" {
		g.guard.record("refused_operation")
		return nil, errors.New("live window test refused an operation outside its read-only allowlist")
	}
	var input struct {
		Resources []string `json:"resourceNames"`
		Filter    string   `json:"filter"`
		Order     string   `json:"orderBy"`
		Size      int      `json:"pageSize"`
		Token     string   `json:"pageToken"`
	}
	if json.NewDecoder(io.LimitReader(request.Body, 64<<10)).Decode(&input) != nil || len(input.Resources) != 1 || input.Resources[0] != "projects/"+g.guard.project || input.Size != 50 || input.Order != "timestamp asc" || !strings.HasPrefix(input.Filter, "timestamp >= ") {
		return nil, errors.New("live window test refused an unexpected logging scope")
	}
	_ = request.Body.Close()
	input.Filter += ` AND (protoPayload.status.code=16 OR protoPayload.status.code=7 OR log_id("cloudaudit.googleapis.com/policy"))`
	encoded, err := json.Marshal(input)
	if err != nil {
		return nil, errors.New("live window test could not prepare the bounded filter")
	}
	request = request.Clone(request.Context())
	request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(encoded)), int64(len(encoded))
	response, err := http.DefaultTransport.RoundTrip(request)
	if err != nil {
		g.guard.record("failure_log_read_network_error")
	} else {
		g.guard.record("failure_log_read_http_" + strconv.Itoa(response.StatusCode))
	}
	return response, err
}

type liveReferenceGroup struct {
	times []time.Time
	above bool
}

type liveWindowReference struct {
	groups             map[string]*liveReferenceGroup
	seen               map[string]bool
	findings           map[string]int
	peaks              map[string]int
	watermark          time.Time
	evaluated, skipped int
}

// Keep the entire bounded sample's timestamps in memory, independently of the
// production evaluator's encrypted minute buckets and threshold-sized buffers.
func (r *liveWindowReference) observe(s *Store, p Project, event analyzedEvent) {
	if r.seen[event.Key] {
		return
	}
	r.seen[event.Key] = true
	security := *event.Security
	if security.Time.After(r.watermark) {
		r.watermark = security.Time
	}
	for _, fact := range security.Facts {
		limit := 10
		switch fact {
		case "authentication_failures":
		case "authorization_denials":
			limit = 20
		case "policy_denials":
			limit = 5
		default:
			continue
		}
		if security.ServiceKey == "" || security.ActorKey == "" && security.SourceKey == "" || !security.Time.After(r.watermark.Add(-time.Minute)) {
			r.skipped++
			continue
		}
		r.evaluated++
		key := s.fingerprint("window-group", p.ID, fact, security.ActorKey, security.SourceKey, security.ServiceKey)
		group := r.groups[key]
		if group == nil {
			group = &liveReferenceGroup{}
			r.groups[key] = group
		}
		group.times = slices.DeleteFunc(group.times, func(at time.Time) bool { return !at.After(r.watermark.Add(-time.Minute)) })
		continuing := group.above && len(group.times) > 0
		group.times = append(group.times, security.Time)
		r.peaks[fact] = max(r.peaks[fact], len(group.times))
		group.above = len(group.times) >= limit
		if group.above && !continuing {
			if r.findings == nil {
				r.findings = map[string]int{}
			}
			id := s.fingerprint("rule", p.ID, fact, key, "")
			r.findings[id]++
		}
	}
}

func liveWindowState(t *testing.T, s *Store, id string) map[string]windowState {
	t.Helper()
	result := map[string]windowState{}
	err := s.db.View(func(tx *bolt.Tx) error {
		p, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil || p.Bucket([]byte("windows")) == nil {
			return err
		}
		return p.Bucket([]byte("windows")).ForEach(func(key, _ []byte) error {
			bucket := p.Bucket([]byte("windows")).Bucket(key)
			return bucket.ForEach(func(identity, _ []byte) error {
				var state windowState
				if err := s.get(bucket, string(identity), &state); err != nil {
					return err
				}
				result[string(key)+string(identity)] = state
				return nil
			})
		})
	})
	if err != nil {
		t.Fatal("could not inspect encrypted detector state")
	}
	return result
}

func liveInspectPrivacy(t *testing.T, s *Store, values map[string]bool) {
	t.Helper()
	// Encode bounded RAM-only probes once, rather than once per stored record.
	encodedValues := make([][]byte, 0, len(values))
	for raw := range values {
		encoded, err := json.Marshal(raw)
		if err != nil {
			t.Fatal("privacy probe encoding failed")
		}
		encodedValues = append(encodedValues, encoded)
	}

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
			for _, encoded := range encodedValues {
				if bytes.Contains(plain, encoded) {
					t.Fatal("raw log fields were retained inside an encrypted record")
				}
			}
			return nil
		})
	}
	if err := s.db.View(func(tx *bolt.Tx) error { return inspect(tx.Bucket([]byte("infrastructure-v1"))) }); err != nil {
		t.Fatal("could not authenticate and inspect stored records")
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal("could not inspect encrypted database bytes")
	}
	if bytes.Contains(disk, []byte(`"window_watermark"`)) || bytes.Contains(disk, []byte(`"priority"`)) || bytes.Contains(disk, []byte(`"cloud_project"`)) {
		t.Fatal("database records were written as plaintext")
	}
	for raw := range values {
		if bytes.Contains(disk, []byte(raw)) {
			t.Fatal("raw log fields were written to database bytes")
		}
	}
}
