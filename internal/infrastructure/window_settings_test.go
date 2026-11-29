package infrastructure

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
)

func TestWindowSettingsDefaultsValidationAndAtomicSave(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	if p.WindowRules == nil || !p.WindowRules.AuthenticationFailures.Enabled || p.WindowRules.AuthenticationFailures.Threshold != 10 || p.WindowRules.AuthorizationDenials.Threshold != 20 {
		t.Fatal("older project input did not receive the built-in defaults")
	}
	for _, invalid := range []WindowRuleSettings{
		{Enabled: true, Threshold: 0, WindowSeconds: 60},
		{Enabled: true, Threshold: 1001, WindowSeconds: 60},
		{Enabled: true, Threshold: 10, WindowSeconds: 0},
		{Enabled: true, Threshold: 10, WindowSeconds: 3601},
		{Enabled: false, Threshold: -1, WindowSeconds: 60},
	} {
		input := p
		settings := *p.WindowRules
		settings.AuthenticationFailures = invalid
		input.WindowRules = &settings
		before, _ := s.Snapshot("", p.ID)
		if _, err := s.Save(p.ID, input); apperror.Public(err).Code != "infra_window_rules_invalid" {
			t.Fatal("invalid window settings did not return their structured validation code")
		}
		after, _ := s.Snapshot("", p.ID)
		if after.Version != before.Version || after.Projects[0].Revision != p.Revision || *after.Projects[0].WindowRules != *p.WindowRules {
			t.Fatal("invalid settings partially changed the project")
		}
	}
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures = WindowRuleSettings{Enabled: false, Threshold: 1, WindowSeconds: 1}
	settings.AuthorizationDenials = WindowRuleSettings{Enabled: true, Threshold: 1000, WindowSeconds: 3600}
	p.WindowRules = &settings
	if _, err := s.Save(p.ID, p); err != nil {
		t.Fatal("valid window settings boundaries were rejected")
	}
}

func TestCustomWindowSettingsRunThroughEngine(t *testing.T) {
	s := testStore(t)
	p := testProject()
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures = WindowRuleSettings{Enabled: true, Threshold: 3, WindowSeconds: 120}
	settings.AuthorizationDenials.Enabled = false
	p.WindowRules = &settings
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	reader := readerFunc(func(_ context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
		at := run.From.Add(time.Hour)
		if token == "last" {
			return Page{Entries: []Event{failureEvent(t, run, 3, at.Add(119*time.Second), 16, "custom@example.invalid", "192.0.2.45", "storage.googleapis.com")}}, nil
		}
		entries := []Event{
			failureEvent(t, run, 1, at, 16, "custom@example.invalid", "192.0.2.45", "storage.googleapis.com"),
			failureEvent(t, run, 2, at.Add(70*time.Second), 16, "custom@example.invalid", "192.0.2.45", "storage.googleapis.com"),
		}
		for n := 0; n < 30; n++ {
			entries = append(entries, failureEvent(t, run, 100+n, at.Add(71*time.Second), 7, "disabled@example.invalid", "192.0.2.45", "storage.googleapis.com"))
		}
		return Page{Entries: entries, Next: "last"}, nil
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.ThresholdEvaluated != 3 || state.Projects[0].Run.ThresholdSkipped != 0 {
		t.Fatal("custom policy did not apply, or a disabled rule was evaluated")
	}
	finding := state.Findings[0]
	if finding.Rule != "authentication_failures" || finding.Score != 70 || finding.Threshold.Limit != 3 || finding.Threshold.Seconds != 120 || *state.Projects[0].Run.WindowRules != settings {
		t.Fatal("finding evidence or frozen policy differs from the selected settings")
	}
}

func TestCustomDenialWindowRemainsIndependent(t *testing.T) {
	s := testStore(t)
	p := testProject()
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures.Enabled = false
	settings.AuthorizationDenials = WindowRuleSettings{Enabled: true, Threshold: 3, WindowSeconds: 5}
	p.WindowRules = &settings
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	commitFailures(t, s, p, &cursor, 0, 30, 16, at, "disabled@example.invalid")
	commitFailures(t, s, p, &cursor, 100, 2, 7, at.Add(time.Second), "denial@example.invalid")
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 0 || cursor.ThresholdEvaluated != 2 {
		t.Fatal("disabled authentication failures affected the denial policy")
	}
	commitFailures(t, s, p, &cursor, 200, 1, 7, at.Add(4*time.Second), "denial@example.invalid")
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Rule != "authorization_denials" || state.Findings[0].Score != 50 || state.Findings[0].Threshold.Limit != 3 || state.Findings[0].Threshold.Seconds != 5 {
		t.Fatal("custom denial settings did not apply independently")
	}
}

func TestCustomWindowExactBoundariesAndBothDisabled(t *testing.T) {
	for _, seconds := range []int{1, 3600} {
		s := testStore(t)
		p := testProject()
		settings := effectiveWindowRules(nil)
		settings.AuthenticationFailures = WindowRuleSettings{Enabled: true, Threshold: 2, WindowSeconds: seconds}
		settings.AuthorizationDenials.Enabled = false
		p.WindowRules = &settings
		p, err := s.Save("", p)
		if err != nil {
			t.Fatal(err)
		}
		_, cursor, _ := s.begin(p.ID, false)
		at := cursor.From.Add(time.Hour)
		commitFailures(t, s, p, &cursor, 0, 1, 16, at, "boundary@example.invalid")
		commitFailures(t, s, p, &cursor, 1, 1, 16, at.Add(time.Duration(seconds)*time.Second), "boundary@example.invalid")
		state, _ := s.Snapshot("", p.ID)
		if len(state.Findings) != 0 {
			t.Fatal("the exact configured expiry boundary was counted")
		}
		commitFailures(t, s, p, &cursor, 2, 1, 16, at.Add(time.Duration(seconds)*time.Second+time.Nanosecond), "boundary@example.invalid")
		state, _ = s.Snapshot("", p.ID)
		if len(state.Findings) != 1 || state.Findings[0].Threshold.Seconds != seconds {
			t.Fatal("the configured shortest or longest window missed its threshold")
		}
	}
	s := testStore(t)
	p := testProject()
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures.Enabled, settings.AuthorizationDenials.Enabled = false, false
	p.WindowRules = &settings
	p, err := s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	commitFailures(t, s, p, &cursor, 0, 30, 16, cursor.From.Add(time.Hour), "disabled@example.invalid")
	commitFailures(t, s, p, &cursor, 100, 30, 7, cursor.From.Add(time.Hour), "disabled@example.invalid")
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 0 || cursor.ThresholdEvaluated != 0 || cursor.ThresholdSkipped != 0 {
		t.Fatal("disabled rules generated findings or coverage counts")
	}
}

func TestCustomWindowRecoveryFreezesPolicyAndEditsRequireNewRun(t *testing.T) {
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := testProject()
	settings := effectiveWindowRules(nil)
	settings.AuthenticationFailures = WindowRuleSettings{Enabled: true, Threshold: 3, WindowSeconds: 300}
	p.WindowRules = &settings
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	actor := rand.Text() + "@example.invalid"
	commitFailures(t, s, p, &cursor, 0, 1, 16, at, actor)
	commitFailures(t, s, p, &cursor, 1, 1, 16, at.Add(90*time.Second), actor)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || *cursor.WindowRules != settings || cursor.ThresholdEvaluated != 2 {
		t.Fatal("custom frozen policy or counts were lost on recovery")
	}
	changed := *cursor.WindowRules
	changed.AuthenticationFailures.Threshold = 1
	cursor.WindowRules = &changed
	if s.commit(p.ID, &cursor, Page{}, nil) == nil {
		t.Fatal("an in-memory cursor changed a frozen policy")
	}
	cursor.WindowRules = &settings
	commitFailures(t, s, p, &cursor, 2, 1, 16, at.Add(120*time.Second), actor)
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Threshold.Limit != 3 || state.Findings[0].Threshold.Seconds != 300 {
		t.Fatal("recovery did not use the original custom policy")
	}
	inspectReplayPrivacy(t, s, []string{actor, "192.0.2.45", "raw-request-canary"})
	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	nextSettings := settings
	nextSettings.AuthenticationFailures.Threshold = 4
	p.WindowRules = &nextSettings
	p, err = s.Save(p.ID, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.begin(p.ID, true); err == nil {
		t.Fatal("edited policy silently resumed a previous assessment")
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || !state.Projects[0].NeedsAssessment || state.Projects[0].Run.WindowRules.AuthenticationFailures.Threshold != 3 {
		t.Fatal("editing settings erased evidence or changed the previous run policy")
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil || fresh.ID == cursor.ID || fresh.WindowRules.AuthenticationFailures.Threshold != 4 {
		t.Fatal("a new assessment did not use the edited settings")
	}
}

func TestWindowSettingsMigrationResumesInfra2WithOriginalDefaults(t *testing.T) {
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	commitFailures(t, s, p, &cursor, 0, 9, 16, at, "legacy@example.invalid")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.WindowRules, record.Checkpoint.WindowRules = nil, nil
		record.Checkpoint.Rules = "infra-2"
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		return s.put(root, "metadata", metadata{Schema: 7, Revision: 10})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := s.Snapshot("", p.ID)
	if state.Projects[0].WindowRules == nil || state.Projects[0].WindowRules.AuthenticationFailures.Threshold != 10 || !state.Projects[0].NeedsAssessment {
		t.Fatal("schema upgrade did not provide compatible defaults")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-2" || cursor.WindowRules != nil {
		t.Fatal("schema upgrade changed an interrupted run policy")
	}
	commitFailures(t, s, p, &cursor, 9, 1, 16, at.Add(time.Second), "legacy@example.invalid")
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Threshold.Limit != 10 || state.Findings[0].Threshold.Seconds != 60 {
		t.Fatal("legacy window counters did not survive migration")
	}
}
