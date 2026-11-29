package infrastructure

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func auditThreatEvent(t *testing.T, run Run, number int, kind string, body map[string]any) Event {
	t.Helper()
	body["@type"] = "type.googleapis.com/google.cloud.audit.AuditLog"
	body["serviceName"] = "cloudresourcemanager.googleapis.com"
	body["resourceName"] = "projects/example-production/private-resource-canary"
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return Event{Timestamp: run.From.Add(time.Hour + time.Duration(number)*time.Millisecond), InsertID: fmt.Sprint(number), LogName: "projects/example-production/logs/cloudaudit.googleapis.com%2F" + kind, Audit: encoded, Resource: json.RawMessage(`{"type":"project","labels":{"project_id":"example-production"}}`)}
}

func grantPayload(actor, member, role, action, envelope string) map[string]any {
	return map[string]any{
		"methodName":         "google.iam.v1.IAMPolicy.SetIamPolicy",
		"authenticationInfo": map[string]string{"principalEmail": actor},
		"requestMetadata":    map[string]string{"callerIp": "192.0.2.99"},
		envelope:             map[string]any{"policyDelta": map[string]any{"bindingDeltas": []map[string]any{{"action": action, "role": role, "member": member}}}},
	}
}

func policyPayload(actor string, code int, dry bool) map[string]any {
	return map[string]any{
		"methodName":         "ReadPrivateResource",
		"authenticationInfo": map[string]string{"principalEmail": actor},
		"requestMetadata":    map[string]string{"callerIp": "192.0.2.99"},
		"status":             map[string]int{"code": code},
		"metadata":           map[string]any{"@type": "type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata", "dryRun": dry, "violationReason": "private-reason-canary", "vpcServiceControlsTroubleshootToken": "private-token-canary"},
	}
}

func TestIAMThreatsRequireSuccessfulAuthoritativeAddedBindings(t *testing.T) {
	s := testStore(t)
	run := Run{From: time.Now().Add(-24 * time.Hour), Rules: RulesVersion}
	for _, tc := range []struct {
		name, actor, member, role, action, envelope string
		status, score                               int
		checked, skipped                            bool
	}{
		{"other_grant", "admin@example.invalid", "user:recipient@example.invalid", "roles/owner", "ADD", "serviceData", 0, 80, true, false},
		{"self_grant", "admin@example.invalid", "user:admin@example.invalid", "roles/iam.securityAdmin", "ADD", "metadata", 0, 90, true, false},
		{"service_account_self_grant", "sa@example-production.iam.gserviceaccount.com", "serviceAccount:sa@example-production.iam.gserviceaccount.com", "roles/iam.serviceAccountTokenCreator", "ADD", "metadata", 0, 90, true, false},
		{"group_is_not_direct_self", "admin@example.invalid", "group:admin@example.invalid", "roles/editor", "ADD", "serviceData", 0, 80, true, false},
		{"removed", "admin@example.invalid", "user:recipient@example.invalid", "roles/owner", "REMOVE", "metadata", 0, 0, true, false},
		{"ordinary_role", "admin@example.invalid", "user:recipient@example.invalid", "roles/viewer", "ADD", "metadata", 0, 0, true, false},
		{"failed_call", "admin@example.invalid", "user:admin@example.invalid", "roles/owner", "ADD", "metadata", 7, 0, false, false},
		{"unknown_action", "admin@example.invalid", "user:admin@example.invalid", "roles/owner", "UNSPECIFIED", "metadata", 0, 0, false, true},
		{"redacted_member", "admin@example.invalid", "user:...@example.invalid", "roles/owner", "ADD", "metadata", 0, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := grantPayload(tc.actor, tc.member, tc.role, tc.action, tc.envelope)
			payload["status"] = map[string]int{"code": tc.status}
			event := auditThreatEvent(t, run, 1, "activity", payload)
			normalized := s.normalizeGCPEventForRun("local", run, event)
			if !normalized.valid("gcp") || normalized.IAMChecked != tc.checked || normalized.IAMSkipped != tc.skipped {
				t.Fatal("IAM coverage did not reflect the authoritative evidence")
			}
			findings := s.evaluateEvent("local", "run", normalized)
			if tc.score == 0 {
				if len(findings) != 0 {
					t.Fatal("unsupported, failed, benign, or removed binding produced a grant finding")
				}
				return
			}
			if len(findings) != 1 || findings[0].Rule != "iam_privilege_escalation" || findings[0].Score != tc.score || findings[0].Audit.Source != "binding_delta" || eligibleForVerification(findings[0]) {
				t.Fatal("grant evidence, priority, or verification scope is incorrect")
			}
			for n := 0; n < 3; n++ {
				refreshPriority(&findings[0])
				total := 0
				for _, component := range findings[0].Priority.Components {
					total += component.Points
				}
				if total != tc.score || findings[0].Score != tc.score {
					t.Fatal("IAM priority components compounded or did not add up")
				}
			}
		})
	}
	requestOnly := map[string]any{"methodName": "SetIamPolicy", "request": map[string]any{"policy": map[string]any{"bindings": []any{map[string]any{"role": "roles/owner", "members": []string{"user:someone@example.invalid"}}}}}}
	if event := s.normalizeGCPEventForRun("local", run, auditThreatEvent(t, run, 1, "activity", requestOnly)); !event.IAMSkipped || slices.Contains(event.Facts, "iam_privilege_escalation") {
		t.Fatal("a requested policy was treated as a proven new grant")
	}
}

func TestIAMThreatDeltaDeduplicationConditionsAndBounds(t *testing.T) {
	s := testStore(t)
	run := Run{From: time.Now().Add(-24 * time.Hour), Rules: RulesVersion}
	payload := grantPayload("self@example.invalid", "user:self@example.invalid", "roles/iam.serviceAccountKeyAdmin", "ADD", "metadata")
	metadata := payload["metadata"].(map[string]any)
	deltas := metadata["policyDelta"].(map[string]any)
	bindings := deltas["bindingDeltas"].([]map[string]any)
	bindings[0]["condition"] = map[string]string{"expression": "private-expression-canary", "title": "private-title-canary"}
	event := auditThreatEvent(t, run, 1, "activity", payload)
	first := s.normalizeGCPEventForRun("local", run, event)
	payload["serviceData"] = metadata
	second := s.normalizeGCPEventForRun("local", run, auditThreatEvent(t, run, 2, "activity", payload))
	if first.EvidenceKey != second.EvidenceKey || !second.Audit.Conditional || len(second.Audit.RoleClasses) != 1 {
		t.Fatal("duplicate envelopes or conditions changed the evidence identity")
	}
	deltas["bindingDeltas"] = make([]map[string]any, maxBindingDeltas+1)
	bounded := s.normalizeGCPEventForRun("local", run, auditThreatEvent(t, run, 3, "activity", payload))
	if !bounded.IAMSkipped || slices.Contains(bounded.Facts, "iam_privilege_escalation") {
		t.Fatal("oversized binding deltas were treated as complete evidence")
	}
	for role := range privilegedRoleClasses {
		event := s.normalizeGCPEventForRun("local", run, auditThreatEvent(t, run, 4, "activity", grantPayload("a@example.invalid", "user:b@example.invalid", role, "ADD", "metadata")))
		if !slices.Contains(event.Facts, "iam_privilege_escalation") {
			t.Fatal("a supported privileged role was not classified")
		}
	}
}

func TestPolicyDeniedUsesExactCategoryAndExcludesDryRun(t *testing.T) {
	s := testStore(t)
	run := Run{From: time.Now().Add(-24 * time.Hour), Rules: RulesVersion}
	for _, tc := range []struct {
		kind      string
		code      int
		dry, want bool
	}{
		{"policy", 9, false, true}, {"policy", 7, false, true}, {"policy", 0, false, true},
		{"policy", 9, true, false}, {"activity", 7, false, false}, {"data_access", 7, false, false},
		{"policy/extra", 9, false, false}, {"application", 9, false, false},
	} {
		normalized := s.normalizeGCPEventForRun("local", run, auditThreatEvent(t, run, 1, tc.kind, policyPayload("actor@example.invalid", tc.code, tc.dry)))
		if !normalized.valid("gcp") || slices.Contains(normalized.Facts, "policy_denials") != tc.want {
			t.Fatal("Policy Denied detection inferred the category from status or counted a dry run")
		}
		if tc.want && (normalized.Audit == nil || normalized.Audit.PolicyKind != "vpc_service_controls") {
			t.Fatal("Policy Denied evidence lost its fixed source classification")
		}
	}
	event := auditThreatEvent(t, run, 1, "policy", policyPayload("...@private.invalid", 9, false))
	event.LogName = strings.ReplaceAll(event.LogName, "%2F", "/")
	var data map[string]any
	if err := json.Unmarshal(event.Audit, &data); err != nil {
		t.Fatal(err)
	}
	data["requestMetadata"] = map[string]string{"callerIp": "private"}
	event.Audit, _ = json.Marshal(data)
	normalized := s.normalizeGCPEventForRun("local", run, event)
	if !slices.Contains(normalized.Facts, "policy_denials") || normalized.ActorKey != "" || normalized.SourceKey != "" {
		t.Fatal("redacted policy identities were grouped as if they identified a caller")
	}
	blocked := policyPayload("actor@example.invalid", 0, false)
	blocked["methodName"] = "SetIamPolicy"
	blocked["request"] = map[string]any{"policy": map[string]any{"bindings": []any{map[string]any{"role": "roles/owner", "members": []string{"allUsers"}}}}}
	normalized = s.normalizeGCPEventForRun("local", run, auditThreatEvent(t, run, 2, "policy", blocked))
	if slices.Contains(normalized.Facts, "public_iam") || slices.Contains(normalized.Facts, "iam_privilege_escalation") || normalized.target != nil {
		t.Fatal("a denied policy request was treated as an applied configuration change")
	}
}

func TestAuditThreatsRunThroughPagedEngineWithCoverage(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	reader := readerFunc(func(_ context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
		if token == "last" {
			return Page{Entries: []Event{auditThreatEvent(t, run, 4, "policy", policyPayload("policy@example.invalid", 9, false)), auditThreatEvent(t, run, 5, "policy", policyPayload("policy@example.invalid", 9, false))}}, nil
		}
		var entries []Event
		for n := 1; n <= 4; n++ {
			entries = append(entries, auditThreatEvent(t, run, n, "policy", policyPayload("policy@example.invalid", 9, false)))
		}
		entries = append(entries, auditThreatEvent(t, run, 10, "activity", grantPayload("self@example.invalid", "user:self@example.invalid", "roles/owner", "ADD", "metadata")))
		entries = append(entries, auditThreatEvent(t, run, 11, "activity", map[string]any{"methodName": "SetIamPolicy", "request": map[string]any{"policy": map[string]any{}}}))
		return Page{Entries: entries, Next: "last"}, nil
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 2 || state.Projects[0].Run.Status != "complete" || state.Projects[0].Run.Processed != 7 || state.Projects[0].Run.ThresholdEvaluated != 5 || state.Projects[0].Run.IAMChangesEvaluated != 1 || state.Projects[0].Run.IAMChangesSkipped != 1 || state.Projects[0].Run.VerificationTotal != 0 {
		t.Fatal("paged threat analysis lost coverage, duplicated events, or invoked configuration verification")
	}
	if state.Findings[0].Score != 90 || state.Findings[1].Score != 60 || state.Findings[1].Threshold.Limit != 5 {
		t.Fatal("new threat priority or policy threshold was not exposed correctly")
	}
}

func TestAuditThreatRecoveryRollbackAndNoRawStorage(t *testing.T) {
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	p := testProject()
	settings := effectiveWindowRules(nil)
	settings.PolicyDenials = WindowRuleSettings{Enabled: true, Threshold: 3, WindowSeconds: 120}
	p.WindowRules = &settings
	p, err = s.Save("", p)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, _ := s.begin(p.ID, false)
	actor := rand.Text() + "@private.example.invalid"
	grantBody := grantPayload(actor, "user:"+actor, "roles/iam.serviceAccountTokenCreator", "ADD", "metadata")
	grantBody["metadata"].(map[string]any)["policyDelta"].(map[string]any)["bindingDeltas"].([]map[string]any)[0]["condition"] = map[string]string{"expression": "private-expression-canary"}
	grant := auditThreatEvent(t, cursor.Run, 1, "activity", grantBody)
	first := auditThreatEvent(t, cursor.Run, 2, "policy", policyPayload(actor, 9, false))
	second := auditThreatEvent(t, cursor.Run, 3, "policy", policyPayload(actor, 9, false))
	second.Timestamp = first.Timestamp.Add(80 * time.Second)
	page := Page{Next: "last-page", Bytes: 500}
	batch := analyzedSecurity(s, p, cursor.Run, grant, first, second)
	if err := s.commit(p.ID, &cursor, page, batch); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.PageToken != "last-page" || cursor.ThresholdEvaluated != 2 || cursor.IAMChangesEvaluated != 1 || cursor.WindowRules.PolicyDenials.Threshold != 3 {
		t.Fatal("audit settings, coverage counts, or cursor did not recover")
	}
	if err := s.commit(p.ID, &cursor, page, batch); err != nil || cursor.Processed != 3 || cursor.IAMChangesEvaluated != 1 || cursor.ThresholdEvaluated != 2 {
		t.Fatal("committed audit-page replay double counted observations")
	}
	last := auditThreatEvent(t, cursor.Run, 4, "policy", policyPayload(actor, 9, false))
	last.Timestamp = first.Timestamp.Add(110 * time.Second)
	finalBatch := analyzedSecurity(s, p, cursor.Run, last)
	invalid := *finalBatch[0].Security
	invalid.Audit = &AuditEvidence{Source: "raw-payload-must-never-be-stored"}
	bad := append(slices.Clone(finalBatch), analyzedEvent{Key: s.fingerprint("invalid-audit-event"), Security: &invalid})
	if s.commit(p.ID, &cursor, Page{Next: "uncommitted"}, bad) == nil {
		t.Fatal("unclassified audit evidence was persisted")
	}
	state, _ := s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || cursor.ThresholdEvaluated != 2 || state.Projects[0].Run.ThresholdEvaluated != 2 || cursor.PageToken != "last-page" {
		t.Fatal("a failed audit page partially committed detector evidence or its cursor")
	}
	if err := s.commit(p.ID, &cursor, Page{}, finalBatch); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 2 || state.Findings[0].Score != 90 || state.Findings[0].Occurrences != 1 || state.Findings[1].Score != 60 || state.Findings[1].Occurrences != 1 || state.Findings[1].Threshold.Limit != 3 || state.Findings[1].Threshold.Seconds != 120 {
		t.Fatal("recovered threat findings, burst counts, or priority components are incorrect")
	}
	canaries := []string{actor, "user:" + actor, "192.0.2.99", "roles/iam.serviceAccountTokenCreator", "private-resource-canary", "private-reason-canary", "private-token-canary", "private-expression-canary"}
	inspectReplayPrivacy(t, s, canaries)
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 2 || state.Findings[0].Score != 90 || state.Findings[1].Score != 60 {
		t.Fatal("completed audit findings did not remain stable after reopening")
	}
	inspectReplayPrivacy(t, s, canaries)
}

func TestAuditThreatMigrationPreservesInfra3PolicyAndWindowLayout(t *testing.T) {
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	p := saveTestProject(t, s)
	_, cursor, _ := s.begin(p.ID, false)
	old := effectiveWindowRules(nil)
	old.AuthenticationFailures = WindowRuleSettings{Enabled: true, Threshold: 2, WindowSeconds: 1}
	old.AuthorizationDenials.Enabled = false
	old.PolicyDenials = WindowRuleSettings{}
	cursor.Rules, cursor.WindowRules = "infra-3", &old
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.WindowRules, record.Checkpoint = &old, &cursor
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		return s.put(root, "metadata", metadata{Schema: 8, Revision: 10})
	}); err != nil {
		t.Fatal(err)
	}
	at := cursor.From.Add(time.Hour)
	first := failureEvent(t, cursor.Run, 1, at, 16, "legacy@example.invalid", "192.0.2.45", "storage.googleapis.com")
	if err := s.commit(p.ID, &cursor, Page{Next: "resume"}, analyzedSecurity(s, p, cursor.Run, first)); err != nil {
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
	if state.Projects[0].WindowRules.PolicyDenials.Threshold != 5 || !state.Projects[0].NeedsAssessment {
		t.Fatal("new project defaults were not migrated")
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.Rules != "infra-3" || cursor.WindowRules.PolicyDenials != (WindowRuleSettings{}) {
		t.Fatal("the upgrade activated a new policy in an old run")
	}
	last := failureEvent(t, cursor.Run, 2, at.Add(500*time.Millisecond), 16, "legacy@example.invalid", "192.0.2.45", "storage.googleapis.com")
	grant := auditThreatEvent(t, cursor.Run, 3, "activity", grantPayload("a@example.invalid", "user:a@example.invalid", "roles/owner", "ADD", "metadata"))
	policy := auditThreatEvent(t, cursor.Run, 4, "policy", policyPayload("a@example.invalid", 9, false))
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, last, grant, policy)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 1 || state.Findings[0].Rule != "authentication_failures" || state.Findings[0].Threshold.Seconds != 1 || cursor.IAMChangesEvaluated != 0 {
		t.Fatal("old run semantics or its original bucket layout changed")
	}
	cursor.Status = "complete"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := s.begin(p.ID, false)
	if err != nil || fresh.Rules != RulesVersion || !fresh.WindowRules.PolicyDenials.Enabled {
		t.Fatal("new rules did not activate in a fresh assessment")
	}
	entries := []Event{auditThreatEvent(t, fresh.Run, 10, "activity", grantPayload("a@example.invalid", "user:a@example.invalid", "roles/owner", "ADD", "metadata"))}
	for n := 11; n < 16; n++ {
		entries = append(entries, auditThreatEvent(t, fresh.Run, n, "policy", policyPayload("a@example.invalid", 9, false)))
	}
	if err := s.commit(p.ID, &fresh, Page{}, analyzedSecurity(s, p, fresh.Run, entries...)); err != nil {
		t.Fatal(err)
	}
	state, _ = s.Snapshot("", p.ID)
	if len(state.Findings) != 3 || fresh.IAMChangesEvaluated != 1 || fresh.ThresholdEvaluated != 5 {
		t.Fatal("fresh assessments did not add new rules while retaining previous findings")
	}
}

func TestPolicyDeniedCustomSettingsAndDisable(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		s := testStore(t)
		p := testProject()
		settings := effectiveWindowRules(nil)
		settings.PolicyDenials = WindowRuleSettings{Enabled: enabled, Threshold: 2, WindowSeconds: 300}
		p.WindowRules = &settings
		p, err := s.Save("", p)
		if err != nil {
			t.Fatal(err)
		}
		_, cursor, _ := s.begin(p.ID, false)
		first := auditThreatEvent(t, cursor.Run, 1, "policy", policyPayload("a@example.invalid", 9, false))
		last := auditThreatEvent(t, cursor.Run, 2, "policy", policyPayload("a@example.invalid", 9, false))
		last.Timestamp = first.Timestamp.Add(299 * time.Second)
		if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, first, last)); err != nil {
			t.Fatal(err)
		}
		state, _ := s.Snapshot("", p.ID)
		if !enabled && (len(state.Findings) != 0 || cursor.ThresholdEvaluated != 0) {
			t.Fatal("disabled Policy Denied rule was evaluated")
		}
		if enabled && (len(state.Findings) != 1 || state.Findings[0].Threshold.Limit != 2 || state.Findings[0].Threshold.Seconds != 300) {
			t.Fatal("custom Policy Denied window did not apply")
		}
	}
}
