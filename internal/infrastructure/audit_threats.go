package infrastructure

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

const maxBindingDeltas = 512

// This is a closed classification, not a copy of an audit payload. Principals,
// role names, policy expressions, status messages and troubleshooting tokens
// never enter findings. Policy changes remain historical evidence only.
type AuditEvidence struct {
	Source      string   `json:"source"`
	RoleClasses []string `json:"role_classes,omitempty"`
	SelfGrant   bool     `json:"self_grant,omitempty"`
	Conditional bool     `json:"conditional,omitempty"`
	PolicyKind  string   `json:"policy_kind,omitempty"`
}

var privilegedRoleClasses = map[string]string{
	"roles/owner":                           "broad_admin",
	"roles/editor":                          "broad_admin",
	"roles/resourcemanager.projectIamAdmin": "policy_admin",
	"roles/iam.securityAdmin":               "policy_admin",
	"roles/iam.serviceAccountAdmin":         "service_account_admin",
	"roles/iam.serviceAccountKeyAdmin":      "service_account_keys",
	"roles/iam.serviceAccountTokenCreator":  "service_account_impersonation",
	"roles/iam.serviceAccountUser":          "service_account_attachment",
	"roles/iam.roleAdmin":                   "custom_role_admin",
}

func (e AuditEvidence) valid() bool {
	if e.Source == "policy_log" {
		return len(e.RoleClasses) == 0 && !e.SelfGrant && !e.Conditional && slices.Contains([]string{"vpc_service_controls", "organization_policy", "other"}, e.PolicyKind)
	}
	if e.Source != "binding_delta" || e.PolicyKind != "" || len(e.RoleClasses) == 0 || len(e.RoleClasses) > 7 {
		return false
	}
	for index, class := range e.RoleClasses {
		if !slices.Contains([]string{"broad_admin", "policy_admin", "service_account_admin", "service_account_keys", "service_account_impersonation", "service_account_attachment", "custom_role_admin"}, class) || slices.Index(e.RoleClasses, class) != index {
			return false
		}
	}
	return true
}

func auditLogKind(name string) string {
	scope, suffix, found := strings.Cut(name, "/logs/")
	if !found || !strings.HasPrefix(scope, "projects/") || strings.Count(scope, "/") != 1 {
		return ""
	}
	project := strings.TrimPrefix(scope, "projects/")
	if !cloudProjectPattern.MatchString(project) && !projectNumberPattern.MatchString(project) {
		return ""
	}
	decoded, err := url.PathUnescape(suffix)
	if err != nil {
		return ""
	}
	for _, kind := range []string{"activity", "data_access", "policy", "system_event"} {
		if decoded == "cloudaudit.googleapis.com/"+kind {
			return kind
		}
	}
	return ""
}

func unredactedIdentity(value string) bool {
	lower := strings.ToLower(value)
	return value != "" && len(value) <= 2048 && !strings.Contains(lower, "...") && !strings.ContainsAny(value, "<>[]\r\n") && !slices.Contains([]string{"google-internal", "redacted", "private", "anonymous"}, lower)
}

func (s *Store) normalizeAuditThreats(project string, event Event, normalized *SecurityEvent) {
	kind := auditLogKind(event.LogName)
	if kind != "activity" && kind != "policy" {
		return
	}
	if kind == "policy" {
		// A blocked or dry-run policy request is not an applied configuration
		// change, even when the provider omits its status code.
		normalized.Facts = slices.DeleteFunc(normalized.Facts, func(fact string) bool {
			return fact == "firewall" || fact == "public_iam"
		})
		normalized.target = nil
	}
	var audit struct {
		Type     string `json:"@type"`
		Method   string `json:"methodName"`
		Service  string `json:"serviceName"`
		Identity struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
		Metadata struct {
			IP string `json:"callerIp"`
		} `json:"requestMetadata"`
		Status      struct{ Code int } `json:"status"`
		Details     json.RawMessage    `json:"metadata"`
		ServiceData json.RawMessage    `json:"serviceData"`
		Violation   struct {
			Organization json.RawMessage `json:"orgPolicyViolationInfo"`
		} `json:"policyViolationInfo"`
	}
	if json.Unmarshal(event.Audit, &audit) != nil || audit.Type != "" && audit.Type != "type.googleapis.com/google.cloud.audit.AuditLog" {
		return
	}
	actor := strings.TrimSpace(audit.Identity.Email)
	if actor != "" {
		actor = strings.ToLower(actor)
	} else {
		actor = strings.TrimSpace(audit.Identity.Subject)
	}
	if !unredactedIdentity(actor) {
		actor = ""
	}
	group := func() {
		normalized.ActorKey, normalized.SourceKey, normalized.ServiceKey = "", "", ""
		if actor != "" {
			normalized.ActorKey = s.fingerprint("actor", project, actor)
		}
		if address, err := netip.ParseAddr(audit.Metadata.IP); err == nil {
			normalized.SourceKey = s.fingerprint("source", project, address.Unmap().String())
		}
		if audit.Service != "" && len(audit.Service) <= 128 {
			normalized.ServiceKey = s.fingerprint("service", project, audit.Service)
		}
	}
	if kind == "policy" {
		var metadata struct {
			Type   string          `json:"@type"`
			DryRun json.RawMessage `json:"dryRun"`
		}
		if len(audit.Details) > 0 && json.Unmarshal(audit.Details, &metadata) != nil {
			return
		}
		if len(metadata.DryRun) > 0 {
			var dry bool
			if json.Unmarshal(metadata.DryRun, &dry) != nil || dry {
				return
			}
		}
		classification := "other"
		if metadata.Type == "type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata" {
			classification = "vpc_service_controls"
		} else if len(audit.Violation.Organization) > 0 && string(audit.Violation.Organization) != "null" {
			classification = "organization_policy"
		}
		group()
		normalized.Facts = append(normalized.Facts, "policy_denials")
		normalized.Audit = &AuditEvidence{Source: "policy_log", PolicyKind: classification}
		return
	}
	method := audit.Method[strings.LastIndexAny(audit.Method, ". /")+1:]
	if !strings.EqualFold(method, "SetIamPolicy") || audit.Status.Code != 0 {
		return
	}
	group()
	evidence, identity, ok := iamGrantEvidence(actor, audit.Details, audit.ServiceData)
	if !ok {
		normalized.IAMSkipped = true
		return
	}
	normalized.IAMChecked = true
	if evidence == nil {
		return
	}
	normalized.Facts = append(normalized.Facts, "iam_privilege_escalation")
	normalized.Audit = evidence
	normalized.EvidenceKey = s.fingerprint("iam-grant", project, normalized.ActorKey, identity)
}

// ADD deltas establish what changed. Request/response policy snapshots alone
// cannot establish that a privileged binding was newly granted. Both documented
// serviceData and newer metadata envelopes are supported and deduplicated.
func iamGrantEvidence(actor string, envelopes ...json.RawMessage) (*AuditEvidence, string, bool) {
	evidence := &AuditEvidence{Source: "binding_delta"}
	var identities []string
	found, count := false, 0
	for _, data := range envelopes {
		if len(data) == 0 || string(data) == "null" {
			continue
		}
		var envelope struct {
			Delta json.RawMessage `json:"policyDelta"`
		}
		if json.Unmarshal(data, &envelope) != nil {
			return nil, "", false
		}
		if len(envelope.Delta) == 0 {
			continue
		}
		var delta struct {
			Bindings json.RawMessage `json:"bindingDeltas"`
		}
		if json.Unmarshal(envelope.Delta, &delta) != nil || len(delta.Bindings) == 0 || string(delta.Bindings) == "null" {
			return nil, "", false
		}
		var bindings []struct {
			Action    string          `json:"action"`
			Role      string          `json:"role"`
			Member    string          `json:"member"`
			Condition json.RawMessage `json:"condition"`
		}
		if json.Unmarshal(delta.Bindings, &bindings) != nil || count+len(bindings) > maxBindingDeltas {
			return nil, "", false
		}
		found, count = true, count+len(bindings)
		for _, binding := range bindings {
			if binding.Action != "ADD" && binding.Action != "REMOVE" {
				return nil, "", false
			}
			class, privileged := privilegedRoleClasses[binding.Role]
			if binding.Action != "ADD" || !privileged {
				continue
			}
			if !unredactedIdentity(binding.Member) {
				return nil, "", false
			}
			principal := binding.Member
			if strings.HasPrefix(principal, "user:") || strings.HasPrefix(principal, "serviceAccount:") {
				_, email, _ := strings.Cut(principal, ":")
				principal = strings.ToLower(email)
			}
			evidence.SelfGrant = evidence.SelfGrant || actor != "" && principal == actor
			evidence.Conditional = evidence.Conditional || len(binding.Condition) > 0 && string(binding.Condition) != "null"
			if !slices.Contains(evidence.RoleClasses, class) {
				evidence.RoleClasses = append(evidence.RoleClasses, class)
			}
			encoded, err := json.Marshal([]string{binding.Role, binding.Member, canonicalJSON(binding.Condition)})
			if err != nil {
				return nil, "", false
			}
			identity := string(encoded)
			if !slices.Contains(identities, identity) {
				identities = append(identities, identity)
			}
		}
	}
	if !found {
		return nil, "", false
	}
	if len(identities) == 0 {
		return nil, "", true
	}
	slices.Sort(identities)
	slices.Sort(evidence.RoleClasses)
	encoded, err := json.Marshal(identities)
	if err != nil {
		return nil, "", false
	}
	return evidence, string(encoded), true
}
