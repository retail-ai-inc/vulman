package infrastructure

import (
	"slices"
	"time"
)

const eventSchemaVersion = 1
const priorityVersion = "priority-2"

// SecurityEvent is the provider-neutral detector input. Adapters discard raw
// fields after deriving facts and keyed identities. It is never persisted.
type SecurityEvent struct {
	Schema              int
	Provider            string
	Time                time.Time
	ResourceKey         string
	ActorKey            string
	SourceKey           string
	ServiceKey          string
	SecretKey           string
	Facts               []string
	EvidenceKey         string
	Traffic             *TrafficObservation
	TrafficChecked      bool
	TrafficSkipped      bool
	BeaconUnassessed    bool
	VolumeUnassessed    bool
	Exposure            *ExposureEvidence
	ExposureEndpointKey string
	ExposurePortKey     string
	ExposureChecked     bool
	ExposureSkipped     bool
	TLSUnassessed       bool
	Runtime             *KubernetesRuntimeEvidence
	RuntimeKey          string
	RuntimeChecked      bool
	RuntimeSkipped      bool
	Exec                *KubernetesExecEvidence
	ExecChecked         bool
	ExecSkipped         bool
	Kubernetes          *KubernetesRBACEvidence
	RBACChecked         bool
	RBACSkipped         bool
	Audit               *AuditEvidence
	IAMChecked          bool
	IAMSkipped          bool
	Network             *NetworkEvidence
	NetworkFlowKey      string
	NetworkReverseKey   string
	networkRoleConflict bool
	networkReplyHint    bool
	NetworkKey          string
	PortKey             string
	NetworkChecked      bool
	NetworkSkipped      bool

	mapIdentity string
	target      *verificationTarget
}

type RuleDefinition struct {
	ID         string
	Version    int
	Category   string
	Severity   string
	Confidence string
	Base       int
	Window     time.Duration
	Threshold  int
}

// Definitions contain portable facts and default thresholds. Changes to rule
// semantics require a new rule/catalog version; project-specific thresholds
// and windows are frozen separately in each run's encrypted checkpoint.
var detectionRules = []RuleDefinition{
	{ID: "potential_c2_beaconing", Version: 1, Category: "anomaly", Severity: "HIGH", Confidence: "medium", Base: 70, Window: 10 * time.Minute},
	{ID: "egress_volume_anomaly", Version: 1, Category: "anomaly", Severity: "HIGH", Confidence: "medium", Base: 65, Window: 5 * time.Minute},
	{ID: "public_ip_exposure", Version: 1, Category: "exposure", Severity: "LOW", Confidence: "medium", Base: 20},
	{ID: "public_port_exposure", Version: 1, Category: "exposure", Severity: "MEDIUM", Confidence: "medium", Base: 40},
	{ID: "missing_tls_exposure", Version: 1, Category: "exposure", Severity: "HIGH", Confidence: "medium", Base: 75},
	{ID: "kubernetes_runtime_namespace_entry", Version: 1, Category: "attack_attempt", Severity: "HIGH", Confidence: "medium", Base: 70},
	{ID: "kubernetes_runtime_token_read", Version: 1, Category: "attack_attempt", Severity: "HIGH", Confidence: "medium", Base: 75},
	{ID: "kubernetes_runtime_defense_evasion", Version: 1, Category: "attack_attempt", Severity: "HIGH", Confidence: "medium", Base: 80},
	{ID: "kubernetes_exec", Version: 1, Category: "administrative_activity", Severity: "MEDIUM", Confidence: "medium", Base: 40},
	{ID: "kubernetes_rbac", Version: 1, Category: "misconfiguration", Severity: "HIGH", Confidence: "medium", Base: 75},
	{ID: "secret", Version: 1, Category: "secret_exposure", Severity: "HIGH", Confidence: "medium", Base: 80},
	{ID: "firewall", Version: 1, Category: "misconfiguration", Severity: "HIGH", Confidence: "medium", Base: 85},
	{ID: "public_iam", Version: 1, Category: "misconfiguration", Severity: "CRITICAL", Confidence: "medium", Base: 95},
	{ID: "authentication_failures", Version: 1, Category: "attack_attempt", Severity: "HIGH", Confidence: "medium", Base: 70, Window: time.Minute, Threshold: 10},
	{ID: "authorization_denials", Version: 1, Category: "attack_attempt", Severity: "MEDIUM", Confidence: "medium", Base: 50, Window: time.Minute, Threshold: 20},
	{ID: "iam_privilege_escalation", Version: 1, Category: "attack_attempt", Severity: "HIGH", Confidence: "high", Base: 80},
	{ID: "policy_denials", Version: 1, Category: "attack_attempt", Severity: "MEDIUM", Confidence: "medium", Base: 60, Window: time.Minute, Threshold: 5},
	{ID: "port_scan", Version: 3, Category: "attack_attempt", Severity: "HIGH", Confidence: "medium", Base: 70, Window: time.Minute, Threshold: 20},
}

func detectionRule(id string) (RuleDefinition, bool) {
	for _, rule := range detectionRules {
		if rule.ID == id {
			return rule, true
		}
	}
	return RuleDefinition{}, false
}

func validFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (event SecurityEvent) valid(provider string) bool {
	if event.mapIdentity != "" && !validFingerprint(event.mapIdentity) {
		return false
	}
	if event.Schema != eventSchemaVersion || event.Provider != provider || event.Time.IsZero() || !validFingerprint(event.ResourceKey) || len(event.Facts) > len(detectionRules) {
		return false
	}
	for _, key := range []string{event.ActorKey, event.SourceKey, event.ServiceKey, event.SecretKey, event.EvidenceKey, event.RuntimeKey, event.ExposureEndpointKey, event.ExposurePortKey, event.NetworkKey, event.PortKey, event.NetworkFlowKey, event.NetworkReverseKey} {
		if key != "" && !validFingerprint(key) {
			return false
		}
	}
	if event.RBACChecked && event.RBACSkipped || event.Kubernetes != nil && !event.Kubernetes.valid() || slices.Contains(event.Facts, "kubernetes_rbac") && (event.Kubernetes == nil || !event.RBACChecked || !validFingerprint(event.EvidenceKey)) {
		return false
	}
	if event.ExecChecked && event.ExecSkipped || event.Exec != nil && !event.Exec.valid() || event.ExecChecked != (event.Exec != nil) || slices.Contains(event.Facts, "kubernetes_exec") && (event.Exec == nil || !event.ExecChecked || !validFingerprint(event.EvidenceKey)) {
		return false
	}
	if event.RuntimeChecked && event.RuntimeSkipped || event.Runtime != nil && (!event.Runtime.valid() || !event.RuntimeChecked || !validFingerprint(event.RuntimeKey)) || event.Runtime == nil && event.RuntimeKey != "" {
		return false
	}
	for _, id := range []string{"kubernetes_runtime_namespace_entry", "kubernetes_runtime_token_read", "kubernetes_runtime_defense_evasion"} {
		if slices.Contains(event.Facts, id) && (event.Runtime == nil || runtimeRule(event.Runtime.Signal) != id) {
			return false
		}
	}
	if event.ExposureChecked && event.ExposureSkipped || event.TLSUnassessed && !event.ExposureChecked || event.Exposure != nil && (!event.Exposure.valid() || !event.ExposureChecked || !validFingerprint(event.ExposureEndpointKey) || !validFingerprint(event.ExposurePortKey)) || event.Exposure == nil && (event.ExposureEndpointKey != "" || event.ExposurePortKey != "") {
		return false
	}
	for _, fact := range event.Facts {
		if exposureRule(fact) && (event.Exposure == nil || !slices.Contains(classifyExposure(*event.Exposure, effectiveExposure(nil)), fact)) {
			return false
		}
	}
	if event.TrafficChecked && event.TrafficSkipped || event.Traffic != nil && (!event.Traffic.valid() || !event.TrafficChecked || !event.Traffic.At.Equal(event.Time)) {
		return false
	}
	if event.Audit != nil && !event.Audit.valid() {
		return false
	}
	if event.IAMChecked && event.IAMSkipped {
		return false
	}
	if event.NetworkChecked && event.NetworkSkipped {
		return false
	}
	if (event.NetworkFlowKey == "") != (event.NetworkReverseKey == "") || event.NetworkFlowKey != "" && (!event.NetworkChecked || event.Network == nil) {
		return false
	}
	if event.networkReplyHint && (event.Network == nil || event.Network.Source != "vpc_flow" || event.Network.Protocol != "tcp" || event.networkRoleConflict || event.Network.Role == "request") {
		return false
	}
	if event.NetworkChecked != (event.Network != nil) || event.Network != nil && !event.Network.valid() {
		return false
	}
	if slices.Contains(event.Facts, "port_scan") && (event.Network == nil || !event.NetworkChecked || !validFingerprint(event.NetworkKey) || !validFingerprint(event.PortKey) || event.Network.SourceKey != event.SourceKey || !validFingerprint(event.ServiceKey)) {
		return false
	}
	if slices.Contains(event.Facts, "iam_privilege_escalation") && (event.Audit == nil || event.Audit.Source != "binding_delta" || !validFingerprint(event.EvidenceKey) || !event.IAMChecked) {
		return false
	}
	if slices.Contains(event.Facts, "policy_denials") && (event.Audit == nil || event.Audit.Source != "policy_log") {
		return false
	}
	for index, fact := range event.Facts {
		if _, found := detectionRule(fact); !found || slices.Index(event.Facts, fact) != index {
			return false
		}
	}
	return true
}

func (s *Store) findingForRule(project, run string, event SecurityEvent, rule RuleDefinition, identity string) Finding {
	resource := event.ResourceKey
	if exposureRule(rule.ID) {
		resource = event.ExposureEndpointKey
	}
	finding := Finding{
		ID: s.fingerprint("rule", project, rule.ID, resource, identity), Rule: rule.ID,
		Category: rule.Category, RuleVersion: rule.Version, Severity: rule.Severity, Confidence: rule.Confidence,
		Resource: resource[:16], FirstSeen: event.Time, LastSeen: event.Time, Occurrences: 1, ObservedRun: run,
		target: event.target,
	}
	if rule.Window == 0 {
		finding.mapIdentity = event.mapIdentity
	}
	if rule.ID == "iam_privilege_escalation" || rule.ID == "policy_denials" {
		finding.Audit = event.Audit
	}
	if rule.ID == "kubernetes_rbac" {
		finding.Kubernetes = event.Kubernetes
	}
	if rule.ID == "kubernetes_exec" {
		finding.Exec = event.Exec
	}
	if event.Runtime != nil && runtimeRule(event.Runtime.Signal) == rule.ID {
		finding.Runtime = event.Runtime
	}
	if exposureRule(rule.ID) {
		finding.Exposure = event.Exposure
	}
	if rule.ID == "port_scan" {
		finding.Network = event.Network
	}
	refreshPriority(&finding)
	return finding
}

func (s *Store) evaluateEvent(project, run string, event SecurityEvent) []Finding {
	var findings []Finding
	for _, rule := range detectionRules {
		if rule.Window == 0 && slices.Contains(event.Facts, rule.ID) {
			identity := ""
			switch rule.ID {
			case "kubernetes_runtime_namespace_entry", "kubernetes_runtime_token_read", "kubernetes_runtime_defense_evasion":
				identity = event.RuntimeKey
			case "public_port_exposure", "missing_tls_exposure":
				identity = event.ExposurePortKey
			case "secret":
				identity = event.SecretKey
			case "iam_privilege_escalation", "kubernetes_rbac", "kubernetes_exec":
				identity = event.EvidenceKey
			}
			findings = append(findings, s.findingForRule(project, run, event, rule, identity))
		}
	}
	return findings
}

type PriorityComponent struct {
	Code   string `json:"code"`
	Points int    `json:"points"`
}

type Priority struct {
	Version    string              `json:"version"`
	Rated      bool                `json:"rated"`
	Components []PriorityComponent `json:"components,omitempty"`
}

// Priority is an explainable ordering policy, not CVSS or an exploitation
// probability. Severity, confidence, and current verification remain separate.
// This also annotates legacy records lazily without a database-wide rewrite.
func refreshPriority(finding *Finding) {
	base, basis := 0, "rule_base"
	if rule, known := detectionRule(finding.Rule); known {
		finding.Category = rule.Category
		if finding.RuleVersion == 0 {
			finding.RuleVersion = rule.Version
		}
		base = rule.Base
	} else if finding.Rule == "deployment_vulnerability" {
		finding.Category, finding.RuleVersion = "vulnerability", 1
		base, basis = map[string]int{"CRITICAL": 95, "HIGH": 80, "MEDIUM": 50, "LOW": 20}[finding.Severity], "source_severity"
	} else {
		basis = "legacy_base"
		if finding.Priority != nil && len(finding.Priority.Components) > 0 {
			base = finding.Priority.Components[0].Points
		} else {
			base = finding.Score
		}
	}
	priority := &Priority{Version: priorityVersion, Rated: base > 0}
	finding.Score = 0
	if priority.Rated {
		priority.Components = append(priority.Components, PriorityComponent{Code: basis, Points: base})
		if finding.Rule == "iam_privilege_escalation" && finding.Audit != nil && finding.Audit.SelfGrant {
			priority.Components = append(priority.Components, PriorityComponent{Code: "self_grant", Points: 10})
		}
		if finding.Verification != nil {
			switch finding.Verification.Status {
			case "confirmed":
				priority.Components = append(priority.Components, PriorityComponent{Code: "confirmed", Points: 10})
			case "not_present":
				priority.Components = append(priority.Components, PriorityComponent{Code: "not_present", Points: -50})
			}
		}
		for _, component := range priority.Components {
			finding.Score += component.Points
		}
		bounded := min(100, max(0, finding.Score))
		if bounded != finding.Score {
			priority.Components = append(priority.Components, PriorityComponent{Code: "bounds", Points: bounded - finding.Score})
		}
		finding.Score = bounded
	}
	finding.Priority = priority
}

type ThresholdEvidence struct {
	Metric  string    `json:"metric,omitempty"`
	Count   int       `json:"count"`
	Limit   int       `json:"limit"`
	Seconds int       `json:"seconds"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
}
