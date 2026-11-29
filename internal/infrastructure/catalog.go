package infrastructure

// RuleCatalogVersion versions documentation and classification independently of
// detection semantics. The catalog is public build metadata, never workspace data.
const RuleCatalogVersion = "catalog-1"

type RuleCatalog struct {
	Version string        `json:"version"`
	Rules   []CatalogRule `json:"rules"`
}

// Message keys keep all user-facing guidance in the separate locale files.
// Versions describe the evidence used by the recorded finding, not a promise
// that a historical detector enforced today's stronger evidence requirements.
type CatalogRule struct {
	ID             string   `json:"id"`
	Version        int      `json:"version"`
	Current        bool     `json:"current"`
	Category       string   `json:"category"`
	Severity       string   `json:"severity"`
	EvidenceKey    string   `json:"evidence_key"`
	RationaleKey   string   `json:"rationale_key"`
	RemediationKey string   `json:"remediation_key"`
	Tests          []string `json:"tests"`
}

// RuleCatalogMetadata returns independent values: a caller cannot mutate the
// detector registry. No database, credentials, network, or raw logs are accessed.
func RuleCatalogMetadata() RuleCatalog {
	catalog := RuleCatalog{Version: RuleCatalogVersion}
	for _, definition := range detectionRules {
		versions := 1
		switch definition.ID {
		case "port_scan", "egress_volume_anomaly":
			versions = 3
		case "potential_c2_beaconing":
			versions = 2
		}
		for version := versions; version >= 1; version-- {
			rule := CatalogRule{
				ID: definition.ID, Version: version, Current: version == versions,
				Category: definition.Category, Severity: definition.Severity,
				EvidenceKey:    "infraRuleEvidence_" + definition.ID,
				RationaleKey:   "infraRuleRationale_" + definition.ID,
				RemediationKey: "infraRuleRemediation_" + definition.ID,
				Tests:          []string{catalogTest(definition.ID)},
			}
			if version < versions {
				switch definition.ID {
				case "port_scan":
					if version == 1 {
						rule.EvidenceKey = "infraRuleEvidence_port_scan_v1"
					} else {
						rule.EvidenceKey = "infraRuleEvidence_port_scan_v2"
					}
				case "egress_volume_anomaly":
					if version == 1 {
						rule.EvidenceKey = "infraRuleEvidence_egress_volume_anomaly_v1"
					} else {
						rule.EvidenceKey = "infraRuleEvidence_egress_volume_anomaly_v2"
					}
				case "potential_c2_beaconing":
					rule.EvidenceKey = "infraRuleEvidence_potential_c2_beaconing_v1"
				}
			}
			catalog.Rules = append(catalog.Rules, rule)
		}
	}
	catalog.Rules = append(catalog.Rules, CatalogRule{
		ID: "deployment_vulnerability", Version: 1, Current: true,
		Category: "vulnerability", Severity: "SOURCE",
		EvidenceKey:    "infraRuleEvidence_deployment_vulnerability",
		RationaleKey:   "infraRuleRationale_deployment_vulnerability",
		RemediationKey: "infraRuleRemediation_deployment_vulnerability",
		Tests:          []string{"artifacts_test.go#TestArtifactReadsAreGetOnlyAndMatchEveryDigest"},
	})
	return catalog
}

func catalogTest(id string) string {
	switch id {
	case "potential_c2_beaconing":
		return "traffic_beacon_measured_test.go#TestTrafficMeasuredBeaconHandlesDeliveryDelayWithoutFalsePeriodicity"
	case "egress_volume_anomaly":
		return "traffic_delayed_test.go#TestTrafficDelayedMeasurementsBuildBaselineInMeasurementOrder"
	case "public_ip_exposure", "public_port_exposure":
		return "exposure_test.go#TestExposurePublicAddressScopeAndPortableRules"
	case "missing_tls_exposure":
		return "exposure_test.go#TestExposureHTTPScopesAndTLSNotInferredFromPorts"
	case "kubernetes_runtime_namespace_entry", "kubernetes_runtime_token_read", "kubernetes_runtime_defense_evasion":
		return "kubernetes_runtime_test.go#TestKubernetesRuntimePortableSignalsAndLimits"
	case "kubernetes_exec":
		return "kubernetes_exec_test.go#TestKubernetesExecPortableClassificationAndClosedEvidence"
	case "kubernetes_rbac":
		return "kubernetes_rbac_test.go#TestKubernetesRBACUsesAuthoritativeObjectsAndClosedEvidence"
	case "iam_privilege_escalation":
		return "audit_threats_test.go#TestIAMThreatsRequireSuccessfulAuthoritativeAddedBindings"
	case "policy_denials":
		return "audit_threats_test.go#TestPolicyDeniedUsesExactCategoryAndExcludesDryRun"
	case "port_scan":
		return "network_test.go#TestPortScanRollbackRecoveryAndDeduplicatedReplay"
	case "authentication_failures", "authorization_denials":
		return "detection_test.go#TestWindowThresholdsGroupFailuresWithoutMixingCodesOrIdentities"
	case "secret":
		return "infrastructure_test.go#TestPaginationEmptyPagesDedupAndNoRawPersistence"
	default:
		return "infrastructure_test.go#TestInitialRulesRequireAuditEvidenceAndDistinguishHTTPS"
	}
}
