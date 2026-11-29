// Package infrastructure analyzes bounded cloud log windows without retaining
// log payloads. Connectors own cloud access; rules and persistence are shared.
package infrastructure

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"vulman/internal/apperror"
	"vulman/internal/cvss"
	"vulman/internal/projectcontext"
)

const RulesVersion = "infra-16"

type Project struct {
	ID                string                     `json:"id"`
	Name              string                     `json:"name"`
	Description       string                     `json:"description"`
	Environment       string                     `json:"environment"`
	Criticality       string                     `json:"criticality,omitempty"`
	Provider          string                     `json:"provider"`
	CloudProject      string                     `json:"cloud_project"`
	LookbackDays      int                        `json:"lookback_days"`
	Sources           []string                   `json:"sources"`
	MaxEvents         int                        `json:"max_events"`
	MaxMiB            int                        `json:"max_mib"`
	MaxMinutes        int                        `json:"max_minutes"`
	MaxVerifications  int                        `json:"max_verifications"`
	Traffic           *TrafficSettings           `json:"traffic_rules,omitempty"`
	Exposure          *ExposureSettings          `json:"exposure_rules,omitempty"`
	KubernetesRuntime *KubernetesRuntimeSettings `json:"kubernetes_runtime,omitempty"`
	KubernetesExec    *bool                      `json:"kubernetes_exec,omitempty"`
	KubernetesRBAC    *bool                      `json:"kubernetes_rbac,omitempty"`
	WindowRules       *WindowRulesSettings       `json:"window_rules,omitempty"`
	Revision          int                        `json:"revision"`
	NeedsAssessment   bool                       `json:"needs_assessment"`
	CreatedAt         time.Time                  `json:"created_at"`
	UpdatedAt         time.Time                  `json:"updated_at"`
}

type Finding struct {
	CVSS         []cvss.Assessment          `json:"cvss,omitempty"`
	ID           string                     `json:"id"`
	Rule         string                     `json:"rule"`
	Severity     string                     `json:"severity"`
	Score        int                        `json:"score"`
	Category     string                     `json:"category,omitempty"`
	RuleVersion  int                        `json:"rule_version,omitempty"`
	Priority     *Priority                  `json:"priority,omitempty"`
	Threshold    *ThresholdEvidence         `json:"threshold,omitempty"`
	Traffic      *TrafficEvidence           `json:"traffic_evidence,omitempty"`
	Exposure     *ExposureEvidence          `json:"exposure_evidence,omitempty"`
	Runtime      *KubernetesRuntimeEvidence `json:"runtime_evidence,omitempty"`
	Exec         *KubernetesExecEvidence    `json:"exec_evidence,omitempty"`
	Kubernetes   *KubernetesRBACEvidence    `json:"kubernetes_evidence,omitempty"`
	Audit        *AuditEvidence             `json:"audit_evidence,omitempty"`
	Network      *NetworkEvidence           `json:"network_evidence,omitempty"`
	Confidence   string                     `json:"confidence"`
	Resource     string                     `json:"resource"`
	FirstSeen    time.Time                  `json:"first_seen"`
	LastSeen     time.Time                  `json:"last_seen"`
	Occurrences  int                        `json:"occurrences"`
	ObservedRun  string                     `json:"observed_run"`
	Verification *Verification              `json:"verification,omitempty"`
	Artifact     *ArtifactFinding           `json:"artifact,omitempty"`
	mapIdentity  string
	target       *verificationTarget
}

// Verification records only a scoped conclusion, never the policy or firewall
// response. A failed latest attempt does not erase the last successful check.
type Verification struct {
	Status            string    `json:"status"`
	Reason            string    `json:"reason,omitempty"`
	CheckedAt         time.Time `json:"checked_at"`
	Scope             string    `json:"scope,omitempty"`
	LastSuccessStatus string    `json:"last_success_status,omitempty"`
	LastSuccessAt     time.Time `json:"last_success_at"`
}

// Only canonical identifiers needed to repeat a read are encrypted at rest.
// They are excluded from Finding and all desktop snapshots.
type verificationTarget struct {
	Kind       string `json:"kind"`
	Project    string `json:"project,omitempty"`
	Name       string `json:"name,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
}

type findingRecord struct {
	MapIdentity string `json:"map_identity,omitempty"`
	Finding
	Target *verificationTarget `json:"verification_target,omitempty"`
}

type Run struct {
	LogPageSize               int                        `json:"log_page_size,omitempty"`
	ID                        string                     `json:"id"`
	Status                    string                     `json:"status"`
	From                      time.Time                  `json:"from"`
	To                        time.Time                  `json:"to"`
	StartedAt                 time.Time                  `json:"started_at"`
	FinishedAt                time.Time                  `json:"finished_at"`
	Processed                 int                        `json:"processed"`
	ThresholdEvaluated        int                        `json:"threshold_evaluated"`
	ThresholdSkipped          int                        `json:"threshold_skipped"`
	IAMChangesEvaluated       int                        `json:"iam_changes_evaluated"`
	IAMChangesSkipped         int                        `json:"iam_changes_skipped"`
	NetworkRequests           int                        `json:"network_requests"`
	NetworkReplies            int                        `json:"network_replies"`
	NetworkUnresolved         int                        `json:"network_unresolved"`
	NetworkConflicting        int                        `json:"network_conflicting"`
	NetworkUnknown            int                        `json:"network_unknown"`
	NetworkPending            int                        `json:"network_pending"`
	NetworkGroupingSkipped    int                        `json:"network_grouping_skipped"`
	NetworkParsed             int                        `json:"network_parsed"`
	NetworkDirectionRecovered int                        `json:"network_direction_recovered"`
	NetworkSkipped            int                        `json:"network_skipped"`
	NetworkRequested          bool                       `json:"network_requested"`
	Traffic                   *TrafficSettings           `json:"traffic_rules,omitempty"`
	TrafficChecked            int                        `json:"traffic_checked"`
	TrafficSkipped            int                        `json:"traffic_skipped"`
	BeaconUnassessed          int                        `json:"beacon_unassessed"`
	BeaconDelayed             int                        `json:"beacon_delayed"`
	BeaconEvaluated           int                        `json:"beacon_evaluated"`
	BeaconComparisons         int                        `json:"beacon_comparisons"`
	BeaconPeak                int                        `json:"beacon_peak"`
	BeaconPending             int                        `json:"beacon_pending"`
	BeaconExcluded            int                        `json:"beacon_excluded"`
	VolumeUnassessed          int                        `json:"volume_unassessed"`
	TrafficWarmup             int                        `json:"traffic_warmup"`
	TrafficLate               int                        `json:"traffic_late"`
	TrafficLimited            int                        `json:"traffic_limited"`
	TrafficVolumeWindows      int                        `json:"traffic_volume_windows"`
	TrafficVolumeComparisons  int                        `json:"traffic_volume_comparisons"`
	TrafficDelayed            int                        `json:"traffic_delayed"`
	TrafficBounded            int                        `json:"traffic_bounded"`
	TrafficConnectionOnly     int                        `json:"traffic_connection_only"`
	Exposure                  *ExposureSettings          `json:"exposure_rules,omitempty"`
	ExposureChecked           int                        `json:"exposure_checked"`
	ExposureSkipped           int                        `json:"exposure_skipped"`
	TLSUnassessed             int                        `json:"tls_unassessed"`
	KubernetesRuntime         *KubernetesRuntimeSettings `json:"kubernetes_runtime,omitempty"`
	RuntimeChecked            int                        `json:"runtime_checked"`
	RuntimeSkipped            int                        `json:"runtime_skipped"`
	KubernetesExec            *bool                      `json:"kubernetes_exec,omitempty"`
	ExecChecked               int                        `json:"exec_checked"`
	ExecSkipped               int                        `json:"exec_skipped"`
	KubernetesRBAC            *bool                      `json:"kubernetes_rbac,omitempty"`
	RBACChecked               int                        `json:"rbac_checked"`
	RBACSkipped               int                        `json:"rbac_skipped"`
	TCPPrefetch               *TCPPrefetchProgress       `json:"tcp_prefetch,omitempty"`
	Bytes                     int64                      `json:"bytes"`
	Pages                     int                        `json:"pages"`
	Findings                  int                        `json:"findings"`
	Reason                    string                     `json:"reason,omitempty"`
	Failure                   *apperror.Message          `json:"failure,omitempty"`
	Rules                     string                     `json:"rules"`
	WindowRules               *WindowRulesSettings       `json:"window_rules,omitempty"`
	Revision                  int                        `json:"revision"`
	Phase                     string                     `json:"phase,omitempty"`
	VerificationOnly          bool                       `json:"verification_only,omitempty"`
	VerificationProcessed     int                        `json:"verification_processed"`
	VerificationTotal         int                        `json:"verification_total"`
	VerificationConfirmed     int                        `json:"verification_confirmed"`
	VerificationNotPresent    int                        `json:"verification_not_present"`
	VerificationUnknown       int                        `json:"verification_unknown"`
	ImagesTotal               int                        `json:"images_total"`
	ImagesProcessed           int                        `json:"images_processed"`
	ImagesUnknown             int                        `json:"images_unknown"`
	ArtifactRequests          int                        `json:"artifact_requests"`
}

// Checkpoint is encrypted and never returned through the desktop bridge.
type checkpoint struct {
	Run
	PageToken            string        `json:"page_token,omitempty"`
	TokenAt              time.Time     `json:"token_at"`
	VerificationAfter    string        `json:"verification_after,omitempty"`
	LogStatus            string        `json:"log_status,omitempty"`
	LogReason            string        `json:"log_reason,omitempty"`
	VerificationPrepared bool          `json:"verification_prepared,omitempty"`
	ArtifactsPrepared    bool          `json:"artifacts_prepared,omitempty"`
	ArtifactAfter        string        `json:"artifact_after,omitempty"`
	WindowWatermark      time.Time     `json:"window_watermark"`
	WindowEpoch          int64         `json:"window_epoch"`
	TCPPrefetchToken     string        `json:"tcp_prefetch_token,omitempty"`
	TCPPrefetchTokenAt   time.Time     `json:"tcp_prefetch_token_at"`
	TCPPrefetchElapsed   time.Duration `json:"tcp_prefetch_elapsed"`
	NetworkPendingAt     time.Time     `json:"network_pending_at"`
	NetworkGroupLimited  bool          `json:"network_group_limited,omitempty"`
}

type Summary struct {
	NetworkMap *NetworkMapSummary `json:"network_map,omitempty"`
	Project
	NetworkLogging          *NetworkLoggingReport   `json:"network_logging,omitempty"`
	TCPScan                 *TCPScanSummary         `json:"tcp_scan,omitempty"`
	PublicInventory         *PublicInventorySummary `json:"public_inventory,omitempty"`
	Run                     *Run                    `json:"run,omitempty"`
	SeverityCounts          map[string]int          `json:"severity_counts"`
	FindingCount            int                     `json:"finding_count"`
	VerificationCounts      map[string]int          `json:"verification_counts,omitempty"`
	ConfirmedSeverityCounts map[string]int          `json:"confirmed_severity_counts,omitempty"`
}

type Snapshot struct {
	Catalog  *RuleCatalog      `json:"rule_catalog,omitempty"`
	Version  string            `json:"version"`
	Projects []Summary         `json:"projects,omitempty"`
	Findings []Finding         `json:"findings,omitempty"`
	Project  string            `json:"project,omitempty"`
	Images   []DeploymentImage `json:"images,omitempty"`
}

// An omitted slice means unchanged during polling; a present empty slice means
// clear the displayed records. omitempty alone would conflate these cases.
func (s Snapshot) MarshalJSON() ([]byte, error) {
	var projects *[]Summary
	var findings *[]Finding
	var images *[]DeploymentImage
	if s.Projects != nil {
		projects = &s.Projects
	}
	if s.Findings != nil {
		findings = &s.Findings
	}
	if s.Images != nil {
		images = &s.Images
	}
	return json.Marshal(struct {
		Catalog  *RuleCatalog       `json:"rule_catalog,omitempty"`
		Version  string             `json:"version"`
		Projects *[]Summary         `json:"projects,omitempty"`
		Findings *[]Finding         `json:"findings,omitempty"`
		Project  string             `json:"project,omitempty"`
		Images   *[]DeploymentImage `json:"images,omitempty"`
	}{s.Catalog, s.Version, projects, findings, s.Project, images})
}

var cloudProjectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

func Validate(p *Project) error {
	traffic := effectiveTraffic(p.Traffic)
	if err := validateTraffic(traffic); err != nil {
		return err
	}
	p.Traffic = &traffic
	settings := effectiveWindowRules(p.WindowRules)
	if err := validateWindowRules(settings); err != nil {
		return err
	}
	p.WindowRules = &settings
	p.Name = strings.TrimSpace(p.Name)
	p.Description = strings.TrimSpace(p.Description)
	criticality, environment, err := projectcontext.Normalize(p.Criticality, p.Environment)
	if err != nil {
		return err
	}
	p.Criticality, p.Environment = criticality, environment
	p.CloudProject = strings.TrimSpace(p.CloudProject)
	if p.MaxVerifications == 0 {
		p.MaxVerifications = 200
	}
	if p.Name == "" || len(p.Name) > 120 || len(p.Description) > 4000 || len(p.Environment) > 60 {
		return apperror.New("infra_project_invalid", "Enter a project name and keep the project fields within their limits.")
	}

	if p.Provider != "gcp" || !cloudProjectPattern.MatchString(p.CloudProject) {
		return apperror.New("infra_gcp_project_invalid", "Enter a valid GCP project ID, not its display name or project number.")
	}

	if !slices.Contains([]int{1, 3, 7, 30}, p.LookbackDays) {
		return apperror.New("infra_limits_invalid", "Choose a supported lookback period and valid processing limits.")
	}

	if p.MaxEvents < 100 || p.MaxEvents > 100000 || p.MaxMiB < 1 || p.MaxMiB > 1024 || p.MaxMinutes < 1 || p.MaxMinutes > 120 || p.MaxVerifications < 1 || p.MaxVerifications > 1000 {
		return apperror.New("infra_limits_invalid", "Choose a supported lookback period and valid processing limits.")
	}

	slices.Sort(p.Sources)
	p.Sources = slices.Compact(p.Sources)
	if len(p.Sources) == 0 || len(p.Sources) > 4 {
		return apperror.New("infra_sources_invalid", "Select at least one supported log source.")
	}

	for _, source := range p.Sources {
		if !slices.Contains([]string{"audit", "application", "vpc_flow", "firewall"}, source) {
			return apperror.New("infra_sources_invalid", "Select at least one supported log source.")
		}
	}

	return nil
}

func publicError(code string) error {
	switch code {
	case "not_found":
		return apperror.New("infra_not_found", "Infrastructure project not found.")
	case "busy":
		return apperror.New("infra_busy", "Pause active assessments or stop network map updates, public IP discovery, and TCP scans before changing this project.")
	case "conflict":
		return apperror.New("infra_conflict", "This project changed. Reload before saving or start a new assessment.")
	case "credentials":
		return apperror.New("infra_credentials", "GCP credentials are unavailable or unsupported. Select Service account JSON or OAUTH client secret JSON in this project’s Cloud connection.")
	case "access":
		return apperror.New("infra_access", "GCP rejected access. Check the signed-in identity, Cloud Logging API, and Logs Viewer permissions. Data Access logs can require Private Logs Viewer.")
	case "rate":
		return apperror.New("infra_rate_limit", "GCP rate-limited log reads. Wait and resume the assessment.")
	case "response":
		return apperror.New("infra_response", "GCP returned an invalid or oversized log page. Narrow the selected scope and retry.")
	case "interrupted":
		return apperror.New("infra_interrupted", "The assessment was interrupted. Its committed checkpoint is available for resuming.")
	default:
		return apperror.New("infra_unavailable", "Infrastructure analysis is unavailable. Retry the operation.")
	}
}
