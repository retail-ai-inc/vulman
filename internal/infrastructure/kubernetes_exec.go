package infrastructure

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Closed, provider-neutral evidence. An authorized request does not establish
// command completion or malicious intent. Commands, stream data and identifiers
// never enter this evidence or the encrypted checkpoint.
type KubernetesExecEvidence struct {
	Operation string `json:"operation"`
	Outcome   string `json:"outcome"`
}

func (e KubernetesExecEvidence) valid() bool {
	return slices.Contains([]string{"create", "get"}, e.Operation) && slices.Contains([]string{"authorized_request", "denied_request", "failed_request", "unknown"}, e.Outcome)
}

// Adapters supply structured API facts, not text signatures or command lines.
type kubernetesExecRequest struct {
	Resource, Subresource, Operation string
	Decision                         string
	Failed                           bool
}

func classifyKubernetesExec(request kubernetesExecRequest) (KubernetesExecEvidence, bool) {
	if request.Resource != "pods" || request.Subresource != "exec" || !slices.Contains([]string{"create", "get"}, request.Operation) || !slices.Contains([]string{"allow", "deny", "unknown"}, request.Decision) {
		return KubernetesExecEvidence{}, false
	}

	evidence := KubernetesExecEvidence{Operation: request.Operation, Outcome: "unknown"}
	if request.Decision == "deny" {
		evidence.Outcome = "denied_request"
	} else if request.Failed {
		evidence.Outcome = "failed_request"
	} else if request.Decision == "allow" {
		evidence.Outcome = "authorized_request"
	}
	return evidence, true
}

// GKE's documented exec method family is an Admin Activity audit event:
// https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging
// Both GET and POST connect requests are Kubernetes exec API operations:
// https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/
func (s *Store) normalizeGCPKubernetesExec(project string, raw Event, event *SecurityEvent) {
	if !slices.Contains([]string{"activity", "data_access"}, auditLogKind(raw.LogName)) {
		return
	}
	var audit struct {
		Type          string             `json:"@type"`
		Service       string             `json:"serviceName"`
		Method        string             `json:"methodName"`
		Resource      string             `json:"resourceName"`
		Status        struct{ Code int } `json:"status"`
		Authorization []struct {
			Permission string `json:"permission"`
			Resource   string `json:"resource"`
			Granted    *bool  `json:"granted"`
		} `json:"authorizationInfo"`
		Metadata struct {
			Attributes struct{ Query string } `json:"requestAttributes"`
		} `json:"requestMetadata"`
		Request struct {
			DryRun json.RawMessage `json:"dryRun"`
		} `json:"request"`
		Auth struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
	}
	if json.Unmarshal(raw.Audit, &audit) != nil || audit.Service != "k8s.io" {
		return
	}
	if !strings.HasPrefix(audit.Method, "io.k8s.core.v1.pods.exec.") {
		return
	}
	event.ExecSkipped = true
	operation := strings.TrimPrefix(audit.Method, "io.k8s.core.v1.pods.exec.")
	if !slices.Contains([]string{"create", "get"}, operation) {
		return
	}
	_, dryRunLabel := raw.Labels["command.gke.io/dryRun"]
	if audit.Type != "" && audit.Type != "type.googleapis.com/google.cloud.audit.AuditLog" || len(audit.Authorization) > 256 || len(audit.Resource) > 2048 || len(audit.Metadata.Attributes.Query) > 8192 || dryRunLabel {
		return
	}
	dry := strings.TrimSpace(string(audit.Request.DryRun))
	if dry != "" && dry != "null" && dry != "false" && dry != "[]" && dry != `""` {
		return
	}
	query, err := url.ParseQuery(audit.Metadata.Attributes.Query)
	if err != nil || query.Get("dryRun") != "" {
		return
	}
	var resource struct {
		Type   string            `json:"type"`
		Labels map[string]string `json:"labels"`
	}
	if json.Unmarshal(raw.Resource, &resource) != nil || resource.Type != "k8s_cluster" {
		return
	}
	for _, key := range []string{"project_id", "location", "cluster_name"} {
		if !unredactedIdentity(resource.Labels[key]) || len(resource.Labels[key]) > 256 {
			return
		}
	}
	// Accept only scoped Kubernetes resource paths. Never parse an exec command
	// from labels, URI parameters or response bodies to infer an attack.
	path := strings.TrimPrefix(audit.Resource, "/")
	if strings.HasPrefix(path, "api/v1/") {
		path = strings.TrimPrefix(path, "api/v1/")
	} else if strings.HasPrefix(path, "core/v1/") {
		path = strings.TrimPrefix(path, "core/v1/")
	}
	parts := strings.Split(path, "/")
	if len(parts) != 5 || parts[0] != "namespaces" || parts[2] != "pods" || parts[4] != "exec" || strings.Contains(parts[1], ".") || !kubernetesExecName(parts[1], 63) || !kubernetesExecName(parts[3], 253) {
		return
	}
	decision := "unknown"
	for _, auth := range audit.Authorization {
		if auth.Permission == audit.Method && (auth.Resource == "" || auth.Resource == audit.Resource) && auth.Granted != nil {
			if !*auth.Granted {
				decision = "deny"
				break
			}
			decision = "allow"
		}
	}
	if audit.Status.Code == 7 || audit.Status.Code == 16 {
		decision = "deny"
	}
	evidence, ok := classifyKubernetesExec(kubernetesExecRequest{Resource: "pods", Subresource: "exec", Operation: operation, Decision: decision, Failed: audit.Status.Code != 0})
	if !ok {
		return
	}
	event.ExecChecked, event.ExecSkipped, event.Exec = true, false, &evidence
	event.ResourceKey = s.fingerprint("kubernetes-pod-exec", project, resource.Labels["project_id"], resource.Labels["location"], resource.Labels["cluster_name"], parts[1], parts[3])
	actor := audit.Auth.Email
	if actor == "" {
		actor = audit.Auth.Subject
	}
	event.ActorKey = ""
	if unredactedIdentity(actor) {
		event.ActorKey = s.fingerprint("kubernetes-exec-actor", project, actor)
	}
	event.EvidenceKey = s.fingerprint("kubernetes-exec-evidence", project, event.ResourceKey, event.ActorKey, evidence.Operation, evidence.Outcome)
	event.Facts = append(event.Facts, "kubernetes_exec")
}

func kubernetesExecName(value string, limit int) bool {
	if len(value) == 0 || len(value) > limit || value[0] == '-' || value[len(value)-1] == '-' || value[0] == '.' || value[len(value)-1] == '.' {
		return false
	}
	for _, c := range value {
		if c != '-' && c != '.' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}
