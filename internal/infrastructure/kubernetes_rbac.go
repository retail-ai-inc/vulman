package infrastructure

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Provider-neutral, closed evidence. Object names, identities, RBAC documents,
// namespaces and cluster names are discarded after keyed identities are made.
type KubernetesRBACEvidence struct {
	Operation       string   `json:"operation"`
	Kind            string   `json:"kind"`
	Scope           string   `json:"scope"`
	Classes         []string `json:"classes"`
	SelfBinding     bool     `json:"self_binding,omitempty"`
	NamesRestricted bool     `json:"names_restricted,omitempty"`
}

var kubernetesRiskClasses = []string{"cluster_admin_binding", "wildcard_permissions", "rbac_escalation", "impersonation", "secret_access", "workload_control", "rbac_write"}

func (e KubernetesRBACEvidence) valid() bool {
	if !slices.Contains([]string{"create", "update", "patch"}, e.Operation) || !slices.Contains([]string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}, e.Kind) || len(e.Classes) == 0 || len(e.Classes) > len(kubernetesRiskClasses) {
		return false
	}
	if e.Scope != "namespace" && e.Scope != "cluster" || strings.HasPrefix(e.Kind, "Cluster") != (e.Scope == "cluster") {
		return false
	}
	for n, class := range e.Classes {
		if !slices.Contains(kubernetesRiskClasses, class) || slices.Index(e.Classes, class) != n {
			return false
		}
	}
	return true
}

type kubernetesPolicyRule struct {
	Groups    []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
	Names     []string `json:"resourceNames"`
}

// Shared classification is independent of Cloud Logging field names. It treats
// a returned risky object as observed configuration, not a before/after delta.
func classifyKubernetesRules(rules []kubernetesPolicyRule) ([]string, bool, bool) {
	if len(rules) > 256 {
		return nil, false, false
	}
	classes := []string{}
	restricted := false
	add := func(class string) {
		if !slices.Contains(classes, class) {
			classes = append(classes, class)
		}
	}
	for _, rule := range rules {
		for _, values := range [][]string{rule.Groups, rule.Resources, rule.Verbs, rule.Names} {
			if len(values) > 128 {
				return nil, false, false
			}
			for _, v := range values {
				if len(v) > 256 {
					return nil, false, false
				}
			}
		}
		if len(rule.Verbs) == 0 || len(rule.Resources) == 0 {
			continue
		}
		restricted = restricted || len(rule.Names) > 0
		has := func(values []string, v string) bool {
			return slices.Contains(values, v) || slices.Contains(values, "*")
		}
		write := has(rule.Verbs, "create") || has(rule.Verbs, "update") || has(rule.Verbs, "patch") || has(rule.Verbs, "delete")
		if slices.Contains(rule.Verbs, "*") || slices.Contains(rule.Resources, "*") || slices.Contains(rule.Groups, "*") {
			add("wildcard_permissions")
		}
		if has(rule.Groups, "rbac.authorization.k8s.io") {
			if (has(rule.Resources, "roles") || has(rule.Resources, "clusterroles")) && (has(rule.Verbs, "escalate") || has(rule.Verbs, "bind")) {
				add("rbac_escalation")
			}
			if write && (has(rule.Resources, "roles") || has(rule.Resources, "clusterroles") || has(rule.Resources, "rolebindings") || has(rule.Resources, "clusterrolebindings")) {
				add("rbac_write")
			}
		}
		if has(rule.Verbs, "impersonate") && (has(rule.Groups, "") && (has(rule.Resources, "users") || has(rule.Resources, "groups") || has(rule.Resources, "serviceaccounts")) || has(rule.Groups, "authentication.k8s.io") && (has(rule.Resources, "uids") || slices.ContainsFunc(rule.Resources, func(v string) bool { return v == "*" || strings.HasPrefix(v, "userextras/") }))) {
			add("impersonation")
		}
		if has(rule.Groups, "") && has(rule.Resources, "secrets") && (has(rule.Verbs, "get") || has(rule.Verbs, "list") || has(rule.Verbs, "watch")) {
			add("secret_access")
		}
		if write && ((has(rule.Groups, "") && (has(rule.Resources, "pods") || has(rule.Resources, "pods/exec"))) || (has(rule.Groups, "apps") && (has(rule.Resources, "deployments") || has(rule.Resources, "daemonsets")))) {
			add("workload_control")
		}
	}
	slices.Sort(classes)
	return classes, restricted, true
}

func (s *Store) normalizeGCPKubernetesRBAC(project string, raw Event, event *SecurityEvent) {
	if auditLogKind(raw.LogName) != "activity" {
		return
	}
	var audit struct {
		Type     string             `json:"@type"`
		Service  string             `json:"serviceName"`
		Method   string             `json:"methodName"`
		Status   struct{ Code int } `json:"status"`
		Response json.RawMessage    `json:"response"`
		Request  struct {
			DryRun json.RawMessage `json:"dryRun"`
		} `json:"request"`
		Metadata struct {
			Attributes struct {
				Query string `json:"query"`
			} `json:"requestAttributes"`
		} `json:"requestMetadata"`
		Auth struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
	}
	if json.Unmarshal(raw.Audit, &audit) != nil || audit.Service != "k8s.io" {
		return
	}
	if len(audit.Method) > 256 {
		return
	}
	parts := strings.Split(audit.Method, ".")
	if len(parts) != 7 || strings.Join(parts[:4], ".") != "io.k8s.authorization.rbac" || !slices.Contains([]string{"v1", "v1beta1"}, parts[4]) || !slices.Contains([]string{"create", "update", "patch"}, parts[6]) {
		return
	}
	kind := map[string]string{"roles": "Role", "clusterroles": "ClusterRole", "rolebindings": "RoleBinding", "clusterrolebindings": "ClusterRoleBinding"}[parts[5]]
	if kind == "" {
		return
	}
	event.RBACSkipped = true
	if audit.Type != "" && audit.Type != "type.googleapis.com/google.cloud.audit.AuditLog" || audit.Status.Code != 0 {
		return
	}
	dry := strings.TrimSpace(string(audit.Request.DryRun))
	if dry != "" && dry != "null" && dry != "false" && dry != "[]" && dry != `""` {
		return
	}
	if len(audit.Metadata.Attributes.Query) > 8192 {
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
	for _, k := range []string{"project_id", "location", "cluster_name"} {
		if !unredactedIdentity(resource.Labels[k]) || len(resource.Labels[k]) > 256 {
			return
		}
	}
	var object struct {
		Kind    string `json:"kind"`
		Version string `json:"apiVersion"`
		Meta    struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			UID       string `json:"uid"`
		} `json:"metadata"`
		Rules []kubernetesPolicyRule `json:"rules"`
		Role  struct {
			Group string `json:"apiGroup"`
			Kind  string `json:"kind"`
			Name  string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			Group     string `json:"apiGroup"`
		} `json:"subjects"`
	}
	if json.Unmarshal(audit.Response, &object) != nil || object.Kind != kind || object.Version != "rbac.authorization.k8s.io/"+parts[4] || !unredactedIdentity(object.Meta.Name) || !unredactedIdentity(object.Meta.UID) {
		return
	}
	scope := "namespace"
	if strings.HasPrefix(kind, "Cluster") {
		scope = "cluster"
		if object.Meta.Namespace != "" {
			return
		}
	} else if !unredactedIdentity(object.Meta.Namespace) {
		return
	}
	evidence := KubernetesRBACEvidence{Kind: kind, Scope: scope, Operation: parts[6]}
	if strings.HasSuffix(kind, "Binding") {
		if object.Subjects == nil {
			return
		}
		if object.Role.Group != "rbac.authorization.k8s.io" || !slices.Contains([]string{"Role", "ClusterRole"}, object.Role.Kind) || !unredactedIdentity(object.Role.Name) || len(object.Subjects) > 256 || kind == "ClusterRoleBinding" && object.Role.Kind != "ClusterRole" {
			return
		}
		actor := audit.Auth.Email
		if actor == "" {
			actor = audit.Auth.Subject
		}
		for _, subject := range object.Subjects {
			if !unredactedIdentity(subject.Name) || !slices.Contains([]string{"User", "Group", "ServiceAccount"}, subject.Kind) {
				return
			}
			principal := subject.Name
			if subject.Kind == "ServiceAccount" {
				if subject.Group != "" || !unredactedIdentity(subject.Namespace) {
					return
				}
				principal = "system:serviceaccount:" + subject.Namespace + ":" + subject.Name
			} else if subject.Group != "rbac.authorization.k8s.io" {
				return
			}
			evidence.SelfBinding = evidence.SelfBinding || subject.Kind != "Group" && actor != "" && principal == actor
		}
		if len(object.Subjects) > 0 {
			// Referenced custom roles need a separate authoritative definition;
			// never guess their permissions from the role's display name.
			if object.Role.Kind != "ClusterRole" || object.Role.Name != "cluster-admin" {
				return
			}
			evidence.Classes = []string{"cluster_admin_binding"}
		}
	} else {
		if object.Rules == nil {
			return
		}
		classes, restricted, ok := classifyKubernetesRules(object.Rules)
		if !ok {
			return
		}
		evidence.Classes, evidence.NamesRestricted = classes, restricted
	}
	event.RBACChecked, event.RBACSkipped = true, false
	if len(evidence.Classes) == 0 {
		return
	}
	event.Kubernetes = &evidence
	event.ResourceKey = s.fingerprint("kubernetes-object", project, resource.Labels["project_id"], resource.Labels["location"], resource.Labels["cluster_name"], kind, object.Meta.Namespace, object.Meta.Name, object.Meta.UID)
	event.EvidenceKey = s.fingerprint("kubernetes-rbac-evidence", project, event.ResourceKey, evidence.Operation, strings.Join(evidence.Classes, ","))
	event.Facts = append(event.Facts, "kubernetes_rbac")
}
