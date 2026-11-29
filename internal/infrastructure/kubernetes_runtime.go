package infrastructure

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// These settings are frozen in each encrypted run. No rule needs commands or
// process output in persistent state, nor additional access to the cluster.
type KubernetesRuntimeSettings struct {
	NamespaceEntry bool `json:"namespace_entry"`
	TokenRead      bool `json:"token_read"`
	DefenseEvasion bool `json:"defense_evasion"`
}

func effectiveKubernetesRuntime(settings *KubernetesRuntimeSettings) KubernetesRuntimeSettings {
	if settings == nil {
		return KubernetesRuntimeSettings{true, true, true}
	}
	return *settings
}

func (s KubernetesRuntimeSettings) enabled() bool {
	return s.NamespaceEntry || s.TokenRead || s.DefenseEvasion
}

func (s KubernetesRuntimeSettings) allows(signal string) bool {
	switch signal {
	case "pid1_namespace_entry":
		return s.NamespaceEntry
	case "service_account_token_read":
		return s.TokenRead
	case "selinux_disable", "audit_disable":
		return s.DefenseEvasion
	}
	return false
}

// Closed evidence only: argv, resource paths, actor names and log excerpts are
// discarded. Authorization is not process telemetry or proof of exploitation.
type KubernetesRuntimeEvidence struct {
	Signal    string `json:"signal"`
	Source    string `json:"source"`
	Operation string `json:"operation"`
}

func (e KubernetesRuntimeEvidence) valid() bool {
	return runtimeRule(e.Signal) != "" && slices.Contains([]string{"exec_request", "exec_query", "exec_label_argv"}, e.Source) && slices.Contains([]string{"create", "get"}, e.Operation)
}

func runtimeRule(signal string) string {
	switch signal {
	case "pid1_namespace_entry":
		return "kubernetes_runtime_namespace_entry"
	case "service_account_token_read":
		return "kubernetes_runtime_token_read"
	case "selinux_disable", "audit_disable":
		return "kubernetes_runtime_defense_evasion"
	}
	return ""
}

// Provider-neutral argv classifier. It never executes or expands shell syntax.
// Unknown shell bodies and over-limit inputs are unassessed, not clean results.
func classifyKubernetesRuntime(argv []string) (string, bool) {
	if len(argv) == 0 || len(argv) > 64 {
		return "", false
	}
	total := 0
	for _, arg := range argv {
		total += len(arg)
		if len(arg) > 2048 || strings.ContainsAny(arg, "\x00\r\n") {
			return "", false
		}
	}
	if total > 8192 {
		return "", false
	}
	command := argv[0]
	// Only standard executable locations are recognized. A lookalike name or
	// custom binary is not evidence that the standard utility was executed.
	for _, prefix := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(command, prefix) {
			command = strings.TrimPrefix(command, prefix)
			break
		}
	}
	if command == "" || strings.Contains(command, "/") {
		return "", false
	}
	if slices.Contains([]string{"sh", "bash", "dash", "ash", "zsh", "fish", "busybox", "env", "sudo", "su", "python", "python3", "perl", "ruby", "node"}, command) {
		return "", false
	}
	args := argv[1:]
	switch command {
	case "nsenter":
		target, namespace := false, false
		for n := 0; n < len(args); n++ {
			arg := args[n]
			if arg == "--" || !strings.HasPrefix(arg, "-") {
				break
			}
			switch {
			case arg == "--target" || arg == "-t":
				if n+1 >= len(args) || args[n+1] != "1" {
					return "", false
				}
				target = true
				n++
			case arg == "--target=1" || arg == "-t1":
				target = true
			case slices.Contains([]string{"--mount", "--pid", "--net", "--uts", "--ipc", "-m", "-p", "-n", "-u", "-i"}, arg):
				namespace = true
			default:
				return "", false
			}
		}
		if target && namespace {
			return "pid1_namespace_entry", true
		}
	case "cat", "head", "tail":
		if len(args) == 2 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 1 && (args[0] == "/var/run/secrets/kubernetes.io/serviceaccount/token" || args[0] == "/run/secrets/kubernetes.io/serviceaccount/token") {
			return "service_account_token_read", true
		}
	case "setenforce":
		if len(args) == 1 && (args[0] == "0" || strings.EqualFold(args[0], "Permissive")) {
			return "selinux_disable", true
		}
	case "auditctl":
		if slices.Equal(args, []string{"-e", "0"}) {
			return "audit_disable", true
		}
	}
	return "", true
}

// Kubernetes defines exec command as argv, not shell text:
// https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/
func gcpRuntimeArguments(raw Event) ([]string, string, bool) {
	var audit struct {
		Request struct {
			Command json.RawMessage `json:"command"`
		} `json:"request"`
		Metadata struct {
			Attributes struct{ Query string } `json:"requestAttributes"`
		} `json:"requestMetadata"`
	}
	if json.Unmarshal(raw.Audit, &audit) != nil || len(audit.Request.Command) > 16384 || len(audit.Metadata.Attributes.Query) > 16384 {
		return nil, "", false
	}
	query, err := url.ParseQuery(audit.Metadata.Attributes.Query)
	if err != nil {
		return nil, "", false
	}
	fromQuery, queryPresent := query["command"]
	if len(audit.Request.Command) != 0 {
		var argv []string
		if json.Unmarshal(audit.Request.Command, &argv) != nil || len(argv) == 0 || queryPresent && !slices.Equal(argv, fromQuery) {
			return nil, "", false
		}
		return argv, "exec_request", true
	}
	if queryPresent && len(fromQuery) > 0 {
		return fromQuery, "exec_query", true
	}
	// Accept a label only when it is a bounded JSON argv array. A rendered
	// command line has ambiguous quoting and is never treated as structured argv.
	label := raw.Labels["command.gke.io/command"]
	if len(label) > 0 && len(label) <= 16384 {
		var argv []string
		if json.Unmarshal([]byte(label), &argv) == nil && len(argv) > 0 {
			return argv, "exec_label_argv", true
		}
	}
	return nil, "", false
}

func (s *Store) normalizeGCPKubernetesRuntime(project string, raw Event, event *SecurityEvent, settings KubernetesRuntimeSettings) {
	if !settings.enabled() {
		return
	}
	// Reuse the same strict audit envelope and authorization checks even when
	// the separate generic pod-exec activity rule has been disabled.
	var exec SecurityEvent
	s.normalizeGCPKubernetesExec(project, raw, &exec)
	if !exec.ExecChecked && !exec.ExecSkipped {
		return
	}
	event.RuntimeSkipped = true
	if exec.Exec == nil || exec.Exec.Outcome != "authorized_request" {
		return
	}
	argv, source, ok := gcpRuntimeArguments(raw)
	if !ok {
		return
	}
	signal, assessed := classifyKubernetesRuntime(argv)
	if !assessed {
		return
	}
	event.RuntimeChecked, event.RuntimeSkipped = true, false
	if signal == "" || !settings.allows(signal) {
		return
	}
	event.Runtime = &KubernetesRuntimeEvidence{Signal: signal, Source: source, Operation: exec.Exec.Operation}
	event.ResourceKey, event.ActorKey = exec.ResourceKey, exec.ActorKey
	event.RuntimeKey = s.fingerprint("kubernetes-runtime-evidence", project, exec.EvidenceKey, signal)
	event.Facts = append(event.Facts, runtimeRule(signal))
}
