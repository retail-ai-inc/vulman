package infrastructure

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
	regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[A-Za-z0-9_-]{35})`),
	regexp.MustCompile(`(?i)(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret)["'\s]*[:=]["'\s]*[A-Za-z0-9_./+=-]{12,}`),
}

func (s *Store) detect(project, run string, event Event) []Finding {
	return s.evaluateEvent(project, run, s.normalizeGCPEvent(project, event))
}

func (s *Store) normalizeGCPEvent(project string, event Event) SecurityEvent {
	normalized := s.normalizeLegacyGCPEvent(project, event)
	s.normalizeAuditThreats(project, event, &normalized)
	s.normalizeNetworkTraffic(project, event, &normalized)
	return normalized
}

func (s *Store) normalizeGCPEventForRun(project string, run Run, event Event) SecurityEvent {
	if run.Rules == RulesVersion || run.Rules == "infra-15" || run.Rules == "infra-14" || run.Rules == "infra-13" || run.Rules == "infra-12" || run.Rules == "infra-11" || run.Rules == "infra-10" || run.Rules == "infra-9" {
		normalized := s.normalizeGCPEvent(project, event)
		if run.KubernetesRBAC == nil || *run.KubernetesRBAC {
			s.normalizeGCPKubernetesRBAC(project, event, &normalized)
		}
		if (run.Rules == RulesVersion || run.Rules == "infra-15" || run.Rules == "infra-14" || run.Rules == "infra-13" || run.Rules == "infra-12" || run.Rules == "infra-11" || run.Rules == "infra-10") && (run.KubernetesExec == nil || *run.KubernetesExec) {
			s.normalizeGCPKubernetesExec(project, event, &normalized)
		}
		if run.Rules == RulesVersion || run.Rules == "infra-15" || run.Rules == "infra-14" || run.Rules == "infra-13" || run.Rules == "infra-12" || run.Rules == "infra-11" {
			s.normalizeGCPKubernetesRuntime(project, event, &normalized, effectiveKubernetesRuntime(run.KubernetesRuntime))
		}
		if run.Rules == RulesVersion || run.Rules == "infra-15" || run.Rules == "infra-14" || run.Rules == "infra-13" || run.Rules == "infra-12" {
			s.normalizeGCPExposure(project, event, &normalized, effectiveExposure(run.Exposure))
		}
		if trafficRun(run.Rules) {
			s.normalizeGCPTraffic(project, run, event, &normalized, effectiveTraffic(run.Traffic))
		}
		return normalized
	}
	if run.Rules == "infra-8" || run.Rules == "infra-7" {
		return s.normalizeGCPEvent(project, event)
	}
	if run.Rules == "infra-6" {
		normalized := s.normalizeLegacyGCPEvent(project, event)
		s.normalizeAuditThreats(project, event, &normalized)
		s.normalizeNetworkTrafficVersion(project, event, &normalized, 2)
		return normalized
	}
	if run.Rules == "infra-5" {
		normalized := s.normalizeLegacyGCPEvent(project, event)
		s.normalizeAuditThreats(project, event, &normalized)
		s.normalizeNetworkTrafficVersion(project, event, &normalized, 1)
		return normalized
	}
	if run.Rules == "infra-4" {
		normalized := s.normalizeLegacyGCPEvent(project, event)
		s.normalizeAuditThreats(project, event, &normalized)
		return normalized
	}
	return s.normalizeLegacyGCPEvent(project, event)
}

func (s *Store) normalizeLegacyGCPEvent(project string, event Event) SecurityEvent {
	var target struct {
		Name string `json:"resourceName"`
	}
	_ = json.Unmarshal(event.Audit, &target)
	resource := s.fingerprint("resource", project, canonicalJSON(event.Resource), target.Name)
	normalized := SecurityEvent{Schema: eventSchemaVersion, Provider: "gcp", Time: event.Timestamp, ResourceKey: resource, mapIdentity: s.mapEventIdentity(project, event)}
	add := func(rule, discriminator string) {
		normalized.Facts = append(normalized.Facts, rule)
		if rule == "secret" {
			normalized.SecretKey = discriminator
		} else {
			normalized.target = targetFromEvent(rule, event)
		}
	}

	// Examine application payloads in memory. Store only detector IDs, keyed
	// fingerprints, times and counts; never store excerpts, field values or actors.
	if !strings.Contains(event.LogName, "cloudaudit.googleapis.com") {
		payload := event.Text + "\n" + string(event.JSON)
		for _, pattern := range secretPatterns {
			if match := pattern.FindString(payload); match != "" {
				add("secret", s.fingerprint("secret", match))
				break
			}
		}
	}

	var audit struct {
		Method   string `json:"methodName"`
		Service  string `json:"serviceName"`
		Identity struct {
			Email   string `json:"principalEmail"`
			Subject string `json:"principalSubject"`
		} `json:"authenticationInfo"`
		Metadata struct {
			IP string `json:"callerIp"`
		} `json:"requestMetadata"`
		Status struct {
			Code int `json:"code"`
		} `json:"status"`
		Request struct {
			Direction    string   `json:"direction"`
			Disabled     bool     `json:"disabled"`
			SourceRanges []string `json:"sourceRanges"`
			Allowed      []struct {
				Protocol string   `json:"IPProtocol"`
				Ports    []string `json:"ports"`
			} `json:"allowed"`
			Alloweds []struct {
				Protocol string   `json:"IPProtocol"`
				Ports    []string `json:"ports"`
			} `json:"alloweds"`
			Policy struct {
				Bindings []struct {
					Role    string   `json:"role"`
					Members []string `json:"members"`
				} `json:"bindings"`
			} `json:"policy"`
		} `json:"request"`
	}
	if !strings.Contains(event.LogName, "/logs/cloudaudit.googleapis.com") || len(event.Audit) == 0 || json.Unmarshal(event.Audit, &audit) != nil {
		return normalized
	}

	if audit.Status.Code == 16 || audit.Status.Code == 7 {
		fact := "authentication_failures"
		if audit.Status.Code == 7 {
			fact = "authorization_denials"
		}
		normalized.Facts = append(normalized.Facts, fact)
		actor := strings.ToLower(strings.TrimSpace(audit.Identity.Email))
		if actor == "" {
			actor = strings.TrimSpace(audit.Identity.Subject)
		}
		if len(actor) > 0 && len(actor) <= 2048 {
			normalized.ActorKey = s.fingerprint("actor", project, actor)
		}
		if address, err := netip.ParseAddr(audit.Metadata.IP); err == nil {
			normalized.SourceKey = s.fingerprint("source", project, address.Unmap().String())
		}
		if audit.Service != "" && len(audit.Service) <= 128 {
			normalized.ServiceKey = s.fingerprint("service", project, audit.Service)
		}
		return normalized
	}
	if audit.Status.Code != 0 {
		return normalized
	}

	var envelope struct {
		Request struct {
			Firewall json.RawMessage `json:"firewallResource"`
		} `json:"request"`
	}
	if json.Unmarshal(event.Audit, &envelope) == nil && len(envelope.Request.Firewall) > 0 {
		if json.Unmarshal(envelope.Request.Firewall, &audit.Request) != nil {
			return normalized
		}
	}
	audit.Request.Allowed = append(audit.Request.Allowed, audit.Request.Alloweds...)

	if strings.Contains(audit.Method, "compute.firewalls.") && (strings.HasSuffix(audit.Method, ".insert") || strings.HasSuffix(audit.Method, ".patch") || strings.HasSuffix(audit.Method, ".update")) && !audit.Request.Disabled && audit.Request.Direction != "EGRESS" {
		public := false
		for _, source := range audit.Request.SourceRanges {
			public = public || source == "0.0.0.0/0" || source == "::/0"
		}

		if public {
			for _, allowed := range audit.Request.Allowed {
				if allowed.Protocol == "all" || (allowed.Protocol == "tcp" || allowed.Protocol == "6") && len(allowed.Ports) == 0 {
					add("firewall", "")
					break
				}

				if allowed.Protocol == "tcp" || allowed.Protocol == "6" {
					for _, port := range allowed.Ports {
						if sensitivePort(port) {
							add("firewall", "")
							return normalized
						}
					}
				}
			}
		}
	}

	if strings.HasSuffix(strings.ToLower(audit.Method), "setiampolicy") {
		for _, binding := range audit.Request.Policy.Bindings {
			if binding.Role != "roles/owner" && binding.Role != "roles/editor" {
				continue
			}

			for _, member := range binding.Members {
				if member == "allUsers" || member == "allAuthenticatedUsers" {
					add("public_iam", "")
					return normalized
				}
			}
		}
	}

	return normalized
}

func sensitivePort(value string) bool {
	start, end, ranged := strings.Cut(value, "-")
	low, err := strconv.Atoi(start)
	if err != nil {
		return false
	}

	high := low
	if ranged {
		high, err = strconv.Atoi(end)
		if err != nil || high < low {
			return false
		}
	}

	for _, port := range []int{22, 3389, 3306, 5432, 6379, 27017} {
		if low <= port && high >= port {
			return true
		}
	}

	return false
}
