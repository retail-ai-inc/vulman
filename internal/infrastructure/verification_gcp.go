package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const computeReadScope = "https://www.googleapis.com/auth/compute.readonly"
const projectReadScope = "https://www.googleapis.com/auth/cloudplatformprojects.readonly"
const resourceManagerEndpoint = "https://cloudresourcemanager.googleapis.com/v3/projects/"
const computeEndpoint = "https://compute.googleapis.com/compute/v1/projects/"

var projectNumberPattern = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var firewallNamePattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type verifier interface {
	Verify(context.Context, Project, verificationTarget, int64) (Verification, int64, error)
}

type verificationCacheEntry struct {
	Result Verification
	At     time.Time
}

func targetFromEvent(rule string, event Event) *verificationTarget {
	if rule != "firewall" && rule != "public_iam" {
		return nil
	}

	var audit struct {
		Name string `json:"resourceName"`
	}

	if json.Unmarshal(event.Audit, &audit) != nil {
		return nil
	}

	name := audit.Name
	prefixes := []string{"//compute.googleapis.com/", "https://compute.googleapis.com/compute/v1/", "https://www.googleapis.com/compute/v1/"}
	if rule == "public_iam" {
		prefixes = []string{"//cloudresourcemanager.googleapis.com/"}
	}

	for _, prefix := range prefixes {
		if strings.HasPrefix(name, prefix) {
			name = strings.TrimPrefix(name, prefix)
			break
		}
	}

	parts := strings.Split(name, "/")
	if len(parts) < 2 || parts[0] != "projects" || (!cloudProjectPattern.MatchString(parts[1]) && !projectNumberPattern.MatchString(parts[1])) {
		return &verificationTarget{Kind: "unsupported"}
	}

	if rule == "public_iam" && len(parts) == 2 {
		return &verificationTarget{Kind: "project_iam", Project: parts[1]}
	}

	if rule == "firewall" && len(parts) == 5 && parts[2] == "global" && parts[3] == "firewalls" && firewallNamePattern.MatchString(parts[4]) {
		target := &verificationTarget{Kind: "firewall", Project: parts[1], Name: parts[4]}
		var resource struct {
			Labels map[string]string `json:"labels"`
		}

		if json.Unmarshal(event.Resource, &resource) == nil && projectNumberPattern.MatchString(resource.Labels["firewall_rule_id"]) {
			target.ResourceID = resource.Labels["firewall_rule_id"]
		}

		return target
	}

	return &verificationTarget{Kind: "unsupported"}
}

type verificationError string

func (e verificationError) Error() string { return string(e) }

// configurationRead accepts only fixed read operations constructed here, never
// a URL from a log entry. Error bodies and configuration payloads stay in memory.
func (g *gcpReader) configurationRead(ctx context.Context, project, method, address string, body []byte, budget int64) (status int, data []byte, downloaded int64, resultErr error) {
	source := g.verificationTokens
	if source == nil {
		source = g.tokens
	}

	return g.googleRead(ctx, project, method, address, body, budget, source)
}

// Callers construct Google read endpoints and select the narrowest supported scope.
func (g *gcpReader) googleRead(ctx context.Context, project, method, address string, body []byte, budget int64, source oauth2.TokenSource) (status int, data []byte, downloaded int64, resultErr error) {
	if !allowedGoogleRead(project, method, address) && !g.allowedServiceRead(project, method, address) {
		return 0, nil, 0, verificationError("invalid_response")
	}
	if source == nil {
		return 0, nil, 0, verificationError("credentials")
	}
	for attempt := range 4 {
		if downloaded >= budget {
			return 0, nil, downloaded, errByteLimit
		}

		if g.wait != nil {
			if err := g.wait(ctx, project); err != nil {
				return 0, nil, downloaded, err
			}
		}

		access, err := source.Token()
		if err != nil {
			if ctx.Err() != nil {
				return 0, nil, downloaded, ctx.Err()
			}

			return 0, nil, downloaded, verificationError("credentials")
		}

		request, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body)) // #nosec G704 -- allowedGoogleRead restricts HTTPS hosts, project paths and read operations before credentials are used.
		if err != nil {
			return 0, nil, downloaded, verificationError("invalid_response")
		}

		access.SetAuthHeader(request)
		if len(body) > 0 {
			request.Header.Set("Content-Type", "application/json")
		}

		if g.quota != "" {
			request.Header.Set("X-Goog-User-Project", g.quota)
		}

		response, err := g.client.Do(request) // #nosec G704 -- the endpoint passed allowedGoogleRead; the production client also refuses redirects.
		if err != nil {
			if ctx.Err() != nil {
				return 0, nil, downloaded, ctx.Err()
			}

			return 0, nil, downloaded, verificationError("request_failed")
		}

		remaining := budget - downloaded
		limit := min(remaining, int64(1<<20))
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
		downloaded += int64(len(payload))
		closeErr := response.Body.Close()
		if errors.Join(readErr, closeErr) != nil {
			if ctx.Err() != nil {
				return 0, nil, downloaded, ctx.Err()
			}

			return 0, nil, downloaded, verificationError("request_failed")
		}

		if int64(len(payload)) > limit {
			if limit == remaining {
				return 0, nil, downloaded, errByteLimit
			}

			return 0, nil, downloaded, verificationError("invalid_response")
		}

		switch response.StatusCode {
		case http.StatusOK, http.StatusNoContent, http.StatusNotFound, http.StatusBadRequest:
			return response.StatusCode, payload, downloaded, nil
		case http.StatusUnauthorized, http.StatusForbidden:
			return 0, nil, downloaded, verificationError(googleAccessReason(payload))
		case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if attempt == 3 {
				if response.StatusCode == http.StatusTooManyRequests {
					return 0, nil, downloaded, verificationError("rate_limited")
				}

				return 0, nil, downloaded, verificationError("request_failed")
			}

			delay := time.Duration(1<<attempt) * time.Second
			if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil {
				delay = max(delay, time.Duration(min(max(seconds, 0), 60))*time.Second)
			}

			if err := waitContext(ctx, delay); err != nil {
				return 0, nil, downloaded, err
			}
		default:
			return 0, nil, downloaded, verificationError("request_failed")
		}
	}

	return 0, nil, downloaded, verificationError("request_failed")
}

// Only fixed diagnostic codes leave the connector; Google response bodies and
// human-readable messages can contain private project or resource details.
func googleAccessReason(payload []byte) string {
	var response struct {
		Error struct {
			Details []struct {
				Domain string `json:"domain"`
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(payload, &response) == nil {
		for _, detail := range response.Error.Details {
			if detail.Domain != "googleapis.com" {
				continue
			}
			switch detail.Reason {
			case "SERVICE_DISABLED":
				return "api_disabled"
			case "ACCESS_TOKEN_SCOPE_INSUFFICIENT":
				return "insufficient_scope"
			}
		}
	}
	return "permission_denied"
}

func allowedGoogleRead(project, method, address string) bool {
	if allowedMapInventoryRead(project, method, address) || allowedInventoryRead(project, method, address) {
		return true
	}
	if allowedNetworkLoggingRead(project, method, address) {
		return true
	}
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Fragment != "" || endpoint.RawPath != "" || !cloudProjectPattern.MatchString(project) {
		return false
	}
	switch endpoint.Host {
	case "containeranalysis.googleapis.com":
		if method != http.MethodGet {
			return false
		}
		prefix := "/v1/projects/" + project + "/"
		if !strings.HasPrefix(endpoint.Path, prefix) {
			return false
		}
		path := strings.TrimPrefix(endpoint.Path, prefix)
		if path == "occurrences" {
			return true
		}
		parts := strings.Split(path, "/")
		return len(parts) == 3 && parts[0] == "locations" && artifactLocationPattern.MatchString(parts[1]) && parts[2] == "occurrences"
	case "compute.googleapis.com":
		prefix := "/compute/v1/projects/" + project + "/global/firewalls/"
		return method == http.MethodGet && strings.HasPrefix(endpoint.Path, prefix) && firewallNamePattern.MatchString(strings.TrimPrefix(endpoint.Path, prefix))
	case "cloudresourcemanager.googleapis.com":
		return (method == http.MethodGet && endpoint.Path == "/v3/projects/"+project) || (method == http.MethodPost && (endpoint.Path == "/v3/projects/"+project+":getIamPolicy" || endpoint.Path == "/v3/projects/"+project+":testIamPermissions"))
	default:
		return false
	}
}

func (g *gcpReader) Verify(ctx context.Context, p Project, target verificationTarget, budget int64) (result Verification, downloaded int64, resultErr error) {
	result = Verification{Status: "unknown", Reason: "unsupported_target", CheckedAt: time.Now().UTC()}
	if (target.Kind != "firewall" && target.Kind != "project_iam") || !cloudProjectPattern.MatchString(p.CloudProject) {
		return result, 0, nil
	}

	if target.Kind == "firewall" && !firewallNamePattern.MatchString(target.Name) {
		return result, 0, nil
	}

	result.Scope = target.Kind
	key := p.CloudProject + "/" + target.Project + "/" + target.Kind + "/" + target.Name + "/" + target.ResourceID
	g.verifyMu.Lock()
	cached, ok := g.verifyCache[key]
	g.verifyMu.Unlock()
	if ok && time.Since(cached.At) < 30*time.Second {
		return cached.Result, 0, nil
	}

	defer func() {
		if resultErr == nil {
			result.CheckedAt = time.Now().UTC()
			g.verifyMu.Lock()
			if g.verifyCache == nil {
				g.verifyCache = map[string]verificationCacheEntry{}
			}

			g.verifyCache[key] = verificationCacheEntry{Result: result, At: time.Now()}
			g.verifyMu.Unlock()
		}
	}()
	unknown := func(err error) (Verification, int64, error) {
		if ctx.Err() != nil {
			return result, downloaded, ctx.Err()
		}

		if errors.Is(err, errByteLimit) {
			return result, downloaded, err
		}

		var reason verificationError
		if errors.As(err, &reason) {
			result.Reason = string(reason)
		} else {
			result.Reason = "request_failed"
		}

		return result, downloaded, nil
	}

	if target.Project != p.CloudProject {
		if !projectNumberPattern.MatchString(target.Project) {
			result.Reason = "outside_project"
			return result, 0, nil
		}

		g.verifyMu.Lock()
		number := g.projectNumbers[p.CloudProject]
		g.verifyMu.Unlock()
		if number == "" {
			status, data, size, err := g.configurationRead(ctx, p.CloudProject, http.MethodGet, resourceManagerEndpoint+p.CloudProject, nil, budget)
			downloaded += size
			if err != nil {
				return unknown(err)
			}

			var project struct {
				Name      string `json:"name"`
				ProjectID string `json:"projectId"`
			}

			if status != 200 || !objectJSON(data) || json.Unmarshal(data, &project) != nil || project.ProjectID != p.CloudProject || !strings.HasPrefix(project.Name, "projects/") {
				return unknown(verificationError("invalid_response"))
			}

			number = strings.TrimPrefix(project.Name, "projects/")
			if !projectNumberPattern.MatchString(number) {
				return unknown(verificationError("invalid_response"))
			}

			g.verifyMu.Lock()
			if g.projectNumbers == nil {
				g.projectNumbers = map[string]string{}
			}

			g.projectNumbers[p.CloudProject] = number
			g.verifyMu.Unlock()
		}

		if number != target.Project {
			result.Reason = "outside_project"
			return result, downloaded, nil
		}
	}

	method, address, body := http.MethodGet, computeEndpoint+p.CloudProject+"/global/firewalls/"+target.Name, []byte(nil)
	if target.Kind == "project_iam" {
		method, address, body = http.MethodPost, resourceManagerEndpoint+p.CloudProject+":getIamPolicy", []byte(`{"options":{"requestedPolicyVersion":3}}`)
	}

	status, data, size, err := g.configurationRead(ctx, p.CloudProject, method, address, body, budget-downloaded)
	downloaded += size
	if err != nil {
		return unknown(err)
	}

	if status == 404 {
		if target.Kind == "firewall" {
			result.Status, result.Reason = "not_present", "resource_missing"
			return result, downloaded, nil
		}

		return unknown(verificationError("permission_denied"))
	}

	if !objectJSON(data) {
		return unknown(verificationError("invalid_response"))
	}

	if target.Kind == "firewall" {
		result.Status, result.Reason = verifyFirewall(data, target)
	} else {
		result.Status, result.Reason = verifyProjectIAM(data)
	}

	return result, downloaded, nil
}

func objectJSON(data []byte) bool { return bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) }

func verifyFirewall(data []byte, target verificationTarget) (string, string) {
	var rule struct {
		Name           string   `json:"name"`
		ID             string   `json:"id"`
		Direction      string   `json:"direction"`
		Disabled       bool     `json:"disabled"`
		SourceRanges   []string `json:"sourceRanges"`
		SourceTags     []string `json:"sourceTags"`
		SourceAccounts []string `json:"sourceServiceAccounts"`
		Allowed        []struct {
			Protocol string   `json:"IPProtocol"`
			Ports    []string `json:"ports"`
		} `json:"allowed"`
	}

	if json.Unmarshal(data, &rule) != nil || rule.Name != target.Name {
		return "unknown", "invalid_response"
	}

	if target.ResourceID != "" && rule.ID != target.ResourceID {
		return "unknown", "resource_changed"
	}

	if rule.Disabled || rule.Direction == "EGRESS" {
		return "not_present", "rule_not_matching"
	}

	if rule.Direction != "" && rule.Direction != "INGRESS" {
		return "unknown", "invalid_response"
	}

	public := len(rule.SourceRanges) == 0 && len(rule.SourceTags) == 0 && len(rule.SourceAccounts) == 0
	for _, source := range rule.SourceRanges {
		prefix, err := netip.ParsePrefix(source)
		if err != nil {
			return "unknown", "invalid_response"
		}

		public = public || prefix.Bits() == 0
	}

	if !public {
		return "not_present", "rule_not_matching"
	}

	for _, allowed := range rule.Allowed {
		if allowed.Protocol == "all" {
			return "confirmed", "public_sensitive_ports"
		}

		if allowed.Protocol != "tcp" && allowed.Protocol != "6" {
			continue
		}

		if len(allowed.Ports) == 0 {
			return "confirmed", "public_sensitive_ports"
		}

		for _, port := range allowed.Ports {
			if sensitivePort(port) {
				return "confirmed", "public_sensitive_ports"
			}
		}
	}

	return "not_present", "rule_not_matching"
}

func verifyProjectIAM(data []byte) (string, string) {
	var policy struct {
		Bindings []struct {
			Role      string          `json:"role"`
			Members   []string        `json:"members"`
			Condition json.RawMessage `json:"condition"`
		} `json:"bindings"`
	}

	if json.Unmarshal(data, &policy) != nil {
		return "unknown", "invalid_response"
	}

	conditional := false
	for _, binding := range policy.Bindings {
		encodedCondition := strings.HasPrefix(binding.Role, "roles/owner_withcond_") || strings.HasPrefix(binding.Role, "roles/editor_withcond_")
		if binding.Role != "roles/owner" && binding.Role != "roles/editor" && !encodedCondition {
			continue
		}

		for _, member := range binding.Members {
			if member != "allUsers" && member != "allAuthenticatedUsers" {
				continue
			}

			if encodedCondition || len(binding.Condition) > 0 && string(binding.Condition) != "null" {
				conditional = true
				continue
			}

			return "confirmed", "public_privileged_binding"
		}
	}

	if conditional {
		return "conditional", "condition_not_evaluated"
	}

	return "not_present", "binding_not_present"
}
