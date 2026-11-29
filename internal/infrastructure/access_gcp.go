package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type GCPPermission struct {
	Name     string `json:"name"`
	Feature  string `json:"feature"`
	Role     string `json:"role,omitempty"`
	Optional bool   `json:"optional"`
	Write    bool   `json:"write,omitempty"`
	Status   string `json:"status"`
	Project  string `json:"project"`
}

type GCPAPI struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type GCPAccessReport struct {
	Project       string          `json:"project"`
	CheckedAt     time.Time       `json:"checked_at"`
	Authenticated bool            `json:"authenticated"`
	Reason        string          `json:"reason,omitempty"`
	ReasonAPI     string          `json:"reason_api,omitempty"`
	Permissions   []GCPPermission `json:"permissions"`
	APIs          []GCPAPI        `json:"apis"`
}

func GCPPermissions() []GCPPermission {
	return []GCPPermission{
		{Name: "logging.logEntries.list", Feature: "logs", Role: "roles/logging.viewer"},
		{Name: "logging.privateLogEntries.list", Feature: "private_logs", Role: "roles/logging.privateLogViewer", Optional: true},
		{Name: "compute.firewalls.get", Feature: "firewall", Role: "roles/compute.viewer"},
		{Name: "cloudasset.assets.listResource", Feature: "network_map", Role: "roles/cloudasset.viewer", Optional: true},
		{Name: "compute.addresses.list", Feature: "public_inventory", Role: "roles/compute.viewer", Optional: true},
		{Name: "compute.globalAddresses.list", Feature: "public_inventory", Role: "roles/compute.viewer", Optional: true},
		{Name: "compute.instances.list", Feature: "public_inventory", Role: "roles/compute.viewer", Optional: true},
		{Name: "compute.forwardingRules.list", Feature: "public_inventory", Role: "roles/compute.viewer", Optional: true},
		{Name: "compute.globalForwardingRules.list", Feature: "public_inventory", Role: "roles/compute.viewer", Optional: true},

		{Name: "resourcemanager.projects.getIamPolicy", Feature: "iam", Role: "roles/iam.securityReviewer"},
		{Name: "resourcemanager.projects.get", Feature: "metadata", Role: "roles/browser"},
		{Name: "containeranalysis.occurrences.list", Feature: "artifact", Role: "roles/containeranalysis.occurrences.viewer"},
		{Name: "serviceusage.services.use", Feature: "quota", Role: "roles/serviceusage.serviceUsageConsumer", Optional: true},
		{Name: "serviceusage.services.get", Feature: "api_status", Role: "roles/serviceusage.serviceUsageViewer", Optional: true},
		{Name: "resourcemanager.projects.setIamPolicy", Feature: "write_access", Optional: true, Write: true},
		{Name: "compute.firewalls.update", Feature: "write_access", Optional: true, Write: true},
		{Name: "serviceusage.services.enable", Feature: "write_access", Optional: true, Write: true},
	}
}

var gcpCheckServices = []string{"logging.googleapis.com", "compute.googleapis.com", "cloudresourcemanager.googleapis.com", "containeranalysis.googleapis.com", "iamcredentials.googleapis.com", "cloudasset.googleapis.com"}

func CheckGCPPermissions(ctx context.Context, reader Reader, project string) (GCPAccessReport, error) {
	report := GCPAccessReport{Project: project, CheckedAt: time.Now().UTC(), Permissions: GCPPermissions(), APIs: []GCPAPI{}}
	if !cloudProjectPattern.MatchString(project) {
		return report, publicError("not_found")
	}
	for index := range report.Permissions {
		report.Permissions[index].Status = "unknown"
		report.Permissions[index].Project = project
	}
	g, ok := reader.(*gcpReader)
	if !ok || g.artifactTokens == nil {
		report.Reason = "credentials"
		return report, nil
	}
	if _, err := g.artifactTokens.Token(); err != nil {
		report.Reason = "credentials"
		return report, nil
	}
	report.Authenticated = true
	names := make([]string, 0, len(report.Permissions))
	for _, permission := range report.Permissions {
		names = append(names, permission.Name)
	}
	body, _ := json.Marshal(map[string][]string{"permissions": names})
	remaining := int64(2 << 20)
	status, data, size, err := g.googleRead(ctx, project, http.MethodPost, resourceManagerEndpoint+project+":testIamPermissions", body, remaining, g.artifactTokens)
	remaining -= size
	var permissions struct {
		Names []string `json:"permissions"`
	}
	if err == nil && status == http.StatusOK && objectJSON(data) && json.Unmarshal(data, &permissions) == nil && len(permissions.Names) <= len(names) {
		for index := range report.Permissions {
			report.Permissions[index].Status = "missing"
			if slices.Contains(permissions.Names, report.Permissions[index].Name) {
				report.Permissions[index].Status = "granted"
			}
		}
	} else {
		report.Reason = accessCheckReason(err)
		report.ReasonAPI = "cloudresourcemanager.googleapis.com"
	}
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	if g.quota != "" && g.quota != project && remaining > 0 {
		quotaBody, _ := json.Marshal(map[string][]string{"permissions": {"serviceusage.services.use"}})
		code, payload, size, quotaErr := g.googleRead(ctx, g.quota, http.MethodPost, resourceManagerEndpoint+g.quota+":testIamPermissions", quotaBody, remaining, g.artifactTokens)
		remaining -= size
		var result struct{ Permissions []string }
		for index := range report.Permissions {
			permission := &report.Permissions[index]
			if permission.Feature != "quota" {
				continue
			}
			permission.Project, permission.Status = g.quota, "unknown"
			if quotaErr == nil && code == 200 && objectJSON(payload) && json.Unmarshal(payload, &result) == nil {
				permission.Status = "missing"
				if slices.Contains(result.Permissions, permission.Name) {
					permission.Status = "granted"
				}
			}
		}
	}
	// Resolve the registered project's number before allowing Service Usage
	// requests. A number supplied by the UI or a credential file is never trusted.
	status, data, size, err = g.googleRead(ctx, project, http.MethodGet, resourceManagerEndpoint+project, nil, remaining, g.artifactTokens)
	remaining -= size
	var metadata struct {
		Name string `json:"name"`
		ID   string `json:"projectId"`
	}
	number := ""
	if err == nil && status == 200 && json.Unmarshal(data, &metadata) == nil && metadata.ID == project {
		number = strings.TrimPrefix(metadata.Name, "projects/")
		if !projectNumberPattern.MatchString(number) {
			number = ""
		}
	}
	if number != "" {
		g.verifyMu.Lock()
		if g.projectNumbers == nil {
			g.projectNumbers = map[string]string{}
		}
		g.projectNumbers[project] = number
		g.verifyMu.Unlock()
	}
	for _, service := range gcpCheckServices {
		api := GCPAPI{Name: service, Status: "unknown", Reason: "permission_denied"}
		if number != "" && remaining > 0 && ctx.Err() == nil {
			address := "https://serviceusage.googleapis.com/v1/projects/" + number + "/services/" + service + "?fields=state"
			status, data, size, err = g.googleRead(ctx, project, http.MethodGet, address, nil, remaining, g.artifactTokens)
			remaining -= size
			var result struct{ State string }
			if err == nil && status == 200 && json.Unmarshal(data, &result) == nil && slices.Contains([]string{"ENABLED", "DISABLED"}, result.State) {
				api.Status, api.Reason = strings.ToLower(result.State), ""
			} else {
				api.Reason = accessCheckReason(err)
			}
		}
		report.APIs = append(report.APIs, api)
	}
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	return report, nil
}

func accessCheckReason(err error) string {
	if errors.Is(err, errByteLimit) {
		return "byte_limit"
	}
	var reason verificationError
	if errors.As(err, &reason) {
		return string(reason)
	}
	return "invalid_response"
}

func (g *gcpReader) allowedServiceRead(project, method, address string) bool {
	u, err := url.Parse(address)
	if err != nil || method != http.MethodGet || u.Scheme != "https" || u.Host != "serviceusage.googleapis.com" || u.User != nil || u.Fragment != "" || u.RawPath != "" || !cloudProjectPattern.MatchString(project) {
		return false
	}
	g.verifyMu.Lock()
	number := g.projectNumbers[project]
	g.verifyMu.Unlock()
	if !projectNumberPattern.MatchString(number) {
		return false
	}
	for _, service := range gcpCheckServices {
		if u.Path == "/v1/projects/"+number+"/services/"+service {
			return true
		}
	}
	return false
}
