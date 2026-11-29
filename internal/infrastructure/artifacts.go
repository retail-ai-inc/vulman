package infrastructure

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// DeploymentImage describes observed deployment evidence, not proof that the
// image is still running. Registry locators remain private encrypted fields.
type DeploymentImage struct {
	ID          string    `json:"id"`
	Resource    string    `json:"resource"`
	Digest      string    `json:"digest,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	ObservedRun string    `json:"observed_run"`
	Status      string    `json:"status"`
	Reason      string    `json:"reason,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
	ScanAt      time.Time `json:"scan_at"`
	Findings    int       `json:"findings"`
}

// Only normalized vulnerability metadata is kept, never occurrence bodies,
// deployment manifests, package file paths, descriptions, or raw logs.
type ArtifactFinding struct {
	ImageID      string `json:"image_id"`
	Digest       string `json:"digest"`
	Advisory     string `json:"advisory"`
	Package      string `json:"package,omitempty"`
	Version      string `json:"version,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	FixAvailable bool   `json:"fix_available"`
}

type imageRecord struct {
	DeploymentImage
	MapIdentity  string    `json:"map_identity,omitempty"`
	URI          string    `json:"image_uri,omitempty"`
	Attempt      string    `json:"attempt,omitempty"`
	PageToken    string    `json:"page_token,omitempty"`
	TokenAt      time.Time `json:"token_at"`
	Pages        int       `json:"pages"`
	Discovery    string    `json:"discovery,omitempty"`
	DiscoveryAt  time.Time `json:"discovery_at"`
	DiscoveryBad bool      `json:"discovery_bad,omitempty"`
	legacyID     string
}

var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var imageTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var registryHostPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}-docker\.pkg\.dev$`)
var containerRegistryHostPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*gcr\.io$`)
var imagePathPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$`)
var deploymentNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}$`)

// Registry references are identities, never network destinations. Metadata is
// read only from the registered project's fixed Container Analysis endpoint;
// an image namespace does not select a different metadata project.
func canonicalImage(raw, project string) (uri, digest, reason string) {
	if len(raw) > 2048 || !cloudProjectPattern.MatchString(project) {
		return "", "", "unsupported_image"
	}
	raw = strings.TrimPrefix(raw, "https://")
	host, path, ok := strings.Cut(raw, "/")
	supported := registryHostPattern.MatchString(host) || containerRegistryHostPattern.MatchString(host)
	if !ok || !supported || len(host) > 253 {
		return "", "", "unsupported_image"
	}
	name, digest, ok := strings.Cut(path, "@")
	if !ok {
		return "", "", "unresolved_digest"
	}
	// Kubernetes permits tag@digest references. The explicit digest identifies
	// the image; remove the optional tag without resolving or trusting its value.
	if repository, tag, tagged := strings.Cut(name, ":"); tagged {
		if !imageTagPattern.MatchString(tag) {
			return "", "", "unsupported_image"
		}
		name = repository
	}
	if !digestPattern.MatchString(digest) || !imagePathPattern.MatchString(name) || (registryHostPattern.MatchString(host) && strings.Count(name, "/") < 2) {
		return "", "", "unsupported_image"
	}
	return "https://" + host + "/" + name + "@" + digest, digest, ""
}

func googleGKEProviderImage(uri string) bool {
	name := strings.TrimPrefix(uri, "https://")
	host, path, ok := strings.Cut(name, "/")
	if !ok || (!containerRegistryHostPattern.MatchString(host) && !registryHostPattern.MatchString(host)) {
		return false
	}
	owner, _, _ := strings.Cut(path, "/")
	return owner == "gke-release" || owner == "gke-release-staging"
}

type deploymentContainer struct {
	Image string `json:"image"`
}

type deploymentSpec struct {
	Containers     []deploymentContainer `json:"containers"`
	InitContainers []deploymentContainer `json:"initContainers"`
}

type deploymentBody struct {
	Template struct {
		deploymentSpec
	} `json:"template"`
	Spec struct {
		Template struct {
			Spec deploymentSpec `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Service *deploymentBody `json:"service"`
}

func (d deploymentBody) containers() []deploymentContainer {
	if d.Service != nil {
		return d.Service.containers()
	}
	return append(append(append([]deploymentContainer{}, d.Template.Containers...), d.Spec.Template.Spec.Containers...), d.Spec.Template.Spec.InitContainers...)
}

func (s *Store) deploymentImages(project Project, run string, event Event) []imageRecord {
	var audit struct {
		Service  string             `json:"serviceName"`
		Method   string             `json:"methodName"`
		Name     string             `json:"resourceName"`
		Status   struct{ Code int } `json:"status"`
		Request  deploymentBody     `json:"request"`
		Response deploymentBody     `json:"response"`
	}
	if json.Unmarshal(event.Audit, &audit) != nil || audit.Status.Code != 0 || !strings.HasPrefix(event.LogName, "projects/"+project.CloudProject+"/logs/cloudaudit.googleapis.com%2F") {
		return nil
	}
	valid := false
	switch audit.Service {
	case "run.googleapis.com":
		for _, method := range []string{"google.cloud.run.v1.Services.CreateService", "google.cloud.run.v1.Services.ReplaceService", "google.cloud.run.v2.Services.CreateService", "google.cloud.run.v2.Services.UpdateService"} {
			if audit.Method == method {
				parts := strings.Split(strings.TrimPrefix(audit.Name, "//run.googleapis.com/"), "/")
				valid = (len(parts) == 6 && parts[0] == "projects" && parts[1] == project.CloudProject && parts[2] == "locations" && deploymentNamePattern.MatchString(parts[3]) && parts[4] == "services" && deploymentNamePattern.MatchString(parts[5])) || (len(parts) == 4 && parts[0] == "namespaces" && parts[1] == project.CloudProject && parts[2] == "services" && deploymentNamePattern.MatchString(parts[3]))
			}
		}
	case "k8s.io":
		var resource struct {
			Labels map[string]string `json:"labels"`
		}
		if json.Unmarshal(event.Resource, &resource) == nil && resource.Labels["project_id"] == project.CloudProject {
			for _, method := range []string{"io.k8s.apps.v1.deployments.create", "io.k8s.apps.v1.deployments.update", "io.k8s.apps.v1.deployments.patch"} {
				valid = valid || (audit.Method == method && len(audit.Name) > 0 && len(audit.Name) < 1024)
			}
		}
	}
	if !valid {
		return nil
	}
	containers := audit.Response.containers()
	if len(containers) == 0 {
		containers = audit.Request.containers()
	}
	var images []imageRecord
	for _, container := range containers {
		if container.Image == "" {
			continue
		}
		uri, digest, reason := canonicalImage(container.Image, project.CloudProject)
		identity := uri
		if identity == "" {
			identity = container.Image
		}
		resource := s.fingerprint("deployment-resource", project.ID, audit.Name, canonicalJSON(event.Resource))[:16]
		image := imageRecord{DeploymentImage: DeploymentImage{ID: s.fingerprint("deployment-image", project.ID, resource, identity), Resource: resource, Digest: digest, FirstSeen: event.Timestamp, LastSeen: event.Timestamp, ObservedRun: run, Status: "not_checked"}, URI: uri, MapIdentity: s.mapEventIdentity(project.ID, event)}
		image.legacyID = s.fingerprint("deployment-image", project.ID, resource, container.Image)
		if reason != "" {
			image.Status, image.Reason = "unknown", reason
		}
		images = append(images, image)
	}
	return images
}
