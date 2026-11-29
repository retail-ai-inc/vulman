package infrastructure

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Exact identities are provider-adapter outputs, not IP/name heuristics. Only
// the owner-scoped keyed identity is added to encrypted findings and images.
func (s *Store) mapResourceIdentity(owner, cloud, resource string) string {
	canonical := mapCanonical(cloud, resource)
	if canonical == "" {
		return ""
	}
	return s.fingerprint("map-resource-identity-1", owner, cloud, canonical)
}

func (s *Store) mapEventIdentity(owner string, raw Event) string {
	parts := strings.SplitN(raw.LogName, "/", 4)
	if len(parts) != 4 || parts[0] != "projects" || parts[2] != "logs" || !cloudProjectPattern.MatchString(parts[1]) {
		return ""
	}
	cloud := parts[1]
	var resource struct {
		Type   string            `json:"type"`
		Labels map[string]string `json:"labels"`
	}
	if json.Unmarshal(raw.Resource, &resource) != nil || resource.Labels["project_id"] != "" && resource.Labels["project_id"] != cloud {
		return ""
	}
	if strings.HasPrefix(parts[3], "cloudaudit.googleapis.com%2F") || strings.HasPrefix(parts[3], "cloudaudit.googleapis.com/") {
		var audit struct {
			Service string `json:"serviceName"`
			Name    string `json:"resourceName"`
		}
		if json.Unmarshal(raw.Audit, &audit) != nil {
			return ""
		}
		ref := ""
		switch audit.Service {
		case "k8s.io":
			if resource.Labels["project_id"] != cloud || resource.Type != "k8s_cluster" {
				return ""
			}
			ref = mapKubernetesAuditResource(cloud, resource.Labels, audit.Name)
		case "compute.googleapis.com", "container.googleapis.com", "cloudsql.googleapis.com", "redis.googleapis.com":
			ref = audit.Name
			if !strings.HasPrefix(ref, "//") {
				ref = "//" + audit.Service + "/" + ref
			}
			ref = mapCanonical(cloud, ref)
			// Do not turn a project or a firewall rule into a cluster/instance finding.
			if mapReferenceKind(ref) == "" {
				return ""
			}
		}
		return s.mapResourceIdentity(owner, cloud, ref)
	}
	// Application logs can identify a pod or an external load-balancer frontend;
	// numeric VM IDs, addresses and short names cannot identify a map resource.
	if resource.Labels["project_id"] != cloud {
		return ""
	}
	if resource.Type == "k8s_container" || resource.Type == "k8s_pod" {
		labels := resource.Labels
		if !kubernetesExecName(labels["namespace_name"], 63) || !kubernetesExecName(labels["pod_name"], 253) {
			return ""
		}
		cluster := mapKubernetesCluster(cloud, labels)
		if cluster == "" {
			return ""
		}
		return s.mapResourceIdentity(owner, cloud, cluster+"/k8s/namespaces/"+labels["namespace_name"]+"/pods/"+labels["pod_name"])
	}
	if resource.Type == "http_load_balancer" || resource.Type == "http_external_regional_lb_rule" {
		if !firewallNamePattern.MatchString(resource.Labels["forwarding_rule_name"]) {
			return ""
		}
		location := "global"
		if resource.Type == "http_external_regional_lb_rule" {
			if !firewallNamePattern.MatchString(resource.Labels["region"]) || resource.Labels["region"] == "global" {
				return ""
			}
			location = "regions/" + resource.Labels["region"]
		}
		return s.mapResourceIdentity(owner, cloud, "//compute.googleapis.com/projects/"+cloud+"/"+location+"/forwardingRules/"+resource.Labels["forwarding_rule_name"])
	}
	return ""
}

func mapKubernetesCluster(cloud string, labels map[string]string) string {
	if !firewallNamePattern.MatchString(labels["location"]) || !firewallNamePattern.MatchString(labels["cluster_name"]) {
		return ""
	}
	return mapCanonical(cloud, "//container.googleapis.com/projects/"+cloud+"/locations/"+labels["location"]+"/clusters/"+labels["cluster_name"])
}

func mapKubernetesAuditResource(cloud string, labels map[string]string, name string) string {
	cluster := mapKubernetesCluster(cloud, labels)
	if cluster == "" {
		return ""
	}
	path := strings.TrimPrefix(name, "/")
	for _, prefix := range []string{"api/v1/", "core/v1/", "apps/v1/"} {
		if strings.HasPrefix(path, prefix) {
			path = strings.TrimPrefix(path, prefix)
			break
		}
	}
	parts := strings.Split(path, "/")
	if len(parts) == 5 && parts[2] == "pods" && parts[4] == "exec" {
		parts = parts[:4]
	}
	if len(parts) != 4 || parts[0] != "namespaces" || !kubernetesExecName(parts[1], 63) || !kubernetesExecName(parts[3], 253) {
		return ""
	}
	group := ""
	switch parts[2] {
	case "pods", "services":
	case "deployments", "statefulsets", "daemonsets":
		group = "apps/"
	default:
		return ""
	}
	return cluster + "/k8s/namespaces/" + parts[1] + "/" + group + parts[2] + "/" + parts[3]
}

type MapSecurityFinding struct {
	Finding Finding `json:"finding"`
	Node    string  `json:"node,omitempty"`
	Reason  string  `json:"reason"`
}

type MapSecurityView struct {
	Schema           int                  `json:"schema"`
	Revision         string               `json:"revision"`
	FindingsRevision uint64               `json:"findings_revision"`
	ProjectRevision  int                  `json:"project_revision"`
	PublishedAt      time.Time            `json:"published_at"`
	Findings         []MapSecurityFinding `json:"findings"`
	Matched          int                  `json:"matched"`
	Unmatched        int                  `json:"unmatched"`
}

// The graph, identity bindings and findings come from one read transaction.
// Overlay revisions do not change scores, checkpoints or graph generations.
func (s *Store) NetworkMapSecurity(id string) (MapSecurityView, error) {
	result := MapSecurityView{Schema: 1, Findings: []MapSecurityFinding{}}
	err := s.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, project, err := s.project(root, id)
		if err != nil {
			return err
		}
		var meta metadata
		if err = s.get(root, "metadata", &meta); err != nil {
			return err
		}
		record, err := s.networkMap(bucket, id)
		if err != nil {
			return err
		}
		result.FindingsRevision, result.ProjectRevision, result.PublishedAt = meta.FindingsRevision, project.Revision, record.PublishedAt
		result.Revision = s.fingerprint("map-security-view-1", id, record.Active, strconv.FormatUint(meta.FindingsRevision, 10), strconv.Itoa(project.Revision))
		identities := map[string][]string{}
		if record.Active != "" {
			nodes, err := s.readMapNodes(bucket, record.Active)
			if err != nil {
				return err
			}
			for _, node := range nodes {
				// Endpoints, inferred membership and address assignments never propagate
				// findings to an owning VM, pod, load balancer or neighboring resource.
				if node.Kind == "endpoint" || node.Resource == "" {
					continue
				}
				identity := s.mapResourceIdentity(id, project.CloudProject, node.Resource)
				if identity != "" {
					identities[identity] = append(identities[identity], node.ID)
				}
			}
		}
		findings := bucket.Bucket([]byte("findings"))
		if findings == nil {
			return publicError("unavailable")
		}
		return findings.ForEach(func(key, value []byte) error {
			if value == nil || len(result.Findings) >= maxFindings {
				return mapError()
			}
			var stored findingRecord
			if err := s.get(findings, string(key), &stored); err != nil {
				return err
			}
			if string(key) != s.fingerprint("finding", id, stored.ID) || stored.MapIdentity != "" && !validFingerprint(stored.MapIdentity) {
				return mapError()
			}
			entry := MapSecurityFinding{Finding: stored.Finding, Reason: "identity_unavailable"}
			if stored.MapIdentity != "" {
				switch matches := identities[stored.MapIdentity]; len(matches) {
				case 0:
					entry.Reason = "resource_not_mapped"
				case 1:
					entry.Node, entry.Reason = matches[0], "exact_resource"
				default:
					entry.Reason = "ambiguous_identity"
				}
			}
			if record.Active == "" {
				entry.Reason = "map_unavailable"
			}
			if entry.Node == "" {
				result.Unmatched++
			} else {
				result.Matched++
			}
			result.Findings = append(result.Findings, entry)
			return nil
		})
	})
	// Preserve published severity and priority values; only stable presentation
	// ordering is applied. The overlay is an association, not verification.
	sort.Slice(result.Findings, func(i, j int) bool {
		a, b := result.Findings[i].Finding, result.Findings[j].Finding
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return strings.Compare(a.ID, b.ID) < 0
	})
	return result, err
}

// Keep node reads independent of edges so finding revisions never decrypt the
// entire graph merely to refresh a badge. Callers retain a single bbolt view.
func (s *Store) readMapNodes(p *bolt.Bucket, generation string) ([]MapNode, error) {
	if !validFingerprint(generation) {
		return nil, mapError()
	}
	graph := p.Bucket([]byte(generation))
	if graph == nil || graph.Bucket([]byte("nodes")) == nil {
		return nil, mapError()
	}
	nodes := []MapNode{}
	err := graph.Bucket([]byte("nodes")).ForEach(func(key, value []byte) error {
		if value == nil || len(nodes) >= mapNodeLimit {
			return mapError()
		}
		var node MapNode
		if err := s.get(graph.Bucket([]byte("nodes")), string(key), &node); err != nil {
			return err
		}
		if !validMapNode(node) || string(key) != s.mapValueKey(generation, "nodes", node.ID) {
			return mapError()
		}
		nodes = append(nodes, node)
		return nil
	})
	return nodes, err
}
