package infrastructure

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const mapSchema = 1
const mapNodeLimit = 2000
const mapEdgeLimit = 5000
const mapByteLimit = 64 << 20
const mapEventLimit = 10000

// Network maps retain normalized topology and aggregate observations only.
// Configured IP ownership is dated separately from historical packet evidence.
// No edge establishes CVE applicability, TLS, a route, or connection initiation.
type MapNode struct {
	Cluster   string    `json:"cluster,omitempty"`
	Namespace string    `json:"namespace,omitempty"`
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Resource  string    `json:"resource,omitempty"`
	Scope     string    `json:"scope,omitempty"`
	IP        string    `json:"ip,omitempty"`
	Public    bool      `json:"public,omitempty"`
	Source    string    `json:"source"`
	AsOf      time.Time `json:"as_of"`
}

type MapEdge struct {
	ID         string    `json:"id"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	Kind       string    `json:"kind"`
	Relation   string    `json:"relation"`
	Source     string    `json:"source"`
	Protocol   string    `json:"protocol,omitempty"`
	Port       int       `json:"port,omitempty"`
	Role       string    `json:"role,omitempty"`
	Decision   string    `json:"decision,omitempty"`
	Records    uint64    `json:"records"`
	Bytes      uint64    `json:"bytes"`
	BytesKnown bool      `json:"bytes_known"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

type NetworkMapSummary struct {
	FindingsRevision uint64       `json:"findings_revision,omitempty"`
	Coverage         *MapCoverage `json:"coverage,omitempty"`
	Revision         uint64       `json:"revision"`
	Status           string       `json:"status"`
	Reason           string       `json:"reason,omitempty"`
	PublishedAt      time.Time    `json:"published_at"`
	From             time.Time    `json:"from"`
	To               time.Time    `json:"to"`
	Nodes            int          `json:"nodes"`
	Edges            int          `json:"edges"`
	Complete         bool         `json:"complete"`
	CanResume        bool         `json:"can_resume"`
	Stale            bool         `json:"stale"`
	Progress         MapProgress  `json:"progress"`
	Inventory        string       `json:"inventory"`
	Logs             string       `json:"logs"`
}

type MapProgress struct {
	Phase   string `json:"phase"`
	Nodes   int    `json:"nodes"`
	Edges   int    `json:"edges"`
	Records int    `json:"records"`
	Skipped int    `json:"skipped"`
	Bytes   int64  `json:"bytes"`
	Pages   int    `json:"pages"`
}

type NetworkMapView struct {
	Changes   *MapChanges       `json:"changes,omitempty"`
	Schema    int               `json:"schema"`
	Summary   NetworkMapSummary `json:"summary"`
	Nodes     []MapNode         `json:"nodes"`
	Edges     []MapEdge         `json:"edges"`
	Truncated bool              `json:"truncated"`
}

type mapRecord struct {
	NetworkMapSummary
	Snapshot        *MapSnapshot `json:"snapshot,omitempty"`
	Baseline        *MapSnapshot `json:"baseline,omitempty"`
	Previous        string       `json:"previous,omitempty"`
	Input           string       `json:"input,omitempty"`
	Schema          int          `json:"schema"`
	Active          string       `json:"active"`
	Stage           string       `json:"stage"`
	ProjectRevision int          `json:"project_revision"`
	Run             Run          `json:"run"`
	Token           string       `json:"token"`
	TokenAt         time.Time    `json:"token_at"`
	SeenTokens      []string     `json:"seen_tokens"`
}

type mapBatch struct {
	Nodes           []MapNode
	Edges           []MapEdge
	Skipped         int
	SkipReason      string
	UnknownBackend  bool
	InventoryCounts *MapSourceCounts
	SkipCounts      map[string]int
	Assets          []mapInventoryAsset
}

type mapInventoryAsset struct {
	Key        string
	Nodes      []MapNode
	Edges      []MapEdge
	SkipReason string
}

type mapInventoryPage struct {
	mapBatch
	Next    string
	Bytes   int64
	Partial bool
}

type networkMapReader interface {
	ReadMapInventory(context.Context, Project, time.Time, string, int64) (mapInventoryPage, error)
	ReadMapLogs(context.Context, Project, Run, string, int64) (Page, error)
}

var mapKinds = []string{"network", "subnet", "instance", "cluster", "namespace", "workload", "pod", "service", "database", "cache", "forwarding_rule", "backend", "proxy", "url_map", "router", "address", "endpoint"}

func mapText(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsAny(value, "\\?#") && !strings.ContainsFunc(value, unicode.IsControl)
}

func (s *Store) mapResource(kind, name, scope string, at time.Time) MapNode {
	return MapNode{ID: s.fingerprint("map-node", kind, name), Kind: kind, Name: name[strings.LastIndex(name, "/")+1:], Resource: name, Scope: scope, Source: "inventory", AsOf: at}
}

func (s *Store) mapEndpoint(scope, address string, at time.Time) (MapNode, bool) {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return MapNode{}, false
	}
	ip = ip.Unmap()
	if exposurePublicIP(ip) {
		scope = "public"
	}
	return MapNode{ID: s.fingerprint("map-node", "endpoint", scope, ip.String()), Kind: "endpoint", Name: ip.String(), IP: ip.String(), Scope: scope, Public: exposurePublicIP(ip), Source: "log", AsOf: at}, true
}

func (s *Store) mapLink(from, to MapNode, kind, relation, source string, at time.Time) MapEdge {
	return MapEdge{ID: s.fingerprint("map-edge", from.ID, to.ID, kind, relation, source), From: from.ID, To: to.ID, Kind: kind, Relation: relation, Source: source, FirstSeen: at, LastSeen: at}
}

// Missing VPC metadata is isolated by reporting resource. Overlapping private
// addresses in unrelated or unknown VPCs must never collapse into one host.
func (s *Store) mapFlowBatch(project string, run Run, raw Event) mapBatch {
	var result mapBatch
	kind := networkLogKind(raw.LogName)
	if kind == "" {
		return s.mapHTTPBatch(project, raw)
	}
	var resource struct {
		Type   string            `json:"type"`
		Labels map[string]string `json:"labels"`
	}
	if json.Unmarshal(raw.Resource, &resource) != nil || !slices.Contains([]string{"gce_subnetwork", "vpc_flow_logs_config"}, resource.Type) {
		return mapSkipped("resource_type")
	}

	var payload struct {
		Connection struct {
			Source      string `json:"src_ip"`
			Destination string `json:"dest_ip"`
			Port        int    `json:"dest_port"`
			Protocol    int    `json:"protocol"`
		} `json:"connection"`
		SourceVPC networkVPC      `json:"src_vpc"`
		DestVPC   networkVPC      `json:"dest_vpc"`
		VPC       networkVPC      `json:"vpc"`
		Bytes     json.RawMessage `json:"bytes_sent"`
		SourceGKE mapGKE          `json:"src_gke_details"`
		DestGKE   mapGKE          `json:"dest_gke_details"`
	}
	if json.Unmarshal(raw.JSON, &payload) != nil {
		return mapSkipped("invalid_payload")
	}
	scope := func(v networkVPC) string {
		if cloudProjectPattern.MatchString(v.Project) && firewallNamePattern.MatchString(v.Name) {
			return "//compute.googleapis.com/projects/" + v.Project + "/global/networks/" + v.Name
		}
		if cloudProjectPattern.MatchString(payload.VPC.Project) && firewallNamePattern.MatchString(payload.VPC.Name) {
			return "//compute.googleapis.com/projects/" + payload.VPC.Project + "/global/networks/" + payload.VPC.Name
		}
		return "unknown:" + s.fingerprint("map-reporter", project, canonicalJSON(raw.Resource))
	}
	src, srcOK := s.mapEndpoint(scope(payload.SourceVPC), payload.Connection.Source, raw.Timestamp)
	dst, dstOK := s.mapEndpoint(scope(payload.DestVPC), payload.Connection.Destination, raw.Timestamp)
	protocol := map[int]string{6: "tcp", 17: "udp"}[payload.Connection.Protocol]
	if !srcOK || !dstOK {
		return mapSkipped("invalid_endpoint")
	}
	if protocol == "" {
		return mapSkipped("unsupported_protocol")
	}
	if payload.Connection.Port < 1 || payload.Connection.Port > 65535 {
		return mapSkipped("invalid_port")
	}
	normalized := s.normalizeGCPEventForRun(project, run, raw)
	role, decision := "unknown", "unknown"
	if normalized.Network != nil && normalized.NetworkChecked {
		role = normalized.Network.Role
		decision = normalized.Network.Disposition
	}
	edge := s.mapLink(src, dst, "observed", "packet", kind, raw.Timestamp)
	edge.Protocol, edge.Port, edge.Role, edge.Decision, edge.Records = protocol, payload.Connection.Port, role, decision, 1
	edge.ID = s.fingerprint("map-flow", edge.ID, protocol, strconv.Itoa(edge.Port), role, decision)
	var count uint64
	if len(payload.Bytes) > 0 {
		var text string
		if json.Unmarshal(payload.Bytes, &text) == nil {
			count, _ = strconv.ParseUint(text, 10, 64)
			edge.BytesKnown = text == strconv.FormatUint(count, 10)
		} else if json.Unmarshal(payload.Bytes, &count) == nil {
			edge.BytesKnown = true
		}
		if count <= maxTrafficBytes && edge.BytesKnown {
			edge.Bytes = count
		} else {
			edge.BytesKnown = false
		}
	}
	result.Nodes = []MapNode{src, dst}
	result.Edges = []MapEdge{edge}
	cloud := strings.Split(raw.LogName, "/")[1]
	if payload.SourceVPC.Project == cloud {
		s.mapGKEAnnotations(&result, src, payload.SourceGKE, cloud, raw.Timestamp)
	}
	if payload.DestVPC.Project == cloud {
		s.mapGKEAnnotations(&result, dst, payload.DestGKE, cloud, raw.Timestamp)
	}
	return result
}

func (s *Store) mapHTTPBatch(project string, raw Event) mapBatch {
	result := mapSkipped("invalid_http_envelope")
	var request struct {
		Remote string `json:"remoteIp"`
		Server string `json:"serverIp"`
		Status int    `json:"status"`
	}
	var resource struct {
		Type   string            `json:"type"`
		Labels map[string]string `json:"labels"`
	}
	if json.Unmarshal(raw.HTTP, &request) != nil || json.Unmarshal(raw.Resource, &resource) != nil || !slices.Contains([]string{"http_load_balancer", "http_external_regional_lb_rule"}, resource.Type) || request.Status < 100 || request.Status > 599 || len(request.Remote) > 128 || len(request.Server) > 128 {
		return result
	}
	// A valid response in a documented load-balancer envelope is traffic evidence
	// even for informational, redirect or error statuses. It does not establish
	// successful backend access, a listening port, TLS or verified CVE exposure.
	// Keep this independent of normalizeGCPHTTPExposure's stricter 2xx policy.
	scope, suffix, found := strings.Cut(raw.LogName, "/logs/")
	logName, err := url.PathUnescape(suffix)
	cloud := resource.Labels["project_id"]
	if !found || err != nil || !cloudProjectPattern.MatchString(cloud) || scope != "projects/"+cloud || resource.Type == "http_load_balancer" && logName != "requests" || resource.Type == "http_external_regional_lb_rule" && logName != "loadbalancing.googleapis.com/external_regional_requests" {
		return result
	}
	for _, key := range []string{"forwarding_rule_name", "target_proxy_name", "url_map_name"} {
		if !firewallNamePattern.MatchString(resource.Labels[key]) {
			return result
		}
	}
	location := "global"
	if resource.Type == "http_external_regional_lb_rule" {
		region := resource.Labels["region"]
		if !firewallNamePattern.MatchString(region) || region == "global" {
			return result
		}
		location = "regions/" + region
	}
	ref := mapCanonical(cloud, "//compute.googleapis.com/projects/"+cloud+"/"+location+"/forwardingRules/"+resource.Labels["forwarding_rule_name"])
	if ref == "" {
		return result
	}
	var metadata struct {
		Type string `json:"@type"`
	}
	if len(raw.JSON) > 0 && (json.Unmarshal(raw.JSON, &metadata) != nil || metadata.Type != "" && metadata.Type != "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry") {
		return result
	}
	peer, ok := exposureAddress(request.Remote)
	if !ok {
		return mapSkipped("invalid_client_address")
	}
	if !exposurePublicIP(peer) {
		return mapSkipped("non_public_client")
	}
	src, ok := s.mapEndpoint("public", peer.String(), raw.Timestamp)
	if !ok {
		return result
	}
	lb := s.mapResource("forwarding_rule", ref, "", raw.Timestamp)
	lb.Source = "annotation"
	if request.Server == "" {
		// The envelope identifies the load balancer, not a backend. Do not
		// invent an IP, an LB-to-backend link, TLS or verified reachability.
		edge := s.mapLink(src, lb, "observed", "http_frontend", "http_lb", raw.Timestamp)
		edge.Protocol, edge.Role, edge.Decision, edge.Records = "http", "unknown", "unknown", 1
		return mapBatch{Nodes: []MapNode{src, lb}, Edges: []MapEdge{edge}, UnknownBackend: true}
	}
	server, ok := exposureAddress(request.Server)
	if !ok {
		return mapSkipped("invalid_server_address")
	}
	dst, ok := s.mapEndpoint("unknown:"+s.fingerprint("map-http-reporter", canonicalJSON(raw.Resource)), server.String(), raw.Timestamp)
	if !ok {
		return mapSkipped("invalid_server_address")
	}
	edge := s.mapLink(src, dst, "observed", "http_response", "http_lb", raw.Timestamp)
	edge.Protocol = "http"
	edge.Records = 1
	result = mapBatch{Nodes: []MapNode{src, dst}, Edges: []MapEdge{edge}}
	// Load-balancer annotations describe an inferred handling relationship, not
	// every network hop nor a verified workload-to-vulnerability association.
	result.Nodes = append(result.Nodes, lb)
	result.Edges = append(result.Edges, s.mapLink(lb, dst, "inferred", "handles", "http_lb", raw.Timestamp))
	return result
}

func validMapNode(n MapNode) bool {
	return validFingerprint(n.ID) && slices.Contains(mapKinds, n.Kind) && mapText(n.Name, 1024) && len(n.Resource) <= 2048 && len(n.Scope) <= 2048 && slices.Contains([]string{"inventory", "log", "annotation"}, n.Source) && !n.AsOf.IsZero()
}

func validMapEdge(e MapEdge) bool {
	return validFingerprint(e.ID) && validFingerprint(e.From) && validFingerprint(e.To) && slices.Contains([]string{"observed", "configured", "inferred"}, e.Kind) && slices.Contains([]string{"contains", "assigned_ip", "backend", "network", "packet", "http_response", "http_frontend", "handles"}, e.Relation) && slices.Contains([]string{"inventory", "vpc_flow", "firewall", "http_lb"}, e.Source) && e.Port >= 0 && e.Port <= 65535 && !e.FirstSeen.IsZero() && !e.LastSeen.Before(e.FirstSeen)
}

type mapGKE struct {
	Cluster struct {
		Name     string `json:"cluster_name"`
		Location string `json:"cluster_location"`
	} `json:"cluster"`
	Pod struct {
		Name      string `json:"pod_name"`
		Namespace string `json:"pod_namespace"`
		Workload  struct {
			Name string `json:"workload_name"`
			Type string `json:"workload_type"`
		} `json:"workload"`
	} `json:"pod"`
}

func (s *Store) mapGKEAnnotations(batch *mapBatch, endpoint MapNode, details mapGKE, project string, at time.Time) {
	clusterRef := mapCanonical(project, "//container.googleapis.com/projects/"+project+"/locations/"+details.Cluster.Location+"/clusters/"+details.Cluster.Name)
	if clusterRef == "" || !mapText(details.Cluster.Name, 253) || !mapText(details.Cluster.Location, 253) {
		return
	}
	cluster := s.mapResource("cluster", clusterRef, "", at)
	cluster.Source = "annotation"
	cluster.Cluster = clusterRef
	batch.Nodes = append(batch.Nodes, cluster)
	owner := cluster
	if mapPathPart.MatchString(details.Pod.Namespace) && details.Pod.Namespace != "." && details.Pod.Namespace != ".." {
		ns := s.mapResource("namespace", clusterRef+"/k8s/namespaces/"+details.Pod.Namespace, "", at)
		ns.Source = "annotation"
		ns.Cluster = clusterRef
		ns.Namespace = details.Pod.Namespace
		batch.Nodes = append(batch.Nodes, ns)
		batch.Edges = append(batch.Edges, s.mapLink(cluster, ns, "inferred", "contains", "vpc_flow", at))
		owner = ns
		if mapPathPart.MatchString(details.Pod.Name) && details.Pod.Name != "." && details.Pod.Name != ".." {
			pod := s.mapResource("pod", ns.Resource+"/pods/"+details.Pod.Name, "", at)
			pod.Source = "annotation"
			pod.Cluster, pod.Namespace = clusterRef, details.Pod.Namespace
			batch.Nodes = append(batch.Nodes, pod)
			batch.Edges = append(batch.Edges, s.mapLink(ns, pod, "inferred", "contains", "vpc_flow", at))
			owner = pod
		}
	}
	batch.Edges = append(batch.Edges, s.mapLink(owner, endpoint, "inferred", "handles", "vpc_flow", at))
}
