package infrastructure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Only RESOURCE content for this closed list is requested. Secrets, IAM policy,
// instance metadata, environment variables and manifests are never persisted.
var mapAssetTypes = []string{
	"compute.googleapis.com/Address", "compute.googleapis.com/GlobalAddress", "compute.googleapis.com/Network", "compute.googleapis.com/Subnetwork", "compute.googleapis.com/Instance",
	"compute.googleapis.com/ForwardingRule", "compute.googleapis.com/GlobalForwardingRule", "compute.googleapis.com/BackendService", "compute.googleapis.com/RegionBackendService",
	"compute.googleapis.com/TargetHttpProxy", "compute.googleapis.com/TargetHttpsProxy", "compute.googleapis.com/UrlMap", "compute.googleapis.com/Router",
	"container.googleapis.com/Cluster", "sqladmin.googleapis.com/Instance", "redis.googleapis.com/Instance",
	"k8s.io/Namespace", "k8s.io/Pod", "k8s.io/Service", "apps.k8s.io/Deployment", "apps.k8s.io/StatefulSet", "apps.k8s.io/DaemonSet",
}

const mapAssetFields = "readTime,nextPageToken,assets(name,assetType,updateTime,resource(location,data))"

// Resource data can include large GKE specifications. Smaller pages keep normal
// inventories under googleRead's per-response limit without relaxing byte caps.
const mapAssetPageSize = 5

// jsonPayload is a dynamic protobuf Struct: Cloud Logging rejects selectors for
// its user-defined children. Read that field transiently, then retain only the
// typed topology and aggregate counters produced by mapFlowBatch.
const mapLogFields = "nextPageToken,entries(timestamp,insertId,logName,resource(type,labels),jsonPayload,httpRequest(requestUrl,remoteIp,serverIp,protocol,status))"

func allowedMapInventoryRead(project, method, address string) bool {
	u, err := url.Parse(address)
	if err != nil || !cloudProjectPattern.MatchString(project) || method != http.MethodGet || u.Scheme != "https" || u.Host != "cloudasset.googleapis.com" || u.Path != "/v1/projects/"+project+"/assets" || u.User != nil || u.RawPath != "" || u.Fragment != "" {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || !slices.Equal(q["contentType"], []string{"RESOURCE"}) || !slices.Equal(q["pageSize"], []string{strconv.Itoa(mapAssetPageSize)}) || !slices.Equal(q["fields"], []string{mapAssetFields}) || !slices.Equal(q["assetTypes"], mapAssetTypes) || len(q["readTime"]) != 1 {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, q.Get("readTime"))
	if err != nil || at.After(time.Now().Add(time.Minute)) || time.Since(at) > 35*24*time.Hour {
		return false
	}
	for key, values := range q {
		switch key {
		case "assetTypes":
		case "contentType", "pageSize", "fields", "readTime":
			if len(values) != 1 {
				return false
			}
		case "pageToken":
			if len(values) != 1 || len(values[0]) > 16384 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func networkMapLogFilter(p Project, run Run) string {
	var kinds []string
	application := slices.Contains(p.Sources, "application")
	if application || slices.Contains(p.Sources, "vpc_flow") {
		kinds = append(kinds, `log_id("compute.googleapis.com/vpc_flows")`, `log_id("networkmanagement.googleapis.com/vpc_flows")`)
	}
	if application || slices.Contains(p.Sources, "firewall") {
		kinds = append(kinds, `log_id("compute.googleapis.com/firewall")`)
	}
	if application {
		kinds = append(kinds, `(resource.type="http_load_balancer" AND log_id("requests"))`, `(resource.type="http_external_regional_lb_rule" AND log_id("loadbalancing.googleapis.com/external_regional_requests"))`)
	}
	if len(kinds) == 0 {
		return ""
	}
	return `timestamp >= "` + run.From.UTC().Format(time.RFC3339Nano) + `" AND timestamp < "` + run.To.UTC().Format(time.RFC3339Nano) + `" AND (` + strings.Join(kinds, " OR ") + `)`
}

func (g *gcpReader) ReadMapLogs(ctx context.Context, p Project, run Run, token string, budget int64) (Page, error) {
	if networkMapLogFilter(p, run) == "" {
		return Page{}, nil
	}
	return g.readScopedLogPage(ctx, p, run, token, 250, budget, false, true)
}

func (g *gcpReader) ReadMapInventory(ctx context.Context, p Project, at time.Time, token string, budget int64) (mapInventoryPage, error) {
	result := mapInventoryPage{}
	q := url.Values{"contentType": {"RESOURCE"}, "pageSize": {strconv.Itoa(mapAssetPageSize)}, "fields": {mapAssetFields}, "assetTypes": mapAssetTypes, "readTime": {at.UTC().Format(time.RFC3339Nano)}}
	if token != "" {
		q.Set("pageToken", token)
	}
	status, data, size, err := g.googleRead(ctx, p.CloudProject, http.MethodGet, "https://cloudasset.googleapis.com/v1/projects/"+p.CloudProject+"/assets?"+q.Encode(), nil, budget, g.artifactTokens)
	result.Bytes = size
	if err != nil {
		return result, err
	}
	defer clear(data)
	if status == http.StatusBadRequest && token != "" {
		return result, errPageToken
	}
	if status != http.StatusOK {
		return result, verificationError("invalid_response")
	}
	var response struct {
		ReadTime time.Time  `json:"readTime"`
		Next     string     `json:"nextPageToken"`
		Assets   []mapAsset `json:"assets"`
	}
	if !objectJSON(data) || json.Unmarshal(data, &response) != nil || len(response.Assets) > mapAssetPageSize || len(response.Next) > 16384 || response.ReadTime.IsZero() || !response.ReadTime.Equal(at) {
		return result, verificationError("invalid_response")
	}
	result.Next = response.Next
	result.InventoryCounts = &MapSourceCounts{Read: len(response.Assets)}
	result.SkipCounts = map[string]int{}
	for _, asset := range response.Assets {
		// Only a keyed marker is persisted. Missing/malformed identities use a
		// bounded transient digest, never raw provider fields or resource data.
		identity := asset.Type + "\x00" + asset.Name
		if asset.Name == "" || len(identity) > 4096 {
			digest := sha256.Sum256(asset.Resource.Data)
			identity = "invalid:" + hex.EncodeToString(digest[:])
		}
		batch, ok := normalizeMapAsset(p.CloudProject, asset, at)
		if !ok {
			reason := "inventory_data"
			if mapAssetKind(asset.Type) == "" {
				reason = "inventory_type"
			} else if mapCanonical(p.CloudProject, asset.Name) == "" {
				reason = "inventory_identity"
			}
			result.SkipCounts[reason]++
			result.Assets = append(result.Assets, mapInventoryAsset{Key: identity, SkipReason: reason})
			result.InventoryCounts.Skipped++
			clear(asset.Resource.Data)
			result.Partial = true
			result.Skipped++
			continue
		}
		clear(asset.Resource.Data)
		result.InventoryCounts.Mapped++
		result.Assets = append(result.Assets, mapInventoryAsset{Key: identity, Nodes: batch.Nodes, Edges: batch.Edges})
		result.Nodes = append(result.Nodes, batch.Nodes...)
		result.Edges = append(result.Edges, batch.Edges...)
	}
	return result, nil
}

type mapAsset struct {
	Name      string    `json:"name"`
	Type      string    `json:"assetType"`
	UpdatedAt time.Time `json:"updateTime"`
	Resource  struct {
		Location string          `json:"location"`
		Data     json.RawMessage `json:"data"`
	} `json:"resource"`
}

var mapPathPart = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,253}$`)

func mapCanonical(project, raw string) string {
	raw = strings.TrimPrefix(raw, "https://www.googleapis.com/compute/v1/")
	raw = strings.TrimPrefix(raw, "https://compute.googleapis.com/compute/v1/")
	if strings.HasPrefix(raw, "projects/") {
		raw = "//compute.googleapis.com/" + raw
	}
	if !mapText(raw, 2048) || !strings.HasPrefix(raw, "//") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(raw, "//"), "/")
	if len(parts) < 5 || !slices.Contains([]string{"compute.googleapis.com", "container.googleapis.com", "cloudsql.googleapis.com", "redis.googleapis.com"}, parts[0]) || parts[1] != "projects" || parts[2] != project {
		return ""
	}
	for _, part := range parts[3:] {
		if !mapPathPart.MatchString(part) || part == "." || part == ".." {
			return ""
		}
	}
	// Zonal and regional cluster names share a single canonical representation.
	if parts[0] == "container.googleapis.com" && parts[3] == "zones" {
		parts[3] = "locations"
	}
	return "//" + strings.Join(parts, "/")
}

func mapAssetKind(kind string) string {
	return map[string]string{"compute.googleapis.com/Address": "address", "compute.googleapis.com/GlobalAddress": "address", "compute.googleapis.com/Network": "network", "compute.googleapis.com/Subnetwork": "subnet", "compute.googleapis.com/Instance": "instance", "compute.googleapis.com/ForwardingRule": "forwarding_rule", "compute.googleapis.com/GlobalForwardingRule": "forwarding_rule", "compute.googleapis.com/BackendService": "backend", "compute.googleapis.com/RegionBackendService": "backend", "compute.googleapis.com/TargetHttpProxy": "proxy", "compute.googleapis.com/TargetHttpsProxy": "proxy", "compute.googleapis.com/UrlMap": "url_map", "compute.googleapis.com/Router": "router", "container.googleapis.com/Cluster": "cluster", "sqladmin.googleapis.com/Instance": "database", "redis.googleapis.com/Instance": "cache", "k8s.io/Namespace": "namespace", "k8s.io/Pod": "pod", "k8s.io/Service": "service", "apps.k8s.io/Deployment": "workload", "apps.k8s.io/StatefulSet": "workload", "apps.k8s.io/DaemonSet": "workload"}[kind]
}

func mapReferenceKind(resource string) string {
	parts := strings.Split(resource, "/")
	if len(parts) < 2 {
		return ""
	}
	return map[string]string{"addresses": "address", "networks": "network", "subnetworks": "subnet", "instances": "instance", "forwardingRules": "forwarding_rule", "backendServices": "backend", "targetHttpProxies": "proxy", "targetHttpsProxies": "proxy", "urlMaps": "url_map", "routers": "router", "clusters": "cluster", "namespaces": "namespace", "pods": "pod", "services": "service"}[parts[len(parts)-2]]
}

// Inventory normalization is provider-adapter logic. Raw resource data is
// decoded into this narrow allowlist and discarded before persistence.
func normalizeMapAsset(project string, asset mapAsset, at time.Time) (mapBatch, bool) {
	var result mapBatch
	kind := mapAssetKind(asset.Type)
	name := mapCanonical(project, asset.Name)
	if kind == "" || name == "" {
		return result, false
	}
	var data struct {
		Address string `json:"address"`
		NATs    []struct {
			IPs []string `json:"natIps"`
		} `json:"nats"`
		Network           string `json:"network"`
		Subnetwork        string `json:"subnetwork"`
		Target            string `json:"target"`
		Backend           string `json:"backendService"`
		URLMap            string `json:"urlMap"`
		IP                string `json:"IPAddress"`
		Host              string `json:"host"`
		AuthorizedNetwork string `json:"authorizedNetwork"`
		Interfaces        []struct {
			IP      string `json:"networkIP"`
			Network string `json:"network"`
			Subnet  string `json:"subnetwork"`
			Access  []struct {
				IP string `json:"natIP"`
			} `json:"accessConfigs"`
		} `json:"networkInterfaces"`
		IPs []struct {
			IP string `json:"ipAddress"`
		} `json:"ipAddresses"`
		IPConfig struct {
			PrivateNetwork string `json:"privateNetwork"`
		} `json:"ipConfiguration"`
		Settings struct {
			IPConfig struct {
				PrivateNetwork string `json:"privateNetwork"`
			} `json:"ipConfiguration"`
		} `json:"settings"`
		Spec   json.RawMessage `json:"spec"`
		Status json.RawMessage `json:"status"`
	}
	if !objectJSON(asset.Resource.Data) || json.Unmarshal(asset.Resource.Data, &data) != nil {
		return result, false
	}

	// Field names overlap across Google resource schemas. Compute instances and
	// addresses have a scalar status; only Kubernetes pods use podIP/podIPs in an
	// object. Decode these projections by resource kind, without retaining them.
	var service struct {
		IP  string   `json:"clusterIP"`
		IPs []string `json:"clusterIPs"`
	}
	if kind == "service" && len(data.Spec) > 0 && json.Unmarshal(data.Spec, &service) != nil {
		return result, false
	}
	var pod struct {
		IP  string `json:"podIP"`
		IPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
	}
	if kind == "pod" && len(data.Status) > 0 && json.Unmarshal(data.Status, &pod) != nil {
		return result, false
	}
	// Adapter outputs use canonical locators; the store assigns keyed identities.
	node := MapNode{Kind: kind, Name: name[strings.LastIndex(name, "/")+1:], Resource: name, Source: "inventory", AsOf: at}
	network := data.Network
	if (kind == "cluster" || kind == "instance") && firewallNamePattern.MatchString(network) {
		network = "projects/" + project + "/global/networks/" + network
	}
	if kind == "instance" && network == "" && len(data.Interfaces) == 1 {
		network = data.Interfaces[0].Network
	}
	if kind == "database" {
		network = data.Settings.IPConfig.PrivateNetwork
	}
	if kind == "cache" {
		network = data.AuthorizedNetwork
	}
	node.Scope = mapCanonical(project, network)
	if kind == "network" {
		node.Scope = name
	}
	if before, after, ok := strings.Cut(name, "/k8s/"); ok {
		node.Cluster = before
		if ns, tail, ok := strings.Cut(after, "/"); ok && ns == "namespaces" {
			node.Namespace = strings.Split(tail, "/")[0]
		}
	}
	result.Nodes = append(result.Nodes, node)
	addResource := func(raw, relation string) {
		ref := mapCanonical(project, raw)
		k := mapReferenceKind(ref)
		if ref == "" || k == "" {
			return
		}
		target := MapNode{Kind: k, Name: ref[strings.LastIndex(ref, "/")+1:], Resource: ref, Source: "inventory", AsOf: at}
		result.Nodes = append(result.Nodes, target)
		from, to := name, ref
		if relation == "contains" {
			from, to = ref, name
		}
		result.Edges = append(result.Edges, MapEdge{From: from, To: to, Kind: "configured", Relation: relation, Source: "inventory", FirstSeen: at, LastSeen: at})
	}
	addResource(network, "network")
	addResource(data.Subnetwork, "contains")
	addResource(data.Target, "backend")
	addResource(data.Backend, "backend")
	addResource(data.URLMap, "backend")
	// Namespace and cluster hierarchy is encoded in the canonical resource name.
	if strings.HasPrefix(name, "//container.googleapis.com/") {
		if before, after, ok := strings.Cut(name, "/k8s/"); ok {
			addResource(before, "contains")
			if ns, tail, ok := strings.Cut(after, "/"); ok && ns == "namespaces" {
				namespace := strings.Split(tail, "/")[0]
				ref := before + "/k8s/namespaces/" + namespace
				if name != ref {
					addResource(ref, "contains")
				}
			}
		}
	}
	addIP := func(address, scope string) {
		ip, err := netip.ParseAddr(address)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return
		}
		ip = ip.Unmap()
		if exposurePublicIP(ip) {
			scope = "public"
		}
		if scope == "" {
			scope = "unresolved-inventory:" + name
		}
		endpoint := MapNode{Kind: "endpoint", Name: ip.String(), IP: ip.String(), Scope: scope, Public: exposurePublicIP(ip), Source: "inventory", AsOf: at}
		result.Nodes = append(result.Nodes, endpoint)
		result.Edges = append(result.Edges, MapEdge{From: name, To: scope + "|" + ip.String(), Kind: "configured", Relation: "assigned_ip", Source: "inventory", FirstSeen: at, LastSeen: at})
	}
	addIP(data.Address, node.Scope)
	for _, nat := range data.NATs {
		for _, ip := range nat.IPs {
			addResource(ip, "backend")
		}
	}
	addIP(data.IP, node.Scope)
	addIP(data.Host, node.Scope)
	for _, ip := range data.IPs {
		addIP(ip.IP, node.Scope)
	}
	for _, nic := range data.Interfaces {
		scope := mapCanonical(project, nic.Network)
		addResource(nic.Network, "network")
		addResource(nic.Subnet, "contains")
		addIP(nic.IP, scope)
		for _, access := range nic.Access {
			addIP(access.IP, scope)
		}
	}
	addIP(service.IP, node.Scope)
	for _, ip := range service.IPs {
		addIP(ip, node.Scope)
	}
	addIP(pod.IP, node.Scope)
	for _, ip := range pod.IPs {
		addIP(ip.IP, node.Scope)
	}
	return result, true
}

func (s *Store) mapInventoryIDs(batch mapBatch) mapBatch {
	batch.Nodes = slices.Clone(batch.Nodes)
	batch.Edges = slices.Clone(batch.Edges)
	ids := map[string]string{}
	for i, n := range batch.Nodes {
		if n.Kind == "endpoint" {
			n.ID = s.fingerprint("map-node", "endpoint", n.Scope, n.IP)
			ids[n.Scope+"|"+n.IP] = n.ID
		} else {
			n.ID = s.fingerprint("map-node", n.Kind, n.Resource)
			ids[n.Resource] = n.ID
		}
		batch.Nodes[i] = n
	}
	for i, e := range batch.Edges {
		e.From, e.To = ids[e.From], ids[e.To]
		e.ID = s.fingerprint("map-edge", e.From, e.To, e.Kind, e.Relation, e.Source)
		batch.Edges[i] = e
	}
	seenNodes, seenEdges := map[string]bool{}, map[string]bool{}
	batch.Nodes = slices.DeleteFunc(batch.Nodes, func(n MapNode) bool {
		if seenNodes[n.ID] {
			return true
		}
		seenNodes[n.ID] = true
		return false
	})
	batch.Edges = slices.DeleteFunc(batch.Edges, func(e MapEdge) bool {
		if seenEdges[e.ID] {
			return true
		}
		seenEdges[e.ID] = true
		return false
	})
	return batch
}
