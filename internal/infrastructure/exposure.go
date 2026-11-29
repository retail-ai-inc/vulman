package infrastructure

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

type ExposureSettings struct {
	PublicIP   bool `json:"public_ip"`
	OpenPort   bool `json:"open_port"`
	MissingTLS bool `json:"missing_tls"`
}

func effectiveExposure(settings *ExposureSettings) ExposureSettings {
	if settings == nil {
		return ExposureSettings{true, true, true}
	}
	return *settings
}

func (s ExposureSettings) enabled() bool { return s.PublicIP || s.OpenPort || s.MissingTLS }

// Fixed classifications only. Addresses, port numbers, URLs, host names and
// payloads remain transient; endpoint and service identities are keyed hashes.
type ExposureEvidence struct {
	Source         string `json:"source"`
	Protocol       string `json:"protocol"`
	Reachability   string `json:"reachability"`
	Service        string `json:"service"`
	EndpointPublic bool   `json:"endpoint_public"`
	PeerPublic     bool   `json:"peer_public"`
	TLS            string `json:"tls"`
}

func (e ExposureEvidence) valid() bool {
	if !e.PeerPublic || !slices.Contains([]string{"ssh", "rdp", "database", "web", "other"}, e.Service) {
		return false
	}
	switch e.Source {
	case "vpc_flow":
		return e.Protocol == "tcp" && e.Reachability == "tcp_handshake_reported" && e.TLS == "unknown"
	case "firewall":
		return slices.Contains([]string{"tcp", "udp"}, e.Protocol) && e.Reachability == "firewall_allowed" && e.TLS == "unknown"
	case "http_lb":
		return slices.Contains([]string{"tcp", "udp", "unknown"}, e.Protocol) && (e.TLS != "cleartext" || e.Protocol == "tcp") && e.Service == "web" && e.Reachability == "http_response" && slices.Contains([]string{"cleartext", "encrypted", "unknown"}, e.TLS)
	}
	return false
}

// Provider adapters establish ingress and a public peer before invoking these
// rules. ALLOW is a policy observation, not evidence of a listening process.
func classifyExposure(e ExposureEvidence, settings ExposureSettings) []string {
	if !e.valid() {
		return nil
	}
	var facts []string
	if settings.PublicIP && e.EndpointPublic {
		facts = append(facts, "public_ip_exposure")
	}
	if settings.OpenPort {
		facts = append(facts, "public_port_exposure")
	}
	if settings.MissingTLS && e.Source == "http_lb" && e.TLS == "cleartext" {
		facts = append(facts, "missing_tls_exposure")
	}
	return facts
}

func exposureRule(id string) bool {
	return slices.Contains([]string{"public_ip_exposure", "public_port_exposure", "missing_tls_exposure"}, id)
}

// Conservative public-address classification. Special-use space is excluded,
// including documentation, shared carrier NAT, benchmarking and transition IPs.
// Routable address space does not establish actual Internet reachability.
// https://www.iana.org/assignments/iana-ipv4-special-registry
// https://www.iana.org/assignments/iana-ipv6-special-registry
var exposureSpecialPrefixes = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, prefix := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		prefixes = append(prefixes, netip.MustParsePrefix(prefix))
	}
	return prefixes
}()

var exposureIPv6Global = netip.MustParsePrefix("2000::/3")

func exposurePublicIP(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return false
	}
	if address.Is6() && !exposureIPv6Global.Contains(address) {
		return false
	}
	for _, prefix := range exposureSpecialPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func exposureService(port int) string {
	switch port {
	case 22:
		return "ssh"
	case 3389:
		return "rdp"
	case 1433, 1521, 3306, 5432, 6379, 9200, 27017:
		return "database"
	case 80, 443, 8080, 8443:
		return "web"
	}
	return "other"
}

func applyExposure(event *SecurityEvent, evidence ExposureEvidence, endpoint, port string, settings ExposureSettings) {
	event.ExposureChecked, event.ExposureSkipped = true, false
	event.TLSUnassessed = settings.MissingTLS && evidence.TLS == "unknown"
	facts := classifyExposure(evidence, settings)
	if len(facts) == 0 {
		return
	}
	event.Exposure, event.ExposureEndpointKey, event.ExposurePortKey = &evidence, endpoint, port
	event.Facts = append(event.Facts, facts...)
}

func (s *Store) normalizeGCPExposure(project string, raw Event, event *SecurityEvent, settings ExposureSettings) {
	if !settings.enabled() {
		return
	}
	if networkLogKind(raw.LogName) == "" {
		s.normalizeGCPHTTPExposure(project, raw, event, settings)
		return
	}
	event.ExposureSkipped = true
	if event.Network == nil || !event.NetworkChecked {
		return
	}
	network := event.Network
	if network.Direction != "ingress" || network.Disposition == "denied" || network.Disposition == "dropped" {
		event.ExposureChecked, event.ExposureSkipped = true, false
		return
	}
	// A direct reported handshake is deliberately scoped to this log record;
	// inferred/cached orientations and reply hints are insufficient here.
	reachability := ""
	if network.Source == "firewall" && network.Disposition == "allowed" && network.Role == "request" {
		reachability = "firewall_allowed"
	} else if network.Source == "vpc_flow" && network.Role == "request" && network.RoleSource == "tcp_connection" {
		reachability = "tcp_handshake_reported"
	}
	if reachability == "" {
		return
	}
	var payload struct {
		Connection struct {
			Source      string `json:"src_ip"`
			Destination string `json:"dest_ip"`
			Port        int    `json:"dest_port"`
		} `json:"connection"`
	}
	if json.Unmarshal(raw.JSON, &payload) != nil {
		return
	}
	peer, err := netip.ParseAddr(payload.Connection.Source)
	if err != nil || !exposurePublicIP(peer) {
		event.ExposureChecked, event.ExposureSkipped = true, false
		return
	}
	destination, err := netip.ParseAddr(payload.Connection.Destination)
	if err != nil || payload.Connection.Port < 1 || payload.Connection.Port > 65535 {
		return
	}
	evidence := ExposureEvidence{Source: network.Source, Protocol: network.Protocol, Reachability: reachability, Service: exposureService(payload.Connection.Port), EndpointPublic: exposurePublicIP(destination), PeerPublic: true, TLS: "unknown"}
	applyExposure(event, evidence, network.DestinationKey, event.PortKey, settings)
}

func exposureAddress(value string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		endpoint, portErr := netip.ParseAddrPort(value)
		if portErr != nil {
			return netip.Addr{}, false
		}
		address = endpoint.Addr()
	}
	return address.Unmap(), address.Zone() == ""
}

// Only documented external managed load-balancer request envelopes establish
// client-facing HTTP evidence. Generic app headers and URL text do not.
// https://docs.cloud.google.com/load-balancing/docs/auth-policy/set-up-auth-policy-app-lb
func (s *Store) normalizeGCPHTTPExposure(project string, raw Event, event *SecurityEvent, settings ExposureSettings) {
	var resource struct {
		Type   string            `json:"type"`
		Labels map[string]string `json:"labels"`
	}
	if json.Unmarshal(raw.Resource, &resource) != nil || !slices.Contains([]string{"http_load_balancer", "http_external_regional_lb_rule"}, resource.Type) {
		return
	}
	event.ExposureSkipped = true
	scope, suffix, found := strings.Cut(raw.LogName, "/logs/")
	name, err := url.PathUnescape(suffix)
	if !found || err != nil || scope != "projects/"+resource.Labels["project_id"] || !cloudProjectPattern.MatchString(resource.Labels["project_id"]) || resource.Type == "http_load_balancer" && name != "requests" || resource.Type == "http_external_regional_lb_rule" && name != "loadbalancing.googleapis.com/external_regional_requests" {
		return
	}
	for _, key := range []string{"forwarding_rule_name", "target_proxy_name", "url_map_name"} {
		if !unredactedIdentity(resource.Labels[key]) || len(resource.Labels[key]) > 256 {
			return
		}
	}
	region := "global"
	if resource.Type == "http_external_regional_lb_rule" {
		region = resource.Labels["region"]
		if !unredactedIdentity(region) || len(region) > 128 {
			return
		}
	}
	var request struct {
		URL      string `json:"requestUrl"`
		Remote   string `json:"remoteIp"`
		Server   string `json:"serverIp"`
		Protocol string `json:"protocol"`
		Status   int    `json:"status"`
	}
	if json.Unmarshal(raw.HTTP, &request) != nil || len(request.URL) > 8192 || len(request.Remote) > 128 || len(request.Server) > 128 || request.Status < 100 || request.Status > 599 {
		return
	}
	peer, ok := exposureAddress(request.Remote)
	if !ok {
		return
	}
	if !exposurePublicIP(peer) || request.Status < 200 || request.Status >= 300 {
		event.ExposureChecked, event.ExposureSkipped = true, false
		return
	}
	u, err := url.Parse(request.URL)
	if err != nil || u.User != nil || u.Hostname() == "" || len(u.Hostname()) > 253 || !slices.Contains([]string{"http", "https"}, u.Scheme) {
		return
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return
		}
	}
	var metadata struct {
		Type string `json:"@type"`
		TLS  struct {
			Protocol string `json:"protocol"`
			Cipher   string `json:"cipher"`
		} `json:"tls"`
	}
	if len(raw.JSON) > 0 && json.Unmarshal(raw.JSON, &metadata) != nil {
		return
	}
	if metadata.Type != "" && metadata.Type != "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry" {
		return
	}
	tls := "unknown"
	if u.Scheme == "https" {
		tls = "encrypted"
	}
	if u.Scheme == "http" && slices.Contains([]string{"HTTP/1.0", "HTTP/1.1"}, request.Protocol) && metadata.TLS.Protocol == "" && metadata.TLS.Cipher == "" {
		tls = "cleartext"
	}
	endpointPublic, serverIdentity := false, "frontend"
	if request.Server != "" {
		server, valid := exposureAddress(request.Server)
		if !valid {
			return
		}
		endpointPublic, serverIdentity = exposurePublicIP(server), server.String()
	}
	protocol := "unknown"
	if slices.Contains([]string{"HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0"}, request.Protocol) {
		protocol = "tcp"
	}
	if request.Protocol == "HTTP/3" {
		protocol = "udp"
	}
	endpoint := s.fingerprint("exposure-http-endpoint", project, resource.Labels["project_id"], resource.Type, region, resource.Labels["forwarding_rule_name"], resource.Labels["target_proxy_name"], serverIdentity)
	portKey := s.fingerprint("exposure-port", project, strconv.Itoa(port))
	evidence := ExposureEvidence{Source: "http_lb", Protocol: protocol, Reachability: "http_response", Service: "web", EndpointPublic: endpointPublic, PeerPublic: true, TLS: tls}
	applyExposure(event, evidence, endpoint, portKey, settings)
}
