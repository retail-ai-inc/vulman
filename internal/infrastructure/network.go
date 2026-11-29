package infrastructure

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// NetworkEvidence contains fixed classifications and keyed identities only.
// Addresses, port numbers, packet data, VM names and VPC names never persist.
type NetworkEvidence struct {
	Source          string `json:"source"`
	Protocol        string `json:"protocol"`
	Direction       string `json:"direction"`
	Disposition     string `json:"disposition"`
	DirectionSource string `json:"direction_source,omitempty"`
	Role            string `json:"role,omitempty"`
	RoleSource      string `json:"role_source,omitempty"`
	SourceKey       string `json:"source_fingerprint"`
	DestinationKey  string `json:"destination_fingerprint"`
}

func (e NetworkEvidence) valid() bool {
	if !slices.Contains([]string{"vpc_flow", "firewall"}, e.Source) || !slices.Contains([]string{"tcp", "udp"}, e.Protocol) || !slices.Contains([]string{"ingress", "egress"}, e.Direction) || !validFingerprint(e.SourceKey) || !validFingerprint(e.DestinationKey) {
		return false
	}
	if e.DirectionSource != "" && (e.DirectionSource != "firewall_rule" || e.Source != "firewall") {
		return false
	}
	if !validNetworkRole(e.Role, e.RoleSource) || e.RoleSource == "tcp_connection" && (e.Source != "vpc_flow" || e.Protocol != "tcp") || e.RoleSource == "firewall_connection" && e.Source != "firewall" {
		return false
	}
	return e.Source == "vpc_flow" && slices.Contains([]string{"observed", "dropped"}, e.Disposition) || e.Source == "firewall" && slices.Contains([]string{"allowed", "denied"}, e.Disposition)
}

func networkLogKind(name string) string {
	scope, suffix, found := strings.Cut(name, "/logs/")
	if !found || !strings.HasPrefix(scope, "projects/") || strings.Count(scope, "/") != 1 {
		return ""
	}
	project := strings.TrimPrefix(scope, "projects/")
	if !cloudProjectPattern.MatchString(project) && !projectNumberPattern.MatchString(project) {
		return ""
	}
	decoded, err := url.PathUnescape(suffix)
	if err != nil {
		return ""
	}
	switch decoded {
	case "compute.googleapis.com/vpc_flows", "networkmanagement.googleapis.com/vpc_flows":
		return "vpc_flow"
	case "compute.googleapis.com/firewall":
		return "firewall"
	default:
		return ""
	}
}

type networkVPC struct {
	Project string `json:"project_id"`
	Name    string `json:"vpc_name"`
}

func (s *Store) normalizeNetworkTraffic(project string, event Event, normalized *SecurityEvent) {
	s.normalizeNetworkTrafficVersion(project, event, normalized, 3)
}

func (s *Store) normalizeNetworkTrafficVersion(project string, event Event, normalized *SecurityEvent, policy int) {
	kind := networkLogKind(event.LogName)
	if kind == "" {
		return
	}
	normalized.NetworkSkipped = true
	var resource struct {
		Type   string            `json:"type"`
		Labels map[string]string `json:"labels"`
	}
	var payload struct {
		Connection struct {
			Source      string          `json:"src_ip"`
			Destination string          `json:"dest_ip"`
			Port        int             `json:"dest_port"`
			SourcePort  json.RawMessage `json:"src_port"`
			Protocol    int             `json:"protocol"`
		} `json:"connection"`
		Reporter            string          `json:"reporter"`
		ConnectionDirection json.RawMessage `json:"connection_direction"`
		Disposition         string          `json:"disposition"`
		SourceVPC           networkVPC      `json:"src_vpc"`
		DestVPC             networkVPC      `json:"dest_vpc"`
		VPC                 networkVPC      `json:"vpc"`
		Rule                struct {
			Direction string `json:"direction"`
			Reference string `json:"reference"`
		} `json:"rule_details"`
	}
	if json.Unmarshal(event.JSON, &payload) != nil || json.Unmarshal(event.Resource, &resource) != nil || !slices.Contains([]string{"gce_subnetwork", "vpc_flow_logs_config"}, resource.Type) {
		return
	}
	source, srcErr := netip.ParseAddr(payload.Connection.Source)
	destination, destErr := netip.ParseAddr(payload.Connection.Destination)
	if srcErr != nil || destErr != nil || source.Zone() != "" || destination.Zone() != "" {
		return
	}
	source, destination = source.Unmap(), destination.Unmap()
	if source.IsUnspecified() || destination.IsUnspecified() || source.IsMulticast() || destination.IsMulticast() || source == destination || source.Is4() != destination.Is4() || payload.Connection.Port < 1 || payload.Connection.Port > 65535 {
		return
	}
	protocol := map[int]string{6: "tcp", 17: "udp"}[payload.Connection.Protocol]
	if protocol == "" {
		return
	}
	evidence := NetworkEvidence{Source: kind, Protocol: protocol}
	vpc := payload.VPC
	if kind == "vpc_flow" {
		switch payload.Reporter {
		case "SRC", "SRC_GATEWAY":
			evidence.Direction, vpc = "egress", payload.SourceVPC
		case "DEST", "DEST_GATEWAY":
			evidence.Direction, vpc = "ingress", payload.DestVPC
		default:
			return
		}
		evidence.Disposition = "observed"
		if payload.Disposition == "DROPPED" {
			evidence.Disposition = "dropped"
		} else if payload.Disposition != "" {
			return
		}
	} else {
		evidence.Direction = strings.ToLower(strings.TrimSpace(payload.Rule.Direction))
		if evidence.Direction == "" && event.firewallDirection != nil {
			context := event.firewallDirection
			if context.reference == payload.Rule.Reference && context.logName == event.LogName && context.at.Equal(event.Timestamp) {
				evidence.Direction, evidence.DirectionSource = strings.ToLower(context.direction), "firewall_rule"
			}
		}
		evidence.Disposition = strings.ToLower(payload.Disposition)
	}
	// Prevent overlapping private address spaces in different VPCs from being
	// merged. When optional VPC metadata is absent, use the reporting subnet.
	scope := ""
	if cloudProjectPattern.MatchString(vpc.Project) && unredactedIdentity(vpc.Name) && len(vpc.Name) <= 256 {
		scope = s.fingerprint("network-vpc", project, vpc.Project, vpc.Name)
	} else if resource.Type == "gce_subnetwork" && cloudProjectPattern.MatchString(resource.Labels["project_id"]) && projectNumberPattern.MatchString(resource.Labels["subnetwork_id"]) {
		scope = s.fingerprint("network-subnet", project, resource.Labels["project_id"], resource.Labels["subnetwork_id"])
	}
	if scope == "" {
		return
	}
	evidence.SourceKey = s.fingerprint("network-source", project, scope, source.String())
	evidence.DestinationKey = s.fingerprint("network-destination", project, scope, destination.String())
	if !evidence.valid() {
		return
	}
	normalized.Network, normalized.NetworkKey = &evidence, scope
	normalized.SourceKey = evidence.SourceKey
	normalized.ServiceKey = s.fingerprint("network-service", project, kind, protocol, evidence.Direction, evidence.Disposition)
	normalized.PortKey = s.fingerprint("network-port", project, strconv.Itoa(payload.Connection.Port))
	normalized.NetworkChecked, normalized.NetworkSkipped = true, false
	if policy == 1 {
		normalized.Facts = append(normalized.Facts, "port_scan")
		return
	}

	// Reporter is packet direction, not proof of connection initiation. Only
	// firewall connection records or supported TCP handshake metadata establish
	// an orientation. Never guess using a service port or an ephemeral range.
	var connectionDirection string
	var sourcePort int
	var directionErr error
	if len(payload.ConnectionDirection) != 0 {
		directionErr = json.Unmarshal(payload.ConnectionDirection, &connectionDirection)
	}
	_ = json.Unmarshal(payload.Connection.SourcePort, &sourcePort)
	evidence.Role, evidence.RoleSource = "unknown", "unresolved"
	if kind == "firewall" {
		evidence.Role, evidence.RoleSource = "request", "firewall_connection"
	} else if protocol == "tcp" && (payload.Reporter == "SRC" && connectionDirection == "EGRESS" || payload.Reporter == "DEST" && connectionDirection == "INGRESS") {
		evidence.Role, evidence.RoleSource = "request", "tcp_connection"
	} else if policy >= 3 && protocol == "tcp" && (payload.Reporter == "SRC" && connectionDirection == "INGRESS" || payload.Reporter == "DEST" && connectionDirection == "EGRESS") {
		// Reversed metadata is only a hint. It cannot establish a role by
		// itself; the resolver requires a confirmed reverse five-tuple.
		normalized.networkReplyHint = true
	} else if directionErr != nil || connectionDirection != "" {
		normalized.networkRoleConflict = true
	}
	if sourcePort > 0 && sourcePort <= 65535 {
		sourcePort, destPort := strconv.Itoa(sourcePort), strconv.Itoa(payload.Connection.Port)
		normalized.NetworkFlowKey = s.fingerprint("network-connection", project, scope, protocol, source.String(), sourcePort, destination.String(), destPort)
		normalized.NetworkReverseKey = s.fingerprint("network-connection", project, scope, protocol, destination.String(), destPort, source.String(), sourcePort)
	}
	if evidence.Role == "request" {
		normalized.Facts = append(normalized.Facts, "port_scan")
	}
}
