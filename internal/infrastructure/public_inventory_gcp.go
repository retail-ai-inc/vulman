package infrastructure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

func inventoryEndpoint(source string) (string, string) {
	base := "nextPageToken,warning(code)"
	switch source {
	case "regional_addresses":
		return "/aggregated/addresses", base + ",unreachables,items/*/warning(code),items/*/addresses(name,address,prefixLength,addressType,status)"
	case "global_addresses":
		return "/global/addresses", base + ",items(name,address,prefixLength,addressType,status)"
	case "instances":
		return "/aggregated/instances", base + ",unreachables,items/*/warning(code),items/*/instances(name,networkInterfaces(accessConfigs(natIP),ipv6AccessConfigs(externalIpv6,externalIpv6PrefixLength)))"
	case "regional_forwarding":
		return "/aggregated/forwardingRules", base + ",unreachables,items/*/warning(code),items/*/forwardingRules(name,IPAddress,loadBalancingScheme)"
	case "global_forwarding":
		return "/global/forwardingRules", base + ",items(name,IPAddress,loadBalancingScheme)"
	}
	return "", ""
}

// Credentials may only be sent to the five fixed Compute list endpoints with
// exact field masks. Resource self-links, target addresses and raw URLs are never followed.
func allowedInventoryRead(project, method, address string) bool {
	u, err := url.Parse(address)
	if err != nil || !cloudProjectPattern.MatchString(project) || u.Scheme != "https" || u.Host != "compute.googleapis.com" || u.User != nil || u.Fragment != "" || u.RawPath != "" || method != http.MethodGet {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for _, source := range inventorySources {
		path, fields := inventoryEndpoint(source)
		if u.Path != "/compute/v1/projects/"+project+path {
			continue
		}
		if !slices.Equal(query["fields"], []string{fields}) || !slices.Equal(query["maxResults"], []string{"100"}) {
			return false
		}
		for key, values := range query {
			if len(values) != 1 {
				return false
			}
			switch key {
			case "fields", "maxResults":
			case "pageToken":
				if len(values[0]) > 16384 {
					return false
				}
			case "returnPartialSuccess":
				if !strings.HasPrefix(path, "/aggregated/") || values[0] != "true" {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return false
}

type gcpInventoryResource struct {
	Name         string `json:"name"`
	Address      string `json:"address"`
	PrefixLength int    `json:"prefixLength"`
	AddressType  string `json:"addressType"`
	Status       string `json:"status"`
	IP           string `json:"IPAddress"`
	Scheme       string `json:"loadBalancingScheme"`
	Interfaces   []struct {
		Access []struct {
			IP string `json:"natIP"`
		} `json:"accessConfigs"`
		IPv6 []struct {
			IP     string `json:"externalIpv6"`
			Prefix int    `json:"externalIpv6PrefixLength"`
		} `json:"ipv6AccessConfigs"`
	} `json:"networkInterfaces"`
}

func (g *gcpReader) ReadPublicInventory(ctx context.Context, p Project, source, token string, budget int64) (publicInventoryPage, error) {
	var result publicInventoryPage
	path, fields := inventoryEndpoint(source)
	if path == "" || len(token) > 16384 {
		return result, verificationError("invalid_response")
	}
	query := url.Values{"fields": {fields}, "maxResults": {"100"}}
	if token != "" {
		query.Set("pageToken", token)
	}
	if strings.HasPrefix(path, "/aggregated/") {
		query.Set("returnPartialSuccess", "true")
	}
	status, data, size, err := g.configurationRead(ctx, p.CloudProject, http.MethodGet, computeEndpoint+p.CloudProject+path+"?"+query.Encode(), nil, budget)
	result.Bytes = size
	if err != nil {
		return result, err
	}
	if status != http.StatusOK {
		return result, verificationError("invalid_response")
	}
	var response struct {
		Items   json.RawMessage `json:"items"`
		Next    string          `json:"nextPageToken"`
		Warning struct {
			Code string `json:"code"`
		} `json:"warning"`
		Unreachables []string `json:"unreachables"`
	}
	if json.Unmarshal(data, &response) != nil || string(data) == "null" || len(response.Next) > 16384 {
		return result, verificationError("invalid_response")
	}
	result.Next = response.Next
	result.Partial = len(response.Unreachables) > 0 || (response.Warning.Code != "" && response.Warning.Code != "NO_RESULTS_ON_PAGE")
	appendResources := func(scope string, resources []gcpInventoryResource) {
		for _, resource := range resources {
			if !firewallNamePattern.MatchString(resource.Name) {
				result.Partial = true
				continue
			}
			ref := PublicAddressResource{Name: resource.Name, Scope: scope}
			add := func(ip string, prefix int, status string) {
				if ip == "" {
					return
				}
				row, ok := inventoryAddress(ip, prefix, status, ref)
				if !ok {
					result.Partial = true
					return
				}
				result.Rows = append(result.Rows, row)
			}
			switch source {
			case "regional_addresses", "global_addresses":
				ref.Kind = "address"
				if resource.AddressType == "INTERNAL" {
					continue
				}
				if resource.AddressType != "EXTERNAL" {
					result.Partial = true
					continue
				}
				status := "unknown"
				if resource.Status == "IN_USE" {
					status = "in_use"
				}
				if resource.Status == "RESERVED" {
					status = "reserved"
				}
				add(resource.Address, resource.PrefixLength, status)
			case "instances":
				ref.Kind = "instance"
				for _, network := range resource.Interfaces {
					for _, access := range network.Access {
						add(access.IP, 0, "in_use")
					}
					for _, access := range network.IPv6 {
						if access.IP != "" && access.Prefix == 0 {
							result.Partial = true
							continue
						}
						add(access.IP, access.Prefix, "in_use")
					}
				}
			case "regional_forwarding", "global_forwarding":
				ref.Kind = "forwarding_rule"
				if strings.HasPrefix(resource.Scheme, "INTERNAL") {
					continue
				}
				if !slices.Contains([]string{"EXTERNAL", "EXTERNAL_MANAGED"}, resource.Scheme) {
					result.Partial = true
					continue
				}
				add(resource.IP, 0, "in_use")
			}
		}
	}
	if strings.HasPrefix(path, "/global/") {
		var resources []gcpInventoryResource
		if len(response.Items) > 0 && json.Unmarshal(response.Items, &resources) != nil {
			return result, verificationError("invalid_response")
		}
		appendResources("global", resources)
	} else {
		var scopes map[string]struct {
			Addresses  []gcpInventoryResource `json:"addresses"`
			Instances  []gcpInventoryResource `json:"instances"`
			Forwarding []gcpInventoryResource `json:"forwardingRules"`
			Warning    struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if len(response.Items) > 0 && json.Unmarshal(response.Items, &scopes) != nil {
			return result, verificationError("invalid_response")
		}
		for scope, resources := range scopes {
			// Global resources are queried separately with their own permissions.
			if scope == "global" {
				continue
			}
			parts := strings.Split(scope, "/")
			if len(parts) != 2 || !slices.Contains([]string{"regions", "zones"}, parts[0]) || !firewallNamePattern.MatchString(parts[1]) {
				result.Partial = true
				continue
			}
			if resources.Warning.Code != "" && resources.Warning.Code != "NO_RESULTS_ON_PAGE" {
				result.Partial = true
			}
			switch source {
			case "regional_addresses":
				appendResources(scope, resources.Addresses)
			case "instances":
				appendResources(scope, resources.Instances)
			case "regional_forwarding":
				appendResources(scope, resources.Forwarding)
			}
		}
	}
	return result, nil
}

func inventoryAddress(address string, bits int, status string, resource PublicAddressResource) (PublicAddress, bool) {
	row := PublicAddress{Status: status, Resources: []PublicAddressResource{resource}}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		prefix, prefixErr := netip.ParsePrefix(address)
		if prefixErr != nil {
			return row, false
		}
		ip, bits = prefix.Addr(), prefix.Bits()
		if bits == 0 {
			return row, false
		}
	}
	row.Address, row.Family = ip.String(), "ipv6"
	if ip.Is4() {
		row.Family = "ipv4"
	}
	if bits < 0 || bits > ip.BitLen() {
		return row, false
	}
	if bits > 0 && bits < ip.BitLen() {
		row.Address = netip.PrefixFrom(ip, bits).Masked().String()
		row.Prefix = true
	}
	return row, validPublicAddress(row)
}
