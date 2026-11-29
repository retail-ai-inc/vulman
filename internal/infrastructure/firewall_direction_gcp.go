package infrastructure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const firewallDirectionFields = "name,network,creationTimestamp,direction,allowed,denied"

func allowedFirewallDirectionRead(project, method, address string) bool {
	u, err := url.Parse(address)
	if err != nil || !allowedGoogleRead(project, method, address) || method != http.MethodGet || u.Host != "compute.googleapis.com" {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	return err == nil && len(query) == 1 && len(query["fields"]) == 1 && query.Get("fields") == firewallDirectionFields
}

// These references and configuration facts live only in the connector. Persisted
// evidence contains a direction and a fixed provenance classification instead.
type firewallDirectionContext struct {
	reference, logName, direction string
	at                            time.Time
}

type firewallDirectionRecord struct {
	network, direction, action string
	created, checked           time.Time
}

func firewallLogReference(reference string) (network, rule string, valid bool) {
	parts := strings.Split(reference, "/")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "network:") || !strings.HasPrefix(parts[1], "firewall:") {
		return "", "", false
	}
	network, rule = strings.TrimPrefix(parts[0], "network:"), strings.TrimPrefix(parts[1], "firewall:")
	return network, rule, firewallNamePattern.MatchString(network) && firewallNamePattern.MatchString(rule)
}

func (r firewallDirectionRecord) matches(event Event, network, disposition string) bool {
	return r.network == network && (r.direction == "INGRESS" || r.direction == "EGRESS") && !r.created.IsZero() && !r.checked.IsZero() && !event.Timestamp.Before(r.created) && !event.Timestamp.After(r.checked) && (r.action == "ALLOW" && disposition == "ALLOWED" || r.action == "DENY" && disposition == "DENIED")
}

func (g *gcpReader) enrichFirewallDirections(ctx context.Context, p Project, run Run, entries []Event, budget int64) (int64, error) {
	var downloaded int64
	if !networkRun(run.Rules) || !effectiveWindowRules(run.WindowRules).PortScan.Enabled {
		return 0, nil
	}
	limit := p.MaxVerifications
	if limit <= 0 {
		limit = 200
	}
	limit = min(limit, 200)
	cacheRun := p.CloudProject + ":" + run.ID
	for index := range entries {
		event := &entries[index]
		if networkLogKind(event.LogName) != "firewall" || !strings.HasPrefix(event.LogName, "projects/"+p.CloudProject+"/logs/") || event.Timestamp.Before(run.From) || !event.Timestamp.Before(run.To) {
			continue
		}
		var payload struct {
			Disposition string `json:"disposition"`
			Rule        struct {
				Direction string `json:"direction"`
				Reference string `json:"reference"`
			} `json:"rule_details"`
		}
		if json.Unmarshal(event.JSON, &payload) != nil || strings.TrimSpace(payload.Rule.Direction) != "" {
			continue
		}
		network, rule, valid := firewallLogReference(payload.Rule.Reference)
		if !valid || payload.Disposition != "ALLOWED" && payload.Disposition != "DENIED" {
			continue
		}
		g.directionMu.Lock()
		if g.directionRun != cacheRun || g.directionCache == nil {
			g.directionRun, g.directionCache = cacheRun, map[string]firewallDirectionRecord{}
		}
		record, cached := g.directionCache[rule]
		if !cached && len(g.directionCache) < limit {
			g.directionCache[rule] = firewallDirectionRecord{}
		} else if !cached {
			g.directionMu.Unlock()
			continue
		}
		g.directionMu.Unlock()
		if !cached {
			var size int64
			var err error
			record, size, err = g.readFirewallDirection(ctx, p.CloudProject, rule, budget-downloaded)
			downloaded += size
			if ctx.Err() != nil {
				g.directionMu.Lock()
				if g.directionRun == cacheRun {
					delete(g.directionCache, rule)
				}
				g.directionMu.Unlock()
				return downloaded, ctx.Err()
			}
			if err != nil {
				g.directionMu.Lock()
				if g.directionRun == cacheRun {
					delete(g.directionCache, rule)
				}
				g.directionMu.Unlock()
				return downloaded, err
			}
			g.directionMu.Lock()
			if g.directionRun == cacheRun {
				g.directionCache[rule] = record
			}
			g.directionMu.Unlock()
		}
		if record.matches(*event, network, payload.Disposition) {
			event.firewallDirection = &firewallDirectionContext{reference: payload.Rule.Reference, logName: event.LogName, at: event.Timestamp, direction: record.direction}
		}
	}
	return downloaded, nil
}

func (g *gcpReader) readFirewallDirection(ctx context.Context, project, name string, budget int64) (firewallDirectionRecord, int64, error) {
	if budget <= 0 {
		return firewallDirectionRecord{}, 0, errByteLimit
	}
	endpoint := computeEndpoint + project + "/global/firewalls/" + name + "?fields=" + firewallDirectionFields
	status, data, size, err := g.configurationRead(ctx, project, http.MethodGet, endpoint, nil, budget)
	if ctx.Err() != nil {
		return firewallDirectionRecord{}, size, ctx.Err()
	}
	if err == errByteLimit {
		return firewallDirectionRecord{}, size, err
	}
	if err != nil || status != http.StatusOK {
		return firewallDirectionRecord{}, size, nil
	}
	var rule struct {
		Name      string    `json:"name"`
		Network   string    `json:"network"`
		Created   time.Time `json:"creationTimestamp"`
		Direction string    `json:"direction"`
		Allowed   []any     `json:"allowed"`
		Denied    []any     `json:"denied"`
	}
	if json.Unmarshal(data, &rule) != nil || rule.Name != name || rule.Created.IsZero() || rule.Direction != "INGRESS" && rule.Direction != "EGRESS" {
		return firewallDirectionRecord{}, size, nil
	}
	network := ""
	for _, prefix := range []string{"https://www.googleapis.com/compute/v1/", "https://compute.googleapis.com/compute/v1/"} {
		if strings.HasPrefix(rule.Network, prefix+"projects/"+project+"/global/networks/") {
			network = strings.TrimPrefix(rule.Network, prefix+"projects/"+project+"/global/networks/")
		}
	}
	if !firewallNamePattern.MatchString(network) {
		return firewallDirectionRecord{}, size, nil
	}
	action := ""
	if len(rule.Allowed) > 0 && len(rule.Denied) == 0 {
		action = "ALLOW"
	} else if len(rule.Denied) > 0 && len(rule.Allowed) == 0 {
		action = "DENY"
	}
	return firewallDirectionRecord{network: network, direction: rule.Direction, action: action, created: rule.Created, checked: time.Now().UTC()}, size, nil
}
