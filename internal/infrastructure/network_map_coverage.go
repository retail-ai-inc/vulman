package infrastructure

import (
	"slices"
	"time"
)

// Coverage contains closed classifications and aggregate counters only. It is
// encrypted with the graph cursor, never stored as raw provider diagnostics.
type MapCoverage struct {
	Version int                        `json:"version"`
	Stop    string                     `json:"stop"`
	From    time.Time                  `json:"from"`
	To      time.Time                  `json:"to"`
	Limits  MapLimits                  `json:"limits"`
	Sources map[string]MapSourceCounts `json:"sources"`
	Skips   map[string]int             `json:"skips"`
}

type MapLimits struct {
	Events  int   `json:"events"`
	Bytes   int64 `json:"bytes"`
	Nodes   int   `json:"nodes"`
	Edges   int   `json:"edges"`
	Pages   int   `json:"pages"`
	Minutes int   `json:"minutes"`
}

type MapSourceCounts struct {
	Read           int       `json:"read"`
	Mapped         int       `json:"mapped"`
	Skipped        int       `json:"skipped"`
	UnknownBackend int       `json:"unknown_backend"`
	First          time.Time `json:"first"`
	Last           time.Time `json:"last"`
}

var mapSkipReasons = []string{"inventory_type", "inventory_identity", "inventory_data", "resource_type", "invalid_payload", "invalid_endpoint", "unsupported_protocol", "invalid_port", "invalid_http_envelope", "invalid_client_address", "non_public_client", "invalid_server_address", "unspecified"}
var mapCoverageStops = []string{"running", "complete", "source_coverage", "skipped_entries", "event_limit", "byte_limit", "page_limit", "node_limit", "edge_limit", "limit", "time_limit", "cancelled", "interrupted", "credentials", "unavailable", "permission_denied", "disabled"}

func newMapCoverage(p Project, run Run) *MapCoverage {
	sources := map[string]MapSourceCounts{"inventory": {}}
	if slices.Contains(p.Sources, "application") || slices.Contains(p.Sources, "vpc_flow") {
		sources["vpc_flow"] = MapSourceCounts{}
	}
	if slices.Contains(p.Sources, "application") || slices.Contains(p.Sources, "firewall") {
		sources["firewall"] = MapSourceCounts{}
	}
	if slices.Contains(p.Sources, "application") {
		sources["http_lb"] = MapSourceCounts{}
	}
	return &MapCoverage{Version: 1, Stop: "running", From: run.From, To: run.To,
		Limits: MapLimits{Events: min(p.MaxEvents, mapEventLimit), Bytes: min(int64(p.MaxMiB)<<20, int64(mapByteLimit)), Nodes: mapNodeLimit, Edges: mapEdgeLimit, Pages: 256, Minutes: min(p.MaxMinutes, 5)}, Sources: sources, Skips: map[string]int{}}
}

func validMapCoverage(c *MapCoverage) bool {
	if c == nil {
		return true
	}
	if c.Version != 1 || !slices.Contains(mapCoverageStops, c.Stop) || c.From.IsZero() || !c.To.After(c.From) || c.Limits.Events < 1 || c.Limits.Events > mapEventLimit || c.Limits.Bytes < 1 || c.Limits.Bytes > mapByteLimit || c.Limits.Nodes != mapNodeLimit || c.Limits.Edges != mapEdgeLimit || c.Limits.Pages != 256 || c.Limits.Minutes < 1 || c.Limits.Minutes > 5 || c.Sources == nil || c.Skips == nil || len(c.Sources) > 5 || len(c.Skips) > len(mapSkipReasons) {
		return false
	}
	for source, count := range c.Sources {
		if !slices.Contains([]string{"inventory", "vpc_flow", "firewall", "http_lb", "other"}, source) || count.Read < 0 || count.Read > mapEventLimit+1280 || count.Mapped < 0 || count.Skipped < 0 || count.Mapped+count.Skipped != count.Read || count.UnknownBackend < 0 || count.UnknownBackend > count.Mapped || source != "http_lb" && count.UnknownBackend != 0 {
			return false
		}
		if source != "inventory" && count.Read > 0 && (count.First.IsZero() || count.First.Before(c.From) || !count.Last.Before(c.To) || count.Last.Before(count.First)) {
			return false
		}
	}
	for reason, count := range c.Skips {
		if !slices.Contains(mapSkipReasons, reason) || count < 0 || count > mapEventLimit+1280 {
			return false
		}
	}
	return true
}

func validMapCoverageProgress(c *MapCoverage, progress MapProgress) bool {
	if !validMapCoverage(c) {
		return false
	}
	if c == nil {
		return true
	}
	if _, exists := c.Sources["inventory"]; !exists {
		return false
	}
	read, skipped, reasons := 0, 0, 0
	for source, count := range c.Sources {
		if source != "inventory" {
			read += count.Read
		}
		skipped += count.Skipped
	}
	for _, count := range c.Skips {
		reasons += count
	}
	return read == progress.Records && skipped == progress.Skipped && reasons == skipped
}

func mapSkipped(reason string) mapBatch { return mapBatch{Skipped: 1, SkipReason: reason} }

func mapLimitReason(reason string) bool {
	return slices.Contains([]string{"limit", "event_limit", "byte_limit", "page_limit", "node_limit", "edge_limit"}, reason)
}

func mapLogCoverageSource(raw Event) string {
	if source := networkLogKind(raw.LogName); source != "" {
		return source
	}
	if raw.HTTP != nil {
		return "http_lb"
	}
	return "other"
}

func (c *MapCoverage) addSkip(reason string, count int) {
	if !slices.Contains(mapSkipReasons, reason) {
		reason = "unspecified"
	}
	c.Skips[reason] += count
}

func (c *MapCoverage) addInventory(batch mapBatch) {
	if c == nil {
		return
	}
	count := c.Sources["inventory"]
	if batch.InventoryCounts != nil {
		count.Read += batch.InventoryCounts.Read
		count.Mapped += batch.InventoryCounts.Mapped
		count.Skipped += batch.InventoryCounts.Skipped
	} else {
		// Custom adapters may not supply asset counts. Never infer them from
		// graph nodes: one resource can produce several nodes and links.
		count.Read += batch.Skipped
		count.Skipped += batch.Skipped
	}
	c.Sources["inventory"] = count
	accounted := 0
	for reason, number := range batch.SkipCounts {
		c.addSkip(reason, number)
		accounted += number
	}
	if accounted < batch.Skipped {
		c.addSkip("unspecified", batch.Skipped-accounted)
	}
}

func (c *MapCoverage) addLog(raw Event, batch mapBatch) {
	if c == nil {
		return
	}
	source := mapLogCoverageSource(raw)
	count := c.Sources[source]
	count.Read++
	if batch.Skipped > 0 {
		count.Skipped++
		c.addSkip(batch.SkipReason, 1)
	} else {
		count.Mapped++
	}
	if batch.UnknownBackend {
		count.UnknownBackend++
	}
	if count.First.IsZero() || raw.Timestamp.Before(count.First) {
		count.First = raw.Timestamp
	}
	if raw.Timestamp.After(count.Last) {
		count.Last = raw.Timestamp
	}
	c.Sources[source] = count
}
