package infrastructure

import (
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Publication metadata is separate from the mutable ingestion cursor. Refresh,
// cancellation and restart cannot change the meaning of the last comparison.
// Two bounded graph generations are retained; there is no raw provider data.
type MapSnapshot struct {
	PublishedAt time.Time    `json:"published_at"`
	From        time.Time    `json:"from"`
	To          time.Time    `json:"to"`
	Inventory   string       `json:"inventory"`
	Logs        string       `json:"logs"`
	Coverage    *MapCoverage `json:"coverage,omitempty"`
	Input       string       `json:"input"`
	Nodes       int          `json:"nodes"`
	Edges       int          `json:"edges"`
}

type MapChanges struct {
	Version             int             `json:"version"`
	Status              string          `json:"status"`
	Previous            *MapSnapshot    `json:"previous,omitempty"`
	Current             *MapSnapshot    `json:"current,omitempty"`
	InventoryComparable bool            `json:"inventory_comparable"`
	LogsComparable      bool            `json:"logs_comparable"`
	Nodes               []MapNodeChange `json:"nodes,omitempty"`
	Edges               []MapEdgeChange `json:"edges,omitempty"`
}

type MapNodeChange struct {
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	Comparable bool     `json:"comparable"`
	Fields     []string `json:"fields,omitempty"`
	Before     *MapNode `json:"before,omitempty"`
	After      *MapNode `json:"after,omitempty"`
}

type MapEdgeChange struct {
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	Comparable bool     `json:"comparable"`
	Fields     []string `json:"fields,omitempty"`
	Before     *MapEdge `json:"before,omitempty"`
	After      *MapEdge `json:"after,omitempty"`
}

func (s *Store) mapComparisonInput(p Project) string {
	// Freeze the effective source set, not UI order or unrelated rule settings.
	c := newMapCoverage(p, Run{})
	sources := make([]string, 0, len(c.Sources))
	for source := range c.Sources {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	return s.fingerprint("map-comparison-1", p.CloudProject, strconv.Itoa(p.LookbackDays), strings.Join(sources, ","))
}

func mapPublishedSnapshot(record mapRecord) *MapSnapshot {
	snapshot := &MapSnapshot{PublishedAt: record.PublishedAt, From: record.From, To: record.To, Inventory: record.Inventory, Logs: record.Logs, Input: record.Input, Nodes: record.Nodes, Edges: record.Edges}
	if record.Coverage != nil {
		coverage := *record.Coverage
		coverage.Sources, coverage.Skips = maps.Clone(coverage.Sources), maps.Clone(coverage.Skips)
		snapshot.Coverage = &coverage
	}
	return snapshot
}

func validMapSnapshot(snapshot *MapSnapshot) bool {
	if snapshot == nil || snapshot.PublishedAt.IsZero() || snapshot.From.IsZero() || !snapshot.To.After(snapshot.From) || !validFingerprint(snapshot.Input) {
		return false
	}

	if snapshot.Nodes < 0 || snapshot.Nodes > mapNodeLimit || snapshot.Edges < 0 || snapshot.Edges > mapEdgeLimit || !validMapCoverage(snapshot.Coverage) {
		return false
	}

	if c := snapshot.Coverage; c != nil && (!c.From.Equal(snapshot.From) || !c.To.Equal(snapshot.To)) {
		return false
	}

	states := []string{"complete", "partial", "unavailable", "permission_denied", "disabled", "limit", "api_disabled", "insufficient_scope", "credentials", "rate_limited", "incomplete", "invalid_response", "interrupted"}
	return slices.Contains(states, snapshot.Inventory) && slices.Contains(states, snapshot.Logs)
}

func validMapSnapshots(record mapRecord) bool {
	if record.Input != "" && !validFingerprint(record.Input) {
		return false
	}
	if record.Snapshot != nil && (!validMapSnapshot(record.Snapshot) || record.Active == "") {
		return false
	}
	if current := record.Snapshot; current != nil && (current.Nodes != record.Nodes || current.Edges != record.Edges || !current.PublishedAt.Equal(record.PublishedAt) || !current.From.Equal(record.From) || !current.To.Equal(record.To)) {
		return false
	}

	if record.Previous == "" {
		return record.Baseline == nil
	}
	return validFingerprint(record.Previous) && record.Previous != record.Active && record.Previous != record.Stage && record.Snapshot != nil && validMapSnapshot(record.Baseline)
}

func (s *Store) readMapGeneration(p *bolt.Bucket, generation string) ([]MapNode, []MapEdge, error) {
	nodes, edges := []MapNode{}, []MapEdge{}
	if !validFingerprint(generation) {
		return nil, nil, mapError()
	}
	graph := p.Bucket([]byte(generation))
	if graph == nil || graph.Bucket([]byte("nodes")) == nil || graph.Bucket([]byte("edges")) == nil {
		return nil, nil, mapError()
	}
	ids := map[string]bool{}
	if err := graph.Bucket([]byte("nodes")).ForEach(func(k, v []byte) error {
		var node MapNode
		if v == nil {
			return mapError()
		}
		if err := s.get(graph.Bucket([]byte("nodes")), string(k), &node); err != nil {
			return err
		}
		if !validMapNode(node) || string(k) != s.mapValueKey(generation, "nodes", node.ID) || len(nodes) >= mapNodeLimit || ids[node.ID] {
			return mapError()
		}
		ids[node.ID] = true
		nodes = append(nodes, node)
		return nil
	}); err != nil {
		return nil, nil, err
	}
	err := graph.Bucket([]byte("edges")).ForEach(func(k, v []byte) error {
		var edge MapEdge
		if v == nil {
			return mapError()
		}
		if err := s.get(graph.Bucket([]byte("edges")), string(k), &edge); err != nil {
			return err
		}
		if !validMapEdge(edge) || string(k) != s.mapValueKey(generation, "edges", edge.ID) || len(edges) >= mapEdgeLimit || !ids[edge.From] || !ids[edge.To] {
			return mapError()
		}
		edges = append(edges, edge)
		return nil
	})
	return nodes, edges, err
}

func mapSnapshotCoverage(snapshot *MapSnapshot, inventory bool) bool {
	if snapshot.Coverage == nil {
		return false
	}
	if inventory {
		count, exists := snapshot.Coverage.Sources["inventory"]
		return exists && snapshot.Inventory == "complete" && count.Skipped == 0
	}
	if snapshot.Logs != "complete" {
		return false
	}
	for source, count := range snapshot.Coverage.Sources {
		if source != "inventory" && count.Skipped > 0 {
			return false
		}
	}
	return true
}

func compareMapSnapshots(before, after *MapSnapshot, oldNodes []MapNode, oldEdges []MapEdge, nodes []MapNode, edges []MapEdge) *MapChanges {
	result := &MapChanges{Version: 1, Status: "settings_changed", Previous: before, Current: after}
	if before.Input != after.Input {
		return result
	}

	result.Status = "compared"
	result.InventoryComparable = mapSnapshotCoverage(before, true) && mapSnapshotCoverage(after, true)
	result.LogsComparable = mapSnapshotCoverage(before, false) && mapSnapshotCoverage(after, false)

	priorNodes := make(map[string]MapNode, len(oldNodes))
	for _, node := range oldNodes {
		priorNodes[node.ID] = node
	}
	for _, node := range nodes {
		comparable := result.LogsComparable
		if node.Source == "inventory" {
			comparable = result.InventoryComparable
		}
		old, exists := priorNodes[node.ID]
		if !exists {
			result.Nodes = append(result.Nodes, MapNodeChange{ID: node.ID, Status: "first_observed", Comparable: comparable, After: &node})
		} else {
			fields := mapNodeChangedFields(old, node)
			if len(fields) > 0 {
				if old.Source != node.Source {
					comparable = result.InventoryComparable && result.LogsComparable
				}
				result.Nodes = append(result.Nodes, MapNodeChange{ID: node.ID, Status: "changed", Comparable: comparable, Fields: fields, Before: &old, After: &node})
			}
		}
		delete(priorNodes, node.ID)
	}
	for _, node := range priorNodes {
		comparable := result.LogsComparable
		if node.Source == "inventory" {
			comparable = result.InventoryComparable
		}
		result.Nodes = append(result.Nodes, MapNodeChange{ID: node.ID, Status: "not_observed", Comparable: comparable, Before: &node})
	}

	priorEdges := make(map[string]MapEdge, len(oldEdges))
	for _, edge := range oldEdges {
		priorEdges[edge.ID] = edge
	}
	for _, edge := range edges {
		comparable := result.LogsComparable
		if edge.Kind == "configured" {
			comparable = result.InventoryComparable
		}
		old, exists := priorEdges[edge.ID]
		if !exists {
			result.Edges = append(result.Edges, MapEdgeChange{ID: edge.ID, Status: "first_observed", Comparable: comparable, After: &edge})
		} else {
			fields := mapEdgeChangedFields(old, edge)
			if len(fields) > 0 {
				result.Edges = append(result.Edges, MapEdgeChange{ID: edge.ID, Status: "changed", Comparable: comparable, Fields: fields, Before: &old, After: &edge})
			}
		}
		delete(priorEdges, edge.ID)
	}
	for _, edge := range priorEdges {
		comparable := result.LogsComparable
		if edge.Kind == "configured" {
			comparable = result.InventoryComparable
		}
		result.Edges = append(result.Edges, MapEdgeChange{ID: edge.ID, Status: "not_observed", Comparable: comparable, Before: &edge})
	}

	slices.SortFunc(result.Nodes, func(a, b MapNodeChange) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(result.Edges, func(a, b MapEdgeChange) int { return strings.Compare(a.ID, b.ID) })

	return result
}

func mapNodeChangedFields(a, b MapNode) []string {
	var fields []string
	for _, field := range []struct{ name, a, b string }{{"name", a.Name, b.Name}, {"resource", a.Resource, b.Resource}, {"scope", a.Scope, b.Scope}, {"ip", a.IP, b.IP}, {"cluster", a.Cluster, b.Cluster}, {"namespace", a.Namespace, b.Namespace}, {"source", a.Source, b.Source}} {
		if field.a != field.b {
			fields = append(fields, field.name)
		}
	}

	if a.Public != b.Public {
		fields = append(fields, "public")
	}

	return fields
}

func mapEdgeChangedFields(a, b MapEdge) []string {
	var fields []string
	for _, field := range []struct{ name, a, b string }{{"from", a.From, b.From}, {"to", a.To, b.To}, {"kind", a.Kind, b.Kind}, {"relation", a.Relation, b.Relation}, {"source", a.Source, b.Source}, {"protocol", a.Protocol, b.Protocol}, {"role", a.Role, b.Role}, {"decision", a.Decision, b.Decision}} {
		if field.a != field.b {
			fields = append(fields, field.name)
		}
	}

	if a.Port != b.Port {
		fields = append(fields, "port")
	}
	// Sample counts, byte totals and timestamps vary between windows and do not
	// establish a configuration change. They remain available as dated evidence.

	return fields
}
