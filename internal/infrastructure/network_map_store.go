package infrastructure

import (
	"errors"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
	"vulman/internal/model"
)

func mapError() error {
	return apperror.New("infra_map_unavailable", "The network map could not be read or saved safely. Refresh or resume it.")
}

func (s *Store) networkMap(p *bolt.Bucket, id string) (mapRecord, error) {
	var record mapRecord
	key := s.fingerprint("network-map", id)
	if p.Get([]byte(key)) != nil {
		if err := s.get(p, key, &record); err != nil {
			return record, err
		}
		if record.Schema != mapSchema || record.Progress.Nodes > mapNodeLimit || record.Progress.Edges > mapEdgeLimit || record.Progress.Records > mapEventLimit || record.Progress.Bytes > mapByteLimit || len(record.Token) > 16384 || len(record.SeenTokens) > 256 || !validMapCoverageProgress(record.Coverage, record.Progress) || !validMapSnapshots(record) {
			return record, mapError()
		}
	} else {
		record.Schema = mapSchema
		record.Status = "not_checked"
		record.Inventory = "not_checked"
		record.Logs = "not_checked"
	}
	return record, nil
}

func mapSummary(record mapRecord, revision int) NetworkMapSummary {
	summary := record.NetworkMapSummary
	summary.Stale = record.ProjectRevision != 0 && record.ProjectRevision != revision
	summary.CanResume = record.Status == "interrupted" && record.Stage != "" && !summary.Stale && record.Run.Rules == RulesVersion && time.Since(record.Run.To) < 72*time.Hour
	return summary
}

func (s *Store) mapBusy(p *bolt.Bucket, id string) (bool, error) {
	r, err := s.networkMap(p, id)
	return r.Status == "running", err
}

func (s *Store) beginMap(id string, resume bool) (Project, mapRecord, error) {
	var project Project
	var record mapRecord
	err := s.update(func(root *bolt.Bucket) error {
		p, saved, err := s.project(root, id)
		if err != nil {
			return err
		}
		record, err = s.networkMap(p, id)
		if err != nil {
			return err
		}
		if busy, err := s.inventoryBusy(p, id); err != nil {
			return err
		} else if busy || saved.Checkpoint != nil && saved.Checkpoint.Status == "running" {
			return publicError("busy")
		}
		project = saved.Project
		if !resume || !mapSummary(record, project.Revision).CanResume {
			if resume {
				return apperror.New("infra_map_resume_unavailable", "This map update cannot resume. Start a new refresh.")
			}
			if record.Stage != "" && record.Stage != record.Active && p.Bucket([]byte(record.Stage)) != nil {
				if err := p.DeleteBucket([]byte(record.Stage)); err != nil {
					return err
				}
			}
			record.Stage = s.fingerprint("map-generation", id, model.NewID())
			stage, err := p.CreateBucket([]byte(record.Stage))
			if err != nil {
				return err
			}
			for _, name := range []string{"nodes", "edges", "seen"} {
				if _, err := stage.CreateBucket([]byte(name)); err != nil {
					return err
				}
			}
			now := time.Now().UTC()
			record.ProjectRevision = project.Revision
			record.Progress = MapProgress{Phase: "inventory"}
			record.Run = Run{ID: model.NewID(), Rules: RulesVersion, Revision: project.Revision, From: now.Add(-time.Duration(project.LookbackDays) * 24 * time.Hour), To: now, WindowRules: project.WindowRules, Traffic: project.Traffic, Exposure: project.Exposure, KubernetesRBAC: project.KubernetesRBAC, KubernetesExec: project.KubernetesExec, KubernetesRuntime: project.KubernetesRuntime}
			record.Token, record.SeenTokens = "", nil
			record.Coverage = newMapCoverage(project, record.Run)
			record.TokenAt = now
			record.Inventory, record.Logs = "pending", "pending"
		}
		if record.Input == "" || !resume {
			record.Input = s.mapComparisonInput(project)
		}
		record.Status, record.Reason = "running", ""
		if record.Coverage != nil {
			record.Coverage.Stop = "running"
		}
		record.Revision++
		return s.put(p, s.fingerprint("network-map", id), record)
	})
	return project, record, err
}

// A graph page, dedup markers and the frozen ingestion cursor commit together.
// The active generation remains readable throughout download and recovery.
func (s *Store) commitMap(id string, cursor *mapRecord, batch mapBatch, nextToken string, downloaded int64, events []Event, reason string) error {
	var next mapRecord
	stop := reason
	if mapLimitReason(reason) {
		reason = "limit"
	}
	err := s.update(func(root *bolt.Bucket) error {
		p, project, err := s.project(root, id)
		if err != nil {
			return err
		}
		next, err = s.networkMap(p, id)
		if err != nil {
			return err
		}
		if next.Status != "running" || next.Revision != cursor.Revision || next.Stage != cursor.Stage || project.Revision != next.ProjectRevision {
			return publicError("conflict")
		}
		if len(nextToken) > 16384 || downloaded < 0 || downloaded > mapByteLimit-next.Progress.Bytes {
			return mapError()
		}
		stage := p.Bucket([]byte(next.Stage))
		if stage == nil {
			return mapError()
		}
		if next.Progress.Phase == "inventory" {
			if err := s.mergeMapInventory(stage, id, &next, batch); err != nil {
				return err
			}
		} else {
			if len(events) > 250 {
				return mapError()
			}
			for _, raw := range events {
				if raw.Timestamp.Before(next.Run.From) || !raw.Timestamp.Before(next.Run.To) || !strings.HasPrefix(raw.LogName, "projects/"+project.CloudProject+"/logs/") {
					return mapError()
				}
				seen := stage.Bucket([]byte("seen"))
				key := s.fingerprint("map-seen", next.Run.ID, s.eventKeyForRun(id, next.Run, raw))
				if seen.Get([]byte(key)) != nil {
					continue
				}
				if next.Progress.Records >= min(project.MaxEvents, mapEventLimit) {
					reason = "limit"
					stop = "event_limit"
					break
				}
				mapped := s.mapFlowBatch(id, next.Run, raw)
				if err := s.mergeMapBatch(stage, next.Stage, &next.Progress, mapped); err != nil {
					return err
				}
				next.Coverage.addLog(raw, mapped)
				if err := s.put(seen, key, true); err != nil {
					return err
				}
				next.Progress.Records++
			}
		}
		next.Progress.Bytes += downloaded
		next.Progress.Pages++
		if nextToken != "" {
			fingerprint := s.fingerprint("map-page-token", next.Progress.Phase, nextToken)
			if slices.Contains(next.SeenTokens, fingerprint) || len(next.SeenTokens) >= 256 {
				return mapError()
			}
			next.SeenTokens = append(next.SeenTokens, fingerprint)
		}
		next.Token, next.TokenAt = nextToken, time.Now().UTC()
		if next.Progress.Bytes >= min(int64(project.MaxMiB)<<20, int64(mapByteLimit)) || next.Progress.Records >= min(project.MaxEvents, mapEventLimit) || next.Progress.Pages >= 256 {
			reason = "limit"
			switch {
			case next.Progress.Bytes >= min(int64(project.MaxMiB)<<20, int64(mapByteLimit)):
				stop = "byte_limit"
			case next.Progress.Records >= min(project.MaxEvents, mapEventLimit):
				stop = "event_limit"
			default:
				stop = "page_limit"
			}
		}
		if next.Coverage != nil && reason == "limit" {
			next.Coverage.Stop = stop
		}
		if next.Progress.Phase == "inventory" && reason == "partial" && nextToken != "" {
			next.Inventory = "partial"
			reason = ""
		}
		if next.Progress.Phase == "inventory" && (nextToken == "" || reason != "") {
			if next.Inventory != "partial" {
				next.Inventory = "complete"
			}
			if reason != "" {
				next.Inventory = reason
			}
			next.Progress.Phase = "logs"
			next.Token, next.SeenTokens = "", nil
			// Missing inventory permissions never invent ownership; observed IP edges
			// can still be collected independently under the selected log sources.
			if reason != "limit" {
				reason = ""
			}
			if networkMapLogFilter(project.Project, next.Run) == "" {
				next.Logs = "disabled"
				reason = "disabled"
			}
		} else if next.Progress.Phase == "logs" && (nextToken == "" || reason != "") {
			next.Logs = "complete"
			if reason != "" {
				next.Logs = reason
			}
		}
		if reason == "limit" {
			next.Logs = "limit"
		}
		if next.Progress.Phase == "logs" && next.Logs != "pending" && next.Logs != "running" || reason == "limit" {
			if err := s.publishMap(p, &next); err != nil {
				return err
			}
		}
		next.Revision++
		if !validMapCoverageProgress(next.Coverage, next.Progress) || !validMapSnapshots(next) {
			return mapError()
		}
		return s.put(p, s.fingerprint("network-map", id), next)
	})
	if err == nil {
		*cursor = next
	}
	return err
}

func (s *Store) mergeMapBatch(stage *bolt.Bucket, generation string, progress *MapProgress, batch mapBatch) error {
	nodes, edges := stage.Bucket([]byte("nodes")), stage.Bucket([]byte("edges"))
	for _, node := range batch.Nodes {
		if !validMapNode(node) {
			return mapError()
		}
		if nodes.Get([]byte(s.mapValueKey(generation, "nodes", node.ID))) == nil {
			if progress.Nodes >= mapNodeLimit {
				return errors.Join(errMapCapacity, errMapNodeLimit)
			}
			progress.Nodes++
		} else {
			var old MapNode
			if err := s.get(nodes, s.mapValueKey(generation, "nodes", node.ID), &old); err != nil {
				return err
			}
			if old.Source == "inventory" && (node.Source != "inventory" || old.Scope != "" && node.Scope == "") {
				continue
			}
			if old.AsOf.After(node.AsOf) {
				continue
			}
		}
		if err := s.put(nodes, s.mapValueKey(generation, "nodes", node.ID), node); err != nil {
			return err
		}
	}
	for _, edge := range batch.Edges {
		if !validMapEdge(edge) || nodes.Get([]byte(s.mapValueKey(generation, "nodes", edge.From))) == nil || nodes.Get([]byte(s.mapValueKey(generation, "nodes", edge.To))) == nil {
			return mapError()
		}
		if edges.Get([]byte(s.mapValueKey(generation, "edges", edge.ID))) != nil {
			var old MapEdge
			if err := s.get(edges, s.mapValueKey(generation, "edges", edge.ID), &old); err != nil {
				return err
			}
			if edge.FirstSeen.Before(old.FirstSeen) {
				old.FirstSeen = edge.FirstSeen
			}
			if edge.LastSeen.After(old.LastSeen) {
				old.LastSeen = edge.LastSeen
			}
			old.Records += edge.Records
			old.Bytes += edge.Bytes
			old.BytesKnown = old.BytesKnown && edge.BytesKnown
			edge = old
		} else {
			if progress.Edges >= mapEdgeLimit {
				return errors.Join(errMapCapacity, errMapEdgeLimit)
			}
			progress.Edges++
		}
		if err := s.put(edges, s.mapValueKey(generation, "edges", edge.ID), edge); err != nil {
			return err
		}
	}
	progress.Skipped += batch.Skipped
	return nil
}

var errMapCapacity = errors.New("network map capacity reached")
var errMapNodeLimit = errors.New("network map node limit reached")
var errMapEdgeLimit = errors.New("network map edge limit reached")

func (s *Store) mergeMapInventory(stage *bolt.Bucket, id string, next *mapRecord, batch mapBatch) error {
	if len(batch.Assets) == 0 {
		batch = s.mapInventoryIDs(batch)
		if err := s.mergeMapBatch(stage, next.Stage, &next.Progress, batch); err != nil {
			return err
		}
		next.Coverage.addInventory(batch)
		return nil
	}
	if len(batch.Assets) > mapAssetPageSize {
		return mapError()
	}
	seen := stage.Bucket([]byte("seen"))
	for _, asset := range batch.Assets {
		if asset.Key == "" || len(asset.Key) > 4096 {
			return mapError()
		}
		key := s.fingerprint("map-inventory-seen", id, next.Run.ID, asset.Key)
		if seen.Get([]byte(key)) != nil {
			continue
		}
		mapped := mapBatch{Nodes: asset.Nodes, Edges: asset.Edges, InventoryCounts: &MapSourceCounts{Read: 1, Mapped: 1}}
		if asset.SkipReason != "" {
			if !slices.Contains(mapSkipReasons, asset.SkipReason) {
				return mapError()
			}
			mapped.Skipped = 1
			mapped.InventoryCounts.Mapped, mapped.InventoryCounts.Skipped = 0, 1
			mapped.SkipCounts = map[string]int{asset.SkipReason: 1}
		}
		mapped = s.mapInventoryIDs(mapped)
		if err := s.mergeMapBatch(stage, next.Stage, &next.Progress, mapped); err != nil {
			return err
		}
		next.Coverage.addInventory(mapped)
		if err := s.put(seen, key, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) publishMap(p *bolt.Bucket, next *mapRecord) error {
	old, obsolete := next.Active, next.Previous
	previous := next.Snapshot
	next.Active, next.Stage = next.Stage, ""
	next.Nodes, next.Edges = next.Progress.Nodes, next.Progress.Edges
	next.From, next.To = next.Run.From, next.Run.To
	next.PublishedAt = time.Now().UTC()
	next.Complete = next.Inventory == "complete" && next.Logs == "complete" && next.Progress.Skipped == 0
	next.Status = "partial"
	if next.Complete {
		next.Status = "complete"
	}
	if !next.Complete {
		next.Reason = "coverage"
	}
	if next.Coverage != nil && !mapLimitReason(next.Coverage.Stop) {
		next.Coverage.Stop = "complete"
		if next.Progress.Skipped > 0 {
			next.Coverage.Stop = "skipped_entries"
		} else if !next.Complete {
			next.Coverage.Stop = "source_coverage"
		}
	}
	next.Token, next.SeenTokens = "", nil
	next.Progress.Phase = "done"
	next.Snapshot = mapPublishedSnapshot(*next)
	next.Previous, next.Baseline = "", nil
	if old != "" && previous != nil {
		next.Previous, next.Baseline = old, previous
	}
	stage := p.Bucket([]byte(next.Active))
	if stage == nil {
		return mapError()
	}
	if stage.Bucket([]byte("seen")) != nil {
		if err := stage.DeleteBucket([]byte("seen")); err != nil {
			return err
		}
	}
	for _, generation := range []string{old, obsolete} {
		if generation != "" && generation != next.Active && generation != next.Previous && p.Bucket([]byte(generation)) != nil {
			if err := p.DeleteBucket([]byte(generation)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) interruptMap(id string, cursor mapRecord, reason string) error {
	return s.update(func(root *bolt.Bucket) error {
		p, _, err := s.project(root, id)
		if err != nil {
			return err
		}
		next, err := s.networkMap(p, id)
		if err != nil {
			return err
		}
		if next.Stage != cursor.Stage || next.Status != "running" {
			return nil
		}
		next.Status, next.Reason = "interrupted", reason
		if next.Coverage != nil {
			next.Coverage.Stop = reason
			if !slices.Contains(mapCoverageStops, reason) {
				next.Coverage.Stop = "unavailable"
			}
		}
		next.Revision++
		return s.put(p, s.fingerprint("network-map", id), next)
	})
}

func (s *Store) NetworkMap(id string) (NetworkMapView, error) {
	result := NetworkMapView{Schema: mapSchema, Nodes: []MapNode{}, Edges: []MapEdge{}}
	err := s.db.View(func(tx *bolt.Tx) error {
		p, project, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		record, err := s.networkMap(p, id)
		if err != nil {
			return err
		}
		result.Summary = mapSummary(record, project.Revision)
		if record.Active == "" {
			return nil
		}
		result.Nodes, result.Edges, err = s.readMapGeneration(p, record.Active)
		if err != nil {
			return err
		}
		result.Changes = &MapChanges{Version: 1, Status: "baseline_unavailable", Current: record.Snapshot}
		if record.Snapshot != nil && (len(result.Nodes) != record.Snapshot.Nodes || len(result.Edges) != record.Snapshot.Edges) {
			return mapError()
		}
		if record.Previous != "" {
			nodes, edges, err := s.readMapGeneration(p, record.Previous)
			if err != nil {
				return err
			}
			if len(nodes) != record.Baseline.Nodes || len(edges) != record.Baseline.Edges {
				return mapError()
			}
			result.Changes = compareMapSnapshots(record.Baseline, record.Snapshot, nodes, edges, result.Nodes, result.Edges)
		}
		return nil
	})
	return result, err
}

func (s *Store) mapValueKey(generation string, kind, id string) string {
	return s.fingerprint("map-record", generation, kind, id)
}

func (s *Store) resetMapToken(id string, cursor *mapRecord) error {
	var next mapRecord
	err := s.update(func(root *bolt.Bucket) error {
		p, _, err := s.project(root, id)
		if err != nil {
			return err
		}
		next, err = s.networkMap(p, id)
		if err != nil {
			return err
		}
		if next.Revision != cursor.Revision || next.Status != "running" || next.Stage != cursor.Stage {
			return publicError("conflict")
		}
		next.Token, next.SeenTokens = "", nil
		next.Revision++
		return s.put(p, s.fingerprint("network-map", id), next)
	})
	if err == nil {
		*cursor = next
	}
	return err
}
