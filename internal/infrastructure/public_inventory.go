package infrastructure

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/model"
)

const inventoryLimit = 5000
const inventoryByteLimit = 32 << 20

// PublicAddress is provider-neutral inventory metadata, never a log payload or
// evidence that an address is reachable. Prefixes are not enumerated as hosts.
type PublicAddress struct {
	Address   string                  `json:"address"`
	Family    string                  `json:"family"`
	Prefix    bool                    `json:"prefix"`
	Status    string                  `json:"status"`
	Resources []PublicAddressResource `json:"resources"`
}

type PublicAddressResource struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Scope string `json:"scope"`
}

type InventorySource struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Pages  int    `json:"pages"`
}

type PublicInventorySummary struct {
	Revision  uint64            `json:"revision"`
	Status    string            `json:"status"`
	Reason    string            `json:"reason,omitempty"`
	CheckedAt time.Time         `json:"checked_at"`
	StartedAt time.Time         `json:"started_at"`
	IPv4      int               `json:"ipv4"`
	IPv6      int               `json:"ipv6"`
	Prefixes  int               `json:"prefixes"`
	Reserved  int               `json:"reserved"`
	InUse     int               `json:"in_use"`
	Complete  bool              `json:"complete"`
	Sources   []InventorySource `json:"sources"`
}

type publicInventoryRecord struct {
	PublicInventorySummary
	Active          string   `json:"active"`
	Stage           string   `json:"stage"`
	ProjectRevision int      `json:"project_revision"`
	Source          int      `json:"source"`
	Token           string   `json:"token"`
	SeenTokens      []string `json:"seen_tokens"`
	Bytes           int64    `json:"bytes"`
	StageCount      int      `json:"stage_count"`
}

type PublicInventoryView struct {
	Summary PublicInventorySummary `json:"summary"`
	Rows    []PublicAddress        `json:"rows"`
	Total   int                    `json:"total"`
	Page    int                    `json:"page"`
}

type publicInventoryPage struct {
	Rows    []PublicAddress
	Next    string
	Bytes   int64
	Partial bool
}

type publicInventoryReader interface {
	ReadPublicInventory(context.Context, Project, string, string, int64) (publicInventoryPage, error)
}

var inventorySources = []string{"regional_addresses", "global_addresses", "instances", "regional_forwarding", "global_forwarding"}

func (s *Store) inventory(p *bolt.Bucket, id string) (publicInventoryRecord, error) {
	var record publicInventoryRecord
	key := s.fingerprint("public-inventory", id)
	if p.Get([]byte(key)) != nil {
		return record, s.get(p, key, &record)
	}
	record.Status = "not_checked"
	return record, nil
}

func (s *Store) inventoryBusy(p *bolt.Bucket, id string) (bool, error) {
	record, err := s.inventory(p, id)
	if err != nil {
		return false, err
	}
	busy, err := s.tcpScanBusy(p, id)
	if err != nil {
		return false, err
	}
	mapBusy, mapErr := s.mapBusy(p, id)
	return record.Status == "running" || busy || mapBusy, mapErr
}

func (s *Store) beginInventory(id string, resume bool) (Project, publicInventoryRecord, error) {
	var project Project
	var record publicInventoryRecord
	err := s.update(func(root *bolt.Bucket) error {
		p, saved, err := s.project(root, id)
		if err != nil {
			return err
		}
		record, err = s.inventory(p, id)
		if err != nil {
			return err
		}
		if record.Status == "running" {
			return publicError("busy")
		}
		if busy, err := s.tcpScanBusy(p, id); err != nil {
			return err
		} else if busy {
			return tcpError("busy")
		}
		project = saved.Project
		if !resume || record.Status != "interrupted" || record.Stage == "" || record.ProjectRevision != project.Revision {
			if record.Stage != "" {
				if err := p.DeleteBucket([]byte(record.Stage)); err != nil {
					return err
				}
			}
			record.Stage = s.fingerprint("public-inventory-generation", model.NewID())
			if _, err := p.CreateBucket([]byte(record.Stage)); err != nil {
				return err
			}
			record.Source, record.Token, record.SeenTokens, record.Bytes, record.StageCount = 0, "", nil, 0, 0
			record.Sources = make([]InventorySource, len(inventorySources))
			for i, name := range inventorySources {
				record.Sources[i] = InventorySource{Name: name, Status: "pending"}
			}
			record.StartedAt = time.Now().UTC()
		}
		if record.Active == "" {
			if err := s.inventoryCounts(p, &record); err != nil {
				return err
			}
		}
		record.Sources[record.Source].Status = "running"
		record.Status, record.Reason, record.ProjectRevision = "running", "", project.Revision
		record.Revision++
		return s.put(p, s.fingerprint("public-inventory", id), record)
	})
	return project, record, err
}

// Each page and its continuation commit together. A complete generation is
// published in the same transaction that retires the prior generation.
func (s *Store) commitInventory(id string, cursor *publicInventoryRecord, page publicInventoryPage, reason string) error {
	var next publicInventoryRecord
	err := s.update(func(root *bolt.Bucket) error {
		p, project, err := s.project(root, id)
		if err != nil {
			return err
		}
		next, err = s.inventory(p, id)
		if err != nil {
			return err
		}
		if next.Status != "running" || next.Revision != cursor.Revision || project.Revision != next.ProjectRevision {
			return publicError("conflict")
		}
		stage := p.Bucket([]byte(next.Stage))
		if stage == nil || next.Source >= len(next.Sources) {
			return publicError("unavailable")
		}
		for _, row := range page.Rows {
			if !validPublicAddress(row) {
				return publicError("unavailable")
			}
			key := s.fingerprint("public-address", row.Address)
			if stage.Get([]byte(key)) != nil {
				var old PublicAddress
				if err := s.get(stage, key, &old); err != nil {
					return err
				}
				if old.Status == "in_use" || row.Status == "in_use" {
					row.Status = "in_use"
				} else if old.Status != row.Status {
					row.Status = "unknown"
				}
				for _, resource := range old.Resources {
					if !slices.Contains(row.Resources, resource) {
						row.Resources = append(row.Resources, resource)
					}
				}
			} else {
				if next.StageCount >= inventoryLimit {
					reason = "limit"
					break
				}
				next.StageCount++
			}
			if len(row.Resources) > 64 {
				row.Resources = row.Resources[:64]
				reason = "limit"
			}
			if err := s.put(stage, key, row); err != nil {
				return err
			}
		}
		next.Bytes += page.Bytes
		source := &next.Sources[next.Source]
		source.Pages++
		if page.Partial {
			source.Reason = "incomplete"
		}
		if page.Next != "" {
			hash := s.fingerprint("inventory-token", page.Next)
			if len(page.Next) > 16384 || slices.Contains(next.SeenTokens, hash) {
				reason = "invalid_response"
			}
			next.SeenTokens = append(next.SeenTokens, hash)
			if source.Pages >= 20 {
				reason = "limit"
			}
		}
		if next.Bytes >= inventoryByteLimit && page.Next != "" {
			reason = "limit"
		}
		if reason != "" {
			source.Reason = inventoryReason(reason)
		}
		next.Token = page.Next
		if next.Token == "" || reason != "" {
			source.Status = "complete"
			if source.Reason != "" {
				source.Status = "partial"
			}
			next.Source++
			next.Token, next.SeenTokens = "", nil
			if next.Source < len(next.Sources) {
				next.Sources[next.Source].Status = "running"
			}
		}
		if next.Source == len(next.Sources) {
			next.Status = "complete"
			for _, source := range next.Sources {
				if source.Status != "complete" {
					next.Status, next.Reason = "partial", "incomplete"
				}
			}
			if next.Status == "complete" {
				if next.Active != "" {
					if err := p.DeleteBucket([]byte(next.Active)); err != nil {
						return err
					}
				}
				next.Active, next.Stage, next.Complete, next.CheckedAt = next.Stage, "", true, time.Now().UTC()
			}
		}
		if next.Active == "" || next.Status == "complete" {
			if err := s.inventoryCounts(p, &next); err != nil {
				return err
			}
		}
		next.Revision++
		return s.put(p, s.fingerprint("public-inventory", id), next)
	})
	if err == nil {
		*cursor = next
	}
	return err
}

func (s *Store) inventoryCounts(p *bolt.Bucket, record *publicInventoryRecord) error {
	record.IPv4, record.IPv6, record.Prefixes, record.Reserved, record.InUse = 0, 0, 0, 0, 0
	name := record.Active
	if name == "" {
		name = record.Stage
	}
	if name == "" {
		return nil
	}
	bucket := p.Bucket([]byte(name))
	if bucket == nil {
		return publicError("unavailable")
	}
	return bucket.ForEach(func(key, _ []byte) error {
		var row PublicAddress
		if err := s.get(p.Bucket([]byte(name)), string(key), &row); err != nil {
			return err
		}
		if row.Prefix {
			record.Prefixes++
		} else if row.Family == "ipv4" {
			record.IPv4++
		} else {
			record.IPv6++
		}
		if row.Status == "reserved" {
			record.Reserved++
		}
		if row.Status == "in_use" {
			record.InUse++
		}
		return nil
	})
}

func (s *Store) interruptInventory(id string, cursor publicInventoryRecord, reason string) error {
	return s.update(func(root *bolt.Bucket) error {
		p, _, err := s.project(root, id)
		if err != nil {
			return err
		}
		record, err := s.inventory(p, id)
		if err != nil {
			return err
		}
		if record.Status != "running" || record.Revision != cursor.Revision {
			return publicError("conflict")
		}
		record.Status, record.Reason = "interrupted", inventoryReason(reason)
		record.Revision++
		return s.put(p, s.fingerprint("public-inventory", id), record)
	})
}

func (s *Store) PublicInventory(id string, page int, search string) (PublicInventoryView, error) {
	result := PublicInventoryView{Page: max(1, min(page, 200)), Rows: []PublicAddress{}}
	search = strings.ToLower(strings.TrimSpace(search))
	if len(search) > 200 {
		search = search[:200]
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		p, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		record, err := s.inventory(p, id)
		if err != nil {
			return err
		}
		result.Summary = record.PublicInventorySummary
		name := record.Active
		if name == "" {
			name = record.Stage
		}
		if name == "" {
			return nil
		}
		bucket := p.Bucket([]byte(name))
		if bucket == nil {
			return publicError("unavailable")
		}
		return bucket.ForEach(func(key, _ []byte) error {
			var row PublicAddress
			if err := s.get(p.Bucket([]byte(name)), string(key), &row); err != nil {
				return err
			}
			text := row.Address + " " + row.Status
			for _, ref := range row.Resources {
				text += " " + ref.Name + " " + ref.Scope
			}
			if search != "" && !strings.Contains(strings.ToLower(text), search) {
				return nil
			}
			result.Total++
			if result.Total > (result.Page-1)*25 && len(result.Rows) < 25 {
				result.Rows = append(result.Rows, row)
			}
			return nil
		})
	})
	return result, err
}

func inventoryReason(reason string) string {
	if slices.Contains([]string{"permission_denied", "api_disabled", "insufficient_scope", "credentials", "rate_limited", "incomplete", "invalid_response", "limit", "interrupted", "unavailable"}, reason) {
		return reason
	}
	return "unavailable"
}

func validPublicAddress(row PublicAddress) bool {
	address := row.Address
	if prefix, err := netip.ParsePrefix(address); err == nil {
		if !row.Prefix || prefix != prefix.Masked() || prefix.Bits() == prefix.Addr().BitLen() {
			return false
		}
		address = prefix.Addr().String()
	} else if row.Prefix {
		return false
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	if (ip.Is4() && row.Family != "ipv4") || (ip.Is6() && row.Family != "ipv6") {
		return false
	}
	return slices.Contains([]string{"in_use", "reserved", "unknown"}, row.Status) && len(row.Resources) > 0 && len(row.Resources) <= 64
}

func (e *Engine) RefreshPublicInventory(id string, resume bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return publicError("unavailable")
	}
	if e.inventoryJobs == nil {
		e.inventoryJobs = map[string]context.CancelFunc{}
	}
	if len(e.inventoryJobs) >= 2 || e.inventoryJobs[id] != nil {
		return publicError("busy")
	}
	project, cursor, err := e.store.beginInventory(id, resume)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Minute)
	e.inventoryJobs[id] = cancel
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		defer func() { e.mu.Lock(); delete(e.inventoryJobs, id); e.mu.Unlock() }()
		reader, err := e.factory(ctx, project)
		inventory, ok := reader.(publicInventoryReader)
		if err != nil || !ok {
			_ = e.store.interruptInventory(id, cursor, "credentials")
			return
		}
		for cursor.Source < len(inventorySources) {
			if ctx.Err() != nil {
				_ = e.store.interruptInventory(id, cursor, "interrupted")
				return
			}
			page, err := inventory.ReadPublicInventory(ctx, project, inventorySources[cursor.Source], cursor.Token, inventoryByteLimit-cursor.Bytes)
			if ctx.Err() != nil {
				_ = e.store.interruptInventory(id, cursor, "interrupted")
				return
			}
			reason := ""
			if err != nil {
				reason = "unavailable"
				var coded verificationError
				if errors.As(err, &coded) {
					reason = inventoryReason(string(coded))
				}
				if errors.Is(err, errByteLimit) {
					reason = "limit"
				}
				page.Rows, page.Next = nil, ""
			}
			if err := e.store.commitInventory(id, &cursor, page, reason); err != nil {
				_ = e.store.interruptInventory(id, cursor, "unavailable")
				return
			}
		}
	}()
	return nil
}

func (e *Engine) CancelPublicInventory(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel := e.inventoryJobs[id]; cancel != nil {
		cancel()
	}
}
