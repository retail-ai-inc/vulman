package infrastructure

import (
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/model"
)

type tcpScanPlan struct {
	Settings        TCPScanSettings `json:"settings"`
	Addresses       []string        `json:"addresses"`
	ProjectRevision int             `json:"project_revision"`
	Inventory       string          `json:"inventory"`
}

type tcpScanRecord struct {
	TCPScanSummary
	Active          string `json:"active"`
	Stage           string `json:"stage"`
	Inventory       string `json:"inventory"`
	ActiveInventory string `json:"active_inventory"`
}

func (s *Store) tcpScan(p *bolt.Bucket, id string) (tcpScanRecord, error) {
	var record tcpScanRecord
	key := s.fingerprint("tcp-scan", id)
	if p.Get([]byte(key)) == nil {
		record.Current.Status = "not_scanned"
		return record, nil
	}
	return record, s.get(p, key, &record)
}

func (s *Store) tcpScanBusy(p *bolt.Bucket, id string) (bool, error) {
	record, err := s.tcpScan(p, id)
	return record.Current.Status == "running", err
}

func (s *Store) tcpSummary(p *bolt.Bucket, record tcpScanRecord, project Project) (TCPScanSummary, error) {
	inventory, err := s.inventory(p, project.ID)
	if err != nil {
		return TCPScanSummary{}, err
	}
	record.Stale = record.Completed != nil && record.ActiveInventory != inventory.Active
	record.CanResume = record.Current.Status == "interrupted" && record.Stage != "" && record.Inventory == inventory.Active && inventory.Status != "running"
	if record.CanResume {
		var plan tcpScanPlan
		bucket := p.Bucket([]byte(record.Stage))
		if bucket == nil {
			return TCPScanSummary{}, publicError("unavailable")
		}
		if err := s.get(bucket, s.fingerprint("tcp-plan"), &plan); err != nil {
			return TCPScanSummary{}, err
		}
		record.CanResume = plan.ProjectRevision == project.Revision
	}
	return record.TCPScanSummary, nil
}

func (s *Store) TCPScanOptions(id string, resume bool) (TCPScanOptions, error) {
	result := TCPScanOptions{Settings: DefaultTCPScanSettings(), Addresses: []string{}, Resume: resume}
	err := s.db.View(func(tx *bolt.Tx) error {
		p, project, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		record, err := s.tcpScan(p, id)
		if err != nil {
			return err
		}
		if record.Current.Status == "running" {
			return tcpError("busy")
		}
		inventory, err := s.inventory(p, id)
		if err != nil {
			return err
		}
		if inventory.Active == "" || !inventory.Complete || inventory.Status == "running" {
			return tcpError("inventory")
		}
		result.InventoryRevision = inventory.Revision
		result.InventoryCheckedAt = inventory.CheckedAt
		if resume {
			summary, err := s.tcpSummary(p, record, project.Project)
			if err != nil {
				return err
			}
			if !summary.CanResume {
				return tcpError("resume")
			}
			var plan tcpScanPlan
			if err := s.get(p.Bucket([]byte(record.Stage)), s.fingerprint("tcp-plan"), &plan); err != nil {
				return err
			}
			result.Settings, result.Addresses = plan.Settings, plan.Addresses
			return nil
		}
		if record.Current.Settings.Ports != "" {
			result.Settings = record.Current.Settings
		}
		return p.Bucket([]byte(inventory.Active)).ForEach(func(key, _ []byte) error {
			var row PublicAddress
			if err := s.get(p.Bucket([]byte(inventory.Active)), string(key), &row); err != nil {
				return err
			}
			if row.Status == "in_use" && !row.Prefix && validPublicAddress(row) && validTCPAddress(row.Address) {
				result.Addresses = append(result.Addresses, row.Address)
			}
			return nil
		})
	})
	slices.Sort(result.Addresses)
	return result, err
}

func (s *Store) beginTCPScan(id string, input TCPScanInput, resume bool) (tcpScanPlan, tcpScanRecord, error) {
	var plan tcpScanPlan
	var record tcpScanRecord
	if !input.Confirmed {
		return plan, record, tcpError("consent")
	}
	err := s.update(func(root *bolt.Bucket) error {
		p, project, err := s.project(root, id)
		if err != nil {
			return err
		}
		record, err = s.tcpScan(p, id)
		if err != nil {
			return err
		}
		if record.Current.Status == "running" {
			return tcpError("busy")
		}
		inventory, err := s.inventory(p, id)
		if err != nil {
			return err
		}
		if inventory.Active == "" || !inventory.Complete || inventory.Status == "running" {
			return tcpError("inventory")
		}
		if input.InventoryRevision != inventory.Revision {
			return tcpError("inventory")
		}
		if resume {
			summary, err := s.tcpSummary(p, record, project.Project)
			if err != nil {
				return err
			}
			if !summary.CanResume {
				return tcpError("resume")
			}
			if err := s.get(p.Bucket([]byte(record.Stage)), s.fingerprint("tcp-plan"), &plan); err != nil {
				return err
			}
		} else {
			ports, err := parseTCPPorts(&input.Settings)
			if err != nil {
				return err
			}
			addresses, err := normalizeTCPAddresses(input.Addresses)
			if err != nil || len(ports)*len(addresses) > tcpMaxProbes {
				return tcpError("targets")
			}
			active := p.Bucket([]byte(inventory.Active))
			for _, address := range addresses {
				var row PublicAddress
				if active.Get([]byte(s.fingerprint("public-address", address))) == nil {
					return tcpError("targets")
				}
				if err := s.get(active, s.fingerprint("public-address", address), &row); err != nil {
					return err
				}
				if row.Address != address || row.Prefix || row.Status != "in_use" || !validPublicAddress(row) || !validTCPAddress(address) {
					return tcpError("targets")
				}
			}
			if record.Stage != "" {
				if err := p.DeleteBucket([]byte(record.Stage)); err != nil {
					return err
				}
			}
			record.Stage = s.fingerprint("tcp-generation", model.NewID())
			stage, err := p.CreateBucket([]byte(record.Stage))
			if err != nil {
				return err
			}
			plan = tcpScanPlan{Settings: input.Settings, Addresses: addresses, ProjectRevision: project.Revision, Inventory: inventory.Active}
			if err := s.put(stage, s.fingerprint("tcp-plan"), plan); err != nil {
				return err
			}
			record.Inventory = inventory.Active
			record.Current = TCPScanRun{Settings: plan.Settings, Targets: len(addresses), Total: len(addresses) * len(ports), StartedAt: time.Now().UTC()}
		}
		record.Current.Status, record.Current.Reason = "running", ""
		record.Current.FinishedAt = time.Time{}
		record.Revision++
		return s.put(p, s.fingerprint("tcp-scan", id), record)
	})
	return plan, record, err
}

// A contiguous batch and its next cursor share a transaction. Only fixed outcome
// codes and open port numbers persist. No banners, socket payloads or raw errors.
func (s *Store) commitTCPScan(id string, cursor *tcpScanRecord, plan tcpScanPlan, ports []int, results []tcpProbe) error {
	var next tcpScanRecord
	err := s.update(func(root *bolt.Bucket) error {
		p, project, err := s.project(root, id)
		if err != nil {
			return err
		}
		next, err = s.tcpScan(p, id)
		if err != nil {
			return err
		}
		if next.Current.Status != "running" || next.Revision != cursor.Revision || next.Stage != cursor.Stage || project.Revision != plan.ProjectRevision {
			return publicError("conflict")
		}
		if len(results) == 0 || len(results) > 32 || len(ports) == 0 || len(results) > next.Current.Total-next.Current.Processed {
			return publicError("unavailable")
		}
		stage := p.Bucket([]byte(next.Stage))
		if stage == nil {
			return publicError("unavailable")
		}
		changed := map[string]TCPScanResult{}
		for offset, probe := range results {
			index := cursor.Current.Processed + offset
			if probe.Index != index || !slices.Contains([]string{"open", "closed", "timeout", "error"}, probe.State) {
				return publicError("unavailable")
			}
			address := plan.Addresses[index/len(ports)]
			key := s.fingerprint("tcp-result", address)
			row, loaded := changed[key]
			if !loaded {
				row = TCPScanResult{Address: address, Total: len(ports), OpenPorts: []int{}}
			}
			if !loaded && stage.Get([]byte(key)) != nil {
				if err := s.get(stage, key, &row); err != nil {
					return err
				}
			}
			switch probe.State {
			case "open":
				row.OpenPorts = append(row.OpenPorts, ports[index%len(ports)])
				next.Current.Open++
			case "closed":
				row.Closed++
				next.Current.Closed++
			case "timeout":
				row.Timeout++
				next.Current.Timeout++
			case "error":
				row.Errors++
				next.Current.Errors++
			}
			row.Processed++
			row.CheckedAt = time.Now().UTC()
			next.Current.Processed++
			changed[key] = row
		}
		for key, row := range changed {
			if err := s.put(stage, key, row); err != nil {
				return err
			}
		}
		if next.Current.Processed == next.Current.Total {
			next.Current.Status = "complete"
			next.Current.FinishedAt = time.Now().UTC()
			completed := next.Current
			next.Completed = &completed
			if next.Active != "" {
				if err := p.DeleteBucket([]byte(next.Active)); err != nil {
					return err
				}
			}
			next.Active, next.Stage, next.ActiveInventory = next.Stage, "", next.Inventory
		}
		next.Revision++
		return s.put(p, s.fingerprint("tcp-scan", id), next)
	})
	if err == nil {
		*cursor = next
	}
	return err
}

func (s *Store) stopTCPScan(id string, cursor tcpScanRecord, reason string) error {
	return s.update(func(root *bolt.Bucket) error {
		p, _, err := s.project(root, id)
		if err != nil {
			return err
		}
		record, err := s.tcpScan(p, id)
		if err != nil {
			return err
		}
		if record.Current.Status != "running" || record.Revision != cursor.Revision {
			return publicError("conflict")
		}
		if !slices.Contains([]string{"interrupted", "limit", "unavailable"}, reason) {
			reason = "unavailable"
		}
		record.Current.Status, record.Current.Reason = "interrupted", reason
		record.Revision++
		return s.put(p, s.fingerprint("tcp-scan", id), record)
	})
}

func (s *Store) TCPScanResults(id string, page int, search string) (TCPScanView, error) {
	view := TCPScanView{Rows: []TCPScanResult{}, Page: max(1, min(page, 6))}
	search = strings.ToLower(strings.TrimSpace(search))
	if len(search) > 200 {
		search = search[:200]
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		p, project, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		record, err := s.tcpScan(p, id)
		if err != nil {
			return err
		}
		view.Summary, err = s.tcpSummary(p, record, project.Project)
		if err != nil {
			return err
		}
		generation := record.Active
		if generation == "" {
			generation = record.Stage
		}
		if generation == "" {
			return nil
		}
		bucket := p.Bucket([]byte(generation))
		if bucket == nil {
			return publicError("unavailable")
		}
		var plan tcpScanPlan
		if err := s.get(bucket, s.fingerprint("tcp-plan"), &plan); err != nil {
			return err
		}
		for _, address := range plan.Addresses {
			if search != "" && !strings.Contains(strings.ToLower(address), search) {
				continue
			}
			view.Total++
			if view.Total <= (view.Page-1)*25 || len(view.Rows) >= 25 {
				continue
			}
			row := TCPScanResult{Address: address, Total: record.Current.Total / max(1, record.Current.Targets), OpenPorts: []int{}}
			if record.Completed != nil {
				row.Total = record.Completed.Total / max(1, record.Completed.Targets)
			}
			key := s.fingerprint("tcp-result", address)
			if bucket.Get([]byte(key)) != nil {
				if err := s.get(bucket, key, &row); err != nil {
					return err
				}
			}
			view.Rows = append(view.Rows, row)
		}
		return nil
	})
	return view, err
}
