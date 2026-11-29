package infrastructure

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/prioritypreview"
)

type PriorityExposureOption struct {
	prioritypreview.Link
	ProjectName string    `json:"project_name"`
	Resource    string    `json:"resource"`
	Rule        string    `json:"rule"`
	Level       string    `json:"level"`
	CheckedAt   time.Time `json:"checked_at"`
}

func comparePriorityExposure(a, b PriorityExposureOption) int {
	if n := b.CheckedAt.Compare(a.CheckedAt); n != 0 {
		return n
	}
	return cmp.Compare(a.Project+":"+a.Finding, b.Project+":"+b.Finding)
}

// Normalized observations only. Firewall ALLOW is configuration evidence;
// a reported TCP handshake is connection evidence; a successful externally
// sourced HTTP response is service evidence. Inventory addresses and an open
// port on an unrelated host never establish a CVE-to-service association.
func priorityExposureLevel(p projectRecord, f Finding, now time.Time) string {
	// Partial coverage cannot establish absence, but does not invalidate an
	// already observed connection/response. Bind positive evidence to the exact
	// run and frozen settings instead of the project's broad reassessment flag.
	if !priorityExposureRunCurrent(p) || f.ObservedRun != p.Checkpoint.ID || !exposureRule(f.Rule) || f.Exposure == nil || !f.Exposure.valid() || f.LastSeen.IsZero() || f.LastSeen.After(now.Add(5*time.Minute)) || now.Sub(f.LastSeen) >= 24*time.Hour {
		return ""
	}
	switch f.Exposure.Source {
	case "firewall":
		return "configuration"
	case "vpc_flow":
		return "connection"
	case "http_lb":
		return "service"
	}
	return ""
}

func priorityExposureRunCurrent(p projectRecord) bool {
	return p.Checkpoint != nil && p.Checkpoint.Revision == p.Revision && p.Checkpoint.Rules == RulesVersion
}

func (s *Store) exposureScope(p projectRecord) string {
	return s.fingerprint("priority-exposure-scope", p.ID, p.CloudProject, strconv.Itoa(p.Revision))
}

func (s *Store) exposureSource(tx *bolt.Tx, link prioritypreview.Link) (*prioritypreview.Exposure, error) {
	root := tx.Bucket([]byte("infrastructure-v1"))
	if root.Bucket([]byte(s.fingerprint("project", link.Project))) == nil {
		return nil, nil
	}
	bucket, p, err := s.project(root, link.Project)
	if err != nil {
		return nil, err
	}
	if link.Scope != s.exposureScope(p) {
		return nil, nil
	}
	key := s.fingerprint("finding", link.Project, link.Finding)
	findings := bucket.Bucket([]byte("findings"))
	if findings == nil || findings.Get([]byte(key)) == nil {
		return nil, nil
	}
	var stored findingRecord
	if err := s.get(findings, key, &stored); err != nil {
		return nil, err
	}
	if stored.ID != link.Finding {
		return nil, publicError("unavailable")
	}
	level := priorityExposureLevel(p, stored.Finding, time.Now().UTC())
	if level == "" {
		return nil, nil
	}
	return &prioritypreview.Exposure{EvidenceKey: s.fingerprint("priority-exposure-evidence", link.Project, link.Finding, stored.ObservedRun, link.Scope), Level: level, CheckedAt: stored.LastSeen, ProjectName: p.Name, Resource: stored.Resource}, nil
}

func (s *Store) PriorityExposure(link prioritypreview.Link) (*prioritypreview.Exposure, error) {
	var result *prioritypreview.Exposure
	err := s.db.View(func(tx *bolt.Tx) error { var err error; result, err = s.exposureSource(tx, link); return err })
	return result, err
}

// Keep only the newest 200 options; saved selections resolve directly by key
// and are never lost merely because an observation falls outside this list.
func (s *Store) PriorityExposureOptions() ([]PriorityExposureOption, error) {
	options := []PriorityExposureOption{}
	inspected := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		return root.ForEach(func(k, v []byte) error {
			if v != nil || inspected >= 10000 {
				return nil
			}
			bucket := root.Bucket(k)
			var p projectRecord
			if err := s.get(bucket, string(k), &p); err != nil {
				return err
			}
			findings := bucket.Bucket([]byte("findings"))
			if findings == nil || !priorityExposureRunCurrent(p) {
				return nil
			}
			return findings.ForEach(func(k, _ []byte) error {
				if inspected >= 10000 {
					return nil
				}
				inspected++
				var f findingRecord
				if err := s.get(findings, string(k), &f); err != nil {
					return err
				}
				level := priorityExposureLevel(p, f.Finding, time.Now().UTC())
				if level == "" {
					return nil
				}
				option := PriorityExposureOption{Link: prioritypreview.Link{Project: p.ID, Finding: f.ID, Scope: s.exposureScope(p)}, ProjectName: p.Name, Resource: f.Resource, Rule: f.Rule, Level: level, CheckedAt: f.LastSeen}
				index, _ := slices.BinarySearchFunc(options, option, comparePriorityExposure)
				if index >= 200 {
					return nil
				}
				options = slices.Insert(options, index, option)
				if len(options) > 200 {
					options = options[:200]
				}
				return nil
			})
		})
	})
	return options, err
}
