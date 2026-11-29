package prioritypreview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
)

const ExposureBucket = "priority-exposure-links-v1"

// Link associates one CVE on one saved target with a normalized observation.
// The observation is verified by the adapter; the service association is an
// explicit user assertion, never an inferred same-project/package-name match.
type Link struct {
	CVE     string `json:"cve"`
	Project string `json:"project"`
	Finding string `json:"finding"`
	Scope   string `json:"scope"`
}

type LinkState struct {
	Link
	Status      string    `json:"status"`
	ConfirmedAt time.Time `json:"confirmed_at"`
	ProjectName string    `json:"project_name,omitempty"`
	Resource    string    `json:"resource,omitempty"`
	Level       string    `json:"level,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
}

type Links struct {
	Schema  int         `json:"schema"`
	Binding string      `json:"binding"`
	Items   []LinkState `json:"items"`
}

type ExposureOptions struct {
	Change    *Link
	Confirmed bool
	Binding   string
	Resolve   func(Link) (*Exposure, error)
}

func linkError() error {
	return apperror.New("priority_exposure_invalid", "Choose available exposure evidence and confirm that it belongs to this affected service.")
}

// Binding deliberately invalidates associations after target revisions change.
// A new component version, deployment or assessment needs confirmation again.
func binding(input Input) string {
	data, _ := json.Marshal(struct {
		Kind, Asset, Revision string
		Candidates            []Candidate
	}{input.Kind, input.Asset, input.Revision, input.Candidates})
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// ApplyLinks runs inside the target's preview transaction. Independent encrypted
// links survive preview-cache eviction. Readers/writers authenticate the exact
// project and record location. Any subsequent preview failure rolls back links.
func ApplyLinks(project *bolt.Bucket, key []byte, input *Input, options ExposureOptions, read func(*bolt.Bucket, []byte, any) error, write func(*bolt.Bucket, []byte, any) error) error {
	bucket := project.Bucket([]byte(ExposureBucket))
	var old Links
	if bucket != nil && bucket.Get(key) != nil {
		if err := read(bucket, key, &old); err != nil {
			return err
		}
		if old.Schema != 1 || len(old.Items) > 64 {
			return linkError()
		}
	}
	next := Links{Schema: 1, Binding: binding(*input)}
	if old.Binding == next.Binding {
		next.Items = slices.Clone(old.Items)
	}
	if change := options.Change; change != nil {
		removing := change.Project == "" && change.Finding == "" && change.Scope == ""
		oldItem := slices.ContainsFunc(old.Items, func(item LinkState) bool { return item.CVE == change.CVE })
		if !slices.Contains(IDs(*input), change.CVE) && (!removing || !oldItem) {
			return linkError()
		}
		if removing && old.Binding != "" && old.Binding != next.Binding {
			next.Binding, next.Items = old.Binding, slices.Clone(old.Items)
		}
		next.Items = slices.DeleteFunc(next.Items, func(item LinkState) bool { return item.CVE == change.CVE })
		if change.Project != "" || change.Finding != "" || change.Scope != "" {
			if options.Binding != next.Binding || !options.Confirmed || options.Resolve == nil || !input.Applicable || input.NeedsAnalysis || len(change.Project) > 200 || len(change.Finding) > 300 || len(change.Scope) > 128 {
				return linkError()
			}
			evidence, err := options.Resolve(*change)
			if err != nil {
				return err
			}
			if evidence == nil {
				return linkError()
			}
			confirmedAt := time.Now().UTC()
			if old.Binding == next.Binding {
				for _, item := range old.Items {
					if item.Link == *change {
						confirmedAt = item.ConfirmedAt
					}
				}
			}
			next.Items = append(next.Items, LinkState{Link: *change, ConfirmedAt: confirmedAt})
		}
		slices.SortFunc(next.Items, func(a, b LinkState) int {
			if a.CVE < b.CVE {
				return -1
			}
			if a.CVE > b.CVE {
				return 1
			}
			return 0
		})
		if !reflect.DeepEqual(old, next) {
			var err error
			if bucket == nil {
				bucket, err = project.CreateBucketIfNotExists([]byte(ExposureBucket))
				if err != nil {
					return err
				}
			}
			count := 0
			if err := bucket.ForEach(func(_, _ []byte) error { count++; return nil }); err != nil {
				return err
			}
			if bucket.Get(key) == nil && count >= 256 {
				return apperror.New("priority_exposure_limit", "This project has reached its exposure-link limit. Remove unused links first.")
			}
			if len(next.Items) == 0 {
				return bucket.Delete(key)
			}
			if err := write(bucket, key, next); err != nil {
				return err
			}
		}
	}
	if next.Binding != binding(*input) || old.Binding != "" && old.Binding != next.Binding && options.Change == nil {
		items := next.Items
		if options.Change == nil {
			items = old.Items
		}
		for _, item := range items {
			item.Status = "changed"
			input.ExposureLinks = append(input.ExposureLinks, item)
		}
		return nil
	}
	for _, item := range next.Items {
		item.Status = "unavailable"
		if options.Resolve != nil && input.Applicable && !input.NeedsAnalysis {
			evidence, err := options.Resolve(item.Link)
			if err != nil {
				return err
			}
			if evidence != nil {
				copy := *evidence
				copy.CVE, copy.Asset = item.CVE, input.Asset
				input.Exposures = append(input.Exposures, copy)
				item.Status = "linked"
				item.ProjectName, item.Resource, item.Level, item.ObservedAt = evidence.ProjectName, evidence.Resource, evidence.Level, evidence.CheckedAt
			}
		}
		input.ExposureLinks = append(input.ExposureLinks, item)
	}
	return nil
}
