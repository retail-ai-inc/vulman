package infrastructure

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"
	"vulman/internal/model"
)

const Filename = "vulman-infra.db"
const maxFindings = 5000

// Schema 33 protects encrypted exact-resource identity keys from older writers.
// The atomic metadata upgrade preserves legacy findings and recovery cursors.
const infrastructureSchema = 33

type Store struct {
	db       *bolt.DB
	root     *os.Root
	aead     cipher.AEAD
	indexKey [32]byte
}

type projectRecord struct {
	Project
	Checkpoint         *checkpoint    `json:"checkpoint,omitempty"`
	Counts             map[string]int `json:"counts"`
	VerificationCounts map[string]int `json:"verification_counts,omitempty"`
	ConfirmedCounts    map[string]int `json:"confirmed_counts,omitempty"`
}

type metadata struct {
	Schema           int    `json:"schema"`
	Revision         uint64 `json:"revision"`
	FindingsRevision uint64 `json:"findings_revision"`
}

func Open(dir string, aead cipher.AEAD, indexKey [32]byte) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}

	path := filepath.Join(root.Name(), Filename)
	db, err := bolt.Open(path, 0600, &bolt.Options{
		Timeout: time.Second,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if name != path {
				return nil, publicError("unavailable")
			}

			return root.OpenFile(Filename, flags, mode)
		},
	})
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}

	s := &Store{db: db, root: root, aead: aead, indexKey: indexKey}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("infrastructure-v1"))
		if err != nil {
			return err
		}

		if b.Get([]byte("metadata")) == nil {
			return s.put(b, "metadata", metadata{Schema: infrastructureSchema, Revision: 1})
		}

		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil || (meta.Schema < 1 || meta.Schema > infrastructureSchema) {
			return publicError("unavailable")
		}

		// Older binaries must not resume with the removed credential-discovery
		// mode. Its saved data is removed in this same upgrade transaction.
		removeDiscovery := meta.Schema < 6
		upgradeDetection := meta.Schema < 9
		upgradeNetwork := meta.Schema < 13
		upgradePrefetch := meta.Schema < 14
		upgradeGrouping := meta.Schema < 15
		upgradeRBAC := meta.Schema < 16
		upgradeExec := meta.Schema < 17
		upgradeRuntime := meta.Schema < 18
		upgradeExposure := meta.Schema < 19
		upgradeTraffic := meta.Schema < 20
		upgradeTrafficWindows := meta.Schema < 23
		if meta.Schema < 10 {
			if err := s.retireSecurityCenter(b); err != nil {
				return err
			}
		}
		if meta.Schema < infrastructureSchema {
			if meta.Schema < 27 {
				meta.FindingsRevision++
			}
			meta.Schema = infrastructureSchema
			meta.Revision++
		}

		// Recovery changes only run status; committed findings and cursors survive.
		var recovered []projectRecord
		if err := b.ForEach(func(k, value []byte) error {
			if value != nil {
				return nil
			}

			project := b.Bucket(k)
			var record projectRecord
			if err := s.get(project, string(k), &record); err != nil {
				return err
			}

			if scan, err := s.tcpScan(project, record.ID); err != nil {
				return err
			} else if scan.Current.Status == "running" {
				scan.Current.Status, scan.Current.Reason = "interrupted", "interrupted"
				scan.Revision++
				if err := s.put(project, s.fingerprint("tcp-scan", record.ID), scan); err != nil {
					return err
				}
				meta.Revision++
			}

			if inventory, err := s.inventory(project, record.ID); err != nil {
				return err
			} else if inventory.Status == "running" {
				inventory.Status, inventory.Reason = "interrupted", "interrupted"
				inventory.Revision++
				if err := s.put(project, s.fingerprint("public-inventory", record.ID), inventory); err != nil {
					return err
				}
				meta.Revision++
			}

			if networkMap, err := s.networkMap(project, record.ID); err != nil {
				return err
			} else if networkMap.Status == "running" {
				networkMap.Status, networkMap.Reason = "interrupted", "interrupted"
				if networkMap.Coverage != nil {
					networkMap.Coverage.Stop = "interrupted"
				}
				networkMap.Revision++
				if err := s.put(project, s.fingerprint("network-map", record.ID), networkMap); err != nil {
					return err
				}
				meta.Revision++
			}
			if removeDiscovery {
				identity := s.fingerprint("cloud-connection", record.ID)
				if project.Get([]byte(identity)) != nil {
					var connection cloudconnection.Record
					if err := s.get(project, identity, &connection); err != nil {
						return err
					}
					// Only the retired mode is reset. Imported JSON and browser
					// credentials retain their encrypted contents and settings.
					if connection.Mode == "adc" {
						if connection.Revision == ^uint64(0) {
							return publicError("conflict")
						}
						clean := cloudconnection.Default(record.Provider)
						clean.Owner, clean.Project = record.ID, record.CloudProject
						clean.Revision = connection.Revision + 1
						if err := s.put(project, identity, clean); err != nil {
							return err
						}
						meta.Revision++
					}
				}
			}

			if upgradeDetection || upgradeNetwork {
				settings := effectiveWindowRules(record.WindowRules)
				record.WindowRules = &settings
			}
			if upgradeDetection || upgradeNetwork || upgradePrefetch || upgradeGrouping || upgradeRBAC || upgradeExec || upgradeRuntime || upgradeExposure || upgradeTraffic || upgradeTrafficWindows {
				record.NeedsAssessment = true
			}
			if record.Checkpoint != nil && record.Checkpoint.Status == "running" {
				record.Checkpoint.Status = "interrupted"
				record.Checkpoint.Failure = apperror.Public(publicError("interrupted"))
				recovered = append(recovered, record)
			} else if upgradeDetection || upgradeNetwork || upgradePrefetch || upgradeGrouping || upgradeRBAC || upgradeExec || upgradeRuntime || upgradeExposure || upgradeTraffic || upgradeTrafficWindows {
				recovered = append(recovered, record)
			}

			return nil
		}); err != nil {
			return err
		}

		for _, record := range recovered {
			key := s.fingerprint("project", record.ID)
			project := b.Bucket([]byte(key))
			var fields map[string]json.RawMessage
			if err := s.get(project, key, &fields); err != nil {
				return err
			}
			if fields == nil {
				return publicError("unavailable")
			}
			if upgradeDetection || upgradeNetwork {
				data, err := json.Marshal(record.WindowRules)
				if err != nil {
					return err
				}
				fields["window_rules"] = data
			}
			if upgradeDetection || upgradeNetwork || upgradePrefetch || upgradeGrouping || upgradeRBAC || upgradeExec || upgradeRuntime || upgradeExposure || upgradeTraffic || upgradeTrafficWindows {
				fields["needs_assessment"] = json.RawMessage("true")
			}
			if record.Checkpoint != nil {
				var cursor map[string]json.RawMessage
				if err := json.Unmarshal(fields["checkpoint"], &cursor); err != nil {
					return err
				}
				if string(cursor["status"]) == `"running"` {
					data, err := json.Marshal(record.Checkpoint.Failure)
					if err != nil {
						return err
					}
					cursor["status"], cursor["failure"] = json.RawMessage(`"interrupted"`), data
					fields["checkpoint"], err = json.Marshal(cursor)
					if err != nil {
						return err
					}
				}
			}
			if err := s.put(project, key, fields); err != nil {
				return err
			}

			meta.Revision++
		}

		return s.put(b, "metadata", meta)
	})
	if err != nil {
		return nil, errors.Join(err, db.Close(), root.Close())
	}

	return s, nil
}

func (s *Store) Close() error { return errors.Join(s.db.Close(), s.root.Close()) }

func (s *Store) fingerprint(parts ...string) string {
	mac := hmac.New(sha256.New, s.indexKey[:])
	_, _ = mac.Write([]byte("vulman-infra-v1"))
	for _, part := range parts {
		_, _ = fmt.Fprintf(mac, "%d:", len(part))
		_, _ = mac.Write([]byte(part))
	}

	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Store) put(b *bolt.Bucket, key string, value any) error {
	plain, err := json.Marshal(value)
	if err != nil {
		return err
	}

	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}

	// The record's key includes its project identity; ciphertext cannot be moved.
	return b.Put([]byte(key), s.aead.Seal(nonce, nonce, plain, []byte("vulman-infra-v1/"+key)))
}

func (s *Store) get(b *bolt.Bucket, key string, value any) error {
	data := b.Get([]byte(key))
	n := s.aead.NonceSize()
	if len(data) < n {
		return publicError("unavailable")
	}

	plain, err := s.aead.Open(nil, data[:n], data[n:], []byte("vulman-infra-v1/"+key))
	if err != nil {
		return publicError("unavailable")
	}

	return json.Unmarshal(plain, value)
}

func (s *Store) update(fn func(*bolt.Bucket) error) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		if err := fn(b); err != nil {
			return err
		}

		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}

		meta.Revision++
		return s.put(b, "metadata", meta)
	})
}

func (s *Store) project(b *bolt.Bucket, id string) (*bolt.Bucket, projectRecord, error) {
	p := b.Bucket([]byte(s.fingerprint("project", id)))
	if p == nil {
		return nil, projectRecord{}, publicError("not_found")
	}

	var record projectRecord
	err := s.get(p, s.fingerprint("project", id), &record)
	if err == nil && record.ID != id {
		err = publicError("unavailable")
	}
	return p, record, err
}

func (s *Store) Save(id string, input Project) (Project, error) {
	return s.saveWithConnection(id, input, nil, 0)
}

func (s *Store) SaveWithConnection(id string, input Project, connection cloudconnection.Record, expected uint64) (Project, error) {
	if err := cloudconnection.Validate(connection); err != nil {
		return Project{}, err
	}
	if connection.Provider != input.Provider {
		return Project{}, publicError("conflict")
	}
	return s.saveWithConnection(id, input, &connection, expected)
}

func (s *Store) saveWithConnection(id string, input Project, connection *cloudconnection.Record, expected uint64) (Project, error) {
	if err := Validate(&input); err != nil {
		return Project{}, err
	}

	err := s.update(func(b *bolt.Bucket) error {
		record := projectRecord{Project: input, Counts: map[string]int{}}
		if id == "" {
			count := 0
			if err := b.ForEach(func(_, value []byte) error {
				if value == nil {
					count++
				}
				return nil
			}); err != nil {
				return err
			}
			if count >= 200 {
				return apperror.New("infra_project_limit", "The infrastructure project limit has been reached.")
			}

			record.ID = model.NewID()
			record.Revision = 0
			record.CreatedAt = time.Now().UTC()
		} else {
			p, old, err := s.project(b, id)
			if err != nil {
				return err
			}

			if busy, err := s.inventoryBusy(p, id); err != nil {
				return err
			} else if busy {
				return publicError("busy")
			}

			if old.Checkpoint != nil && old.Checkpoint.Status == "running" {
				return publicError("busy")
			}

			if input.Revision != old.Revision {
				return publicError("conflict")
			}

			record.ID, record.CreatedAt = id, old.CreatedAt
			record.Counts = old.Counts
			record.VerificationCounts, record.ConfirmedCounts = old.VerificationCounts, old.ConfirmedCounts
			if old.CloudProject != input.CloudProject {
				scan, err := s.tcpScan(p, id)
				if err != nil {
					return err
				}
				for _, name := range []string{scan.Active, scan.Stage} {
					if name != "" {
						if err := p.DeleteBucket([]byte(name)); err != nil {
							return err
						}
					}
				}
				if err := p.Delete([]byte(s.fingerprint("tcp-scan", id))); err != nil {
					return err
				}

				inventory, err := s.inventory(p, id)
				if err != nil {
					return err
				}
				for _, name := range []string{inventory.Active, inventory.Stage} {
					if name != "" {
						if err := p.DeleteBucket([]byte(name)); err != nil {
							return err
						}
					}
				}
				if err := p.Delete([]byte(s.fingerprint("public-inventory", id))); err != nil {
					return err
				}

				if err := p.Delete([]byte(s.fingerprint("network-logging", id))); err != nil {
					return err
				}
				if err := s.touchFindings(b); err != nil {
					return err
				}
				mapRecord, mapErr := s.networkMap(p, id)
				if mapErr != nil {
					return mapErr
				}
				for _, generation := range []string{mapRecord.Active, mapRecord.Stage, mapRecord.Previous} {
					if generation != "" && p.Bucket([]byte(generation)) != nil {
						if err := p.DeleteBucket([]byte(generation)); err != nil {
							return err
						}
					}
				}
				if err := p.Delete([]byte(s.fingerprint("network-map", id))); err != nil {
					return err
				}
				for _, name := range []string{"findings", "seen", "images", "windows", "network-connections", "tcp-prefetch", "network-pending", "traffic", "priority-preview-v1", "priority-exposure-links-v1"} {
					if p.Bucket([]byte(name)) != nil {
						if err := p.DeleteBucket([]byte(name)); err != nil {
							return err
						}
					}
				}

				record.Counts = map[string]int{}
				record.VerificationCounts, record.ConfirmedCounts = nil, nil
			} else if old.Checkpoint != nil {
				// Results remain visible, but an edited scope cannot resume an old run.
				record.Checkpoint = old.Checkpoint
			}
		}

		record.Revision++
		record.NeedsAssessment = true
		record.UpdatedAt = time.Now().UTC()
		p, err := b.CreateBucketIfNotExists([]byte(s.fingerprint("project", record.ID)))
		if err != nil {
			return err
		}

		for _, name := range []string{"findings", "seen", "images", "windows", "network-connections"} {
			if _, err := p.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		key := s.fingerprint("cloud-connection", record.ID)
		oldConnection := cloudconnection.Default(record.Provider)
		if p.Get([]byte(key)) != nil {
			if err := s.get(p, key, &oldConnection); err != nil {
				return err
			}
		}
		if connection != nil && (oldConnection.Revision != expected || connection.Owner != id) {
			return apperror.New("cloud_connection_changed", "Cloud connection settings changed. Reload before trying again.")
		}
		value := oldConnection
		if connection != nil {
			value = *connection
		}
		value.Owner, value.Project = record.ID, record.CloudProject
		value.Revision = oldConnection.Revision + 1
		if value.Revision == 0 {
			return publicError("conflict")
		}
		if err := s.put(p, key, value); err != nil {
			return err
		}

		input = record.Project
		return s.put(p, s.fingerprint("project", record.ID), record)
	})
	return input, err
}

func (s *Store) Delete(id, name string) error {
	return s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}
		if busy, err := s.inventoryBusy(p, id); err != nil {
			return err
		} else if busy {
			return publicError("busy")
		}

		if record.Name != name {
			return publicError("conflict")
		}

		if record.Checkpoint != nil && record.Checkpoint.Status == "running" {
			return publicError("busy")
		}

		if err := s.touchFindings(b); err != nil {
			return err
		}
		return b.DeleteBucket([]byte(s.fingerprint("project", id)))
	})
}

func (s *Store) Snapshot(since, selected string) (Snapshot, error) {
	var result Snapshot
	if since == "" {
		catalog := RuleCatalogMetadata()
		result.Catalog = &catalog
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(b, "metadata", &meta); err != nil {
			return err
		}

		scope := s.fingerprint("view", selected)[:16]
		findingVersion := strconv.FormatUint(meta.FindingsRevision, 10)
		result.Version = strconv.FormatUint(meta.Revision, 10) + ":" + findingVersion + ":" + scope
		result.Project = selected
		if result.Version == since {
			return nil
		}

		result.Projects = []Summary{}
		previous := strings.Split(since, ":")
		loadFindings := len(previous) != 3 || previous[1] != findingVersion || previous[2] != scope
		if loadFindings {
			result.Findings = []Finding{}
			result.Images = []DeploymentImage{}
		}
		return b.ForEach(func(k, v []byte) error {
			if v != nil {
				return nil
			}

			p := b.Bucket(k)
			var record projectRecord
			if err := s.get(p, string(k), &record); err != nil {
				return err
			}

			summary := Summary{Project: record.Project, SeverityCounts: record.Counts, VerificationCounts: record.VerificationCounts, ConfirmedSeverityCounts: record.ConfirmedCounts}
			networkMap, mapErr := s.networkMap(p, record.ID)
			if mapErr != nil {
				return mapErr
			}
			mapState := mapSummary(networkMap, record.Revision)
			mapState.FindingsRevision = meta.FindingsRevision
			summary.NetworkMap = &mapState
			inventory, err := s.inventory(p, record.ID)
			if err != nil {
				return err
			}
			summary.PublicInventory = &inventory.PublicInventorySummary
			scan, err := s.tcpScan(p, record.ID)
			if err != nil {
				return err
			}
			tcpSummary, err := s.tcpSummary(p, scan, record.Project)
			if err != nil {
				return err
			}
			summary.TCPScan = &tcpSummary

			readinessKey := s.fingerprint("network-logging", record.ID)
			if p.Get([]byte(readinessKey)) != nil {
				var readiness networkLoggingRecord
				if err := s.get(p, readinessKey, &readiness); err != nil {
					return err
				}
				summary.NetworkLogging = &readiness.Report
			}
			for _, count := range record.Counts {
				summary.FindingCount += count
			}

			if record.Checkpoint != nil {
				run := record.Checkpoint.Run
				summary.Run = &run
			}

			result.Projects = append(result.Projects, summary)
			if selected != record.ID || !loadFindings {
				return nil
			}

			if images := p.Bucket([]byte("images")); images != nil {
				if err := images.ForEach(func(key, _ []byte) error {
					var image DeploymentImage
					if err := s.get(images, string(key), &image); err != nil {
						return err
					}
					result.Images = append(result.Images, image)
					return nil
				}); err != nil {
					return err
				}
			}

			return p.Bucket([]byte("findings")).ForEach(func(key, _ []byte) error {
				var finding Finding
				if err := s.get(p.Bucket([]byte("findings")), string(key), &finding); err != nil {
					return err
				}

				refreshPriority(&finding)
				result.Findings = append(result.Findings, finding)
				return nil
			})
		})
	})
	sort.Slice(result.Projects, func(i, j int) bool { return result.Projects[i].CreatedAt.Before(result.Projects[j].CreatedAt) })
	sort.Slice(result.Findings, func(i, j int) bool { return result.Findings[i].Score > result.Findings[j].Score })
	return result, err
}

func (s *Store) begin(id string, resume bool) (Project, checkpoint, error) {
	return s.beginRun(id, resume, false)
}

func (s *Store) beginRun(id string, resume, verificationOnly bool) (Project, checkpoint, error) {
	var project Project
	var cursor checkpoint
	err := s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}

		if record.Checkpoint != nil && record.Checkpoint.Status == "running" {
			return publicError("busy")
		}

		if verificationOnly && !resume && record.Checkpoint != nil && (record.Checkpoint.Status == "interrupted" || record.Checkpoint.Status == "failed") {
			return apperror.New("infra_resume_logs_first", "Resume the interrupted log assessment before starting a separate configuration check. Its recovery checkpoint has been preserved.")
		}

		if resume {
			if record.Checkpoint == nil || (record.Checkpoint.Status != "interrupted" && record.Checkpoint.Status != "failed") || record.Checkpoint.Revision != record.Revision || (!windowedRun(record.Checkpoint.Rules) && record.Checkpoint.Rules != "gcp-1") {
				return publicError("conflict")
			}

			cursor = *record.Checkpoint
			// Older runs always retain their original built-in window policy.
			switch cursor.Rules {
			case "infra-2":
				cursor.WindowRules = nil
			case RulesVersion, "infra-15", "infra-14", "infra-13", "infra-12", "infra-11", "infra-10", "infra-9", "infra-8", "infra-7", "infra-6", "infra-5", "infra-4", "infra-3":
				if cursor.WindowRules == nil || validateWindowRules(*cursor.WindowRules) != nil {
					return publicError("conflict")
				}
			}
			if time.Since(cursor.TokenAt) >= 23*time.Hour {
				cursor.PageToken = ""
			}
		} else {
			now := time.Now().UTC()
			cursor.Run = Run{ID: model.NewID(), From: now.Add(-time.Duration(record.LookbackDays) * 24 * time.Hour), To: now, StartedAt: now, Rules: RulesVersion, Revision: record.Revision, Phase: "logs", VerificationOnly: verificationOnly, LogPageSize: 250}
			enabled := record.KubernetesRBAC == nil || *record.KubernetesRBAC
			cursor.KubernetesRBAC = &enabled
			execEnabled := record.KubernetesExec == nil || *record.KubernetesExec
			cursor.KubernetesExec = &execEnabled
			runtimeSettings := effectiveKubernetesRuntime(record.KubernetesRuntime)
			cursor.KubernetesRuntime = &runtimeSettings
			exposureSettings := effectiveExposure(record.Exposure)
			cursor.Exposure = &exposureSettings
			trafficSettings := effectiveTraffic(record.Traffic)
			cursor.Traffic = &trafficSettings
			settings := effectiveWindowRules(record.WindowRules)
			cursor.WindowRules = &settings
			cursor.NetworkRequested = !verificationOnly && (slices.Contains(record.Sources, "application") || slices.Contains(record.Sources, "vpc_flow") || slices.Contains(record.Sources, "firewall"))
			if tcpPrefetchEligible(record.Project, cursor.Run) {
				cursor.TCPPrefetch = &TCPPrefetchProgress{Status: "pending"}
			}
			if verificationOnly {
				cursor.Phase = "verification"
				cursor.LogStatus = "complete"
			}
			if err := p.DeleteBucket([]byte("seen")); err != nil {
				return err
			}

			if _, err := p.CreateBucket([]byte("seen")); err != nil {
				return err
			}
			if p.Bucket([]byte("windows")) != nil {
				if err := p.DeleteBucket([]byte("windows")); err != nil {
					return err
				}
			}
			if p.Bucket([]byte("network-connections")) != nil {
				if err := p.DeleteBucket([]byte("network-connections")); err != nil {
					return err
				}
			}
			if p.Bucket([]byte("tcp-prefetch")) != nil {
				if err := p.DeleteBucket([]byte("tcp-prefetch")); err != nil {
					return err
				}
			}
			if p.Bucket([]byte("network-pending")) != nil {
				if err := p.DeleteBucket([]byte("network-pending")); err != nil {
					return err
				}
			}
			if p.Bucket([]byte("traffic")) != nil {
				if err := p.DeleteBucket([]byte("traffic")); err != nil {
					return err
				}
			}
			if _, err := p.CreateBucket([]byte("traffic")); err != nil {
				return err
			}
			if _, err := p.CreateBucket([]byte("windows")); err != nil {
				return err
			}
		}
		if record.MaxVerifications == 0 {
			record.MaxVerifications = 200
		}

		cursor.Status, cursor.Failure, cursor.Reason = "running", nil, ""
		cursor.FinishedAt = time.Time{}
		record.Checkpoint = &cursor
		project = record.Project
		return s.put(p, s.fingerprint("project", record.ID), record)
	})
	return project, cursor, err
}

type analyzedEvent struct {
	Key      string
	Findings []Finding
	Images   []imageRecord
	Security *SecurityEvent
}

// commit advances findings, deduplication markers and the pagination checkpoint
// in one durable transaction. Network calls and raw payloads never enter it.
func (s *Store) commit(id string, cursor *checkpoint, page Page, events []analyzedEvent) error {
	next := *cursor
	err := s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}

		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID || record.Checkpoint.Status != "running" {
			return publicError("conflict")
		}
		if cursor.LogPageSize != record.Checkpoint.LogPageSize || cursor.Rules != record.Checkpoint.Rules || (networkRun(cursor.Rules) || cursor.Rules == "infra-4" || cursor.Rules == "infra-3") && (cursor.WindowRules == nil || record.Checkpoint.WindowRules == nil || *cursor.WindowRules != *record.Checkpoint.WindowRules) {
			return publicError("conflict")
		}
		if cursor.Rules == "infra-2" {
			next.WindowRules = nil
		}
		if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12" || cursor.Rules == "infra-11" || cursor.Rules == "infra-10" || cursor.Rules == "infra-9") && (cursor.KubernetesRBAC == nil || record.Checkpoint.KubernetesRBAC == nil || *cursor.KubernetesRBAC != *record.Checkpoint.KubernetesRBAC) {
			return publicError("conflict")
		}

		if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12" || cursor.Rules == "infra-11" || cursor.Rules == "infra-10") && (cursor.KubernetesExec == nil || record.Checkpoint.KubernetesExec == nil || *cursor.KubernetesExec != *record.Checkpoint.KubernetesExec) {
			return publicError("conflict")
		}

		if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12" || cursor.Rules == "infra-11") && (cursor.KubernetesRuntime == nil || record.Checkpoint.KubernetesRuntime == nil || *cursor.KubernetesRuntime != *record.Checkpoint.KubernetesRuntime) {
			return publicError("conflict")
		}

		if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12") && (cursor.Exposure == nil || record.Checkpoint.Exposure == nil || *cursor.Exposure != *record.Checkpoint.Exposure) {
			return publicError("conflict")
		}

		if trafficRun(cursor.Rules) && (cursor.Traffic == nil || record.Checkpoint.Traffic == nil || *cursor.Traffic != *record.Checkpoint.Traffic) {
			return publicError("conflict")
		}

		seen, findings := p.Bucket([]byte("seen")), p.Bucket([]byte("findings"))
		definitions := windowRuleDefinitionsForRun(next.Run)
		windows := windowEvaluator{store: s, root: p.Bucket([]byte("windows")), cursor: &next, project: id, provider: record.Provider, rules: definitions, bucketSeconds: windowBucketSeconds(definitions)}
		roles := networkRoleResolver{store: s, project: p, run: next.ID, seconds: max(60, windowBucketSeconds(definitions)), watermark: next.WindowWatermark}
		var proofs map[int64][]SecurityEvent
		if cursor.Rules == "infra-7" && effectiveWindowRules(cursor.WindowRules).PortScan.Enabled {
			proofs, err = sameTimeConnectionProofs(events, seen, record.MaxEvents-next.Processed, record.Provider, cursor.From, cursor.To)
			if err != nil {
				return err
			}
		}
		publisher := newFindingPublisher(s, findings, &record, cursor.ID)
		traffic := trafficEvaluator{store: s, root: p.Bucket([]byte("traffic")), cursor: &next, project: id, provider: record.Provider, settings: effectiveTraffic(cursor.Traffic), publisher: publisher}
		grouping := groupedNetworkRun(cursor.Rules) && effectiveWindowRules(cursor.WindowRules).PortScan.Enabled
		groups := networkGroupEvaluator{store: s, project: p, cursor: &next, roles: &roles, windows: &windows, publisher: publisher}
		for _, event := range events {
			if seen.Get([]byte(event.Key)) != nil {
				continue
			}

			if next.Processed >= record.MaxEvents {
				next.Reason = "event_limit"
				break
			}

			if err := s.put(seen, event.Key, true); err != nil {
				return err
			}

			next.Processed++
			if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12" || cursor.Rules == "infra-11" || cursor.Rules == "infra-10" || cursor.Rules == "infra-9") && event.Security != nil {
				if event.Security.RBACChecked {
					next.RBACChecked++
				}
				if event.Security.RBACSkipped {
					next.RBACSkipped++
				}
			}
			if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12" || cursor.Rules == "infra-11" || cursor.Rules == "infra-10") && event.Security != nil {
				if event.Security.ExecChecked {
					next.ExecChecked++
				}
				if event.Security.ExecSkipped {
					next.ExecSkipped++
				}
			}
			if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12" || cursor.Rules == "infra-11") && event.Security != nil {
				if event.Security.RuntimeChecked {
					next.RuntimeChecked++
				}
				if event.Security.RuntimeSkipped {
					next.RuntimeSkipped++
				}
			}
			if (cursor.Rules == RulesVersion || cursor.Rules == "infra-15" || cursor.Rules == "infra-14" || cursor.Rules == "infra-13" || cursor.Rules == "infra-12") && event.Security != nil {
				if event.Security.ExposureChecked {
					next.ExposureChecked++
				}
				if event.Security.ExposureSkipped {
					next.ExposureSkipped++
				}
				if event.Security.TLSUnassessed {
					next.TLSUnassessed++
				}
			}
			if trafficRun(cursor.Rules) && event.Security != nil {
				if event.Security.Traffic != nil && event.Security.Traffic.ConnectionOnly {
					next.TrafficConnectionOnly++
				}
				if event.Security.TrafficChecked {
					next.TrafficChecked++
				}
				if event.Security.TrafficSkipped {
					next.TrafficSkipped++
				}
				if event.Security.BeaconUnassessed {
					next.BeaconUnassessed++
				}
				if event.Security.VolumeUnassessed {
					next.VolumeUnassessed++
				}
				if err := traffic.evaluate(*event.Security); err != nil {
					return err
				}
			}
			detections := event.Findings
			if event.Security != nil && windowedRun(cursor.Rules) {
				if windows.root == nil || event.Security.Time.Before(cursor.From) || !event.Security.Time.Before(cursor.To) {
					return publicError("response")
				}
				if grouping {
					if err := groups.before(event.Security.Time); err != nil {
						return err
					}
					if event.Security.NetworkChecked {
						if err := groups.stage(event.Key, *event.Security); err != nil {
							return err
						}
						normalized := *event.Security
						normalized.Facts = slices.DeleteFunc(slices.Clone(normalized.Facts), func(fact string) bool { return fact == "port_scan" })
						event.Security = &normalized
					}
				} else if requestReplyRun(cursor.Rules) && effectiveWindowRules(cursor.WindowRules).PortScan.Enabled {
					roles.watermark = next.WindowWatermark
					stamp := event.Security.Time.UnixNano()
					for _, proof := range proofs[stamp] {
						if _, err := roles.resolve(proof); err != nil {
							return err
						}
					}
					delete(proofs, stamp)
					normalized, err := roles.resolve(*event.Security)
					if err != nil {
						return err
					}
					event.Security = &normalized
				}
				generated, err := windows.evaluate(*event.Security)
				if err != nil {
					return err
				}
				detections = append(detections, generated...)
				if networkRun(cursor.Rules) || cursor.Rules == "infra-4" {
					if event.Security.IAMChecked {
						next.IAMChangesEvaluated++
					}
					if event.Security.IAMSkipped {
						next.IAMChangesSkipped++
					}
				}
				if networkRun(cursor.Rules) {
					if event.Security.NetworkChecked {
						next.NetworkParsed++
						if requestReplyRun(cursor.Rules) && !grouping {
							countNetworkRole(&next, *event.Security)
						}

						if event.Security.Network.DirectionSource == "firewall_rule" {
							next.NetworkDirectionRecovered++
						}
					}
					if event.Security.NetworkSkipped {
						next.NetworkSkipped++
					}
				}
			}
			if len(event.Images) > 0 {
				if err := s.commitImages(p, event.Images); err != nil {
					return err
				}
				publisher.changed = true
			}
			if err := publisher.publish(detections); err != nil {
				return err
			}
		}
		if grouping && (page.Next == "" || next.Processed >= record.MaxEvents) {
			if err := groups.flush(); err != nil {
				return err
			}
		}

		if trafficRun(cursor.Rules) && page.Next == "" && next.Reason == "" && next.Processed < record.MaxEvents {
			if err := traffic.finish(); err != nil {
				return err
			}
		}

		next.Bytes += page.Bytes
		next.Pages++
		next.PageToken, next.TokenAt = page.Next, time.Now().UTC()
		next.Findings = publisher.count
		if publisher.changed {
			if err := s.touchFindings(b); err != nil {
				return err
			}
		}
		record.Checkpoint = &next
		return s.put(p, s.fingerprint("project", record.ID), record)
	})
	if err == nil {
		*cursor = next
	}

	return err
}

var errFindingLimit = errors.New("infrastructure finding limit")

func (s *Store) touchFindings(b *bolt.Bucket) error {
	var meta metadata
	if err := s.get(b, "metadata", &meta); err != nil {
		return err
	}
	meta.FindingsRevision++
	return s.put(b, "metadata", meta)
}

func (s *Store) finish(id string, cursor checkpoint) error {
	return s.update(func(b *bolt.Bucket) error {
		p, record, err := s.project(b, id)
		if err != nil {
			return err
		}

		if record.Checkpoint == nil || record.Checkpoint.ID != cursor.ID {
			return publicError("conflict")
		}
		if groupedNetworkRun(cursor.Rules) && !cursor.NetworkPendingAt.IsZero() && (cursor.Status == "complete" || cursor.Status == "partial") {
			definitions := windowRuleDefinitionsForRun(cursor.Run)
			windows := windowEvaluator{store: s, root: p.Bucket([]byte("windows")), cursor: &cursor, project: id, provider: record.Provider, rules: definitions, bucketSeconds: windowBucketSeconds(definitions)}
			roles := networkRoleResolver{store: s, project: p, run: cursor.ID, seconds: max(60, windowBucketSeconds(definitions)), watermark: cursor.WindowWatermark}
			publisher := newFindingPublisher(s, p.Bucket([]byte("findings")), &record, cursor.ID)
			groups := networkGroupEvaluator{store: s, project: p, cursor: &cursor, roles: &roles, windows: &windows, publisher: publisher}
			if err := groups.flush(); err != nil {
				return err
			}
			cursor.Findings = publisher.count
			if publisher.changed {
				if err := s.touchFindings(b); err != nil {
					return err
				}
			}
		}

		cursor.FinishedAt = time.Now().UTC()
		if cursor.Status == "complete" && p.Bucket([]byte("windows")) != nil {
			if err := p.DeleteBucket([]byte("windows")); err != nil {
				return err
			}
		}
		if cursor.Status == "complete" && p.Bucket([]byte("network-connections")) != nil {
			if err := p.DeleteBucket([]byte("network-connections")); err != nil {
				return err
			}
		}
		if cursor.Status == "complete" && p.Bucket([]byte("tcp-prefetch")) != nil {
			if err := p.DeleteBucket([]byte("tcp-prefetch")); err != nil {
				return err
			}
		}
		if cursor.Status == "complete" && p.Bucket([]byte("network-pending")) != nil {
			if err := p.DeleteBucket([]byte("network-pending")); err != nil {
				return err
			}
		}
		if (cursor.Status == "complete" || cursor.Status == "partial") && p.Bucket([]byte("traffic")) != nil {
			if err := p.DeleteBucket([]byte("traffic")); err != nil {
				return err
			}
		}
		record.Checkpoint = &cursor
		record.NeedsAssessment = cursor.Rules != RulesVersion || cursor.Status != "complete" || cursor.VerificationOnly && record.NeedsAssessment
		return s.put(p, s.fingerprint("project", record.ID), record)
	})
}
