//go:build integration

package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"
	"vulman/internal/epssdb"
	"vulman/internal/infrastructure"
	"vulman/internal/model"
	"vulman/internal/prioritypreview"
)

// No normal workspace Open method is used against the source. These handles
// cannot migrate, recover, refresh credentials, or write to the user's files.
// The source key remains in RAM; test databases receive a newly generated key.
type linkedLiveSource struct {
	master      *Store
	infra, epss *bolt.DB
	root        *os.Root
	hashes      map[string][32]byte
}

func linkedLiveOpen(t *testing.T, dir string) *linkedLiveSource {
	t.Helper()
	if !filepath.IsAbs(dir) {
		t.Fatal("an explicit saved workspace is required")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("source workspace unavailable")
	}
	source := &linkedLiveSource{root: root, hashes: map[string][32]byte{}}
	t.Cleanup(func() {
		for _, db := range []*bolt.DB{source.infra, source.epss} {
			if db != nil {
				_ = db.Close()
			}
		}
		if source.master != nil && source.master.db != nil {
			_ = source.master.db.Close()
		}
		for name, before := range source.hashes {
			if after, err := linkedLiveFileHash(root, name); err != nil || before != after {
				t.Error("source workspace changed during read-only test")
			}
		}
		_ = root.Close()
	})
	key, err := root.ReadFile(keyFile)
	if err != nil || len(key) != keySize {
		t.Fatal("source encryption key unavailable")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal("source cipher unavailable")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal("source cipher unavailable")
	}
	source.master = &Store{root: root, aead: aead, indexKey: recordIndexKey(key)}
	for _, name := range []string{databaseFile, keyFile, infrastructure.Filename, epssdb.Filename} {
		hash, err := linkedLiveFileHash(root, name)
		if err != nil {
			t.Fatal("source database fingerprint unavailable")
		}
		source.hashes[name] = hash
		if name == keyFile {
			continue
		}
		path := filepath.Join(root.Name(), name)
		db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second, OpenFile: func(p string, flags int, mode os.FileMode) (*os.File, error) {
			if p != path || flags != os.O_RDONLY {
				return nil, errors.New("read-only source file required")
			}
			return root.OpenFile(name, flags, mode)
		}})
		if err != nil {
			t.Fatal("source database is unavailable or locked; quit Vulman normally before the live test")
		}
		switch name {
		case databaseFile:
			source.master.db = db
		case infrastructure.Filename:
			source.infra = db
		case epssdb.Filename:
			source.epss = db
		}
	}
	return source
}

func linkedLiveFileHash(root *os.Root, name string) ([32]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func linkedLiveFingerprint(key [32]byte, parts ...string) string {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("vulman-infra-v1"))
	for _, part := range parts {
		_, _ = fmt.Fprintf(mac, "%d:", len(part))
		_, _ = mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func linkedLiveDecode(aead cipher.AEAD, domain string, b *bolt.Bucket, key string, out any) error {
	if b == nil {
		return errors.New("encrypted source record unavailable")
	}
	raw := b.Get([]byte(key))
	n := aead.NonceSize()
	if len(raw) < n+aead.Overhead() {
		return errors.New("encrypted source record unavailable")
	}
	plain, err := aead.Open(nil, raw[:n], raw[n:], []byte(domain))
	if err != nil {
		return errors.New("encrypted source record could not be authenticated")
	}
	defer clear(plain)
	return json.Unmarshal(plain, out)
}

func (s *linkedLiveSource) connection(t *testing.T, cloud string) cloudconnection.Record {
	t.Helper()
	var result cloudconnection.Record
	count := 0
	err := s.infra.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		if root == nil {
			return errors.New("source infrastructure unavailable")
		}
		return root.ForEach(func(k, v []byte) error {
			if v != nil {
				return nil
			}
			b := root.Bucket(k)
			var p infrastructure.Project
			if err := linkedLiveDecode(s.master.aead, "vulman-infra-v1/"+string(k), b, string(k), &p); err != nil {
				return err
			}
			if p.Provider != "gcp" || p.CloudProject != cloud {
				return nil
			}
			key := linkedLiveFingerprint(s.master.indexKey, "cloud-connection", p.ID)
			if b.Get([]byte(key)) == nil {
				return nil
			}
			var c cloudconnection.Record
			if err := linkedLiveDecode(s.master.aead, "vulman-infra-v1/"+key, b, key, &c); err != nil {
				return err
			}
			if c.Owner != p.ID || c.Project != cloud || cloudconnection.Validate(c) != nil {
				return errors.New("source connection scope invalid")
			}
			if c.Mode != "" && len(c.CredentialJSON) > 0 {
				result = c
				count++
			}
			return nil
		})
	})
	if err != nil || count != 1 {
		t.Fatal("exactly one saved read-only connection is required")
	}
	return result
}

func (s *linkedLiveSource) software(t *testing.T) (model.Project, bool) {
	t.Helper()
	var result model.Project
	err := s.master.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("state")).Bucket([]byte(recordsBucket))
		manifest, err := s.master.readManifest(root)
		if err != nil {
			return err
		}
		for _, id := range manifest.Projects {
			key := s.master.projectKey(id)
			b := root.Bucket([]byte("projects")).Bucket(key)
			identity := fmt.Sprintf("projects/%x", key)
			p, err := s.master.readProject(b, identity, id, false)
			if err != nil {
				return err
			}
			for index, offset := uint64(0), 0; offset < p.Findings && index < 64; index++ {
				var rows []model.Finding
				if err := s.master.readRecord(b.Bucket([]byte("findings")), uintBytes(index), fmt.Sprintf("%s/findings/%d", identity, index), &rows); err != nil {
					return err
				}
				for _, f := range rows {
					if !slices.Contains([]string{"package", "cpe", "scanner"}, f.Match) || f.GeneratedLockfile || len(prioritypreview.CVEs(f.ID)) != 1 || !slices.Contains([]string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}, f.Severity) {
						continue
					}
					// Copy only one normalized published finding, never project credentials,
					// workflow payloads, repository source, or unrelated workspace records.
					result = model.Project{ID: "live-software-copy", Name: "Isolated saved-finding copy", Criticality: p.Project.Criticality, Environment: p.Project.Environment, Assets: []model.Asset{{ID: f.AssetID, Name: f.Component, Version: f.Version}}, Findings: []model.Finding{f}}
					return nil
				}
				offset += len(rows)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("saved software finding could not be read safely")
	}
	return result, result.ID != ""
}

type linkedLiveImageTarget struct {
	Finding infrastructure.Finding
	Image   infrastructure.DeploymentImage
}

func (s *linkedLiveSource) deployment(t *testing.T, cloud string) *linkedLiveImageTarget {
	t.Helper()
	var result *linkedLiveImageTarget
	inspected := 0
	err := s.infra.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		return root.ForEach(func(k, v []byte) error {
			if v != nil || result != nil || inspected >= 10000 {
				return nil
			}
			b := root.Bucket(k)
			var p infrastructure.Project
			if err := linkedLiveDecode(s.master.aead, "vulman-infra-v1/"+string(k), b, string(k), &p); err != nil {
				return err
			}
			if p.CloudProject != cloud {
				return nil
			}
			findings, images := b.Bucket([]byte("findings")), b.Bucket([]byte("images"))
			if findings == nil || images == nil {
				return nil
			}
			return findings.ForEach(func(key, _ []byte) error {
				if result != nil || inspected >= 10000 {
					return nil
				}
				inspected++
				var f infrastructure.Finding
				if err := linkedLiveDecode(s.master.aead, "vulman-infra-v1/"+string(key), findings, string(key), &f); err != nil {
					return err
				}
				if f.Rule != "deployment_vulnerability" || f.Artifact == nil || len(prioritypreview.CVEs(f.Artifact.Advisory)) != 1 {
					return nil
				}
				imageKey := linkedLiveFingerprint(s.master.indexKey, "image", f.Artifact.ImageID)
				if images.Get([]byte(imageKey)) == nil {
					return nil
				}
				var image infrastructure.DeploymentImage
				if err := linkedLiveDecode(s.master.aead, "vulman-infra-v1/"+imageKey, images, imageKey, &image); err != nil {
					return err
				}
				if image.ID == f.Artifact.ImageID && image.Digest == f.Artifact.Digest && regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(image.Digest) && !image.ScanAt.IsZero() && !image.LastSeen.IsZero() {
					result = &linkedLiveImageTarget{Finding: f, Image: image}
				}
				return nil
			})
		})
	})
	if err != nil {
		t.Fatal("saved deployment findings could not be read safely")
	}
	return result
}

func (s *linkedLiveSource) epssLookup(ids []string) (epssdb.View, error) {
	result := epssdb.View{Records: []epssdb.Prediction{}}
	err := s.epss.View(func(tx *bolt.Tx) error {
		var meta struct {
			Schema              int
			Active, Date, Model string
			Count               int
		}
		if err := linkedLiveDecode(s.master.aead, "vulman-epss-v1:metadata", tx.Bucket([]byte("meta")), "state", &meta); err != nil {
			return err
		}
		if meta.Schema != 1 || !slices.Contains([]string{"generation-a", "generation-b"}, meta.Active) {
			return errors.New("source EPSS metadata invalid")
		}
		result.Version = meta.Date + ":" + meta.Model
		result.ScoreDate = meta.Date
		result.Initialized = meta.Count > 0
		if len(ids) > 64 {
			return errors.New("bounded CVE lookup required")
		}
		b := tx.Bucket([]byte(meta.Active))
		if b == nil {
			return errors.New("source EPSS generation unavailable")
		}
		for _, id := range prioritypreview.CVEs(ids...) {
			mac := hmac.New(sha256.New, s.master.indexKey[:])
			_, _ = mac.Write([]byte("epss-cve:" + id))
			key := hex.EncodeToString(mac.Sum(nil))
			if b.Get([]byte(key)) == nil {
				continue
			}
			var row epssdb.Row
			if err := linkedLiveDecode(s.master.aead, "vulman-epss-v1:"+meta.Active+":"+key, b, key, &row); err != nil {
				return err
			}
			if row.CVE != id {
				return errors.New("source EPSS identity invalid")
			}
			result.Records = append(result.Records, epssdb.Prediction{Row: row, ScoreDate: meta.Date, Model: meta.Model, Source: "FIRST EPSS"})
		}
		return nil
	})
	return result, err
}

// This transport rejects every cloud operation except token exchange, the
// fixed project/time-bounded Logging list, and individual firewall GETs needed
// to establish the direction of existing firewall observations.
type linkedLiveTransport struct {
	base                       http.RoundTripper
	cloud, filter, impersonate string
	mu                         sync.Mutex
	counts                     map[string]int
	reads                      int
	from, to                   time.Time
}

func (g *linkedLiveTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	operation := ""
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawPath != "" {
		return nil, errors.New("live test refused endpoint")
	}
	if req.Method == http.MethodPost && u.RawQuery == "" && (u.String() == "https://oauth2.googleapis.com/token" || u.String() == "https://accounts.google.com/o/oauth2/token" || g.impersonate != "" && u.String() == "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"+g.impersonate+":generateAccessToken") {
		operation = "credential_token"
	} else if req.Method == http.MethodGet && u.Query().Get("fields") == "name,network,creationTimestamp,direction,allowed,denied" && len(u.Query()) == 1 && len(u.Query()["fields"]) == 1 && u.Host == "compute.googleapis.com" && strings.HasPrefix(u.Path, "/compute/v1/projects/"+g.cloud+"/global/firewalls/") && regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`).MatchString(strings.TrimPrefix(u.Path, "/compute/v1/projects/"+g.cloud+"/global/firewalls/")) {
		operation = "firewall_read"
	} else if req.Method == http.MethodPost && u.String() == "https://logging.googleapis.com/v2/entries:list" {
		var body struct {
			Resources []string `json:"resourceNames"`
			Filter    string   `json:"filter"`
			Order     string   `json:"orderBy"`
			Size      int      `json:"pageSize"`
			Token     string   `json:"pageToken"`
		}
		if json.NewDecoder(io.LimitReader(req.Body, 64<<10)).Decode(&body) != nil {
			return nil, errors.New("live test refused query")
		}
		_ = req.Body.Close()
		g.mu.Lock()
		g.reads++
		reads := g.reads
		from, to := g.from, g.to
		g.mu.Unlock()
		expected := `timestamp >= "` + from.Format(time.RFC3339Nano) + `" AND timestamp < "` + to.Format(time.RFC3339Nano) + `" AND NOT logName:"cloudaudit.googleapis.com"`
		if reads > 20 || !slices.Equal(body.Resources, []string{"projects/" + g.cloud}) || body.Filter != expected || body.Order != "timestamp asc" || body.Size != 250 || len(body.Token) > 16384 || from.IsZero() || to.Sub(from) != 30*time.Second {
			return nil, errors.New("live test refused unbounded query")
		}
		body.Filter += g.filter
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("live query encoding failed")
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(encoded))
		req.ContentLength = int64(len(encoded))
		operation = "log_read"
	}
	if operation == "" {
		return nil, errors.New("live test refused cloud mutation or unsupported read")
	}
	response, err := g.base.RoundTrip(req)
	status := "network_error"
	if err == nil {
		status = "http_" + strconv.Itoa(response.StatusCode)
	}
	g.mu.Lock()
	g.counts[operation+"_"+status]++
	g.mu.Unlock()
	return response, err
}

type linkedLiveReader struct {
	reader  infrastructure.Reader
	guard   *linkedLiveTransport
	probes  map[string]bool
	first   bool
	resumed bool
	blocked chan struct{}
}

func (r *linkedLiveReader) Read(ctx context.Context, p infrastructure.Project, run infrastructure.Run, token string, size int, budget int64) (infrastructure.Page, error) {
	if r.first && !r.resumed {
		select {
		case <-r.blocked:
		default:
			close(r.blocked)
		}
		<-ctx.Done()
		return infrastructure.Page{}, ctx.Err()
	}
	run.From = run.To.Add(-30 * time.Second)
	r.guard.mu.Lock()
	r.guard.from, r.guard.to = run.From, run.To
	r.guard.mu.Unlock()
	page, err := r.reader.Read(ctx, p, run, token, size, budget)
	if err == nil {
		for _, raw := range page.Entries {
			if raw.Timestamp.Before(run.From) || !raw.Timestamp.Before(run.To) || !strings.HasPrefix(raw.LogName, "projects/"+p.CloudProject+"/logs/") {
				return infrastructure.Page{}, errors.New("live response escaped scope")
			}
			for _, value := range []string{raw.Text, string(raw.JSON), string(raw.HTTP), string(raw.Audit), string(raw.Resource)} {
				if len(value) >= 6 && len(value) <= 32768 && len(r.probes) < 128 {
					r.probes[value] = true
				}
			}
			var flow struct {
				Connection struct {
					Source      string `json:"src_ip"`
					Destination string `json:"dest_ip"`
				} `json:"connection"`
			}
			_ = json.Unmarshal(raw.JSON, &flow)
			var httpRecord struct {
				URL    string `json:"requestUrl"`
				Remote string `json:"remoteIp"`
				Server string `json:"serverIp"`
			}
			_ = json.Unmarshal(raw.HTTP, &httpRecord)
			for _, value := range []string{flow.Connection.Source, flow.Connection.Destination, httpRecord.URL, httpRecord.Remote, httpRecord.Server} {
				if len(value) >= 6 && len(r.probes) < 128 {
					r.probes[value] = true
				}
			}
		}
		if page.Next != "" {
			r.first = true
		}
	}
	return page, err
}

func linkedLiveWait(t *testing.T, e *infrastructure.Engine, s *infrastructure.Store, id string) infrastructure.Snapshot {
	t.Helper()
	timer := time.NewTimer(160 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-timer.C:
			e.Pause(id)
			t.Fatal("bounded live assessment exceeded deadline")
		case <-tick.C:
			if !e.ActiveProject(id) {
				state, err := s.Snapshot("", id)
				if err != nil {
					t.Fatal("isolated snapshot unavailable")
				}
				for _, project := range state.Projects {
					if project.ID == id {
						state.Projects = []infrastructure.Summary{project}
						return state
					}
				}
				t.Fatal("selected isolated project unavailable")
				return state
			}
		}
	}
}

func linkedLivePrint(t *testing.T, label string, data any) {
	t.Helper()
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal("summary encoding failed")
	}
	t.Log(label + " " + string(encoded))
}

func TestLiveGCPLinkedExposurePriority(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_LINKED_EXPOSURE") != "1" {
		t.Skip("explicit live linked-exposure opt-in required")
	}
	cloud := os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if cloud != "emoney-phase2-prod" {
		t.Fatal("explicit approved GCP project required")
	}
	source := linkedLiveOpen(t, os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"))
	connection := source.connection(t, cloud)
	defer clear(connection.CredentialJSON)
	selected, hasSavedFinding := source.software(t)
	savedImage := source.deployment(t, cloud)
	if !hasSavedFinding {
		selected = model.Project{ID: "live-software-copy", Name: "Controlled software fixture", Criticality: "normal", Environment: "development", Assets: []model.Asset{{ID: "fixture-asset"}}, Findings: []model.Finding{{ID: "CVE-2026-12345", AssetID: "fixture-asset", Match: "package", Severity: "HIGH", Score: 7.5}}}
	}
	isolated, err := Open(t.TempDir())
	if err != nil {
		t.Fatal("isolated encrypted master unavailable")
	}
	defer func() { _ = isolated.Close() }()
	if err := isolated.Update(func(state *model.State) error { state.Projects = []model.Project{selected}; return nil }); err != nil {
		t.Fatal("isolated target unavailable")
	}
	infra, err := isolated.OpenInfrastructureDatabase()
	if err != nil {
		t.Fatal("isolated infrastructure unavailable")
	}
	var engine *infrastructure.Engine
	defer func() {
		if engine != nil {
			_ = engine.Close()
		} else if infra != nil {
			_ = infra.Close()
		}
	}()
	oldTransport := http.DefaultTransport
	defer func() { http.DefaultTransport = oldTransport }()
	profiles := []struct{ name, filter string }{
		{"http_service", ` AND ((resource.type="http_load_balancer" AND log_id("requests")) OR (resource.type="http_external_regional_lb_rule" AND log_id("loadbalancing.googleapis.com/external_regional_requests"))) AND httpRequest.status>=200 AND httpRequest.status<300`},
		{"firewall_ingress", ` AND log_id("compute.googleapis.com/firewall") AND jsonPayload.disposition="ALLOWED" AND NOT jsonPayload.rule_details.direction="EGRESS"`},
	}
	results := []map[string]any{}
	for _, profile := range profiles {
		guard := &linkedLiveTransport{base: oldTransport, cloud: cloud, filter: profile.filter, impersonate: connection.Impersonate, counts: map[string]int{}}
		http.DefaultTransport = guard
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		reader, err := infrastructure.NewProjectGCPReader(ctx, connection)
		if err != nil {
			cancel()
			t.Fatal("read-only connection initialization failed: " + apperror.Public(err).Code)
		}
		wrapped := &linkedLiveReader{reader: reader, guard: guard, probes: map[string]bool{}, blocked: make(chan struct{})}
		p, err := infra.Save("", infrastructure.Project{Name: "Isolated live exposure " + profile.name, Provider: "gcp", CloudProject: cloud, LookbackDays: 1, Sources: []string{"application"}, MaxEvents: 5000, MaxMiB: 16, MaxMinutes: 3, MaxVerifications: 20, Criticality: "normal", Environment: "development", WindowRules: &infrastructure.WindowRulesSettings{AuthenticationFailures: infrastructure.WindowRuleSettings{Threshold: 10, WindowSeconds: 60}, AuthorizationDenials: infrastructure.WindowRuleSettings{Threshold: 20, WindowSeconds: 60}, PolicyDenials: infrastructure.WindowRuleSettings{Threshold: 5, WindowSeconds: 60}, PortScan: infrastructure.WindowRuleSettings{Threshold: 20, WindowSeconds: 60}}, Traffic: &infrastructure.TrafficSettings{Beacon: infrastructure.BeaconSettings{Connections: 6, WindowSeconds: 600, MinIntervalSeconds: 10, JitterPercent: 20}, Volume: infrastructure.VolumeSettings{WindowSeconds: 300, MinMiB: 100, Multiplier: 4, BaselineWindows: 3}}, KubernetesExec: new(bool), KubernetesRBAC: new(bool), KubernetesRuntime: &infrastructure.KubernetesRuntimeSettings{}})
		if err != nil {
			cancel()
			t.Fatal("bounded source registration failed: " + apperror.Public(err).Code)
		}
		engine = infrastructure.New(infra, func(context.Context, infrastructure.Project) (infrastructure.Reader, error) { return wrapped, nil })
		if err := engine.Start(p.ID, false); err != nil {
			cancel()
			t.Fatal("live assessment could not start")
		}
		recovered := false
		waiting := true
		for waiting {
			select {
			case <-wrapped.blocked:
				engine.Pause(p.ID)
				paused := linkedLiveWait(t, engine, infra, p.ID)
				if paused.Projects[0].Run.Status != "interrupted" || paused.Projects[0].Run.Pages == 0 {
					cancel()
					t.Fatal("live interruption lost committed progress")
				}
				prior := *paused.Projects[0].Run
				if err := engine.Close(); err != nil {
					cancel()
					t.Fatal("isolated interrupted database could not close")
				}
				engine = nil
				infra = nil
				infra, err = isolated.OpenInfrastructureDatabase()
				if err != nil {
					cancel()
					t.Fatal("isolated recovery failed")
				}
				wrapped.resumed = true
				engine = infrastructure.New(infra, func(context.Context, infrastructure.Project) (infrastructure.Reader, error) { return wrapped, nil })
				if err := engine.Start(p.ID, true); err != nil {
					cancel()
					t.Fatal("live checkpoint could not resume")
				}
				completed := linkedLiveWait(t, engine, infra, p.ID)
				if completed.Projects[0].Run.ID != prior.ID || completed.Projects[0].Run.Processed < prior.Processed {
					cancel()
					t.Fatal("resume restarted or reduced the committed sample")
				}
				recovered = true
				waiting = false
			case <-time.After(200 * time.Millisecond):
				if !engine.ActiveProject(p.ID) {
					waiting = false
				}
			}
		}
		state := linkedLiveWait(t, engine, infra, p.ID)
		cancel()
		run := state.Projects[0].Run
		if run.Failure != nil || run.Status == "failed" {
			linkedLivePrint(t, "LIVE_LINKED_REQUESTS", guard.counts)
			t.Fatal("live ingestion failed: " + run.Reason)
		}
		levels := map[string]int{}
		for _, finding := range state.Findings {
			if finding.Exposure != nil {
				levels[finding.Exposure.Source]++
			}
		}
		linkedLivePrint(t, "LIVE_LINKED_INGEST", map[string]any{"profile": profile.name, "sample_from": run.To.Add(-30 * time.Second), "sample_to": run.To, "records": run.Processed, "bytes": run.Bytes, "pages": run.Pages, "status": run.Status, "reason": run.Reason, "observed_exposure_by_source": levels, "interrupted_resume_verified": recovered, "requests": guard.counts})
		results = append(results, map[string]any{"profile": profile.name, "records": run.Processed, "exposure_findings": levels, "recovery": recovered})
		// Stop ownership of the engine without discarding source records. A later
		// profile reopens the same encrypted isolated database, never the source.
		if err := engine.Close(); err != nil {
			t.Fatal("isolated engine close failed")
		}
		engine = nil
		infra = nil
		linkedLivePrivacy(t, isolated, wrapped.probes)
		infra, err = isolated.OpenInfrastructureDatabase()
		if err != nil {
			t.Fatal("isolated database reopen failed")
		}
	}
	http.DefaultTransport = oldTransport
	options, err := infra.PriorityExposureOptions()
	if err != nil {
		t.Fatal("live exposure picker failed")
	}
	linkedLivePrint(t, "LIVE_LINKED_OPTIONS", map[string]any{"eligible_observations": len(options), "saved_software_finding_available": hasSavedFinding, "saved_deployment_cve_available": savedImage != nil})
	if len(options) == 0 {
		t.Fatal("no eligible live exposure observations; positive linking was not exercised")
	}
	f := selected.Findings[0]
	base, err := isolated.PreviewSoftwarePriority(selected.ID, f.ID, f.AssetID, source.epssLookup, prioritypreview.ExposureOptions{Resolve: infra.PriorityExposure})
	if err != nil {
		t.Fatal("saved-data preview failed")
	}
	choices := map[string]infrastructure.PriorityExposureOption{}
	for _, option := range options {
		if _, ok := choices[option.Level]; !ok {
			choices[option.Level] = option
		}
	}
	original, version, err := isolated.ReadSnapshot("")
	if err != nil {
		t.Fatal("isolated software baseline unavailable")
	}
	for _, level := range []string{"configuration", "connection", "service"} {
		option, ok := choices[level]
		if !ok {
			continue
		}
		link := option.Link
		link.CVE = f.ID
		opt := prioritypreview.ExposureOptions{Change: &link, Binding: base.TargetBinding, Confirmed: true, Resolve: infra.PriorityExposure}
		before := workspaceCiphertexts(t, isolated)
		// The target is an isolated copy. This consent exercises local plumbing;
		// it is NOT confirmation that a production CVE affects the observed service.
		linked, err := isolated.PreviewSoftwarePriority(selected.ID, f.ID, f.AssetID, source.epssLookup, opt)
		points := map[string]int{"configuration": 5, "connection": 10, "service": 15}[level]
		if err != nil || !linked.Results[0].Components[2].Known || linked.Results[0].Components[2].Lower != points {
			t.Fatal("live evidence did not contribute expected points")
		}
		replay, err := isolated.PreviewSoftwarePriority(selected.ID, f.ID, f.AssetID, source.epssLookup, opt)
		if err != nil || !reflect.DeepEqual(linked, replay) {
			t.Fatal("link replay changed preview")
		}
		// Deliberate post-link policy failure must roll back both link and preview.
		saved := workspaceCiphertexts(t, isolated)
		bad := func([]string) (epssdb.View, error) {
			return epssdb.View{Records: []epssdb.Prediction{{Row: epssdb.Row{CVE: f.ID, Probability: math.NaN()}}}}, nil
		}
		if _, err := isolated.PreviewSoftwarePriority(selected.ID, f.ID, f.AssetID, bad, opt); err == nil || !reflect.DeepEqual(saved, workspaceCiphertexts(t, isolated)) {
			t.Fatal("link and preview rollback failed")
		}
		for key, value := range before {
			if strings.Contains(key, "/"+hex.EncodeToString([]byte(prioritypreview.Bucket))+"/") || strings.Contains(key, "/"+hex.EncodeToString([]byte(prioritypreview.ExposureBucket))+"/") {
				continue
			}
			if !bytes.Equal(value, saved[key]) {
				t.Fatal("link rewrote unrelated software records")
			}
		}
		linkedLivePrint(t, "LIVE_LINKED_SOFTWARE", map[string]any{"cve": f.ID, "target_origin": map[bool]string{true: "saved_finding_copy", false: "controlled_fixture"}[hasSavedFinding], "production_service_association_verified": false, "controlled_test_association": true, "observed_exposure": level, "exposure_points": points, "before_lower": base.Results[0].Lower, "before_upper": base.Results[0].Upper, "after_lower": linked.Results[0].Lower, "after_upper": linked.Results[0].Upper, "epss_present": linked.Results[0].EPSS != nil, "atomic_rollback_verified": true, "idempotent_replay_verified": true})
	}
	unchanged, current, err := isolated.ReadSnapshot(version)
	if err != nil || unchanged != nil || current != version {
		t.Fatal("preview changed default polling revisions")
	}
	after, err := isolated.Read()
	if err != nil || !reflect.DeepEqual(*original, after) {
		t.Fatal("published software scores or default ordering changed")
	}
	// Persist/reopen the encrypted master, then calculate from the original link.
	isolatedDir := isolated.root.Name()
	if err := isolated.Close(); err != nil {
		t.Fatal("isolated master close failed")
	}
	isolated, err = Open(isolatedDir)
	if err != nil {
		t.Fatal("isolated master recovery failed")
	}
	restored, err := isolated.PreviewSoftwarePriority(selected.ID, f.ID, f.AssetID, source.epssLookup, prioritypreview.ExposureOptions{Resolve: infra.PriorityExposure})
	if err != nil || len(restored.ExposureLinks) != 1 || restored.ExposureLinks[0].Status != "linked" {
		t.Fatal("live-linked preview did not recover")
	}
	infra = linkedLiveDeploymentFixture(t, isolated, infra, source.epssLookup, options[0], f, savedImage)
	linkedLivePrint(t, "LIVE_LINKED_RESULT", map[string]any{"project": cloud, "profiles": results, "raw_logs_stored": false, "cloud_mutations": false, "active_probes": false, "source_workspace_opened_read_only": true, "production_associations_written": false, "controlled_test_associations": true, "source_files_checked_on_exit": true, "encrypted_preview_restart_verified": true, "published_scores_and_default_order_unchanged": true})
}

func linkedLivePrivacy(t *testing.T, s *Store, probes map[string]bool) {
	t.Helper()
	path := filepath.Join(s.root.Name(), infrastructure.Filename)
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	// The owning engine has closed this isolated database before inspection.
	if err != nil {
		t.Fatal("mandatory encrypted privacy inspection unavailable")
	}
	defer func() { _ = db.Close() }()
	forbidden := []string{"textPayload", "jsonPayload", "protoPayload", "httpRequest", "src_ip", "dest_ip", "requestUrl", "remoteIp", "serverIp", "principalEmail", "principalSubject", "command", "roleRef", "subjects"}
	var inspect func(any)
	inspect = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for k, item := range v {
				if slices.Contains(forbidden, k) {
					t.Fatal("raw log structure persisted")
				}
				inspect(item)
			}
		case []any:
			for _, item := range v {
				inspect(item)
			}
		}
	}
	var walk func(*bolt.Bucket) error
	walk = func(b *bolt.Bucket) error {
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return walk(b.Bucket(k))
			}
			var decoded any
			if err := linkedLiveDecode(s.aead, "vulman-infra-v1/"+string(k), b, string(k), &decoded); err != nil {
				return err
			}
			encoded, err := json.Marshal(decoded)
			if err != nil {
				return err
			}
			for value := range probes {
				if bytes.Contains(encoded, []byte(value)) {
					return errors.New("raw event value persisted")
				}
			}
			inspect(decoded)
			return nil
		})
	}
	if err := db.View(func(tx *bolt.Tx) error { return walk(tx.Bucket([]byte("infrastructure-v1"))) }); err != nil {
		t.Fatal("encrypted privacy inspection failed")
	}
	raw, err := s.root.ReadFile(infrastructure.Filename)
	if err != nil {
		t.Fatal("privacy scan unavailable")
	}
	for value := range probes {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatal("raw value present in database bytes")
		}
	}
}

func linkedLivePut(s *Store, b *bolt.Bucket, key string, value any) error {
	plain, err := json.Marshal(value)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	return b.Put([]byte(key), s.aead.Seal(nonce, nonce, plain, []byte("vulman-infra-v1/"+key)))
}

// The image identity is explicitly synthetic. No registry occurrence, digest,
// deployment or production association is invented or reported as live proof.
// It exercises the actual persisted deployment-preview path with live exposure.
func linkedLiveDeploymentFixture(t *testing.T, s *Store, infra *infrastructure.Store, lookup func([]string) (epssdb.View, error), option infrastructure.PriorityExposureOption, software model.Finding, savedImage *linkedLiveImageTarget) *infrastructure.Store {
	t.Helper()
	p, err := infra.Save("", infrastructure.Project{Name: "Controlled image fixture (not a GCP deployment)", Provider: "gcp", CloudProject: "emoney-phase2-prod", LookbackDays: 1, Sources: []string{"audit"}, MaxEvents: 100, MaxMiB: 1, MaxMinutes: 1, MaxVerifications: 1, Criticality: "normal", Environment: "development"})
	if err != nil {
		t.Fatal("image fixture registration failed")
	}
	now := time.Now().UTC()
	f := infrastructure.Finding{ID: "controlled-image-finding", Rule: "deployment_vulnerability", Severity: software.Severity, CVSS: software.CVSS, Score: 80, LastSeen: now, ObservedRun: "controlled-image-run", Artifact: &infrastructure.ArtifactFinding{ImageID: "controlled-image", Digest: "sha256:" + strings.Repeat("a", 64), Advisory: software.ID, Package: software.Component, Version: software.Version}}
	image := infrastructure.DeploymentImage{ID: f.Artifact.ImageID, Digest: f.Artifact.Digest, LastSeen: now, ScanAt: now, ObservedRun: f.ObservedRun, Status: "complete", Findings: 1}
	origin := "controlled_image_fixture"
	if savedImage != nil {
		f = savedImage.Finding
		image = savedImage.Image
		origin = "saved_deployment_finding_copy"
	}
	if err := infra.Close(); err != nil {
		t.Fatal("image fixture isolation failed")
	}
	db, err := bolt.Open(filepath.Join(s.root.Name(), infrastructure.Filename), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal("isolated fixture database unavailable")
	}
	err = db.Update(func(tx *bolt.Tx) error {
		key := linkedLiveFingerprint(s.indexKey, "project", p.ID)
		b := tx.Bucket([]byte("infrastructure-v1")).Bucket([]byte(key))
		var record map[string]json.RawMessage
		if err := linkedLiveDecode(s.aead, "vulman-infra-v1/"+key, b, key, &record); err != nil {
			return err
		}
		record["needs_assessment"] = json.RawMessage(`false`)
		record["counts"] = json.RawMessage(`{"HIGH":1}`)
		if err := linkedLivePut(s, b, key, record); err != nil {
			return err
		}
		findingKey := linkedLiveFingerprint(s.indexKey, "finding", p.ID, f.ID)
		if err := linkedLivePut(s, b.Bucket([]byte("findings")), findingKey, f); err != nil {
			return err
		}
		return linkedLivePut(s, b.Bucket([]byte("images")), linkedLiveFingerprint(s.indexKey, "image", image.ID), image)
	})
	closeErr := db.Close()
	if err != nil || closeErr != nil {
		t.Fatal("controlled fixture commit failed")
	}
	infra, err = s.OpenInfrastructureDatabase()
	if err != nil {
		t.Fatal("controlled fixture reopen failed")
	}
	baseline, err := infra.PreviewDeploymentPriority(p.ID, f.ID, lookup)
	if err != nil {
		t.Fatal("controlled deployment preview failed")
	}
	before, err := infra.Snapshot("", p.ID)
	if err != nil {
		t.Fatal("image baseline unavailable")
	}
	link := option.Link
	link.CVE = f.Artifact.Advisory
	linked, err := infra.PreviewDeploymentPriority(p.ID, f.ID, lookup, prioritypreview.ExposureOptions{Change: &link, Confirmed: true, Binding: baseline.TargetBinding})
	if err != nil || !linked.Results[0].Components[2].Known {
		t.Fatal("controlled image could not use live exposure")
	}
	if err := infra.Close(); err != nil {
		t.Fatal("image preview close failed")
	}
	infra, err = s.OpenInfrastructureDatabase()
	if err != nil {
		t.Fatal("image preview recovery failed")
	}
	recovered, err := infra.PreviewDeploymentPriority(p.ID, f.ID, lookup)
	if err != nil || !reflect.DeepEqual(linked, recovered) {
		t.Fatal("image link failed encrypted recovery")
	}
	after, err := infra.Snapshot(before.Version, p.ID)
	if err != nil || after.Version != before.Version || after.Findings != nil {
		t.Fatal("image preview changed published scores or default revisions")
	}
	// Removal and missing sources must return to unknown, not claim no exposure.
	unlinked, err := infra.PreviewDeploymentPriority(p.ID, f.ID, lookup, prioritypreview.ExposureOptions{Change: &prioritypreview.Link{CVE: f.Artifact.Advisory}})
	if err != nil || unlinked.Results[0].Components[2].Known {
		t.Fatal("removed image link continued contributing points")
	}
	linkedLivePrint(t, "LIVE_LINKED_IMAGE", map[string]any{"cve": f.Artifact.Advisory, "target_origin": origin, "actual_gcp_deployment_verified": false, "production_service_association_verified": false, "live_exposure_level": option.Level, "before_lower": baseline.Results[0].Lower, "before_upper": baseline.Results[0].Upper, "after_lower": linked.Results[0].Lower, "after_upper": linked.Results[0].Upper, "encrypted_restart_verified": true, "link_removal_verified": true, "published_scores_and_default_revisions_unchanged": true})
	return infra
}
