//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A second, test-owned allowlist covers token exchange and the five inventory
// reads only. Logs, resource writes, and connections to discovered IPs fail closed.
type liveInventoryTransport struct {
	project     string
	impersonate string
	counts      *liveReadGuard
}

func (g liveInventoryTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	auth := networkConfigGuard{impersonate: g.impersonate}
	operation := ""
	if allowedInventoryRead(g.project, request.Method, request.URL.String()) && request.ContentLength == 0 && (request.Body == nil || request.Body == http.NoBody) {
		operation = "inventory_read"
	} else if auth.permitted(request) {
		operation = "credential_token"
	}
	if operation == "" {
		g.counts.record("refused_operation")
		return nil, errors.New("live inventory test refused an operation outside its read-only scope")
	}
	response, err := http.DefaultTransport.RoundTrip(request)
	if err != nil {
		g.counts.record(operation + "_network_error")
	} else {
		g.counts.record(operation + "_http_" + strconv.Itoa(response.StatusCode))
	}
	return response, err
}

type liveInventoryReader struct {
	*gcpReader
	mu    sync.Mutex
	first *publicInventoryPage
	pause chan struct{}
	pages int
}

func (r *liveInventoryReader) ReadPublicInventory(ctx context.Context, p Project, source, token string, budget int64) (publicInventoryPage, error) {
	r.mu.Lock()
	pause := r.pause
	if r.pages == 1 && pause != nil {
		r.pause = nil
		close(pause)
		r.mu.Unlock()
		<-ctx.Done()
		return publicInventoryPage{}, ctx.Err()
	}
	r.mu.Unlock()
	page, err := r.gcpReader.ReadPublicInventory(ctx, p, source, token, budget)
	if err == nil {
		r.mu.Lock()
		r.pages++
		if r.first == nil {
			copy := page
			r.first = &copy
		}
		r.mu.Unlock()
	}
	return page, err
}

func liveInventoryWorkspaceFingerprint(dir string) ([32]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = root.Close() }()
	h := sha256.New()
	for _, name := range []string{"vulman.db", "vulman.key", Filename} {
		file, err := root.Open(name)
		if err != nil {
			return [32]byte{}, err
		}
		_, readErr := io.Copy(h, file)
		if err := errors.Join(readErr, file.Close()); err != nil {
			return [32]byte{}, err
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func waitLiveInventory(t *testing.T, e *Engine, id string) {
	t.Helper()
	deadline := time.NewTimer(5*time.Minute + 10*time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for e.ActiveProject(id) {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("bounded inventory discovery did not finish")
		}
	}
}

func TestLiveGCPPublicInventory(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_GCP") != "1" || os.Getenv("VULMAN_LIVE_GCP_PUBLIC_INVENTORY") != "1" {
		t.Skip("explicit read-only public IP discovery opt-in required")
	}
	workspace, cloud := os.Getenv("VULMAN_LIVE_GCP_WORKSPACE"), os.Getenv("VULMAN_LIVE_GCP_PROJECT")
	if workspace == "" || !cloudProjectPattern.MatchString(cloud) {
		t.Fatal("explicit saved workspace and valid GCP project required")
	}
	before, err := liveInventoryWorkspaceFingerprint(workspace)
	if err != nil {
		t.Fatal("source workspace fingerprint unavailable")
	}
	connection, err := liveWorkspaceConnection(workspace, cloud)
	if err != nil {
		t.Fatal("saved read-only connection unavailable: " + liveErrorCode(err))
	}
	defer clear(connection.CredentialJSON)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	reader, err := NewProjectGCPReader(ctx, connection)
	if err != nil {
		t.Fatal("credential initialization failed: " + liveErrorCode(err))
	}
	g := reader.(*gcpReader)
	guard := &liveReadGuard{project: cloud, counts: map[string]int{}}
	g.client.Transport = liveInventoryTransport{project: cloud, impersonate: connection.Impersonate, counts: guard}
	defer func() { printLiveJSON(t, "LIVE_PUBLIC_INVENTORY_REQUESTS", guard.snapshot()) }()
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("ephemeral encryption key unavailable")
	}
	defer clear(key[:])
	dir, aead := t.TempDir(), testCipher(t, key[:])
	s, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal("isolated encrypted store unavailable")
	}
	var e *Engine
	defer func() {
		if e != nil {
			_ = e.Close()
		} else if s != nil {
			_ = s.Close()
		}
	}()
	p, err := s.Save("", Project{Name: "Read-only public inventory test", Provider: "gcp", CloudProject: cloud, Sources: []string{"audit"}, LookbackDays: 1, MaxEvents: 100, MaxMiB: 1, MaxMinutes: 1})
	if err != nil {
		t.Fatal("isolated registration failed")
	}
	paused := make(chan struct{})
	probe := &liveInventoryReader{gcpReader: g, pause: paused}
	factory := func(context.Context, Project) (Reader, error) { return probe, nil }
	e = New(s, factory)
	if err := e.RefreshPublicInventory(p.ID, false); err != nil {
		t.Fatal("discovery failed to start")
	}
	finished := make(chan struct{})
	go func(engine *Engine) { engine.wg.Wait(); close(finished) }(e)
	select {
	case <-paused:
	case <-finished:
		view, err := s.PublicInventory(p.ID, 1, "")
		if err == nil {
			printLiveJSON(t, "LIVE_PUBLIC_INVENTORY_EARLY_STATUS", view.Summary)
		}
		t.Fatal("live discovery ended before a successful page could be checkpointed")
	case <-ctx.Done():
		t.Fatal("first bounded inventory page unavailable")
	}
	e.CancelPublicInventory(p.ID)
	waitLiveInventory(t, e, p.ID)
	view, err := s.PublicInventory(p.ID, 1, "")
	if err != nil || view.Summary.Status != "interrupted" {
		t.Fatal("live-page cancellation was not checkpointed")
	}
	if err := e.Close(); err != nil {
		t.Fatal("interrupted store close failed")
	}
	e, s = nil, nil
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal("encrypted reopen failed")
	}
	_, cursor, err := s.beginInventory(p.ID, true)
	if err != nil {
		t.Fatal("saved continuation did not resume")
	}
	if cursor.Source == 0 && cursor.Token == "" {
		t.Fatal("first committed page was lost")
	}
	// Abort a page after a valid write. It must leave both encrypted records and
	// the durable continuation unchanged. Synthetic data never enters live counts.
	unchanged := encryptedProjectRecords(t, s, p.ID)
	if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Rows: []PublicAddress{inventoryTestRow("8.8.4.4"), {Address: "invalid"}}}, ""); err == nil {
		t.Fatal("invalid page did not roll back")
	}
	if !reflect.DeepEqual(unchanged, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("aborted page modified encrypted records")
	}
	savedCursor := cursor
	// Deliberately close with status running to exercise startup recovery rather
	// than only the explicit Cancel path; production databases are never opened writable.
	if err := s.Close(); err != nil {
		t.Fatal("checkpoint store close failed")
	}
	s = nil
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal("startup recovery failed")
	}
	var recovered publicInventoryRecord
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		recovered, err = s.inventory(bucket, p.ID)
		return err
	}); err != nil {
		t.Fatal("recovered checkpoint unavailable")
	}
	if recovered.Status != "interrupted" || recovered.Source != savedCursor.Source || recovered.Token != savedCursor.Token || recovered.Stage != savedCursor.Stage {
		t.Fatal("startup recovery changed the page continuation")
	}
	e = New(s, factory)
	if err := e.RefreshPublicInventory(p.ID, true); err != nil {
		t.Fatal("recovered discovery did not resume")
	}
	waitLiveInventory(t, e, p.ID)
	view, err = s.PublicInventory(p.ID, 1, "")
	if err != nil {
		t.Fatal("inventory result unavailable")
	}
	// Check every returned row in RAM, while reporting aggregate counts only.
	rows := []PublicAddress{}
	for page := 1; len(rows) < view.Total; page++ {
		next, err := s.PublicInventory(p.ID, page, "")
		if err != nil || len(next.Rows) == 0 {
			t.Fatal("inventory pagination lost rows")
		}
		rows = append(rows, next.Rows...)
	}
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, row := range rows {
		if !validPublicAddress(row) || seen[row.Address] {
			t.Fatal("invalid or duplicate public inventory row")
		}
		seen[row.Address] = true
		kind := row.Family
		if row.Prefix {
			kind = "prefixes"
		}
		counts[kind]++
		counts[row.Status]++
		for _, resource := range row.Resources {
			counts["references_"+resource.Kind]++
		}
	}
	if counts["ipv4"] != view.Summary.IPv4 || counts["ipv6"] != view.Summary.IPv6 || counts["prefixes"] != view.Summary.Prefixes || counts["in_use"] != view.Summary.InUse || counts["reserved"] != view.Summary.Reserved {
		t.Fatal("inventory summary does not match unique stored rows")
	}
	if view.Summary.Complete {
		// An interrupted subsequent refresh must retain the real complete inventory.
		_, retry, err := s.beginInventory(p.ID, false)
		if err != nil {
			t.Fatal("retained-inventory check could not start")
		}
		if err := s.commitInventory(p.ID, &retry, *probe.first, ""); err != nil {
			t.Fatal("real page replay failed")
		}
		if err := s.interruptInventory(p.ID, retry, "interrupted"); err != nil {
			t.Fatal("refresh interruption failed")
		}
		retained, err := s.PublicInventory(p.ID, 1, "")
		if err != nil || !retained.Summary.Complete || retained.Total != view.Total || !reflect.DeepEqual(retained.Rows, view.Rows) || retained.Summary.CheckedAt != view.Summary.CheckedAt {
			t.Fatal("interrupted refresh replaced the complete inventory")
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal("completed inventory close failed")
	}
	e, s = nil, nil
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal("populated encrypted inventory could not reopen")
	}
	for page, offset := 1, 0; offset < len(rows); page++ {
		restored, err := s.PublicInventory(p.ID, page, "")
		if err != nil || len(restored.Rows) == 0 || offset+len(restored.Rows) > len(rows) || !reflect.DeepEqual(restored.Rows, rows[offset:offset+len(restored.Rows)]) {
			t.Fatal("reopening changed the discovered encrypted inventory")
		}
		offset += len(restored.Rows)
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal("encrypted file inspection failed")
	}
	for _, row := range rows {
		if bytes.Contains(disk, []byte(row.Address)) {
			t.Fatal("public IP persisted in plaintext")
		}
		for _, resource := range row.Resources {
			if len(resource.Name) > 5 && bytes.Contains(disk, []byte(resource.Name)) {
				t.Fatal("resource name persisted in plaintext")
			}
		}
	}
	for _, probe := range [][]byte{connection.CredentialJSON, []byte(savedCursor.Token)} {
		if len(probe) > 5 && bytes.Contains(disk, probe) {
			t.Fatal("credential or checkpoint persisted in plaintext")
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != Filename {
		t.Fatal("unexpected local data file")
	}
	after, err := liveInventoryWorkspaceFingerprint(workspace)
	if err != nil || before != after {
		t.Fatal("source workspace changed during read-only test")
	}
	printLiveJSON(t, "LIVE_PUBLIC_INVENTORY_RESULT", map[string]any{
		"project": cloud, "summary": view.Summary, "unique_rows": view.Total, "counts": counts,
		"requests": guard.snapshot(), "max_minutes": 5, "max_mib": 32, "max_rows": inventoryLimit,
		"atomic_rollback_verified": true, "encrypted_reopen_verified": true, "interruption_resume_verified": true,
		"last_complete_inventory_retained_verified": view.Summary.Complete, "encrypted_records_inspected": true,
		"production_workspace_unchanged": true, "cloud_writes": false, "active_probes_sent": false,
		"raw_logs_read": false, "raw_logs_stored": false, "raw_api_responses_stored": false,
		"synthetic_addresses_in_live_counts": false,
	})
	if !view.Summary.Complete || view.Summary.Status != "complete" {
		t.Fatal("live public inventory coverage is incomplete; see sanitized source statuses")
	}
}
