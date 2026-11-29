package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/cloudconnection"
)

func inventoryTestRow(address string) PublicAddress {
	row, _ := inventoryAddress(address, 0, "reserved", PublicAddressResource{Kind: "address", Name: "inventory-reservation", Scope: "global"})
	return row
}

func finishTestInventory(t *testing.T, s *Store, id string, cursor *publicInventoryRecord, rows []PublicAddress) {
	t.Helper()
	for cursor.Source < len(inventorySources) {
		page := publicInventoryPage{}
		if cursor.Source == 0 {
			page.Rows = rows
		}
		if err := s.commitInventory(id, cursor, page, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPublicInventoryAtomicPublishDeduplicationAndPreservedFindings(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	before, _ := s.Snapshot("", p.ID)
	_, cursor, err := s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	row := inventoryTestRow("8.8.8.8")
	if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Rows: []PublicAddress{row}, Next: "PRIVATE_PAGE_CURSOR"}, ""); err != nil {
		t.Fatal(err)
	}
	duplicate := row
	duplicate.Status = "in_use"
	duplicate.Resources = []PublicAddressResource{{Kind: "instance", Name: "instance-a", Scope: "zones/asia-northeast1-a"}}
	if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Rows: []PublicAddress{duplicate}}, ""); err != nil {
		t.Fatal(err)
	}
	finishTestInventory(t, s, p.ID, &cursor, nil)
	view, err := s.PublicInventory(p.ID, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if !view.Summary.Complete || view.Total != 1 || view.Summary.InUse != 1 || len(view.Rows[0].Resources) != 2 {
		t.Fatalf("bad deduplicated inventory: %+v", view)
	}
	encoded, _ := json.Marshal(view)
	if bytes.Contains(encoded, []byte("PRIVATE_PAGE_CURSOR")) || bytes.Contains(encoded, []byte("seen_tokens")) {
		t.Fatal("private checkpoints returned to UI")
	}
	after, _ := s.Snapshot(before.Version, p.ID)
	if after.Findings != nil || after.Images != nil {
		t.Fatal("inventory progress invalidated findings revision")
	}
	_, next, err := s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitInventory(p.ID, &next, publicInventoryPage{Rows: []PublicAddress{inventoryTestRow("1.1.1.1")}}, "permission_denied"); err != nil {
		t.Fatal(err)
	}
	finishTestInventory(t, s, p.ID, &next, nil)
	view, _ = s.PublicInventory(p.ID, 1, "")
	if view.Summary.Status != "partial" || !view.Summary.Complete || view.Total != 1 || view.Rows[0].Address != "8.8.8.8" {
		t.Fatal("incomplete generation replaced complete inventory")
	}
	_, next, err = s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	finishTestInventory(t, s, p.ID, &next, nil)
	view, _ = s.PublicInventory(p.ID, 1, "")
	if !view.Summary.Complete || view.Total != 0 || view.Summary.IPv4 != 0 {
		t.Fatal("successful empty inventory did not retire removed addresses")
	}
}

func TestPublicInventoryRecoveryEncryptionAndAtomicRollback(t *testing.T) {
	s := testStore(t)
	credential := cloudconnection.Default("gcp")
	credential.Mode, credential.CredentialJSON = "imported", []byte(rand.Text())
	p, err := s.SaveWithConnection("", testProject(), credential, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, checkpoint, err := s.begin(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	// Keep unrelated resumable work and a finding alongside the new inventory.
	checkpoint.Status = "interrupted"
	if err := s.finish(p.ID, checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		record.Counts = map[string]int{"HIGH": 1}
		if err := s.put(bucket.Bucket([]byte("findings")), s.fingerprint("test-finding"), Finding{ID: "retained-finding", Rule: "firewall", Severity: "HIGH"}); err != nil {
			return err
		}
		return s.put(bucket, s.fingerprint("project", p.ID), record)
	}); err != nil {
		t.Fatal(err)
	}
	unrelated := encryptedProjectRecords(t, s, p.ID)
	_, cursor, err := s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Rows: []PublicAddress{inventoryTestRow("8.8.4.4")}, Next: "PRIVATE_INVENTORY_TOKEN"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(p.ID, p); err == nil {
		t.Fatal("saved over running inventory")
	}
	if err := s.Delete(p.ID, p.Name); err == nil {
		t.Fatal("deleted running inventory")
	}
	previous := cursor.Revision
	if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Rows: []PublicAddress{inventoryTestRow("1.0.0.1"), {Address: "invalid"}}}, ""); err == nil {
		t.Fatal("invalid page committed")
	}
	view, _ := s.PublicInventory(p.ID, 1, "")
	if view.Total != 1 || cursor.Revision != previous {
		t.Fatal("page rollback changed rows/cursor")
	}
	// Opening an older schema with a running inventory recovers status and the
	// continuation in the upgrade transaction, without changing project data.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("infrastructure-v1"))
		var m metadata
		if err := s.get(b, "metadata", &m); err != nil {
			return err
		}
		m.Schema = 23
		return s.put(b, "metadata", m)
	}); err != nil {
		t.Fatal(err)
	}
	dir := s.root.Name()
	aead, key := s.aead, s.indexKey
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	testRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = testRoot.Close() }()
	data, err := testRoot.ReadFile(Filename)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"8.8.4.4", "inventory-reservation", "PRIVATE_INVENTORY_TOKEN"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("inventory or cursor stored in plaintext")
		}
	}
	reopened, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	view, err = reopened.PublicInventory(p.ID, 1, "")
	if err != nil || view.Summary.Status != "interrupted" || view.Total != 1 {
		t.Fatal("interruption recovery failed", err)
	}
	after := encryptedProjectRecords(t, reopened, p.ID)
	for key, value := range unrelated {
		if !reflect.DeepEqual(after[key], value) {
			t.Fatal("migration rewrote unrelated encrypted record")
		}
	}
	_, resumed, err := reopened.beginInventory(p.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Stage != cursor.Stage || resumed.Token != "PRIVATE_INVENTORY_TOKEN" || resumed.Source != 0 {
		t.Fatal("lost atomic continuation")
	}
	finishTestInventory(t, reopened, p.ID, &resumed, nil)
	connection, project, err := reopened.CloudConnection(p.ID)
	if err != nil || connection.Owner != p.ID || project.Revision != p.Revision || !bytes.Equal(connection.CredentialJSON, credential.CredentialJSON) {
		t.Fatal("recovery changed project or credentials", err)
	}
	if err := reopened.Delete(p.ID, p.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.PublicInventory(p.ID, 1, ""); err == nil {
		t.Fatal("deleted project retained inventory")
	}
}

func TestPublicInventoryCursorLoopsAndScopeChanges(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, _ := s.beginInventory(p.ID, false)
	for range 2 {
		if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Next: "same-token"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if cursor.Source != 1 || cursor.Sources[0].Reason != "invalid_response" {
		t.Fatal("repeated cursor did not terminate source")
	}
	if err := s.interruptInventory(p.ID, cursor, "interrupted"); err != nil {
		t.Fatal(err)
	}
	p.CloudProject = "different-production"
	if _, err := s.Save(p.ID, p); err != nil {
		t.Fatal(err)
	}
	view, err := s.PublicInventory(p.ID, 1, "")
	if err != nil || view.Summary.Status != "not_checked" || view.Total != 0 {
		t.Fatal("project scope change retained inventory", err)
	}
}

func TestPublicInventoryBoundsAndSearchPagination(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	_, cursor, err := s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]PublicAddress, inventoryLimit+1)
	for i := range rows {
		rows[i] = inventoryTestRow(fmt.Sprintf("8.10.%d.%d", i/256, i%256))
	}
	if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Rows: rows}, ""); err != nil {
		t.Fatal(err)
	}
	if cursor.Sources[0].Reason != "limit" || cursor.StageCount != inventoryLimit {
		t.Fatal("row limit was silently truncated or exceeded")
	}
	finishTestInventory(t, s, p.ID, &cursor, nil)
	view, err := s.PublicInventory(p.ID, 2, "INVENTORY-reservation")
	if err != nil || view.Total != inventoryLimit || len(view.Rows) != 25 || view.Page != 2 || view.Summary.Complete {
		t.Fatal("bounded search/pagination failed", err)
	}
	first, err := s.PublicInventory(p.ID, 1, "inventory-reservation")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range first.Rows {
		for _, b := range view.Rows {
			if a.Address == b.Address {
				t.Fatal("pages overlap")
			}
		}
	}
	_, cursor, err = s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := s.commitInventory(p.ID, &cursor, publicInventoryPage{Next: fmt.Sprint(i)}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if cursor.Source != 1 || cursor.Sources[0].Reason != "limit" {
		t.Fatal("page limit not enforced")
	}
}

func TestPublicInventoryConnectorErrorsNeverPersistAPIResponses(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	g := configReader(t, func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/global/addresses") {
			return 403, `{"error":{"message":"PRIVATE_ERROR_BODY","details":[{"domain":"googleapis.com","reason":"SERVICE_DISABLED"}]}}`
		}
		return 200, `{"description":"PRIVATE_API_PAYLOAD","items":{}}`
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return g, nil })
	if err := e.RefreshPublicInventory(p.ID, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.Active() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	view, err := s.PublicInventory(p.ID, 1, "")
	if err != nil || view.Summary.Status != "partial" || view.Summary.Sources[1].Reason != "api_disabled" {
		t.Fatal("API disabled was not exposed as a fixed reason", err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		projectBucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		var walk func(*bolt.Bucket) error
		walk = func(bucket *bolt.Bucket) error {
			return bucket.ForEach(func(key, value []byte) error {
				if value == nil {
					return walk(bucket.Bucket(key))
				}
				var plain json.RawMessage
				if err := s.get(bucket, string(key), &plain); err != nil {
					return err
				}
				if bytes.Contains(plain, []byte("PRIVATE_")) {
					t.Fatal("raw API payload persisted in encrypted record")
				}
				return nil
			})
		}
		return walk(projectBucket)
	}); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(view)
	if bytes.Contains(encoded, []byte("PRIVATE_")) {
		t.Fatal("raw API response reached interface")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGCPPublicInventoryReadOnlySourcesAndNormalization(t *testing.T) {
	responses := map[string]string{
		"/aggregated/addresses":       `{"items":{"regions/asia-northeast1":{"addresses":[{"name":"static-a","address":"8.8.8.8","addressType":"EXTERNAL","status":"RESERVED"},{"name":"internal","address":"10.0.0.1","addressType":"INTERNAL"}]}}}`,
		"/global/addresses":           `{"items":[{"name":"global-a","address":"2606:4700:4700::1111","addressType":"EXTERNAL","status":"IN_USE"}]}`,
		"/aggregated/instances":       `{"items":{"zones/asia-northeast1-a":{"instances":[{"name":"vm-a","networkInterfaces":[{"accessConfigs":[{"natIP":"8.8.8.8"}],"ipv6AccessConfigs":[{"externalIpv6":"2600:1900:4000::1","externalIpv6PrefixLength":96}]}]}]}}}`,
		"/aggregated/forwardingRules": `{"items":{"regions/asia-northeast1":{"forwardingRules":[{"name":"lb-a","IPAddress":"8.8.8.8","loadBalancingScheme":"EXTERNAL"},{"name":"internal-lb","IPAddress":"10.0.0.1","loadBalancingScheme":"INTERNAL"}]}}}`,
		"/global/forwardingRules":     `{"items":[{"name":"lb-global","IPAddress":"1.1.1.1","loadBalancingScheme":"EXTERNAL_MANAGED"}]}`,
	}
	g := configReader(t, func(r *http.Request) (int, string) {
		if !allowedInventoryRead("example-production", r.Method, r.URL.String()) || r.Method != http.MethodGet {
			t.Fatal("inventory left fixed read-only scope")
		}
		if r.URL.Query().Get("maxResults") != "100" {
			t.Fatal("unbounded page size")
		}
		for path, body := range responses {
			if strings.HasSuffix(r.URL.Path, path) {
				return 200, body
			}
		}
		t.Fatal("unexpected endpoint")
		return 500, ""
	})
	for _, source := range inventorySources {
		page, err := g.ReadPublicInventory(context.Background(), testProject(), source, "", 1<<20)
		if err != nil || page.Partial || len(page.Rows) == 0 {
			t.Fatalf("%s: %v %+v", source, err, page)
		}
		if source == "instances" && (len(page.Rows) != 2 || !page.Rows[1].Prefix || page.Rows[1].Address != "2600:1900:4000::/96") {
			t.Fatal("IPv6 range treated as individual host")
		}
	}
	for _, address := range []string{"10.0.0.1", "127.0.0.1", "169.254.1.1", "::1", "fe80::1", "fd00::1", "::ffff:8.8.8.8", "https://attacker.invalid"} {
		if _, ok := inventoryAddress(address, 0, "in_use", PublicAddressResource{Kind: "instance", Name: "test", Scope: "global"}); ok {
			t.Fatal("nonpublic address accepted")
		}
	}
}

func TestGCPPublicInventoryRejectsEndpointAbuseAndPartialResponses(t *testing.T) {
	path, fields := inventoryEndpoint("instances")
	u := "https://compute.googleapis.com/compute/v1/projects/example-production" + path + "?" + url.Values{"fields": {fields}, "maxResults": {"100"}}.Encode()
	if !allowedInventoryRead("example-production", "GET", u) {
		t.Fatal("fixed endpoint rejected")
	}
	for _, bad := range []string{strings.Replace(u, "compute.googleapis.com", "evil.invalid", 1), strings.Replace(u, "example-production", "other-project", 1), u + "&filter=anything", u + "&fields=secret", strings.Replace(u, "/aggregated/instances", "/global/firewalls/x", 1)} {
		if allowedInventoryRead("example-production", "GET", bad) {
			t.Fatal("unsafe inventory endpoint accepted")
		}
	}
	if allowedInventoryRead("example-production", "POST", u) {
		t.Fatal("write method allowed")
	}
	for _, body := range []string{`{"unreachables":["PRIVATE_SCOPE"],"items":{}}`, `{"items":{"zones/us-east1-a":{"warning":{"code":"UNREACHABLE"}}}}`, `{"items":{"zones/us-east1-a":{"instances":[{"name":"vm-a","networkInterfaces":[{"ipv6AccessConfigs":[{"externalIpv6":"2600:1900:4000::1"}]}]}]}}}`} {
		g := configReader(t, func(*http.Request) (int, string) { return 200, body })
		page, err := g.ReadPublicInventory(context.Background(), testProject(), "instances", "", 1<<20)
		if err != nil || !page.Partial {
			t.Fatal("partial response reported complete", err)
		}
	}
}

type inventoryTestReader struct {
	readerFunc
	inventory func(context.Context, string, string) (publicInventoryPage, error)
}

func (r inventoryTestReader) ReadPublicInventory(ctx context.Context, _ Project, source, token string, _ int64) (publicInventoryPage, error) {
	return r.inventory(ctx, source, token)
}

func TestPublicInventoryEngineCancellationResumeAndClose(t *testing.T) {
	s := testStore(t)
	p := saveTestProject(t, s)
	entered := make(chan struct{})
	reader := inventoryTestReader{inventory: func(ctx context.Context, _, _ string) (publicInventoryPage, error) {
		close(entered)
		<-ctx.Done()
		return publicInventoryPage{}, ctx.Err()
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	if err := e.RefreshPublicInventory(p.ID, false); err != nil {
		t.Fatal(err)
	}
	<-entered
	if !e.Active() || !e.ActiveProject(p.ID) {
		t.Fatal("inventory not tracked as active operation")
	}
	if err := e.RefreshPublicInventory(p.ID, false); err == nil {
		t.Fatal("duplicate job allowed")
	}
	e.CancelPublicInventory(p.ID)
	deadline := time.Now().Add(5 * time.Second)
	for e.Active() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	view, err := s.PublicInventory(p.ID, 1, "")
	if err != nil || view.Summary.Status != "interrupted" {
		t.Fatal("cancel not recovered", err)
	}
	e.factory = func(context.Context, Project) (Reader, error) {
		return inventoryTestReader{inventory: func(_ context.Context, source, token string) (publicInventoryPage, error) {
			if token != "" {
				t.Error("unexpected cursor")
			}
			if source == "global_addresses" {
				return publicInventoryPage{}, verificationError("permission_denied")
			}
			return publicInventoryPage{Rows: []PublicAddress{inventoryTestRow("8.8.8.8")}}, nil
		}}, nil
	}
	if err := e.RefreshPublicInventory(p.ID, true); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for e.Active() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	view, err = s.PublicInventory(p.ID, 1, "")
	if err != nil || view.Summary.Status != "partial" || view.Total != 1 || view.Summary.Complete {
		t.Fatal("missing permission became clean inventory", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.RefreshPublicInventory(p.ID, false); err == nil {
		t.Fatal("closed engine started inventory")
	}
}
