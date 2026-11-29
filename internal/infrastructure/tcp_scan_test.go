package infrastructure

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func tcpFixture(t *testing.T) (*Store, Project, TCPScanInput) {
	t.Helper()
	s := testStore(t)
	p := saveTestProject(t, s)
	_, inventory, err := s.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	first := inventoryTestRow("8.8.8.8")
	first.Status = "in_use"
	second := inventoryTestRow("8.8.4.4")
	second.Status = "in_use"
	prefix, ok := inventoryAddress("2600:1900:4000::", 96, "in_use", PublicAddressResource{Kind: "instance", Name: "prefix", Scope: "global"})
	if !ok {
		t.Fatal("prefix fixture invalid")
	}
	finishTestInventory(t, s, p.ID, &inventory, []PublicAddress{first, second, prefix, inventoryTestRow("1.1.1.1")})
	settings := DefaultTCPScanSettings()
	settings.Ports = "80-83"
	settings.Rate = 100
	return s, p, TCPScanInput{Settings: settings, Addresses: []string{first.Address}, InventoryRevision: inventory.Revision, Confirmed: true}
}

func TestTCPSettingsAndNumericPublicTargets(t *testing.T) {
	settings := DefaultTCPScanSettings()
	settings.Ports = "443,80,81-82,80,65535"
	ports, err := parseTCPPorts(&settings)
	if err != nil || !reflect.DeepEqual(ports, []int{80, 81, 82, 443, 65535}) || settings.Ports != "80-82,443,65535" {
		t.Fatal("port normalization failed", err)
	}
	for _, text := range []string{"", "0", "65536", "-1", "80-22", "1-2-3", "80,", "https", "+80", "80;id"} {
		settings.Ports = text
		if _, err := parseTCPPorts(&settings); err == nil {
			t.Fatal("invalid ports accepted")
		}
	}
	for _, address := range []string{"localhost", "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.100.100.200", "0.0.0.1", "192.0.2.1", "198.18.0.1", "240.0.0.1", "::1", "fd00::1", "fe80::1%en0", "::ffff:8.8.8.8", "64:ff9b::a00:1", "2002:a00:1::", "8.8.8.8/32"} {
		if validTCPAddress(address) {
			t.Fatal("nonpublic or indirect target accepted")
		}
	}
	if !validTCPAddress("8.8.8.8") || !validTCPAddress("2606:4700:4700::1111") {
		t.Fatal("public literal rejected")
	}
}

func TestTCPRequiresExplicitConsentAndCurrentInUseInventory(t *testing.T) {
	s, p, input := tcpFixture(t)
	for _, change := range []func(*TCPScanInput){
		func(v *TCPScanInput) { v.Confirmed = false }, func(v *TCPScanInput) { v.InventoryRevision-- },
		func(v *TCPScanInput) { v.Addresses = []string{"1.1.1.1"} }, func(v *TCPScanInput) { v.Addresses = []string{"127.0.0.1"} },
		func(v *TCPScanInput) { v.Addresses = []string{"2600:1900:4000::/96"} }, func(v *TCPScanInput) { v.Addresses = []string{"9.9.9.9"} },
		func(v *TCPScanInput) { v.Settings.Concurrency = 33 }, func(v *TCPScanInput) { v.Settings.Rate = 101 },
		func(v *TCPScanInput) { v.Settings.TimeoutMS = 249 }, func(v *TCPScanInput) { v.Settings.MaxMinutes = 31 },
		func(v *TCPScanInput) { v.Settings.Ports = "1-65535"; v.Addresses = []string{"8.8.8.8", "8.8.4.4"} },
	} {
		bad := input
		change(&bad)
		if _, _, err := s.beginTCPScan(p.ID, bad, false); err == nil {
			t.Fatal("invalid/unconsented scan started")
		}
	}
	options, err := s.TCPScanOptions(p.ID, false)
	if err != nil || !reflect.DeepEqual(options.Addresses, []string{"8.8.4.4", "8.8.8.8"}) {
		t.Fatal("options included prefix or reserved IP", err)
	}
}

func TestTCPAtomicBatchesEncryptedRecoveryAndRetainedResults(t *testing.T) {
	s, p, input := tcpFixture(t)
	before, _ := s.Snapshot("", p.ID)
	plan, cursor, err := s.beginTCPScan(p.ID, input, false)
	if err != nil {
		t.Fatal(err)
	}
	ports, _ := parseTCPPorts(&plan.Settings)
	if _, _, err := s.beginInventory(p.ID, false); err == nil {
		t.Fatal("inventory changed during scan")
	}
	if _, err := s.Save(p.ID, p); err == nil {
		t.Fatal("project changed during scan")
	}
	if err := s.Delete(p.ID, p.Name); err == nil {
		t.Fatal("project deleted during scan")
	}
	unchanged := encryptedProjectRecords(t, s, p.ID)
	if err := s.commitTCPScan(p.ID, &cursor, plan, ports, []tcpProbe{{0, "open"}, {1, "RAW_SOCKET_ERROR"}}); err == nil {
		t.Fatal("invalid batch committed")
	}
	if !reflect.DeepEqual(unchanged, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed batch changed records or cursor")
	}
	if err := s.commitTCPScan(p.ID, &cursor, plan, ports, []tcpProbe{{0, "open"}, {1, "closed"}}); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Snapshot(before.Version, p.ID)
	if after.Findings != nil || after.Images != nil {
		t.Fatal("port progress reloaded unrelated findings")
	}
	disk, err := s.root.ReadFile(Filename)
	if err != nil || bytes.Contains(disk, []byte("8.8.8.8")) || bytes.Contains(disk, []byte(input.Settings.Ports)) {
		t.Fatal("scan metadata was not encrypted")
	}
	dir, aead, key := s.root.Name(), s.aead, s.indexKey
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 24
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	unrelated := encryptedProjectRecords(t, s, p.ID)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	current := encryptedProjectRecords(t, reopened, p.ID)
	for name, value := range unrelated {
		if name != s.fingerprint("tcp-scan", p.ID) && !bytes.Equal(value, current[name]) {
			t.Fatal("recovery rewrote unrelated encrypted data")
		}
	}
	view, err := reopened.TCPScanResults(p.ID, 1, "")
	if err != nil || view.Summary.Current.Status != "interrupted" || !view.Summary.CanResume || view.Summary.Current.Processed != 2 {
		t.Fatal("recovery lost cursor", err)
	}
	options, err := reopened.TCPScanOptions(p.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	input.InventoryRevision = options.InventoryRevision
	plan, cursor, err = reopened.beginTCPScan(p.ID, input, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.commitTCPScan(p.ID, &cursor, plan, ports, []tcpProbe{{2, "timeout"}, {3, "error"}}); err != nil {
		t.Fatal(err)
	}
	view, err = reopened.TCPScanResults(p.ID, 1, "")
	if err != nil || view.Summary.Current.Status != "complete" || len(view.Rows) != 1 || !reflect.DeepEqual(view.Rows[0].OpenPorts, []int{80}) || view.Rows[0].Timeout != 1 || view.Rows[0].Errors != 1 {
		t.Fatal("outcomes became a false clean scan", err)
	}
	input.Settings.Ports = "443"
	_, retry, err := reopened.beginTCPScan(p.ID, input, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.stopTCPScan(p.ID, retry, "interrupted"); err != nil {
		t.Fatal(err)
	}
	retained, err := reopened.TCPScanResults(p.ID, 1, "")
	if err != nil || !reflect.DeepEqual(retained.Rows, view.Rows) || retained.Summary.Completed.Processed != 4 {
		t.Fatal("interrupted refresh replaced completed results", err)
	}
	_, inventory, err := reopened.beginInventory(p.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	row := inventoryTestRow("8.8.8.8")
	row.Status = "in_use"
	finishTestInventory(t, reopened, p.ID, &inventory, []PublicAddress{row})
	retained, err = reopened.TCPScanResults(p.ID, 1, "")
	if err != nil || !retained.Summary.Stale || retained.Summary.CanResume {
		t.Fatal("changed inventory resumed a stale target set", err)
	}
	p.CloudProject = "new-production"
	if _, err := reopened.Save(p.ID, p); err != nil {
		t.Fatal(err)
	}
	cleared, err := reopened.TCPScanResults(p.ID, 1, "")
	if err != nil || len(cleared.Rows) != 0 || cleared.Summary.Current.Status != "not_scanned" {
		t.Fatal("scope change kept old IP results", err)
	}
}

func TestTCPEngineBoundsConcurrencyAndClosesConnections(t *testing.T) {
	s, p, input := tcpFixture(t)
	input.Settings.Ports = "1-12"
	input.Settings.Concurrency = 3
	engine := New(s, nil)
	var active, peak, closed atomic.Int32
	engine.tcpDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" {
			t.Error("unexpected protocol")
		}
		count := active.Add(1)
		for old := peak.Load(); count > old; old = peak.Load() {
			if peak.CompareAndSwap(old, count) {
				break
			}
		}
		defer active.Add(-1)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
		first, second := net.Pipe()
		_ = second.Close()
		return &tcpTestConn{Conn: first, closed: &closed}, nil
	}
	started := time.Now()
	if err := engine.StartTCPScan(p.ID, input, false); err != nil {
		t.Fatal(err)
	}
	if err := engine.StartTCPScan("other", input, false); err == nil {
		t.Fatal("global scan concurrency limit bypassed")
	}
	waitTCPTest(t, engine, p.ID)
	view, err := s.TCPScanResults(p.ID, 1, "")
	if err != nil || view.Summary.Current.Open != 12 || peak.Load() > 3 || peak.Load() < 2 || closed.Load() != 12 || time.Since(started) < 110*time.Millisecond {
		t.Fatal("concurrency/rate/socket bounds failed", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
}

type tcpTestConn struct {
	net.Conn
	closed *atomic.Int32
}

func (c *tcpTestConn) Close() error { c.closed.Add(1); return c.Conn.Close() }

func waitTCPTest(t *testing.T, e *Engine, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for e.ActiveProject(id) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if e.ActiveProject(id) {
		t.Fatal("scan did not stop within local test bound")
	}
}

func TestTCPCancellationPreservesResumeAndShutdown(t *testing.T) {
	s, p, input := tcpFixture(t)
	engine := New(s, nil)
	entered := make(chan struct{})
	var once sync.Once
	engine.tcpDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := engine.StartTCPScan(p.ID, input, false); err != nil {
		t.Fatal(err)
	}
	<-entered
	engine.CancelTCPScan(p.ID)
	waitTCPTest(t, engine, p.ID)
	view, err := s.TCPScanResults(p.ID, 1, "")
	if err != nil || !view.Summary.CanResume || view.Summary.Current.Processed != 0 || view.Summary.Current.Status != "interrupted" {
		t.Fatal("cancel committed unfinished batch", err)
	}
	input.Confirmed = false
	if err := engine.StartTCPScan(p.ID, input, true); err == nil {
		t.Fatal("resume bypassed consent")
	}
	input.Confirmed = true
	if err := engine.StartTCPScan(p.ID, input, true); err != nil {
		t.Fatal(err)
	}
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTCPConnectUsesHandshakeOnlyAgainstLocalServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	read := make(chan int, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			read <- -1
			return
		}
		defer func() { _ = connection.Close() }()
		_ = connection.SetReadDeadline(time.Now().Add(time.Second))
		data, _ := io.ReadAll(connection)
		read <- len(data)
	}()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort("8.8.8.8", strconv.Itoa(443)) {
			t.Error("literal target changed")
		}
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	if state := tcpConnect(context.Background(), dial, "8.8.8.8", 443, 1000); state != "open" {
		t.Fatal("listening port not detected")
	}
	if count := <-read; count != 0 {
		t.Fatal("application payload was sent")
	}
	for _, test := range []struct {
		err   error
		state string
	}{{syscall.ECONNREFUSED, "closed"}, {context.DeadlineExceeded, "timeout"}, {errors.New("PRIVATE_SOCKET_ERROR"), "error"}} {
		state := tcpConnect(context.Background(), func(context.Context, string, string) (net.Conn, error) { return nil, test.err }, "8.8.8.8", 443, 1000)
		if state != test.state {
			t.Fatal("ambiguous error became closed/open")
		}
	}
}
