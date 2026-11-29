package infrastructure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"vulman/internal/cloudconnection"
)

type prefetchTestReader struct {
	read     readerFunc
	prefetch readerFunc
}

func TestTCPPrefetchResumesEncryptedCursorAndDeduplicatesExpiredTokenReplay(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	proof := networkEvent(t, 1, 443, cursor.From.Add(-time.Second), "vpc_flow")
	if err := s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "running", Advance: true, Next: "PRIVATE_CONTINUATION_TOKEN", Records: 1, Proofs: []tcpHandshakeProof{testTCPProof(t, s, p, proof)}, Bytes: 100, Elapsed: time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	frozen := cursor
	before := encryptedProjectRecords(t, s, p.ID)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	after := encryptedProjectRecords(t, s, p.ID)
	for name, data := range before {
		if strings.HasPrefix(name, "tcp-prefetch/") && !bytes.Equal(data, after[name]) {
			t.Fatal("recovery rewrote encrypted staged context")
		}
	}
	_, cursor, err = s.begin(p.ID, true)
	if err != nil || cursor.From != frozen.From || cursor.To != frozen.To || cursor.TCPPrefetchToken != frozen.TCPPrefetchToken || cursor.TCPPrefetchElapsed != frozen.TCPPrefetchElapsed || !reflect.DeepEqual(cursor.TCPPrefetch, frozen.TCPPrefetch) {
		t.Fatal("prefetch recovery lost committed cursor", err)
	}
	calls := 0
	reader := prefetchTestReader{prefetch: func(_ context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
		calls++
		if run.From != frozen.From || run.To != frozen.To {
			t.Fatal("resume changed the frozen scope")
		}
		if calls == 1 {
			if token != "PRIVATE_CONTINUATION_TOKEN" {
				t.Fatal("resume ignored saved token")
			}
			return Page{Bytes: 20}, errPageToken
		}
		if token != "" {
			t.Fatal("expired token was not reset")
		}
		return Page{Entries: []Event{proof}, Bytes: 100}, nil
	}}
	if err := (&Engine{store: s}).prefetchTCP(context.Background(), p, &cursor, reader); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || cursor.TCPPrefetch.Proofs != 1 || cursor.TCPPrefetch.Bytes != 220 || cursor.Bytes != 220 || cursor.TCPPrefetchToken != "" || cursor.TCPPrefetch.Status != "complete" {
		t.Fatal("expired-token replay inflated or lost prefetch state")
	}
	request := withoutHandshake(t, proof)
	request.Timestamp = cursor.From.Add(time.Second)
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, request)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkRequests != 1 || cursor.Processed != 1 {
		t.Fatal("recovered context failed to classify main event")
	}
	inspectReplayPrivacy(t, s, []string{"PRIVATE_CONTINUATION_TOKEN", "192.0.2.45", "10.23.45.67", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
}

func TestTCPPrefetchUpgradePreservesLegacyDataAndFrozenPolicy(t *testing.T) {
	dir, key := t.TempDir(), [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	cursor.TCPPrefetch = nil
	cursor.PageToken = "legacy-page"
	cursor.TokenAt = time.Now().UTC()
	if err := s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte("infrastructure-v1"))
		bucket, record, err := s.project(root, p.ID)
		if err != nil {
			return err
		}
		record.Checkpoint = &cursor
		if err := s.put(bucket, s.fingerprint("project", p.ID), record); err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		if err := s.get(bucket, s.fingerprint("project", p.ID), &fields); err != nil {
			return err
		}
		var rules map[string]json.RawMessage
		if err := json.Unmarshal(fields["window_rules"], &rules); err != nil {
			return err
		}
		rules["future_option"] = json.RawMessage(`{"preserved":true}`)
		fields["window_rules"], err = json.Marshal(rules)
		if err != nil {
			return err
		}
		if err := s.put(bucket, s.fingerprint("project", p.ID), fields); err != nil {
			return err
		}
		connection := cloudconnection.Default("gcp")
		connection.Owner, connection.Project, connection.Mode, connection.CredentialJSON = p.ID, p.CloudProject, "json", []byte(rand.Text())
		if err := s.put(bucket, s.fingerprint("cloud-connection", p.ID), connection); err != nil {
			return err
		}
		if err := s.put(bucket.Bucket([]byte("findings")), s.fingerprint("legacy-preserved"), Finding{ID: "legacy", Rule: "secret", Severity: "HIGH", Score: 80, Resource: "anonymized", Occurrences: 1}); err != nil {
			return err
		}
		var meta metadata
		if err := s.get(root, "metadata", &meta); err != nil {
			return err
		}
		meta.Schema = 13
		return s.put(root, "metadata", meta)
	}); err != nil {
		t.Fatal(err)
	}
	before := encryptedProjectRecords(t, s, p.ID)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	after := encryptedProjectRecords(t, s, p.ID)
	for name, data := range before {
		if name != s.fingerprint("project", p.ID) && !bytes.Equal(data, after[name]) {
			t.Fatal("prefetch migration changed unrelated encrypted data")
		}
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		if err := s.get(bucket, s.fingerprint("project", p.ID), &fields); err != nil {
			return err
		}
		if !bytes.Contains(fields["window_rules"], []byte(`"future_option"`)) {
			t.Fatal("prefetch migration rewrote unrelated settings")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || !state.Projects[0].NeedsAssessment || state.Projects[0].Run.Status != "interrupted" || len(state.Findings) != 1 {
		t.Fatal("migration lost data or omitted reassessment notice", err)
	}
	_, resumed, err := s.begin(p.ID, true)
	if err != nil || resumed.TCPPrefetch != nil || resumed.PageToken != "legacy-page" || resumed.Rules != cursor.Rules {
		t.Fatal("migration changed a frozen old assessment", err)
	}
}

func (r prefetchTestReader) Read(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	if r.read == nil {
		return Page{}, nil
	}
	return r.read(ctx, p, run, token, size, budget)
}

func (r prefetchTestReader) ReadTCPHandshakes(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	return r.prefetch(ctx, p, run, token, size, budget)
}

func testTCPProof(t *testing.T, s *Store, p Project, event Event) tcpHandshakeProof {
	t.Helper()
	normalized := s.normalizeGCPEvent(p.ID, event)
	return tcpHandshakeProof{At: event.Timestamp, Forward: normalized.NetworkFlowKey, Reverse: normalized.NetworkReverseKey}
}

func TestTCPPrefetchEstablishesDirectionWithoutAnalyzingEarlierEvents(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	prefetchCalls, logCalls := 0, 0
	reader := prefetchTestReader{
		prefetch: func(_ context.Context, _ Project, run Run, token string, size int, budget int64) (Page, error) {
			prefetchCalls++
			if token != "" || size != tcpPrefetchPageSize || budget != tcpPrefetchByteBudget(p) {
				t.Fatal("prefetch lost its bounds")
			}
			entries := []Event{}
			for n := range 3 {
				entries = append(entries, networkEvent(t, n, 65000+n, run.From.Add(-10*time.Second), "vpc_flow"))
			}
			return Page{Entries: entries, Bytes: 100}, nil
		},
		read: func(_ context.Context, _ Project, run Run, _ string, _ int, _ int64) (Page, error) {
			logCalls++
			state, _ := s.Snapshot("", p.ID)
			if run.TCPPrefetch == nil || run.TCPPrefetch.Status != "complete" || run.Processed != 0 || run.NetworkRequests != 0 || len(state.Findings) != 0 || state.Projects[0].Run.Bytes != 100 {
				t.Fatal("prefetch counted earlier events as analysis or findings")
			}
			entries := []Event{}
			for n := range 3 {
				request := networkEvent(t, n, 65000+n, run.From.Add(time.Second), "vpc_flow")
				entries = append(entries, withoutHandshake(t, request))
				reply := reverseNetworkEvent(t, request, n)
				reply.Timestamp = run.From.Add(2 * time.Second)
				entries = append(entries, reply)
			}
			slices.SortStableFunc(entries, func(a, b Event) int { return a.Timestamp.Compare(b.Timestamp) })
			return Page{Entries: entries, Bytes: 200}, nil
		},
	}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	if err := e.Start(p.ID, false); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, _ := s.Snapshot("", p.ID)
	run := state.Projects[0].Run
	if prefetchCalls != 1 || logCalls != 1 || run.Status != "complete" || run.Processed != 6 || run.NetworkRequests != 3 || run.NetworkReplies != 3 || run.Bytes != 300 || run.Pages != 1 || len(state.Findings) != 1 || state.Findings[0].Threshold.Count != 3 {
		t.Fatal("incorrect prefetch coverage or inflated counters", run)
	}
	if state.Findings[0].Network.RoleSource != "correlated_request" || run.TCPPrefetch.Proofs != 3 {
		t.Fatal("missing connection provenance")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err == nil && (bucket.Bucket([]byte("tcp-prefetch")) != nil || bucket.Bucket([]byte("network-connections")) != nil) {
			t.Error("completed run retained temporary context")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
}

func TestTCPPrefetchStagingRollbackReplayAndChronologicalSeed(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	newer := networkEvent(t, 1, 443, cursor.From.Add(-time.Second), "vpc_flow")
	older := newer
	older.Timestamp = cursor.From.Add(-40 * time.Second)
	first := tcpPrefetchCommit{Status: "running", Advance: true, Next: "ENCRYPTED_PREFETCH_TOKEN_CANARY", Records: 1, Proofs: []tcpHandshakeProof{testTCPProof(t, s, p, newer)}, Bytes: 100, Elapsed: time.Millisecond}
	if err := s.commitTCPPrefetch(p.ID, &cursor, first); err != nil {
		t.Fatal(err)
	}
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	bad := testTCPProof(t, s, p, older)
	bad.At = cursor.From
	if s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "complete", Advance: true, Records: 2, Proofs: []tcpHandshakeProof{testTCPProof(t, s, p, older), bad}}) == nil || !reflect.DeepEqual(before, cursor) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("invalid prefetch page partially committed")
	}
	if err := s.commitTCPPrefetch(p.ID, &cursor, first); err != nil {
		t.Fatal(err)
	}
	if cursor.TCPPrefetch.Proofs != 1 {
		t.Fatal("replayed proof inflated encrypted context")
	}
	if err := s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "complete", Advance: true, Records: 1, Proofs: []tcpHandshakeProof{testTCPProof(t, s, p, older)}}); err != nil {
		t.Fatal(err)
	}
	unknown := withoutHandshake(t, newer)
	unknown.Timestamp, unknown.InsertID = cursor.From.Add(30*time.Second), "unknown-after-prefetch"
	if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, unknown)); err != nil {
		t.Fatal(err)
	}
	if cursor.NetworkRequests != 1 || cursor.NetworkUnknown != 0 || cursor.Processed != 1 {
		t.Fatal("newest-first pages overwrote the newer handshake")
	}
	inspectReplayPrivacy(t, s, []string{"ENCRYPTED_PREFETCH_TOKEN_CANARY", "192.0.2.45", "10.23.45.67", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
	data, _ := json.Marshal(Summary{Run: &cursor.Run})
	if strings.Contains(string(data), "ENCRYPTED_PREFETCH_TOKEN_CANARY") || strings.Contains(string(data), "tcp_prefetch_token") {
		t.Fatal("private prefetch checkpoint reached interface")
	}
}

func TestTCPPrefetchKeepsExpiredAndConflictingFlowsUnknown(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		s := testStore(t)
		p := portScanProject(t, s, 3, 60)
		_, cursor, _ := s.begin(p.ID, false)
		request := networkEvent(t, 1, 443, cursor.From.Add(-time.Second), "vpc_flow")
		proofs := []tcpHandshakeProof{testTCPProof(t, s, p, request)}
		if conflict {
			opposite := changeNetwork(t, reverseNetworkEvent(t, request, 2), func(p map[string]any) { p["connection_direction"] = "INGRESS" })
			proofs = append(proofs, testTCPProof(t, s, p, opposite))
		}
		if err := s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "complete", Advance: true, Records: len(proofs), Proofs: proofs}); err != nil {
			t.Fatal(err)
		}
		unknown := withoutHandshake(t, request)
		unknown.Timestamp = cursor.From.Add(59 * time.Second)
		if conflict {
			unknown.Timestamp = cursor.From.Add(time.Second)
		}
		if err := s.commit(p.ID, &cursor, Page{}, analyzedSecurity(s, p, cursor.Run, unknown)); err != nil {
			t.Fatal(err)
		}
		if cursor.NetworkRequests != 0 || cursor.NetworkUnknown != 1 || conflict && cursor.NetworkConflicting != 1 {
			t.Fatal("unproven request counted after prefetch")
		}
	}
}

func TestTCPPrefetchFinalSeedRollsBackAsOneTransaction(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	first := testTCPProof(t, s, p, networkEvent(t, 1, 443, cursor.From.Add(-2*time.Second), "vpc_flow"))
	second := testTCPProof(t, s, p, networkEvent(t, 2, 444, cursor.From.Add(-time.Second), "vpc_flow"))
	if err := s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "running", Advance: true, Next: "staged", Records: 2, Proofs: []tcpHandshakeProof{first, second}}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket, _, err := s.project(tx.Bucket([]byte("infrastructure-v1")), p.ID)
		if err != nil {
			return err
		}
		key := s.fingerprint("tcp-prefetch-proof", cursor.ID, second.Forward, second.Reverse, second.At.UTC().Format(time.RFC3339Nano))
		second.Reverse = "invalid-key"
		return s.put(bucket.Bucket([]byte("tcp-prefetch")), key, second)
	}); err != nil {
		t.Fatal(err)
	}
	before, records := cursor, encryptedProjectRecords(t, s, p.ID)
	if s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "complete"}) == nil || !reflect.DeepEqual(cursor, before) || !reflect.DeepEqual(records, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("failed seed partially published context or deleted its recovery state")
	}
}

func TestTCPPrefetchBudgetsAndFailuresAllowMainAnalysis(t *testing.T) {
	for _, name := range []string{"records", "pages", "bytes", "deadline", "access", "unsupported", "canceled"} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			p := portScanProject(t, s, 3, 60)
			_, cursor, _ := s.begin(p.ID, false)
			if name == "deadline" {
				if err := s.commitTCPPrefetch(p.ID, &cursor, tcpPrefetchCommit{Status: "running", Elapsed: tcpPrefetchMaxTime - 10*time.Millisecond}); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			if name == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			calls := 0
			reader := prefetchTestReader{prefetch: func(ctx context.Context, _ Project, run Run, token string, size int, budget int64) (Page, error) {
				calls++
				switch name {
				case "bytes":
					return Page{Bytes: budget + 1}, errByteLimit
				case "deadline":
					<-ctx.Done()
					return Page{}, ctx.Err()
				case "access":
					return Page{}, publicError("access")
				}
				page := Page{Next: strconv.Itoa(calls), Bytes: 100}
				if name == "records" {
					for n := range tcpPrefetchPageSize {
						page.Entries = append(page.Entries, networkEvent(t, n, 443, run.From.Add(-time.Second), "vpc_flow"))
					}
				}
				return page, nil
			}}
			var input Reader = reader
			if name == "unsupported" {
				input = readerFunc(func(context.Context, Project, Run, string, int, int64) (Page, error) {
					t.Fatal("unsupported prefetch attempted a normal read")
					return Page{}, nil
				})
			}
			e := &Engine{store: s}
			err := e.prefetchTCP(ctx, p, &cursor, input)
			if name == "canceled" {
				if !errors.Is(err, context.Canceled) || calls != 0 || cursor.TCPPrefetch.Status != "pending" {
					t.Fatal("canceled prefetch changed state")
				}
				return
			}
			if err != nil || !tcpPrefetchDone(cursor.TCPPrefetch) || cursor.Processed != 0 || cursor.NetworkRequests != 0 || cursor.Bytes != cursor.TCPPrefetch.Bytes {
				t.Fatal("prefetch limit interrupted or inflated main analysis", err)
			}
			if name == "records" && (calls != tcpPrefetchMaxRecords/tcpPrefetchPageSize || cursor.TCPPrefetch.Records != tcpPrefetchMaxRecords) || name == "pages" && calls != tcpPrefetchMaxPages {
				t.Fatal("unbounded prefetch reads")
			}
			if name == "access" && (cursor.TCPPrefetch.Status != "unavailable" || cursor.TCPPrefetch.Failure == nil) {
				t.Fatal("missing safe prefetch warning")
			}
			if err := e.ingest(context.Background(), p, &cursor, prefetchTestReader{}); err != nil || cursor.Status != "complete" {
				t.Fatal("main analysis did not continue", err)
			}
		})
	}
}

func TestTCPPrefetchScopeAndFrozenLegacyRun(t *testing.T) {
	for _, sources := range [][]string{{"audit"}, {"firewall"}, {"vpc_flow"}, {"application"}} {
		s := testStore(t)
		p := testProject()
		p.Sources = sources
		p, err := s.Save("", p)
		if err != nil {
			t.Fatal(err)
		}
		_, cursor, _ := s.begin(p.ID, false)
		want := slices.Contains(sources, "vpc_flow") || slices.Contains(sources, "application")
		if (cursor.TCPPrefetch != nil) != want {
			t.Fatal("prefetch enabled for unrelated source")
		}
	}
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	cursor.TCPPrefetch = nil
	if err := s.finish(p.ID, checkpoint{Run: func() Run { run := cursor.Run; run.Status = "interrupted"; return run }()}); err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.begin(p.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{store: s}
	if err := e.prefetchTCP(context.Background(), p, &cursor, prefetchTestReader{prefetch: func(context.Context, Project, Run, string, int, int64) (Page, error) {
		t.Fatal("resumed old run acquired new context")
		return Page{}, nil
	}}); err != nil {
		t.Fatal(err)
	}
}

func TestGCPHandshakePrefetchUsesOnlyBoundedReadOnlyQuery(t *testing.T) {
	p := testProject()
	from := time.Now().UTC().Add(-time.Hour)
	run := Run{Rules: RulesVersion, From: from, To: from.Add(time.Hour)}
	g := configReader(t, func(request *http.Request) (int, string) {
		if request.Method != http.MethodPost || request.URL.Scheme != "https" || request.URL.Host != "logging.googleapis.com" || request.URL.Path != "/v2/entries:list" || len(request.URL.Query()) != 1 || request.URL.Query().Get("fields") != tcpPrefetchFields {
			t.Fatal("prefetch attempted an unexpected endpoint")
		}
		var body struct {
			Resources []string `json:"resourceNames"`
			Filter    string   `json:"filter"`
			Order     string   `json:"orderBy"`
			Size      int      `json:"pageSize"`
			Token     string   `json:"pageToken"`
		}
		if json.NewDecoder(request.Body).Decode(&body) != nil {
			t.Fatal("invalid request")
		}
		scope := p
		scope.Sources = []string{"vpc_flow"}
		window := run
		window.From, window.To = run.From.Add(-time.Minute), run.From
		if !slices.Equal(body.Resources, []string{"projects/" + p.CloudProject}) || body.Filter != logFilter(scope, window)+tcpInitiationLogFilter || body.Order != "timestamp desc" || body.Size != tcpPrefetchPageSize || body.Token != "fixed-token" {
			t.Fatal("prefetch broadened its project, time, source or page scope")
		}
		return 200, `{"entries":[]}`
	})
	if _, err := g.ReadTCPHandshakes(context.Background(), p, run, "fixed-token", tcpPrefetchPageSize, 1024); err != nil {
		t.Fatal(err)
	}
	if _, err := g.ReadTCPHandshakes(context.Background(), p, run, "", 10000, 1024); err == nil {
		t.Fatal("unbounded page accepted")
	}
}
