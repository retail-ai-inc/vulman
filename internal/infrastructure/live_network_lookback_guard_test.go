//go:build integration

package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEarlierHandshakesUseExactTuplesAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proofAge time.Duration
		seconds  int
		change   func(*testing.T, Event) Event
		opposing bool
		want     liveHandshakeMatch
	}{
		{name: "request", proofAge: 10 * time.Second, seconds: 60, want: liveHandshakeMatch{Requests: 1}},
		{name: "reply", proofAge: 10 * time.Second, seconds: 60, change: func(t *testing.T, e Event) Event { return reverseNetworkEvent(t, e, 2) }, want: liveHandshakeMatch{Replies: 1}},
		{name: "expired at strict boundary", proofAge: 60 * time.Second, seconds: 60, want: liveHandshakeMatch{Unresolved: 1}},
		{name: "older evidence candidate", proofAge: 90 * time.Second, seconds: 180, want: liveHandshakeMatch{Requests: 1}},
		{name: "different source port", proofAge: 10 * time.Second, seconds: 60, change: func(t *testing.T, e Event) Event {
			return changeNetwork(t, e, func(p map[string]any) { p["connection"].(map[string]any)["src_port"] = 54322 })
		}, want: liveHandshakeMatch{Unresolved: 1}},
		{name: "different network scope", proofAge: 10 * time.Second, seconds: 60, change: func(t *testing.T, e Event) Event {
			return changeNetwork(t, e, func(p map[string]any) { p["dest_vpc"].(map[string]any)["vpc_name"] = "other-network" })
		}, want: liveHandshakeMatch{Unresolved: 1}},
		{name: "opposing proofs", proofAge: 10 * time.Second, seconds: 60, opposing: true, want: liveHandshakeMatch{Conflicting: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			p := portScanProject(t, s, 3, 60)
			_, cursor, _ := s.begin(p.ID, false)
			proof := networkEvent(t, 1, 443, cursor.From.Add(-tc.proofAge), "vpc_flow")
			target := withoutHandshake(t, proof)
			target.Timestamp = cursor.From
			if tc.change != nil {
				target = tc.change(t, target)
			}
			proofs := []SecurityEvent{liveNetworkEvidenceOnly(s.normalizeGCPEvent(p.ID, proof))}
			if tc.opposing {
				opposite := changeNetwork(t, reverseNetworkEvent(t, proof, 2), func(p map[string]any) { p["connection_direction"] = "INGRESS" })
				proofs = append(proofs, liveNetworkEvidenceOnly(s.normalizeGCPEvent(p.ID, opposite)))
			}
			before := encryptedProjectRecords(t, s, p.ID)
			got, err := probeLiveHandshakeMatches(context.Background(), s, p, cursor.Run, proofs, []SecurityEvent{liveNetworkEvidenceOnly(s.normalizeGCPEvent(p.ID, target))}, tc.seconds)
			tc.want.Seconds = tc.seconds
			if err != nil || got != tc.want || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
				t.Fatalf("incorrect or non-atomic diagnostic: %+v %v", got, err)
			}
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			for _, canary := range []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"} {
				if bytes.Contains(data, []byte(canary)) {
					t.Fatal("raw evidence escaped diagnostic")
				}
			}
		})
	}
}

func TestLiveTCPPrefetchGuardAllowsOnlyFixedContextRead(t *testing.T) {
	p := testProject()
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC()}
	scope, window := p, run
	scope.Sources = []string{"vpc_flow"}
	window.From, window.To = run.From.Add(-tcpPrefetchLookback), run.From
	endpoint := loggingEndpoint + "?" + url.Values{"fields": {tcpPrefetchFields}}.Encode()
	for _, mutation := range []string{"valid", "filter", "project", "order", "size", "fields", "method", "disabled"} {
		body := map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(scope, window) + tcpInitiationLogFilter, "orderBy": "timestamp desc", "pageSize": tcpPrefetchPageSize}
		address, method := endpoint, http.MethodPost
		switch mutation {
		case "filter":
			body["filter"] = "timestamp >= 0"
		case "project":
			body["resourceNames"] = []string{"projects/other-project"}
		case "order":
			body["orderBy"] = "timestamp asc"
		case "size":
			body["pageSize"] = 1000
		case "fields":
			address += "&extra=1"
		case "method":
			method = http.MethodDelete
		}
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(method, address, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		called := false
		guard := liveNetworkTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, allowTCPPrefetch: mutation != "disabled", base: transportFunc(func(*http.Request) (*http.Response, error) {
			called = true
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
		})}
		response, err := guard.RoundTrip(request)
		if mutation == "valid" && (err != nil || !called) || mutation != "valid" && (err == nil || called) {
			t.Fatalf("prefetch allowlist failed for %s", mutation)
		}
		if response != nil {
			_ = response.Body.Close()
		}
	}
}

type liveHandshakeCancelContext struct {
	context.Context
	calls int
}

func (c *liveHandshakeCancelContext) Err() error {
	c.calls++
	if c.calls >= 2 {
		return context.Canceled
	}
	return nil
}

func TestEarlierHandshakeFailuresNeverPublishPartialAnalysis(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	proof := liveNetworkEvidenceOnly(s.normalizeGCPEvent(p.ID, networkEvent(t, 1, 443, cursor.From.Add(-10*time.Second), "vpc_flow")))
	target := proof
	target.Time, target.Network = cursor.From, &NetworkEvidence{}
	*target.Network = *proof.Network
	target.Network.Role, target.Network.RoleSource = "unknown", "unresolved"
	for _, failure := range []string{"canceled after proof write", "future proof", "invalid schema after proof write"} {
		t.Run(failure, func(t *testing.T) {
			ctx := context.Context(context.Background())
			proofs := []SecurityEvent{proof}
			if failure == "canceled after proof write" {
				ctx = &liveHandshakeCancelContext{Context: context.Background()}
			}
			if failure == "future proof" {
				future := proof
				future.Time = cursor.From
				proofs = append(proofs, future)
			}
			if failure == "invalid schema after proof write" {
				invalid := proof
				invalid.Schema++
				proofs = append(proofs, invalid)
			}
			before := encryptedProjectRecords(t, s, p.ID)
			got, err := probeLiveHandshakeMatches(ctx, s, p, cursor.Run, proofs, []SecurityEvent{target}, 60)
			if err == nil || got != (liveHandshakeMatch{Seconds: 60}) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
				t.Fatal("failed analysis changed state or published partial counts")
			}
			if failure == "canceled after proof write" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was not preserved")
			}
		})
	}
}

func TestEarlierHandshakeReadsAreBoundedAndUseNewestEvidence(t *testing.T) {
	s := testStore(t)
	p := portScanProject(t, s, 3, 60)
	p.Sources = []string{"vpc_flow"}
	_, cursor, _ := s.begin(p.ID, false)
	run := cursor.Run
	run.From, run.To = cursor.From.Add(-liveHandshakeLookback), cursor.From
	calls := 0
	reader := readerFunc(func(ctx context.Context, got Project, actual Run, token string, size int, budget int64) (Page, error) {
		if got.ID != p.ID || actual.From != run.From || actual.To != run.To || size != liveHandshakePageSize || budget != liveHandshakeMaxBytes-int64(calls*100) {
			t.Fatal("lost bounded query scope")
		}
		page := Page{Bytes: 100, Next: strconv.Itoa(calls + 1)}
		for n := range liveHandshakePageSize {
			page.Entries = append(page.Entries, networkEvent(t, calls*liveHandshakePageSize+n, 443, run.To.Add(-time.Duration(calls*liveHandshakePageSize+n+1)*time.Millisecond), "vpc_flow"))
		}
		calls++
		return page, nil
	})
	before := encryptedProjectRecords(t, s, p.ID)
	read, proofs, err := readLiveHandshakeProofs(context.Background(), s, reader, p, run)
	if err != nil || read.Complete || read.Records != liveHandshakeMaxRecords || read.Proofs != liveHandshakeMaxRecords || calls != liveHandshakeMaxPages || len(proofs) != liveHandshakeMaxRecords || read.Limit != "records_or_pages" || !slices.IsSortedFunc(proofs, func(a, b SecurityEvent) int { return a.Time.Compare(b.Time) }) || !reflect.DeepEqual(before, encryptedProjectRecords(t, s, p.ID)) {
		t.Fatal("unbounded or mutating lookback read", err)
	}
	reader = readerFunc(func(context.Context, Project, Run, string, int, int64) (Page, error) {
		return Page{Bytes: liveHandshakeMaxBytes + 1}, errByteLimit
	})
	read, proofs, err = readLiveHandshakeProofs(context.Background(), s, reader, p, run)
	if !errors.Is(err, errByteLimit) || read.Limit != "bytes" || len(proofs) != 0 {
		t.Fatal("byte limit was ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	read, proofs, err = readLiveHandshakeProofs(ctx, s, reader, p, run)
	if !errors.Is(err, context.Canceled) || read.Limit != "time_or_cancellation" || len(proofs) != 0 {
		t.Fatal("canceled lookback read continued")
	}
}

func TestEarlierHandshakeProjectionRetainsFixedReadScope(t *testing.T) {
	p := testProject()
	p.Sources = []string{"vpc_flow"}
	run := Run{Rules: RulesVersion, From: time.Now().UTC().Add(-liveHandshakeLookback), To: time.Now().UTC()}
	run.From = run.To.Add(-liveHandshakeLookback)
	for _, valid := range []bool{true, false} {
		input := map[string]any{"resourceNames": []string{"projects/" + p.CloudProject}, "filter": logFilter(p, run), "orderBy": "timestamp asc", "pageSize": liveHandshakePageSize}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPost, loggingEndpoint, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		called := false
		guard := liveNetworkTransport{guard: &liveReadGuard{project: p.CloudProject, counts: map[string]int{}}, project: p, run: run, initiationOnly: valid, proofProjection: true, base: transportFunc(func(request *http.Request) (*http.Response, error) {
			called = true
			var body struct {
				Filter string `json:"filter"`
				Order  string `json:"orderBy"`
			}
			if json.NewDecoder(request.Body).Decode(&body) != nil || body.Filter != logFilter(p, run)+tcpInitiationLogFilter || body.Order != "timestamp desc" || len(request.URL.Query()) != 1 || request.URL.Query().Get("fields") != liveHandshakeFields {
				t.Fatal("projection broadened or reordered the query")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"entries":[]}`))}, nil
		})}
		response, err := guard.RoundTrip(request)
		if valid && (err != nil || !called) || !valid && (err == nil || called) {
			t.Fatal("incorrect projection allowlist behavior")
		}
		if response != nil {
			_ = response.Body.Close()
		}
	}
}
