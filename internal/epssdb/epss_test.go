package epssdb

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testStore(t *testing.T) (*Store, cipher.AEAD, [32]byte) {
	t.Helper()
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.TempDir(), aead, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, aead, key
}

func compressed(t *testing.T, content string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := io.WriteString(w, content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func feed(date string, count int) string {
	var out strings.Builder
	fmt.Fprintf(&out, "#model_version:v2026.06.15,score_date:%sT00:00:00+0000\ncve,epss,percentile\n", date)
	for i := 0; i < count; i++ {
		p, rank := "0.1", "0.2"
		if i == 0 {
			p, rank = "0", "0"
		}
		fmt.Fprintf(&out, "CVE-2026-%05d,%s,%s\n", 10000+i, p, rank)
	}
	return out.String()
}

func updater(s *Store, data []byte) *Updater {
	u := NewUpdater(s)
	u.minimum = 1
	u.HTTP = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.Header.Get("Accept-Encoding") != "identity" {
			return nil, errors.New("unexpected request")
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}}, nil
	})}
	return u
}

func lookup(t *testing.T, s *Store) View {
	t.Helper()
	v, err := s.Lookup([]string{"CVE-2026-10000"})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEPSSInterruptedImportRecoversEncryptedPrefixAndActivatesAtomically(t *testing.T) {
	s, aead, key := testStore(t)
	defer func() { _ = s.Close() }()
	dir := s.root.Name()
	if err := updater(s, compressed(t, feed("2026-01-01", 1))).sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	before := lookup(t, s)
	full := compressed(t, feed("2026-01-02", 1050))
	u := updater(s, full[:len(full)-8])
	if err := u.sync(context.Background(), false); err == nil {
		t.Fatal("truncated gzip activated")
	}
	m, err := s.meta()
	if err != nil || m.Pending == nil || m.Pending.Offset != 1024 {
		t.Fatal("committed import prefix missing", err)
	}
	if !reflect.DeepEqual(before, lookup(t, s)) {
		t.Fatal("partial staging replaced complete data")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, aead, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater(s, full).sync(context.Background(), false); err != nil {
		t.Fatal("prefix replay failed", err)
	}
	m, err = s.meta()
	if err != nil || m.Pending != nil || m.Count != 1050 || m.Date != "2026-01-02" {
		t.Fatal("generation not activated", err)
	}
	view := lookup(t, s)
	if len(view.Records) != 1 || view.Records[0].Probability != 0 || view.Records[0].Percentile != 0 || view.Records[0].ScoreDate != m.Date {
		t.Fatal("zero or score-date provenance lost")
	}
	raw, err := s.root.ReadFile(Filename)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CVE-2026-10000", "v2026.06.15", "cve,epss,percentile"} {
		if bytes.Contains(raw, []byte(canary)) {
			t.Fatal("plaintext EPSS data found")
		}
	}
}

func TestEPSSChangedPrefixResetsStagingWithoutChangingActiveData(t *testing.T) {
	s, _, _ := testStore(t)
	defer func() { _ = s.Close() }()
	if err := updater(s, compressed(t, feed("2026-01-01", 1))).sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	active := lookup(t, s)
	full := compressed(t, feed("2026-01-02", 1050))
	if err := updater(s, full[:len(full)-8]).sync(context.Background(), false); err == nil {
		t.Fatal("expected interrupted feed")
	}
	changed := compressed(t, strings.Replace(feed("2026-01-02", 1050), ",0,0\n", ",0.9,0.99\n", 1))
	if err := updater(s, changed).sync(context.Background(), false); err == nil {
		t.Fatal("changed prefix reused")
	}
	m, _ := s.meta()
	if m.Pending != nil || !reflect.DeepEqual(active, lookup(t, s)) {
		t.Fatal("invalid prefix was not fenced")
	}
	if err := updater(s, changed).sync(context.Background(), false); err != nil {
		t.Fatal("reset prefix could not retry", err)
	}
	if lookup(t, s).Records[0].Probability != 0.9 {
		t.Fatal("replacement not activated")
	}
}

func TestEPSSValidationAndCancelledActivationKeepCompleteGeneration(t *testing.T) {
	s, _, _ := testStore(t)
	defer func() { _ = s.Close() }()
	if err := updater(s, compressed(t, feed("2026-01-02", 1))).sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	active := lookup(t, s)
	for _, body := range []string{feed("2026-01-01", 1), strings.Replace(feed("2026-01-03", 1), ",0,0\n", ",NaN,0\n", 1), strings.Replace(feed("2026-01-03", 1), ",0,0\n", ",1.1,0\n", 1), feed("2026-01-03", 0), feed("2026-01-03", 1) + "CVE-2026-10000,0,0\n", strings.Repeat("x", 5000) + "\n", feed("2026-01-03", 1) + "bad,row"} {
		if err := updater(s, compressed(t, body)).sync(context.Background(), true); err == nil {
			t.Fatal("invalid feed accepted")
		}
		if !reflect.DeepEqual(active, lookup(t, s)) {
			t.Fatal("invalid feed replaced prior catalogue")
		}
	}
	job, err := s.begin("2026-01-03", "v2026.06.15", true)
	if err != nil {
		t.Fatal(err)
	}
	row := Row{CVE: "CVE-2026-10000", Probability: 0.5, Percentile: 0.8}
	if err := s.batch(context.Background(), &job, []Row{row}, "hash"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.activate(ctx, job, 1); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled activation committed", err)
	}
	if !reflect.DeepEqual(active, lookup(t, s)) {
		t.Fatal("cancel changed visible generation")
	}
	if _, err := s.Lookup([]string{"CVE-2026-10000 <script>"}); err == nil {
		t.Fatal("invalid lookup identity accepted")
	}
}

type cancelledReader struct{ ctx context.Context }

func (r cancelledReader) Read([]byte) (int, error) { <-r.ctx.Done(); return 0, r.ctx.Err() }

func (r cancelledReader) Close() error { return nil }

func TestEPSSStopAndCloseCancelOutstandingDownload(t *testing.T) {
	s, _, _ := testStore(t)
	u := NewUpdater(s)
	started := make(chan struct{})
	u.HTTP = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		close(started)
		return &http.Response{StatusCode: 200, ContentLength: -1, Body: cancelledReader{r.Context()}, Header: http.Header{}}, nil
	})}
	if err := u.Start(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("download did not start")
	}
	if err := u.Start(context.Background(), false); err == nil {
		t.Fatal("duplicate updater started")
	}
	u.Stop()
	done := make(chan error, 1)
	go func() { done <- u.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("download cancellation blocked shutdown")
	}
	if err := u.Start(context.Background(), false); err == nil {
		t.Fatal("closed updater restarted")
	}
}
