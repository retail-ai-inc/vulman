package nvddb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"vulman/internal/apperror"
)

func TestDictionaryTotalMismatchExplainsCountsAndPreservesPublicationAcrossRecovery(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{42}, 32)
	s, err := Open(dir, testAEAD(t, key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx := context.Background()
	readyCatalogue(t, s, []json.RawMessage{advisory("CVE-2026-0001", "Existing Go advisory", testCPE)})
	before, err := s.Stats()
	if err != nil {
		t.Fatal(err)
	}
	nvd, nvdBytes := fixture(t, "nvd", envelope(t, "nvd", []json.RawMessage{advisory("CVE-2026-0002", "Updated Go advisory", testCPE)}, 1))
	rows := make([]json.RawMessage, batchLimit("cpe")+6)
	for i := range rows {
		rows[i] = dictionary(fmt.Sprintf("unpublished-%d", i), testCPE)
	}
	// Reproduce the official archive: every chunk's count and the archive's
	// size/hash agree, but the shared total is five larger than the actual rows.
	cpe, cpeBytes := fixture(t, "cpe", envelope(t, "cpe", rows[:2000], len(rows)+5), envelope(t, "cpe", rows[2000:], len(rows)+5))
	if err := s.begin(ctx, false, []Feed{nvd, cpe}); err != nil {
		t.Fatal(err)
	}
	configure := func(u *Updater) {
		u.HTTP.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
			var body []byte
			switch r.URL.String() {
			case nvd.MetaURL:
				body = []byte(metaText(nvd))
			case nvd.URL:
				body = nvdBytes
			case cpe.MetaURL:
				body = []byte(metaText(cpe))
			case cpe.URL:
				body = cpeBytes
			default:
				t.Fatalf("unexpected feed request: %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
		})
	}
	u := NewUpdater(s)
	configure(u)
	err = u.sync(ctx, false)
	if err == nil {
		t.Fatal("inconsistent dictionary was accepted")
	}
	message := apperror.Public(err).English()
	for _, detail := range []string{"dictionary:", fmt.Sprint(len(rows)), fmt.Sprint(len(rows) + 5), "Retry", "previous"} {
		if !strings.Contains(message, detail) {
			t.Fatalf("missing actionable detail %q in %q", detail, message)
		}
	}
	assertPreviousDictionary := func() {
		t.Helper()
		stats, err := s.Stats()
		if err != nil || !stats.Initialized || stats.CPEs != before.CPEs || !stats.CPEAt.Equal(before.CPEAt) || !stats.CheckedAt.Equal(before.CheckedAt) || !stats.Resumable || stats.Imported != batchLimit("cpe") {
			t.Fatalf("failed update changed publication or lost its checkpoint: %+v %v", stats, err)
		}
		result, err := s.Query(ctx, "", testCPE)
		if err != nil || len(result.Records) == 0 || result.Uncertain {
			t.Fatalf("previous published dictionary is unavailable: %+v %v", result, err)
		}
	}
	assertPreviousDictionary()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testAEAD(t, key))
	if err != nil {
		t.Fatal(err)
	}
	assertPreviousDictionary()
	// A subsequently corrected archive must restart its staged dictionary,
	// rather than skip the old offset or retain records from the failed feed.
	for i := range rows {
		rows[i] = dictionary(fmt.Sprintf("corrected-%d", i), testCPE)
	}
	cpe, cpeBytes = fixture(t, "cpe", envelope(t, "cpe", rows[:2000], len(rows)), envelope(t, "cpe", rows[2000:], len(rows)))
	u = NewUpdater(s)
	configure(u)
	if err := u.sync(ctx, false); err != nil {
		t.Fatal(err)
	}
	stats, err := s.Stats()
	if err != nil || stats.CPEs != uint64(len(rows)) || stats.Resumable || !stats.CPEAt.Equal(cpe.At) {
		t.Fatalf("corrected dictionary did not publish cleanly: %+v %v", stats, err)
	}
}
