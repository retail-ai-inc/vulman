//go:build integration

package epssdb

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// Opt-in public-feed validation. Uses only an isolated temporary database and
// in-memory test key; no workspace, GCP connection, or private CVE list is read.
func TestLivePublicEPSSDownload(t *testing.T) {
	if os.Getenv("VULMAN_LIVE_EPSS") != "1" {
		t.Skip("set VULMAN_LIVE_EPSS=1 to download the public EPSS dataset")
	}
	s, _, _ := testStore(t)
	u := NewUpdater(s)
	defer func() { _ = u.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := u.sync(ctx, false); err != nil {
		t.Fatal("public EPSS import failed", err)
	}
	st, err := u.Stats()
	if err != nil || !st.Initialized || st.Records < 100000 || st.Resumable {
		t.Fatal("public EPSS catalogue not complete", err)
	}
	v, err := s.Lookup([]string{"CVE-2021-44228"})
	if err != nil || len(v.Records) != 1 || v.Records[0].ScoreDate != st.ScoreDate {
		t.Fatal("public reference lookup failed", err)
	}
	report, _ := json.Marshal(map[string]any{"records": st.Records, "score_date": st.ScoreDate, "model": st.Model, "database_bytes": st.Bytes, "downloaded_bytes": st.Downloaded, "reference_lookup": true, "production_workspace_accessed": false, "raw_logs_stored": false})
	t.Log(string(report))
}
