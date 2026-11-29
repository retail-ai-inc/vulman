package infrastructure

import (
	"bytes"
	"encoding/json"
	"testing"
	"testing/fstest"

	"vulman/internal/apperror"
)

func TestApplicationOAuthClientRequiresRegisteredDesktopConfiguration(t *testing.T) {
	if _, err := applicationGCPDesktopClient(fstest.MapFS{}); apperror.Public(err).Code != "cloud_oauth_setup_required" {
		t.Fatal("unconfigured build did not report the required setup")
	}
	data := testOAuthClient(t)
	files := fstest.MapFS{"oauth-client/google.json": {Data: data}}
	got, err := applicationGCPDesktopClient(files)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("application Desktop OAuth client was rejected")
	}
	var document map[string]map[string]string
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	document["installed"]["token_uri"] = "http://127.0.0.1/token"
	invalid, _ := json.Marshal(document)
	files["oauth-client/google.json"].Data = invalid
	if _, err := applicationGCPDesktopClient(files); err == nil {
		t.Fatal("application OAuth configuration allowed an untrusted token endpoint")
	}
}

func TestBundledGCPDesktopClient(t *testing.T) {
	_, err := ApplicationGCPDesktopClient()
	if err != nil && apperror.Public(err).Code != "cloud_oauth_setup_required" {
		t.Fatal("bundled Google Desktop OAuth client is invalid; run scripts/configure_google_oauth.py before building")
	}
}
