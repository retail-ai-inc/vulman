//go:build !server

package main

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every import must remain available through the same embedded asset server
// used by the desktop WebView, including nested feature directories.
func TestEmbeddedUIModules(t *testing.T) {
	handler, err := assetHandler()
	if err != nil {
		t.Fatal(err)
	}
	modules := 0
	err = fs.WalkDir(assets, "ui", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".js") {
			return nil
		}
		modules++
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/"+strings.TrimPrefix(path, "ui/"), nil))
			if response.Code != http.StatusOK {
				t.Fatalf("module response: %d", response.Code)
			}
			contentType := response.Header().Get("Content-Type")
			if !strings.Contains(contentType, "javascript") {
				t.Fatalf("module Content-Type: %q", contentType)
			}
			expected, err := assets.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if response.Body.String() != string(expected) {
				t.Fatal("module response differs from embedded source")
			}
			if !strings.Contains(response.Header().Get("Content-Security-Policy"), "script-src 'self'") || response.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("module response is missing WebView security headers")
			}
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if modules < 2 {
		t.Fatal("expected embedded feature modules")
	}
}
