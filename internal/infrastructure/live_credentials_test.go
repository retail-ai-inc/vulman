//go:build integration

package infrastructure

import (
	"context"
	"io"
	"os"
	"path/filepath"
)

// Live tests require a file explicitly selected for this test run. They never
// use Google's environment variable, SDK configuration, or credential discovery.
func newLiveGCPReader(ctx context.Context, _ Project) (Reader, error) {
	path := os.Getenv("VULMAN_LIVE_GCP_CREDENTIAL_FILE")
	if !filepath.IsAbs(path) {
		return nil, publicError("credentials")
	}

	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, publicError("credentials")
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, publicError("credentials")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<10 {
		return nil, publicError("credentials")
	}

	data, err := io.ReadAll(io.LimitReader(file, (128<<10)+1))
	if err != nil || len(data) > 128<<10 {
		return nil, publicError("credentials")
	}
	return NewConfiguredGCPReader(ctx, GCPCredentials{JSON: data})
}
