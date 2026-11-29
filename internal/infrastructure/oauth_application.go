package infrastructure

import (
	"embed"
	"errors"
	"io/fs"

	"vulman/internal/apperror"
)

// This is public Desktop OAuth client configuration, never user credentials.
// Release builds may add google.json; empty.json keeps unconfigured builds valid.
//
//go:embed oauth-client/*.json
var applicationOAuthFiles embed.FS

func ApplicationGCPDesktopClient() ([]byte, error) {
	return applicationGCPDesktopClient(applicationOAuthFiles)
}

func applicationGCPDesktopClient(files fs.FS) ([]byte, error) {
	data, err := fs.ReadFile(files, "oauth-client/google.json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, apperror.New("cloud_oauth_setup_required", "This Vulman build needs a Google Desktop OAuth client. Complete Google sign-in setup or import your own OAuth client JSON.")
	}
	if err != nil {
		return nil, oauthClientError()
	}
	if _, err := GCPDesktopClient(data); err != nil {
		return nil, err
	}

	return data, nil
}
