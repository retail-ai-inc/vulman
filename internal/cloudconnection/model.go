// Package cloudconnection defines provider-neutral, encrypted connection records
// and redacted desktop views. Provider connectors own authentication and checks.
package cloudconnection

import "vulman/internal/apperror"

type Record struct {
	Owner          string `json:"owner,omitempty"`
	Provider       string `json:"provider"`
	Mode           string `json:"mode"` // Empty means no authentication method is selected.
	Project        string `json:"project"`
	QuotaProject   string `json:"quota_project"`
	Impersonate    string `json:"impersonate"`
	CredentialJSON []byte `json:"credential_json,omitempty"`
	OAuthClient    []byte `json:"oauth_client,omitempty"`
	Revision       uint64 `json:"revision"`
}

// Secrets never leave the backend. A connection summary cannot serialize them.
type Summary struct {
	ProjectID             string `json:"project_id"`
	DraftID               string `json:"draft_id"`
	LegacyAvailable       bool   `json:"legacy_available,omitempty"`
	Provider              string `json:"provider"`
	Mode                  string `json:"mode"`
	Project               string `json:"project"`
	QuotaProject          string `json:"quota_project"`
	Impersonate           string `json:"impersonate"`
	Principal             string `json:"principal,omitempty"`
	CredentialKind        string `json:"credential_kind,omitempty"`
	Configured            bool   `json:"configured"`
	OAuthConfigured       bool   `json:"oauth_configured"`
	CustomOAuthConfigured bool   `json:"custom_oauth_configured"`
	OAuthSource           string `json:"oauth_source,omitempty"`
	Version               string `json:"version"`
}

func Default(provider string) Record {
	return Record{Provider: provider}
}

func Validate(record Record) error {
	if record.Provider != "gcp" || (record.Mode != "" && record.Mode != "imported" && record.Mode != "browser") || len(record.CredentialJSON) > 128<<10 || len(record.OAuthClient) > 128<<10 {
		return apperror.New("cloud_connection_invalid", "Choose a supported cloud connection and authentication method.")
	}
	return nil
}
