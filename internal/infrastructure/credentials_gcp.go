package infrastructure

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"regexp"
	"strings"

	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"
)

type GCPCredentials struct {
	JSON         []byte
	QuotaProject string
	Impersonate  string
}

type GCPIdentity struct {
	Kind      string `json:"kind"`
	Principal string `json:"principal,omitempty"`
	Project   string `json:"project,omitempty"`
}

var serviceAccountPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}@[a-z0-9][a-z0-9.-]{0,190}\.gserviceaccount\.com$`)

// InspectGCPIdentity validates a bounded local credential document and returns
// public identity metadata only. It never authenticates or returns key material.
func InspectGCPIdentity(data []byte) (GCPIdentity, error) {
	var config map[string]json.RawMessage
	if len(data) == 0 || len(data) > 128<<10 || json.Unmarshal(data, &config) != nil || !validCredentialJSON(config, 0) {
		return GCPIdentity{}, cloudCredentialError()
	}
	value := func(key string) string {
		var text string
		_ = json.Unmarshal(config[key], &text)
		return text
	}
	info := GCPIdentity{Kind: value("type")}
	if project := value("project_id"); cloudProjectPattern.MatchString(project) {
		info.Project = project
	}
	switch info.Kind {
	case "service_account":
		info.Principal = value("client_email")
		block, rest := pem.Decode([]byte(value("private_key")))
		if !serviceAccountPattern.MatchString(info.Principal) || block == nil || len(strings.TrimSpace(string(rest))) != 0 {
			return GCPIdentity{}, cloudCredentialError()
		}
		var key *rsa.PrivateKey
		if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			key, _ = parsed.(*rsa.PrivateKey)
		} else {
			key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
		}
		if key == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || key.Validate() != nil {
			return GCPIdentity{}, cloudCredentialError()
		}
	case "impersonated_service_account":
		u, _ := url.Parse(value("service_account_impersonation_url"))
		info.Principal = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/v1/projects/-/serviceAccounts/"), ":generateAccessToken")
		if !serviceAccountPattern.MatchString(info.Principal) {
			return GCPIdentity{}, cloudCredentialError()
		}
	}
	return info, nil
}

// Authentication always uses the credential explicitly saved for this project.
// An empty connection never consults environment variables or local SDK files.
func NewProjectGCPReader(ctx context.Context, record cloudconnection.Record) (Reader, error) {
	if err := cloudconnection.Validate(record); err != nil {
		return nil, err
	}
	if record.Mode == "" || len(record.CredentialJSON) == 0 {
		return nil, apperror.New("cloud_credentials_missing", "Import a Service account JSON file or sign in with Google before analyzing this project.")
	}

	info, err := InspectGCPIdentity(record.CredentialJSON)
	if err != nil {
		return nil, err
	}
	if record.Mode == "browser" && info.Kind != "authorized_user" || record.Impersonate != "" && info.Kind != "authorized_user" {
		return nil, apperror.New("cloud_user_credentials_required", "Browser sign-in and additional service-account impersonation require Google user credentials. Select OAUTH client secret JSON, or clear the impersonation field when importing a Service account JSON file.")
	}

	return NewConfiguredGCPReader(ctx, GCPCredentials{JSON: record.CredentialJSON, QuotaProject: record.QuotaProject, Impersonate: record.Impersonate})
}

func ValidateGCPConnection(project, quota, impersonate string) error {
	if project != "" && !cloudProjectPattern.MatchString(project) || quota != "" && !cloudProjectPattern.MatchString(quota) || impersonate != "" && !serviceAccountPattern.MatchString(impersonate) {
		return apperror.New("cloud_connection_fields_invalid", "Enter valid GCP project IDs and a service-account email if used.")
	}
	return nil
}

func cloudCredentialError() error {
	return apperror.New("cloud_credential_invalid", "The GCP credentials are invalid or unsupported. Import a valid Service account JSON file or sign in with Google again.")
}
