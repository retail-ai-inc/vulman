package infrastructure

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/oauth2/google"
	"time"

	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"
)

func testOAuthClient(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"installed": map[string]string{"client_id": rand.Text() + ".apps.googleusercontent.com", "client_secret": rand.Text(), "auth_uri": google.Endpoint.AuthURL, "token_uri": google.Endpoint.TokenURL}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestConnectionsRequireExplicitCredentialsEvenWithValidLocalDefaults(t *testing.T) {
	dir := t.TempDir()
	data, _ := json.Marshal(map[string]string{"type": "authorized_user", "client_id": "explicit-client", "client_secret": rand.Text(), "refresh_token": rand.Text()})
	path := filepath.Join(dir, "application_default_credentials.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
	t.Setenv("CLOUDSDK_CONFIG", dir)

	if _, err := NewConfiguredGCPReader(context.Background(), GCPCredentials{}); err == nil {
		t.Fatal("missing explicit JSON used credentials from the environment")
	}
	record := cloudconnection.Default("gcp")
	if _, err := NewProjectGCPReader(context.Background(), record); apperror.Public(err).Code != "cloud_credentials_missing" {
		t.Fatal("unconfigured project did not require explicit credentials")
	}
	record.CredentialJSON = data
	if _, err := NewProjectGCPReader(context.Background(), record); apperror.Public(err).Code != "cloud_credentials_missing" {
		t.Fatal("an unselected method used retained credentials")
	}
	record.Mode, record.CredentialJSON = "adc", data
	if _, err := NewProjectGCPReader(context.Background(), record); apperror.Public(err).Code != "cloud_connection_invalid" {
		t.Fatal("retired authentication mode was accepted")
	}
	record.Mode = "imported"
	if _, err := NewProjectGCPReader(context.Background(), record); err != nil {
		t.Fatal("explicit JSON import was rejected")
	}
	record.Mode = "browser"
	if _, err := NewProjectGCPReader(context.Background(), record); err != nil {
		t.Fatal("explicit browser credential was rejected")
	}
}

func TestCredentialInspectionValidatesKeysAndDoesNotExposeSecrets(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	config := map[string]string{"type": "service_account", "project_id": "example-production", "client_email": "reader-" + rand.Text() + "@example-production.iam.gserviceaccount.com", "private_key": string(encoded), "token_uri": google.Endpoint.TokenURL}
	data, _ := json.Marshal(config)
	info, err := InspectGCPIdentity(data)
	if err != nil || info.Principal != config["client_email"] || info.Kind != "service_account" {
		t.Fatal("valid service-account registration rejected")
	}
	public, _ := json.Marshal(info)
	if strings.Contains(string(public), "PRIVATE KEY") || strings.Contains(string(public), "private_key") {
		t.Fatal("credential inspection returned private key material")
	}
	for _, mutate := range []func(){
		func() { config["token_uri"] = "http://169.254.169.254/metadata" },
		func() { config["private_key"] = "invalid" },
		func() { config["client_email"] = "reader@attacker.invalid" },
	} {
		config["token_uri"], config["private_key"], config["client_email"] = "https://oauth2.googleapis.com/token", string(encoded), info.Principal
		mutate()
		data, _ = json.Marshal(config)
		if _, err := InspectGCPIdentity(data); err == nil {
			t.Fatal("untrusted credential configuration accepted")
		}
	}
	user, _ := json.Marshal(map[string]string{"type": "authorized_user", "client_id": "user-client", "client_secret": rand.Text(), "refresh_token": rand.Text()})
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/missing/unselected.json")
	if _, err := NewConfiguredGCPReader(context.Background(), GCPCredentials{JSON: user}); err != nil {
		t.Fatal("explicit credentials did not override environment ADC")
	}
	if _, err := NewConfiguredGCPReader(context.Background(), GCPCredentials{JSON: user, Impersonate: "reader@example-production.iam.gserviceaccount.com"}); err != nil {
		t.Fatal("UI-configured user impersonation was rejected")
	}
}

func TestBrowserLoginUsesPKCEStateAndFixedEndpoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var expectedChallenge string
	refresh := rand.Text()
	client := &http.Client{Transport: transportFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.String() != "https://oauth2.googleapis.com/token" {
			t.Fatal("OAuth exchange used an untrusted endpoint")
		}
		if err := request.ParseForm(); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256([]byte(request.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(hash[:]) != expectedChallenge || request.Form.Get("grant_type") != "authorization_code" {
			t.Fatal("PKCE verifier was not bound to the authorization request")
		}
		body, _ := json.Marshal(map[string]any{"access_token": rand.Text(), "refresh_token": refresh, "token_type": "Bearer", "expires_in": 3600})
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	open := func(address string) error {
		u, err := url.Parse(address)
		if err != nil || u.Host != "accounts.google.com" || u.Query().Get("client_secret") != "" || u.Query().Get("code_challenge_method") != "S256" {
			t.Fatal("unsafe authorization URL")
		}
		expectedChallenge = u.Query().Get("code_challenge")
		callback, err := url.Parse(u.Query().Get("redirect_uri"))
		if err != nil || callback.Hostname() != "127.0.0.1" || callback.Scheme != "http" {
			t.Fatal("OAuth listener is not loopback-only")
		}
		local := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
		query := url.Values{"state": {"invalid-state"}, "code": {rand.Text()}}
		callback.RawQuery = query.Encode()
		response, err := local.Get(callback.String()) // #nosec G704 -- test validates the random local callback is HTTP on 127.0.0.1 before using it.
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != 400 {
			t.Fatal("OAuth callback accepted an invalid CSRF state")
		}
		query.Set("state", u.Query().Get("state"))
		callback.RawQuery = query.Encode()
		response, err = local.Get(callback.String()) // #nosec G704 -- same validated loopback callback.
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.Header.Get("Cache-Control") != "no-store" || response.StatusCode != 200 {
			t.Fatal("unsafe OAuth completion response")
		}
		return nil
	}
	data, err := signInGCP(ctx, testOAuthClient(t), open, client)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]string
	if json.Unmarshal(data, &saved) != nil || saved["refresh_token"] != refresh || saved["type"] != "authorized_user" || saved["access_token"] != "" {
		t.Fatal("browser login did not produce minimal ADC-compatible credentials")
	}
}

func TestBrowserLoginCancellationAndClientValidation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	data := testOAuthClient(t)
	_, err := SignInGCP(ctx, data, func(string) error { cancel(); return nil })
	if apperror.Public(err).Code != "cloud_login_cancelled" {
		t.Fatal("cancelled sign-in returned an unsafe error")
	}
	for _, body := range []string{`{"web":{}}`, `{"installed":{"client_id":"abc.apps.googleusercontent.com","client_secret":"unused","auth_uri":"https://attacker.invalid","token_uri":"https://attacker.invalid"}}`, `{"type":"external_account"}`} {
		if _, err := GCPDesktopClient([]byte(body)); err == nil {
			t.Fatal("untrusted OAuth client accepted")
		}
	}
	if _, err := SignInGCP(context.Background(), data, func(string) error { return errors.New("private error must not escape") }); apperror.Public(err).Code != "cloud_browser_unavailable" {
		t.Fatal("browser failure exposed an arbitrary error")
	}
}

func TestAbandonedBrowserLoginTimeoutClosesCallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var callback *url.URL
	data, err := SignInGCP(ctx, testOAuthClient(t), func(address string) error {
		parsed, err := url.Parse(address)
		if err != nil {
			return err
		}
		callback, err = url.Parse(parsed.Query().Get("redirect_uri"))
		return err
	})
	if apperror.Public(err).Code != "cloud_login_timeout" || len(data) > 0 {
		t.Fatal("abandoned sign-in did not time out without credentials")
	}
	if callback == nil || callback.Hostname() != "127.0.0.1" || callback.Port() == "" {
		t.Fatal("expected a loopback-only callback")
	}
	connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", callback.Port()), time.Second)
	if err == nil {
		_ = connection.Close()
		t.Fatal("the callback listener remained open after timeout")
	}
}
