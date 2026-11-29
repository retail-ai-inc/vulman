package infrastructure

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"vulman/internal/apperror"
)

var desktopClientPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{6,200}\.apps\.googleusercontent\.com$`)

func GCPDesktopClient(data []byte) (oauth2.Config, error) {
	var document struct {
		Installed *struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			AuthURI      string `json:"auth_uri"`
			TokenURI     string `json:"token_uri"`
		} `json:"installed"`
	}
	if len(data) == 0 || len(data) > 128<<10 || json.Unmarshal(data, &document) != nil || document.Installed == nil {
		return oauth2.Config{}, oauthClientError()
	}
	client := document.Installed
	if !desktopClientPattern.MatchString(client.ClientID) || client.ClientSecret == "" || len(client.ClientSecret) > 4096 || client.TokenURI != "https://oauth2.googleapis.com/token" || (client.AuthURI != "https://accounts.google.com/o/oauth2/auth" && client.AuthURI != "https://accounts.google.com/o/oauth2/v2/auth") {
		return oauth2.Config{}, oauthClientError()
	}
	return oauth2.Config{ClientID: client.ClientID, ClientSecret: client.ClientSecret, Endpoint: google.Endpoint, Scopes: []string{artifactReadScope}}, nil
}

func oauthClientError() error {
	return apperror.New("cloud_oauth_client_invalid", "Import a Google OAuth client JSON file created for a Desktop app, using Google's standard authorization and token endpoints.")
}

// SignInGCP runs an installed-app PKCE flow in the system browser. The callback
// binds only to a random loopback port; codes, tokens and URLs are never logged.
func SignInGCP(ctx context.Context, data []byte, openBrowser func(string) error) ([]byte, error) {
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return signInGCP(ctx, data, openBrowser, client)
}

func signInGCP(ctx context.Context, data []byte, openBrowser func(string) error, client *http.Client) ([]byte, error) {
	config, err := GCPDesktopClient(data)
	if err != nil {
		return nil, err
	}
	if openBrowser == nil {
		return nil, apperror.New("cloud_browser_unavailable", "The system browser is unavailable.")
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, apperror.New("cloud_callback_unavailable", "Could not start the local sign-in callback. Check your local firewall and retry.")
	}
	defer func() { _ = listener.Close() }()
	config.RedirectURL = "http://" + listener.Addr().String() + "/callback"
	state, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	result := make(chan string, 1)
	var received atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if r.Method != http.MethodGet || r.Host != listener.Addr().String() || r.URL.Path != "/callback" || len(r.URL.RawQuery) > 8192 || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(state)) != 1 {
			http.Error(w, "Invalid sign-in callback.", http.StatusBadRequest)
			return
		}
		if !received.CompareAndSwap(false, true) {
			http.Error(w, "Sign-in callback already received.", http.StatusConflict)
			return
		}
		code := r.URL.Query().Get("code")
		if r.URL.Query().Get("error") != "" || len(code) > 4096 {
			code = ""
		}
		result <- code
		_, _ = io.WriteString(w, "Authorization received. Close this browser tab and return to Vulman.")
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	defer func() { _ = server.Close() }()
	go func() { _ = server.Serve(listener) }()
	address := config.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(verifier))
	if err := openBrowser(address); err != nil {
		return nil, apperror.New("cloud_browser_unavailable", "The system browser is unavailable.")
	}
	var code string
	select {
	case <-ctx.Done():
		return nil, cloudLoginInterrupted(ctx)
	case code = <-result:
	}
	if code == "" {
		return nil, apperror.New("cloud_login_denied", "Google sign-in was denied. Your previous connection was kept.")
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if ctx.Err() != nil {
		return nil, cloudLoginInterrupted(ctx)
	}
	if err != nil || token.RefreshToken == "" {
		return nil, apperror.New("cloud_login_failed", "Google sign-in could not obtain reusable credentials. Check the OAuth consent screen, test-user access, and required scopes, then retry.")
	}
	return json.Marshal(map[string]string{"type": "authorized_user", "client_id": config.ClientID, "client_secret": config.ClientSecret, "refresh_token": token.RefreshToken})
}

func cloudLoginInterrupted(ctx context.Context) error {
	if ctx.Err() == context.DeadlineExceeded {
		return apperror.New("cloud_login_timeout", "Google sign-in timed out. Your previous connection was kept. Try signing in again.")
	}
	return apperror.New("cloud_login_cancelled", "Google sign-in was cancelled. Your previous connection was kept.")
}
