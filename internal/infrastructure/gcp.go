package infrastructure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const loggingEndpoint = "https://logging.googleapis.com/v2/entries:list"
const loggingReadScope = "https://www.googleapis.com/auth/logging.read"
const maxPageBytes int64 = 8 << 20

type Event struct {
	Timestamp         time.Time         `json:"timestamp"`
	Labels            map[string]string `json:"labels,omitempty"`
	InsertID          string            `json:"insertId"`
	LogName           string            `json:"logName"`
	Resource          json.RawMessage   `json:"resource"`
	Text              string            `json:"textPayload"`
	JSON              json.RawMessage   `json:"jsonPayload"`
	HTTP              json.RawMessage   `json:"httpRequest,omitempty"`
	Audit             json.RawMessage   `json:"protoPayload"`
	firewallDirection *firewallDirectionContext
}

// Page and Event are ephemeral connector inputs, never persistence models.
type Page struct {
	Entries []Event
	Next    string
	Bytes   int64
}

type Reader interface {
	Read(context.Context, Project, Run, string, int, int64) (Page, error)
}

type gcpReader struct {
	client             *http.Client
	tokens             oauth2.TokenSource
	quota              string
	wait               func(context.Context, string) error
	artifactTokens     oauth2.TokenSource
	verificationTokens oauth2.TokenSource
	verifyMu           sync.Mutex
	verifyCache        map[string]verificationCacheEntry
	projectNumbers     map[string]string
	directionMu        sync.Mutex
	directionRun       string
	directionCache     map[string]firewallDirectionRecord
}

// The connector exposes only log reads and explicitly scoped configuration
// reads. It never changes cloud resources, policies, sinks or logging settings.
func NewConfiguredGCPReader(ctx context.Context, options GCPCredentials) (Reader, error) {
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
	data := options.JSON
	if len(data) == 0 {
		return nil, publicError("credentials")
	}
	var err error

	var config map[string]json.RawMessage
	if json.Unmarshal(data, &config) != nil || !validCredentialJSON(config, 0) {
		return nil, publicError("credentials")
	}
	if options.Impersonate != "" {
		if !serviceAccountPattern.MatchString(options.Impersonate) || string(config["type"]) != `"authorized_user"` {
			return nil, publicError("credentials")
		}
		data, err = json.Marshal(map[string]any{"type": "impersonated_service_account", "service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + options.Impersonate + ":generateAccessToken", "source_credentials": config})
		if err != nil || json.Unmarshal(data, &config) != nil {
			return nil, publicError("credentials")
		}
	}

	var kind google.CredentialsType
	if json.Unmarshal(config["type"], &kind) != nil {
		return nil, publicError("credentials")
	}

	credentials, err := google.CredentialsFromJSONWithType(ctx, data, kind, loggingReadScope)
	if err != nil {
		return nil, publicError("credentials")
	}

	verificationCredentials, err := google.CredentialsFromJSONWithType(ctx, data, kind, computeReadScope, projectReadScope)
	if err != nil {
		return nil, publicError("credentials")
	}

	artifactCredentials, err := google.CredentialsFromJSONWithType(ctx, data, kind, artifactReadScope)
	if err != nil {
		return nil, publicError("credentials")
	}

	var quota string
	_ = json.Unmarshal(config["quota_project_id"], &quota)
	if options.QuotaProject != "" {
		quota = options.QuotaProject
	}
	if quota != "" && !cloudProjectPattern.MatchString(quota) {
		return nil, publicError("credentials")
	}

	return &gcpReader{client: client, tokens: credentials.TokenSource, verificationTokens: verificationCredentials.TokenSource, artifactTokens: artifactCredentials.TokenSource, quota: quota, wait: waitForGCP}, nil
}

// Restrict explicit credentials to supported types and Google's fixed endpoints.
// Executable, external-account and arbitrary credential URL sources are rejected.
func validCredentialJSON(config map[string]json.RawMessage, depth int) bool {
	if depth > 1 {
		return false
	}

	value := func(key string) string {
		var text string
		_ = json.Unmarshal(config[key], &text)
		return text
	}
	if domain := value("universe_domain"); domain != "" && domain != "googleapis.com" {
		return false
	}

	if endpoint := value("token_uri"); endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return false
		}

		allowed := u.Host == "oauth2.googleapis.com" && u.Path == "/token" || u.Host == "accounts.google.com" && u.Path == "/o/oauth2/token"
		if !allowed {
			return false
		}
	}

	if auth := value("auth_uri"); auth != "" && auth != "https://accounts.google.com/o/oauth2/auth" {
		return false
	}

	switch value("type") {
	case "authorized_user":
		return value("client_id") != "" && value("client_secret") != "" && value("refresh_token") != ""
	case "service_account":
		return depth == 0 && value("client_email") != "" && value("private_key") != ""
	case "impersonated_service_account":
		u, err := url.Parse(value("service_account_impersonation_url"))
		if depth != 0 || err != nil || u.Scheme != "https" || u.Host != "iamcredentials.googleapis.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, "/v1/projects/-/serviceAccounts/") || !strings.HasSuffix(u.Path, ":generateAccessToken") {
			return false
		}

		var source map[string]json.RawMessage
		return json.Unmarshal(config["source_credentials"], &source) == nil && validCredentialJSON(source, depth+1)
	}

	return false
}

var gcpRate = struct {
	sync.Mutex
	next map[string]time.Time
}{next: map[string]time.Time{}}

func waitForGCP(ctx context.Context, project string) error {
	gcpRate.Lock()
	now := time.Now()
	for key, at := range gcpRate.next {
		if at.Before(now.Add(-time.Minute)) {
			delete(gcpRate.next, key)
		}
	}

	at := gcpRate.next[project]
	if at.Before(now) {
		at = now
	}
	gcpRate.next[project] = at.Add(1100 * time.Millisecond)
	gcpRate.Unlock()
	return waitContext(ctx, time.Until(at))
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func logFilter(p Project, run Run) string {
	filter := `timestamp >= "` + run.From.UTC().Format(time.RFC3339Nano) + `" AND timestamp < "` + run.To.UTC().Format(time.RFC3339Nano) + `"`
	if networkRun(run.Rules) {
		audit, application := slices.Contains(p.Sources, "audit"), slices.Contains(p.Sources, "application")
		if audit && application {
			return filter
		}
		// Preserve application/platform's existing all-non-audit scope, including
		// network logs. Dedicated sources allow narrower network-only reads.
		if application {
			return filter + ` AND NOT logName:"cloudaudit.googleapis.com"`
		}
		var sources []string
		if audit {
			sources = append(sources, `logName:"cloudaudit.googleapis.com"`)
		}
		if slices.Contains(p.Sources, "vpc_flow") {
			sources = append(sources, `log_id("compute.googleapis.com/vpc_flows")`, `log_id("networkmanagement.googleapis.com/vpc_flows")`)
		}
		if slices.Contains(p.Sources, "firewall") {
			sources = append(sources, `log_id("compute.googleapis.com/firewall")`)
		}
		return filter + " AND (" + strings.Join(sources, " OR ") + ")"
	}
	if len(p.Sources) == 1 {
		if p.Sources[0] == "audit" {
			filter += ` AND logName:"cloudaudit.googleapis.com"`
		} else {
			filter += ` AND NOT logName:"cloudaudit.googleapis.com"`
		}
	}

	return filter
}

var errPageToken = errors.New("expired infrastructure page token")
var errByteLimit = errors.New("infrastructure byte limit")

func (g *gcpReader) Read(ctx context.Context, p Project, run Run, token string, size int, budget int64) (page Page, resultErr error) {
	return g.readLogPage(ctx, p, run, token, size, budget, false)
}

func (g *gcpReader) ReadTCPHandshakes(ctx context.Context, p Project, run Run, token string, size int, budget int64) (Page, error) {
	if !tcpPrefetchEligible(p, run) || size != tcpPrefetchPageSize || len(token) > 16384 || budget <= 0 || budget > tcpPrefetchMaxBytes {
		return Page{}, publicError("conflict")
	}
	return g.readLogPage(ctx, p, run, token, size, budget, true)
}

func (g *gcpReader) readLogPage(ctx context.Context, p Project, run Run, token string, size int, budget int64, handshakes bool) (Page, error) {
	return g.readScopedLogPage(ctx, p, run, token, size, budget, handshakes, false)
}

func (g *gcpReader) readScopedLogPage(ctx context.Context, p Project, run Run, token string, size int, budget int64, handshakes, networkMap bool) (page Page, resultErr error) {
	var downloaded int64
	defer func() {
		if resultErr != nil {
			page.Bytes = downloaded
		}
	}()
	filter, order, endpoint := logFilter(p, run), "timestamp asc", loggingEndpoint
	if networkMap {
		filter = networkMapLogFilter(p, run)
		endpoint += "?" + url.Values{"fields": {mapLogFields}}.Encode()
	}
	if handshakes {
		p.Sources = []string{"vpc_flow"}
		run.From, run.To = run.From.Add(-tcpPrefetchLookback), run.From
		filter, order = logFilter(p, run)+tcpInitiationLogFilter, "timestamp desc"
		endpoint += "?" + url.Values{"fields": {tcpPrefetchFields}}.Encode()
	}
	body, err := json.Marshal(map[string]any{
		"resourceNames": []string{"projects/" + p.CloudProject}, "filter": filter,
		"orderBy": order, "pageSize": size, "pageToken": token,
	})
	if err != nil {
		return Page{}, err
	}

	for attempt := range 4 {
		if downloaded >= budget {
			return Page{}, errByteLimit
		}
		if g.wait != nil {
			if err := g.wait(ctx, p.CloudProject); err != nil {
				return Page{}, err
			}
		}

		access, err := g.tokens.Token()
		if err != nil {
			return Page{}, publicError("credentials")
		}

		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return Page{}, err
		}

		access.SetAuthHeader(request)
		request.Header.Set("Content-Type", "application/json")
		if g.quota != "" {
			request.Header.Set("X-Goog-User-Project", g.quota)
		}

		response, err := g.client.Do(request)
		if err != nil {
			return Page{}, err
		}

		remaining := budget - downloaded
		if remaining <= 0 {
			_ = response.Body.Close()
			return Page{}, errByteLimit
		}
		limit := min(remaining, maxPageBytes)
		data, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
		downloaded += int64(len(data))
		closeErr := response.Body.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return Page{}, err
		}

		if int64(len(data)) > limit {
			if limit == remaining {
				return Page{}, errByteLimit
			}

			return Page{}, publicError("response")
		}

		switch response.StatusCode {
		case http.StatusOK:
			var result struct {
				Entries []Event `json:"entries"`
				Next    string  `json:"nextPageToken"`
			}
			if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || json.Unmarshal(data, &result) != nil || len(result.Entries) > size || len(result.Next) > 16384 {
				return Page{}, publicError("response")
			}

			if !handshakes {
				size, err := g.enrichFirewallDirections(ctx, p, run, result.Entries, budget-downloaded)
				downloaded += size
				if err != nil {
					return Page{}, err
				}
			}
			return Page{Entries: result.Entries, Next: result.Next, Bytes: downloaded}, nil
		case http.StatusUnauthorized, http.StatusForbidden:
			return Page{}, publicError("access")
		case http.StatusBadRequest:
			if token != "" {
				return Page{}, errPageToken
			}

			return Page{}, publicError("response")
		case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if attempt == 3 {
				if response.StatusCode == http.StatusTooManyRequests {
					return Page{}, publicError("rate")
				}

				return Page{}, publicError("unavailable")
			}

			delay := time.Duration(1<<attempt) * time.Second
			if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil {
				delay = max(delay, time.Duration(min(max(seconds, 0), 60))*time.Second)
			}

			if err := waitContext(ctx, delay); err != nil {
				return Page{}, err
			}
		default:
			return Page{}, publicError("response")
		}
	}

	return Page{}, publicError("unavailable")
}
