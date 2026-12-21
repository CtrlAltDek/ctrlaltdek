package copilotauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

const (
	deviceEndpoint = "https://github.com/login/device/code"
	tokenEndpoint  = "https://github.com/login/oauth/access_token"
	identityURL    = "https://api.github.com/user"
	verifyURL      = "https://github.com/login/device"
	maxBody        = 64 << 10
)

var errGitHub = errors.New("copilotauth: GitHub operation failed")

// GitHubRoutes must be supplied by trusted broker code. Each route is a
// separately policy-controlled RoundTripper, including its proxy and trust
// configuration. Routes must not follow redirects or fall back to ambient
// proxy or DNS resolution. There is no default route or package-level retry.
type GitHubRoutes struct {
	Device, Poll, Identity, Refresh, Revoke http.RoundTripper
}

// DevicePrompt is delivered only to the trusted operator channel. Formatting
// redacts the user code; explicit serialization still includes it.
type DevicePrompt struct {
	UserCode, VerificationURI string
	Expires                   time.Time
}

func (DevicePrompt) String() string   { return "[REDACTED device prompt]" }
func (DevicePrompt) GoString() string { return "[REDACTED device prompt]" }
func (DevicePrompt) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[REDACTED device prompt]")
}

// GitHubDeviceProvider implements the documented GitHub.com device flow. It
// is unwired: constructing it does not start authentication or send traffic.
type GitHubDeviceProvider struct {
	clientID, subject string
	routes            GitHubRoutes
	secrets           vault.Scoped
	present           func(context.Context, DevicePrompt) error
	now               func() time.Time
	wait              func(context.Context, time.Duration) error
}

func (*GitHubDeviceProvider) credentialKind() string { return "github.com/oauth-device/v1" }

func (*GitHubDeviceProvider) String() string   { return "[REDACTED OAuth provider]" }
func (*GitHubDeviceProvider) GoString() string { return "[REDACTED OAuth provider]" }
func (*GitHubDeviceProvider) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[REDACTED OAuth provider]")
}
func (*GitHubDeviceProvider) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED OAuth provider]"`), nil
}

// AppSecretRef is the connector-purpose vault reference for the registered
// app's client secret. The trusted operator must provision it separately.
func AppSecretRef(clientID string) (vault.Ref, error) {
	if !validClientID(clientID) {
		return vault.Ref{}, ErrInvalid
	}
	sum := sha256.Sum256([]byte(clientID))
	return vault.Ref{Purpose: vault.PurposeConnector, Identity: "github-copilot-oauth-app", ID: hex.EncodeToString(sum[:])}, nil
}

// NewGitHubDeviceProvider requires the same explicitly selected scoped vault
// used by the manager. Its experimental status and production gates still
// apply; it does not initiate network activity during construction.
func NewGitHubDeviceProvider(clientID, subject string, routes GitHubRoutes, secrets vault.Scoped, present func(context.Context, DevicePrompt) error) (*GitHubDeviceProvider, error) {
	if secrets == nil {
		return nil, ErrInvalid
	}
	return newGitHubDeviceProvider(clientID, subject, routes, secrets, present)
}

func newGitHubDeviceProvider(clientID, subject string, routes GitHubRoutes, secrets vault.Scoped, present func(context.Context, DevicePrompt) error) (*GitHubDeviceProvider, error) {
	if !validClientID(clientID) || !validSubject(subject) || isNil(secrets) || present == nil ||
		isNil(routes.Device) || isNil(routes.Poll) || isNil(routes.Identity) || isNil(routes.Refresh) || isNil(routes.Revoke) {
		return nil, ErrInvalid
	}
	return &GitHubDeviceProvider{clientID: clientID, subject: subject, routes: routes, secrets: secrets,
		present: present, now: time.Now, wait: waitContext}, nil
}

func validClientID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validSubject(s string) bool {
	id, err := strconv.ParseUint(s, 10, 64)
	return err == nil && id > 0 && strconv.FormatUint(id, 10) == s
}

func waitContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return errGitHub
	}
}

// request calls only the selected route. Returned errors never contain
// response bodies, request URLs, headers, credentials, or transport errors.
func request(ctx context.Context, route http.RoundTripper, method, endpoint, contentType string, body []byte, auth func(*http.Request)) (int, []byte, error) {
	status, data, _, err := requestWithHeaders(ctx, route, method, endpoint, contentType, body, auth)
	return status, data, err
}

func requestWithHeaders(ctx context.Context, route http.RoundTripper, method, endpoint, contentType string, body []byte, auth func(*http.Request)) (int, []byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errGitHub
	}
	// Do not make credential-bearing requests replayable by net/http.
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CtrlAltDek")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth != nil {
		auth(req)
	}
	resp, err := route.RoundTrip(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return 0, nil, nil, errGitHub
	}
	if resp == nil || resp.Body == nil {
		return 0, nil, nil, errGitHub
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	closeErr := resp.Body.Close()
	if err != nil || closeErr != nil || len(data) > maxBody {
		clear(data)
		return 0, nil, nil, errGitHub
	}
	if resp.StatusCode != http.StatusNoContent {
		kind, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil || (kind != "application/json" && kind != "application/vnd.github+json") {
			clear(data)
			return 0, nil, nil, errGitHub
		}
	}
	return resp.StatusCode, data, resp.Header, nil
}

func clearObject(m map[string]json.RawMessage) {
	for _, raw := range m {
		clear(raw)
	}
}

// object rejects duplicate/case-variant keys, non-objects and trailing JSON.
// Unknown fields are bounded by maxBody and ignored; only selected fields are
// interpreted. This permits GitHub's additional user profile fields.
func object(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errGitHub
	}
	out := make(map[string]json.RawMessage)
	seen := make(map[string]bool)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || len(name) > 128 || len(out) >= 128 || seen[strings.ToLower(name)] {
			return nil, errGitHub
		}
		seen[strings.ToLower(name)] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return nil, errGitHub
		}
		out[name] = raw
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return nil, errGitHub
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, errGitHub
	}
	return out, nil
}

func text(m map[string]json.RawMessage, key string, max int) (string, bool) {
	var s string
	raw, ok := m[key]
	if !ok || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &s) != nil || len(s) > max {
		return "", false
	}
	return s, true
}

func seconds(m map[string]json.RawMessage, key string, max int64) (time.Duration, bool) {
	var n int64
	raw, ok := m[key]
	if !ok || json.Unmarshal(raw, &n) != nil || n <= 0 || n > max {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

func opaque(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, c := range s {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

func formRequest(ctx context.Context, route http.RoundTripper, endpoint string, form url.Values) (map[string]json.RawMessage, error) {
	data := []byte(form.Encode())
	defer clear(data)
	status, body, err := request(ctx, route, http.MethodPost, endpoint, "application/x-www-form-urlencoded", data, nil)
	if err != nil {
		return nil, errGitHub
	}
	defer clear(body)
	if status != http.StatusOK {
		return nil, errGitHub
	}
	return object(body)
}

// Acquire starts device authorization, presents only the user code, waits at
// least the server interval, and validates scope and identity after issuance.
func (p *GitHubDeviceProvider) Acquire(ctx context.Context) (Tokens, error) {
	started := p.now()
	m, err := formRequest(ctx, p.routes.Device, deviceEndpoint, url.Values{"client_id": {p.clientID}, "scope": {"offline_access"}})
	if err != nil {
		return Tokens{}, errGitHub
	}
	device, dOK := text(m, "device_code", 1024)
	user, uOK := text(m, "user_code", 32)
	uri, uriOK := text(m, "verification_uri", 256)
	lifetime, lOK := seconds(m, "expires_in", 1800)
	interval, iOK := seconds(m, "interval", 300)
	_, hasError := m["error"]
	clearObject(m)
	if hasError || !dOK || !opaque(device, 1024) || !uOK || !validUserCode(user) || !uriOK || uri != verifyURL || !lOK || !iOK {
		return Tokens{}, errGitHub
	}
	deadline := started.Add(lifetime)
	if !p.now().Before(deadline) {
		return Tokens{}, errGitHub
	}
	ctx, cancel := context.WithTimeout(ctx, lifetime)
	defer cancel()
	if p.present(ctx, DevicePrompt{UserCode: user, VerificationURI: verifyURL, Expires: deadline}) != nil {
		return Tokens{}, errGitHub
	}
	for {
		if ctx.Err() != nil || !p.now().Add(interval).Before(deadline) || p.wait(ctx, interval) != nil || !p.now().Before(deadline) {
			return Tokens{}, errGitHub
		}
		requestedAt := p.now()
		m, err = formRequest(ctx, p.routes.Poll, tokenEndpoint, url.Values{
			"client_id": {p.clientID}, "device_code": {device}, "grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		})
		if err != nil {
			return Tokens{}, errGitHub
		}
		if raw, hasError := m["error"]; hasError {
			var code string
			if json.Unmarshal(raw, &code) != nil || len(m["access_token"]) != 0 || len(m["refresh_token"]) != 0 {
				clearObject(m)
				return Tokens{}, errGitHub
			}
			switch code {
			case "authorization_pending":
				clearObject(m)
				continue
			case "slow_down":
				interval += 5 * time.Second
				if _, exists := m["interval"]; exists {
					next, ok := seconds(m, "interval", 300)
					if !ok {
						clearObject(m)
						return Tokens{}, errGitHub
					}
					if next > interval {
						interval = next
					}
				}
				clearObject(m)
				if interval > 300*time.Second {
					return Tokens{}, errGitHub
				}
				continue
			default:
				clearObject(m)
				return Tokens{}, errGitHub
			}
		}
		return p.tokens(ctx, m, requestedAt)
	}
}

func validUserCode(s string) bool {
	if len(s) != 9 || s[4] != '-' {
		return false
	}
	for i, c := range s {
		if i != 4 && !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// Refresh handles only tokens issued by this device flow. No client secret or
// scope parameter is sent; no retry is attempted on uncertain outcomes.
func (p *GitHubDeviceProvider) Refresh(ctx context.Context, refresh Secret) (Tokens, error) {
	if !opaque(string(refresh), 8192) {
		return Tokens{}, errGitHub
	}
	started := p.now()
	m, err := formRequest(ctx, p.routes.Refresh, tokenEndpoint, url.Values{
		"client_id": {p.clientID}, "grant_type": {"refresh_token"}, "refresh_token": {string(refresh)},
	})
	if err != nil || m["error"] != nil {
		clearObject(m)
		return Tokens{}, errGitHub
	}
	return p.tokens(ctx, m, started)
}

func (p *GitHubDeviceProvider) tokens(ctx context.Context, m map[string]json.RawMessage, started time.Time) (Tokens, error) {
	defer clearObject(m)
	access, aOK := text(m, "access_token", 8192)
	refresh, rOK := text(m, "refresh_token", 8192)
	kind, kOK := text(m, "token_type", 16)
	scope, sOK := text(m, "scope", 1024)
	accessLife, aLifeOK := seconds(m, "expires_in", 86400)
	refreshLife, rLifeOK := seconds(m, "refresh_token_expires_in", 366*24*60*60)
	if !aOK || !opaque(access, 8192) || !rOK || !opaque(refresh, 8192) ||
		!kOK || !strings.EqualFold(kind, "bearer") || !sOK || scope != "" || !aLifeOK || !rLifeOK {
		return Tokens{}, errGitHub
	}
	t := Tokens{Access: Secret(access), Refresh: Secret(refresh), Scopes: []string{},
		Expires: started.Add(accessLife), RefreshExpires: started.Add(refreshLife)}
	if !t.Expires.After(p.now().Add(time.Hour)) || !t.RefreshExpires.After(p.now()) {
		zero(&t)
		return Tokens{}, errGitHub
	}
	subject, err := p.identity(ctx, t.Access)
	if err != nil || subject != p.subject || !t.Expires.After(p.now().Add(time.Hour)) || !t.RefreshExpires.After(p.now()) {
		zero(&t)
		return Tokens{}, errGitHub
	}
	t.Subject = subject
	return t, nil
}

func (p *GitHubDeviceProvider) identity(ctx context.Context, access Secret) (string, error) {
	return githubIdentity(ctx, p.routes.Identity, access)
}

func githubIdentity(ctx context.Context, route http.RoundTripper, access Secret) (string, error) {
	subject, _, err := githubIdentityDetails(ctx, route, access)
	return subject, err
}

func githubIdentityDetails(ctx context.Context, route http.RoundTripper, access Secret) (string, http.Header, error) {
	status, body, headers, err := requestWithHeaders(ctx, route, http.MethodGet, identityURL, "", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+string(access))
		r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	})
	if err != nil {
		return "", nil, errGitHub
	}
	defer clear(body)
	if status != http.StatusOK {
		return "", nil, errGitHub
	}
	m, err := object(body)
	if err != nil {
		return "", nil, errGitHub
	}
	defer clearObject(m)
	raw, ok := m["id"]
	if !ok || !validSubject(string(raw)) {
		return "", nil, errGitHub
	}
	return string(raw), headers, nil
}

// Revoke deletes the whole app grant using its separately vaulted client
// secret. Only a documented 204 is success; all other outcomes stay pending.
func (p *GitHubDeviceProvider) Revoke(ctx context.Context, access Secret) error {
	return p.revokeWithVault(ctx, access, p.secrets)
}

func (p *GitHubDeviceProvider) revokeWithVault(ctx context.Context, access Secret, secrets vault.Scoped) error {
	if !opaque(string(access), 8192) {
		return errGitHub
	}
	ref, _ := AppSecretRef(p.clientID)
	secret, err := secrets.GetScoped(ctx, ref)
	if err != nil || !opaque(string(secret), 8192) {
		clear(secret)
		return errGitHub
	}
	defer clear(secret)
	body, err := json.Marshal(struct {
		Access string `json:"access_token"`
	}{string(access)})
	if err != nil {
		return errGitHub
	}
	defer clear(body)
	status, response, err := request(ctx, p.routes.Revoke, http.MethodDelete,
		"https://api.github.com/applications/"+p.clientID+"/grant", "application/json", body, func(r *http.Request) {
			r.SetBasicAuth(p.clientID, string(secret))
			r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		})
	defer clear(response)
	if err != nil || status != http.StatusNoContent || len(response) != 0 {
		return errGitHub
	}
	return nil
}
