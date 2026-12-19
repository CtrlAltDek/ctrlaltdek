package copilotauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeScoped struct {
	value []byte
	ref   vault.Ref
	err   error
}

func (f *fakeScoped) GetScoped(_ context.Context, ref vault.Ref) ([]byte, error) {
	f.ref = ref
	return append([]byte(nil), f.value...), f.err
}
func (*fakeScoped) SetScoped(context.Context, vault.Ref, []byte) error { panic("not used") }
func (*fakeScoped) DeleteScoped(context.Context, vault.Ref) error      { panic("not used") }

func reply(status int, contentType, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}},
		Body: io.NopCloser(strings.NewReader(body))}
}

func jsonReply(body string) *http.Response {
	return reply(http.StatusOK, "application/json", body)
}

type closeFailure struct {
	io.Reader
	calls int
}

func (c *closeFailure) Close() error {
	c.calls++
	return errors.New("synthetic-close-secret")
}

const (
	deviceJSON = `{"device_code":"synthetic-device","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}`
	tokenJSON  = `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","token_type":"bearer","scope":"","expires_in":28800,"refresh_token_expires_in":15552000}`
)

func readForm(t *testing.T, r *http.Request, method, endpoint string) url.Values {
	t.Helper()
	if r.Method != method || r.URL.String() != endpoint || r.GetBody != nil {
		t.Errorf("unexpected method, endpoint, or replayable request: %s %s", r.Method, r.URL)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	v, err := url.ParseQuery(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func makeGitHub(t *testing.T) (*GitHubDeviceProvider, *fakeScoped, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	fail := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected egress route")
		return nil, errors.New("unreachable")
	})
	store := &fakeScoped{value: []byte("synthetic-client-secret")}
	p, err := newGitHubDeviceProvider("app-1", "123", GitHubRoutes{Device: fail, Poll: fail, Identity: fail, Refresh: fail, Revoke: fail}, store, func(context.Context, DevicePrompt) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return now }
	p.wait = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
	return p, store, &now
}

func TestGitHubDeviceLifecycleSynthetic(t *testing.T) {
	p, store, now := makeGitHub(t)
	var waits []time.Duration
	p.wait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		*now = now.Add(d)
		return nil
	}
	presented := false
	p.present = func(_ context.Context, prompt DevicePrompt) error {
		presented = prompt.UserCode == "ABCD-1234" && prompt.VerificationURI == verifyURL && prompt.Expires.Equal(now.Add(15*time.Minute))
		return nil
	}
	p.routes.Device = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		form := readForm(t, r, "POST", deviceEndpoint)
		if len(form) != 2 || form.Get("client_id") != "app-1" || form.Get("scope") != "offline_access" {
			t.Error("device request expanded scopes")
		}
		return jsonReply(deviceJSON), nil
	})
	polls := 0
	p.routes.Poll = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		form := readForm(t, r, "POST", tokenEndpoint)
		if len(form) != 3 || form.Get("device_code") != "synthetic-device" || form.Get("client_id") != "app-1" ||
			form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
			t.Error("unexpected polling form")
		}
		polls++
		switch polls {
		case 1:
			return jsonReply(`{"error":"authorization_pending"}`), nil
		case 2:
			return jsonReply(`{"error":"slow_down","interval":12}`), nil
		default:
			return jsonReply(tokenJSON), nil
		}
	})
	identities := 0
	p.routes.Identity = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != identityURL || r.Header.Get("Authorization") != "Bearer synthetic-access" {
			t.Error("incorrect identity request")
		}
		identities++
		return jsonReply(`{"id":123,"login":"synthetic","ignored":{"extra":true}}`), nil
	})
	tokens, err := p.Acquire(ctx)
	if err != nil || !presented || tokens.Subject != "123" || string(tokens.Access) != "synthetic-access" || len(tokens.Scopes) != 0 {
		t.Fatalf("acquisition failed: %v", err)
	}
	if fmt.Sprint(waits) != "[5s 5s 12s]" || polls != 3 || identities != 1 {
		t.Fatalf("poll timing %v, polls %d, identities %d", waits, polls, identities)
	}
	p.routes.Refresh = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		form := readForm(t, r, "POST", tokenEndpoint)
		if len(form) != 3 || form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "synthetic-refresh" ||
			form.Get("client_id") != "app-1" || form.Has("scope") || form.Has("client_secret") {
			t.Error("unexpected refresh form")
		}
		return jsonReply(tokenJSON), nil
	})
	refreshed, err := p.Refresh(ctx, tokens.Refresh)
	if err != nil || identities != 2 || refreshed.Subject != "123" {
		t.Fatalf("refresh failed: %v", err)
	}
	p.routes.Revoke = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "DELETE" || r.URL.String() != "https://api.github.com/applications/app-1/grant" || r.GetBody != nil {
			t.Error("invalid revoke endpoint")
		}
		id, secret, ok := r.BasicAuth()
		if !ok || id != "app-1" || secret != "synthetic-client-secret" {
			t.Error("invalid revoke auth")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"access_token":"synthetic-access"}` {
			t.Error("invalid revoke payload")
		}
		return reply(204, "", ""), nil
	})
	if err := p.Revoke(ctx, refreshed.Access); err != nil {
		t.Fatal(err)
	}
	ref, _ := AppSecretRef("app-1")
	if store.ref != ref {
		t.Fatal("incorrect app-secret reference")
	}
	zero(&tokens)
	zero(&refreshed)
}

func TestStrictUpstreamResponsesFailClosed(t *testing.T) {
	cases := map[string]string{
		"missing scopes":   strings.Replace(tokenJSON, `"scope":"",`, "", 1),
		"expanded scope":   strings.Replace(tokenJSON, `"scope":""`, `"scope":"repo"`, 1),
		"duplicate key":    strings.Replace(tokenJSON, `"scope":""`, `"scope":"","Scope":"repo"`, 1),
		"missing refresh":  strings.Replace(tokenJSON, `"refresh_token":"synthetic-refresh",`, "", 1),
		"nonexpiring":      strings.Replace(tokenJSON, `"expires_in":28800`, `"expires_in":0`, 1),
		"wrong token type": strings.Replace(tokenJSON, `"token_type":"bearer"`, `"token_type":"basic"`, 1),
		"trailing value":   tokenJSON + `{}`,
		"oversized":        `{"ignored":"` + strings.Repeat("x", maxBody) + `"}`,
		"malformed":        `{"access_token":`,
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			p, _, _ := makeGitHub(t)
			p.routes.Refresh = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(payload), nil })
			if _, err := p.Refresh(ctx, Secret("synthetic-refresh")); err == nil {
				t.Fatal("invalid token response accepted")
			}
		})
	}
}

func TestDeviceAndIdentityValidation(t *testing.T) {
	for name, body := range map[string]string{
		"hostile verification URI": strings.Replace(deviceJSON, verifyURL, "https://evil.example/device", 1),
		"missing interval":         strings.Replace(deviceJSON, `,"interval":5`, "", 1),
		"invalid code":             strings.Replace(deviceJSON, "ABCD-1234", "bad-code", 1),
		"error mixed with data":    strings.Replace(deviceJSON, `{`, `{"error":"denied",`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _ := makeGitHub(t)
			p.routes.Device = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(body), nil })
			if _, err := p.Acquire(ctx); err == nil {
				t.Fatal("invalid device response accepted")
			}
		})
	}
	for name, body := range map[string]string{
		"wrong identity":     `{"id":456}`,
		"string identity":    `{"id":"123"}`,
		"duplicate identity": `{"id":123,"ID":123}`,
		"zero identity":      `{"id":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _ := makeGitHub(t)
			p.routes.Refresh = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(tokenJSON), nil })
			p.routes.Identity = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(body), nil })
			if _, err := p.Refresh(ctx, Secret("synthetic-refresh")); err == nil {
				t.Fatal("invalid identity accepted")
			}
		})
	}
}

func TestRedirectsErrorsAndNoEcho(t *testing.T) {
	for name, result := range map[string]func(*http.Request) (*http.Response, error){
		"redirect": func(*http.Request) (*http.Response, error) {
			r := jsonReply(`{"error":"synthetic-secret"}`)
			r.StatusCode = 302
			r.Header.Set("Location", "https://evil.example")
			return r, nil
		},
		"content-type": func(*http.Request) (*http.Response, error) { return reply(200, "text/html", tokenJSON), nil },
		"transport":    func(*http.Request) (*http.Response, error) { return nil, errors.New("synthetic-secret") },
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _ := makeGitHub(t)
			calls := 0
			p.routes.Refresh = roundTripFunc(func(r *http.Request) (*http.Response, error) { calls++; return result(r) })
			_, err := p.Refresh(ctx, Secret("synthetic-secret"))
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") || calls != 1 {
				t.Fatal("unexpected retry, success, or secret echo")
			}
		})
	}
}

type deviceFixture struct{ *GitHubDeviceProvider }

func (*deviceFixture) fixtureOnly() {}

func TestAmbiguousRefreshPersistsUncertain(t *testing.T) {
	p, _, now := makeGitHub(t)
	p.routes.Device = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(deviceJSON), nil })
	p.routes.Poll = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(tokenJSON), nil })
	p.routes.Identity = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(`{"id":123}`), nil })
	calls := 0
	p.routes.Refresh = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-secret")
	})
	manager, err := New(vault.NewFixture(), &deviceFixture{p}, Binding{Profile: "profile", ClientID: "app-1", Subject: "123"})
	if err != nil {
		t.Fatal(err)
	}
	manager.now = p.now
	if err := manager.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(7 * time.Hour)
	for i := 0; i < 2; i++ {
		err = manager.WithAccess(ctx, func(Secret, time.Time) error { t.Error("dispatched"); return nil })
		if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("uncertain refresh did not fail closed")
		}
	}
	state(t, manager, "uncertain")
	if calls != 1 {
		t.Fatal("ambiguous refresh was retried")
	}
}

func TestDeviceFlowCannotRefreshOtherProviderCredentials(t *testing.T) {
	p, _, now := makeGitHub(t)
	v := vault.NewFixture()
	legacy := &fakeProvider{now: now, modify: func(t *Tokens) { t.Subject = "123" }}
	binding := Binding{Profile: "profile", ClientID: "app-1", Subject: "123"}
	first, err := New(v, legacy, binding)
	if err != nil {
		t.Fatal(err)
	}
	first.now = p.now
	if err := first.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	device, err := New(v, &deviceFixture{p}, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.State(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("foreign credential provenance accepted")
	}
	if err := device.WithAccess(ctx, func(Secret, time.Time) error { t.Error("dispatched"); return nil }); !errors.Is(err, ErrUnavailable) {
		t.Fatal("foreign credential was usable")
	}
}

func TestRevokeFailureRemainsPending(t *testing.T) {
	p, store, _ := makeGitHub(t)
	p.routes.Revoke = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonReply(`{"message":"synthetic-client-secret"}`), nil
	})
	if err := p.Revoke(ctx, Secret("synthetic-access")); err == nil || strings.Contains(err.Error(), "synthetic-client-secret") {
		t.Fatal("non-204 revoke succeeded or leaked")
	}
	store.err = errors.New("synthetic-client-secret")
	if err := p.Revoke(ctx, Secret("synthetic-access")); err == nil || strings.Contains(err.Error(), "synthetic-client-secret") {
		t.Fatal("vault failure succeeded or leaked")
	}
}

func TestDevicePromptFormattingAndTrustedSerialization(t *testing.T) {
	prompt := DevicePrompt{UserCode: "ABCD-1234", VerificationURI: verifyURL}
	for _, v := range []any{prompt, &prompt} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			got := fmt.Sprintf(verb, v)
			if strings.Contains(got, prompt.UserCode) || !strings.Contains(got, "REDACTED") {
				t.Fatal("device prompt formatting exposed the code")
			}
		}
	}
	if strings.Contains(prompt.GoString(), prompt.UserCode) {
		t.Fatal("GoString exposed the code")
	}
	data, err := json.Marshal(prompt)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DevicePrompt
	if json.Unmarshal(data, &decoded) != nil || decoded.UserCode != prompt.UserCode || decoded.VerificationURI != verifyURL {
		t.Fatal("trusted serialization omitted the device prompt")
	}
}

func TestResponseCloseErrorFailsClosed(t *testing.T) {
	p, _, _ := makeGitHub(t)
	body := &closeFailure{Reader: strings.NewReader(tokenJSON)}
	p.routes.Refresh = roundTripFunc(func(*http.Request) (*http.Response, error) {
		response := jsonReply("")
		response.Body = body
		return response, nil
	})
	if _, err := p.Refresh(ctx, Secret("synthetic-refresh")); err == nil || strings.Contains(err.Error(), "synthetic-close-secret") || body.calls != 1 {
		t.Fatal("refresh ignored or exposed response close error")
	}

	p.routes.Device = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(deviceJSON), nil })
	p.routes.Poll = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(tokenJSON), nil })
	p.routes.Identity = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(`{"id":123}`), nil })
	manager, err := New(vault.NewFixture(), &deviceFixture{p}, Binding{Profile: "profile", ClientID: "app-1", Subject: "123"})
	if err != nil {
		t.Fatal(err)
	}
	manager.now = p.now
	if err := manager.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	body = &closeFailure{Reader: strings.NewReader("")}
	p.routes.Revoke = roundTripFunc(func(*http.Request) (*http.Response, error) {
		response := reply(http.StatusNoContent, "", "")
		response.Body = body
		return response, nil
	})
	if err := manager.Revoke(ctx); err == nil || strings.Contains(err.Error(), "synthetic-close-secret") || body.calls != 1 {
		t.Fatal("revoke ignored or exposed response close error")
	}
	state(t, manager, "revoking")
}

func TestDeviceDenialExpiryAndCancellation(t *testing.T) {
	for _, mode := range []string{"denied", "expired", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			p, _, now := makeGitHub(t)
			p.routes.Device = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonReply(deviceJSON), nil })
			polls := 0
			p.routes.Poll = roundTripFunc(func(*http.Request) (*http.Response, error) {
				polls++
				return jsonReply(`{"error":"access_denied","error_description":"synthetic-secret"}`), nil
			})
			if mode == "expired" {
				p.present = func(context.Context, DevicePrompt) error { *now = now.Add(15 * time.Minute); return nil }
			}
			callCtx := ctx
			if mode == "cancelled" {
				var cancel context.CancelFunc
				callCtx, cancel = context.WithCancel(ctx)
				p.present = func(context.Context, DevicePrompt) error { cancel(); return nil }
			}
			_, err := p.Acquire(callCtx)
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("failure accepted or leaked")
			}
			if mode == "denied" && polls != 1 || mode != "denied" && polls != 0 {
				t.Fatalf("unexpected poll count %d", polls)
			}
		})
	}
}

func TestProviderBindingAndRedaction(t *testing.T) {
	p, store, _ := makeGitHub(t)
	p.secrets = store
	routes := p.routes
	local := &vault.Local{}
	realProvider, err := NewGitHubDeviceProvider("app-1", "123", routes, local, p.present)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v vault.Vault
		b Binding
	}{
		{local, Binding{Profile: "profile", ClientID: "different", Subject: "123"}},
		{local, Binding{Profile: "profile", ClientID: "app-1", Subject: "456"}},
		{&vault.Local{}, Binding{Profile: "profile", ClientID: "app-1", Subject: "123"}},
	} {
		if _, err := New(tc.v, realProvider, tc.b); !errors.Is(err, ErrInvalid) {
			t.Fatal("provider binding mismatch accepted")
		}
	}
	m, _, _, _ := setup(t)
	for _, v := range []any{p, m, record{Access: []byte("synthetic-secret")}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, v); strings.Contains(got, "synthetic-secret") || strings.Contains(got, "synthetic-client-secret") {
				t.Fatal("format leaked secret")
			}
		}
	}
	for _, v := range []any{p, m} {
		b, err := json.Marshal(v)
		if err != nil || strings.Contains(string(b), "synthetic-client-secret") {
			t.Fatal("JSON leaked provider or vault")
		}
	}
}
