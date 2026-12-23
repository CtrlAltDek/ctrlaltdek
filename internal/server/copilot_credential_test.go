package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

type testCopilotCredentials struct {
	calls int
	err   error
}

func (c *testCopilotCredentials) Provision(_ context.Context, token []byte, accepted bool) error {
	c.calls++
	if string(token) != "github_pat_synthetic" || !accepted {
		return errors.New("unexpected synthetic input")
	}
	return c.err
}

func (*testCopilotCredentials) AcknowledgeRevocation(context.Context, bool) error { return nil }

func TestCopilotCredentialRequiresHTTPSAuthenticatedSession(t *testing.T) {
	credentials := &testCopilotCredentials{}
	s := New(&app.App{Profile: profile.Identity{Mode: profile.Live, Persistent: true}}, testStatic,
		Options{AllowedHosts: []string{"localhost:443"}, TLSOnly: true, CopilotCredentials: credentials})
	id, csrf, ok := s.auth.Pair(s.IssuePairingToken())
	if !ok {
		t.Fatal("pairing failed")
	}
	body := `{"token":"github_pat_synthetic","accepted":true}`
	do := func(modify func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", "https://localhost:443/v1/agent/copilot-credential", strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://localhost:443")
		r.Header.Set("X-CAD-CSRF", csrf)
		if modify != nil {
			modify(r)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		name   string
		modify func(*http.Request)
		status int
	}{
		{"plaintext", func(r *http.Request) { r.TLS = nil }, http.StatusBadRequest},
		{"no session", func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"no csrf", func(r *http.Request) { r.Header.Del("X-CAD-CSRF") }, http.StatusForbidden},
		{"wrong origin", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := do(tc.modify).Code; got != tc.status || credentials.calls != 0 {
				t.Fatalf("status %d, backend calls %d", got, credentials.calls)
			}
		})
	}
	if got := do(nil).Code; got != http.StatusOK || credentials.calls != 1 {
		t.Fatalf("status %d, backend calls %d", got, credentials.calls)
	}
	credentials.err = errors.New("github_pat_synthetic")
	result := do(nil)
	if result.Code != http.StatusServiceUnavailable || strings.Contains(result.Body.String(), "github_pat_synthetic") {
		t.Fatal("backend error or token leaked")
	}
	credentials.err = &copilotauth.ProvisionError{Stage: copilotauth.ProvisionIdentity, Cause: errors.New("github_pat_synthetic")}
	result = do(nil)
	if result.Code != http.StatusServiceUnavailable || !strings.Contains(result.Body.String(), "GitHub identity verification") ||
		!strings.Contains(result.Body.String(), "Revoke") || strings.Contains(result.Body.String(), "github_pat_synthetic") {
		t.Fatal("failure stage was missing or exposed sensitive data")
	}
	credentials.err = &copilotauth.ProvisionError{Stage: "github_pat_synthetic", Cause: errors.New("github_pat_synthetic")}
	result = do(nil)
	if result.Code != http.StatusServiceUnavailable || strings.Contains(result.Body.String(), "github_pat_synthetic") {
		t.Fatal("unrecognized failure stage leaked")
	}
	credentials.err = &copilotauth.ProvisionError{Stage: copilotauth.ProvisionCustody, Cause: copilotauth.ErrState}
	result = do(nil)
	if result.Code != http.StatusConflict || !strings.Contains(result.Body.String(), "acknowledge") {
		t.Fatal("existing credential state did not provide safe recovery guidance")
	}
	credentials.err = copilotauth.ErrTokenExpiry
	result = do(nil)
	if result.Code != http.StatusUnprocessableEntity || !strings.Contains(result.Body.String(), "No credential was saved.") {
		t.Fatal("missing expiry did not return an actionable safe failure")
	}
}
