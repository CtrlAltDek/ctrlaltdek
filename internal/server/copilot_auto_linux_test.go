//go:build linux

package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

type forbiddenApexLifecycle struct{ called bool }

func (l *forbiddenApexLifecycle) RunWithSupervisor(context.Context, func(context.Context, *net.UnixConn) error) error {
	l.called = true
	return nil
}

func TestCopilotAutoExplicitBindingCannotEnableRuntime(t *testing.T) {
	h := newLiveHarness(t)
	h.app.Cfg.ApexTrial = &app.ApexTrialConfig{}
	lifecycle := &forbiddenApexLifecycle{}
	launch, err := app.NewTrustedApexLaunch(lifecycle, &copilotauth.Manager{}, &providerproxy.Broker{})
	if err != nil {
		t.Fatal(err)
	}
	s := NewWithTrustedApexLaunch(h.app, testStatic, Options{AllowedHosts: []string{"localhost:8080"}}, launch)
	id, csrf, ok := s.auth.Pair(s.IssuePairingToken())
	if !ok {
		t.Fatal("pairing failed")
	}
	availability := httptest.NewRequest("GET", "http://localhost:8080"+copilotAutoPath, nil)
	availability.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
	availabilityResult := httptest.NewRecorder()
	s.ServeHTTP(availabilityResult, availability)
	if availabilityResult.Code != http.StatusOK || !strings.Contains(availabilityResult.Body.String(), `"available":false`) ||
		strings.Contains(availabilityResult.Body.String(), `"syntheticOnly"`) ||
		strings.Contains(availabilityResult.Body.String(), `"trialViewId"`) {
		t.Fatalf("availability: %d %s", availabilityResult.Code, availabilityResult.Body.String())
	}
	req := httptest.NewRequest("POST", "http://localhost:8080"+copilotAutoPath, strings.NewReader(`{"prompt":"hello","workspace":"personal","viewId":"selected","revision":1}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://localhost:8080")
	req.Header.Set("X-CAD-CSRF", csrf)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || lifecycle.called {
		t.Fatalf("status=%d lifecycle called=%v", w.Code, lifecycle.called)
	}
}
