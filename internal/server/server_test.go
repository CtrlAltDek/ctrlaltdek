package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

type harness struct {
	t      *testing.T
	srv    *Server
	ts     *httptest.Server
	app    *app.App
	client *http.Client
	csrf   string
	origin string
}

var testStatic = fstest.MapFS{
	"index.html":    {Data: []byte("<!doctype html><script type=module src=/assets/app.js></script>")},
	"assets/app.js": {Data: []byte("export {}")},
}

func newHarness(t *testing.T) *harness {
	return newHarnessWithConfig(t, app.Config{Store: store.Memory, Seed: 3, Speed: 20 * time.Millisecond})
}

func newHarnessWithConfig(t *testing.T, cfg app.Config) *harness {
	t.Helper()
	a, err := app.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	ts := httptest.NewUnstartedServer(nil)
	host := ts.Listener.Addr().String()
	s := New(a, testStatic, Options{AllowedHosts: []string{host}})
	ts.Config.Handler = s
	ts.Start()
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &harness{t: t, srv: s, ts: ts, app: a, client: &http.Client{Jar: jar}, origin: "http://" + host}
}

func TestHTTPSourceRegistrationRequiresOperatorApproval(t *testing.T) {
	h := newHarnessWithConfig(t, app.Config{Mode: profile.Live})
	body := struct {
		Approved bool             `json:"approved"`
		Source   httpsrc.Endpoint `json:"source"`
	}{true, httpsrc.Endpoint{ID: "feed", Title: "Feed", Kind: "feed", Format: "atom", URL: "https://example.com/feed",
		IntervalSeconds: 300, Classification: "public", ItemKind: "post"}}
	if r := h.do("POST", "/v1/admin/http-sources", body, nil); r.StatusCode != 401 {
		t.Fatalf("unpaired request: %d", r.StatusCode)
	}
	h.pair()
	if r := h.do("POST", "/v1/admin/http-sources", body, func(r *http.Request) { r.Header.Del("X-CAD-CSRF") }); r.StatusCode != 403 {
		t.Fatalf("missing CSRF: %d", r.StatusCode)
	}
	body.Approved = false
	if r := h.do("POST", "/v1/admin/http-sources", body, nil); r.StatusCode != 422 {
		t.Fatalf("missing approval: %d", r.StatusCode)
	}
	body.Approved = true
	if r := h.do("POST", "/v1/admin/http-sources", body, nil); r.StatusCode != 201 {
		t.Fatalf("approved request: %d", r.StatusCode)
	}
	if _, ok := h.app.Sched.Descriptor("feed"); !ok {
		t.Fatal("approved source was not registered")
	}
}

func TestHTTPSourceRemovalRequiresApprovalAndRefusesFileSources(t *testing.T) {
	h := newHarnessWithConfig(t, app.Config{Mode: profile.Live})
	body := struct {
		Approved bool             `json:"approved"`
		Source   httpsrc.Endpoint `json:"source"`
	}{true, httpsrc.Endpoint{ID: "feed", Title: "Feed", Kind: "feed", Format: "atom", URL: "https://example.com/feed",
		IntervalSeconds: 300, Classification: "public", ItemKind: "post"}}
	if r := h.do("POST", "/v1/admin/http-sources/feed/remove", map[string]bool{"approved": true}, nil); r.StatusCode != 401 {
		t.Fatalf("unpaired removal: %d", r.StatusCode)
	}
	h.pair()
	if r := h.do("POST", "/v1/admin/http-sources", body, nil); r.StatusCode != 201 {
		t.Fatalf("register: %d", r.StatusCode)
	}
	if r := h.do("POST", "/v1/admin/http-sources/feed/remove", map[string]bool{"approved": true}, func(r *http.Request) { r.Header.Del("X-CAD-CSRF") }); r.StatusCode != 403 {
		t.Fatalf("missing CSRF: %d", r.StatusCode)
	}
	if r := h.do("POST", "/v1/admin/http-sources/feed/remove", map[string]bool{"approved": false}, nil); r.StatusCode != 422 {
		t.Fatalf("missing approval: %d", r.StatusCode)
	}
	if r := h.do("POST", "/v1/admin/http-sources/unknown/remove", map[string]bool{"approved": true}, nil); r.StatusCode != 422 {
		t.Fatalf("unknown source: %d", r.StatusCode)
	}
	if r := h.do("POST", "/v1/admin/http-sources/feed/remove", map[string]bool{"approved": true}, nil); r.StatusCode != 200 {
		t.Fatalf("approved removal: %d", r.StatusCode)
	}
	if _, ok := h.app.Sched.Descriptor("feed"); ok {
		t.Fatal("removed source is still registered")
	}
}

func (h *harness) do(method, path string, body any, mod func(*http.Request)) *http.Response {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.ts.URL+path, rd)
	if method != "GET" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", h.origin)
		req.Header.Set("X-CAD-CSRF", h.csrf)
	}
	if mod != nil {
		mod(req)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp
}

func (h *harness) pair() {
	h.t.Helper()
	tok := h.srv.IssuePairingToken()
	resp := h.do("POST", "/v1/session/pair", map[string]string{"token": tok}, nil)
	if resp.StatusCode != 200 {
		h.t.Fatalf("pair status %d", resp.StatusCode)
	}
	var out map[string]string
	json.NewDecoder(resp.Body).Decode(&out)
	h.csrf = out["csrf"]
	c := resp.Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Name != sessionCookie {
		h.t.Fatalf("cookie attributes %+v", c)
	}
	if resp := h.do("POST", "/v1/session/pair", map[string]string{"token": tok}, nil); resp.StatusCode != 401 {
		h.t.Fatalf("pairing token reused: %d", resp.StatusCode)
	}
}

func decodeBody(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func TestTransportProtections(t *testing.T) {
	h := newHarness(t)
	if r := h.do("GET", "/healthz", nil, func(r *http.Request) { r.Host = "evil.example:80" }); r.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("rebinding host accepted: %d", r.StatusCode)
	}
	r := h.do("GET", "/", nil, nil)
	if r.StatusCode != 200 || r.Header.Get("Content-Security-Policy") != CSP || r.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("index headers %d %v", r.StatusCode, r.Header)
	}
	if r := h.do("GET", "/v1/read/snapshot", nil, nil); r.StatusCode != 401 {
		t.Fatalf("unauthenticated snapshot: %d", r.StatusCode)
	}
	if r := h.do("POST", "/v1/session/pair", map[string]string{"token": "guess"}, nil); r.StatusCode != 401 {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	h.pair()
	if r := h.do("GET", "/v1/read/snapshot", nil, nil); r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("snapshot %d", r.StatusCode)
	}
	if r := h.do("GET", "/v1/read/snapshot", nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); r.StatusCode != 403 {
		t.Fatalf("cross-site fetch: %d", r.StatusCode)
	}
	title := "x"
	patch := map[string]any{"workspaceId": "personal", "viewId": "release-watch", "baseRevision": 1, "ops": []any{map[string]any{"op": "setTitle", "title": title}}}
	cases := map[string]func(*http.Request){
		"no origin":   func(r *http.Request) { r.Header.Del("Origin") },
		"evil origin": func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
		"no csrf":     func(r *http.Request) { r.Header.Del("X-CAD-CSRF") },
		"wrong csrf":  func(r *http.Request) { r.Header.Set("X-CAD-CSRF", strings.Repeat("0", 64)) },
		"form post":   func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"null origin": func(r *http.Request) { r.Header.Set("Origin", "null") },
	}
	for name, mod := range cases {
		if r := h.do("POST", "/v1/view/patch", patch, mod); r.StatusCode < 400 {
			t.Errorf("%s accepted: %d", name, r.StatusCode)
		}
	}
	v, _ := h.app.Views.Get("personal", "release-watch")
	if v.Revision != 1 {
		t.Fatal("rejected request changed state")
	}
	if r := h.do("POST", "/v1/view/patch", patch, nil); r.StatusCode != 200 {
		t.Fatalf("valid patch: %d", r.StatusCode)
	}
	if r := h.do("POST", "/v1/view/patch", patch, nil); r.StatusCode != 409 {
		t.Fatalf("stale patch: %d", r.StatusCode)
	}
	bad := map[string]any{"workspaceId": "personal", "viewId": "release-watch", "baseRevision": 2, "ops": []any{map[string]any{"op": "setTitle", "title": "x", "onclick": "alert(1)"}}}
	if r := h.do("POST", "/v1/view/patch", bad, nil); r.StatusCode != 422 {
		t.Fatalf("unknown field: %d", r.StatusCode)
	}
	for _, p := range []string{"/assets/../go.mod", "/assets/%2e%2e/go.mod", "/assets/app.exe"} {
		if r := h.do("GET", p, nil, nil); r.StatusCode == 200 {
			t.Errorf("served %s", p)
		}
	}
}

func TestTLSOnlyRequiresTLSAndHTTPSOrigin(t *testing.T) {
	h := newHarness(t)
	ts := httptest.NewUnstartedServer(nil)
	host := ts.Listener.Addr().String()
	s := New(h.app, testStatic, Options{AllowedHosts: []string{host}, TLSOnly: true})
	ts.Config.Handler = s
	ts.StartTLS()
	defer ts.Close()

	plain := httptest.NewRequest(http.MethodGet, "http://"+host+"/healthz", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, plain)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("plain HTTP accepted: %d", rec.Code)
	}

	token := s.IssuePairingToken()
	body, _ := json.Marshal(map[string]string{"token": token})
	post := func(origin string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/session/pair", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	if resp := post("http://" + host); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP origin accepted: %d", resp.StatusCode)
	}
	resp := post("https://" + host)
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 1 || !resp.Cookies()[0].Secure {
		t.Fatalf("TLS pairing did not issue a secure session: %d", resp.StatusCode)
	}
}

func TestSessionEndpointUsesAuthenticatedSnapshot(t *testing.T) {
	h := newHarness(t)
	h.pair()
	now := time.Now()
	var calls atomic.Int32
	h.srv.auth.now = func() time.Time {
		if calls.Add(1) == 1 {
			return now
		}
		return now.Add(sessionIdle + time.Second)
	}
	r := h.do("GET", "/v1/session", nil, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("session status %d", r.StatusCode)
	}
	var body struct {
		Paired bool   `json:"paired"`
		CSRF   string `json:"csrf"`
	}
	decodeBody(t, r, &body)
	if !body.Paired || body.CSRF != h.csrf {
		t.Fatal("authenticated session snapshot was not returned")
	}
}

func TestPairingOverTLSSetsSecureSessionCookie(t *testing.T) {
	a, err := app.New(context.Background(), app.Config{Store: store.Memory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })

	ts := httptest.NewUnstartedServer(nil)
	host := ts.Listener.Addr().String()
	srv := New(a, testStatic, Options{AllowedHosts: []string{host}, TLSOnly: true})
	ts.Config.Handler = srv
	ts.StartTLS()
	t.Cleanup(ts.Close)

	body := strings.NewReader(`{"token":"` + srv.IssuePairingToken() + `"}`)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/session/pair", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://"+host)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pairing status %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("TLS session cookie attributes: %+v", cookies)
	}
}

func TestConsentOverHTTP(t *testing.T) {
	h := newHarness(t)
	h.pair()
	var act map[string]any
	r := h.do("POST", "/v1/publish/discord/message", map[string]any{"connectionId": "discord-fixture", "channelId": "fx-releases", "text": "Release 1.0 (fixture)"}, nil)
	if r.StatusCode != 202 {
		t.Fatalf("propose %d", r.StatusCode)
	}
	decodeBody(t, r, &act)
	if act["state"] != "pending" {
		t.Fatalf("state %v", act["state"])
	}
	id := act["id"].(string)
	digest := act["effective"].(map[string]any)["digest"].(string)
	if r := h.do("POST", "/v1/admin/actions/"+id+"/decide", map[string]any{"choice": "once", "effectiveDigest": "nope"}, nil); r.StatusCode != 409 {
		t.Fatalf("wrong digest: %d", r.StatusCode)
	}
	r = h.do("POST", "/v1/admin/actions/"+id+"/decide", map[string]any{"choice": "once", "effectiveDigest": digest}, nil)
	decodeBody(t, r, &act)
	if act["state"] != "succeeded" || act["outcome"].(map[string]any)["simulated"] != true {
		t.Fatalf("decision result %v", act)
	}
	if r := h.do("POST", "/v1/admin/actions/"+id+"/decide", map[string]any{"choice": "once", "effectiveDigest": digest}, nil); r.StatusCode != 409 {
		t.Fatalf("replay: %d", r.StatusCode)
	}
}

func TestSSEStreamAndResume(t *testing.T) {
	h := newHarness(t)
	h.pair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", h.ts.URL+"/v1/read/events", nil)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %s", resp.Header.Get("Content-Type"))
	}
	title := "Live title"
	patchErr := make(chan error, 1)
	go func() {
		b, _ := json.Marshal(map[string]any{"workspaceId": "personal", "viewId": "release-watch", "baseRevision": 1, "ops": []any{map[string]any{"op": "setTitle", "title": title}}})
		req, _ := http.NewRequest("POST", h.ts.URL+"/v1/view/patch", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", h.origin)
		req.Header.Set("X-CAD-CSRF", h.csrf)
		r, err := h.client.Do(req)
		if err == nil {
			r.Body.Close()
			if r.StatusCode != 200 {
				err = fmt.Errorf("patch status %d", r.StatusCode)
			}
		}
		patchErr <- err
	}()
	sc := bufio.NewScanner(resp.Body)
	var gotID string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "id: ") {
			gotID = strings.TrimPrefix(line, "id: ")
		}
		if strings.HasPrefix(line, "event: view") {
			break
		}
	}
	if err := <-patchErr; err != nil {
		t.Fatal(err)
	}
	if gotID == "" {
		t.Fatal("no view event")
	}
	// Resume from an evicted cursor demands resync.
	req2, _ := http.NewRequestWithContext(ctx, "GET", h.ts.URL+"/v1/read/events", nil)
	req2.Header.Set("Last-Event-ID", "999999")
	resp2, err := h.client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	sc2 := bufio.NewScanner(resp2.Body)
	found := false
	for i := 0; i < 5 && sc2.Scan(); i++ {
		if sc2.Text() == "event: resync" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no resync for unknown cursor")
	}
}

func TestManifestMatchesRegisteredRoutes(t *testing.T) {
	h := newHarness(t)
	routes := h.srv.Routes()
	families := map[string]bool{}
	for _, r := range routes {
		families[r.Family] = true
		if strings.Contains(r.Path, "proxy") || strings.Contains(r.Path, "relay") || strings.Contains(r.Path, "rpc") || strings.Contains(r.Path, "exec") {
			t.Errorf("generic route %s", r.Path)
		}
		if r.Mutating && r.Auth != "session+csrf+origin" && r.Path != "/v1/session/pair" {
			t.Errorf("mutating route %s auth %s", r.Path, r.Auth)
		}
	}
	for _, f := range []string{"read", "view", "inference", "review", "publish", "admin", "fixture"} {
		if !families[f] {
			t.Errorf("missing family %s", f)
		}
	}
}

func TestCOOPOnlyOnTrustworthyOrigins(t *testing.T) {
	cases := map[string]bool{"127.0.0.1:7317": true, "localhost:7317": true, "[::1]:7317": true, "gaia:7317": false, "192.168.1.5:7317": false}
	for host, want := range cases {
		r := httptest.NewRequest("GET", "http://"+host+"/", nil)
		if got := trustworthyOrigin(r); got != want {
			t.Errorf("%s: got %v want %v", host, got, want)
		}
	}
	h := newHarness(t)
	if r := h.do("GET", "/", nil, nil); r.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("COOP missing on loopback: %v", r.Header)
	}
}
