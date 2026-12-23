// Package server exposes the trusted control API and the statically embedded browser client.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/agent"
	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/version"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// CSP for every response. No inline script or style, no third-party origins.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Options configure the server.
type Options struct {
	// AllowedHosts lists exact Host header values (host:port) accepted.
	AllowedHosts []string
	// TLSOnly accepts only direct TLS requests and HTTPS origins.
	TLSOnly bool
	Logger  *slog.Logger
	// CopilotCredentials is trusted process-local provisioning authority.
	CopilotCredentials CopilotCredentials
}

// Route describes one registered endpoint for the activity/egress manifest.
type Route struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Family      string `json:"family"`
	Auth        string `json:"auth"`
	Mutating    bool   `json:"mutating"`
	Description string `json:"description"`
	FixtureOnly bool   `json:"fixtureOnly,omitempty"`
}

// Server is the HTTP front end.
type Server struct {
	app         *app.App
	auth        *auth
	hosts       map[string]bool
	origins     map[string]bool
	mux         *http.ServeMux
	static      fs.FS
	log         *slog.Logger
	routes      []Route
	apex        copilotAutoBinding
	tlsOnly     bool
	credentials CopilotCredentials
	copilotBusy atomic.Bool
}

// New builds a server.
func New(a *app.App, static fs.FS, opts Options) *Server {
	s := &Server{app: a, auth: newAuth(), hosts: map[string]bool{}, origins: map[string]bool{}, mux: http.NewServeMux(), static: static, log: opts.Logger, tlsOnly: opts.TLSOnly, credentials: opts.CopilotCredentials}
	if s.log == nil {
		s.log = slog.Default()
	}
	for _, h := range opts.AllowedHosts {
		h = strings.ToLower(h)
		s.hosts[h] = true
		if !opts.TLSOnly {
			s.origins["http://"+h] = true
		}
		s.origins["https://"+h] = true
	}
	s.register()
	return s
}

// IssuePairingToken returns a new single-use pairing token.
func (s *Server) IssuePairingToken() string { return s.auth.IssuePairingToken() }

// Routes returns the manifest of registered routes.
func (s *Server) Routes() []Route { return append([]Route(nil), s.routes...) }

type handlerFunc func(w http.ResponseWriter, r *http.Request) error

type routeOpt struct {
	public  bool
	fixture bool
}

func (s *Server) handle(method, path, family, desc string, opt routeOpt, h handlerFunc) {
	if opt.fixture && s.app.Profile.Mode != profile.Fixture {
		return
	}
	auth := "session"
	if opt.public {
		auth = "none"
	}
	mutating := method != http.MethodGet
	if mutating {
		auth = "session+csrf+origin"
		if opt.public {
			auth = "origin"
		}
	}
	s.routes = append(s.routes, Route{Method: method, Path: path, Family: family, Auth: auth, Mutating: mutating, Description: desc, FixtureOnly: opt.fixture})
	s.mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
		if !opt.public {
			id, sess := s.auth.lookup(r)
			if sess == nil {
				writeErr(w, http.StatusUnauthorized, "pairing required")
				return
			}
			if mutating {
				if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CAD-CSRF")), []byte(sess.csrf)) != 1 {
					writeErr(w, http.StatusForbidden, "missing or invalid CSRF token")
					return
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, requestSession{id: id, csrf: sess.csrf, created: sess.created}))
		}
		if mutating {
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, int64(schema.DefaultLimits.MaxBytes))
		}
		if err := h(w, r); err != nil {
			s.writeError(w, r, err)
		}
	})
}

// ServeHTTP applies transport-level protections before routing.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	if trustworthyOrigin(r) {
		// Browsers ignore COOP on untrustworthy origins (plain HTTP to a LAN name) and log an
		// error; framing is still prevented there by frame-ancestors and X-Frame-Options.
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
	}
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=()")
	rec := &statusRecorder{ResponseWriter: w, status: 200}
	defer func() {
		s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", rec.status, "ms", time.Since(start).Milliseconds())
	}()

	if s.tlsOnly && r.TLS == nil {
		writeErr(rec, http.StatusBadRequest, "TLS required")
		return
	}
	// DNS-rebinding defence: only exact configured Host values.
	if !s.hosts[strings.ToLower(r.Host)] {
		writeErr(rec, http.StatusMisdirectedRequest, "unrecognised host")
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/v1/")
	if api {
		h.Set("Cache-Control", "no-store")
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			writeErr(rec, http.StatusForbidden, "cross-site request refused")
			return
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		origin := r.Header.Get("Origin")
		if origin == "" || !s.origins[strings.ToLower(origin)] {
			writeErr(rec, http.StatusForbidden, "origin not allowed")
			return
		}
	}
	s.mux.ServeHTTP(rec, r)
}

// trustworthyOrigin reports whether the request arrived over TLS or to a loopback host.
func trustworthyOrigin(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// --- helpers ---------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var se *schema.Error
	var ce *view.ConflictError
	switch {
	case errors.As(err, &se):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": se.Msg, "path": se.Path})
	case errors.As(err, &ce):
		writeJSON(w, http.StatusConflict, map[string]any{"error": ce.Error(), "currentRevision": ce.Current})
	case errors.Is(err, view.ErrNotFound), errors.Is(err, broker.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, view.ErrExists), errors.Is(err, view.ErrDeleted), errors.Is(err, view.ErrLimit),
		errors.Is(err, broker.ErrNotPending), errors.Is(err, broker.ErrDigestChanged), errors.Is(err, broker.ErrChoice), errors.Is(err, broker.ErrNotRetryable):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, broker.ErrReadOnly):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, agent.ErrDisabled):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	default:
		s.log.Error("request failed", "path", r.URL.Path, "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decode(r *http.Request, v any) error {
	return schema.DecodeStrict(r.Body, schema.DefaultLimits, v)
}

// --- routes ------------------------------------------------------------------------

func (s *Server) register() {
	pub := routeOpt{public: true}
	sess := routeOpt{}
	fx := routeOpt{fixture: true}

	s.handle("GET", "/healthz", "health", "Liveness probe", pub, func(w http.ResponseWriter, r *http.Request) error {
		writeJSON(w, 200, map[string]any{"ok": true, "version": version.Get().Version, "fixture": s.app.Profile.Mode == profile.Fixture, "mode": s.app.Profile.Mode})
		return nil
	})
	s.handle("GET", "/{$}", "ui", "Browser client", pub, s.serveIndex)
	s.handle("GET", "/assets/", "ui", "Static client assets", pub, s.serveAsset)

	s.handle("POST", "/v1/session/pair", "session", "Exchange a single-use pairing token for a session", pub, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			Token string `json:"token"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		id, csrf, ok := s.auth.Pair(body.Token)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "invalid or expired pairing token")
			return nil
		}
		setSessionCookie(w, r, id, int(sessionIdle/time.Second))
		writeJSON(w, 200, map[string]string{"csrf": csrf})
		return nil
	})
	s.handle("GET", "/v1/session", "session", "Current session and CSRF token", sess, func(w http.ResponseWriter, r *http.Request) error {
		ss, ok := r.Context().Value(sessionContextKey{}).(requestSession)
		if !ok {
			return errors.New("authenticated session missing")
		}
		writeJSON(w, 200, map[string]any{"paired": true, "csrf": ss.csrf, "created": ss.created})
		return nil
	})
	s.handle("POST", "/v1/session/logout", "session", "End the session", sess, func(w http.ResponseWriter, r *http.Request) error {
		ss, ok := r.Context().Value(sessionContextKey{}).(requestSession)
		if !ok {
			return errors.New("authenticated session missing")
		}
		s.auth.logout(ss.id)
		setSessionCookie(w, r, "", -1)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return nil
	})
	s.handle("GET", "/v1/manifest", "read", "Activity route and egress manifest", sess, func(w http.ResponseWriter, r *http.Request) error {
		writeJSON(w, 200, s.Manifest())
		return nil
	})

	// Read family.
	s.handle("GET", "/v1/read/snapshot", "read", "Workspace snapshot (views, sources, items, actions, grants)", sess, s.snapshot)
	s.handle("GET", "/v1/read/events", "read", "Server-sent incremental events with resume", sess, s.events)
	s.handle("GET", "/v1/read/views/{ws}/{id}/history", "read", "View revision history", sess, func(w http.ResponseWriter, r *http.Request) error {
		h, err := s.app.Views.History(r.PathValue("ws"), r.PathValue("id"))
		if err != nil {
			return err
		}
		writeJSON(w, 200, h)
		return nil
	})
	s.handle("GET", "/v1/read/audit", "read", "Redacted action history", sess, func(w http.ResponseWriter, r *http.Request) error {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > 500 {
			n = 100
		}
		writeJSON(w, 200, map[string]any{"records": s.app.Audit.List(n), "chainVerified": s.app.Audit.Verify() == nil})
		return nil
	})

	// View family (agent-editable declarative documents only).
	s.handle("POST", "/v1/view/create", "view", "Create a view from a declarative document", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			WorkspaceID string     `json:"workspaceId"`
			View        view.Input `json:"view"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		v, err := s.app.Views.Create(body.WorkspaceID, "operator", &body.View)
		if err != nil {
			return err
		}
		writeJSON(w, 201, v)
		return nil
	})
	s.handle("POST", "/v1/view/patch", "view", "Apply a typed patch at an expected base revision", sess, func(w http.ResponseWriter, r *http.Request) error {
		var req view.PatchRequest
		if err := decode(r, &req); err != nil {
			return err
		}
		v, err := s.app.Views.Patch("operator", &req)
		if err != nil {
			return err
		}
		writeJSON(w, 200, v)
		return nil
	})
	s.handle("POST", "/v1/view/restore", "view", "Restore an earlier revision as a new revision", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			WorkspaceID  string `json:"workspaceId"`
			ViewID       string `json:"viewId"`
			Revision     int64  `json:"revision"`
			BaseRevision int64  `json:"baseRevision"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		v, err := s.app.Views.Restore(body.WorkspaceID, "operator", body.ViewID, body.Revision, body.BaseRevision)
		if err != nil {
			return err
		}
		writeJSON(w, 200, v)
		return nil
	})
	s.handle("POST", "/v1/view/delete", "view", "Delete (tombstone) a view", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			WorkspaceID  string `json:"workspaceId"`
			ViewID       string `json:"viewId"`
			BaseRevision int64  `json:"baseRevision"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		if err := s.app.Views.Delete(body.WorkspaceID, "operator", body.ViewID, body.BaseRevision); err != nil {
			return err
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
		return nil
	})
	s.handle("POST", "/v1/view/duplicate", "view", "Duplicate a view", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			WorkspaceID string `json:"workspaceId"`
			ViewID      string `json:"viewId"`
			NewID       string `json:"newId"`
			Title       string `json:"title"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		v, err := s.app.Views.Duplicate(body.WorkspaceID, "operator", body.ViewID, body.NewID, body.Title)
		if err != nil {
			return err
		}
		writeJSON(w, 201, v)
		return nil
	})

	// Inference family (model transfer).
	s.handle("GET", "/v1/agent/copilot-auto", "inference", "Copilot Auto selected-view availability", sess, s.copilotAutoAvailability)
	s.handle("POST", "/v1/agent/copilot-auto", "inference", "Submit an operator prompt for a selected view to Copilot Auto", sess, s.copilotAuto)
	s.handle("GET", "/v1/agent/copilot-credential", "credential", "Copilot credential setup availability", sess, s.copilotCredentialAvailability)
	s.handle("POST", "/v1/agent/copilot-credential", "credential", "Provision a Copilot credential", sess, s.copilotCredentialProvision)
	s.handle("POST", "/v1/agent/copilot-credential/revoked", "credential", "Acknowledge externally revoked Copilot credential", sess, s.copilotCredentialRevoked)
	s.handle("POST", "/v1/inference/agent", "inference", "Submit an operator prompt to the configured agent", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			WorkspaceID string `json:"workspaceId"`
			ViewID      string `json:"viewId"`
			Prompt      string `json:"prompt"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		res, err := s.app.Agent.Run(r.Context(), body.WorkspaceID, body.ViewID, body.Prompt)
		if err != nil {
			return err
		}
		writeJSON(w, 200, res)
		return nil
	})

	// Paired operator requests may use matching saved consent.
	s.handle("POST", "/v1/review/github/approve", "review", "Propose a PR approval bound to a reviewed head (requires consent)", sess, func(w http.ResponseWriter, r *http.Request) error {
		var in broker.ApproveIntent
		if err := decode(r, &in); err != nil {
			return err
		}
		a, err := s.app.Broker.ProposeApprove(r.Context(), &in)
		if err != nil {
			return err
		}
		writeJSON(w, 202, a)
		return nil
	})
	s.handle("POST", "/v1/publish/discord/message", "publish", "Propose a channel post with exact text (requires consent)", sess, func(w http.ResponseWriter, r *http.Request) error {
		var in broker.PublishIntent
		if err := decode(r, &in); err != nil {
			return err
		}
		a, err := s.app.Broker.ProposePublish(r.Context(), &in)
		if err != nil {
			return err
		}
		writeJSON(w, 202, a)
		return nil
	})

	// Admin family: trusted consent and policy decisions.
	s.handle("POST", "/v1/admin/actions/{id}/decide", "admin", "Operator consent decision for a pending action", sess, func(w http.ResponseWriter, r *http.Request) error {
		var req broker.DecideRequest
		if err := decode(r, &req); err != nil {
			return err
		}
		a, err := s.app.Broker.Decide(r.Context(), r.PathValue("id"), req)
		if err != nil {
			return err
		}
		writeJSON(w, 200, a)
		return nil
	})
	s.handle("POST", "/v1/admin/actions/{id}/recheck", "admin", "Recheck and execute a blocked action under its existing grant", sess, func(w http.ResponseWriter, r *http.Request) error {
		if err := decode(r, &struct{}{}); err != nil {
			return err
		}
		a, err := s.app.Broker.Retry(r.Context(), r.PathValue("id"))
		if err != nil {
			return err
		}
		writeJSON(w, 200, a)
		return nil
	})
	s.handle("POST", "/v1/admin/actions/{id}/cancel", "admin", "Cancel a pending or blocked action", sess, func(w http.ResponseWriter, r *http.Request) error {
		if err := decode(r, &struct{}{}); err != nil {
			return err
		}
		a, err := s.app.Broker.Cancel(r.PathValue("id"))
		if err != nil {
			return err
		}
		writeJSON(w, 200, a)
		return nil
	})
	s.handle("POST", "/v1/admin/grants/{id}/revoke", "admin", "Revoke a consent grant", sess, func(w http.ResponseWriter, r *http.Request) error {
		if err := decode(r, &struct{}{}); err != nil {
			return err
		}
		g, err := s.app.Broker.Revoke(r.PathValue("id"))
		if err != nil {
			return err
		}
		writeJSON(w, 200, g)
		return nil
	})
	s.handle("POST", "/v1/admin/connections/{id}/mode", "admin", "Change a connection's read/write capability", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			Mode string `json:"mode"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		c, err := s.app.Broker.SetConnectionMode(r.PathValue("id"), body.Mode)
		if err != nil {
			return err
		}
		writeJSON(w, 200, c)
		return nil
	})
	s.handle("POST", "/v1/admin/http-sources", "admin", "Register an approved read-only HTTPS source", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			Approved bool             `json:"approved"`
			Source   httpsrc.Endpoint `json:"source"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		if !body.Approved {
			return schema.Errf("approved", "explicit destination approval is required")
		}
		if err := s.app.AddHTTPSource(body.Source); err != nil {
			return err
		}
		writeJSON(w, http.StatusCreated, body.Source.Descriptor())
		return nil
	})
	s.handle("POST", "/v1/admin/http-sources/{id}/remove", "admin", "Retire a browser-registered HTTPS source", sess, func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			Approved bool `json:"approved"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		if !body.Approved {
			return schema.Errf("approved", "explicit removal approval is required")
		}
		if err := s.app.RemoveHTTPSource(r.PathValue("id")); err != nil {
			if errors.Is(err, app.ErrSourceNotRemovable) || errors.Is(err, app.ErrSourceReferenced) || errors.Is(err, broker.ErrHTTPSourceInUse) {
				return schema.Errf("id", "%s", err.Error())
			}
			return err
		}
		writeJSON(w, 200, map[string]string{"id": r.PathValue("id"), "status": "removed"})
		return nil
	})
	s.handle("POST", "/v1/admin/pairing", "admin", "Issue a single-use pairing token for another browser", sess, func(w http.ResponseWriter, r *http.Request) error {
		if err := decode(r, &struct{}{}); err != nil {
			return err
		}
		writeJSON(w, 200, map[string]any{"token": s.auth.IssuePairingToken(), "expiresInSeconds": int(pairingTTL / time.Second)})
		return nil
	})

	// Fixture controls (registered only in fixture mode).
	s.handle("GET", "/v1/admin/view-proposals", "admin", "List broker-bound one-shot live view proposals", sess, s.viewProposals)
	s.handle("POST", "/v1/admin/view-proposals/{id}/decide", "admin", "Decide one exact live view proposal once", sess, s.decideViewProposal)

	s.handle("POST", "/v1/fixture/control", "fixture", "Change the simulated world (fixture mode only)", fx, s.fixtureControl)
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) error {
	b, err := fs.ReadFile(s.static, "index.html")
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err = w.Write(b)
	return err
}

var contentTypes = map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".json": "application/json", ".webmanifest": "application/manifest+json"}

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request) error {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if strings.Contains(name, "..") || !fs.ValidPath(name) {
		writeErr(w, 404, "not found")
		return nil
	}
	ext := name[strings.LastIndex(name, "."):]
	ct, ok := contentTypes[ext]
	if !ok {
		writeErr(w, 404, "not found")
		return nil
	}
	b, err := fs.ReadFile(s.static, name)
	if err != nil {
		writeErr(w, 404, "not found")
		return nil
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-cache")
	_, err = w.Write(b)
	return err
}

// Manifest describes the routes and egress for enterprise network policy.
func (s *Server) Manifest() map[string]any {
	routes := s.Routes()
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Family < routes[j].Family })
	conns := s.app.Broker.Connections()
	egress := []map[string]any{}
	for _, c := range conns {
		egress = append(egress, map[string]any{"connectionId": c.ID, "provider": c.Provider, "mode": c.Mode, "hosts": c.Egress, "simulated": c.Simulated})
	}
	ops := []broker.OpSpec{}
	for _, o := range broker.Catalog {
		ops = append(ops, o)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
	return map[string]any{
		"manifestVersion": 1, "product": "CtrlAltDek", "version": version.Get(),
		"routes": routes, "operations": ops, "egress": egress,
		"notes": []string{
			"No generic RPC, tunnel or URL relay route exists.",
			"Egress: " + s.app.ModeInfo(context.Background()).Egress + ".",
			"Outbound provider calls are made only by the broker after consent and recheck; browsers never receive connector or model credentials.",
		},
	}
}

func (s *Server) snapshot(w http.ResponseWriter, r *http.Request) error {
	ws := r.URL.Query().Get("workspace")
	if ws == "" {
		ws = "personal"
	}
	ctx := r.Context()
	cursor := s.app.Hub.Cursor()
	views, summaries, err := s.app.Views.List(ws)
	if err != nil {
		return err
	}
	descs, states, items := s.app.Sched.Snapshot()
	var examples any = []string{}
	if s.app.Profile.Mode == profile.Fixture {
		examples = agent.Examples
	}
	writeJSON(w, 200, map[string]any{
		"cursor": cursor, "stream": s.app.Hub.Stream(), "mode": s.app.ModeInfo(ctx), "workspaces": s.app.Views.Workspaces(), "workspaceId": ws,
		"views": views, "viewSummaries": summaries, "sources": descs, "states": states, "items": items,
		"actions": s.app.Broker.Actions(), "grants": s.app.Broker.Grants(), "connections": s.app.Broker.Connections(),
		"hooks": s.app.Hooks.List(), "org": s.app.Broker.Org(), "agent": s.app.Agent.Info(ctx), "agentExamples": examples,
		"harnesses": agent.DetectHarnesses(), "counters": s.counters(),
		"audit": s.app.Audit.List(50), "fixture": s.app.FixtureState(),
	})
	return nil
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) error {
	fl, ok := w.(http.Flusher)
	if !ok {
		return errors.New("streaming unsupported")
	}
	var stream string
	var last int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		stream, last, _ = events.ParseWireID(v)
	} else if v := r.URL.Query().Get("cursor"); v != "" {
		stream = r.URL.Query().Get("stream")
		last, _ = strconv.ParseInt(v, 10, 64)
	}
	sub, backlog, resync := s.app.Hub.Resume(stream, last)
	defer s.app.Hub.Unsubscribe(sub)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	fmt.Fprint(w, "retry: 3000\n\n")
	if resync {
		fmt.Fprintf(w, "event: resync\ndata: {}\n\n")
	}
	for _, ev := range backlog {
		fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", s.app.Hub.WireID(ev.ID), ev.Type, ev.Data)
	}
	fl.Flush()
	keep := time.NewTicker(15 * time.Second)
	defer keep.Stop()
	counters := time.NewTicker(5 * time.Second)
	defer counters.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil
		case ev, ok := <-sub.C:
			if !ok {
				if sub.Overflowed {
					fmt.Fprintf(w, "event: resync\ndata: {}\n\n")
					fl.Flush()
				}
				return nil
			}
			fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", s.app.Hub.WireID(ev.ID), ev.Type, ev.Data)
			fl.Flush()
		case <-counters.C:
			b, _ := json.Marshal(s.counters())
			fmt.Fprintf(w, "event: counters\ndata: %s\n\n", b)
			fl.Flush()
		case <-keep.C:
			fmt.Fprint(w, ": keepalive\n\n")
			fl.Flush()
		}
	}
}

// FixtureControl is the closed set of fixture-mode world changes.
type FixtureControl struct {
	Control  string `json:"control"`
	Repo     string `json:"repo,omitempty"`
	Number   int    `json:"number,omitempty"`
	Channel  string `json:"channelId,omitempty"`
	Audience int    `json:"audience,omitempty"`
	SourceID string `json:"sourceId,omitempty"`
	Stalled  bool   `json:"stalled,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	HookID   string `json:"hookId,omitempty"`
	Mode     string `json:"mode,omitempty"`
	State    string `json:"state,omitempty"`
}

func (s *Server) fixtureControl(w http.ResponseWriter, r *http.Request) error {
	var c FixtureControl
	if err := decode(r, &c); err != nil {
		return err
	}
	ctx := r.Context()
	var detail string
	switch c.Control {
	case "push-pr":
		head, err := s.app.World.PushToPR(c.Repo, c.Number)
		if err != nil {
			return schema.Errf("number", "%s", err.Error())
		}
		detail = "Simulated push: new head " + head[:7]
		s.app.Sched.RefreshNow(ctx, "forge-prs")
		s.app.Sched.RefreshNow(ctx, "forge-checks")
	case "audience":
		if c.Audience < 1 || c.Audience > 10_000_000 {
			return schema.Errf("audience", "out of range")
		}
		if err := s.app.World.SetAudience(c.Channel, c.Audience, "guild members"); err != nil {
			return schema.Errf("channelId", "%s", err.Error())
		}
		detail = fmt.Sprintf("Simulated audience change: %s now %d members", c.Channel, c.Audience)
	case "inject-post":
		p := s.app.World.InjectMaliciousPost()
		s.app.Sched.RefreshNow(ctx, "social-mastodon")
		detail = "Injected adversarial post " + p.ID
	case "stall":
		if _, ok := s.app.Sched.Descriptor(c.SourceID); !ok {
			return schema.Errf("sourceId", "unknown source")
		}
		s.app.World.SetStalled(c.SourceID, c.Stalled)
		s.app.Sched.RefreshNow(ctx, c.SourceID)
		detail = fmt.Sprintf("Source %s stalled=%v", c.SourceID, c.Stalled)
	case "outcome":
		if err := s.app.World.SetNextOutcome(c.Outcome); err != nil {
			return schema.Errf("outcome", "%s", err.Error())
		}
		detail = "Next simulated provider outcome: " + c.Outcome
	case "hook-mode":
		if err := s.app.Hooks.SetMode(c.HookID, c.Mode); err != nil {
			return schema.Errf("hookId", "%s", err.Error())
		}
		s.app.Hub.Publish("hooks", s.app.Hooks.List())
		detail = fmt.Sprintf("Hook %s mode %s", c.HookID, c.Mode)
	case "vault":
		if err := s.app.FixtureVault.SetState(c.State); err != nil {
			return schema.Errf("state", "%s", err.Error())
		}
		detail = "Simulated credential vault " + c.State
	default:
		return schema.Errf("control", "unknown control")
	}
	s.app.Hub.Publish("fixture", s.app.FixtureState())
	writeJSON(w, 200, map[string]string{"detail": detail})
	return nil
}

// counters reports activity totals. modelSubmissions appears only with a bound
// live trial budget and counts broker-recorded transfers, not responses.
// Preserve the last confirmed lower bound if a commit faults the broker.
func (s *Server) counters() map[string]int64 {
	c := map[string]int64{"agentCalls": s.app.Agent.Calls(), "refreshes": s.app.Sched.Refreshes()}
	if used, ok := s.app.Broker.ModelSubmissions(); ok || used > 0 {
		c["modelSubmissions"] = int64(used)
	}
	return c
}
