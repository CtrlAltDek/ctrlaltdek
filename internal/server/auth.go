package server

import (
	"crypto/subtle"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
)

const (
	sessionCookie  = "cad_session"
	sessionIdle    = 12 * time.Hour
	pairingTTL     = 15 * time.Minute
	maxPairFailure = 20
)

type session struct {
	csrf     string
	created  time.Time
	lastSeen time.Time
}

type sessionContextKey struct{}

type requestSession struct {
	id      string
	csrf    string
	created time.Time
}

// auth manages pairing tokens and browser sessions (in memory only; a broker
// restart requires re-pairing).
type auth struct {
	mu       sync.Mutex
	sessions map[string]*session
	pairing  map[string]time.Time
	failures int
	now      func() time.Time
}

func newAuth() *auth {
	return &auth{sessions: map[string]*session{}, pairing: map[string]time.Time{}, now: time.Now}
}

// IssuePairingToken creates a single-use pairing token.
func (a *auth) IssuePairingToken() string {
	tok := crypt.RandomToken(32)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.failures >= maxPairFailure {
		// Only operator issuance can recover a lockout. Never revive a locked-out code.
		clear(a.pairing)
		a.failures = 0
	}
	maps.DeleteFunc(a.pairing, func(_ string, expiry time.Time) bool { return !now.Before(expiry) })
	a.pairing[tok] = now.Add(pairingTTL)
	return tok
}

// Pair exchanges a pairing token for a session.
func (a *auth) Pair(token string) (id, csrf string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failures >= maxPairFailure {
		return "", "", false
	}
	var match string
	for t := range a.pairing {
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) == 1 {
			match = t
		}
	}
	exp, found := a.pairing[match]
	if match == "" || !found || !a.now().Before(exp) {
		a.failures++
		return "", "", false
	}
	delete(a.pairing, match)
	id, csrf = crypt.RandomToken(32), crypt.RandomToken(32)
	now := a.now()
	a.sessions[id] = &session{csrf: csrf, created: now, lastSeen: now}
	return id, csrf, true
}

func (a *auth) lookup(r *http.Request) (string, *session) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || len(c.Value) != 64 {
		return "", nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return "", nil
	}
	if a.now().Sub(s.lastSeen) > sessionIdle {
		delete(a.sessions, c.Value)
		return "", nil
	}
	s.lastSeen = a.now()
	cp := *s
	return c.Value, &cp
}

func (a *auth) logout(id string) {
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, id string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: maxAge})
}
