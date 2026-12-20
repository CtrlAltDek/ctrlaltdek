// Package hooks models configured security/agent hooks and enforces required checks.
//
// A hook is only "verified" when it has produced fresh evidence for the exact
// effective request being executed. Configured or discovered hooks without
// evidence are reported as such and cannot satisfy a required check. Repository
// or discovered hook code is never executed by CtrlAltDek.
package hooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Result values.
const (
	Pass        = "pass"
	Deny        = "deny"
	Timeout     = "timeout"
	Unavailable = "unavailable"
	Unverified  = "unverified"
)

// Request is the effective operation presented to a hook.
type Request struct {
	Operation      string
	Family         string
	Destination    string
	TargetRevision string
	Payload        string
	Facts          map[string]string
}

// Digest identifies the evaluated request.
func (r Request) Digest() string {
	h := sha256.New()
	for _, s := range []string{r.Operation, r.Destination, r.TargetRevision, r.Payload} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// Evidence records one evaluation.
type Evidence struct {
	At            time.Time `json:"at"`
	Result        string    `json:"result"`
	Detail        string    `json:"detail"`
	RequestDigest string    `json:"requestDigest"`
}

// Checker evaluates a request.
type Checker func(ctx context.Context, r Request) (result, detail string)

// Hook is a registered hook.
type Hook struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Origin      string    `json:"origin"` // builtin | configured | discovered
	Kind        string    `json:"kind"`   // check | transform | wrapper
	Operations  []string  `json:"operations"`
	Required    bool      `json:"required"`
	Approved    bool      `json:"approved"`
	Simulated   bool      `json:"simulated"`
	Configured  string    `json:"configured"` // configured state as declared
	Observed    string    `json:"observed"`   // observed state from evidence
	Mode        string    `json:"mode,omitempty"`
	Description string    `json:"description"`
	Last        *Evidence `json:"last,omitempty"`
	check       Checker
}

// Registry holds hooks.
type Registry struct {
	mu         sync.Mutex
	hooks      map[string]*Hook
	generation uint64
	Timeout    time.Duration
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{hooks: map[string]*Hook{}, Timeout: 2 * time.Second}
}

// Add registers a hook.
func (r *Registry) Add(h Hook, check Checker) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h.check = check
	h.Operations = append([]string(nil), h.Operations...)
	if h.Observed == "" {
		h.Observed = "not yet observed"
	}
	r.hooks[h.ID] = &h
	r.generation++
}

// List returns hooks sorted by ID.
func (r *Registry) List() []Hook {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Hook, 0, len(r.hooks))
	for _, h := range r.hooks {
		cp := *h
		cp.Operations = append([]string(nil), h.Operations...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SetMode changes a fixture hook's simulated behaviour.
func (r *Registry) SetMode(id, mode string) error {
	switch mode {
	case Pass, Deny, Timeout, Unavailable:
	default:
		return errors.New("unknown hook mode")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.hooks[id]
	if !ok || !h.Simulated {
		return errors.New("only simulated fixture hooks can be switched")
	}
	h.Mode = mode
	r.generation++
	return nil
}

// Mode returns a hook's simulated mode.
func (r *Registry) Mode(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h, ok := r.hooks[id]; ok {
		return h.Mode
	}
	return ""
}

// RequiredFor lists hooks required for an operation, plus extra IDs required by policy.
func (r *Registry) RequiredFor(op string, extra []string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := map[string]bool{}
	for _, h := range r.hooks {
		if h.Required {
			for _, o := range h.Operations {
				if o == op {
					set[h.ID] = true
				}
			}
		}
	}
	for _, id := range extra {
		set[id] = true
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Outcome of evaluating one required hook.
type Outcome struct {
	HookID string `json:"hookId"`
	Name   string `json:"name"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

// EvaluateRequired runs every required hook against req. ok is false if any
// required hook does not pass with fresh evidence (fail closed).
func (r *Registry) EvaluateRequired(ctx context.Context, ids []string, req Request) (bool, []Outcome) {
	ok := true
	var outs []Outcome
	for _, id := range ids {
		o := r.evaluate(ctx, id, req)
		if o.Result != Pass {
			ok = false
		}
		outs = append(outs, o)
	}
	return ok, outs
}

func (r *Registry) evaluate(ctx context.Context, id string, req Request) Outcome {
	r.mu.Lock()
	h, exists := r.hooks[id]
	var check Checker
	var approved bool
	var name string
	if exists {
		check, approved, name = h.check, h.Approved, h.Name
	}
	r.mu.Unlock()
	if !exists {
		return Outcome{HookID: id, Name: id, Result: Unavailable, Detail: "Required hook is not installed."}
	}
	if !approved {
		return Outcome{HookID: id, Name: name, Result: Unverified, Detail: "Hook origin has not been approved by the operator."}
	}
	if check == nil {
		return Outcome{HookID: id, Name: name, Result: Unverified, Detail: "Hook is configured but CtrlAltDek cannot observe or enforce it."}
	}
	cctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	type res struct{ result, detail string }
	ch := make(chan res, 1)
	go func() {
		rr, d := check(cctx, req)
		ch <- res{rr, d}
	}()
	var out Outcome
	select {
	case v := <-ch:
		out = Outcome{HookID: id, Name: name, Result: v.result, Detail: v.detail}
	case <-cctx.Done():
		out = Outcome{HookID: id, Name: name, Result: Timeout, Detail: "Hook did not respond within " + r.Timeout.String() + "."}
	}
	if out.Result != Pass && out.Result != Deny && out.Result != Timeout && out.Result != Unavailable {
		out.Result, out.Detail = Unverified, "Hook returned an unrecognised result."
	}
	r.mu.Lock()
	h.Last = &Evidence{At: time.Now().UTC(), Result: out.Result, Detail: out.Detail, RequestDigest: req.Digest()}
	h.Observed = map[string]string{Pass: "verified (passed)", Deny: "verified (denied)", Timeout: "timed out", Unavailable: "unavailable", Unverified: "unverified"}[out.Result]
	r.mu.Unlock()
	return out
}

// SecretPatterns detect common credential shapes. Used by the secret-scan check
// and by audit redaction.
var SecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,}`),
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
}

// ContainsSecret reports whether s matches a secret pattern.
func ContainsSecret(s string) bool {
	for _, p := range SecretPatterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

// Redact replaces secret-shaped substrings.
func Redact(s string) string {
	for _, p := range SecretPatterns {
		s = p.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}
