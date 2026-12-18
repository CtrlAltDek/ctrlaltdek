package broker

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

// checking is a durable reservation, not permission to send. Only the
// transaction which also debits the grant may persist StateExecuting.
const checking = "checking"

type slot struct{ kind, id string }

type write struct {
	slot
	value any
}

func actionWrite(a *Action) write { return write{slot{"action", a.ID}, a} }
func grantWrite(g *Grant) write   { return write{slot{"grant", g.ID}, g} }

func reservation(a *Action) write {
	cp := *a
	cp.State = checking
	return actionWrite(&cp)
}

// The broker lock covers checking state, committing it, and installing the
// result. A failed write freezes this broker; never retry an ambiguous commit
// or overwrite it with compensating writes from stale in-memory state.
func (b *Broker) commitLocked(r audit.Record, writes ...write) (func(), error) {
	if b.fault != nil {
		return nil, b.fault
	}
	changes := make([]audit.Change, len(writes))
	for i, w := range writes {
		changes[i] = audit.Change{Kind: w.kind, ID: w.id, Before: b.versions[w.slot]}
		if w.value == nil {
			continue
		}
		raw, err := json.Marshal(w.value)
		if err != nil {
			b.fault = err
			return nil, err
		}
		changes[i].After = raw
	}
	notify, err := b.audit.Commit(r, changes)
	if err != nil {
		b.fault = err
		return nil, err
	}
	for i, w := range writes {
		if w.value != nil {
			b.versions[w.slot] = sha256.Sum256(changes[i].After)
		}
	}
	return notify, nil
}

func (b *Broker) evidence(kind, actor string, a *Action, reasons []string) audit.Record {
	e := &a.Effective
	r := audit.Record{Kind: kind, Actor: actor, ActionID: a.ID, Operation: e.Operation, ConnectionID: e.ConnectionID,
		Account: e.Account, Destination: e.Destination, TargetRevision: e.TargetRevision, PayloadDigest: e.PayloadDigest(),
		PayloadLength: len(e.Payload), PolicyVersion: e.PolicyVersion, EffectiveDigest: e.Digest, Reasons: reasons, Simulated: e.Simulated}
	if a.Decision != nil {
		r.Decision, r.GrantID = a.Decision.Choice, a.Decision.GrantID
	}
	if a.Outcome != nil {
		r.Outcome, r.ProviderRequestID = a.Outcome.Result, a.Outcome.ProviderRequestID
	}
	return r
}

func notifyAudit(fn func()) {
	if fn != nil {
		fn()
	}
}

func (b *Broker) unknown(a *Action) {
	a.State = StateUnknown
	a.UpdatedAt = b.now().UTC()
	a.Outcome = &Outcome{At: a.UpdatedAt, Result: "unknown", Detail: "Dispatch or outcome uncertain. Not retried.", Simulated: a.Effective.Simulated}
}

func (b *Broker) recoverAction(a *Action) error {
	switch a.State {
	case StateExecuting:
		// Also covers pre-transaction legacy records. Never infer no effect.
		b.unknown(a)
	case checking:
		a.State = StateBlocked
		a.UpdatedAt = b.now().UTC()
		a.Reasons = append(a.Reasons, "Interrupted before dispatch. Operator recheck required.")
	default:
		return nil
	}
	notify, err := b.commitLocked(b.evidence("recovered."+a.State, "broker", a, nil), actionWrite(a))
	notifyAudit(notify)
	return err
}

type dispatchClaim struct {
	ActionID, GrantID, EffectiveDigest string
	Use                                int
	At                                 time.Time
}

// Check the joint transaction on reload before writing any recovery records.
// Existing grants can predate claims, so the first recorded use need not be 1.
func (b *Broker) checkClaims() error {
	raws, err := b.persist.LoadPolicy("dispatch-claim")
	if err != nil {
		return err
	}
	invalid := errors.New("broker: inconsistent dispatch claim, grant or audit evidence")
	claims := make(map[string]dispatchClaim, len(raws))
	for _, raw := range raws {
		var c dispatchClaim
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &c); err != nil {
			return err
		}
		if c.ActionID == "" || c.Use < 1 || claims[c.ActionID].Use != 0 {
			return invalid
		}
		claims[c.ActionID] = c
	}
	remaining := make(map[string]int)
	modes := make(map[string]bool)
	for _, r := range b.audit.List(math.MaxInt) {
		if r.Kind == "admin.connection-mode" && r.ConnectionMode != "" && !modes[r.ConnectionID] {
			modes[r.ConnectionID] = true
			if c := b.conns[r.ConnectionID]; c != nil {
				if _, ok := b.versions[slot{"connection-mode", c.ID}]; !ok || c.Mode != r.ConnectionMode {
					return errors.New("broker: inconsistent persisted connection policy")
				}
			}
		}
		if r.Kind == "revoked" {
			if g := b.grants[r.GrantID]; g == nil || !g.Revoked {
				return invalid
			}
		}
		if r.Kind != "dispatch.intent" {
			continue
		}
		c, ok := claims[r.ActionID]
		g, a := b.grants[r.GrantID], b.actions[r.ActionID]
		if !ok || g == nil || a == nil || c.GrantID != g.ID || c.Use != r.GrantUse ||
			c.EffectiveDigest != r.EffectiveDigest || c.EffectiveDigest != a.Effective.Digest ||
			a.Decision == nil || a.Decision.GrantID != g.ID {
			return invalid
		}
		switch a.State {
		case StateExecuting, StateSucceeded, StateFailed, StateUnknown:
		default:
			return invalid
		}
		expected, seen := remaining[g.ID]
		if !seen {
			expected = g.Uses
		}
		if c.Use != expected {
			return invalid
		}
		remaining[g.ID] = expected - 1
		delete(claims, r.ActionID)
	}
	if len(claims) != 0 {
		return invalid
	}
	return nil
}

// claimLocked is the dispatch linearization point. The insert-only claim and
// the compare-and-set on both mutable records prevent replay and lost debits.
func (b *Broker) claimLocked(a *Action, g *Grant, checks []Check) (func(), error) {
	next, debit := *a, *g
	next.UpdatedAt, next.Checks = b.now().UTC(), checks
	debit.Uses++
	r := b.evidence("dispatch.intent", "broker", &next, nil)
	r.GrantUse = debit.Uses
	claim := write{slot{"dispatch-claim", a.ID}, dispatchClaim{a.ID, g.ID, next.Effective.Digest, debit.Uses, next.UpdatedAt}}
	writes := []write{actionWrite(&next), grantWrite(&debit), claim, {slot{"connection-mode", next.Effective.ConnectionID}, nil}}
	for _, ref := range next.Effective.Data {
		if ref.Known {
			writes = append(writes, write{slot{"connection-mode", ref.ConnectionID}, nil})
		}
	}
	notify, err := b.commitLocked(r, writes...)
	if err != nil {
		if errors.Is(err, audit.ErrUncertain) {
			b.unknown(a)
		} else {
			a.State = StateBlocked
			a.Reasons = append(a.Reasons, "Dispatch evidence unavailable. Not sent; reopen storage.")
		}
		return nil, err
	}
	a.Checks, a.UpdatedAt, g.Uses = checks, next.UpdatedAt, debit.Uses
	return notify, nil
}
