package broker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func useSQLite(t *testing.T, e *env, cfg store.Config) *store.Store {
	t.Helper()
	cfg.Profile = profile.Identity{Installation: "test-installation", Profile: profile.ProfileID(e.cfg.Identity.Installation),
		Mode: profile.Fixture, Operator: profile.LocalOperator, Persistent: cfg.Mode == store.Disk}
	s, err := store.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Persist = s
	e.reload(t)
	return s
}

func TestDispatchInterruptedAfterSend(t *testing.T) {
	e := setup(t)
	cfg := store.Config{Mode: store.Disk, Dir: filepath.Join(t.TempDir(), "rt"), Vault: vault.NewFixture()}
	s := useSQLite(t, e, cfg)
	a := e.publish(t, "fx-releases", "unique-private-payload")
	e.w.SetOnEffect(func() {
		// The simulated provider has observed the request but has not returned.
		log, err := audit.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		r := log.List(1)[0]
		if r.Kind != "dispatch.intent" || r.Outcome != "" || r.ActionID != a.ID || r.GrantUse != 1 ||
			r.EffectiveDigest != a.Effective.Digest || r.PayloadDigest != a.Effective.PayloadDigest() {
			t.Fatalf("missing pre-send evidence: %+v", r)
		}
		b, err := brokerState(s)
		if err != nil || b.State != broker.StateExecuting || b.Attempts != 1 || b.Outcome != nil ||
			b.Decision.GrantID != r.GrantID || len(b.Checks) == 0 {
			t.Fatalf("incomplete durable dispatch: %+v %v", b, err)
		}
		raw, err := s.LoadPolicy("grant")
		var g broker.Grant
		if err != nil || len(raw) != 1 || json.Unmarshal(raw[0], &g) != nil || g.ID != r.GrantID || g.Uses != 1 {
			t.Fatal("missing durable debit")
		}
		raw, err = s.LoadPolicy("dispatch-claim")
		history, _ := json.Marshal(log.List(10))
		if err != nil || len(raw) != 1 || bytes.Contains(history, []byte(a.Effective.Payload)) || bytes.Contains(raw[0], []byte(a.Effective.Payload)) {
			t.Fatal("missing claim or unredacted evidence")
		}
		panic("simulated stop")
	})
	func() {
		defer func() {
			if r := recover(); r != "simulated stop" {
				t.Fatalf("expected simulated interruption, got %v", r)
			}
		}()
		e.decide(t, a, "once", 0, "")
	}()
	e.w.SetOnEffect(nil)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = useSQLite(t, e, cfg)
	defer s.Close()
	if r := e.log.List(1)[0]; r.Kind != "recovered.unknown" || r.Outcome != "unknown" {
		t.Fatalf("unexpected recovery evidence: %+v", r)
	}
	before := len(e.log.List(10))
	e.reload(t)
	if _, err := e.b.Retry(t.Context(), a.ID); !errors.Is(err, broker.ErrNotRetryable) {
		t.Fatalf("retry after interruption: %v", err)
	}
	if got, err := e.b.Action(a.ID); err != nil || got.State != broker.StateUnknown || got.Attempts != 1 ||
		len(e.w.Effects()) != 1 || len(e.log.List(10)) != before || e.b.Grants()[0].Uses != 1 {
		t.Fatalf("recovery replayed dispatch: %+v %v", got, err)
	}
}

func brokerState(s *store.Store) (broker.Action, error) {
	var a broker.Action
	raw, err := s.LoadPolicy("action")
	if err != nil {
		return a, err
	}
	if len(raw) != 1 {
		return a, errors.New("expected one stored action")
	}
	err = json.Unmarshal(raw[0], &a)
	return a, err
}

type interruptedStore struct {
	audit.PolicyStore
	kind        string
	afterCommit bool
}

func (s *interruptedStore) CommitPolicy(r audit.Record, changes []audit.Change) error {
	if r.Kind != s.kind {
		return s.PolicyStore.CommitPolicy(r, changes)
	}
	if !s.afterCommit {
		return errUnavailable
	}
	if err := s.PolicyStore.CommitPolicy(r, changes); err != nil {
		return err
	}
	return audit.ErrUncertain
}

func TestDispatchCommitFailures(t *testing.T) {
	for _, tc := range []struct {
		kind          string
		committed     bool
		want          string
		uses, effects int
	}{
		{"dispatch.intent", false, broker.StateBlocked, 0, 0},
		{"dispatch.intent", true, broker.StateUnknown, 1, 0},
		{"dispatch.outcome", false, broker.StateUnknown, 1, 1},
		{"dispatch.outcome", true, broker.StateSucceeded, 1, 1},
	} {
		t.Run(tc.kind+"/"+tc.want, func(t *testing.T) {
			e := setup(t)
			s := useSQLite(t, e, store.Config{Mode: store.Memory, Vault: vault.NewFixture()})
			defer s.Close()
			e.cfg.Persist = &interruptedStore{s, tc.kind, tc.committed}
			e.reload(t)
			a := e.draft(t, "personal")
			wantErr := errUnavailable
			if tc.committed {
				wantErr = audit.ErrUncertain
			}
			_, err := e.decide(t, a, "once", 0, "")
			if !errors.Is(err, wantErr) || !errors.Is(e.log.Verify(), wantErr) {
				t.Fatalf("error not surfaced: %v", err)
			}
			if got, _ := e.b.Action(a.ID); (tc.committed || tc.effects != 0) && got.State != broker.StateUnknown {
				t.Fatalf("uncertain state: %s", got.State)
			}
			if _, err := e.b.SetConnectionMode("discord-fixture", broker.ModeReadWrite); !errors.Is(err, wantErr) {
				t.Fatalf("failed store remained usable: %v", err)
			}
			e.cfg.Persist = s
			e.reload(t)
			got, err := e.b.Action(a.ID)
			if err != nil || got.State != tc.want || e.b.Grants()[0].Uses != tc.uses || len(e.w.Effects()) != tc.effects {
				t.Fatalf("reopen: %+v %v, effects=%d", got, err, len(e.w.Effects()))
			}
			if tc.want == broker.StateBlocked {
				got, err = e.b.Retry(t.Context(), a.ID)
				if err != nil || got.State != broker.StateSucceeded || len(e.w.Effects()) != 1 {
					t.Fatalf("uncommitted intent did not allow explicit recheck: %v", err)
				}
			} else if _, err := e.b.Retry(t.Context(), a.ID); !errors.Is(err, broker.ErrNotRetryable) {
				t.Fatalf("committed claim released: %v", err)
			}
			if tc.want == broker.StateSucceeded {
				if r := e.log.List(1)[0]; r.Kind != "dispatch.outcome" || r.Outcome != "succeeded" || r.ProviderRequestID == "" {
					t.Fatalf("missing observed outcome: %+v", r)
				}
			}
		})
	}
}

func TestInconsistentDispatchEvidenceRefused(t *testing.T) {
	for _, change := range []string{"orphan", "missing-claim", "restored-debit", "restored-revocation", "missing-mode", "different-store"} {
		t.Run(change, func(t *testing.T) {
			e := setup(t)
			a, err := e.decide(t, e.publish(t, "fx-releases", "first"), "scoped", 3, "1h")
			if err != nil {
				t.Fatal(err)
			}
			g := e.b.Grants()[0]
			switch change {
			case "orphan":
				delete(e.pol.recs["action"], a.ID)
			case "missing-claim":
				delete(e.pol.recs["dispatch-claim"], a.ID)
			case "restored-debit":
				g.Uses = 0
				e.pol.PutPolicy("grant", g.ID, g)
			case "restored-revocation":
				if _, err := e.b.Revoke(g.ID); err != nil {
					t.Fatal(err)
				}
				e.pol.PutPolicy("grant", g.ID, g)
			case "missing-mode":
				if _, err := e.b.SetConnectionMode("discord-fixture", broker.ModeDisabled); err != nil {
					t.Fatal(err)
				}
				delete(e.pol.recs["connection-mode"], "discord-fixture")
			case "different-store":
				e.cfg.Persist = &memPolicy{}
			}
			if _, err := broker.New(e.cfg); err == nil || len(e.w.Effects()) != 1 {
				t.Fatal("inconsistent evidence admitted")
			}
		})
	}
}

func TestDispatchRejectsStaleConnectionPolicy(t *testing.T) {
	e := setup(t)
	s := useSQLite(t, e, store.Config{Mode: store.Memory, Vault: vault.NewFixture()})
	defer s.Close()
	a := e.draft(t, "personal")
	admin, err := broker.New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.SetConnectionMode("discord-fixture", broker.ModeDisabled); err != nil {
		t.Fatal(err)
	}
	if _, err := e.decide(t, a, "once", 0, ""); err == nil {
		t.Fatalf("stale mode allowed claim: %s", a.ID)
	}
	e.reload(t)
	if g := e.b.Grants()[0]; g.Uses != 0 || len(e.w.Effects()) != 0 {
		t.Fatal("stale policy did not roll back the debit")
	}
}

type revokingResolver struct {
	broker.Handler
	revoke func()
}

func (h *revokingResolver) Resolve(ctx context.Context, c broker.Connection, intent any) (*broker.Resolution, error) {
	res, err := h.Handler.Resolve(ctx, c, intent)
	if h.revoke != nil {
		h.revoke()
	}
	return res, err
}

func TestRevocationWinsDuringFinalResolution(t *testing.T) {
	e := setup(t)
	h := &revokingResolver{Handler: e.cfg.Handlers[1]}
	e.cfg.Handlers[1] = h
	e.cfg.Vault = gatedVault{e.v, func() {
		h.revoke = func() {
			if _, err := e.b.Revoke(e.b.Grants()[0].ID); err != nil {
				t.Fatal(err)
			}
		}
	}}
	e.reload(t)
	a, err := e.decide(t, e.draft(t, "personal"), "once", 0, "")
	if err != nil || a.State != broker.StateBlocked || len(e.w.Effects()) != 0 {
		t.Fatalf("revoked before claim: %+v %v", a, err)
	}
	e.reload(t)
	if g := e.b.Grants()[0]; !g.Revoked || g.Uses != 0 {
		t.Fatalf("invalid debit or revocation: %+v", g)
	}
}
