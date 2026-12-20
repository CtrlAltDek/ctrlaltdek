package copilotauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

var ctx = context.Background()

type fakeProvider struct {
	now                   *time.Time
	acquired, refreshed   int
	revoked               int
	acquireErr, revokeErr bool
	refreshHook           func()
	modify                func(*Tokens)
}

func (*fakeProvider) fixtureOnly() {}
func (p *fakeProvider) tokens(a, r string) Tokens {
	t := Tokens{Access: Secret(a), Refresh: Secret(r), Subject: "user-1", Scopes: []string{},
		Expires: p.now.Add(8 * time.Hour), RefreshExpires: p.now.Add(180 * 24 * time.Hour)}
	if p.modify != nil {
		p.modify(&t)
	}
	return t
}
func (p *fakeProvider) Acquire(context.Context) (Tokens, error) {
	p.acquired++
	if p.acquireErr {
		return Tokens{}, errors.New("SYNTHETIC-SECRET")
	}
	return p.tokens("access-one", "refresh-one"), nil
}
func (p *fakeProvider) Refresh(_ context.Context, refresh Secret) (Tokens, error) {
	p.refreshed++
	if string(refresh) != "refresh-one" {
		return Tokens{}, errors.New("unexpected synthetic refresh")
	}
	if p.refreshHook != nil {
		p.refreshHook()
	}
	return p.tokens("access-two", "refresh-two"), nil
}
func (p *fakeProvider) Revoke(_ context.Context, access Secret) error {
	p.revoked++
	if p.revokeErr {
		return errors.New("SYNTHETIC-SECRET")
	}
	return nil
}

func setup(t *testing.T) (*Manager, *fakeProvider, *vault.Fixture, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	v := vault.NewFixture()
	p := &fakeProvider{now: &now}
	m, err := New(v, p, Binding{Profile: "profile-1", ClientID: "app-1", Subject: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	return m, p, v, &now
}

func access(t *testing.T, m *Manager, want string) {
	t.Helper()
	if err := m.WithAccess(ctx, func(s Secret, _ time.Time) error {
		if string(s) != want {
			t.Errorf("unexpected access token")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func state(t *testing.T, m *Manager, want string) {
	t.Helper()
	got, err := m.State(ctx)
	if err != nil || got != want {
		t.Fatalf("state=%q, err=%v; want %q", got, err, want)
	}
}

func TestLifecycleAndProviderSeparation(t *testing.T) {
	m, p, v, now := setup(t)
	state(t, m, "missing")
	if err := m.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	access(t, m, "access-one")
	other, err := New(v, p, Binding{Profile: "profile-1", ClientID: "other-app", Subject: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	state(t, other, "missing")
	// A foreign purpose or connector account is untouched.
	if err := v.Set(ctx, "other-provider", []byte("unrelated")); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(7 * time.Hour)
	access(t, m, "access-two")
	if p.refreshed != 1 {
		t.Fatalf("refresh count=%d", p.refreshed)
	}
	p.revokeErr = true
	if !errors.Is(m.Revoke(ctx), ErrProvider) {
		t.Fatal("expected remote revoke failure")
	}
	state(t, m, "revoking")
	if !errors.Is(m.WithAccess(ctx, func(Secret, time.Time) error { t.Error("dispatched"); return nil }), ErrUnavailable) {
		t.Fatal("revoking token was usable")
	}
	p.revokeErr = false
	if err := m.Revoke(ctx); err != nil {
		t.Fatal(err)
	}
	state(t, m, "revoked")
	raw, err := v.Get(ctx, m.account)
	if err != nil || strings.Contains(string(raw), "YWNjZXNz") || strings.Contains(string(raw), "cmVmcmVzaA") {
		t.Fatal("revoked record retained synthetic credential")
	}
	if b, err := v.Get(ctx, "other-provider"); err != nil || string(b) != "unrelated" {
		t.Fatal("other provider changed")
	}
	if err := m.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyBindingAccountRemainsReadable(t *testing.T) {
	m, _, v, now := setup(t)
	oldBinding := struct {
		Profile, ClientID, Subject string
	}{m.binding.Profile, m.binding.ClientID, m.binding.Subject}
	rawBinding, err := json.Marshal(oldBinding)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawBinding)
	oldAccount := "copilot-oauth/" + hex.EncodeToString(sum[:])
	oldRecord, err := json.Marshal(struct {
		Version        int       `json:"version"`
		Binding        any       `json:"binding"`
		Kind           string    `json:"kind"`
		State          string    `json:"state"`
		Generation     string    `json:"generation"`
		Access         []byte    `json:"access"`
		Refresh        []byte    `json:"refresh"`
		Expires        time.Time `json:"expires"`
		RefreshExpires time.Time `json:"refreshExpires"`
	}{2, oldBinding, "", "active", "0123456789abcdef0123456789abcdef",
		[]byte("synthetic-existing"), []byte("synthetic-refresh"),
		now.Add(8 * time.Hour), now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set(ctx, oldAccount, oldRecord); err != nil {
		t.Fatal(err)
	}
	access(t, m, "synthetic-existing")
}

func TestLegacyLocalBindingReferenceRemainsReadable(t *testing.T) {
	id := profile.Identity{Installation: "install-test-1234", Profile: "profile-test-1234",
		Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	local, err := vault.NewLocal(t.TempDir(), id)
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("synthetic-vault-passphrase")
	if err := local.Initialize(ctx, pass); err != nil {
		t.Fatal(err)
	}
	if err := local.Unlock(ctx, pass); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Lock() })
	now := time.Now().UTC()
	p := &fakeProvider{now: &now}
	binding := Binding{Profile: string(id.Profile), ClientID: "app-1", Subject: "user-1"}
	oldBinding := struct {
		Profile, ClientID, Subject string
	}{binding.Profile, binding.ClientID, binding.Subject}
	raw, err := json.Marshal(oldBinding)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	ref := vault.Ref{Purpose: vault.PurposeConnector, Identity: "github-copilot", ID: hex.EncodeToString(sum[:])}
	stored, err := json.Marshal(record{Version: 2, Binding: binding, State: "active",
		Generation: "0123456789abcdef0123456789abcdef", Access: []byte("synthetic-existing"),
		Refresh: []byte("synthetic-refresh"), Expires: now.Add(8 * time.Hour), RefreshExpires: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := local.SetScoped(ctx, ref, stored); err != nil {
		t.Fatal(err)
	}
	m, err := New(local, p, binding)
	if err != nil {
		t.Fatal(err)
	}
	access(t, m, "synthetic-existing")
}

func TestExpiredRefreshAndCancellationFailClosed(t *testing.T) {
	m, p, _, now := setup(t)
	if err := m.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(181 * 24 * time.Hour)
	if !errors.Is(m.WithAccess(ctx, func(Secret, time.Time) error { t.Error("dispatched"); return nil }), ErrUnavailable) || p.refreshed != 0 {
		t.Fatal("expired refresh token was used")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(m.Revoke(cancelled), ErrUnavailable) || p.revoked != 0 {
		t.Fatal("cancelled revocation invoked provider")
	}
}

func TestUnsupportedVaultAndUntrustedFixtureProvider(t *testing.T) {
	_, p, v, _ := setup(t)
	b := Binding{Installation: "installation-test-1234", Profile: "profile", ClientID: "app", Subject: "user-1"}
	if _, err := New(vault.NewOS(), p, b); !errors.Is(err, ErrInvalid) {
		t.Fatal("unsafe OS timeout semantics must be rejected")
	}
	native, err := vault.NewLinuxCopilotOS(t.TempDir(), "installation-test-1234", b.Profile)
	if runtime.GOOS == "linux" {
		if err != nil {
			t.Fatal(err)
		}
		if _, err := New(native, p, b); err != nil {
			t.Fatalf("explicit Linux lifecycle vault was rejected: %v", err)
		}
		if _, err := New(native, p, Binding{Installation: b.Installation, Profile: "other-profile", ClientID: b.ClientID, Subject: b.Subject}); !errors.Is(err, ErrInvalid) {
			t.Fatal("Linux lifecycle vault accepted a different profile")
		}
		if _, err := New(native, p, Binding{Installation: "other-installation", Profile: b.Profile, ClientID: b.ClientID, Subject: b.Subject}); !errors.Is(err, ErrInvalid) {
			t.Fatal("Linux lifecycle vault accepted a different installation")
		}
	} else if !errors.Is(err, vault.ErrUnavailable) {
		t.Fatal("Linux lifecycle vault must be unavailable on other platforms")
	}
	if _, err := New(vault.NewEphemeral(), p, b); !errors.Is(err, ErrInvalid) {
		t.Fatal("ephemeral vault must be rejected")
	}
	if _, err := New(v, &nonFixtureProvider{}, b); !errors.Is(err, ErrInvalid) {
		t.Fatal("fixture accepted non-synthetic provider")
	}
}

type nonFixtureProvider struct{}

func (*nonFixtureProvider) Acquire(context.Context) (Tokens, error) { panic("not called") }
func (*nonFixtureProvider) Refresh(context.Context, Secret) (Tokens, error) {
	panic("not called")
}
func (*nonFixtureProvider) Revoke(context.Context, Secret) error { panic("not called") }

func TestRefreshCommitFailureIsUncertainAcrossRestart(t *testing.T) {
	m, p, v, now := setup(t)
	if err := m.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(7 * time.Hour)
	p.refreshHook = func() { _ = v.SetState(vault.StateLocked) }
	if !errors.Is(m.WithAccess(ctx, func(Secret, time.Time) error { t.Error("dispatched"); return nil }), ErrUnavailable) {
		t.Fatal("expected locked vault")
	}
	_ = v.SetState(vault.StateAvailable)
	restarted, err := New(v, p, m.binding)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = m.now
	state(t, restarted, "uncertain")
	if !errors.Is(restarted.Acquire(ctx), ErrState) || !errors.Is(restarted.Revoke(ctx), ErrState) {
		t.Fatal("uncertain credential must remain blocked")
	}
	if err := restarted.AcknowledgeExternalRevocation(ctx); err != nil {
		t.Fatal(err)
	}
	state(t, restarted, "revoked")
}

func TestInvalidResponsesAndVaultFailure(t *testing.T) {
	for name, modify := range map[string]func(*Tokens){
		"wrong subject":         func(t *Tokens) { t.Subject = "other" },
		"unknown scopes":        func(t *Tokens) { t.Scopes = nil },
		"broad scope":           func(t *Tokens) { t.Scopes = []string{"repo"} },
		"no refresh":            func(t *Tokens) { t.Refresh = nil },
		"insufficient lifetime": func(t *Tokens) { t.Expires = t.Expires.Add(-7 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			m, p, _, _ := setup(t)
			p.modify = modify
			if !errors.Is(m.Acquire(ctx), ErrInvalid) {
				t.Fatal("expected invalid response")
			}
			state(t, m, "uncertain")
		})
	}
	m, p, v, _ := setup(t)
	_ = v.SetState(vault.StateLocked)
	if !errors.Is(m.Acquire(ctx), ErrUnavailable) || p.acquired != 0 {
		t.Fatal("locked vault did not fail before provider call")
	}
	_ = v.SetState(vault.StateAvailable)
	p.acquireErr = true
	err := m.Acquire(ctx)
	if !errors.Is(err, ErrProvider) || strings.Contains(err.Error(), "SYNTHETIC-SECRET") {
		t.Fatal("provider error was not redacted")
	}
	state(t, m, "uncertain")
}

func TestRedaction(t *testing.T) {
	s := Secret("SYNTHETIC-SECRET")
	response := Tokens{Access: s, Refresh: s}
	for _, v := range []any{s, response} {
		encoded, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []string{fmt.Sprintf("%s", v), fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), string(encoded)} {
			if strings.Contains(got, "SYNTHETIC-SECRET") {
				t.Fatal("secret leaked through formatting")
			}
		}
	}
}

func TestConcurrentRefreshIsSerialized(t *testing.T) {
	m, p, v, now := setup(t)
	if err := m.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	other, err := New(v, p, m.binding)
	if err != nil {
		t.Fatal(err)
	}
	other.now = m.now
	*now = now.Add(7 * time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		manager := m
		if i%2 == 0 {
			manager = other
		}
		go func(manager *Manager) {
			defer wg.Done()
			if err := manager.WithAccess(ctx, func(s Secret, _ time.Time) error {
				if string(s) != "access-two" {
					return errors.New("wrong token")
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
		}(manager)
	}
	wg.Wait()
	if p.refreshed != 1 {
		t.Fatalf("refresh count=%d", p.refreshed)
	}
}

func TestBoundGenerationPersistsAndChangesOnRefresh(t *testing.T) {
	dir := t.TempDir()
	id := profile.Identity{Installation: "install-test-1234", Profile: "profile-test-1234",
		Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	pass := []byte("synthetic-vault-passphrase")
	local, err := vault.NewLocal(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Initialize(ctx, pass); err != nil {
		t.Fatal(err)
	}
	if err := local.Unlock(ctx, pass); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Lock() })
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	provider := &fakeProvider{now: &now}
	binding := Binding{Profile: string(id.Profile), ClientID: "app-1", Subject: "user-1"}
	m, err := New(local, provider, binding)
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	if err := m.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	first, _, err := m.Prepare(ctx)
	if err != nil || !validGeneration(first) {
		t.Fatal("missing durable generation")
	}
	if err := local.Lock(); err != nil {
		t.Fatal(err)
	}
	reopened, err := vault.NewLocal(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Unlock(ctx, pass); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Lock() })
	m, err = New(reopened, provider, binding)
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	afterRestart, _, err := m.Prepare(ctx)
	if err != nil || afterRestart != first {
		t.Fatal("generation did not survive vault restart")
	}
	now = now.Add(7 * time.Hour)
	if err := m.WithBoundAccess(ctx, first, func(Secret, time.Time) error {
		t.Error("near-expiry credential delivered")
		return nil
	}); !errors.Is(err, ErrUnavailable) || provider.refreshed != 0 {
		t.Fatal("bound access refreshed or released an expiring credential")
	}
	second, _, err := m.Prepare(ctx)
	if err != nil || second == first || !validGeneration(second) || provider.refreshed != 1 {
		t.Fatal("refresh did not commit a new generation")
	}
	if err := m.WithBoundAccess(ctx, first, func(Secret, time.Time) error {
		t.Error("stale generation delivered")
		return nil
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("stale generation accepted")
	}
	if err := m.WithBoundAccess(ctx, second, func(secret Secret, _ time.Time) error {
		if string(secret) != "access-two" {
			t.Error("wrong credential generation delivered")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.WithBoundAccess(ctx, second, func(Secret, time.Time) error {
		t.Error("revoked credential delivered")
		return nil
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("revoked generation accepted")
	}
}

func TestLocalCredentialProfileMismatchAndLegacyGenerationFailClosed(t *testing.T) {
	id := profile.Identity{Installation: "install-test-1234", Profile: "profile-test-1234",
		Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	local, err := vault.NewLocal(t.TempDir(), id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	provider := &fakeProvider{now: &now}
	if _, err := New(local, provider, Binding{Profile: "other-profile", ClientID: "app-1", Subject: "user-1"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("credential manager accepted a different vault profile")
	}
	m, _, fixture, _ := setup(t)
	raw, err := json.Marshal(record{Version: 1, Binding: m.binding, State: "active", Access: []byte("synthetic-access")})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.Set(ctx, m.account, raw); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Prepare(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unbound legacy credential was accepted")
	}
}
