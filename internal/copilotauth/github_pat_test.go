package copilotauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

type fixtureFineGrainedProvider struct{ *GitHubFineGrainedProvider }

func (*fixtureFineGrainedProvider) fixtureOnly() {}

func TestFineGrainedCredentialLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	route := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != identityURL || r.Method != http.MethodGet ||
			r.Header.Get("Authorization") != "Bearer github_pat_synthetic" {
			t.Fatal("unexpected identity request")
		}
		return &http.Response{StatusCode: http.StatusOK,
			Header: http.Header{"Content-Type": []string{"application/json"}},
			Body:   io.NopCloser(strings.NewReader(`{"id":123}`))}, nil
	})
	p, err := NewGitHubFineGrainedProvider("123", route, true, func(context.Context) (Secret, time.Time, error) {
		return Secret("github_pat_synthetic"), now.Add(8 * time.Hour), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return now }
	m, err := New(vault.NewFixture(), &fixtureFineGrainedProvider{p}, Binding{
		Profile: "profile-1", ClientID: FineGrainedClientID, Subject: "123",
	})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	if err := m.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	generation, _, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.WithBoundAccess(context.Background(), generation, func(s Secret, _ time.Time) error {
		if string(s) != "github_pat_synthetic" {
			t.Fatal("unexpected token")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(7 * time.Hour)
	if _, _, err := m.Prepare(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("near-expiry credential accepted: %v", err)
	}
	if err := m.Revoke(context.Background()); !errors.Is(err, ErrProvider) {
		t.Fatalf("unverified remote revocation: %v", err)
	}
	if err := m.AcknowledgeExternalRevocation(context.Background()); err != nil {
		t.Fatal(err)
	}
	state(t, m, "revoked")
}

func TestFineGrainedRejectsUnverifiedOrWrongIdentity(t *testing.T) {
	now := time.Now()
	route := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK,
			Header: http.Header{"Content-Type": []string{"application/json"}},
			Body:   io.NopCloser(strings.NewReader(`{"id":456}`))}, nil
	})
	read := func(context.Context) (Secret, time.Time, error) {
		return Secret("github_pat_synthetic"), now.Add(8 * time.Hour), nil
	}
	if _, err := NewGitHubFineGrainedProvider("123", route, false, read); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing permission acknowledgment: %v", err)
	}
	p, err := NewGitHubFineGrainedProvider("123", route, true, read)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Acquire(context.Background()); !errors.Is(err, ErrProvider) {
		t.Fatalf("wrong GitHub identity: %v", err)
	}
}

func TestFineGrainedRejectsInvalidTokenBeforeIdentityRequest(t *testing.T) {
	now := time.Now()
	token := Secret("ghp_synthetic")
	route := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid token reached identity route")
		return nil, nil
	})
	p, err := NewGitHubFineGrainedProvider("123", route, true, func(context.Context) (Secret, time.Time, error) {
		return token, now.Add(8 * time.Hour), nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := p.Acquire(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid token accepted: %v", err)
	}
	for _, b := range token {
		if b != 0 {
			t.Fatal("rejected token was not cleared")
		}
	}
}

func TestFineGrainedRejectsLocalVaultCustody(t *testing.T) {
	id := profile.Identity{Installation: "install-test-1234", Profile: "profile-test-1234",
		Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	local, err := vault.NewLocal(t.TempDir(), id)
	if err != nil {
		t.Fatal(err)
	}
	route := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil })
	p, err := NewGitHubFineGrainedProvider("123", route, true, func(context.Context) (Secret, time.Time, error) {
		return nil, time.Time{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(local, p, Binding{Profile: string(id.Profile), ClientID: FineGrainedClientID, Subject: "123"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("local credential custody accepted: %v", err)
	}
}
