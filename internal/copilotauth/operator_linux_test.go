//go:build linux

package copilotauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestOperatorCredentialsRejectsUnconfirmedInput(t *testing.T) {
	token := []byte("github_pat_synthetic")
	if err := (*OperatorCredentials)(nil).Provision(t.Context(), token, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unconfirmed token accepted: %v", err)
	}
	for _, b := range token {
		if b != 0 {
			t.Fatal("rejected token was not cleared")
		}
	}
}

func TestOperatorCredentialsReportsRedactedFailureStages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		route func(context.Context) (http.RoundTripper, error)
		stage ProvisionStage
	}{
		{"route", func(context.Context) (http.RoundTripper, error) {
			return nil, errors.New("github_pat_sensitive")
		}, ProvisionRoute},
		{"identity", func(context.Context) (http.RoundTripper, error) {
			return roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("github_pat_sensitive")
			}), nil
		}, ProvisionIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operator := &OperatorCredentials{route: tc.route}
			token := []byte("github_pat_synthetic")
			err := operator.Provision(t.Context(), token, true)
			var failure *ProvisionError
			if !errors.As(err, &failure) || failure.Stage != tc.stage || strings.Contains(err.Error(), "github_pat_") {
				t.Fatalf("unsafe or missing failure stage: %v", err)
			}
			for _, b := range token {
				if b != 0 {
					t.Fatal("token was not cleared")
				}
			}
		})
	}
}

func TestGitHubTokenExpiryRequiresOneValidHeader(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		valid  bool
	}{
		{"GitHub UTC", []string{"2099-01-02 03:04:05 UTC"}, true},
		{"RFC3339", []string{"2099-01-02T03:04:05Z"}, true},
		{"missing", nil, false},
		{"malformed", []string{"tomorrow"}, false},
		{"ambiguous zone", []string{"2099-01-02 03:04:05 XYZ"}, false},
		{"duplicate", []string{"2099-01-02T03:04:05Z", "2099-01-02T03:04:05Z"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := githubTokenExpiry(http.Header{"Github-Authentication-Token-Expiration": tc.values})
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected expiry result: %v", err)
			}
		})
	}
}

// Run only with an isolated, disposable Secret Service session.
func TestOperatorCredentialsSecretService(t *testing.T) {
	if os.Getenv("CAD_TEST_COPILOT_OPERATOR") != "1" {
		t.Skip("requires an isolated Secret Service session")
	}
	id := profile.Identity{Installation: "operator-test-installation", Profile: "operator-test-profile",
		Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	s, err := store.Open(t.Context(), store.Config{Mode: store.Disk, Dir: t.TempDir(), Vault: vault.NewFixture(), Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	log, err := audit.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := NewOperatorCredentials(id, s, log)
	if err != nil {
		t.Fatal(err)
	}
	identity := "123"
	changeIdentity := true
	calls := 0
	expiry := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	includeExpiry := false
	operator.route = func(context.Context) (http.RoundTripper, error) {
		return roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			id := identity
			if changeIdentity && calls == 2 {
				id = "456"
			}
			headers := http.Header{"Content-Type": {"application/json"}}
			if includeExpiry {
				headers.Set("Github-Authentication-Token-Expiration", expiry.Format("2006-01-02 15:04:05 MST"))
			}
			return &http.Response{StatusCode: http.StatusOK, Header: headers,
				Body: io.NopCloser(strings.NewReader(`{"id":` + id + `}`))}, nil
		}), nil
	}
	token := func() []byte { return []byte("github_pat_synthetic") }
	if err := operator.Provision(t.Context(), token(), true); !errors.Is(err, ErrTokenExpiry) || operator.selection.Subject() != "" {
		t.Fatal("missing expiry should fail before account selection")
	}
	includeExpiry = true
	calls = 0
	if err := operator.Provision(t.Context(), token(), true); err == nil {
		t.Fatal("wrong GitHub identity accepted")
	}
	if _, _, err := operator.ReadyManager(t.Context()); err == nil {
		t.Fatal("uncertain credential became available")
	}
	if err := operator.AcknowledgeRevocation(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	changeIdentity = false
	if err := operator.Provision(t.Context(), token(), true); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewOperatorCredentials(id, s, log)
	if err != nil {
		t.Fatal(err)
	}
	manager, generation, err := reopened.ReadyManager(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	selectedManager, selectedGeneration, subject, approvedAt, err := reopened.ReadySelection(t.Context())
	if err != nil || selectedManager == nil || selectedGeneration != generation || subject != "123" || approvedAt.IsZero() {
		t.Fatal("ready trial selection does not match the stored credential")
	}
	if err := manager.WithBoundAccess(t.Context(), generation, func(secret Secret, _ time.Time) error {
		if string(secret) != "github_pat_synthetic" {
			t.Fatal("incorrect credential")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := reopened.AcknowledgeRevocation(t.Context(), false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unconfirmed revocation accepted: %v", err)
	}
	if err := reopened.AcknowledgeRevocation(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reopened.ReadyManager(t.Context()); err == nil {
		t.Fatal("revoked credential remained available")
	}
}
