package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"runtime"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
)

// ServiceName is the OS keychain service label.
const ServiceName = "ctrlaltdek"

// OS uses the platform credential store: macOS Keychain (via `security -i`,
// secrets passed on stdin), Windows Credential Manager, or a Secret Service
// provider over D-Bus on Linux. Callers stop waiting on timeout because Secret
// Service unlock prompts can block indefinitely; the call itself may continue.
type OS struct {
	Timeout time.Duration
	backend string
}

// NewOS returns the OS-backed vault for this platform.
func NewOS() *OS {
	b := map[string]string{"darwin": "os-keychain:macos-keychain", "windows": "os-keychain:windows-credential-manager", "linux": "os-keychain:secret-service"}[runtime.GOOS]
	if b == "" {
		b = "os-keychain:unsupported-" + runtime.GOOS
	}
	return &OS{Timeout: 5 * time.Second, backend: b}
}

func (o *OS) call(ctx context.Context, fn func() error) error {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		return ErrLocked
	}
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return classify(err)
	case <-ctx.Done():
		// The underlying call may still complete, including a mutation.
		return ErrLocked
	}
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, keyring.ErrUnsupportedPlatform) {
		return ErrUnavailable
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "locked") || strings.Contains(msg, "dismissed") || strings.Contains(msg, "prompt") {
		return ErrLocked
	}
	return errors.Join(ErrUnavailable, err)
}

// Status probes the store with a read of a non-existent probe account.
func (o *OS) Status(ctx context.Context) Status {
	st := Status{Backend: o.backend, CheckedAt: time.Now().UTC()}
	err := o.call(ctx, func() error {
		_, err := keyring.Get(ServiceName, "probe/nonexistent")
		return err
	})
	switch {
	case err == nil, errors.Is(err, ErrNotFound):
		st.State = StateAvailable
	case errors.Is(err, ErrLocked):
		st.State = StateLocked
		st.Detail = "Credential store is locked or waiting for an unlock prompt."
	default:
		st.State = StateMissing
		st.Detail = "No usable OS credential store: " + sanitizeErr(err)
	}
	return st
}

// Get implements Vault.
func (o *OS) Get(ctx context.Context, account string) ([]byte, error) {
	var out string
	err := o.call(ctx, func() error {
		v, err := keyring.Get(ServiceName, account)
		out = v
		return err
	})
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(out)
	if err != nil {
		return nil, errors.New("vault: stored secret is not in the expected format")
	}
	return b, nil
}

// Set implements Vault. An error does not prove that the mutation did not
// happen: the underlying keyring call can complete after the timeout.
func (o *OS) Set(ctx context.Context, account string, secret []byte) error {
	enc := base64.StdEncoding.EncodeToString(secret)
	return o.call(ctx, func() error { return keyring.Set(ServiceName, account, enc) })
}

// Delete implements Vault, with the same ambiguous timeout semantics as Set.
func (o *OS) Delete(ctx context.Context, account string) error {
	return o.call(ctx, func() error { return keyring.Delete(ServiceName, account) })
}

func sanitizeErr(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
