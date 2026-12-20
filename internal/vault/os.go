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
	keyring keyringAPI
	copilot copilotCustody
}

type keyringAPI interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

type systemKeyring struct{}

func (systemKeyring) Get(service, account string) (string, error) {
	return keyring.Get(service, account)
}
func (systemKeyring) Set(service, account, value string) error {
	return keyring.Set(service, account, value)
}
func (systemKeyring) Delete(service, account string) error {
	return keyring.Delete(service, account)
}

// CopilotScoped is held for an entire credential lifecycle operation. On
// Linux this includes an OS-enforced, cross-process profile lock.
type CopilotScoped interface {
	Scoped
	RecoverScoped(context.Context, Ref, []byte) error
}

type copilotCustody interface {
	installation() string
	profile() string
	initialize(context.Context) error
	begin(context.Context, string) (CopilotScoped, func(), error)
}

// NewOS returns the OS-backed vault for this platform.
func NewOS() *OS {
	b := map[string]string{"darwin": "os-keychain:macos-keychain", "windows": "os-keychain:windows-credential-manager", "linux": "os-keychain:secret-service"}[runtime.GOOS]
	if b == "" {
		b = "os-keychain:unsupported-" + runtime.GOOS
	}
	return &OS{Timeout: 5 * time.Second, backend: b, keyring: systemKeyring{}}
}

func (o *OS) call(ctx context.Context, fn func() error) error {
	if o == nil || ctx == nil || fn == nil {
		return ErrLocked
	}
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
		_, err := o.keyringBackend().Get(ServiceName, "probe/nonexistent")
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
	if strings.HasPrefix(account, "copilot/") {
		return nil, ErrBadReference
	}
	var out string
	err := o.call(ctx, func() error {
		v, err := o.keyringBackend().Get(ServiceName, account)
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
	if strings.HasPrefix(account, "copilot/") {
		return ErrBadReference
	}
	enc := base64.StdEncoding.EncodeToString(secret)
	return o.call(ctx, func() error { return o.keyringBackend().Set(ServiceName, account, enc) })
}

// Delete implements Vault, with the same ambiguous timeout semantics as Set.
func (o *OS) Delete(ctx context.Context, account string) error {
	if strings.HasPrefix(account, "copilot/") {
		return ErrBadReference
	}
	return o.call(ctx, func() error { return o.keyringBackend().Delete(ServiceName, account) })
}

func (o *OS) keyringBackend() keyringAPI {
	if o.keyring == nil {
		return systemKeyring{}
	}
	return o.keyring
}

// CredentialLifecycleProfile is non-empty only for an explicitly configured
// Linux Copilot vault. NewOS remains the generic OS credential store.
func (o *OS) CredentialLifecycleProfile() string {
	if o == nil || o.copilot == nil {
		return ""
	}
	return o.copilot.profile()
}

// CredentialLifecycleInstallation is the immutable installation identity
// configured for Linux Copilot custody.
func (o *OS) CredentialLifecycleInstallation() string {
	if o == nil || o.copilot == nil {
		return ""
	}
	return o.copilot.installation()
}

// InitializeCredentialLifecycle creates the private journal and its keychain
// rollback anchors. It must be an explicit operator provisioning step.
func (o *OS) InitializeCredentialLifecycle(ctx context.Context) error {
	if o == nil || o.copilot == nil {
		return ErrUnavailable
	}
	return o.copilot.initialize(ctx)
}

// BeginCredentialLifecycle acquires the profile-wide lock. The returned
// scoped store must be used only until release is called.
func (o *OS) BeginCredentialLifecycle(ctx context.Context, profile string) (CopilotScoped, func(), error) {
	if o == nil || o.copilot == nil {
		return nil, nil, ErrUnavailable
	}
	return o.copilot.begin(ctx, profile)
}

// Scoped methods are provided for direct trusted use. Lifecycle managers
// should hold BeginCredentialLifecycle across provider calls instead.
func (o *OS) GetScoped(ctx context.Context, ref Ref) ([]byte, error) {
	tx, release, err := o.BeginCredentialLifecycle(ctx, o.CredentialLifecycleProfile())
	if err != nil {
		return nil, err
	}
	defer release()
	return tx.GetScoped(ctx, ref)
}

func (o *OS) SetScoped(ctx context.Context, ref Ref, secret []byte) error {
	tx, release, err := o.BeginCredentialLifecycle(ctx, o.CredentialLifecycleProfile())
	if err != nil {
		return err
	}
	defer release()
	return tx.SetScoped(ctx, ref, secret)
}

func (o *OS) DeleteScoped(ctx context.Context, ref Ref) error {
	tx, release, err := o.BeginCredentialLifecycle(ctx, o.CredentialLifecycleProfile())
	if err != nil {
		return err
	}
	defer release()
	return tx.DeleteScoped(ctx, ref)
}

func sanitizeErr(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
