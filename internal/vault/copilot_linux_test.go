//go:build linux

package vault

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

type syntheticKeyring struct {
	mu           sync.Mutex
	values       map[string]string
	delayPrefix  string
	delayStarted chan struct{}
	delayRelease chan struct{}
	delayDone    chan struct{}
	delays       int
	deletes      int
}

func newSyntheticKeyring() *syntheticKeyring {
	return &syntheticKeyring{values: make(map[string]string)}
}

func (k *syntheticKeyring) Get(_ string, account string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	value, ok := k.values[account]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return value, nil
}

func (k *syntheticKeyring) Set(_ string, account, value string) error {
	k.mu.Lock()
	delay := k.delayPrefix != "" && strings.Contains(account, k.delayPrefix) && k.delays > 0
	if delay {
		k.delays--
		close(k.delayStarted)
	}
	release := k.delayRelease
	k.mu.Unlock()
	if delay {
		<-release
	}
	k.mu.Lock()
	k.values[account] = value
	k.mu.Unlock()
	if delay {
		close(k.delayDone)
	}
	return nil
}

func (k *syntheticKeyring) Delete(_ string, account string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.deletes++
	if _, ok := k.values[account]; !ok {
		return keyring.ErrNotFound
	}
	delete(k.values, account)
	return nil
}

func testLinuxCopilotOS(t *testing.T, dir string, ring *syntheticKeyring) *OS {
	t.Helper()
	v, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	v.Timeout = 30 * time.Millisecond
	v.keyring = ring
	if err := v.InitializeCredentialLifecycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	return v
}

func copilotTestRef() Ref {
	return Ref{Purpose: PurposeConnector, Identity: "github-copilot",
		ID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
}

func copilotTestJournalPath(dir string) string {
	sum := sha256.Sum256([]byte("installation-test-1234\x00profile-test-1234"))
	tag := hex.EncodeToString(sum[:16])
	return filepath.Join(dir, "copilot-auth-"+tag+".json")
}

func beginTestCopilot(t *testing.T, v *OS) CopilotScoped {
	t.Helper()
	tx, release, err := v.BeginCredentialLifecycle(context.Background(), "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return tx
}

func TestLinuxCopilotJournalRestartAndRollbackFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ref := copilotTestRef()
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, ref, []byte("synthetic-access")); err != nil {
		release()
		t.Fatal(err)
	}
	activeJournal, err := os.ReadFile(copilotTestJournalPath(dir))
	if err != nil {
		release()
		t.Fatal(err)
	}
	got, err := tx.GetScoped(ctx, ref)
	if err != nil || string(got) != "synthetic-access" {
		release()
		t.Fatalf("read active value: %q, %v", got, err)
	}

	// Replacing the journal with a prior, valid snapshot must be detected by
	// the retained Secret Service high-water anchor.
	if err := tx.SetScoped(ctx, ref, []byte("synthetic-newer")); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	if err := os.WriteFile(copilotTestJournalPath(dir), activeJournal, 0o600); err != nil {
		t.Fatal(err)
	}
	_, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if release != nil {
		release()
	}
	if err == nil {
		t.Fatal("rolled-back journal was accepted")
	}
}

func TestLinuxCopilotMissingJournalCannotBeReinitialized(t *testing.T) {
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	if err := os.Remove(copilotTestJournalPath(dir)); err != nil {
		t.Fatal(err)
	}
	if err := v.InitializeCredentialLifecycle(context.Background()); !errors.Is(err, errCopilotJournal) {
		t.Fatalf("missing journal was silently reinitialized: %v", err)
	}
	if _, _, err := v.BeginCredentialLifecycle(context.Background(), "profile-test-1234"); !errors.Is(err, errCopilotJournal) {
		t.Fatalf("missing journal allowed use: %v", err)
	}
}

func TestLinuxCopilotTimedOutWriteStaysBlockedAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ring.delayPrefix = "/entry/"
	ring.delayStarted = make(chan struct{})
	ring.delayRelease = make(chan struct{})
	ring.delayDone = make(chan struct{})
	ring.delays = 1

	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-late-token")); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("timed-out write error = %v", err)
	}
	<-ring.delayStarted
	release()

	// A fresh vault instance models a process restart. The journal's pending
	// state blocks reads and writes even if the late keychain mutation completes.
	restarted, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	restarted.Timeout = 30 * time.Millisecond
	restarted.keyring = ring
	next, nextRelease, err := restarted.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		close(ring.delayRelease)
		t.Fatal(err)
	}
	if _, err := next.GetScoped(ctx, copilotTestRef()); !errors.Is(err, ErrCommitUncertain) {
		nextRelease()
		close(ring.delayRelease)
		t.Fatalf("ambiguous token remained readable: %v", err)
	}
	tombstone := []byte(`{"version":2,"state":"revoked"}`)
	if err := next.RecoverScoped(ctx, copilotTestRef(), tombstone); err != nil {
		nextRelease()
		close(ring.delayRelease)
		t.Fatal(err)
	}
	if err := next.SetScoped(ctx, copilotTestRef(), []byte("synthetic-new-token")); err != nil {
		nextRelease()
		close(ring.delayRelease)
		t.Fatal(err)
	}
	close(ring.delayRelease)
	<-ring.delayDone
	got, err := next.GetScoped(ctx, copilotTestRef())
	if err != nil || string(got) != "synthetic-new-token" {
		nextRelease()
		t.Fatalf("late old write displaced newer token: %q, %v", got, err)
	}
	nextRelease()
	ring.mu.Lock()
	defer ring.mu.Unlock()
	if ring.deletes != 0 {
		t.Fatalf("credential flow issued %d deletes; old unique slots must be retired, not deleted", ring.deletes)
	}
}

func TestLinuxCopilotTimedOutCommitMarkerCannotPublishCredential(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ring.delayPrefix = "/commit/"
	ring.delayStarted = make(chan struct{})
	ring.delayRelease = make(chan struct{})
	ring.delayDone = make(chan struct{})
	ring.delays = 1
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-unconfirmed")); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("timed-out marker error = %v", err)
	}
	<-ring.delayStarted
	release()
	close(ring.delayRelease)
	<-ring.delayDone

	restarted, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	restarted.Timeout = 30 * time.Millisecond
	restarted.keyring = ring
	next, nextRelease, err := restarted.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	defer nextRelease()
	if _, err := next.GetScoped(ctx, copilotTestRef()); !errors.Is(err, ErrCommitUncertain) {
		t.Fatalf("unconfirmed marker made credential readable: %v", err)
	}
}

func TestLinuxCopilotTimedOutAnchorMutationBlocksOldJournal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ring.delayPrefix = "/anchor/"
	ring.delayStarted = make(chan struct{})
	ring.delayRelease = make(chan struct{})
	ring.delayDone = make(chan struct{})
	ring.delays = 1
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-not-published")); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("timed-out anchor error = %v", err)
	}
	<-ring.delayStarted
	release()
	close(ring.delayRelease)
	<-ring.delayDone
	next, nextRelease, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	defer nextRelease()
	if _, err := next.GetScoped(ctx, copilotTestRef()); !errors.Is(err, ErrCommitUncertain) {
		t.Fatalf("credential authority survived delayed anchor ambiguity: %v", err)
	}
}

func TestLinuxCopilotRecoverMissingAnchorBeforeDelayedWriteCompletes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ring.delayPrefix = "/anchor/"
	ring.delayStarted = make(chan struct{})
	ring.delayRelease = make(chan struct{})
	ring.delayDone = make(chan struct{})
	ring.delays = 1
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-stale")); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("anchor timeout: %v", err)
	}
	<-ring.delayStarted
	release()
	defer func() {
		select {
		case <-ring.delayDone:
		default:
			close(ring.delayRelease)
			<-ring.delayDone
		}
	}()

	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.RecoverScoped(ctx, copilotTestRef(), []byte(`{"state":"revoked"}`)); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	close(ring.delayRelease)
	<-ring.delayDone
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatalf("recovered journal is unreadable after restart: %v", err)
	}
	defer release()
	if _, err := tx.GetScoped(ctx, copilotTestRef()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked credential became usable after restart: %v", err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-new")); err != nil {
		t.Fatalf("new authorization after recovery: %v", err)
	}
}

func TestLinuxCopilotDelayedAnchorCannotOverwriteRecoveryAnchor(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ring.delayPrefix = "/anchor/00000000000000000003"
	ring.delayStarted = make(chan struct{})
	ring.delayRelease = make(chan struct{})
	ring.delayDone = make(chan struct{})
	ring.delays = 1
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-stale")); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("anchor timeout: %v", err)
	}
	<-ring.delayStarted
	release()
	defer func() {
		select {
		case <-ring.delayDone:
		default:
			close(ring.delayRelease)
			<-ring.delayDone
		}
	}()
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.RecoverScoped(ctx, copilotTestRef(), []byte(`{"state":"revoked"}`)); err != nil {
		release()
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-new")); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	close(ring.delayRelease)
	<-ring.delayDone
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatalf("late same-sequence anchor damaged recovery: %v", err)
	}
	defer release()
	got, err := tx.GetScoped(ctx, copilotTestRef())
	if err != nil || string(got) != "synthetic-new" {
		t.Fatalf("late anchor changed newer credential: %q, %v", got, err)
	}
}

func TestLinuxCopilotRecoverInvalidCurrentAnchorRetainsJournalKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	ref := copilotTestRef()
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, ref, []byte("synthetic-existing")); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	custody := v.copilot.(*linuxCopilotCustody)
	persist := custody.persistJournal
	custody.persistJournal = func(string, []byte, bool) error {
		return errors.New("synthetic interrupted commit")
	}
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, ref, []byte("synthetic-new")); err == nil {
		release()
		t.Fatal("expected journal failure")
	}
	release()
	custody.persistJournal = persist
	ring.mu.Lock()
	ring.values[custody.anchorAccount(3)] = base64.StdEncoding.EncodeToString([]byte("invalid"))
	ring.mu.Unlock()
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.RecoverScoped(ctx, ref, []byte(`{"state":"revoked"}`)); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatalf("recovered journal is unreadable: %v", err)
	}
	defer release()
	if _, err := tx.GetScoped(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("recovered credential was usable: %v", err)
	}
}

func TestLinuxCopilotMarkerBindsRecoveryToAffectedRef(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	refA := copilotTestRef()
	refB := refA
	refB.ID = strings.Repeat("b", 64)
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []Ref{refA, refB} {
		if err := tx.SetScoped(ctx, ref, []byte("synthetic-old")); err != nil {
			release()
			t.Fatal(err)
		}
	}
	release()
	custody := v.copilot.(*linuxCopilotCustody)
	persist := custody.persistJournal
	custody.persistJournal = func(string, []byte, bool) error {
		return errors.New("synthetic failure before pending journal")
	}
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, refA, []byte("synthetic-new")); err == nil {
		release()
		t.Fatal("expected journal failure")
	}
	release()
	custody.persistJournal = persist
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.RecoverScoped(ctx, refB, []byte(`{"state":"revoked"}`)); err == nil {
		release()
		t.Fatal("unrelated recovery cleared interrupted transition")
	}
	if _, err := tx.GetScoped(ctx, refA); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("interrupted credential was released: %v", err)
	}
	if err := tx.RecoverScoped(ctx, refA, []byte(`{"state":"revoked"}`)); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	tx, release, err = v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatalf("reopen after recovery: %v", err)
	}
	defer release()
	if _, err := tx.GetScoped(ctx, refA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("affected credential resurrected: %v", err)
	}
	if got, err := tx.GetScoped(ctx, refB); err != nil || string(got) != "synthetic-old" {
		t.Fatalf("unaffected credential changed: %q, %v", got, err)
	}
}

func TestLinuxCopilotRejectsTamperedCommitMarker(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	custody := v.copilot.(*linuxCopilotCustody)
	custody.persistJournal = func(string, []byte, bool) error {
		return errors.New("synthetic interrupted commit")
	}
	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic"))
	release()
	b, err := os.ReadFile(custody.marker)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), refKey(copilotTestRef()), strings.Repeat("b", 64), 1))
	if err := os.WriteFile(custody.marker, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234"); err == nil {
		release()
		t.Fatal("tampered marker allowed recovery")
	}
}

func TestLinuxCopilotDelayedInitializationCannotRetrySameAccounts(t *testing.T) {
	for _, prefix := range []string{"/initialized", "/journal-key", "/anchor/"} {
		t.Run(prefix, func(t *testing.T) {
			dir := t.TempDir()
			ring := newSyntheticKeyring()
			ring.delayPrefix = prefix
			ring.delayStarted = make(chan struct{})
			ring.delayRelease = make(chan struct{})
			ring.delayDone = make(chan struct{})
			ring.delays = 1
			v, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
			if err != nil {
				t.Fatal(err)
			}
			v.keyring, v.Timeout = ring, 30*time.Millisecond
			if err := v.InitializeCredentialLifecycle(context.Background()); !errors.Is(err, ErrCommitUncertain) {
				t.Fatalf("initialization timeout: %v", err)
			}
			<-ring.delayStarted
			defer func() {
				select {
				case <-ring.delayDone:
				default:
					close(ring.delayRelease)
					<-ring.delayDone
				}
			}()
			restarted, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
			if err != nil {
				t.Fatal(err)
			}
			restarted.keyring, restarted.Timeout = ring, 30*time.Millisecond
			if err := restarted.InitializeCredentialLifecycle(context.Background()); err == nil {
				t.Fatal("retried initialization while same-account write was outstanding")
			}
			if _, release, err := restarted.BeginCredentialLifecycle(context.Background(), "profile-test-1234"); err == nil {
				release()
				t.Fatal("opened incompletely initialized journal")
			}
			close(ring.delayRelease)
			<-ring.delayDone
			if err := restarted.InitializeCredentialLifecycle(context.Background()); err == nil {
				t.Fatal("retried initialization after delayed write completed")
			}
		})
	}
}

func TestLinuxCopilotUnconfirmedJournalCommitNeedsExternalRevocation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	v := testLinuxCopilotOS(t, dir, ring)
	custody := v.copilot.(*linuxCopilotCustody)
	persist := custody.persistJournal
	failActiveCommit := true
	custody.persistJournal = func(path string, data []byte, replace bool) error {
		if failActiveCommit && strings.Contains(string(data), `"state":"active"`) {
			failActiveCommit = false
			if err := persist(path, data, replace); err != nil {
				return err
			}
			return ErrCommitUncertain
		}
		return persist(path, data, replace)
	}

	tx, release, err := v.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.SetScoped(ctx, copilotTestRef(), []byte("synthetic-ambiguous-active")); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatalf("unconfirmed journal commit error = %v", err)
	}
	release()

	restarted, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	restarted.keyring = ring
	next, nextRelease, err := restarted.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := next.GetScoped(ctx, copilotTestRef()); !errors.Is(err, ErrCommitUncertain) {
		nextRelease()
		t.Fatalf("ambiguous active record was usable: %v", err)
	}
	if err := next.RecoverScoped(ctx, copilotTestRef(), []byte(`{"state":"revoked"}`)); err != nil {
		nextRelease()
		t.Fatal(err)
	}
	if _, err := next.GetScoped(ctx, copilotTestRef()); !errors.Is(err, ErrNotFound) {
		nextRelease()
		t.Fatalf("recovered credential was still addressable: %v", err)
	}
	nextRelease()
}

func TestLinuxCopilotLifecycleLockSerializesSessions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring := newSyntheticKeyring()
	first := testLinuxCopilotOS(t, dir, ring)
	second, err := NewLinuxCopilotOS(dir, "installation-test-1234", "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	second.keyring = ring
	_, release, err := first.BeginCredentialLifecycle(ctx, "profile-test-1234")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, secondRelease, err := second.BeginCredentialLifecycle(ctx, "profile-test-1234"); !errors.Is(err, ErrVaultBusy) {
		if secondRelease != nil {
			secondRelease()
		}
		t.Fatalf("competing process did not observe exclusive lock: %v", err)
	}
}

func TestLinuxCopilotLockHelperProcess(t *testing.T) {
	if os.Getenv("CAD_TEST_COPILOT_LOCK_HELPER") != "1" {
		return
	}
	release, err := acquireLocalLock(os.Getenv("CAD_TEST_COPILOT_LOCK_PATH"))
	if err != nil {
		_, _ = io.WriteString(os.Stdout, "LOCK-FAILED\n")
		os.Exit(2)
	}
	_, _ = io.WriteString(os.Stdout, "LOCK-HELD\n")
	_, _ = bufio.NewReader(os.Stdin).ReadByte()
	release()
	os.Exit(0)
}

func TestLinuxCopilotLockExcludesAnotherProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lockPath := filepath.Join(t.TempDir(), "copilot-lock")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLinuxCopilotLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"CAD_TEST_COPILOT_LOCK_HELPER=1",
		"CAD_TEST_COPILOT_LOCK_PATH="+lockPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, readErr := bufio.NewReader(stdout).ReadString('\n')
	if readErr != nil || line != "LOCK-HELD\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper did not acquire lock: %q, %v", line, readErr)
	}
	if release, err := acquireLocalLock(lockPath); !errors.Is(err, ErrVaultBusy) {
		if release != nil {
			release()
		}
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("second process entered locked profile: %v", err)
	}
	_, _ = stdin.Write([]byte{1})
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxCopilotAccountPayloadUsesEncodingAndProfileScope(t *testing.T) {
	ring := newSyntheticKeyring()
	dir := t.TempDir()
	v := testLinuxCopilotOS(t, dir, ring)
	if err := v.Set(context.Background(), "copilot/arbitrary", []byte("synthetic-bypass")); !errors.Is(err, ErrBadReference) {
		t.Fatalf("generic OS API bypassed scoped custody: %v", err)
	}
	if err := v.Delete(context.Background(), "copilot/arbitrary"); !errors.Is(err, ErrBadReference) {
		t.Fatalf("generic OS API deleted scoped custody: %v", err)
	}
	tx := beginTestCopilot(t, v)
	ref := copilotTestRef()
	if err := tx.SetScoped(context.Background(), ref, []byte("synthetic-canary")); err != nil {
		t.Fatal(err)
	}
	if err := tx.DeleteScoped(context.Background(), ref); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("native credential deletion was not fail-closed: %v", err)
	}
	got, err := tx.GetScoped(context.Background(), ref)
	if err != nil || string(got) != "synthetic-canary" {
		t.Fatalf("failed deletion changed the credential: %q, %v", got, err)
	}
	ring.mu.Lock()
	defer ring.mu.Unlock()
	if ring.deletes != 0 {
		t.Fatalf("scoped credential deletion invoked keyring Delete %d times", ring.deletes)
	}
	found := false
	for account, stored := range ring.values {
		if strings.Contains(account, "/entry/") {
			raw, err := base64.StdEncoding.DecodeString(stored)
			if err != nil || string(raw) != "synthetic-canary" {
				t.Fatal("unexpected keyring entry encoding")
			}
			found = true
		}
		if strings.Contains(account, "profile-test-1234") || strings.Contains(account, "github-copilot") {
			t.Fatal("keychain account leaked profile or provider identifiers")
		}
	}
	if !found {
		t.Fatal("credential was not written to a unique keychain account")
	}
}
