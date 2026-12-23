package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

const (
	localFormatVersion = 1
	localKDFAlgorithm  = "argon2id"
	localKDFMemoryKiB  = 64 * 1024
	localKDFIterations = 3
	localKDFThreads    = 1
	localKeySize       = 32
	localSaltSize      = 16
	localNonceSize     = 12
	maxLocalFileSize   = 16 << 20
	maxLocalSecretSize = 8 << 20
	maxLocalEntries    = 10000
)

var (
	ErrLocalExists     = errors.New("vault: local vault is already initialized")
	ErrUnlockFailed    = errors.New("vault: unlock failed")
	ErrBadFormat       = errors.New("vault: local vault format is invalid")
	ErrBadReference    = errors.New("vault: invalid secret reference")
	ErrCapacity        = errors.New("vault: local vault capacity exceeded")
	ErrVaultBusy       = errors.New("vault: local profile is already open by another process")
	ErrCommitUncertain = errors.New("vault: local persistence commit is uncertain; lock and re-open before continuing")
)

const (
	PurposeStorageRoot      = "application-root"
	PurposeConnector        = "connector-credential"
	PurposeInboundVerifier  = "inbound-verifier"
	PurposeExternalVaultKey = "external-vault-auth"
)

// Ref identifies one purpose-bound entry. Identity is an opaque provider,
// tenant, or profile identity; ID is a stable identifier within that identity.
// Neither value is stored in cleartext by Local.
type Ref struct {
	Purpose  string `json:"purpose"`
	Identity string `json:"identity"`
	ID       string `json:"id"`
}

// Scoped is the typed secret interface used by new broker adapters. The
// legacy Vault methods remain for existing store and fixture call sites.
type Scoped interface {
	GetScoped(ctx context.Context, ref Ref) ([]byte, error)
	SetScoped(ctx context.Context, ref Ref, secret []byte) error
	DeleteScoped(ctx context.Context, ref Ref) error
}

type localKDF struct {
	Algorithm  string `json:"algorithm"`
	Version    uint32 `json:"version"`
	MemoryKiB  uint32 `json:"memoryKiB"`
	Iterations uint32 `json:"iterations"`
	Threads    uint8  `json:"threads"`
	Salt       string `json:"salt"`
}

type localEntry struct {
	WrappedKey   string `json:"wrappedKey"`
	EncryptedRef string `json:"encryptedRef"`
	Ciphertext   string `json:"ciphertext"`
}

type localFile struct {
	Version       int                   `json:"version"`
	Installation  string                `json:"installationId"`
	Profile       string                `json:"profileId"`
	Mode          string                `json:"mode"`
	KeyGeneration uint64                `json:"keyGeneration"`
	Revision      uint64                `json:"revision"`
	KDF           localKDF              `json:"kdf"`
	WrappedVMK    string                `json:"wrappedVmk"`
	Entries       map[string]localEntry `json:"entries"`
	Manifest      string                `json:"manifest"`
}

// Local is a password-unlocked, encrypted file vault. It is intentionally not
// initialized or unlocked by construction and is never an implicit fallback.
type Local struct {
	mu      sync.Mutex
	path    string
	binding profile.Identity
	file    localFile
	vmk     []byte
	kek     []byte
	unlock  func()
	fault   error
	persist func(string, []byte, bool) error
}

// NewLocal binds a local vault to one persistent profile. The file is
// <runtimeDir>/vault.json; no filesystem state is changed by this constructor.
func NewLocal(runtimeDir string, id profile.Identity) (*Local, error) {
	if err := id.Validate(); err != nil {
		return nil, fmt.Errorf("vault: invalid profile binding: %w", err)
	}
	if !id.Persistent {
		return nil, errors.New("vault: local file vault requires a persistent profile")
	}
	if id.Mode != profile.Live {
		return nil, errors.New("vault: local file vault is disabled for the fixture profile")
	}
	dir, err := filepath.Abs(runtimeDir)
	if err != nil {
		return nil, err
	}
	return &Local{path: filepath.Join(dir, "vault.json"), binding: id, persist: writeAtomicLocal}, nil
}

// ProfileID returns the immutable profile bound to this vault.
func (l *Local) ProfileID() profile.ProfileID { return l.binding.Profile }

// Initialize creates a new local vault protected by passphrase. The
// passphrase must be supplied by trusted operator code, never from argv/env.
func (l *Local) Initialize(ctx context.Context, passphrase []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.vmk) != 0 {
		return errors.New("vault: lock before initializing")
	}
	if err := privfs.MkdirPrivate(filepath.Dir(l.path)); err != nil {
		return err
	}
	release, err := acquireLocalLock(l.path + ".lock")
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Lstat(l.path); err == nil {
		return ErrLocalExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	vmk := make([]byte, localKeySize)
	if _, err := rand.Read(vmk); err != nil {
		return err
	}
	kdf, kek, err := deriveLocalKEK(passphrase)
	if err != nil {
		clear(vmk)
		return err
	}
	defer clear(kek)
	wrapped, err := sealLocal(kek, vmk, vmkAAD(l.binding, 1))
	if err != nil {
		clear(vmk)
		return err
	}
	f := localFile{
		Version: localFormatVersion, Installation: string(l.binding.Installation),
		Profile: string(l.binding.Profile), Mode: string(l.binding.Mode), KeyGeneration: 1, Revision: 1,
		KDF: kdf, WrappedVMK: base64.RawStdEncoding.EncodeToString(wrapped),
		Entries: map[string]localEntry{},
	}
	if err := setManifest(&f, vmk); err != nil {
		clear(vmk)
		return err
	}
	if err := l.persistLocked(f); err != nil {
		clear(vmk)
		return err
	}
	clear(vmk)
	return nil
}

// Unlock loads and authenticates a local vault. A wrong passphrase and
// ciphertext tampering deliberately produce the same public error.
func (l *Local) Unlock(ctx context.Context, passphrase []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePassphrase(passphrase); err != nil {
		return ErrUnlockFailed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.vmk) != 0 {
		return nil
	}
	if err := privfs.MkdirPrivate(filepath.Dir(l.path)); err != nil {
		return err
	}
	release, err := acquireLocalLock(l.path + ".lock")
	if err != nil {
		return err
	}
	keepLock := false
	defer func() {
		if !keepLock {
			release()
		}
	}()
	b, err := readPrivateLocalFile(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrUnavailable
		}
		return err
	}
	f, err := decodeLocalFile(b, l.binding)
	if err != nil {
		return ErrUnlockFailed
	}
	kek, err := deriveLocalKEKFrom(passphrase, f.KDF)
	if err != nil {
		return ErrUnlockFailed
	}
	wrapped, err := base64.RawStdEncoding.DecodeString(f.WrappedVMK)
	if err != nil {
		clear(kek)
		return ErrUnlockFailed
	}
	vmk, err := openLocal(kek, wrapped, vmkAAD(l.binding, f.KeyGeneration))
	if err != nil || len(vmk) != localKeySize || !verifyManifest(&f, vmk) {
		clear(kek)
		clear(vmk)
		return ErrUnlockFailed
	}
	l.file, l.vmk, l.kek, l.unlock, l.fault = f, vmk, kek, release, nil
	keepLock = true
	return nil
}

// Lock erases owned key buffers and releases the cross-process lock. Go cannot
// guarantee erasure of compiler, runtime, GC, or caller-owned copies.
func (l *Local) Lock() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.vmk)
	clear(l.kek)
	l.vmk, l.kek = nil, nil
	l.file = localFile{}
	l.fault = nil
	if l.unlock != nil {
		l.unlock()
		l.unlock = nil
	}
	return nil
}

// Status implements Vault.
func (l *Local) Status(context.Context) Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := Status{Backend: "local-encrypted", CheckedAt: time.Now().UTC()}
	if len(l.vmk) != 0 {
		st.Persistent = true
		st.Initialized = true
		st.Recovery = "Requires the original passphrase or an encrypted backup; a lost passphrase cannot be reset."
		if l.fault != nil {
			st.State = StateError
			st.Detail = "A vault write did not confirm durable commit; lock and reopen before retrying."
			return st
		}
		st.State = StateAvailable
		st.Detail = "Encrypted local vault is unlocked for this profile; it will be locked on process exit."
		return st
	}
	if _, err := os.Lstat(l.path); err == nil {
		st.Persistent = true
		st.Initialized = true
		st.UnlockRequired = true
		st.Recovery = "Requires the original passphrase or an encrypted backup; a lost passphrase cannot be reset."
		st.State = StateLocked
		st.Detail = "Encrypted local vault is initialized and locked; unlock from a trusted local terminal."
		return st
	} else if errors.Is(err, os.ErrNotExist) {
		st.Persistent = true
		st.UnlockRequired = true
		st.State = StateMissing
		st.Detail = "Local vault is not initialized; initialize it through the trusted operator command."
		return st
	}

	st.State = StateError
	st.Detail = "Local vault state could not be inspected."
	return st
}

// InspectLocal reports whether a profile's encrypted vault file is present.
// It verifies the file against the existing identity but never unlocks it.
func InspectLocal(runtimeBase string, id profile.Identity) Status {
	st := Status{Backend: "local-encrypted", Persistent: true, CheckedAt: time.Now().UTC()}
	if id.Mode != profile.Live || !id.Persistent || id.Validate() != nil {
		st.State = StateError
		st.Detail = "The local encrypted vault is restricted to the live profile."
		return st
	}
	path := filepath.Join(runtimeBase, string(id.Mode), "vault.json")
	b, err := readPrivateLocalFile(path)
	if errors.Is(err, os.ErrNotExist) {
		st.State = StateMissing
		st.UnlockRequired = true
		st.Detail = "Local vault is not initialized; run the trusted vault initialization command."
		return st
	}
	if err != nil {
		st.State = StateError
		st.Detail = "Local vault is unavailable or not safely readable."
		return st
	}
	if _, err := decodeLocalFile(b, id); err != nil {
		st.State = StateError
		st.Detail = "Local vault metadata is invalid; keep the file and restore a verified backup."
		return st
	}
	st.State = StateLocked
	st.Initialized = true
	st.UnlockRequired = true
	st.Recovery = "Requires the original passphrase or an encrypted backup; a lost passphrase cannot be reset."
	st.Detail = "Encrypted local vault is initialized and locked; unlock through a trusted local terminal."
	return st
}

// Get implements Vault for the store's root/<profile-id> account only.
func (l *Local) Get(ctx context.Context, account string) ([]byte, error) {
	if !strings.HasPrefix(account, "root/") || strings.TrimPrefix(account, "root/") != string(l.binding.Profile) {
		return nil, ErrBadReference
	}
	return l.GetScoped(ctx, Ref{Purpose: PurposeStorageRoot, Identity: string(l.binding.Profile), ID: "root"})
}

// Set implements Vault for the store's root/<profile-id> account only.
func (l *Local) Set(ctx context.Context, account string, secret []byte) error {
	if !strings.HasPrefix(account, "root/") || strings.TrimPrefix(account, "root/") != string(l.binding.Profile) {
		return ErrBadReference
	}
	return l.SetScoped(ctx, Ref{Purpose: PurposeStorageRoot, Identity: string(l.binding.Profile), ID: "root"}, secret)
}

// Delete implements Vault for the store's root/<profile-id> account only.
func (l *Local) Delete(ctx context.Context, account string) error {
	if !strings.HasPrefix(account, "root/") || strings.TrimPrefix(account, "root/") != string(l.binding.Profile) {
		return ErrBadReference
	}
	return l.DeleteScoped(ctx, Ref{Purpose: PurposeStorageRoot, Identity: string(l.binding.Profile), ID: "root"})
}

// GetScoped decrypts one purpose/profile-bound entry.
func (l *Local) GetScoped(ctx context.Context, ref Ref) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkRef(ref); err != nil {
		return nil, err
	}
	if err := l.checkUnlocked(); err != nil {
		return nil, err
	}
	entryID := refKey(ref)
	entry, ok := l.file.Entries[entryID]
	if !ok {
		return nil, ErrNotFound
	}
	wrappedKey, err := base64.RawStdEncoding.DecodeString(entry.WrappedKey)
	if err != nil {
		return nil, ErrBadFormat
	}
	wrapKey, _, err := localSubkeys(l.vmk, l.binding)
	if err != nil {
		return nil, ErrBadFormat
	}
	defer clear(wrapKey)
	dek, err := openLocal(wrapKey, wrappedKey, entryKeyAAD(l.binding, ref, l.file.KeyGeneration))
	if err != nil || len(dek) != localKeySize {
		clear(dek)
		return nil, ErrBadFormat
	}
	defer clear(dek)
	ciphertext, err := base64.RawStdEncoding.DecodeString(entry.Ciphertext)
	if err != nil {
		return nil, ErrBadFormat
	}
	plain, err := openLocal(dek, ciphertext, secretAAD(l.binding, ref))
	if err != nil {
		return nil, ErrBadFormat
	}
	return plain, nil
}

// SetScoped encrypts one entry and atomically persists the new snapshot.
func (l *Local) SetScoped(ctx context.Context, ref Ref, secret []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkRef(ref); err != nil {
		return err
	}
	if err := l.checkUnlocked(); err != nil {
		return err
	}
	if len(secret) > maxLocalSecretSize {
		return ErrCapacity
	}
	dek := make([]byte, localKeySize)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	defer clear(dek)
	wrapKey, _, err := localSubkeys(l.vmk, l.binding)
	if err != nil {
		return err
	}
	defer clear(wrapKey)
	refBytes, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	encryptedRef, err := sealLocal(wrapKey, refBytes, referenceAAD(l.binding, refKey(ref), l.file.KeyGeneration))
	if err != nil {
		return err
	}
	wrapped, err := sealLocal(wrapKey, dek, entryKeyAAD(l.binding, ref, l.file.KeyGeneration))
	if err != nil {
		return err
	}
	ciphertext, err := sealLocal(dek, secret, secretAAD(l.binding, ref))
	if err != nil {
		return err
	}
	next := cloneLocalFile(l.file)
	if _, exists := next.Entries[refKey(ref)]; !exists && len(next.Entries) >= maxLocalEntries {
		return ErrCapacity
	}
	if next.Revision == ^uint64(0) {
		return ErrBadFormat
	}
	next.Revision++
	next.Entries[refKey(ref)] = localEntry{
		WrappedKey:   base64.RawStdEncoding.EncodeToString(wrapped),
		EncryptedRef: base64.RawStdEncoding.EncodeToString(encryptedRef),
		Ciphertext:   base64.RawStdEncoding.EncodeToString(ciphertext),
	}
	if err := setManifest(&next, l.vmk); err != nil {
		return err
	}
	if err := l.persistLocked(next); err != nil {
		return err
	}
	l.file = next
	return nil
}

// DeleteScoped removes one entry and atomically persists the new snapshot.
func (l *Local) DeleteScoped(ctx context.Context, ref Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkRef(ref); err != nil {
		return err
	}
	if err := l.checkUnlocked(); err != nil {
		return err
	}
	next := cloneLocalFile(l.file)
	if next.Revision == ^uint64(0) {
		return ErrBadFormat
	}
	key := refKey(ref)
	if _, ok := next.Entries[key]; !ok {
		return ErrNotFound
	}
	delete(next.Entries, key)
	next.Revision++
	if err := setManifest(&next, l.vmk); err != nil {
		return err
	}
	if err := l.persistLocked(next); err != nil {
		return err
	}
	l.file = next
	return nil
}

// ChangePassphrase rewraps the existing VMK using a fresh Argon2id salt.
func (l *Local) ChangePassphrase(ctx context.Context, passphrase []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkUnlocked(); err != nil {
		return err
	}
	kdf, kek, err := deriveLocalKEK(passphrase)
	if err != nil {
		return err
	}
	defer clear(kek)
	next := cloneLocalFile(l.file)
	if next.Revision == ^uint64(0) {
		return ErrBadFormat
	}
	wrapped, err := sealLocal(kek, l.vmk, vmkAAD(l.binding, next.KeyGeneration))
	if err != nil {
		return err
	}
	next.KDF = kdf
	next.WrappedVMK = base64.RawStdEncoding.EncodeToString(wrapped)
	next.Revision++
	if err := setManifest(&next, l.vmk); err != nil {
		return err
	}
	if err := l.persistLocked(next); err != nil {
		return err
	}
	clear(l.kek)
	l.kek = append([]byte(nil), kek...)
	l.file = next
	return nil
}

// RotateMasterKey replaces the random VMK and rewraps every entry key before a
// single atomic file replacement. Entry plaintext is never written to disk.
func (l *Local) RotateMasterKey(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkUnlocked(); err != nil {
		return err
	}
	nextVMK := make([]byte, localKeySize)
	if _, err := rand.Read(nextVMK); err != nil {
		return err
	}
	defer clear(nextVMK)
	oldWrap, _, err := localSubkeys(l.vmk, l.binding)
	if err != nil {
		return err
	}
	defer clear(oldWrap)
	newWrap, _, err := localSubkeys(nextVMK, l.binding)
	if err != nil {
		return err
	}
	defer clear(newWrap)
	next := cloneLocalFile(l.file)
	if next.Revision == ^uint64(0) || next.KeyGeneration == ^uint64(0) {
		return ErrBadFormat
	}
	next.KeyGeneration++
	next.Revision++
	for id, entry := range next.Entries {
		refBlob, err := base64.RawStdEncoding.DecodeString(entry.EncryptedRef)
		if err != nil {
			return ErrBadFormat
		}
		refBytes, err := openLocal(oldWrap, refBlob, referenceAAD(l.binding, id, l.file.KeyGeneration))
		if err != nil {
			return ErrBadFormat
		}
		var ref Ref
		if err := json.Unmarshal(refBytes, &ref); err != nil || l.checkRef(ref) != nil || refKey(ref) != id {
			clear(refBytes)
			return ErrBadFormat
		}
		clear(refBytes)
		oldWrapped, err := base64.RawStdEncoding.DecodeString(entry.WrappedKey)
		if err != nil {
			return ErrBadFormat
		}
		dek, err := openLocal(oldWrap, oldWrapped, entryKeyAAD(l.binding, ref, l.file.KeyGeneration))
		if err != nil || len(dek) != localKeySize {
			clear(dek)
			return ErrBadFormat
		}
		newWrapped, err := sealLocal(newWrap, dek, entryKeyAAD(l.binding, ref, next.KeyGeneration))
		clear(dek)
		if err != nil {
			return err
		}
		refJSON, err := json.Marshal(ref)
		if err != nil {
			return err
		}
		encryptedRef, err := sealLocal(newWrap, refJSON, referenceAAD(l.binding, id, next.KeyGeneration))
		if err != nil {
			return err
		}
		entry.WrappedKey = base64.RawStdEncoding.EncodeToString(newWrapped)
		entry.EncryptedRef = base64.RawStdEncoding.EncodeToString(encryptedRef)
		next.Entries[id] = entry
	}
	vmkWrapped, err := sealLocal(l.kek, nextVMK, vmkAAD(l.binding, next.KeyGeneration))
	if err != nil {
		return err
	}
	next.WrappedVMK = base64.RawStdEncoding.EncodeToString(vmkWrapped)
	if err := setManifest(&next, nextVMK); err != nil {
		return err
	}
	if err := l.persistLocked(next); err != nil {
		return err
	}
	clear(l.vmk)
	l.vmk = append([]byte(nil), nextVMK...)
	l.file = next
	return nil
}

// Backup writes the encrypted vault snapshot to a new private destination.
// It backs up this vault file only, not the SQLite runtime databases.
func (l *Local) Backup(ctx context.Context, destination string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkUnlocked(); err != nil {
		return err
	}
	if err := privfs.MkdirPrivate(filepath.Dir(destination)); err != nil {
		return err
	}
	b, err := json.Marshal(l.file)
	if err != nil {
		return err
	}
	return writeAtomicLocal(destination, b, false)
}

// RestoreBackup validates and copies an encrypted vault backup into a new
// profile directory. The caller must subsequently Unlock with the passphrase.
func RestoreBackup(ctx context.Context, source, runtimeDir string, id profile.Identity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	local, err := NewLocal(runtimeDir, id)
	if err != nil {
		return err
	}
	if err := privfs.MkdirPrivate(filepath.Dir(local.path)); err != nil {
		return err
	}
	release, err := acquireLocalLock(local.path + ".lock")
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Lstat(local.path); err == nil {
		return ErrLocalExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := readPrivateLocalFile(source)
	if err != nil {
		return err
	}
	if _, err := decodeLocalFile(b, id); err != nil {
		return ErrBadFormat
	}
	return writeAtomicLocal(local.path, b, false)
}

func (l *Local) checkRef(ref Ref) error {
	if !validRef(ref) {
		return ErrBadReference
	}
	if ref.Purpose == PurposeStorageRoot && ref.Identity != string(l.binding.Profile) {
		return ErrBadReference
	}
	if ref.Purpose == PurposeStorageRoot && ref.ID != "root" {
		return ErrBadReference
	}
	return nil
}

func (l *Local) persistLocked(f localFile) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(b) > maxLocalFileSize {
		return ErrCapacity
	}
	err = l.persist(l.path, b, true)
	if errors.Is(err, ErrCommitUncertain) {
		l.fault = err
	}
	return err
}

func (l *Local) checkUnlocked() error {
	if len(l.vmk) == 0 {
		return ErrLocked
	}
	if l.fault != nil {
		return ErrCommitUncertain
	}
	return nil
}

func validatePassphrase(pass []byte) error {
	if len(pass) < 12 || len(pass) > 1024 || !utf8.Valid(pass) {
		return errors.New("vault: passphrase must be valid UTF-8 and 12-1024 bytes")
	}
	for _, r := range string(pass) {
		if unicode.IsControl(r) {
			return errors.New("vault: passphrase contains unsupported control characters")
		}
	}
	return nil
}

func deriveLocalKEK(pass []byte) (localKDF, []byte, error) {
	salt := make([]byte, localSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return localKDF{}, nil, err
	}
	kdf := localKDF{Algorithm: localKDFAlgorithm, Version: argon2.Version, MemoryKiB: localKDFMemoryKiB,
		Iterations: localKDFIterations, Threads: localKDFThreads, Salt: base64.RawStdEncoding.EncodeToString(salt)}
	key := argon2.IDKey(pass, salt, localKDFIterations, localKDFMemoryKiB, localKDFThreads, localKeySize)
	return kdf, key, nil
}

func deriveLocalKEKFrom(pass []byte, kdf localKDF) ([]byte, error) {
	if kdf.Algorithm != localKDFAlgorithm || kdf.Version != argon2.Version ||
		kdf.MemoryKiB != localKDFMemoryKiB || kdf.Iterations != localKDFIterations || kdf.Threads != localKDFThreads {
		return nil, ErrBadFormat
	}
	salt, err := base64.RawStdEncoding.DecodeString(kdf.Salt)
	if err != nil || len(salt) != localSaltSize {
		return nil, ErrBadFormat
	}
	return argon2.IDKey(pass, salt, localKDFIterations, localKDFMemoryKiB, localKDFThreads, localKeySize), nil
}

func decodeLocalFile(b []byte, id profile.Identity) (localFile, error) {
	if len(b) == 0 || len(b) > maxLocalFileSize {
		return localFile{}, ErrBadFormat
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f localFile
	if err := dec.Decode(&f); err != nil {
		return localFile{}, ErrBadFormat
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return localFile{}, ErrBadFormat
	}
	if f.Version != localFormatVersion || f.Installation != string(id.Installation) || f.Profile != string(id.Profile) ||
		f.Mode != string(id.Mode) ||
		f.KeyGeneration == 0 || f.Revision == 0 || f.Entries == nil || len(f.Entries) > maxLocalEntries {
		return localFile{}, ErrBadFormat
	}
	if f.KDF.Algorithm != localKDFAlgorithm || f.KDF.Version != argon2.Version ||
		f.KDF.MemoryKiB != localKDFMemoryKiB || f.KDF.Iterations != localKDFIterations || f.KDF.Threads != localKDFThreads {
		return localFile{}, ErrBadFormat
	}
	salt, err := base64.RawStdEncoding.DecodeString(f.KDF.Salt)
	if err != nil || len(salt) != localSaltSize {
		return localFile{}, ErrBadFormat
	}
	wrapped, err := base64.RawStdEncoding.DecodeString(f.WrappedVMK)
	if err != nil || len(wrapped) != localNonceSize+localKeySize+16 {
		return localFile{}, ErrBadFormat
	}
	if len(f.Manifest) != sha256.Size*2 {
		return localFile{}, ErrBadFormat
	}
	for id, entry := range f.Entries {
		if len(id) != sha256.Size*2 {
			return localFile{}, ErrBadFormat
		}
		if _, err := hex.DecodeString(id); err != nil {
			return localFile{}, ErrBadFormat
		}
		key, e1 := base64.RawStdEncoding.DecodeString(entry.WrappedKey)
		data, e2 := base64.RawStdEncoding.DecodeString(entry.Ciphertext)
		ref, e3 := base64.RawStdEncoding.DecodeString(entry.EncryptedRef)
		if e1 != nil || e2 != nil || e3 != nil || len(key) != localNonceSize+localKeySize+16 ||
			len(ref) < localNonceSize+16 || len(data) < localNonceSize+16 {
			return localFile{}, ErrBadFormat
		}
	}
	return f, nil
}

func readPrivateLocalFile(path string) ([]byte, error) {
	if err := privfs.EnsurePrivateFile(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxLocalFileSize {
		return nil, ErrBadFormat
	}
	return io.ReadAll(io.LimitReader(f, maxLocalFileSize+1))
}

func writeAtomicLocal(path string, b []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := privfs.MkdirPrivate(dir); err != nil {
		return err
	}
	if err := privfs.EnsurePrivateFile(path); err != nil {
		return err
	}
	if !replace {
		if _, err := os.Lstat(path); err == nil {
			return ErrLocalExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := privfs.EnsurePrivateFile(tmpPath); err != nil {
		return err
	}
	if err := renameAtomicLocal(tmpPath, path); err != nil {
		return err
	}
	if err := syncDirectoryLocal(dir); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	return nil
}

func validRef(ref Ref) bool {
	if !validReferencePart(ref.Identity) || !validReferencePart(ref.ID) {
		return false
	}
	switch ref.Purpose {
	case PurposeStorageRoot, PurposeConnector, PurposeInboundVerifier, PurposeExternalVaultKey:
		return true
	default:
		return false
	}
}

func validReferencePart(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func refKey(ref Ref) string {
	sum := sha256.Sum256(refAAD(ref))
	return hex.EncodeToString(sum[:])
}

func refAAD(ref Ref) []byte {
	b, _ := json.Marshal(ref)
	return append([]byte("ctrlaltdek/local-vault/ref/v1\x00"), b...)
}

func vmkAAD(id profile.Identity, generation uint64) []byte {
	return []byte(fmt.Sprintf("ctrlaltdek/local-vault/vmk/v1\x00%s\x00%s\x00%s\x00%d", id.Installation, id.Profile, id.Mode, generation))
}

func entryKeyAAD(id profile.Identity, ref Ref, generation uint64) []byte {
	return append(refBindingAAD(id, ref), []byte(fmt.Sprintf("\x00key-generation=%d", generation))...)
}

func secretAAD(id profile.Identity, ref Ref) []byte { return refBindingAAD(id, ref) }

func referenceAAD(id profile.Identity, key string, generation uint64) []byte {
	return []byte(fmt.Sprintf("ctrlaltdek/local-vault/reference/v1\x00%s\x00%s\x00%s\x00%s\x00%d", id.Installation, id.Profile, id.Mode, key, generation))
}

func refBindingAAD(id profile.Identity, ref Ref) []byte {
	b := []byte(fmt.Sprintf("ctrlaltdek/local-vault/entry/v1\x00%s\x00%s\x00%s\x00", id.Installation, id.Profile, id.Mode))
	return append(b, refAAD(ref)...)
}

func sealLocal(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, gcm.NonceSize(), gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return gcm.Seal(out, out, plaintext, aad), nil
}

func openLocal(key, blob, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrUnlockFailed
	}
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], aad)
}

func localSubkeys(vmk []byte, id profile.Identity) ([]byte, []byte, error) {
	salt := []byte(string(id.Installation) + "\x00" + string(id.Profile) + "\x00" + string(id.Mode))
	wrap, err := hkdf.Key(sha256.New, vmk, salt, "ctrlaltdek/local-vault/wrap/v1", localKeySize)
	if err != nil {
		return nil, nil, err
	}
	manifest, err := hkdf.Key(sha256.New, vmk, salt, "ctrlaltdek/local-vault/manifest/v1", localKeySize)
	if err != nil {
		clear(wrap)
		return nil, nil, err
	}
	return wrap, manifest, nil
}

func setManifest(f *localFile, vmk []byte) error {
	_, key, err := localSubkeys(vmk, profile.Identity{
		Installation: profile.InstallationID(f.Installation),
		Profile:      profile.ProfileID(f.Profile),
		Mode:         profile.Mode(f.Mode),
	})
	if err != nil {
		return err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(manifestBytes(*f))
	f.Manifest = hex.EncodeToString(mac.Sum(nil))
	return nil
}

func verifyManifest(f *localFile, vmk []byte) bool {
	_, key, err := localSubkeys(vmk, profile.Identity{
		Installation: profile.InstallationID(f.Installation),
		Profile:      profile.ProfileID(f.Profile),
		Mode:         profile.Mode(f.Mode),
	})
	if err != nil {
		return false
	}
	defer clear(key)
	expected, err := hex.DecodeString(f.Manifest)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(manifestBytes(*f))
	return hmac.Equal(expected, mac.Sum(nil))
}

func manifestBytes(f localFile) []byte {
	type item struct {
		ID    string
		Entry localEntry
	}
	ids := make([]string, 0, len(f.Entries))
	for id := range f.Entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	entries := make([]item, 0, len(ids))
	for _, id := range ids {
		entries = append(entries, item{ID: id, Entry: f.Entries[id]})
	}
	b, _ := json.Marshal(struct {
		Format        int
		Installation  string
		Profile       string
		Mode          string
		KeyGeneration uint64
		Revision      uint64
		KDF           localKDF
		WrappedVMK    string
		Entries       []item
	}{f.Version, f.Installation, f.Profile, f.Mode, f.KeyGeneration, f.Revision, f.KDF, f.WrappedVMK, entries})
	return b
}

func cloneLocalFile(f localFile) localFile {
	next := f
	next.Entries = make(map[string]localEntry, len(f.Entries))
	for k, v := range f.Entries {
		next.Entries[k] = v
	}
	return next
}

var _ Vault = (*Local)(nil)
var _ Scoped = (*Local)(nil)
