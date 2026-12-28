package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/crypto/argon2"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

// Recovery of the store's root key. The root key lives only in the OS
// credential store, so losing that store loses the data. This writes the key,
// and nothing else from the credential store, wrapped under an operator
// passphrase, to a new private file for offline custody.
const (
	keyBackupFormat   = "ctrlaltdek-root-key-backup"
	keyBackupVersion  = 1
	keyBackupMemKiB   = 64 * 1024
	keyBackupIters    = 3
	keyBackupThreads  = 1
	keyBackupSaltSize = 16
	maxKeyBackupFile  = 4096
	maxRecoveryPass   = 1024
	keyRestoreMarker  = "root-key-restore.pending"
	// MinRecoveryPassphrase is the shortest accepted recovery passphrase.
	MinRecoveryPassphrase = 12
)

var (
	ErrWeakRecoveryPassphrase  = errors.New("store: recovery passphrase is too short")
	ErrKeyBackupInvalid        = errors.New("store: key backup is invalid, for another profile, or the passphrase is wrong")
	ErrRootKeyMismatch         = errors.New("store: recovery key does not authenticate the existing encrypted store")
	ErrRootKeyExists           = errors.New("store: the credential store already holds a root key for this profile; refusing to overwrite it")
	ErrRootKeyRestoreUncertain = errors.New("store: a root-key restore is incomplete or uncertain; inspect the credential store before retrying")
)

type keyBackupFile struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	InstallID string `json:"installId"`
	Salt      []byte `json:"salt"`
	Blob      []byte `json:"blob"`
}

func keyBackupAAD(installID string) []byte {
	return []byte(keyBackupFormat + "/v1/" + installID)
}

func keyBackupAEAD(ctx context.Context, pass, salt []byte) (cipher.AEAD, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	k := argon2.IDKey(pass, salt, keyBackupIters, keyBackupMemKiB, keyBackupThreads, 32)
	defer clear(k)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ExportRootKey writes the root key for id, wrapped under pass, to a new
// private file at dest. It only operates on an existing live profile while
// that profile's broker lock is held.
func ExportRootKey(ctx context.Context, v vault.Vault, id profile.Identity, profileDir string, pass []byte, dest string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pass) < MinRecoveryPassphrase {
		return ErrWeakRecoveryPassphrase
	}
	if len(pass) > maxRecoveryPass {
		return errors.New("store: recovery passphrase exceeds 1024 bytes")
	}
	release, err := lockRecoveryProfile(ctx, id, profileDir)
	if err != nil {
		return err
	}
	defer release()
	if err := privateDirectory(filepath.Dir(dest)); err != nil {
		return err
	}

	raw, err := v.Get(ctx, "root/"+string(id.Profile))
	if err != nil {
		clear(raw)
		return fmt.Errorf("store: cannot read the root key: %w", err)
	}
	defer clear(raw)
	if len(raw) != crypt.KeySize+8 {
		return fmt.Errorf("store: credential store returned an invalid root key")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateRootKeyAgainstStore(ctx, profileDir, id, raw); err != nil {
		return err
	}
	salt := make([]byte, keyBackupSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	aead, err := keyBackupAEAD(ctx, pass, salt)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	blob := aead.Seal(nonce, nonce, raw, keyBackupAAD(string(id.Profile)))
	b, err := json.Marshal(keyBackupFile{keyBackupFormat, keyBackupVersion, string(id.Profile), salt, blob})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return privfs.WriteNew(dest, b)
}

// ImportRootKey restores a root key into the credential store for id. It
// refuses to replace an existing key and leaves a private pending marker if
// the credential-store write has an uncertain outcome.
func ImportRootKey(ctx context.Context, v vault.Vault, id profile.Identity, profileDir string, pass []byte, src string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pass) < MinRecoveryPassphrase {
		return ErrWeakRecoveryPassphrase
	}
	if len(pass) > maxRecoveryPass {
		return errors.New("store: recovery passphrase exceeds 1024 bytes")
	}
	release, err := lockRecoveryProfile(ctx, id, profileDir)
	if err != nil {
		return err
	}
	defer release()
	profileDir, err = filepath.Abs(profileDir)
	if err != nil {
		return err
	}

	marker := filepath.Join(profileDir, keyRestoreMarker)
	if err := privfs.EnsurePrivateFile(marker); err != nil {
		return err
	}
	pending := false
	if _, err := os.Lstat(marker); err == nil {
		pending = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	before, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return fmt.Errorf("%w: recovery input is not a regular file", ErrKeyBackupInvalid)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm() != 0o600 {
		return privfs.ErrNotPrivate
	}
	if err := privfs.EnsurePrivateFile(src); err != nil {
		return err
	}
	before, err = os.Lstat(src)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return fmt.Errorf("%w: recovery input is not a regular file", ErrKeyBackupInvalid)
	}
	f, err := os.OpenFile(src, os.O_RDONLY|stateOpenFlags, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return fmt.Errorf("%w: recovery input changed while opening", ErrKeyBackupInvalid)
	}
	if opened.Size() < 1 || opened.Size() > maxKeyBackupFile {
		return ErrKeyBackupInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyBackupFile+1))
	if err != nil {
		return err
	}
	var kb keyBackupFile
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(b) > maxKeyBackupFile ||
		schema.UnmarshalStrict(b, schema.Limits{MaxBytes: maxKeyBackupFile, MaxDepth: 3, MaxTokens: 64}, &kb) != nil ||
		kb.Format != keyBackupFormat ||
		kb.Version != keyBackupVersion || kb.InstallID != string(id.Profile) || len(kb.Salt) != keyBackupSaltSize {
		return ErrKeyBackupInvalid
	}
	aead, err := keyBackupAEAD(ctx, pass, kb.Salt)
	if err != nil {
		return err
	}
	if len(kb.Blob) < aead.NonceSize()+aead.Overhead() {
		return ErrKeyBackupInvalid
	}
	raw, err := aead.Open(nil, kb.Blob[:aead.NonceSize()], kb.Blob[aead.NonceSize():], keyBackupAAD(string(id.Profile)))
	if err != nil {
		return ErrKeyBackupInvalid
	}
	defer clear(raw)
	if len(raw) != crypt.KeySize+8 {
		return ErrKeyBackupInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateRootKeyAgainstStore(ctx, profileDir, id, raw); err != nil {
		return err
	}
	acct := "root/" + string(id.Profile)
	existing, err := v.Get(ctx, acct)
	if ctx.Err() != nil {
		clear(existing)
		if pending {
			return fmt.Errorf("%w: %v", ErrRootKeyRestoreUncertain, ctx.Err())
		}
		return ctx.Err()
	}
	if err != nil {
		clear(existing)
	}
	switch {
	case err == nil:
		matchesBackup := equalBytes(existing, raw)
		clear(existing)
		if pending && matchesBackup {
			return clearRestoreMarker(marker, profileDir)
		}
		if pending {
			return ErrRootKeyRestoreUncertain
		}
		return ErrRootKeyExists
	case !errors.Is(err, vault.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pending {
		return ErrRootKeyRestoreUncertain
	}
	if err := privfs.WriteNew(marker, []byte(string(id.Profile)+"\n")); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrRootKeyRestoreUncertain
		}
		return err
	}
	if err := syncDirectory(profileDir); err != nil {
		return fmt.Errorf("store: cannot persist root-key restore marker; no key write was attempted: %w", err)
	}
	if err := v.Set(ctx, acct, raw); err != nil {
		return fmt.Errorf("%w: %v", ErrRootKeyRestoreUncertain, err)
	}
	got, err := v.Get(ctx, acct)
	if err != nil || !equalBytes(got, raw) {
		clear(got)
		if err == nil {
			err = errors.New("restored key did not match the backup")
		}
		return fmt.Errorf("%w: %v", ErrRootKeyRestoreUncertain, err)
	}
	clear(got)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrRootKeyRestoreUncertain, err)
	}
	return clearRestoreMarker(marker, profileDir)
}

func clearRestoreMarker(marker, profileDir string) error {
	if err := os.Remove(marker); err != nil {
		return fmt.Errorf("%w: could not clear the pending marker: %v", ErrRootKeyRestoreUncertain, err)
	}
	if err := syncDirectory(profileDir); err != nil {
		return fmt.Errorf("%w: could not persist pending-marker removal: %v", ErrRootKeyRestoreUncertain, err)
	}
	return nil
}

func validateRootKeyAgainstStore(ctx context.Context, dir string, id profile.Identity, raw []byte) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	root, err := crypt.KeyFromBytes(raw)
	if err != nil {
		return ErrKeyBackupInvalid
	}
	if err := verifyStoreFilesPrivate(dir); err != nil {
		return fmt.Errorf("%w: store files are not private: %v", ErrRootKeyMismatch, err)
	}
	stores := []struct {
		file       string
		partitions []string
	}{
		{file: "runtime.db", partitions: []string{partViews, partObs, partAudit}},
		{file: "policy.db", partitions: []string{partPolicy}},
	}
	for _, store := range stores {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir, store.file)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: missing or invalid %s", ErrRootKeyMismatch, store.file)
		}
		db, err := sql.Open("sqlite", readOnlySQLiteDSN(path))
		if err != nil {
			return fmt.Errorf("%w: cannot open %s read-only: %v", ErrRootKeyMismatch, store.file, err)
		}
		db.SetMaxOpenConns(1)
		rows, err := db.QueryContext(ctx, `SELECT partition, wrapped FROM keys`)
		if err != nil {
			db.Close()
			return fmt.Errorf("%w: cannot read wrapped keys from %s: %v", ErrRootKeyMismatch, store.file, err)
		}
		expected := make(map[string]bool, len(store.partitions))
		for _, partition := range store.partitions {
			expected[partition] = true
		}
		for rows.Next() {
			var partition string
			var wrapped []byte
			if err := rows.Scan(&partition, &wrapped); err != nil {
				rows.Close()
				db.Close()
				return fmt.Errorf("%w: invalid wrapped key row in %s", ErrRootKeyMismatch, store.file)
			}
			if !expected[partition] {
				rows.Close()
				db.Close()
				return fmt.Errorf("%w: unexpected partition in %s", ErrRootKeyMismatch, store.file)
			}
			if _, err := unwrapPartitionKey(root, string(id.Profile), partition, wrapped); err != nil {
				rows.Close()
				db.Close()
				return fmt.Errorf("%w: %s", ErrRootKeyMismatch, store.file)
			}
			delete(expected, partition)
		}
		rowsErr := rows.Err()
		rows.Close()
		dbErr := db.Close()
		if rowsErr != nil || dbErr != nil || len(expected) != 0 {
			return fmt.Errorf("%w: incomplete or unreadable %s keys", ErrRootKeyMismatch, store.file)
		}
	}
	return nil
}

func verifyStoreFilesPrivate(dir string) error {
	for _, name := range storeFiles {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			return fmt.Errorf("%s does not have private file permissions", name)
		}
		if err := privfs.EnsurePrivateFile(path); err != nil {
			return err
		}
	}
	return nil
}

func readOnlySQLiteDSN(path string) string {
	uriPath := filepath.ToSlash(path)
	// SQLite treats /C:/... as a Windows drive path. Without the leading
	// slash, net/url serialises C:/... as the (invalid) authority C:.
	if volume := filepath.VolumeName(path); len(volume) == 2 && volume[1] == ':' {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=ro"}
	return u.String()
}

func lockRecoveryProfile(ctx context.Context, id profile.Identity, dir string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := id.Validate(); err != nil || id.Mode != profile.Live || !id.Persistent {
		return nil, fmt.Errorf("%w: recovery requires an existing persistent live profile", ErrKeyBackupInvalid)
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := privfs.EnsurePrivate(dir); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: profile directory is not a directory", ErrKeyBackupInvalid)
	}
	if err := verifyRecoveryProfile(dir, id); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, "broker.lock")
	if err := privfs.EnsurePrivateFile(lockPath); err != nil {
		return nil, fmt.Errorf("store: profile lock is not private: %w", err)
	}
	release, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	if err := privfs.EnsurePrivateFile(lockPath); err != nil {
		release()
		return nil, fmt.Errorf("store: profile lock is not private: %w", err)
	}
	if err := verifyRecoveryProfile(dir, id); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func verifyRecoveryProfile(dir string, id profile.Identity) error {
	actual, actualDir, err := profile.Inspect(filepath.Dir(dir), profile.Live)
	if err != nil || actual != id || actualDir != dir {
		if err != nil {
			return fmt.Errorf("%w: profile identity could not be verified: %v", ErrKeyBackupInvalid, err)
		}
		return fmt.Errorf("%w: profile identity does not match the recovery target", ErrKeyBackupInvalid)
	}
	return nil
}

func privateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("store: recovery destination parent is not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: recovery destination directory permissions are %o, want 700", privfs.ErrNotPrivate, info.Mode().Perm())
	}
	if err := privfs.EnsurePrivate(path); err != nil {
		return fmt.Errorf("store: recovery destination directory is not private: %w", err)
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
