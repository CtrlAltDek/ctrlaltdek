package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/argon2"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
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
	// MinRecoveryPassphrase is the shortest accepted recovery passphrase.
	MinRecoveryPassphrase = 12
)

var (
	ErrWeakRecoveryPassphrase = errors.New("store: recovery passphrase is too short")
	ErrKeyBackupInvalid       = errors.New("store: key backup is invalid, for another profile, or the passphrase is wrong")
	ErrRootKeyExists          = errors.New("store: the credential store already holds a root key for this profile; refusing to overwrite it")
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

func keyBackupAEAD(pass, salt []byte) (cipher.AEAD, error) {
	k := argon2.IDKey(pass, salt, keyBackupIters, keyBackupMemKiB, keyBackupThreads, 32)
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ExportRootKey writes the root key for installID, wrapped under pass, to a
// new 0600 file at dest. It never overwrites an existing file.
func ExportRootKey(ctx context.Context, v vault.Vault, installID string, pass []byte, dest string) error {
	if len(pass) < MinRecoveryPassphrase {
		return ErrWeakRecoveryPassphrase
	}
	raw, err := v.Get(ctx, "root/"+installID)
	if err != nil {
		return fmt.Errorf("store: cannot read the root key: %w", err)
	}
	defer clear(raw)
	salt := make([]byte, keyBackupSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	aead, err := keyBackupAEAD(pass, salt)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	blob := aead.Seal(nonce, nonce, raw, keyBackupAAD(installID))
	b, err := json.Marshal(keyBackupFile{keyBackupFormat, keyBackupVersion, installID, salt, blob})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(dest)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(dest)
		return err
	}
	return f.Close()
}

// ImportRootKey restores a root key into the credential store for installID.
// It refuses to replace a key that is already present.
func ImportRootKey(ctx context.Context, v vault.Vault, installID string, pass []byte, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyBackupFile+1))
	if err != nil {
		return err
	}
	var kb keyBackupFile
	if len(b) > maxKeyBackupFile || json.Unmarshal(b, &kb) != nil || kb.Format != keyBackupFormat ||
		kb.Version != keyBackupVersion || kb.InstallID != installID || len(kb.Salt) != keyBackupSaltSize {
		return ErrKeyBackupInvalid
	}
	aead, err := keyBackupAEAD(pass, kb.Salt)
	if err != nil || len(kb.Blob) < aead.NonceSize()+aead.Overhead() {
		return ErrKeyBackupInvalid
	}
	raw, err := aead.Open(nil, kb.Blob[:aead.NonceSize()], kb.Blob[aead.NonceSize():], keyBackupAAD(installID))
	if err != nil {
		return ErrKeyBackupInvalid
	}
	defer clear(raw)
	if _, err := crypt.KeyFromBytes(raw); err != nil {
		return ErrKeyBackupInvalid
	}
	acct := "root/" + installID
	switch _, err := v.Get(ctx, acct); {
	case err == nil:
		return ErrRootKeyExists
	case !errors.Is(err, vault.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
	}
	return v.Set(ctx, acct, raw)
}
