// Package crypt provides authenticated record encryption and key wrapping.
//
// Format v1: 0x01 | keyID (8 bytes) | nonce (12 bytes) | AES-256-GCM ciphertext+tag.
// Associated data binds every ciphertext to its installation, partition, table,
// record identity and schema version so that records cannot be swapped,
// replayed into another slot or moved between workspaces undetected.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	formatV1  = 0x01
	KeySize   = 32
	keyIDSize = 8
	nonceSize = 12
)

// ErrDecrypt is returned for any authentication or format failure. It carries no detail
// to avoid acting as a decryption oracle.
var ErrDecrypt = errors.New("crypt: record failed authentication")

// Key is a 256-bit symmetric key with a stable identifier.
type Key struct {
	ID    [keyIDSize]byte
	bytes [KeySize]byte
}

// NewKey generates a random key.
func NewKey() (*Key, error) {
	k := &Key{}
	if _, err := rand.Read(k.bytes[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(k.ID[:]); err != nil {
		return nil, err
	}
	return k, nil
}

// KeyFromBytes reconstructs a key (id||material).
func KeyFromBytes(b []byte) (*Key, error) {
	if len(b) != keyIDSize+KeySize {
		return nil, errors.New("crypt: bad key length")
	}
	k := &Key{}
	copy(k.ID[:], b[:keyIDSize])
	copy(k.bytes[:], b[keyIDSize:])
	return k, nil
}

// Bytes serialises id||material. Callers must keep the result out of logs and storage
// except when sealed by another key or held by the OS vault.
func (k *Key) Bytes() []byte {
	out := make([]byte, 0, keyIDSize+KeySize)
	out = append(out, k.ID[:]...)
	return append(out, k.bytes[:]...)
}

// IDHex returns the key identifier.
func (k *Key) IDHex() string { return hex.EncodeToString(k.ID[:]) }

// AAD builds associated data from labelled components.
func AAD(parts ...string) []byte {
	return []byte("ctrlaltdek/v1|" + strings.Join(parts, "|"))
}

// Seal encrypts plaintext with associated data.
func (k *Key) Seal(plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(k.bytes[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+keyIDSize+nonceSize, 1+keyIDSize+nonceSize+len(plaintext)+gcm.Overhead())
	out[0] = formatV1
	copy(out[1:], k.ID[:])
	nonce := out[1+keyIDSize : 1+keyIDSize+nonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// Open authenticates and decrypts.
func (k *Key) Open(blob, aad []byte) ([]byte, error) {
	if len(blob) < 1+keyIDSize+nonceSize+16 || blob[0] != formatV1 {
		return nil, ErrDecrypt
	}
	if !hmac.Equal(blob[1:1+keyIDSize], k.ID[:]) {
		return nil, ErrDecrypt
	}
	block, err := aes.NewCipher(k.bytes[:])
	if err != nil {
		return nil, ErrDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecrypt
	}
	nonce := blob[1+keyIDSize : 1+keyIDSize+nonceSize]
	pt, err := gcm.Open(nil, nonce, blob[1+keyIDSize+nonceSize:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Wrap seals a data key under a wrapping key.
func (k *Key) Wrap(dataKey *Key, installID, partition string) ([]byte, error) {
	return k.Seal(dataKey.Bytes(), AAD("keywrap", installID, partition))
}

// Unwrap recovers a data key.
func (k *Key) Unwrap(blob []byte, installID, partition string) (*Key, error) {
	b, err := k.Open(blob, AAD("keywrap", installID, partition))
	if err != nil {
		return nil, err
	}
	return KeyFromBytes(b)
}

// Blind derives a stable keyed hash for use as an opaque lookup key, so that
// plaintext identifiers need not be stored.
func (k *Key) Blind(label, value string) string {
	m := hmac.New(sha256.New, k.bytes[:])
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))[:40]
}

// RandomToken returns n random bytes hex-encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
