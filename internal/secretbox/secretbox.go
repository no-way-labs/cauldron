// Package secretbox owns Cauldron's password KDF (Argon2id) and CNSA 2.0
// detached-tag AES-256-GCM authenticated encryption primitives.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize   = 32 // AES-256
	NonceSize = 12 // Standard 96-bit GCM nonce
	TagSize   = 16 // 128-bit GCM authentication tag

	// Protocol v2 domain-separated 16-byte KDF salts.
	MittSalt       = "mitt-v2-pq-salt!"
	SeanceSalt     = "seance-v2-pq-slt"
	OmenSalt       = "omen-v2-pq-salt!"
	CovenantSalt   = "covenant-v2-pq!!"
	IdentityV3Salt = "covenant-id-v3!!"
)

const (
	argonTime    = uint32(3)
	argonMemory  = uint32(64 * 1024) // KiB
	argonThreads = uint8(4)
)

// Key is a 256-bit symmetric key (derived via Argon2id or HKDF-SHA-512).
type Key [KeySize]byte

// Box is Cauldron's detached-tag AES-256-GCM representation. On the wire it is
// encoded as Nonce, Tag, Ciphertext.
type Box struct {
	Nonce      [NonceSize]byte
	Tag        [TagSize]byte
	Ciphertext []byte
}

// Derive stretches a password or identity passphrase into a 256-bit key using
// Argon2id with a 16-byte domain-separated salt.
func Derive(password []byte, salt string) (Key, error) {
	if len(salt) != 16 {
		return Key{}, fmt.Errorf("secretbox: salt length %d, want 16", len(salt))
	}
	derived := argon2.IDKey(password, []byte(salt), argonTime, argonMemory, argonThreads, KeySize)
	var key Key
	copy(key[:], derived)
	Zero(derived)
	return key, nil
}

// Seal encrypts plaintext with a fresh random 96-bit nonce and empty AAD.
func Seal(key *Key, plaintext []byte) (Box, error) {
	return SealAAD(key, plaintext, nil)
}

// SealAAD encrypts plaintext and authenticates aad with a fresh random nonce.
func SealAAD(key *Key, plaintext, aad []byte) (Box, error) {
	return SealFromAAD(rand.Reader, key, plaintext, aad)
}

// SealFrom is Seal with an injectable entropy source for deterministic tests.
func SealFrom(random io.Reader, key *Key, plaintext []byte) (Box, error) {
	return SealFromAAD(random, key, plaintext, nil)
}

// SealFromAAD is SealAAD with an injectable entropy source.
func SealFromAAD(random io.Reader, key *Key, plaintext, aad []byte) (Box, error) {
	var nonce [NonceSize]byte
	if _, err := io.ReadFull(random, nonce[:]); err != nil {
		return Box{}, fmt.Errorf("secretbox: nonce: %w", err)
	}
	return SealWithNonceAAD(key, plaintext, nonce, aad)
}

// SealWithNonce encrypts with an explicit nonce and empty AAD. Callers must
// guarantee nonce uniqueness per key (for example, via a counter or single-use key).
func SealWithNonce(key *Key, plaintext []byte, nonce [NonceSize]byte) (Box, error) {
	return SealWithNonceAAD(key, plaintext, nonce, nil)
}

// SealWithNonceAAD encrypts plaintext and authenticates aad with an explicit
// 96-bit nonce using AES-256-GCM.
func SealWithNonceAAD(key *Key, plaintext []byte, nonce [NonceSize]byte, aad []byte) (Box, error) {
	if key == nil {
		return Box{}, errors.New("secretbox: nil key")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return Box{}, fmt.Errorf("secretbox: initialize AES-256: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Box{}, fmt.Errorf("secretbox: initialize AES-256-GCM: %w", err)
	}
	sealed := aead.Seal(nil, nonce[:], plaintext, aad)
	ctLen := len(sealed) - TagSize
	box := Box{Nonce: nonce, Ciphertext: make([]byte, ctLen)}
	copy(box.Ciphertext, sealed[:ctLen])
	copy(box.Tag[:], sealed[ctLen:])
	Zero(sealed)
	return box, nil
}

// Open authenticates and decrypts a detached-tag box using empty AAD.
func Open(key *Key, box Box) ([]byte, error) {
	return OpenAAD(key, box, nil)
}

// OpenAAD authenticates and decrypts a detached-tag AES-256-GCM box with aad.
func OpenAAD(key *Key, box Box, aad []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("secretbox: nil key")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("secretbox: initialize AES-256: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secretbox: initialize AES-256-GCM: %w", err)
	}
	attached := make([]byte, len(box.Ciphertext)+TagSize)
	copy(attached, box.Ciphertext)
	copy(attached[len(box.Ciphertext):], box.Tag[:])
	defer Zero(attached)
	plaintext, err := aead.Open(nil, box.Nonce[:], attached, aad)
	if err != nil {
		return nil, fmt.Errorf("secretbox: authenticate: %w", err)
	}
	return plaintext, nil
}

// Zero overwrites an owned byte slice on a best-effort basis.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ZeroKey overwrites an owned key on a best-effort basis.
func ZeroKey(key *Key) {
	if key != nil {
		Zero(key[:])
	}
}
