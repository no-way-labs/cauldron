// Package sigcrypto implements Cauldron's v2 CNSA 2.0 post-quantum signature
// and hashing surfaces: FIPS 204 ML-DSA-87 and FIPS 180-4 SHA-512.
package sigcrypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"sort"

	"filippo.io/mldsa"
	"github.com/no-way-labs/cauldron/internal/secretbox"
)

const (
	PublicKeySize  = mldsa.MLDSA87PublicKeySize // 2592 bytes
	PrivateKeySize = mldsa.PrivateKeySize       // 32-byte seed
	SignatureSize  = mldsa.MLDSA87SignatureSize // 4627 bytes
	HashSize       = sha512.Size                // 64 bytes (SHA-512)

	// FIPS 204 context strings provide cryptographic domain separation across
	// signature uses.
	ContextOmenCommitment  = "cauldron-v2-omen-commitment"
	ContextOmenArtifact    = "cauldron-v2-omen-artifact"
	ContextCovenantRoster  = "cauldron-v2-covenant-roster"
	ContextReleaseArtifact = "cauldron-v2-release-artifact"
)

type PublicKey [PublicKeySize]byte
type Signature [SignatureSize]byte
type Hash [HashSize]byte

// KeyPair owns an ML-DSA-87 private key and its 32-byte seed. Call Zero when
// it is no longer needed.
type KeyPair struct {
	public  PublicKey
	seed    [PrivateKeySize]byte
	private *mldsa.PrivateKey
}

// DeriveIdentity deterministically derives an ML-DSA-87 identity from a
// passphrase via Argon2id.
func DeriveIdentity(passphrase []byte) (KeyPair, error) {
	seed, err := secretbox.Derive(passphrase, secretbox.IdentityV3Salt)
	if err != nil {
		return KeyPair{}, err
	}
	defer secretbox.ZeroKey(&seed)
	return NewKeyPairFromSeed(seed[:])
}

// NewKeyPairFromSeed constructs an ML-DSA-87 KeyPair from an exact 32-byte seed.
func NewKeyPairFromSeed(seed []byte) (KeyPair, error) {
	if len(seed) != PrivateKeySize {
		return KeyPair{}, fmt.Errorf("sigcrypto: seed length %d, want %d", len(seed), PrivateKeySize)
	}
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return KeyPair{}, fmt.Errorf("sigcrypto: create ML-DSA-87 key: %w", err)
	}
	var kp KeyPair
	copy(kp.seed[:], seed)
	copy(kp.public[:], private.PublicKey().Bytes())
	kp.private = private
	return kp, nil
}

func GenerateIdentity() (KeyPair, error) {
	return GenerateIdentityFrom(rand.Reader)
}

func GenerateIdentityFrom(random io.Reader) (KeyPair, error) {
	if random == nil {
		return KeyPair{}, errors.New("sigcrypto: nil randomness source")
	}
	var seed [PrivateKeySize]byte
	if _, err := io.ReadFull(random, seed[:]); err != nil {
		return KeyPair{}, fmt.Errorf("sigcrypto: generate identity seed: %w", err)
	}
	defer secretbox.Zero(seed[:])
	return NewKeyPairFromSeed(seed[:])
}

func (k *KeyPair) Public() PublicKey {
	if k == nil {
		return PublicKey{}
	}
	return k.public
}

// Seed returns a copy of the 32-byte ML-DSA-87 private seed.
func (k *KeyPair) Seed() ([PrivateKeySize]byte, error) {
	if k == nil || k.private == nil {
		return [PrivateKeySize]byte{}, errors.New("sigcrypto: unavailable private key")
	}
	return k.seed, nil
}

// Sign creates a hedged ML-DSA-87 signature with an empty FIPS 204 context.
func (k *KeyPair) Sign(message []byte) (Signature, error) {
	return k.SignWithContext(message, "")
}

// SignWithContext creates a hedged ML-DSA-87 signature bound to context.
func (k *KeyPair) SignWithContext(message []byte, context string) (Signature, error) {
	if k == nil || k.private == nil {
		return Signature{}, errors.New("sigcrypto: unavailable private key")
	}
	raw, err := k.private.Sign(rand.Reader, message, &mldsa.Options{Context: context})
	if err != nil {
		return Signature{}, fmt.Errorf("sigcrypto: ML-DSA-87 sign: %w", err)
	}
	var signature Signature
	copy(signature[:], raw)
	return signature, nil
}

// SignDeterministicWithContext creates a deterministic ML-DSA-87 signature
// bound to context. Use only when reproducible output is required (such as
// test vectors).
func (k *KeyPair) SignDeterministicWithContext(message []byte, context string) (Signature, error) {
	if k == nil || k.private == nil {
		return Signature{}, errors.New("sigcrypto: unavailable private key")
	}
	raw, err := k.private.SignDeterministic(message, &mldsa.Options{Context: context})
	if err != nil {
		return Signature{}, fmt.Errorf("sigcrypto: ML-DSA-87 deterministic sign: %w", err)
	}
	var signature Signature
	copy(signature[:], raw)
	return signature, nil
}

func (k *KeyPair) Zero() {
	if k == nil {
		return
	}
	secretbox.Zero(k.seed[:])
	k.private = nil
	k.public = PublicKey{}
}

func Verify(public PublicKey, message []byte, signature Signature) bool {
	return VerifyWithContext(public, message, signature, "")
}

func VerifyWithContext(public PublicKey, message []byte, signature Signature, context string) bool {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), public[:])
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, signature[:], &mldsa.Options{Context: context}) == nil
}

// Fingerprint returns the SHA-512 hash of an ML-DSA-87 public key for compact
// human-readable display.
func Fingerprint(public PublicKey) Hash {
	return SHA512([]byte("cauldron-v2-pubkey-fp:"), public[:])
}

func SHA512(parts ...[]byte) Hash {
	h := sha512.New()
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	var result Hash
	copy(result[:], h.Sum(nil))
	return result
}

type OmenPeer struct {
	Slot      byte
	Nick      string
	PublicKey PublicKey
}

type OmenCommitment struct {
	Slot       byte
	Commitment Hash
	Signature  Signature
}

func MakeCommitment(vote byte, blinding [32]byte) Hash {
	return SHA512([]byte("cauldron-v2-commit:"), []byte{vote}, blinding[:])
}

// OmenRosterHash hashes peers in supplied order using SHA-512; it does not
// sort or validate canonical slot coverage.
func OmenRosterHash(peers []OmenPeer) (Hash, error) {
	h := sha512.New()
	_, _ = h.Write([]byte("cauldron-v2-omen-roster:"))
	for _, peer := range peers {
		if len(peer.Nick) > 255 {
			return Hash{}, fmt.Errorf("sigcrypto: omen nick length %d exceeds u8", len(peer.Nick))
		}
		_, _ = h.Write([]byte{peer.Slot, byte(len(peer.Nick))})
		_, _ = h.Write([]byte(peer.Nick))
		_, _ = h.Write(peer.PublicKey[:])
	}
	var result Hash
	copy(result[:], h.Sum(nil))
	return result, nil
}

func OmenCommitSetHash(commitments []OmenCommitment) Hash {
	h := sha512.New()
	_, _ = h.Write([]byte("cauldron-v2-omen-commitset:"))
	for _, commitment := range commitments {
		_, _ = h.Write([]byte{commitment.Slot})
		_, _ = h.Write(commitment.Commitment[:])
	}
	var result Hash
	copy(result[:], h.Sum(nil))
	return result
}

func SignOmenCommitment(key *KeyPair, rosterHash, commitment Hash) (Signature, error) {
	message := make([]byte, 0, 2*HashSize)
	message = append(message, rosterHash[:]...)
	message = append(message, commitment[:]...)
	defer secretbox.Zero(message)
	return key.SignWithContext(message, ContextOmenCommitment)
}

func VerifyOmenCommitment(public PublicKey, rosterHash, commitment Hash, signature Signature) bool {
	var message [2 * HashSize]byte
	copy(message[:HashSize], rosterHash[:])
	copy(message[HashSize:], commitment[:])
	return VerifyWithContext(public, message[:], signature, ContextOmenCommitment)
}

func SignOmenArtifact(key *KeyPair, contentHash Hash) (Signature, error) {
	return key.SignWithContext(contentHash[:], ContextOmenArtifact)
}

func VerifyOmenArtifact(public PublicKey, contentHash Hash, signature Signature) bool {
	return VerifyWithContext(public, contentHash[:], signature, ContextOmenArtifact)
}

type CovenantMember struct {
	Nick      string
	PublicKey PublicKey
}

// CovenantRosterHash sorts a copy by public key before hashing with SHA-512.
// Equal public keys are rejected because their order and identity would be
// ambiguous.
func CovenantRosterHash(members []CovenantMember) (Hash, []CovenantMember, error) {
	sorted := append([]CovenantMember(nil), members...)
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i].PublicKey[:], sorted[j].PublicKey[:]) < 0
	})
	h := sha512.New()
	_, _ = h.Write([]byte("cauldron-v2-covenant-roster:"))
	for i, member := range sorted {
		if len(member.Nick) > 255 {
			return Hash{}, nil, fmt.Errorf("sigcrypto: covenant nick length %d exceeds u8", len(member.Nick))
		}
		if i > 0 && bytes.Equal(sorted[i-1].PublicKey[:], member.PublicKey[:]) {
			return Hash{}, nil, errors.New("sigcrypto: duplicate covenant public key")
		}
		_, _ = h.Write(member.PublicKey[:])
		_, _ = h.Write([]byte{byte(len(member.Nick))})
		_, _ = h.Write([]byte(member.Nick))
	}
	var result Hash
	copy(result[:], h.Sum(nil))
	return result, sorted, nil
}

func SignCovenantRoster(key *KeyPair, rosterHash Hash) (Signature, error) {
	return key.SignWithContext(rosterHash[:], ContextCovenantRoster)
}

func VerifyCovenantRoster(public PublicKey, rosterHash Hash, signature Signature) bool {
	return VerifyWithContext(public, rosterHash[:], signature, ContextCovenantRoster)
}

func SignRelease(key *KeyPair, message []byte) (Signature, error) {
	return key.SignWithContext(message, ContextReleaseArtifact)
}

func VerifyRelease(public PublicKey, message []byte, signature Signature) bool {
	return VerifyWithContext(public, message, signature, ContextReleaseArtifact)
}
