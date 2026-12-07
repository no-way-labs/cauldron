// Package releasesign implements CNSA 2.0 ML-DSA-87 + SHA-512 signing and
// verification for Cauldron release archives.
package releasesign

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/no-way-labs/cauldron/internal/jsonstrict"
	"github.com/no-way-labs/cauldron/internal/secretbox"
	"github.com/no-way-labs/cauldron/internal/sigcrypto"
)

const (
	Algorithm   = "ML-DSA-87"
	MaxSigBytes = 64 << 10 // 64 KiB cap for JSON signature envelope
)

// Envelope is the detached ML-DSA-87 release signature file (.mldsa87.sig).
type Envelope struct {
	Algorithm       string `json:"algorithm"`
	Context         string `json:"context"`
	Filename        string `json:"filename"`
	SHA512          string `json:"sha512"`
	PublicKey       string `json:"public_key"`
	PublicKeySHA512 string `json:"public_key_sha512"`
	Signature       string `json:"signature"`
}

// ParseSeedHex decodes a 32-byte (64-hex-char) ML-DSA-87 signing seed.
func ParseSeedHex(value string) (sigcrypto.KeyPair, error) {
	trimmed := strings.TrimSpace(value)
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return sigcrypto.KeyPair{}, fmt.Errorf("releasesign: decode seed hex: %w", err)
	}
	defer secretbox.Zero(raw)
	return sigcrypto.NewKeyPairFromSeed(raw)
}

// ParsePublicKeyHex decodes an ML-DSA-87 public key from hex text.
func ParsePublicKeyHex(value string) (sigcrypto.PublicKey, error) {
	trimmed := strings.TrimSpace(value)
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != sigcrypto.PublicKeySize {
		return sigcrypto.PublicKey{}, fmt.Errorf("releasesign: expected %d-byte ML-DSA-87 public key hex", sigcrypto.PublicKeySize)
	}
	var pub sigcrypto.PublicKey
	copy(pub[:], raw)
	return pub, nil
}

// SignFile hashes path with SHA-512 and signs (basename, sha512) with ML-DSA-87.
func SignFile(path string, key *sigcrypto.KeyPair) ([]byte, error) {
	if key == nil {
		return nil, errors.New("releasesign: nil signing key")
	}
	digest, err := hashFileSHA512(path)
	if err != nil {
		return nil, err
	}
	filename := filepath.Base(path)
	if len(filename) == 0 || len(filename) > 65535 {
		return nil, errors.New("releasesign: invalid filename")
	}
	msg := canonicalMessage(filename, digest)
	sig, err := sigcrypto.SignRelease(key, msg)
	if err != nil {
		return nil, err
	}
	pub := key.Public()
	fp := sigcrypto.Fingerprint(pub)
	env := Envelope{
		Algorithm:       Algorithm,
		Context:         sigcrypto.ContextReleaseArtifact,
		Filename:        filename,
		SHA512:          hex.EncodeToString(digest[:]),
		PublicKey:       hex.EncodeToString(pub[:]),
		PublicKeySHA512: hex.EncodeToString(fp[:]),
		Signature:       hex.EncodeToString(sig[:]),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// VerifyFile strictly verifies sigData against filePath and expectedPub.
func VerifyFile(filePath string, sigData []byte, expectedPub sigcrypto.PublicKey) (Envelope, error) {
	if len(sigData) > MaxSigBytes {
		return Envelope{}, errors.New("releasesign: signature file exceeds size limit")
	}
	if err := jsonstrict.Validate(sigData); err != nil {
		return Envelope{}, fmt.Errorf("releasesign: invalid JSON: %w", err)
	}
	var env Envelope
	if err := json.Unmarshal(sigData, &env); err != nil {
		return Envelope{}, fmt.Errorf("releasesign: decode envelope: %w", err)
	}
	if env.Algorithm != Algorithm {
		return Envelope{}, fmt.Errorf("releasesign: unsupported algorithm %q", env.Algorithm)
	}
	if env.Context != sigcrypto.ContextReleaseArtifact {
		return Envelope{}, fmt.Errorf("releasesign: unexpected context %q", env.Context)
	}
	wantFilename := filepath.Base(filePath)
	if env.Filename != wantFilename {
		return Envelope{}, fmt.Errorf("releasesign: filename mismatch (%q vs %q)", env.Filename, wantFilename)
	}

	envPub, err := ParsePublicKeyHex(env.PublicKey)
	if err != nil {
		return Envelope{}, err
	}
	if subtle.ConstantTimeCompare(envPub[:], expectedPub[:]) != 1 {
		return Envelope{}, errors.New("releasesign: public key does not match trusted key")
	}
	expectedFP := sigcrypto.Fingerprint(expectedPub)
	envFP, err := hex.DecodeString(env.PublicKeySHA512)
	if err != nil || len(envFP) != sigcrypto.HashSize || subtle.ConstantTimeCompare(envFP, expectedFP[:]) != 1 {
		return Envelope{}, errors.New("releasesign: public key fingerprint mismatch")
	}

	digest, err := hashFileSHA512(filePath)
	if err != nil {
		return Envelope{}, err
	}
	envDigest, err := hex.DecodeString(env.SHA512)
	if err != nil || len(envDigest) != sigcrypto.HashSize || subtle.ConstantTimeCompare(envDigest, digest[:]) != 1 {
		return Envelope{}, errors.New("releasesign: SHA-512 digest mismatch")
	}

	sigBytes, err := hex.DecodeString(env.Signature)
	if err != nil || len(sigBytes) != sigcrypto.SignatureSize {
		return Envelope{}, errors.New("releasesign: invalid ML-DSA-87 signature encoding")
	}
	var sig sigcrypto.Signature
	copy(sig[:], sigBytes)

	msg := canonicalMessage(env.Filename, digest)
	if !sigcrypto.VerifyRelease(expectedPub, msg, sig) {
		return Envelope{}, errors.New("releasesign: ML-DSA-87 signature verification failed")
	}
	return env, nil
}

func canonicalMessage(filename string, digest sigcrypto.Hash) []byte {
	msg := make([]byte, 0, len("cauldron-v2-release-sign:")+2+len(filename)+sigcrypto.HashSize)
	msg = append(msg, "cauldron-v2-release-sign:"...)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(filename)))
	msg = append(msg, filename...)
	msg = append(msg, digest[:]...)
	return msg
}

func hashFileSHA512(path string) (sigcrypto.Hash, error) {
	file, err := os.Open(path)
	if err != nil {
		return sigcrypto.Hash{}, err
	}
	defer file.Close()
	h := sha512.New()
	if _, err := io.Copy(h, file); err != nil {
		return sigcrypto.Hash{}, err
	}
	var out sigcrypto.Hash
	copy(out[:], h.Sum(nil))
	return out, nil
}
