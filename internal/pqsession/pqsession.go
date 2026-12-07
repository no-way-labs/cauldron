// Package pqsession implements Cauldron's v2 post-quantum forward-secret
// session handshake and directional record encryption.
//
// Every TCP connection performs a mutually PSK-authenticated ephemeral
// ML-KEM-1024 (FIPS 203 / CNSA 2.0) key exchange, derives directional
// AES-256-GCM keys and 96-bit base IVs via HKDF-SHA-512 (RFC 5869 / FIPS 180-4),
// and protects frames with RFC 8446-style counter-XOR nonces and AAD headers.
package pqsession

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"

	"github.com/no-way-labs/cauldron/internal/secretbox"
)

const (
	// Wire magic identifying Cauldron's v2 post-quantum ML-KEM-1024 handshake.
	Magic = "CPQ2"

	saltSize = 32

	clientHelloSize = len(Magic) + saltSize + secretbox.TagSize + mlkem.EncapsulationKeySize1024
	serverHelloSize = len(Magic) + saltSize + secretbox.TagSize + mlkem.CiphertextSize1024
)

var (
	ErrHandshake   = errors.New("pqsession: handshake failed")
	ErrNonceOrder  = errors.New("pqsession: unexpected record nonce or sequence")
	ErrSeqOverflow = errors.New("pqsession: sequence counter exhausted")
)

// Session holds forward-secret directional AES-256-GCM keys and sequence state
// for one authenticated peer connection.
type Session struct {
	sendMu  sync.Mutex
	sendKey secretbox.Key
	sendIV  [secretbox.NonceSize]byte
	sendSeq uint64

	recvMu  sync.Mutex
	recvKey secretbox.Key
	recvIV  [secretbox.NonceSize]byte
	recvSeq uint64
}

// ClientHandshake executes the initiator side of the PSK-authenticated
// ephemeral ML-KEM-1024 handshake over rw.
func ClientHandshake(rw io.ReadWriter, psk *secretbox.Key, domain string) (*Session, error) {
	return ClientHandshakeFrom(rw, psk, domain, rand.Reader)
}

// ClientHandshakeFrom executes ClientHandshake with an injectable entropy
// source for salt generation (ML-KEM-1024 key generation uses crypto/rand).
func ClientHandshakeFrom(rw io.ReadWriter, psk *secretbox.Key, domain string, random io.Reader) (*Session, error) {
	if psk == nil || domain == "" {
		return nil, errors.New("pqsession: psk and domain are required")
	}
	if random == nil {
		random = rand.Reader
	}

	var clientSalt [saltSize]byte
	if _, err := io.ReadFull(random, clientSalt[:]); err != nil {
		return nil, fmt.Errorf("pqsession: client salt: %w", err)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("pqsession: generate ML-KEM-1024 key: %w", err)
	}
	ek := dk.EncapsulationKey().Bytes()

	hsC2SKey, hsC2SNonce, err := deriveHandshakeKey(psk, clientSalt[:], "CPQ2-hs-c2s:"+domain)
	if err != nil {
		return nil, err
	}
	defer secretbox.ZeroKey(&hsC2SKey)

	c2sAAD := buildC2SAAD(domain, clientSalt[:])
	c2sBox, err := secretbox.SealWithNonceAAD(&hsC2SKey, ek, hsC2SNonce, c2sAAD)
	if err != nil {
		return nil, err
	}
	defer secretbox.Zero(c2sBox.Ciphertext)

	msg := make([]byte, 0, clientHelloSize)
	msg = append(msg, Magic...)
	msg = append(msg, clientSalt[:]...)
	msg = append(msg, c2sBox.Tag[:]...)
	msg = append(msg, c2sBox.Ciphertext...)
	if err := writeAll(rw, msg); err != nil {
		return nil, fmt.Errorf("pqsession: write client hello: %w", err)
	}

	reply := make([]byte, serverHelloSize)
	if _, err := io.ReadFull(rw, reply); err != nil {
		return nil, fmt.Errorf("pqsession: read server hello: %w", err)
	}
	if !bytes.Equal(reply[:len(Magic)], []byte(Magic)) {
		return nil, ErrHandshake
	}
	offset := len(Magic)
	serverSalt := reply[offset : offset+saltSize]
	offset += saltSize
	var tag [secretbox.TagSize]byte
	copy(tag[:], reply[offset:offset+secretbox.TagSize])
	offset += secretbox.TagSize
	ctCiphertext := reply[offset:]

	combinedSalt := make([]byte, 0, 2*saltSize)
	combinedSalt = append(combinedSalt, clientSalt[:]...)
	combinedSalt = append(combinedSalt, serverSalt...)
	hsS2CKey, hsS2CNonce, err := deriveHandshakeKey(psk, combinedSalt, "CPQ2-hs-s2c:"+domain)
	if err != nil {
		return nil, err
	}
	defer secretbox.ZeroKey(&hsS2CKey)

	s2cAAD := buildS2CAAD(domain, clientSalt[:], serverSalt, ek)
	kemCT, err := secretbox.OpenAAD(&hsS2CKey, secretbox.Box{
		Nonce:      hsS2CNonce,
		Tag:        tag,
		Ciphertext: ctCiphertext,
	}, s2cAAD)
	if err != nil {
		return nil, ErrHandshake
	}
	defer secretbox.Zero(kemCT)

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, ErrHandshake
	}
	defer secretbox.Zero(sharedSecret)

	return deriveSession(true, domain, psk, sharedSecret, clientSalt[:], serverSalt, ek, kemCT)
}

// ServerHandshake executes the responder side of the PSK-authenticated
// ephemeral ML-KEM-1024 handshake over rw.
func ServerHandshake(rw io.ReadWriter, psk *secretbox.Key, domain string) (*Session, error) {
	return ServerHandshakeFrom(rw, psk, domain, rand.Reader)
}

// ServerHandshakeFrom executes ServerHandshake with an injectable entropy
// source for salt generation.
func ServerHandshakeFrom(rw io.ReadWriter, psk *secretbox.Key, domain string, random io.Reader) (*Session, error) {
	if psk == nil || domain == "" {
		return nil, errors.New("pqsession: psk and domain are required")
	}
	if random == nil {
		random = rand.Reader
	}

	hello := make([]byte, clientHelloSize)
	if _, err := io.ReadFull(rw, hello); err != nil {
		return nil, fmt.Errorf("pqsession: read client hello: %w", err)
	}
	if !bytes.Equal(hello[:len(Magic)], []byte(Magic)) {
		return nil, ErrHandshake
	}
	offset := len(Magic)
	clientSalt := hello[offset : offset+saltSize]
	offset += saltSize
	var tag [secretbox.TagSize]byte
	copy(tag[:], hello[offset:offset+secretbox.TagSize])
	offset += secretbox.TagSize
	ekCiphertext := hello[offset:]

	hsC2SKey, hsC2SNonce, err := deriveHandshakeKey(psk, clientSalt, "CPQ2-hs-c2s:"+domain)
	if err != nil {
		return nil, err
	}
	defer secretbox.ZeroKey(&hsC2SKey)

	c2sAAD := buildC2SAAD(domain, clientSalt)
	ekBytes, err := secretbox.OpenAAD(&hsC2SKey, secretbox.Box{
		Nonce:      hsC2SNonce,
		Tag:        tag,
		Ciphertext: ekCiphertext,
	}, c2sAAD)
	if err != nil {
		return nil, ErrHandshake
	}
	defer secretbox.Zero(ekBytes)

	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, ErrHandshake
	}
	var serverSalt [saltSize]byte
	if _, err := io.ReadFull(random, serverSalt[:]); err != nil {
		return nil, fmt.Errorf("pqsession: server salt: %w", err)
	}

	sharedSecret, kemCT := ek.Encapsulate()
	defer secretbox.Zero(sharedSecret)

	combinedSalt := make([]byte, 0, 2*saltSize)
	combinedSalt = append(combinedSalt, clientSalt...)
	combinedSalt = append(combinedSalt, serverSalt[:]...)
	hsS2CKey, hsS2CNonce, err := deriveHandshakeKey(psk, combinedSalt, "CPQ2-hs-s2c:"+domain)
	if err != nil {
		return nil, err
	}
	defer secretbox.ZeroKey(&hsS2CKey)

	s2cAAD := buildS2CAAD(domain, clientSalt, serverSalt[:], ekBytes)
	s2cBox, err := secretbox.SealWithNonceAAD(&hsS2CKey, kemCT, hsS2CNonce, s2cAAD)
	if err != nil {
		return nil, err
	}
	defer secretbox.Zero(s2cBox.Ciphertext)

	reply := make([]byte, 0, serverHelloSize)
	reply = append(reply, Magic...)
	reply = append(reply, serverSalt[:]...)
	reply = append(reply, s2cBox.Tag[:]...)
	reply = append(reply, s2cBox.Ciphertext...)
	if err := writeAll(rw, reply); err != nil {
		return nil, fmt.Errorf("pqsession: write server hello: %w", err)
	}

	return deriveSession(false, domain, psk, sharedSecret, clientSalt, serverSalt[:], ekBytes, kemCT)
}

// Seal encrypts plaintext and authenticates aad using the next monotonic
// outbound sequence nonce.
func (s *Session) Seal(plaintext, aad []byte) (secretbox.Box, error) {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.sendSeq == math.MaxUint64 {
		return secretbox.Box{}, ErrSeqOverflow
	}
	nonce := seqNonce(s.sendIV, s.sendSeq)
	box, err := secretbox.SealWithNonceAAD(&s.sendKey, plaintext, nonce, aad)
	if err != nil {
		return secretbox.Box{}, err
	}
	s.sendSeq++
	return box, nil
}

// Open verifies the expected inbound sequence nonce and AAD, then decrypts box.
func (s *Session) Open(box secretbox.Box, aad []byte) ([]byte, error) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if s.recvSeq == math.MaxUint64 {
		return nil, ErrSeqOverflow
	}
	expected := seqNonce(s.recvIV, s.recvSeq)
	if subtle.ConstantTimeCompare(box.Nonce[:], expected[:]) != 1 {
		return nil, ErrNonceOrder
	}
	plaintext, err := secretbox.OpenAAD(&s.recvKey, box, aad)
	if err != nil {
		return nil, err
	}
	s.recvSeq++
	return plaintext, nil
}

// Zero wipes both directional session keys and base IVs on a best-effort basis.
func (s *Session) Zero() {
	if s == nil {
		return
	}
	s.sendMu.Lock()
	secretbox.ZeroKey(&s.sendKey)
	secretbox.Zero(s.sendIV[:])
	s.sendMu.Unlock()

	s.recvMu.Lock()
	secretbox.ZeroKey(&s.recvKey)
	secretbox.Zero(s.recvIV[:])
	s.recvMu.Unlock()
}

func deriveHandshakeKey(psk *secretbox.Key, salt []byte, info string) (secretbox.Key, [secretbox.NonceSize]byte, error) {
	raw, err := hkdf.Key(sha512.New, psk[:], salt, info, secretbox.KeySize+secretbox.NonceSize)
	if err != nil {
		return secretbox.Key{}, [secretbox.NonceSize]byte{}, fmt.Errorf("pqsession: hkdf handshake: %w", err)
	}
	defer secretbox.Zero(raw)
	var key secretbox.Key
	var nonce [secretbox.NonceSize]byte
	copy(key[:], raw[:secretbox.KeySize])
	copy(nonce[:], raw[secretbox.KeySize:])
	return key, nonce, nil
}

func deriveSession(isClient bool, domain string, psk *secretbox.Key, sharedSecret, clientSalt, serverSalt, ek, kemCT []byte) (*Session, error) {
	transcript := sha512.New()
	_, _ = transcript.Write([]byte("CPQ2-transcript:"))
	_, _ = transcript.Write([]byte(domain))
	_, _ = transcript.Write([]byte{0})
	_, _ = transcript.Write(clientSalt)
	_, _ = transcript.Write(serverSalt)
	_, _ = transcript.Write(ek)
	_, _ = transcript.Write(kemCT)
	transcriptHash := transcript.Sum(nil)

	ikm := make([]byte, 0, len(sharedSecret)+secretbox.KeySize)
	ikm = append(ikm, sharedSecret...)
	ikm = append(ikm, psk[:]...)
	defer secretbox.Zero(ikm)

	prk, err := hkdf.Extract(sha512.New, ikm, transcriptHash)
	if err != nil {
		return nil, fmt.Errorf("pqsession: hkdf extract: %w", err)
	}
	defer secretbox.Zero(prk)

	c2sMat, err := hkdf.Expand(sha512.New, prk, "CPQ2-c2s:"+domain, secretbox.KeySize+secretbox.NonceSize)
	if err != nil {
		return nil, fmt.Errorf("pqsession: hkdf c2s: %w", err)
	}
	defer secretbox.Zero(c2sMat)

	s2cMat, err := hkdf.Expand(sha512.New, prk, "CPQ2-s2c:"+domain, secretbox.KeySize+secretbox.NonceSize)
	if err != nil {
		return nil, fmt.Errorf("pqsession: hkdf s2c: %w", err)
	}
	defer secretbox.Zero(s2cMat)

	session := &Session{}
	if isClient {
		copy(session.sendKey[:], c2sMat[:secretbox.KeySize])
		copy(session.sendIV[:], c2sMat[secretbox.KeySize:])
		copy(session.recvKey[:], s2cMat[:secretbox.KeySize])
		copy(session.recvIV[:], s2cMat[secretbox.KeySize:])
	} else {
		copy(session.sendKey[:], s2cMat[:secretbox.KeySize])
		copy(session.sendIV[:], s2cMat[secretbox.KeySize:])
		copy(session.recvKey[:], c2sMat[:secretbox.KeySize])
		copy(session.recvIV[:], c2sMat[secretbox.KeySize:])
	}
	return session, nil
}

func seqNonce(base [secretbox.NonceSize]byte, seq uint64) [secretbox.NonceSize]byte {
	var out [secretbox.NonceSize]byte
	copy(out[:], base[:])
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		out[secretbox.NonceSize-8+i] ^= seqBytes[i]
	}
	return out
}

func buildC2SAAD(domain string, clientSalt []byte) []byte {
	aad := make([]byte, 0, len("CPQ2-C2S:")+len(domain)+1+len(clientSalt))
	aad = append(aad, "CPQ2-C2S:"...)
	aad = append(aad, domain...)
	aad = append(aad, 0)
	aad = append(aad, clientSalt...)
	return aad
}

func buildS2CAAD(domain string, clientSalt, serverSalt, ek []byte) []byte {
	aad := make([]byte, 0, len("CPQ2-S2C:")+len(domain)+1+len(clientSalt)+len(serverSalt)+len(ek))
	aad = append(aad, "CPQ2-S2C:"...)
	aad = append(aad, domain...)
	aad = append(aad, 0)
	aad = append(aad, clientSalt...)
	aad = append(aad, serverSalt...)
	aad = append(aad, ek...)
	return aad
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
