package compat_test

import (
	"bytes"
	"testing"

	"github.com/no-way-labs/cauldron/internal/secretbox"
	"github.com/no-way-labs/cauldron/internal/sigcrypto"
)

func TestCNSA2V2DeterministicPrimitives(t *testing.T) {
	password := []byte("compat-v2-password")
	keys := make(map[string]secretbox.Key, 4)
	for name, salt := range map[string]string{
		"mitt_key":     secretbox.MittSalt,
		"seance_key":   secretbox.SeanceSalt,
		"omen_key":     secretbox.OmenSalt,
		"covenant_key": secretbox.CovenantSalt,
	} {
		key, err := secretbox.Derive(password, salt)
		if err != nil {
			t.Fatal(err)
		}
		defer secretbox.ZeroKey(&key)
		for otherName, otherKey := range keys {
			if key == otherKey {
				t.Fatalf("domain separation failed between %s and %s", name, otherName)
			}
		}
		keys[name] = key
	}

	alice, err := sigcrypto.DeriveIdentity([]byte("alice identity"))
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	aliceAgain, err := sigcrypto.DeriveIdentity([]byte("alice identity"))
	if err != nil {
		t.Fatal(err)
	}
	defer aliceAgain.Zero()
	if alice.Public() != aliceAgain.Public() {
		t.Fatal("deterministic ML-DSA-87 identity derivation is not reproducible")
	}

	bob, err := sigcrypto.DeriveIdentity([]byte("bob identity"))
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	if alice.Public() == bob.Public() {
		t.Fatal("distinct identity passphrases produced identical ML-DSA-87 keys")
	}

	mittKey := keys["mitt_key"]
	var nonce [secretbox.NonceSize]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	aad := []byte("cauldron-v2-aad")
	box, err := secretbox.SealWithNonceAAD(&mittKey, []byte("cauldron post-quantum"), nonce, aad)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := secretbox.OpenAAD(&mittKey, box, aad)
	if err != nil || !bytes.Equal(plain, []byte("cauldron post-quantum")) {
		t.Fatalf("AES-256-GCM open = %q, %v", plain, err)
	}
	if _, err := secretbox.OpenAAD(&mittKey, box, []byte("wrong-aad")); err == nil {
		t.Fatal("AES-256-GCM accepted mismatched AAD")
	}

	var blindA, blindB [32]byte
	for i := range blindA {
		blindA[i] = byte(i)
		blindB[i] = byte(0xa0 + i)
	}
	commitmentA := sigcrypto.MakeCommitment(1, blindA)
	commitmentB := sigcrypto.MakeCommitment(0, blindB)
	if commitmentA == commitmentB {
		t.Fatal("distinct SHA-512 commitments collided")
	}

	rosterHash, err := sigcrypto.OmenRosterHash([]sigcrypto.OmenPeer{
		{Slot: 0, Nick: "alice", PublicKey: alice.Public()},
		{Slot: 1, Nick: "bob", PublicKey: bob.Public()},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Deterministic FIPS 204 ML-DSA-87 signatures must be reproducible and
	// domain-separated across contexts.
	var commitMsg [2 * sigcrypto.HashSize]byte
	copy(commitMsg[:sigcrypto.HashSize], rosterHash[:])
	copy(commitMsg[sigcrypto.HashSize:], commitmentA[:])
	sig1, err := alice.SignDeterministicWithContext(commitMsg[:], sigcrypto.ContextOmenCommitment)
	if err != nil {
		t.Fatal(err)
	}
	sig2, err := alice.SignDeterministicWithContext(commitMsg[:], sigcrypto.ContextOmenCommitment)
	if err != nil {
		t.Fatal(err)
	}
	if sig1 != sig2 {
		t.Fatal("deterministic ML-DSA-87 signatures differed")
	}
	if !sigcrypto.VerifyOmenCommitment(alice.Public(), rosterHash, commitmentA, sig1) {
		t.Fatal("valid ML-DSA-87 commitment signature rejected")
	}
	if sigcrypto.VerifyWithContext(alice.Public(), commitMsg[:], sig1, sigcrypto.ContextCovenantRoster) {
		t.Fatal("ML-DSA-87 signature verified across mismatched FIPS 204 context")
	}

	covenantHash, _, err := sigcrypto.CovenantRosterHash([]sigcrypto.CovenantMember{
		{Nick: "alice", PublicKey: alice.Public()},
		{Nick: "bob", PublicKey: bob.Public()},
	})
	if err != nil {
		t.Fatal(err)
	}
	covenantSig, err := sigcrypto.SignCovenantRoster(&alice, covenantHash)
	if err != nil {
		t.Fatal(err)
	}
	if !sigcrypto.VerifyCovenantRoster(alice.Public(), covenantHash, covenantSig) {
		t.Fatal("valid ML-DSA-87 covenant signature rejected")
	}
}
