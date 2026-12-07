package secretbox

import (
	"bytes"
	"testing"
)

func TestSaltsAreExactLength(t *testing.T) {
	for name, salt := range map[string]string{
		"mitt": MittSalt, "seance": SeanceSalt, "omen": OmenSalt,
		"covenant": CovenantSalt, "identity": IdentityV3Salt,
	} {
		if len(salt) != 16 {
			t.Fatalf("%s salt has length %d", name, len(salt))
		}
	}
}

func TestDetachedRoundTripAndAAD(t *testing.T) {
	key, err := Derive([]byte("compat-password"), MittSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer ZeroKey(&key)

	var nonce [NonceSize]byte
	for i := range nonce {
		nonce[i] = byte(i)
	}
	aad := []byte("header-binding")
	box, err := SealWithNonceAAD(&key, []byte("cauldron post-quantum"), nonce, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(box.Tag) != TagSize || len(box.Ciphertext) != len("cauldron post-quantum") {
		t.Fatalf("unexpected detached lengths: tag=%d ciphertext=%d", len(box.Tag), len(box.Ciphertext))
	}
	got, err := OpenAAD(&key, box, aad)
	if err != nil {
		t.Fatal(err)
	}
	defer Zero(got)
	if !bytes.Equal(got, []byte("cauldron post-quantum")) {
		t.Fatalf("plaintext mismatch: %q", got)
	}

	if _, err := OpenAAD(&key, box, []byte("tampered-header")); err == nil {
		t.Fatal("tampered AAD authenticated")
	}

	box.Tag[0] ^= 1
	if _, err := OpenAAD(&key, box, aad); err == nil {
		t.Fatal("tampered tag authenticated")
	}
}
