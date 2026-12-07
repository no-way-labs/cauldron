package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/no-way-labs/cauldron/internal/sigcrypto"
)

func TestPQSignCLIRoundTrip(t *testing.T) {
	kp, err := sigcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer kp.Zero()
	seed, err := kp.Seed()
	if err != nil {
		t.Fatal(err)
	}
	pub := kp.Public()

	dir := t.TempDir()
	archive := filepath.Join(dir, "seance-linux-amd64.tar.gz")
	pubFile := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(archive, []byte("tarball-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubFile, []byte(hex.EncodeToString(pub[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(seedEnvVar, hex.EncodeToString(seed[:]))
	if code := run([]string{"sign", archive}); code != 0 {
		t.Fatalf("sign exit = %d, want 0", code)
	}
	if code := run([]string{"verify", archive, "--pubkey", pubFile}); code != 0 {
		t.Fatalf("verify exit = %d, want 0", code)
	}

	// Tamper archive and expect failure.
	if err := os.WriteFile(archive, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", archive, "--pubkey", pubFile}); code == 0 {
		t.Fatal("tampered archive verified")
	}
}
