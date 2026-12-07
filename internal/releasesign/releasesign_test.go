package releasesign

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/no-way-labs/cauldron/internal/sigcrypto"
)

func TestSignAndVerifyFileRoundTripAndTamperRejection(t *testing.T) {
	kp, err := sigcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer kp.Zero()

	other, err := sigcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()

	dir := t.TempDir()
	archive := filepath.Join(dir, "mitt-macos-aarch64.tar.gz")
	if err := os.WriteFile(archive, []byte("release-archive-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	sigData, err := SignFile(archive, &kp)
	if err != nil {
		t.Fatal(err)
	}

	env, err := VerifyFile(archive, sigData, kp.Public())
	if err != nil {
		t.Fatalf("valid release signature rejected: %v", err)
	}
	if env.Algorithm != Algorithm || env.Filename != "mitt-macos-aarch64.tar.gz" {
		t.Fatalf("unexpected envelope: %#v", env)
	}

	// Wrong public key must fail.
	if _, err := VerifyFile(archive, sigData, other.Public()); err == nil {
		t.Fatal("wrong public key accepted")
	}

	// Renamed file must fail (filename is bound).
	renamed := filepath.Join(dir, "omen-macos-aarch64.tar.gz")
	if err := os.WriteFile(renamed, []byte("release-archive-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(renamed, sigData, kp.Public()); err == nil {
		t.Fatal("swapped filename accepted")
	}

	// Modified archive bytes must fail.
	if err := os.WriteFile(archive, []byte("tampered-archive-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(archive, sigData, kp.Public()); err == nil {
		t.Fatal("tampered archive accepted")
	}
}
