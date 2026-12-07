package compat_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/no-way-labs/cauldron/internal/covenant"
	"github.com/no-way-labs/cauldron/internal/omen"
	"github.com/no-way-labs/cauldron/internal/sigcrypto"
)

func TestLegacyV1ClassicalArtifactsAreRejected(t *testing.T) {
	for _, name := range []string{"covenant-zig-host.json", "covenant-go-host.json"} {
		t.Run(name, func(t *testing.T) {
			data := readInteropFixture(t, name)
			result, err := covenant.VerifyArtifact(data)
			if err == nil && result.Valid {
				t.Fatalf("legacy Ed25519 covenant %s was accepted by v2 ML-DSA-87 verifier", name)
			}
		})
	}
	for _, name := range []string{"omen-zig-host.json", "omen-go-host.json"} {
		t.Run(name, func(t *testing.T) {
			data := readInteropFixture(t, name)
			result, err := omen.VerifyArtifact(data)
			if err == nil && result.Valid {
				t.Fatalf("legacy Ed25519 omen %s was accepted by v2 ML-DSA-87 verifier", name)
			}
		})
	}
}

func TestV2PostQuantumArtifactsVerifyAndDetectTampering(t *testing.T) {
	alice, err := sigcrypto.DeriveIdentity([]byte("v2-alice"))
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	bob, err := sigcrypto.DeriveIdentity([]byte("v2-bob"))
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()

	// Covenant v2 artifact round-trip + tamper check.
	covHash, sorted, err := sigcrypto.CovenantRosterHash([]sigcrypto.CovenantMember{
		{Nick: "alice", PublicKey: alice.Public()},
		{Nick: "bob", PublicKey: bob.Public()},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyMap := map[sigcrypto.PublicKey]*sigcrypto.KeyPair{
		alice.Public(): &alice,
		bob.Public():   &bob,
	}
	signedMembers := make([]covenant.SignedMember, len(sorted))
	for i, m := range sorted {
		sig, signErr := sigcrypto.SignCovenantRoster(keyMap[m.PublicKey], covHash)
		if signErr != nil {
			t.Fatal(signErr)
		}
		signedMembers[i] = covenant.SignedMember{Nick: m.Nick, PublicKey: m.PublicKey, Signature: sig}
	}
	covBytes, err := covenant.BuildArtifact(covenant.Artifact{
		Version: "2.0.0", GroupName: "pq-team", CreatedAt: 1796600000,
		RosterHash: covHash, Members: signedMembers, MemberCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	covRes, err := covenant.VerifyArtifact(covBytes)
	if err != nil || !covRes.Valid || covRes.MemberCount != 2 {
		t.Fatalf("v2 covenant verify failed: valid=%v err=%v", covRes.Valid, err)
	}
	tamperedCov := bytes.Replace(covBytes, []byte(`"nick":"alice"`), []byte(`"nick":"mallory"`), 1)
	if res, vErr := covenant.VerifyArtifact(tamperedCov); vErr == nil && res.Valid {
		t.Fatal("tampered v2 covenant remained valid")
	}

	// Omen v2 artifact round-trip + tamper check.
	roster := []omen.Peer{
		{Slot: 0, Nick: "alice", PublicKey: alice.Public()},
		{Slot: 1, Nick: "bob", PublicKey: bob.Public()},
	}
	omenHash, err := sigcrypto.OmenRosterHash([]sigcrypto.OmenPeer{
		{Slot: 0, Nick: "alice", PublicKey: alice.Public()},
		{Slot: 1, Nick: "bob", PublicKey: bob.Public()},
	})
	if err != nil {
		t.Fatal(err)
	}
	var blindA, blindB [32]byte
	blindA[0] = 1
	blindB[0] = 2
	commA := sigcrypto.MakeCommitment(0, blindA)
	commB := sigcrypto.MakeCommitment(1, blindB)
	sigA, err := sigcrypto.SignOmenCommitment(&alice, omenHash, commA)
	if err != nil {
		t.Fatal(err)
	}
	sigB, err := sigcrypto.SignOmenCommitment(&bob, omenHash, commB)
	if err != nil {
		t.Fatal(err)
	}
	omenBytes, err := omen.BuildArtifact(omen.Artifact{
		Version: "2.0.0", Timestamp: 1796600000, Question: "Upgrade to PQ?",
		Options: []string{"yes", "no"}, VoterCount: 2, RosterHash: omenHash, Roster: roster,
		Commitments: []omen.Commitment{
			{Slot: 0, Commitment: commA, Signature: sigA},
			{Slot: 1, Commitment: commB, Signature: sigB},
		},
		Reveals:       []omen.Reveal{{Vote: 1, Blinding: blindB}, {Vote: 0, Blinding: blindA}},
		Counts:        []uint32{1, 1},
		Winner:        "yes",
		HostPublicKey: alice.Public(),
	}, &alice)
	if err != nil {
		t.Fatal(err)
	}
	omenRes, err := omen.VerifyArtifact(omenBytes)
	if err != nil || !omenRes.Valid || omenRes.VoterCount != 2 {
		t.Fatalf("v2 omen verify failed: valid=%v err=%v", omenRes.Valid, err)
	}
	tamperedOmen := append([]byte(nil), omenBytes...)
	marker := []byte(`"host_signature":"`)
	pos := bytes.LastIndex(tamperedOmen, marker)
	idx := pos + len(marker)
	if tamperedOmen[idx] == '0' {
		tamperedOmen[idx] = '1'
	} else {
		tamperedOmen[idx] = '0'
	}
	if res, vErr := omen.VerifyArtifact(tamperedOmen); vErr == nil && res.Valid {
		t.Fatal("tampered v2 omen host signature remained valid")
	}
}

func readInteropFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "interop", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
