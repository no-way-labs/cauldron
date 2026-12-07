// Command pqsign generates ML-DSA-87 release signing keys, signs Cauldron
// release archives with ML-DSA-87 + SHA-512, and verifies detached signatures.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/no-way-labs/cauldron/internal/cli"
	"github.com/no-way-labs/cauldron/internal/releasesign"
	"github.com/no-way-labs/cauldron/internal/secretbox"
	"github.com/no-way-labs/cauldron/internal/sigcrypto"
)

const seedEnvVar = "CAULDRON_RELEASE_MLDSA87_SEED"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 0
	}
	switch args[0] {
	case "-h", "--help":
		printUsage()
		return 0
	case "keygen":
		return runKeygen(args[1:])
	case "sign":
		return runSign(args[1:])
	case "verify":
		return runVerify(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", args[0])
		printUsage()
		return 1
	}
}

func runKeygen(args []string) int {
	var pubOut string
	flags := map[string]cli.Option{
		"--pub-out": {TakesValue: true, Apply: func(value string) error { pubOut = value; return nil }},
	}
	if err := cli.Parse(args, flags, func(value string) error {
		return fmt.Errorf("unexpected argument %s", value)
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	kp, err := sigcrypto.GenerateIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fatal: generate ML-DSA-87 key: %v\n", err)
		return 1
	}
	defer kp.Zero()
	seed, err := kp.Seed()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fatal: read seed: %v\n", err)
		return 1
	}
	defer secretbox.Zero(seed[:])
	pub := kp.Public()
	fp := sigcrypto.Fingerprint(pub)
	pubHex := hex.EncodeToString(pub[:])
	if pubOut != "" {
		if err := os.WriteFile(pubOut, []byte(pubHex+"\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Error: write public key: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "Public key written to: %s\n", pubOut)
	}
	fmt.Fprintf(os.Stdout, "CAULDRON_RELEASE_MLDSA87_SEED=%x\n", seed)
	fmt.Fprintf(os.Stderr, "Algorithm:   %s\n", releasesign.Algorithm)
	fmt.Fprintf(os.Stderr, "Fingerprint: sha512:%x\n", fp)
	if pubOut == "" {
		fmt.Fprintf(os.Stderr, "Public key:  %s\n", pubHex)
	}
	return 0
}

func runSign(args []string) int {
	var outPath string
	var files []string
	flags := map[string]cli.Option{
		"--out": {TakesValue: true, Apply: func(value string) error { outPath = value; return nil }},
	}
	if err := cli.Parse(args, flags, func(value string) error {
		files = append(files, value)
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "Error: at least one file path is required")
		return 1
	}
	if outPath != "" && len(files) != 1 {
		fmt.Fprintln(os.Stderr, "Error: --out can only be used with a single input file")
		return 1
	}
	seedHex, ok := os.LookupEnv(seedEnvVar)
	if !ok || strings.TrimSpace(seedHex) == "" {
		fmt.Fprintf(os.Stderr, "Error: %s environment variable is required\n", seedEnvVar)
		return 1
	}
	kp, err := releasesign.ParseSeedHex(seedHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	defer kp.Zero()

	for _, file := range files {
		sigData, err := releasesign.SignFile(file, &kp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error signing %s: %v\n", file, err)
			return 1
		}
		target := outPath
		if target == "" {
			target = file + ".mldsa87.sig"
		}
		if err := os.WriteFile(target, sigData, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing %s: %v\n", target, err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "Signed %s -> %s\n", file, target)
	}
	return 0
}

func runVerify(args []string) int {
	var sigPath, pubPath, pubHex string
	var files []string
	flags := map[string]cli.Option{
		"--sig":        {TakesValue: true, Apply: func(value string) error { sigPath = value; return nil }},
		"--pubkey":     {TakesValue: true, Apply: func(value string) error { pubPath = value; return nil }},
		"--pubkey-hex": {TakesValue: true, Apply: func(value string) error { pubHex = value; return nil }},
	}
	if err := cli.Parse(args, flags, func(value string) error {
		files = append(files, value)
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if len(files) != 1 {
		fmt.Fprintln(os.Stderr, "Error: exactly one file path is required")
		return 1
	}
	file := files[0]
	if sigPath == "" {
		sigPath = file + ".mldsa87.sig"
	}
	if pubPath != "" && pubHex != "" {
		fmt.Fprintln(os.Stderr, "Error: specify only one of --pubkey or --pubkey-hex")
		return 1
	}
	if pubPath == "" && pubHex == "" {
		fmt.Fprintln(os.Stderr, "Error: --pubkey <file> or --pubkey-hex <hex> is required")
		return 1
	}
	if pubPath != "" {
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading public key %s: %v\n", pubPath, err)
			return 1
		}
		pubHex = string(raw)
	}
	expectedPub, err := releasesign.ParsePublicKeyHex(pubHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	sigData, err := os.ReadFile(sigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading signature %s: %v\n", sigPath, err)
		return 1
	}
	env, err := releasesign.VerifyFile(file, sigData, expectedPub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Verification FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "OK: %s verified (%s, sha512:%s)\n", env.Filename, env.Algorithm, env.SHA512[:16])
	return 0
}

func printUsage() {
	fmt.Fprint(os.Stderr, `Usage: pqsign <command> [options]

Commands:
  keygen [--pub-out <file>]                               Generate ML-DSA-87 release signing keypair
  sign <file...> [--out <sig-file>]                       Sign release artifact(s) using CAULDRON_RELEASE_MLDSA87_SEED
  verify <file> [--sig <sig-file>] --pubkey <pub-file>    Verify ML-DSA-87 release signature
`)
}
