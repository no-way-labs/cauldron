# Changelog

Notable changes to all Cauldron applications are recorded here.

## Unreleased — v2 Post-Quantum Cryptography (CNSA 2.0 / NSA PP-26-4956)

### Breaking changes

- Migrated all peer-to-peer wire protocols (`mitt`, `seance`, `omen`, `covenant`)
  and signed artifacts (`omen`, `covenant`) to v2 post-quantum cryptography;
  v2 clients/servers do not interoperate with legacy v1 classical builds, and
  v2 verifiers strictly reject legacy Ed25519 artifacts.

### Security & Cryptography

- Replaced Ed25519 + BLAKE2b-256 with **ML-DSA-87** (NIST FIPS 204, via
  `filippo.io/mldsa`) with domain-separated FIPS 204 contexts and **SHA-512**
  (FIPS 180-4) in `internal/sigcrypto`, `omen`, and `covenant`.
- Added ephemeral PSK-authenticated **ML-KEM-1024** (NIST FIPS 203, Go stdlib
  `crypto/mlkem`) + **HKDF-SHA-512** forward-secret session handshakes
  (`internal/pqsession`) across `mitt`, `seance`, `omen`, and `covenant`.
- Replaced XChaCha20-Poly1305 with **AES-256-GCM** using RFC 8446 directional
  counter-XOR nonces and AAD-authenticated frame headers; `mitt` now encrypts
  filenames inside the PQ session and authenticates filename + size via AAD;
  `seance` re-encrypts relayed chat frames per peer with the resolved
  authenticated sender nick.
- Raised generated room password entropy from ~35.5 bits to ~89.7 bits
  (6 words + 32-bit hex suffix in `ident.GeneratePassword`).
- Hardened `familiar` outbound HTTPS client to enforce **TLS 1.3** and
  post-quantum ML-KEM hybrid key exchanges only (`SecP384r1MLKEM1024`,
  `X25519MLKEM768`, `SecP256r1MLKEM768`).
- Added CNSA 2.0 **ML-DSA-87** + **SHA-512** release signing (`internal/releasesign`,
  `cmd/pqsign`) and wired `.github/workflows/release.yml` to sign every release
  archive and emit `.mldsa87.sig` and `.sha512` sidecars.

## Unreleased — Go port

### Changed

- Reimplemented mitt, seance, familiar, omen, and covenant in Go 1.26 while
  preserving the published v1 network protocols, cryptographic parameters,
  artifact encodings, command surfaces, and release archive names.
- Replaced the Zig build with Go builds, dual-OS race-tested CI, native fuzz
  smoke tests, pinned static analysis/vulnerability tools, and static
  cross-compiled release binaries.
- Moved stable mitt and familiar documentation under `docs/` and retired the
  legacy Zig source tree.
- Corrected all claims that omen v1 provides anonymous voting. Reveals are
  directly linkable to signed roster slots.
- Relicensed the project under MIT at the owner's direction, resolving the
  pre-existing mismatch with the README and Homebrew formulas. Release
  automation also replaces Omen's stale anonymity claim in its formula
  description.

### Added

- Strict covenant and omen JSON/artifact verification, including duplicate-key,
  canonical-order, complete-slot, stale-count, signature, reveal-bijection,
  tally, and winner checks.
- Strict covenant-roster enforcement for live restricted omen votes.
- Bounded seance bot-message retention and event-driven long polling.
- Environment-variable secret inputs, graceful SIGINT/SIGTERM shutdown, bounded
  frame/artifact/request sizes, and handshake/write deadlines.
- Project and pinned Go dependency notices in every release archive.
- Deterministic compatibility vectors and live Zig/Go cross-implementation test
  coverage captured before decommissioning the legacy implementation.

### Fixed

- Made seance peer admission and nickname collision resolution atomic.
- Made mitt receive concurrency/rate limits effective and filename collision
  saves exclusive and race-safe.
- Prevented malformed or adversarial ceremony artifacts from being accepted via
  duplicate fields, missing slots, duplicate identities/options, or stale
  derived values.
- Made tunnel startup and teardown bounded and drained child output
  concurrently, with synchronized status snapshots during reconnects.
- Isolated slow or failed peers in seance, covenant, and omen so one blocked
  connection cannot pin a relay slot or serially consume every ceremony
  participant's write deadline.

### Security

- Documented that v1 cleartext frame headers and mitt filenames are not bound as
  AEAD associated data, that Go memory clearing is best effort, and that
  Familiar sends conversation context to Anthropic.
- Documented that untrusted protocol/artifact text can carry terminal control
  sequences because v1-compatible display output is not escape-filtered.
- Documented the exact limits of covenant member signatures and omen voter
  signatures, self-contained roster eligibility, offline password attacks, and
  endpoint compromise.

## mitt 0.4.1 — 2025-12-03

### Fixed

- Improved bore port-conflict detection via stderr monitoring.
- Added automatic retry with a random port when a requested bore port is
  unavailable.
- Improved tunnel failure diagnostics.

## mitt 0.4.0 — 2025-12-03

### Added

- Added `--bore-port` to request a specific remote bore port.
- Added bore-port input validation.

## mitt 0.3.0 — 2025-12-02

### Fixed

- Fixed `--text` parsing so literal text no longer requires a positional file.

## mitt 0.2.0

- Initial public release with XChaCha20-Poly1305 transfer encryption, Argon2id
  password derivation, bore tunneling, filters, and file/stdin/text payloads.
