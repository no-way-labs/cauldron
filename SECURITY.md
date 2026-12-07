# Security

Cauldron is a collection of small peer-to-peer command-line tools. It has not
received a formal external security audit. This document describes the v2
post-quantum protocols (aligned with NSA CNSA 2.0 and NSA Cybersecurity
Advisory PP-26-4956) and their remaining limits so you can decide whether they
fit your threat model.

## Shared design (v2 CNSA 2.0 Post-Quantum)

- **Transport:** hosts bind only to `127.0.0.1`. For public sessions they spawn
  the external [`bore`](https://github.com/ekzhang/bore) client, which forwards
  TCP through the third-party `bore.pub` relay.
- **Post-quantum forward-secret key exchange:** every peer connection in `mitt`,
  `seance`, `omen`, and `covenant` begins with a mutually PSK-authenticated
  ephemeral **ML-KEM-1024** (NIST FIPS 203) handshake (`internal/pqsession`).
  Handshake messages are encrypted with single-use **AES-256-GCM** keys derived
  via **HKDF-SHA-512** from a fresh 256-bit salt and the Argon2id-stretched
  shared password. Directional session keys (`c2s` and `s2c`) and 96-bit base
  IVs are derived from `ML-KEM-1024 shared secret || PSK` and the SHA-512
  handshake transcript hash. Ephemeral decapsulation keys are discarded
  immediately after the handshake, providing post-quantum forward secrecy
  against "Harvest Now, Decrypt Later" (HNDL) attacks.
- **Symmetric encryption and header authentication:** **AES-256-GCM** (FIPS 197
  / SP 800-38D) with directional RFC 8446-style counter-XOR 96-bit nonces
  (rejecting replays, reorders, and reflections). Every `seance`/`omen`/`covenant`
  frame binds its header fields (`type`, `timestamp`, `sender`, `payload_len`)
  as AEAD associated data (AAD). `mitt` encrypts metadata (filename and payload
  length) inside the ML-KEM-1024 session and binds both fields as AAD on the
  file payload.
- **Password KDF and entropy:** shared passwords are stretched with Argon2id
  (64 MiB memory, 3 iterations, 4 lanes) using app-specific 16-byte v2 salts.
  Generated room passwords contain six independently selected words from the
  bundled 787-word list plus 32 bits of hex randomness (~89.7 bits of entropy).
  User-supplied passwords should maintain high entropy.
- **Post-quantum identities and signatures:** `omen` and `covenant` use
  **ML-DSA-87** (NIST FIPS 204, Category 5) with explicit FIPS 204 domain
  separation context strings and **SHA-512** (FIPS 180-4) for commitments,
  roster hashes, and artifact digests. Legacy v1 Ed25519 artifacts are strictly
  rejected.
- **Outbound HTTPS (`familiar`):** `familiar` enforces **TLS 1.3**
  (`MinVersion: tls.VersionTLS13`) and restricts key exchange strictly to
  post-quantum ML-KEM hybrid groups (`SecP384r1MLKEM1024`, `X25519MLKEM768`,
  `SecP256r1MLKEM768`), rejecting TLS 1.2 and classical-only handshakes.
- **Post-quantum release signing:** release archives ship with **SHA-512**
  sidecars and detached **ML-DSA-87** signatures (`.mldsa87.sig`) generated and
  verified by `cmd/pqsign` (binding archive filename and SHA-512 digest under
  context `cauldron-v2-release-artifact`).
- **Resource limits:** listeners cap frames (4 MiB), artifacts (8 MiB),
  participants, and concurrent work; `seance`/`omen`/`covenant` each admit at
  most 32 concurrent unauthenticated handshakes, and stalled handshakes or
  transfers have deadlines.
- **Memory handling:** owned sensitive slices, seeds, and keys are overwritten
  when practical. This is best effort only. Go may copy values in stacks, heap
  growth, library internals, or garbage-collector-managed memory, so Cauldron
  cannot guarantee complete erasure.
- **Terminal output:** protocol text is rendered without stripping ANSI/control
  sequences. A malicious room participant, host, or artifact can emit terminal
  escape sequences through messages, nicknames, questions, options, or
  metadata. Use these tools only with trusted participants/artifacts in a
  terminal whose escape-sequence behavior you understand.

## What the encryption protects

An observer or relay without the shared password cannot decrypt, replay,
reorder, or alter encrypted payloads or frame headers. Because every connection
performs an ephemeral ML-KEM-1024 key exchange, later compromise of the room
password does not allow decryption of previously recorded traffic.

An active or passive attacker who captures the initial `CPQ2` handshake can
still test candidate room passwords offline against the Argon2id + AES-256-GCM
ClientHello tag. Use generated room passwords (~89.7 bits) or equivalent
high-entropy secrets, share them through a separate trusted channel, and prefer
environment variables over command-line flags.

Omen and covenant public keys also expose an offline verifier for deterministic
identity passphrases: an attacker can run Argon2id + ML-DSA-87 key derivation
on guesses and compare with a published roster key. Use strong, unique identity
passphrases.

## Metadata visibility

Even with v2 encryption and AAD binding:

- The shared `seance`/`omen`/`covenant` envelope exposes message type,
  timestamp, sender nickname, and payload length in clear, though all four are
  authenticated via AES-256-GCM AAD so an active relay cannot modify them.
- `mitt` encrypts the filename inside the ML-KEM-1024 session, so the relay
  sees only ciphertext sizes and timing.
- The relay and network observers still see endpoint addresses, timing,
  duration, and traffic volume.

## App-specific guarantees and limits

### Mitt

Metadata (filename and size), file contents, and the delivery acknowledgment
are all encrypted and authenticated inside a per-transfer ML-KEM-1024 +
AES-256-GCM session. Filenames are hidden from the relay and bound to the
payload via AAD. The receiver sanitizes names, creates files exclusively with
mode `0600`, and chooses collision suffixes atomically. The implementation
buffers one complete payload for one-shot AEAD and enforces a hard 1 GiB cap
(100 MiB by default).

### Seance

Chat contents are encrypted per peer connection under ephemeral ML-KEM-1024 +
AES-256-GCM keys and are not persisted by Cauldron. The host decrypts each
peer's frame and re-encrypts it for other peers using each recipient's own
session key and the host-resolved authenticated sender nickname, preventing
peer-to-peer header spoofing. The host can still observe, omit, reorder, or
selectively relay messages across peers and can deny service. Nicknames are
room labels, not cryptographic identities.

Bot mode retains at most 10,000 received events in process memory and exposes
them on an unauthenticated HTTP API bound to loopback. The API rejects
non-loopback Host headers and cross-site browser Origin/fetch metadata, and
marks responses `Cache-Control: no-store`. Any local non-browser process able to
connect to that port can still read events, send messages, or disconnect the bot
client; loopback binding is not per-user authentication.

### Familiar

Familiar sends seance conversation context to Anthropic's API over TLS 1.3 with
post-quantum ML-KEM hybrid key exchange enforced. Enabling it means messages
are no longer confined to the room participants and bore transport; Anthropic's
service terms and retention policy also apply. Familiar reads
`ANTHROPIC_API_KEY` from the environment and does not intentionally persist it.

### Covenant

Each member signs the canonical SHA-512 roster hash with ML-DSA-87 (FIPS 204
context `cauldron-v2-covenant-roster`). Verification rejects duplicate
keys/JSON members, stale counts, noncanonical ordering, hash mismatches, legacy
v1 Ed25519 artifacts, and bad signatures. Altering a nickname or public key
breaks the roster signatures.

Member signatures bind only the roster hash. They do **not** bind `group_name`,
`created_at`, `session_id`, or `covenant_version`; those metadata fields can be
relabeled without invalidating the member signatures. Compare full SHA-512
public-key fingerprints from `covenant members` through an authenticated
out-of-band channel; abbreviated prefixes in console output are only visual
labels.

### Omen

Omen verifies that, for the artifact's recorded roster:

- every roster slot has exactly one valid ML-DSA-87 signed SHA-512 commitment;
- every reveal opens exactly one commitment and every commitment is opened;
- choices are valid and the tally/winner match the reveals; and
- the host ML-DSA-87 signature (context `cauldron-v2-omen-artifact`)
  authenticates the SHA-512 digest of the serialized artifact prefix.

This provides internal consistency, not anonymity or real-world eligibility.
Omen v2 remains **linkable**: a reveal contains the vote and blinding value, so
anyone can recompute its SHA-512 commitment and map it to the signed roster
slot/public key. Reveal shuffling does not hide that mapping.

Without `--roster`, anyone with the room password (including the host) can
create multiple identities. With `--roster`, the live Go implementation
strictly verifies a v2 covenant and admits each roster key at most once, but
the saved omen artifact does not contain a cryptographic link to that covenant.
Voter commitment signatures bind the roster hash and commitment, not the
session ID, question, or options.

## Endpoint compromise

Cauldron assumes the endpoint machines are trusted. Malware or another process
with sufficient access can read passphrases, API keys, plaintext, or process
memory and can impersonate that endpoint. Cryptography does not protect against
that threat.

## Reporting vulnerabilities

Open a GitHub issue with impact and reproduction details, omitting live secrets.
For a vulnerability whose public disclosure would put users at immediate risk,
use GitHub's private vulnerability-reporting mechanism if it is available for the
repository.
