# Mitt v2 post-quantum wire protocol

This document specifies the v2 post-quantum `mitt` wire protocol (CNSA 2.0
aligned). All integers are unsigned big-endian values. The protocol runs over
one TCP connection per transfer.

## 1. Ephemeral ML-KEM-1024 Handshake (`CPQ2`)

Both sides derive a 32-byte PSK from the shared room password:

```text
PSK = Argon2id(password, salt="mitt-v2-pq-salt!", time=3,
               memory=65536 KiB, lanes=4, output=32 bytes)
```

1. **ClientHello (1,620 bytes):**
   - `magic`: `"CPQ2"` (4 bytes)
   - `client_salt`: 32 random bytes
   - Client generates an ephemeral ML-KEM-1024 keypair `(dk, ek)` (`ek` = 1,568 bytes).
   - Derives single-use handshake key and 96-bit nonce via `HKDF-SHA-512(PSK, client_salt, "CPQ2-hs-c2s:mitt-v2")`.
   - Encrypts `ek` with AES-256-GCM using AAD `"CPQ2-C2S:mitt-v2\x00" || client_salt`.
   - Sends `magic || client_salt || tag (16B) || ct_ek (1568B)`.

2. **ServerHello (1,620 bytes):**
   - Server decrypts and authenticates `ek` before running ML-KEM.
   - Generates 32-byte `server_salt` and runs `ss, kem_ct = ML-KEM-1024.Encapsulate(ek)`.
   - Derives single-use key/nonce via `HKDF-SHA-512(PSK, client_salt || server_salt, "CPQ2-hs-s2c:mitt-v2")`.
   - Encrypts `kem_ct` with AES-256-GCM using AAD `"CPQ2-S2C:mitt-v2\x00" || client_salt || server_salt || ek`.
   - Sends `magic || server_salt || tag (16B) || ct_kem (1568B)`.

3. **Session key derivation (`HKDF-SHA-512`):**
   - `transcript = SHA-512("CPQ2-transcript:mitt-v2\x00" || client_salt || server_salt || ek || kem_ct)`
   - `prk = HKDF-Extract(SHA-512, ss || PSK, transcript)`
   - `c2s_key (32B) || c2s_iv (12B) = HKDF-Expand(SHA-512, prk, "CPQ2-c2s:mitt-v2", 44)`
   - `s2c_key (32B) || s2c_iv (12B) = HKDF-Expand(SHA-512, prk, "CPQ2-s2c:mitt-v2", 44)`
   - Per-record nonces use RFC 8446 counter-XOR: `iv XOR (0x00000000 || u64_be(seq))`.

## 2. Encrypted Metadata and Payload

After the handshake, the sender writes two AES-256-GCM records under `c2s_key`:

1. **Metadata record (`seq = 0`, AAD = `"mitt-v2-meta"`):**
   - Plaintext: `filename_len (u16) || filename || payload_len (u64)`
   - Wire: `meta_len (u32) || nonce (12B) || tag (16B) || meta_ciphertext`
   - The receiver decrypts metadata, sanitizes the filename, and evaluates
     `--accept`, `--reject`, and `--max-size` before reading the payload.

2. **Payload record (`seq = 1`, AAD = `"mitt-v2-data:" || filename_len (u16) || filename || payload_len (u64)`):**
   - Wire: `nonce (12B) || tag (16B) || ciphertext (payload_len bytes)`

## 3. Authenticated Response

On a successful authenticated save/write, the receiver sends an AES-256-GCM
encrypted acknowledgment under `s2c_key` (`seq = 0`, AAD = `"mitt-v2-ack"`,
plaintext `0x00`):

- Wire: `nonce (12B) || tag (16B) || ciphertext (1 byte)`

Rejection paths close the connection without an acknowledgment; senders treat
EOF, timeout, decryption failure, or a nonzero byte as failure.

## Limits

- Sender filename field: 1–65,535 bytes.
- Receiver filename limit: 1,024 bytes, followed by strict sanitization.
- Hard payload cap: 1 GiB.
- Default receive cap: 100 MiB.
- Transfer deadline: 120 seconds at the receiver; 30 seconds at the sender by
  default.
