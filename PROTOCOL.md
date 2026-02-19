# Scrivault Protocol Specification

**Version:** 0.1.0
**Status:** Pre-audit draft
**Library:** `@scrivault/protocol`

## 1. Overview

The Scrivault protocol provides zero-knowledge encrypted communication between anonymous sources and authenticated journalists. All encryption and decryption occurs client-side. The server stores only ciphertext and cannot read message content, document content, or filenames.

The protocol is built on three primitives from libsodium:
- **XChaCha20-Poly1305** — Authenticated encryption (AEAD)
- **Argon2id** — Memory-hard key derivation
- **X25519 sealed-box** — Anonymous asymmetric encryption

## 2. Notation

| Symbol | Meaning |
|--------|---------|
| `||` | Concatenation |
| `K` | 256-bit symmetric key |
| `SK` | X25519 private key (32 bytes) |
| `PK` | X25519 public key (32 bytes) |
| `N` | Nonce (24 bytes) |
| `C` | Ciphertext |
| `T` | 128-bit Poly1305 authentication tag (included in ciphertext) |
| `AAD` | Additional Authenticated Data |

## 3. Passphrase Generation

Sources authenticate via a 12-word BIP39 mnemonic passphrase.

| Parameter | Value |
|-----------|-------|
| Entropy | 128 bits (16 bytes) |
| CSPRNG | `libsodium.randombytes_buf(16)` |
| Wordlist | BIP39 English (2048 words) |
| Word count | 12 |
| Checksum | BIP39 checksum (4 bits, part of the 12th word encoding) |
| Library | `@scure/bip39` v2.0.1 |

**Generation:**
1. Generate 16 bytes from CSPRNG
2. Convert to BIP39 mnemonic (128 bits entropy + 4 bits checksum = 132 bits = 12 words)
3. Display words to user; user writes them down on paper
4. Passphrase is never stored on any server

**Validation:**
- All 12 words must be in the BIP39 English wordlist
- BIP39 checksum must be valid

**Security:** 128-bit entropy provides ~3.4 x 10^38 possible passphrases. At 1 billion guesses/second, brute-force would take ~10^22 years.

## 4. Key Derivation (Argon2id)

Symmetric encryption keys are derived from passphrases using Argon2id (RFC 9106).

| Parameter | Value | Constant |
|-----------|-------|----------|
| Algorithm | Argon2id v1.3 | `crypto_pwhash_ALG_ARGON2ID13` |
| Output key length | 32 bytes (256 bits) | — |
| Salt length | 16 bytes | `crypto_pwhash_SALTBYTES` |
| Time cost (iterations) | 3 | `DEFAULT_OPS_LIMIT` |
| Memory cost | 67,108,864 bytes (64 MB) | `DEFAULT_MEM_LIMIT` |
| Parallelism | 1 (libsodium default) | — |

**Salt generation:** `libsodium.randombytes_buf(16)` — cryptographically random, unique per thread.

**Derivation:**
```
threadKey = Argon2id(passphrase, salt, opsLimit=3, memLimit=64MB, keyLen=32)
```

The salt MUST be stored alongside the ciphertext. Without it, the key cannot be re-derived and data is permanently unrecoverable.

**Password-based key derivation** for journalist private key storage uses the same function with the journalist's login password as the passphrase.

## 5. Symmetric Encryption (XChaCha20-Poly1305)

All message and document content is encrypted with XChaCha20-Poly1305 IETF AEAD.

| Parameter | Value | Constant |
|-----------|-------|----------|
| Key size | 32 bytes (256 bits) | `crypto_aead_xchacha20poly1305_ietf_KEYBYTES` |
| Nonce size | 24 bytes (192 bits) | `crypto_aead_xchacha20poly1305_ietf_NPUBBYTES` |
| Auth tag size | 16 bytes (128 bits) | `crypto_aead_xchacha20poly1305_ietf_ABYTES` |
| Ciphertext size | plaintext length + 16 bytes | — |
| AAD | Optional | Authenticated but not encrypted |

**Encryption:**
```
N = randombytes_buf(24)                              // random nonce
C = XChaCha20-Poly1305-Encrypt(plaintext, key, N, AAD)  // |C| = |P| + 16
output = (C, N)
```

**Decryption:**
```
P = XChaCha20-Poly1305-Decrypt(C, key, N, AAD)
```

Decryption fails (throws) if any of the following differ from encryption time: key, nonce, ciphertext bytes, or AAD.

**Nonce handling:** A new random 24-byte nonce is generated for every encryption operation. The 192-bit nonce space makes collision probability negligible even across billions of messages (birthday bound: ~2^96 messages before 50% collision probability).

## 6. Asymmetric Key Exchange (X25519 Sealed-Box)

Thread keys are shared with journalists using X25519 sealed-box encryption (anonymous sender pattern).

| Parameter | Value | Constant |
|-----------|-------|----------|
| Public key size | 32 bytes | `crypto_box_PUBLICKEYBYTES` |
| Private key size | 32 bytes | `crypto_box_SECRETKEYBYTES` |
| Sealed-box overhead | 48 bytes | `crypto_box_SEALBYTES` |
| Sealed output size | input length + 48 bytes | — |

**Keypair generation:**
```
(PK, SK) = crypto_box_keypair()
```

**Public key derivation from private:**
```
PK = crypto_scalarmult_base(SK)  // Curve25519 scalar multiplication
```

**Sealing (anonymous encryption):**
```
sealed = crypto_box_seal(threadKey, recipientPK)   // |sealed| = 32 + 48 = 80
```

Internally, `crypto_box_seal` generates an ephemeral X25519 keypair, performs key agreement with the recipient's public key, encrypts the payload, and prepends the ephemeral public key. The sender is anonymous — the recipient cannot determine who sealed the box.

**Unsealing:**
```
threadKey = crypto_box_seal_open(sealed, PK, SK)
```

Throws if the sealed box was not created for this keypair.

**Multi-recipient sealing:** When a source submits a tip, the thread key is sealed separately for each editor's public key. This produces one sealed-box per editor. Each editor can independently unseal to recover the thread key.

## 7. Private Key Storage

Journalist private keys are stored encrypted on the server.

**Encryption (at registration):**
```
passwordKey = Argon2id(password, salt, opsLimit=3, memLimit=64MB, keyLen=32)
(encryptedSK, nonce) = XChaCha20-Poly1305-Encrypt(SK, passwordKey)
store(encryptedSK, nonce, salt)  // Server stores only ciphertext
```

**Decryption (at login):**
```
passwordKey = Argon2id(password, salt, opsLimit=3, memLimit=64MB, keyLen=32)
SK = XChaCha20-Poly1305-Decrypt(encryptedSK, nonce, passwordKey)
PK = crypto_scalarmult_base(SK)
```

The server never sees the plaintext private key. If the journalist forgets their password, the private key is unrecoverable.

## 8. Document Hashing

Documents are hashed for integrity verification using SHA-256 via the Web Crypto API.

| Parameter | Value |
|-----------|-------|
| Algorithm | SHA-256 |
| Output (binary) | 32 bytes (256 bits) |
| Output (hex) | 64 lowercase hexadecimal characters |
| Implementation | `crypto.subtle.digest('SHA-256', data)` |

Hashes are computed on plaintext document bytes before encryption and stored alongside the encrypted document for integrity verification.

## 9. Blinded Thread IDs

Thread IDs are derived from the source's passphrase to prevent the server from linking a thread to a specific source.

```
blindedID = SHA-256(passphrase)
```

The server stores the blinded ID but cannot reverse it to determine the passphrase. Only someone who knows the passphrase can derive the thread ID and access the thread.

## 10. Provenance Hash Chain

Every significant event on a thread is recorded in an append-only, hash-chained log.

**Entry structure:**
```
entry = {
  sequence_num: integer (monotonically increasing per thread),
  event_type: string,
  event_data: JSON object,
  prev_hash: hex string (hash of previous entry, or "genesis" for first),
  entry_hash: hex string (computed)
}
```

**Hash computation:**
```
entry_hash = SHA-256(sequence_num || event_type || JSON(event_data) || prev_hash)
```

**Event types:** `thread_created`, `message_added`, `document_uploaded`, `status_changed`, `thread_assigned`, `thread_accessed`, `document_exported`

**Tamper detection:** Any modification to a historical entry changes its hash, which breaks the chain for all subsequent entries. Verification traverses the chain and recomputes each hash.

**Limitations:** The hash chain prevents retroactive modification but does not prevent the server from omitting entries (truncation attack). RFC 3161 timestamps from a third-party authority are planned to address this.

## 11. Protocol Flows

### Source Tip Submission

```
1. Generate passphrase = BIP39(randombytes(16))
2. Generate salt = randombytes(16)
3. Derive threadKey = Argon2id(passphrase, salt)
4. Derive blindedID = SHA-256(passphrase)
5. Encrypt message: (ciphertext, nonce) = Encrypt(message, threadKey)
6. Fetch editor public keys from server
7. For each editor PK: sealedKey = crypto_box_seal(threadKey, editorPK)
8. POST /api/tips { blindedID, ciphertext, nonce, salt, keyGrants: [{journalistID, sealedKey}] }
9. Display passphrase to source; source writes it down
```

### Journalist Decryption

```
1. Login with email + password
2. Receive encrypted private key material from server
3. Derive passwordKey = Argon2id(password, keySalt)
4. Decrypt SK = Decrypt(encryptedSK, keyNonce, passwordKey)
5. Derive PK = crypto_scalarmult_base(SK)
6. For each thread: fetch sealed key grant
7. Unseal threadKey = crypto_box_seal_open(sealedKey, PK, SK)
8. Decrypt messages: plaintext = Decrypt(ciphertext, nonce, threadKey)
```

### Key Grant (Editor to Reporter)

```
1. Editor has threadKey (from unsealing their own key grant)
2. Fetch reporter's public key from server
3. Seal: sealedKey = crypto_box_seal(threadKey, reporterPK)
4. POST /api/newsroom/tips/{threadId}/grant { journalistID, sealedKey }
5. Reporter can now unseal and decrypt the thread
```

### Source Return

```
1. Source enters 12-word passphrase
2. Derive blindedID = SHA-256(passphrase)
3. GET /api/tips/{blindedID} → returns thread with salt
4. Derive threadKey = Argon2id(passphrase, salt)
5. Decrypt all messages and documents with threadKey
```

## 12. Threat Model Summary

**Protected against:**
- Passive network surveillance (TLS + Tor)
- Server compromise — content is E2E encrypted
- Source identification — blinded IDs + no accounts
- Retroactive evidence tampering — hash-chained provenance
- Brute-force password attacks — Argon2id memory-hardness (64 MB)

**NOT protected against:**
- Compromised client device (browser/OS malware)
- Source self-identification (including info in tip content)
- Metadata analysis (thread existence, message timestamps, counts)
- Physical coercion of key holders
- Provenance chain truncation (mitigated by planned RFC 3161 timestamps)

## 13. Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `libsodium-wrappers-sumo` | 0.8.2 | XChaCha20-Poly1305, Argon2id, X25519, CSPRNG (WASM) |
| `@scure/bip39` | 2.0.1 | BIP39 mnemonic generation and validation |

Both dependencies are well-audited, widely used cryptographic libraries.

**Runtime requirements:**
- Web Crypto API (for SHA-256): Available in all modern browsers and Node.js 18+
- WebAssembly: Required for libsodium WASM module

## 14. References

- [RFC 9106 — Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106)
- [NaCl: Networking and Cryptography library](https://nacl.cr.yp.to/)
- [libsodium documentation](https://doc.libsodium.org/)
- [BIP39 — Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [XChaCha20-Poly1305 Construction](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)
- [Sealed boxes (anonymous encryption)](https://doc.libsodium.org/public-key_cryptography/sealed_boxes)
- [Curve25519 — High-speed ECDH](https://cr.yp.to/ecdh.html)
