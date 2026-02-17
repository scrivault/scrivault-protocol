import { ensureReady, sodium } from './sodium.js'

const KEY_LENGTH = 32 // 256-bit, matches XChaCha20-Poly1305
const DEFAULT_OPS_LIMIT = 3
const DEFAULT_MEM_LIMIT = 67_108_864 // 64 MB

export interface DeriveKeyOptions {
  opsLimit?: number
  memLimit?: number
}

/**
 * Derives a 32-byte encryption key from a passphrase using Argon2id.
 * The same passphrase + salt + options always produces the same key.
 *
 * Store the salt alongside the ciphertext — without it, the key
 * cannot be re-derived and data is unrecoverable.
 */
export async function deriveKey(
  passphrase: string,
  salt: Uint8Array,
  options: DeriveKeyOptions = {},
): Promise<Uint8Array> {
  await ensureReady()

  const opsLimit = options.opsLimit ?? DEFAULT_OPS_LIMIT
  const memLimit = options.memLimit ?? DEFAULT_MEM_LIMIT

  if (salt.length !== sodium.crypto_pwhash_SALTBYTES) {
    throw new RangeError(
      `Salt must be exactly ${sodium.crypto_pwhash_SALTBYTES} bytes, got ${salt.length}`,
    )
  }

  return sodium.crypto_pwhash(
    KEY_LENGTH,
    passphrase,
    salt,
    opsLimit,
    memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  )
}

/**
 * Generates a cryptographically random 16-byte salt for use with deriveKey.
 */
export async function generateSalt(): Promise<Uint8Array> {
  await ensureReady()
  return sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES)
}
