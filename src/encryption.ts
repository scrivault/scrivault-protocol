import { ensureReady, sodium } from './sodium.js'

export interface EncryptResult {
  ciphertext: Uint8Array
  nonce: Uint8Array
}

/**
 * Encrypts plaintext using XChaCha20-Poly1305.
 * Generates a random 24-byte nonce per call.
 * Returns ciphertext (plaintext.length + 16 bytes) and the nonce.
 * Both must be stored to decrypt later.
 */
export async function encrypt(
  plaintext: Uint8Array,
  key: Uint8Array,
  additionalData?: Uint8Array,
): Promise<EncryptResult> {
  await ensureReady()

  if (key.length !== sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
    throw new RangeError(
      `Key must be exactly ${sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES} bytes, got ${key.length}`,
    )
  }

  const nonce = sodium.randombytes_buf(
    sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
  )

  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    additionalData ?? null,
    null, // secret_nonce — always null (deprecated)
    nonce,
    key,
  )

  return { ciphertext, nonce }
}

/**
 * Decrypts ciphertext using XChaCha20-Poly1305.
 * Throws if authentication fails (wrong key, nonce, tampered data, or wrong AAD).
 */
export async function decrypt(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array,
  additionalData?: Uint8Array,
): Promise<Uint8Array> {
  await ensureReady()

  if (key.length !== sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
    throw new RangeError(
      `Key must be exactly ${sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES} bytes, got ${key.length}`,
    )
  }
  if (nonce.length !== sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) {
    throw new RangeError(
      `Nonce must be exactly ${sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES} bytes, got ${nonce.length}`,
    )
  }
  if (ciphertext.length < sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES) {
    throw new RangeError(
      `Ciphertext too short: must be at least ${sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES} bytes, got ${ciphertext.length}`,
    )
  }

  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null, // secret_nonce — always null
    ciphertext,
    additionalData ?? null,
    nonce,
    key,
  )
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

/**
 * Convenience wrapper: encrypts a UTF-8 string.
 */
export async function encryptString(
  plaintext: string,
  key: Uint8Array,
  additionalData?: Uint8Array,
): Promise<EncryptResult> {
  return encrypt(encoder.encode(plaintext), key, additionalData)
}

/**
 * Convenience wrapper: decrypts and returns a UTF-8 string.
 * Throws if authentication fails.
 */
export async function decryptString(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array,
  additionalData?: Uint8Array,
): Promise<string> {
  const plaintext = await decrypt(ciphertext, nonce, key, additionalData)
  return decoder.decode(plaintext)
}
