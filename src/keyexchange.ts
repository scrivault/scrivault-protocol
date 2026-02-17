import { ensureReady, sodium } from './sodium.js'
import { encrypt, decrypt } from './encryption.js'

/**
 * X25519 keypair for asymmetric key exchange.
 */
export interface Keypair {
  publicKey: Uint8Array  // 32 bytes
  privateKey: Uint8Array // 32 bytes (secret)
}

/**
 * Generate a random X25519 keypair for sealed-box key exchange.
 * The public key is shared; the private key must be kept secret.
 */
export async function generateKeypair(): Promise<Keypair> {
  await ensureReady()
  const kp = sodium.crypto_box_keypair()
  return { publicKey: kp.publicKey, privateKey: kp.privateKey }
}

/**
 * Derive the X25519 public key from a private key.
 * Useful when only the private key is stored (e.g., recovered from encrypted storage).
 */
export async function publicKeyFromPrivate(privateKey: Uint8Array): Promise<Uint8Array> {
  await ensureReady()
  if (privateKey.length !== sodium.crypto_box_SECRETKEYBYTES) {
    throw new RangeError(
      `Private key must be exactly ${sodium.crypto_box_SECRETKEYBYTES} bytes, got ${privateKey.length}`,
    )
  }
  return sodium.crypto_scalarmult_base(privateKey)
}

/**
 * Seal a symmetric thread key for a recipient using their X25519 public key.
 * Uses crypto_box_seal: anonymous sender, only the recipient can open it.
 *
 * Output is 48 bytes (32 key + 16 overhead).
 */
export async function sealForRecipient(
  threadKey: Uint8Array,
  recipientPubKey: Uint8Array,
): Promise<Uint8Array> {
  await ensureReady()
  if (threadKey.length !== sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
    throw new RangeError(
      `Thread key must be exactly ${sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES} bytes, got ${threadKey.length}`,
    )
  }
  if (recipientPubKey.length !== sodium.crypto_box_PUBLICKEYBYTES) {
    throw new RangeError(
      `Public key must be exactly ${sodium.crypto_box_PUBLICKEYBYTES} bytes, got ${recipientPubKey.length}`,
    )
  }
  return sodium.crypto_box_seal(threadKey, recipientPubKey)
}

/**
 * Open a sealed box containing a symmetric thread key.
 * Requires the recipient's full keypair.
 *
 * Returns the 32-byte thread key.
 * Throws if the sealed box is invalid or was not sealed for this keypair.
 */
export async function unsealWithKeypair(
  sealed: Uint8Array,
  publicKey: Uint8Array,
  privateKey: Uint8Array,
): Promise<Uint8Array> {
  await ensureReady()
  const overhead = sodium.crypto_box_SEALBYTES // 48 for sealed box
  if (sealed.length < overhead) {
    throw new RangeError(
      `Sealed box must be at least ${overhead} bytes, got ${sealed.length}`,
    )
  }
  if (publicKey.length !== sodium.crypto_box_PUBLICKEYBYTES) {
    throw new RangeError(
      `Public key must be exactly ${sodium.crypto_box_PUBLICKEYBYTES} bytes, got ${publicKey.length}`,
    )
  }
  if (privateKey.length !== sodium.crypto_box_SECRETKEYBYTES) {
    throw new RangeError(
      `Private key must be exactly ${sodium.crypto_box_SECRETKEYBYTES} bytes, got ${privateKey.length}`,
    )
  }
  return sodium.crypto_box_seal_open(sealed, publicKey, privateKey)
}

/**
 * Encrypt a private key for storage using a password-derived symmetric key.
 * Uses the same XChaCha20-Poly1305 AEAD as message encryption.
 *
 * The caller derives the password key via Argon2id before calling this.
 */
export async function encryptPrivateKey(
  privateKey: Uint8Array,
  passwordKey: Uint8Array,
): Promise<{ ciphertext: Uint8Array; nonce: Uint8Array }> {
  return encrypt(privateKey, passwordKey)
}

/**
 * Decrypt a private key from storage using a password-derived symmetric key.
 * Throws if the password key is wrong (authentication failure).
 */
export async function decryptPrivateKey(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  passwordKey: Uint8Array,
): Promise<Uint8Array> {
  return decrypt(ciphertext, nonce, passwordKey)
}
