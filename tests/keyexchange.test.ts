import { describe, it, expect, beforeAll } from 'vitest'
import { generateSalt, deriveKey } from '../src/kdf.js'
import {
  generateKeypair,
  publicKeyFromPrivate,
  sealForRecipient,
  unsealWithKeypair,
  encryptPrivateKey,
  decryptPrivateKey,
} from '../src/keyexchange.js'

// WARNING: Intentionally weak parameters for test speed only.
const FAST_OPTS = { opsLimit: 3, memLimit: 8192 }

let threadKey: Uint8Array

beforeAll(async () => {
  const salt = await generateSalt()
  threadKey = await deriveKey('thread-key-passphrase', salt, FAST_OPTS)
})

describe('generateKeypair', () => {
  it('produces 32-byte public and private keys', async () => {
    const kp = await generateKeypair()
    expect(kp.publicKey.length).toBe(32)
    expect(kp.privateKey.length).toBe(32)
  })

  it('each call produces a different keypair', async () => {
    const kp1 = await generateKeypair()
    const kp2 = await generateKeypair()
    expect(kp1.publicKey).not.toEqual(kp2.publicKey)
    expect(kp1.privateKey).not.toEqual(kp2.privateKey)
  })
})

describe('publicKeyFromPrivate', () => {
  it('derives the same public key from a keypair', async () => {
    const kp = await generateKeypair()
    const derived = await publicKeyFromPrivate(kp.privateKey)
    expect(derived).toEqual(kp.publicKey)
  })

  it('throws RangeError on wrong-length private key', async () => {
    await expect(publicKeyFromPrivate(new Uint8Array(16))).rejects.toThrow(RangeError)
  })
})

describe('sealForRecipient / unsealWithKeypair', () => {
  it('roundtrip: seal and unseal recovers the thread key', async () => {
    const kp = await generateKeypair()
    const sealed = await sealForRecipient(threadKey, kp.publicKey)
    const recovered = await unsealWithKeypair(sealed, kp.publicKey, kp.privateKey)
    expect(recovered).toEqual(threadKey)
  })

  it('sealed box is 80 bytes (32 key + 48 overhead)', async () => {
    const kp = await generateKeypair()
    const sealed = await sealForRecipient(threadKey, kp.publicKey)
    // crypto_box_SEALBYTES = 48 (ephemeral public key 32 + MAC 16)
    expect(sealed.length).toBe(80)
  })

  it('unseal with wrong keypair throws', async () => {
    const kp1 = await generateKeypair()
    const kp2 = await generateKeypair()
    const sealed = await sealForRecipient(threadKey, kp1.publicKey)
    await expect(unsealWithKeypair(sealed, kp2.publicKey, kp2.privateKey)).rejects.toThrow()
  })

  it('tampered sealed box throws on unseal', async () => {
    const kp = await generateKeypair()
    const sealed = await sealForRecipient(threadKey, kp.publicKey)
    sealed[0] ^= 0xff
    await expect(unsealWithKeypair(sealed, kp.publicKey, kp.privateKey)).rejects.toThrow()
  })

  it('each seal produces different ciphertext (ephemeral key)', async () => {
    const kp = await generateKeypair()
    const s1 = await sealForRecipient(threadKey, kp.publicKey)
    const s2 = await sealForRecipient(threadKey, kp.publicKey)
    expect(s1).not.toEqual(s2)
  })

  it('throws RangeError on invalid thread key length', async () => {
    const kp = await generateKeypair()
    await expect(sealForRecipient(new Uint8Array(16), kp.publicKey)).rejects.toThrow(RangeError)
  })

  it('throws RangeError on invalid public key length', async () => {
    await expect(sealForRecipient(threadKey, new Uint8Array(16))).rejects.toThrow(RangeError)
  })

  it('throws RangeError on sealed box too short', async () => {
    const kp = await generateKeypair()
    await expect(unsealWithKeypair(new Uint8Array(10), kp.publicKey, kp.privateKey)).rejects.toThrow(RangeError)
  })
})

describe('encryptPrivateKey / decryptPrivateKey', () => {
  it('roundtrip: encrypt and decrypt recovers private key', async () => {
    const kp = await generateKeypair()
    const salt = await generateSalt()
    const passwordKey = await deriveKey('my-strong-password', salt, FAST_OPTS)
    const { ciphertext, nonce } = await encryptPrivateKey(kp.privateKey, passwordKey)
    const recovered = await decryptPrivateKey(ciphertext, nonce, passwordKey)
    expect(recovered).toEqual(kp.privateKey)
  })

  it('decrypt with wrong password key throws', async () => {
    const kp = await generateKeypair()
    const salt1 = await generateSalt()
    const salt2 = await generateSalt()
    const passwordKey = await deriveKey('correct-password', salt1, FAST_OPTS)
    const wrongKey = await deriveKey('wrong-password', salt2, FAST_OPTS)
    const { ciphertext, nonce } = await encryptPrivateKey(kp.privateKey, passwordKey)
    await expect(decryptPrivateKey(ciphertext, nonce, wrongKey)).rejects.toThrow()
  })
})

describe('full flow: seal thread key for multiple recipients', () => {
  it('source seals for 3 editors, each can unseal independently', async () => {
    const editors = await Promise.all([generateKeypair(), generateKeypair(), generateKeypair()])
    const sealedKeys = await Promise.all(
      editors.map((kp) => sealForRecipient(threadKey, kp.publicKey)),
    )

    for (let i = 0; i < editors.length; i++) {
      const recovered = await unsealWithKeypair(sealedKeys[i], editors[i].publicKey, editors[i].privateKey)
      expect(recovered).toEqual(threadKey)
    }
  })

  it('editor re-seals for reporter', async () => {
    const editor = await generateKeypair()
    const reporter = await generateKeypair()

    // Source seals for editor
    const sealedForEditor = await sealForRecipient(threadKey, editor.publicKey)

    // Editor unseals
    const recoveredByEditor = await unsealWithKeypair(sealedForEditor, editor.publicKey, editor.privateKey)
    expect(recoveredByEditor).toEqual(threadKey)

    // Editor re-seals for reporter
    const sealedForReporter = await sealForRecipient(recoveredByEditor, reporter.publicKey)

    // Reporter unseals
    const recoveredByReporter = await unsealWithKeypair(sealedForReporter, reporter.publicKey, reporter.privateKey)
    expect(recoveredByReporter).toEqual(threadKey)
  })
})
