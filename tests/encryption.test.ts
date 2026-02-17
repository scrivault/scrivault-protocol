import { describe, it, expect, beforeAll } from 'vitest'
import { generateSalt, deriveKey } from '../src/kdf.js'
import {
  encrypt,
  decrypt,
  encryptString,
  decryptString,
} from '../src/encryption.js'

// WARNING: Intentionally weak parameters for test speed only.
// Production uses defaults: opsLimit=3, memLimit=64MB (67_108_864).
const FAST_OPTS = { opsLimit: 3, memLimit: 8192 }

let testKey: Uint8Array
let wrongKey: Uint8Array

beforeAll(async () => {
  const salt = await generateSalt()
  testKey = await deriveKey('test-key-passphrase', salt, FAST_OPTS)
  const wrongSalt = await generateSalt()
  wrongKey = await deriveKey('different-passphrase', wrongSalt, FAST_OPTS)
})

describe('encrypt / decrypt', () => {
  it('roundtrip: decrypt(encrypt(plaintext)) equals plaintext', async () => {
    const plaintext = new Uint8Array([1, 2, 3, 4, 5])
    const { ciphertext, nonce } = await encrypt(plaintext, testKey)
    const recovered = await decrypt(ciphertext, nonce, testKey)
    expect(recovered).toEqual(plaintext)
  })

  it('ciphertext is plaintext.length + 16 bytes (MAC tag)', async () => {
    const plaintext = new Uint8Array(100)
    const { ciphertext } = await encrypt(plaintext, testKey)
    expect(ciphertext.length).toBe(116)
  })

  it('nonce is 24 bytes', async () => {
    const { nonce } = await encrypt(new Uint8Array(1), testKey)
    expect(nonce.length).toBe(24)
  })

  it('each encryption produces different ciphertext (random nonce)', async () => {
    const plaintext = new Uint8Array([42])
    const r1 = await encrypt(plaintext, testKey)
    const r2 = await encrypt(plaintext, testKey)
    expect(r1.ciphertext).not.toEqual(r2.ciphertext)
    expect(r1.nonce).not.toEqual(r2.nonce)
  })

  it('decrypt with wrong key throws', async () => {
    const { ciphertext, nonce } = await encrypt(new Uint8Array([1, 2, 3]), testKey)
    await expect(decrypt(ciphertext, nonce, wrongKey)).rejects.toThrow()
  })

  it('decrypt with wrong nonce throws', async () => {
    const { ciphertext } = await encrypt(new Uint8Array([1, 2, 3]), testKey)
    const badNonce = new Uint8Array(24) // all zeros
    await expect(decrypt(ciphertext, badNonce, testKey)).rejects.toThrow()
  })

  it('decrypt with tampered ciphertext throws', async () => {
    const { ciphertext, nonce } = await encrypt(new Uint8Array([1, 2, 3]), testKey)
    ciphertext[0] ^= 0xff
    await expect(decrypt(ciphertext, nonce, testKey)).rejects.toThrow()
  })

  it('additional data (AAD) is authenticated: wrong AAD causes failure', async () => {
    const plaintext = new Uint8Array([10, 20, 30])
    const aad = new TextEncoder().encode('document-id-123')
    const wrongAad = new TextEncoder().encode('document-id-999')
    const { ciphertext, nonce } = await encrypt(plaintext, testKey, aad)
    await expect(decrypt(ciphertext, nonce, testKey, wrongAad)).rejects.toThrow()
  })

  it('correct AAD allows successful decryption', async () => {
    const plaintext = new Uint8Array([10, 20, 30])
    const aad = new TextEncoder().encode('document-id-123')
    const { ciphertext, nonce } = await encrypt(plaintext, testKey, aad)
    const recovered = await decrypt(ciphertext, nonce, testKey, aad)
    expect(recovered).toEqual(plaintext)
  })

  it('throws RangeError on invalid key length', async () => {
    const badKey = new Uint8Array(16)
    await expect(encrypt(new Uint8Array(1), badKey)).rejects.toThrow(RangeError)
  })

  it('throws RangeError on invalid nonce length for decrypt', async () => {
    const { ciphertext } = await encrypt(new Uint8Array(1), testKey)
    const badNonce = new Uint8Array(12)
    await expect(decrypt(ciphertext, badNonce, testKey)).rejects.toThrow(RangeError)
  })

  it('throws RangeError on ciphertext shorter than MAC tag (16 bytes)', async () => {
    const nonce = new Uint8Array(24)
    const tooShort = new Uint8Array(15)
    await expect(decrypt(tooShort, nonce, testKey)).rejects.toThrow(RangeError)
  })
})

describe('encryptString / decryptString', () => {
  it('roundtrip with ASCII string', async () => {
    const { ciphertext, nonce } = await encryptString('hello world', testKey)
    const recovered = await decryptString(ciphertext, nonce, testKey)
    expect(recovered).toBe('hello world')
  })

  it('roundtrip with Unicode (emoji, CJK, RTL)', async () => {
    const text = 'Héllo Wörld \u{1F510} \u4E2D\u6587 \u0627\u0644\u0639\u0631\u0628\u064A\u0629'
    const { ciphertext, nonce } = await encryptString(text, testKey)
    const recovered = await decryptString(ciphertext, nonce, testKey)
    expect(recovered).toBe(text)
  })

  it('roundtrip with empty string', async () => {
    const { ciphertext, nonce } = await encryptString('', testKey)
    const recovered = await decryptString(ciphertext, nonce, testKey)
    expect(recovered).toBe('')
  })
})
