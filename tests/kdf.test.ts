import { describe, it, expect } from 'vitest'
import { deriveKey, generateSalt } from '../src/kdf.js'

// WARNING: Intentionally weak parameters for test speed only.
// Production uses defaults: opsLimit=3, memLimit=64MB (67_108_864).
const FAST_OPTS = { opsLimit: 3, memLimit: 8192 }

function toHex(buf: Uint8Array): string {
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

describe('generateSalt', () => {
  it('returns exactly 16 bytes', async () => {
    const salt = await generateSalt()
    expect(salt).toBeInstanceOf(Uint8Array)
    expect(salt.length).toBe(16)
  })

  it('generates different salts on each call', async () => {
    const a = await generateSalt()
    const b = await generateSalt()
    expect(toHex(a)).not.toBe(toHex(b))
  })
})

describe('deriveKey', () => {
  it('returns a 32-byte Uint8Array', async () => {
    const salt = await generateSalt()
    const key = await deriveKey('test passphrase', salt, FAST_OPTS)
    expect(key).toBeInstanceOf(Uint8Array)
    expect(key.length).toBe(32)
  })

  it('is deterministic: same inputs produce same key', async () => {
    const salt = await generateSalt()
    const key1 = await deriveKey('my passphrase', salt, FAST_OPTS)
    const key2 = await deriveKey('my passphrase', salt, FAST_OPTS)
    expect(key1).toEqual(key2)
  })

  it('different passphrase with same salt produces different key', async () => {
    const salt = await generateSalt()
    const key1 = await deriveKey('passphrase A', salt, FAST_OPTS)
    const key2 = await deriveKey('passphrase B', salt, FAST_OPTS)
    expect(key1).not.toEqual(key2)
  })

  it('same passphrase with different salt produces different key', async () => {
    const salt1 = await generateSalt()
    const salt2 = await generateSalt()
    const key1 = await deriveKey('my passphrase', salt1, FAST_OPTS)
    const key2 = await deriveKey('my passphrase', salt2, FAST_OPTS)
    expect(key1).not.toEqual(key2)
  })

  it('throws RangeError on invalid salt length', async () => {
    const badSalt = new Uint8Array(8)
    await expect(deriveKey('test', badSalt, FAST_OPTS)).rejects.toThrow(RangeError)
  })
})
