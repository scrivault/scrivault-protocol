import { describe, it, expect } from 'vitest'
import { hashDocument, hashDocumentHex } from '../src/hash.js'

// SHA-256('') = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
const EMPTY_SHA256 =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

describe('hashDocument', () => {
  it('returns a 32-byte Uint8Array', async () => {
    const hash = await hashDocument(new Uint8Array(0))
    expect(hash).toBeInstanceOf(Uint8Array)
    expect(hash.length).toBe(32)
  })

  it('known vector: SHA-256 of empty input', async () => {
    const hash = await hashDocument(new Uint8Array(0))
    const hex = Array.from(hash)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
    expect(hex).toBe(EMPTY_SHA256)
  })

  it('same input always produces same hash', async () => {
    const data = new Uint8Array([1, 2, 3, 4, 5])
    const h1 = await hashDocument(data)
    const h2 = await hashDocument(data)
    expect(h1).toEqual(h2)
  })

  it('different inputs produce different hashes', async () => {
    const h1 = await hashDocument(new Uint8Array([1]))
    const h2 = await hashDocument(new Uint8Array([2]))
    expect(h1).not.toEqual(h2)
  })

  it('handles large buffers (1 MB)', async () => {
    const large = new Uint8Array(1024 * 1024)
    const hash = await hashDocument(large)
    expect(hash.length).toBe(32)
  })
})

describe('hashDocumentHex', () => {
  it('known vector: SHA-256 of empty input as hex', async () => {
    const hex = await hashDocumentHex(new Uint8Array(0))
    expect(hex).toBe(EMPTY_SHA256)
  })

  it('returns a lowercase hex string of length 64', async () => {
    const hex = await hashDocumentHex(new Uint8Array([42]))
    expect(hex).toHaveLength(64)
    expect(hex).toMatch(/^[0-9a-f]+$/)
  })
})
