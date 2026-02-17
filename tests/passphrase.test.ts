import { describe, it, expect } from 'vitest'
import { validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { generatePassphrase, validatePassphrase } from '../src/passphrase.js'

describe('generatePassphrase', () => {
  it('generates exactly 12 words', async () => {
    const passphrase = await generatePassphrase()
    expect(passphrase.split(' ')).toHaveLength(12)
  })

  it('all words are valid BIP39 English words', async () => {
    const passphrase = await generatePassphrase()
    const words = passphrase.split(' ')
    for (const word of words) {
      expect(wordlist).toContain(word)
    }
  })

  it('generates different passphrases on each call', async () => {
    const a = await generatePassphrase()
    const b = await generatePassphrase()
    expect(a).not.toBe(b)
  })

  it('returns a valid BIP39 mnemonic (passes checksum)', async () => {
    const passphrase = await generatePassphrase()
    expect(validateMnemonic(passphrase, wordlist)).toBe(true)
  })
})

describe('validatePassphrase', () => {
  it('accepts a valid 12-word passphrase', async () => {
    const passphrase = await generatePassphrase()
    expect(validatePassphrase(passphrase)).toBe(true)
  })

  it('rejects an empty string', () => {
    expect(validatePassphrase('')).toBe(false)
  })

  it('rejects fewer than 12 words', () => {
    expect(validatePassphrase('abandon abandon abandon')).toBe(false)
  })

  it('rejects words not in the BIP39 English wordlist', () => {
    expect(
      validatePassphrase(
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zzzzz',
      ),
    ).toBe(false)
  })

  it('rejects a passphrase with valid words but invalid checksum', () => {
    // "zoo" repeated 12 times has an invalid checksum
    expect(
      validatePassphrase(
        'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo',
      ),
    ).toBe(false)
  })
})
