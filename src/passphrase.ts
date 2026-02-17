import { wordlist } from '@scure/bip39/wordlists/english.js'
import { entropyToMnemonic, validateMnemonic } from '@scure/bip39'
import { ensureReady, sodium } from './sodium.js'

const ENTROPY_BYTES = 16 // 128 bits → 12 words

/**
 * Generates a 12-word BIP39 passphrase.
 * Uses libsodium's CSPRNG for entropy generation.
 */
export async function generatePassphrase(): Promise<string> {
  await ensureReady()
  const entropy = sodium.randombytes_buf(ENTROPY_BYTES)
  return entropyToMnemonic(entropy, wordlist)
}

/**
 * Validates a BIP39 passphrase against the English wordlist.
 * Checks both word membership and checksum validity.
 */
export function validatePassphrase(passphrase: string): boolean {
  return validateMnemonic(passphrase, wordlist)
}
