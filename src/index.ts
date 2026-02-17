// Initialization
export { ensureReady } from './sodium.js'
export { ensureReady as init } from './sodium.js'

// Passphrase
export { generatePassphrase, validatePassphrase } from './passphrase.js'

// Key Derivation
export { deriveKey, generateSalt } from './kdf.js'
export type { DeriveKeyOptions } from './kdf.js'

// Encryption
export { encrypt, decrypt, encryptString, decryptString } from './encryption.js'
export type { EncryptResult } from './encryption.js'

// Hashing
export { hashDocument, hashDocumentHex } from './hash.js'

// Key Exchange
export {
  generateKeypair,
  publicKeyFromPrivate,
  sealForRecipient,
  unsealWithKeypair,
  encryptPrivateKey,
  decryptPrivateKey,
} from './keyexchange.js'
export type { Keypair } from './keyexchange.js'
