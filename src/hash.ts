/**
 * Document hashing using the Web Crypto API (SHA-256).
 * Works in both Node.js 18+ and browsers.
 */

/**
 * Computes the SHA-256 hash of data.
 * Returns raw bytes as a Uint8Array (32 bytes).
 */
export async function hashDocument(data: Uint8Array): Promise<Uint8Array> {
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', data as ArrayBufferView<ArrayBuffer>)
  return new Uint8Array(hashBuffer)
}

/**
 * Computes the SHA-256 hash of data.
 * Returns a lowercase hex-encoded string (64 characters).
 */
export async function hashDocumentHex(data: Uint8Array): Promise<string> {
  const hash = await hashDocument(data)
  return Array.from(hash)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}
