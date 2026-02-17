import libsodium from 'libsodium-wrappers-sumo'

let initPromise: Promise<void> | null = null

/**
 * Ensures libsodium's WASM module is fully loaded.
 * Idempotent — safe to call multiple times concurrently.
 */
export async function ensureReady(): Promise<void> {
  if (initPromise === null) {
    initPromise = libsodium.ready
  }
  await initPromise
}

export { libsodium as sodium }
