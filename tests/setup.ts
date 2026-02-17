import { ensureReady } from '../src/sodium.js'

// Initialize libsodium WASM before any test file runs
await ensureReady()
