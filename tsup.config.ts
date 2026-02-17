import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  sourcemap: true,
  clean: true,
  splitting: false,
  treeshake: true,
  external: ['libsodium-wrappers-sumo', '@scure/bip39'],
  target: 'es2022',
  outDir: 'dist',
})
