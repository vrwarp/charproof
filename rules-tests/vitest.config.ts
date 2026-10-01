import { defineConfig } from 'vitest/config'

// Tests for the reference firestore.rules shipped with the package. They need
// the Firestore emulator, so they are kept out of the default `npm test` run and
// launched via `npm run test:rules` (which wraps vitest in
// `firebase emulators:exec` so FIRESTORE_EMULATOR_HOST is set).
export default defineConfig({
  test: {
    include: ['rules-tests/**/*.test.ts'],
    environment: 'node',
    fileParallelism: false,
    testTimeout: 20000,
    hookTimeout: 30000,
  },
})
