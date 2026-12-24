import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vitest/config'

/**
 * `@shared` points at the vendored copy of the app's shared/ folder - the same
 * thing the host resolves it to when it compiles the module. Nothing here needs
 * a DOM: a module's main half is plain Node, and its UI is JSON the app renders.
 */
export default defineConfig({
  resolve: {
    alias: {
      '@shared': fileURLToPath(new URL('./shared', import.meta.url))
    }
  },
  test: {
    environment: 'node',
    globals: true,
    include: ['tests/**/*.test.ts'],
    /**
     * The gate suites spawn a child process per case - `node scripts/check-
     * size.mjs` over a tree built in a temp directory, `sh`, the packer - and
     * vitest's default 5,000 ms is a race those lose on a loaded machine, at
     * random, in a different file each run. Three observed runs of `npm run
     * check` failed on three different tests, all with `Test timed out in
     * 5000ms`, while the same suite with the timeout raised passed 669/669;
     * a gate that reds on a different test every time is a gate nobody
     * reads. This is a bound on a process spawn, not on an assertion:
     * nothing here should take a minute, and anything that does has failed
     * for a reason worth seeing rather than "timed out".
     */
    testTimeout: 60_000,
    hookTimeout: 60_000,
    clearMocks: true,
    restoreMocks: true,
    unstubEnvs: true,
    unstubGlobals: true
  }
})
