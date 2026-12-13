import { fileURLToPath, URL } from 'node:url'

import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

/**
 * The router UI's own vitest config (`npm run ui:test`), separate from
 * `vitest.config.ts` for the reason `vitest.luci.config.ts` gave before it:
 * the main suite is node-only by design (`vitest.config.ts` - "a module's main
 * half is plain Node"), and `packages/bm-ui` is browser code that expects a
 * `window` and a `document`. One config cannot be both environments, so this
 * one is scoped to exactly the files that want jsdom - the components and
 * pages beside their sources, and the gate tests under `packages/ci/ui/`
 * (which ask for `node` themselves, per file, with a `@vitest-environment`
 * comment).
 */
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@contract': fileURLToPath(new URL('./openwrt/main/agent/contract', import.meta.url)),
      '@': fileURLToPath(new URL('./packages/bm-ui/src', import.meta.url))
    }
  },
  test: {
    environment: 'jsdom',
    include: ['packages/bm-ui/src/**/*.test.{ts,tsx}', 'packages/ci/ui/**/*.test.mjs'],
    setupFiles: ['packages/bm-ui/src/test/setup.ts'],
    testTimeout: 60_000,
    hookTimeout: 60_000,
    clearMocks: true,
    restoreMocks: true,
    unstubEnvs: true,
    unstubGlobals: true
  }
})
