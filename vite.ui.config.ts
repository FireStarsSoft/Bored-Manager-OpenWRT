import { fileURLToPath, URL } from 'node:url'

import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

import { mockRouter } from './packages/ci/ui/mock-router.mjs'

/**
 * The router UI (`packages/bm-ui`, design §6b): a single-page application
 * uhttpd serves from `/www/bm/` at `http://<router>/bm/`.
 *
 * What uhttpd does NOT do shapes this file (measured in its `file.c`, D435):
 * it serves no precompressed `.gz`, sends no `Cache-Control`, and has no
 * rewrite to an `index.html` - so routing is by hash (`/bm/#/...`, nothing
 * here), every asset name carries a content hash (a release is a new URL; a
 * repeat load is one 304 per file), and `sourcemap` stays off because a
 * router has no business shipping one. `scripts/check-ui.mjs` rebuilds with
 * this file into a temporary directory and refuses a single byte that differs
 * from the committed `files/www/bm/`, so nothing here may depend on the clock,
 * the machine or an absolute path.
 *
 * `npm run ui:dev` serves the same sources with the mock router behind `/ubus`
 * (`packages/ci/ui/mock-router.mjs`); `npm run ui:preview` serves the BUILT
 * bundle with the same mock, which is the one that carries the CSP.
 */

const SRC = fileURLToPath(new URL('./packages/bm-ui/src', import.meta.url))
const OUT = fileURLToPath(new URL('./packages/bm-ui/files/www/bm', import.meta.url))
const CONTRACT = fileURLToPath(new URL('./openwrt/main/agent/contract', import.meta.url))

/**
 * uhttpd sends no headers of its own, so the policy rides in the page. Added
 * at build time only: `@vitejs/plugin-react`'s dev preamble is an inline
 * script, which `script-src 'self'` would refuse - and the built page, which
 * is what ships and what `ui:preview` serves, is the one a policy is for.
 * Radix and Recharts write inline `style` attributes, which is why styles keep
 * `'unsafe-inline'`; scripts do not.
 */
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ')

function contentSecurityPolicy(): Plugin {
  return {
    name: 'bm-ui-csp',
    apply: 'build',
    transformIndexHtml: {
      order: 'pre',
      handler: () => [
        { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP }, injectTo: 'head' }
      ]
    }
  }
}

export default defineConfig({
  root: SRC,
  base: '/bm/',
  plugins: [react(), tailwindcss(), contentSecurityPolicy(), mockRouter()],
  resolve: {
    alias: {
      '@contract': CONTRACT,
      '@': SRC
    }
  },
  build: {
    outDir: OUT,
    emptyOutDir: true,
    sourcemap: false,
    // Every page and Recharts arrive as their own chunk (design §6b: the
    // entry stays under 600 KB, the whole under 1.6 MB, uncompressed).
    modulePreload: { polyfill: false },
    reportCompressedSize: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (/[\\/]node_modules[\\/](recharts|d3-[a-z-]+|victory-vendor|internmap|decimal\.js-light)[\\/]/.test(id)) return 'recharts'
          return undefined
        }
      }
    }
  },
  server: { port: 5188, strictPort: true },
  preview: { port: 5189, strictPort: true }
})
