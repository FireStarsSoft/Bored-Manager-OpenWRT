import '@testing-library/jest-dom/vitest'

import { cleanup, configure } from '@testing-library/react'
import { afterEach } from 'vitest'

import { resetObservers } from './observers'

// Every page is a lazy chunk, so the first findBy after a route mounts waits for
// the import as well as for the mock router - and under the full parallel
// `ui:test` run that once took past testing-library's default second (T81: the
// first PPPoE test, which passes alone). Five seconds for every findBy and
// waitFor here; a test that means "never" asserts with queryBy instead.
configure({ asyncUtilTimeout: 5000 })

// jsdom has no layout, so what Radix, cmdk and Recharts ask the browser for
// has to be stood in for - each as the smallest thing that lets the
// component run, never as a behaviour a test then relies on. The one
// exception is IntersectionObserver (./observers.ts), which a test drives on
// purpose to reach a combobox's load-more sentinel.
if (typeof window !== 'undefined') {
  class Size {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  window.ResizeObserver ??= Size as unknown as typeof ResizeObserver
  Element.prototype.scrollIntoView ??= function scrollIntoView() {}
  Element.prototype.hasPointerCapture ??= () => false
  Element.prototype.releasePointerCapture ??= () => undefined
  Element.prototype.setPointerCapture ??= () => undefined
  window.matchMedia ??= (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      addListener: () => undefined,
      removeListener: () => undefined,
      dispatchEvent: () => false
    }) as MediaQueryList
}

// The gate tests under packages/ci/ui/ run in `node` (their own
// `@vitest-environment` line), where there is no DOM to clean up.
afterEach(() => {
  if (typeof window === 'undefined') return
  cleanup()
  resetObservers()
  window.sessionStorage.clear()
  window.localStorage.clear()
  document.documentElement.className = ''
  delete document.documentElement.dataset.density
})
