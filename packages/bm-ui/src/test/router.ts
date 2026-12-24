import { vi } from 'vitest'

import { createFakeRouter, type FakeRouter } from '../../../ci/ui/fake-rpc.mjs'
import { answers } from '../../../ci/ui/mock-answers.mjs'

/**
 * The mock router behind a stubbed `fetch`, the way `npm run ui:dev` serves
 * it over HTTP: `POST /ubus` goes to `router.handle()`, anything else is a
 * 404. Returns the router so a test can switch scenarios and read `calls`.
 */
export function installRouter(options: Parameters<typeof createFakeRouter>[0] = {}): FakeRouter {
  const router = createFakeRouter({ answers, ...options })
  vi.stubGlobal(
    'fetch',
    // A browser's fetch rejects the moment its signal aborts - which is how the
    // page's 20 s ceiling ends a call the router is still holding (`slow`) -
    // so this one does too, whatever the router is still doing.
    vi.fn(
      (url: string, init: RequestInit = {}) =>
        new Promise<Response>((resolve, reject) => {
          const aborted = () => reject(new DOMException('The operation was aborted.', 'AbortError'))
          if (init.signal?.aborted) return aborted()
          init.signal?.addEventListener('abort', aborted, { once: true })
          if (url !== '/ubus' || init.method !== 'POST') return resolve(new Response('Not Found', { status: 404 }))
          router.handle(String(init.body)).then(
            (answer) => resolve(new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } })),
            reject
          )
        })
    )
  )
  return router
}

/** The bodies every `fetch` call so far was made with, parsed. */
export function sentBodies(): unknown[] {
  const fetchMock = globalThis.fetch as unknown as { mock?: { calls: Array<[string, RequestInit]> } }
  return (fetchMock.mock?.calls ?? []).map(([, init]) => JSON.parse(String(init.body)))
}
