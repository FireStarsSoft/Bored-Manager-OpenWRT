import { useSyncExternalStore } from 'react'
import { inLuciFrame, postHost } from '../api/host'
import { servicesHref } from './luci'

/**
 * The page's route, from the address's hash (`#/pppoe/pool-a` -> `/pppoe/pool-a`).
 * Hash routing because uhttpd serves one `index.html` from `/www/bm/` and has
 * no rewrite rule to send `/bm/pppoe` to it (design §6b); `#/` is the
 * Overview. A route change is a `hashchange`, so Back and Forward work and a
 * route can be bookmarked or pasted.
 */
export function currentRoute(): string {
  if (typeof window === 'undefined') return '/'
  const raw = window.location.hash.replace(/^#/, '')
  return raw.startsWith('/') ? raw : '/'
}

function subscribe(onChange: () => void): () => void {
  window.addEventListener('hashchange', onChange)
  return () => window.removeEventListener('hashchange', onChange)
}

export function useRoute(): string {
  return useSyncExternalStore(subscribe, currentRoute, () => '/')
}

/** Goes to `route` (`/maintenance`), as a new history entry. */
export function navigate(route: string): void {
  const path = route.startsWith('/') ? route : `/${route}`
  if (!postHost('navigate', { route: path })) window.location.hash = path
}

/** The `href` of a link to `route` - a real link, so it opens in a new tab like one. */
export function hrefOf(route: string): string {
  const path = route.startsWith('/') ? route : `/${route}`
  return inLuciFrame() ? servicesHref(path) : `#${path}`
}
