/** The only messages understood by the LuCI Services host. */
export const LUCI_CHANNEL = 'bm-luci-v1'
export const LUCI_PATH = '/cgi-bin/luci/admin/services/bm'

export function inLuciFrame(): boolean {
  return typeof window !== 'undefined' && window.parent !== window
}

export function postHost(type: string, data: Record<string, unknown> = {}): boolean {
  if (!inLuciFrame()) return false
  window.parent.postMessage({ channel: LUCI_CHANNEL, type, ...data }, window.location.origin)
  return true
}

export function validRoute(route: unknown): route is string {
  return typeof route === 'string' && route.length <= 2048 && route.startsWith('/') && !route.startsWith('//') && !/[\r\n]/.test(route)
}

/** Replace list state in both addresses without creating a Back entry. */
export function replaceRouteQuery(route: string): void {
  const previous = window.location.hash.slice(1) || '/'
  if (!validRoute(route) || route.split('?')[0] !== previous.split('?')[0] || route === previous) return
  window.history.replaceState(window.history.state, '', `#${route}`)
  // The previous route lets LuCI reject a stale query after navigation.
  postHost('replace-query', { route, previous })
}
