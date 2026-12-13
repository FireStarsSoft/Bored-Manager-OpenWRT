import { inLuciFrame, LUCI_CHANNEL, LUCI_PATH, postHost, validRoute } from '../api/host'
import { adoptSession, setHostVisible, useSession } from '../api/session'
import { setEndpoint } from '../api/ubus'

let servicesPath = LUCI_PATH
const edits = new Set<symbol>()

export function servicesHref(route: string): string {
  return `${servicesPath}#${validRoute(route) ? route : '/'}`
}

/** Multiple editors can be mounted at once. Closing one must not clear another. */
export function trackEdits(): () => void {
  const token = Symbol()
  edits.add(token)
  postHost('dirty', { dirty: true })
  return () => { edits.delete(token); postHost('dirty', { dirty: edits.size > 0 }) }
}

function receiveRoute(route: string): void {
  if (window.location.hash === `#${route}`) return
  window.history.replaceState(window.history.state, '', `#${route}`)
  window.dispatchEvent(new HashChangeEvent('hashchange'))
}

/** Install before React mounts, so the first read cannot use a null session. */
export function startLuciBridge(): { render: boolean; dispose: () => void } {
  if (!inLuciFrame()) {
    if (!import.meta.env.DEV) window.location.replace(servicesHref(window.location.hash.slice(1)))
    return { render: import.meta.env.DEV, dispose() {} }
  }
  setHostVisible(false)
  let ready = false
  const receive = (event: MessageEvent) => {
    if (event.origin !== window.location.origin || event.source !== window.parent) return
    const data = event.data
    if (!data || data.channel !== LUCI_CHANNEL) return
    if (data.type === 'init') {
      if (typeof data.sid !== 'string' || typeof data.rpc !== 'string' || typeof data.services !== 'string') return
      let path: URL
      try { path = new URL(data.services, window.location.origin) } catch { return }
      if (path.origin !== window.location.origin || path.search || path.hash || path.username || path.password) return
      try { setEndpoint(data.rpc) } catch { return }
      if (!adoptSession(data.sid, typeof data.username === 'string' ? data.username : '')) return
      servicesPath = path.pathname
      ready = true
      if (validRoute(data.route)) receiveRoute(data.route)
      setHostVisible(data.visible === true)
      postHost('dirty', { dirty: edits.size > 0 })
    } else if (ready && data.type === 'route' && validRoute(data.route)) receiveRoute(data.route)
    else if (ready && data.type === 'visibility') setHostVisible(data.visible === true)
    else if (ready && data.type === 'stop') {
      setHostVisible(false)
      useSession.setState({ sid: null, ended: 'Return to Services → Bored Manager in LuCI.' })
    }
  }
  const links = (event: MouseEvent) => {
    if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
    const link = event.target instanceof Element ? event.target.closest('a') : null
    if (!link || link.hasAttribute('download') || (link.target && link.target !== '_self')) return
    const url = new URL(link.href, window.location.href)
    if (url.origin !== window.location.origin) return
    if (link.getAttribute('href') === '#main') {
      event.preventDefault(); document.getElementById('main')?.focus(); return
    }
    const route = url.hash.slice(1)
    if ((url.pathname === window.location.pathname || url.pathname === servicesPath) && validRoute(route)) {
      event.preventDefault()
      postHost('navigate', { route })
    }
  }
  const request = () => postHost('ready')
  const pagehide = () => setHostVisible(false)
  window.addEventListener('message', receive)
  window.addEventListener('pageshow', request)
  window.addEventListener('pagehide', pagehide)
  document.addEventListener('click', links, true)
  request()
  return { render: true, dispose() {
    setHostVisible(false)
    window.removeEventListener('message', receive)
    window.removeEventListener('pageshow', request)
    window.removeEventListener('pagehide', pagehide)
    document.removeEventListener('click', links, true)
  } }
}
