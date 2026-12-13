import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { waitFor } from '@testing-library/react'

const source = readFileSync(resolve('packages/luci-app-bm/htdocs/luci-static/resources/view/bm/open.js'), 'utf8')
const SID = 'a'.repeat(32), channel = 'bm-luci-v1'
const path = '/cgi-bin/luci/admin/services/bm'
let root, frame, post
function E(tag, attrs, children = []) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value)
  for (const child of typeof children === 'string' ? [children] : children) node.append(child)
  return node
}
function send(type, data = {}, origin = window.location.origin, from = frame.contentWindow) {
  window.dispatchEvent(new MessageEvent('message', { origin, source: from, data: { channel, type, ...data } }))
}
beforeEach(async () => {
  window.history.replaceState(null, '', path + '#/wanbind/monitor')
  const view = new Function('view', 'E', 'rpc', 'L', '_', source)(
    { extend: value => value }, E,
    { getSessionID: () => SID, getBaseURL: () => '/ubus' },
    { url: value => '/cgi-bin/luci/' + value }, value => value)
  root = view.render(); document.body.append(root); frame = root.querySelector('iframe')
  post = vi.spyOn(frame.contentWindow, 'postMessage').mockImplementation(() => {})
  await Promise.resolve()
})
afterEach(async () => { root.remove(); await Promise.resolve() })

describe('the actual LuCI Services view', () => {
  it('keeps the iframe in Services and lends the SID only to its own frame at the same origin', () => {
    expect(frame.title).toBe('Bored Manager')
    expect(frame.getAttribute('src')).toBe('/bm/#/wanbind/monitor')
    send('ready', {}, 'http://different-router.invalid'); send('ready', {}, window.location.origin, window)
    expect(post).not.toHaveBeenCalled()
    send('ready')
    expect(post).toHaveBeenLastCalledWith({ channel, type: 'init', sid: SID, rpc: '/ubus', services: path, route: '/wanbind/monitor', visible: true }, window.location.origin)
    expect(root.outerHTML + window.location.href).not.toContain(SID)
    expect(window.sessionStorage.length).toBe(0)
  })

  it('updates outer history and restores subpages with Back and Forward', async () => {
    send('navigate', { route: '/pppoe' }); send('navigate', { route: '/maintenance' })
    expect(window.location.pathname).toBe(path)
    expect(window.location.hash).toBe('#/maintenance')
    window.history.back()
    await waitFor(() => expect(window.location.hash).toBe('#/pppoe'))
    expect(post.mock.calls.at(-1)[0]).toEqual({ channel, type: 'route', route: '/pppoe' })
    window.history.forward()
    await waitFor(() => expect(window.location.hash).toBe('#/maintenance'))
  })

  it('replaces only the current query without a history entry or losing dirty state', () => {
    send('navigate', { route: '/wanbind/bindings?source=home' })
    send('dirty', { dirty: true })
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    const before = { index: window.history.state.bmRouteIndex, length: window.history.length }
    const route = '/wanbind/bindings?source=home&filter=client&limit=500&sort=-wan'
    send('replace-query', { previous: '/wanbind/bindings?source=home', route })
    expect(window.location.hash).toBe('#' + route)
    expect(window.history.state.bmRouteIndex).toBe(before.index)
    expect(window.history.length).toBe(before.length)
    expect(confirm).not.toHaveBeenCalled()
    send('ready')
    expect(post.mock.calls.at(-1)[0]).toMatchObject({ type: 'init', route })
    send('navigate', { route: '/maintenance' })
    expect(confirm).toHaveBeenCalledOnce()
    expect(window.location.hash).toBe('#' + route)
    const unload = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(unload)
    expect(unload.defaultPrevented).toBe(true)
  })

  it('rejects query messages from another origin/window and stale or cross-page replacements', () => {
    const previous = '/wanbind/monitor', route = previous + '?filter=client'
    send('replace-query', { previous, route }, 'http://another-router.invalid')
    send('replace-query', { previous, route }, window.location.origin, window)
    send('replace-query', { previous, route: '/maintenance' })
    send('replace-query', { previous: '/pppoe', route })
    send('replace-query', { previous, route: '//outside.invalid' })
    expect(window.location.hash).toBe('#' + previous)
    expect(post.mock.calls.at(-1)[0]).toMatchObject({ type: 'route', route: previous })
  })

  it('keeps a replaced query when traversing Back and Forward', async () => {
    const route = '/wanbind/bindings?source=home&filter=client&limit=500'
    send('navigate', { route: '/wanbind/bindings?source=home' })
    send('replace-query', { previous: '/wanbind/bindings?source=home', route })
    send('navigate', { route: '/maintenance' })
    window.history.back()
    await waitFor(() => expect(window.location.hash).toBe('#' + route))
    expect(post.mock.calls.at(-1)[0]).toEqual({ channel, type: 'route', route })
    // A late message from the page just left must restore the current frame route.
    send('replace-query', { previous: '/maintenance', route: '/maintenance?tab=packages' })
    expect(window.location.hash).toBe('#' + route)
    window.history.forward()
    await waitFor(() => expect(window.location.hash).toBe('#/maintenance'))
  })

  it('protects edits on navigation, Back and reload without losing the forward entry', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    send('navigate', { route: '/pppoe' })
    send('dirty', { dirty: true })
    send('navigate', { route: '/maintenance' })
    expect(window.location.hash).toBe('#/pppoe')
    window.history.back()
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(2))
    await waitFor(() => expect(window.location.hash).toBe('#/pppoe'))
    const unload = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(unload)
    expect(unload.defaultPrevented).toBe(true)
    confirm.mockReturnValue(true)
    window.history.back()
    await waitFor(() => expect(window.location.hash).toBe('#/wanbind/monitor'))
    window.history.forward()
    await waitFor(() => expect(window.location.hash).toBe('#/pppoe'))
  })

  it('stops the child and removes host listeners when LuCI removes the view', async () => {
    send('ready'); const child = frame.contentWindow
    root.remove(); await Promise.resolve()
    expect(post.mock.calls.at(-1)[0]).toEqual({ channel, type: 'stop' })
    const count = post.mock.calls.length
    send('ready', {}, window.location.origin, child)
    expect(post).toHaveBeenCalledTimes(count)
  })
})
