import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LUCI_CHANNEL, LUCI_PATH } from '../api/host'
import { usePageVisible, useSession, signIn, signOut } from '../api/session'
import { call, setEndpoint } from '../api/ubus'
import { installRouter } from '../test/router'
import { App } from './App'
import { servicesHref, startLuciBridge, trackEdits } from './luci'
import { hrefOf, navigate } from './useHash'
import { usePoll } from './usePoll'
import { writeHashParams } from './useHashParam'
import { usePagedSource, type PageQuery } from './usePagedSource'

const SID = 'f'.repeat(32)
const originalParent = Object.getOwnPropertyDescriptor(window, 'parent')!
let host: Window
let post: ReturnType<typeof vi.fn>
let dispose = () => {}
function send(type: string, data: object = {}, origin = window.location.origin, source = host) {
  window.dispatchEvent(new MessageEvent('message', { origin, source, data: { channel: LUCI_CHANNEL, type, ...data } }))
}
function init(extra: object = {}) {
  send('init', { sid: SID, rpc: '/ubus', services: LUCI_PATH, route: '/', visible: true, ...extra })
}
beforeEach(() => {
  post = vi.fn(); host = { postMessage: post } as unknown as Window
  Object.defineProperty(window, 'parent', { configurable: true, value: host })
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  window.history.replaceState(null, '', '/')
  dispose = startLuciBridge().dispose
})
afterEach(() => {
  dispose()
  Object.defineProperty(window, 'parent', originalParent)
  setEndpoint('/ubus')
  usePageVisible.setState({ visible: true })
  vi.useRealTimers()
})

describe('LuCI child bridge', () => {
  it('accepts only the parent at the exact origin, validates SID and keeps it out of storage and URLs', () => {
    send('init', { sid: SID, rpc: '/ubus', services: LUCI_PATH }, 'https://elsewhere.invalid')
    send('init', { sid: SID, rpc: '/ubus', services: LUCI_PATH }, window.location.origin, {} as Window)
    init({ sid: '0'.repeat(32) }); init({ rpc: 'https://elsewhere.invalid/ubus' }); init({ services: '/services?sid=' + SID })
    expect(useSession.getState().sid).toBeNull()
    init({ route: '/wanbind/monitor' })
    expect(useSession.getState().sid).toBe(SID)
    expect(window.location.hash).toBe('#/wanbind/monitor')
    expect(window.location.href).not.toContain(SID)
    expect(window.sessionStorage.length).toBe(0)
    expect(window.localStorage.length).toBe(0)
    expect(post).toHaveBeenCalledWith({ channel: LUCI_CHANNEL, type: 'ready' }, window.location.origin)
  })

  it('waits for LuCI without a separate login form or an RPC request', async () => {
    const router = installRouter()
    render(<App />)
    expect(screen.getByText('Waiting for the LuCI session…')).toBeVisible()
    expect(screen.queryByLabelText('Password')).toBeNull()
    await expect(signIn('root', 'password')).resolves.toMatchObject({ ok: false })
    expect(router.calls).toHaveLength(0)
  })

  it('delegates navigation and logout, and changes the child route only when LuCI accepts', async () => {
    init(); post.mockClear()
    navigate('/pppoe')
    expect(window.location.hash).toBe('#/')
    expect(post).toHaveBeenLastCalledWith({ channel: LUCI_CHANNEL, type: 'navigate', route: '/pppoe' }, window.location.origin)
    const link = document.createElement('a'); link.href = hrefOf('/maintenance'); link.textContent = 'Maintenance'
    document.body.append(link); fireEvent.click(link); link.remove()
    expect(post).toHaveBeenLastCalledWith({ channel: LUCI_CHANNEL, type: 'navigate', route: '/maintenance' }, window.location.origin)
    send('route', { route: '/pppoe' }); expect(window.location.hash).toBe('#/pppoe')
    send('route', { route: '//outside' }); expect(window.location.hash).toBe('#/pppoe')
    expect(servicesHref('/pppoe')).toBe(`${LUCI_PATH}#/pppoe`)
    await signOut(); expect(post).toHaveBeenLastCalledWith({ channel: LUCI_CHANNEL, type: 'logout' }, window.location.origin)
  })

  it('keeps dirty state while any editor still has changes', () => {
    init()
    const a = trackEdits(), b = trackEdits()
    a(); expect(post.mock.calls.at(-1)?.[0]).toMatchObject({ type: 'dirty', dirty: true })
    b(); expect(post.mock.calls.at(-1)?.[0]).toMatchObject({ type: 'dirty', dirty: false })
  })

  it('sends query replacements to the host with their preceding route, preserving unrelated keys', () => {
    init({ route: '/wanbind/bindings?source=home&sort=id' }); post.mockClear()
    const historyLength = window.history.length
    writeHashParams({ filter: '02:42:39:00:00:01', limit: '500' }, ['sort'])
    const route = '/wanbind/bindings?source=home&filter=02%3A42%3A39%3A00%3A00%3A01&limit=500'
    expect(window.location.hash).toBe('#' + route)
    expect(window.history.length).toBe(historyLength)
    expect(post).toHaveBeenLastCalledWith({ channel: LUCI_CHANNEL, type: 'replace-query',
      route, previous: '/wanbind/bindings?source=home&sort=id' }, window.location.origin)
    send('route', { route })
    expect(post).toHaveBeenCalledTimes(1)
  })

  it('restores paged queries from host history and cancels a pending filter debounce', async () => {
    vi.useFakeTimers()
    init({ route: '/wanbind/bindings?source=home&filter=old&limit=500&sort=-wan&offset=500' })
    const read = vi.fn(async (query: PageQuery) => ({ ok: true as const,
      data: { rows: [], total: 1000, matching: 0, read: true, capped: false, auditing: null, sort: query.sort } }))
    const { result } = renderHook(() => usePagedSource(read, { url: true, sort: 'id' }))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(read).toHaveBeenLastCalledWith({ offset: 500, limit: 500, filter: 'old', sort: '-wan' })
    act(() => result.current.setFilterText('pending input'))
    act(() => send('route', { route: '/wanbind/bindings?source=home&filter=restored&limit=100&sort=wan' }))
    await act(async () => { await vi.advanceTimersByTimeAsync(300) })
    expect(result.current.filterText).toBe('restored')
    expect(read).toHaveBeenLastCalledWith({ offset: 0, limit: 100, filter: 'restored', sort: 'wan' })
    expect(window.location.hash).not.toContain('pending')
    post.mockClear()
    act(() => result.current.setPageSize(500))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(post).toHaveBeenLastCalledWith({ channel: LUCI_CHANNEL, type: 'replace-query',
      previous: '/wanbind/bindings?source=home&filter=restored&limit=100&sort=wan',
      route: '/wanbind/bindings?source=home&filter=restored&limit=500&sort=wan' }, window.location.origin)
  })

  it('does not mistake a forbidden operation for expiry, but hands an expired session back to LuCI', async () => {
    const router = installRouter()
    router.sessions.set(SID, { username: 'root', createdAt: Date.now(), lastUsed: Date.now() })
    init()
    await expect(call('bm.agent', 'config_show')).rejects.toMatchObject({ code: -32002 })
    await waitFor(() => expect(router.calls.at(-1)).toMatchObject({ object: 'session', method: 'access' }))
    expect(useSession.getState().sid).toBe(SID)
    router.sessions.delete(SID)
    await expect(call('bm.agent', 'info')).rejects.toMatchObject({ code: -32002 })
    await waitFor(() => expect(useSession.getState().sid).toBeNull())
    expect(post).toHaveBeenLastCalledWith({ channel: LUCI_CHANNEL, type: 'session-expired' }, window.location.origin)
  })

  it('stops polling when LuCI leaves the view and ignores an in-flight answer', async () => {
    vi.useFakeTimers()
    let resolve!: (value: number) => void
    const read = vi.fn(() => new Promise<number>(r => { resolve = r }))
    function Probe() { const value = usePoll(read, 1000); return <p>{value ?? 'unknown'}</p> }
    init(); render(<Probe />)
    expect(read).toHaveBeenCalledTimes(1)
    act(() => send('stop'))
    await act(async () => { resolve(42); await vi.advanceTimersByTimeAsync(10_000) })
    expect(screen.getByText('unknown')).toBeVisible()
    expect(read).toHaveBeenCalledTimes(1)
    expect(useSession.getState().sid).toBeNull()
  })
})
