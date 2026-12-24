import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { installRouter, sentBodies } from '../test/router'
import { agent } from './client.gen'
import { endSession, FRESH_SESSION_MS, signIn, signOut, useSession } from './session'

const SID = /^[0-9a-f]{32}$/

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
})

afterEach(() => {
  vi.useRealTimers()
})

describe('signIn()', () => {
  it('uses a memory-only session even in the standalone development fixture', async () => {
    installRouter()
    const result = await signIn('root', 'mock')
    expect(result).toEqual({ ok: true })
    const { sid, username } = useSession.getState()
    expect(sid).toMatch(SID)
    expect(username).toBe('root')

    const [[login]] = sentBodies() as Array<Array<{ params: unknown[] }>>
    expect(login.params).toEqual(['00000000000000000000000000000000', 'session', 'login', { username: 'root', password: 'mock' }])

    const stored = window.sessionStorage.getItem('bm-ui.session') ?? ''
    expect(stored).toBe('')
    expect(stored).not.toContain('mock')
    expect(JSON.stringify(useSession.getState())).not.toContain('mock')
    expect(window.localStorage.length).toBe(0)
    expect(window.location.href).not.toContain(sid as string)
  })

  it('says so, in a sentence, when the router does not know the login', async () => {
    installRouter()
    expect(await signIn('root', 'wrong')).toEqual({ ok: false, error: 'The router did not accept that login name and password.' })
    expect(useSession.getState().sid).toBeNull()
    expect(window.sessionStorage.getItem('bm-ui.session')).toBeNull()
  })

  it('asks for both halves before it sends anything', async () => {
    const router = installRouter()
    expect(await signIn('  ', 'x')).toEqual({ ok: false, error: 'Enter the router login and its password.' })
    expect(await signIn('root', '')).toEqual({ ok: false, error: 'Enter the router login and its password.' })
    expect(router.calls).toHaveLength(0)
  })
})

describe('an ended session', () => {
  it('opens the sign-in again with the reason when a call is refused -32002, the login name kept', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    const router = installRouter({ scenario: 'expired', now: () => Date.now() })
    await signIn('root', 'mock')
    vi.setSystemTime(Date.now() + 16_000)
    await expect(agent.info()).rejects.toMatchObject({ code: -32002 })
    expect(router.scenario).toBe('expired')
    const state = useSession.getState()
    expect(state.sid).toBeNull()
    expect(state.username).toBe('root')
    expect(state.ended).toContain('The router asked for a new sign-in')
    expect(window.sessionStorage.getItem('bm-ui.session')).toBeNull()
  })

  it('does not reopen it for a refusal in the first seconds of a session - that is the ACL, not an ended session', async () => {
    const router = installRouter()
    await signIn('root', 'mock')
    const { sid } = useSession.getState()
    // A method the generated ACL does not grant: refused -32002 at once.
    router.setScenario('default')
    const { call } = await import('./ubus')
    await expect(call('bm.agent', 'config_show')).rejects.toMatchObject({ code: -32002 })
    expect(Date.now() - useSession.getState().signedInAt).toBeLessThan(FRESH_SESSION_MS)
    expect(useSession.getState().sid).toBe(sid)
    expect(useSession.getState().ended).toBeNull()
  })

  it('endSession() forgets the id and keeps the reason', () => {
    useSession.setState({ sid: 'b'.repeat(32), username: 'root', signedInAt: 1, ended: null })
    endSession('Because.')
    expect(useSession.getState()).toMatchObject({ sid: null, username: 'root', ended: 'Because.' })
  })
})

describe('signOut()', () => {
  it('forgets the session at once and destroys it on the router', async () => {
    const router = installRouter()
    await signIn('root', 'mock')
    const { sid } = useSession.getState()
    await signOut()
    expect(useSession.getState()).toMatchObject({ sid: null, username: null, ended: null })
    expect(window.sessionStorage.getItem('bm-ui.session')).toBeNull()
    expect(router.calls.at(-1)).toMatchObject({ object: 'session', method: 'destroy' })
    expect(router.sessions.has(sid as string)).toBe(false)
  })
})
