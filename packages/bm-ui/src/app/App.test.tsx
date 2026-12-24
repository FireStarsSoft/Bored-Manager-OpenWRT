import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useSession } from '../api/session'
import { installRouter } from '../test/router'
import { App } from './App'
import { useAgent } from './agent'

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useAgent.setState({ info: null, error: null })
  window.location.hash = '#/'
})

afterEach(() => {
  vi.useRealTimers()
})

async function signInThroughTheForm() {
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'mock' } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
  return screen.findByRole('heading', { level: 1, name: 'Overview' })
}

describe('the page, end to end over the mock router', () => {
  it("signs in and shows the agent's release - the first call through the generated client", async () => {
    const router = installRouter()
    render(<App />)
    expect(await signInThroughTheForm()).toBeVisible()
    expect(router.calls[0]).toMatchObject({ object: 'session', method: 'login' })
    expect(router.calls.map((c) => `${c.object} ${c.method}`)).toContain('bm.agent info')
    expect(await screen.findByText(/2\.6\.0/, { selector: 'header span' })).toBeVisible()
    expect(await screen.findByRole('region', { name: 'PPPoE Dialer' })).toBeVisible()
  })

  it('draws the Overview from bm.status when the daemons are stopped (scenario stopped)', async () => {
    installRouter({ scenario: 'stopped' })
    render(<App />)
    await signInThroughTheForm()
    expect(await screen.findByText('bm-agent is not answering')).toBeVisible()
    const daemons = await screen.findByRole('region', { name: 'Daemons' })
    expect(within(daemons).getAllByText('stopped')).toHaveLength(3)
    expect(screen.getByText('a password is set', { exact: false })).toBeVisible()
    expect(screen.queryByText(/fpt-account/)).toBeNull()
  })

  it('never asks the pool daemon for its pools on a router with a dashboard - the reply carries account names', async () => {
    const router = installRouter()
    render(<App />)
    await signInThroughTheForm()
    await screen.findByRole('region', { name: 'PPPoE Dialer' })
    expect(router.calls.some((c) => c.object === 'bm.agent' && c.method === 'dashboard')).toBe(true)
    expect(router.calls.some((c) => c.object === 'bm.pppoe' && c.method === 'info')).toBe(false)
  })

  it('says the router did not answer in time, where the answer would have been (scenario slow)', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'], shouldAdvanceTime: true })
    installRouter({ scenario: 'slow' })
    render(<App />)
    await signInThroughTheForm()
    // bm-agent info times out at 20 s, the page falls back to bm.status, and
    // that - held past the ceiling too - is said where its answer would be.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(45_000)
    })
    expect(await screen.findByText(/did not answer within 20 seconds/)).toBeVisible()
  })

  it('keeps the page and opens the sign-in dialog with the reason when the session ends (scenario expired)', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'], shouldAdvanceTime: true })
    installRouter({ scenario: 'expired', now: () => Date.now() })
    render(<App />)
    await signInThroughTheForm()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000)
    })
    const dialog = await screen.findByRole('dialog', { name: 'Sign in again' })
    expect(within(dialog).getByText(/The router asked for a new sign-in/)).toBeVisible()
    expect(within(dialog).getByLabelText('Login')).toHaveValue('root')
    expect(screen.getByRole('heading', { level: 1, name: 'Overview', hidden: true })).toBeInTheDocument()
  })

  it('signs out, forgetting the session, and is back at the sign-in', async () => {
    const router = installRouter()
    render(<App />)
    await signInThroughTheForm()
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(useSession.getState().sid).toBeNull()
    expect(router.calls.at(-1)).toMatchObject({ object: 'session', method: 'destroy' })
  })

  it('moves focus to the new page heading after following a link', async () => {
    installRouter()
    render(<App />)
    await signInThroughTheForm()
    fireEvent.click(screen.getAllByRole('link', { name: 'Maintenance' })[0])
    window.location.hash = '#/maintenance'
    const heading = await screen.findByRole('heading', { level: 1, name: 'Maintenance' })
    expect(heading).toHaveFocus()
    expect(document.title).toBe('Maintenance · Bored Manager')
  })
})
