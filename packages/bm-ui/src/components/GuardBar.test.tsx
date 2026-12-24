import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { armGuard } from '../../../ci/ui/mock-answers.mjs'
import { signIn, useSession } from '../api/session'
import { useGuardStore } from '../app/guard'
import { installRouter } from '../test/router'
import { GuardBar } from './GuardBar'

async function settle(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

async function signedInRouter() {
  const router = installRouter()
  await signIn('root', 'mock')
  return router
}

function sent(router: Awaited<ReturnType<typeof signedInRouter>>) {
  return router.calls.map((call) => `${call.object} ${call.method}`)
}

beforeEach(() => {
  vi.useFakeTimers()
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useGuardStore.setState({ reading: null, readAt: 0, silent: null })
})

afterEach(() => {
  vi.useRealTimers()
})

describe('GuardBar over the mock router', () => {
  it('counts down from the router\'s remaining, once a second, and asks the router only every five', async () => {
    const router = await signedInRouter()
    armGuard(router.store, { now: Date.now(), seconds: 120 })
    render(<GuardBar />)
    await settle()
    expect(screen.getByRole('timer')).toHaveTextContent('02:00')
    await settle(1000)
    expect(screen.getByRole('timer')).toHaveTextContent('01:59')
    await settle(1000)
    expect(screen.getByRole('timer')).toHaveTextContent('01:58')
    expect(sent(router).filter((one) => one === 'bm.agent guard_status')).toHaveLength(1)
    await settle(3000)
    expect(sent(router).filter((one) => one === 'bm.agent guard_status')).toHaveLength(2)
  })

  it('sends guard_confirm when the change is kept, and goes quiet once the router says nothing is armed', async () => {
    const router = await signedInRouter()
    armGuard(router.store, { now: Date.now(), seconds: 120 })
    render(<GuardBar />)
    await settle()
    fireEvent.click(screen.getByRole('button', { name: 'Keep these changes' }))
    await settle()
    expect(sent(router)).toContain('bm.agent guard_confirm')
    expect(screen.queryByRole('timer')).not.toBeInTheDocument()
    expect(screen.getByText('No change waiting to be confirmed')).toBeInTheDocument()
  })

  it('sends guard_cancel only from the confirmation that names what Undo does', async () => {
    const router = await signedInRouter()
    armGuard(router.store, { now: Date.now(), seconds: 120 })
    render(<GuardBar />)
    await settle()
    fireEvent.click(screen.getByRole('button', { name: 'Undo now' }))
    await settle()
    expect(sent(router)).not.toContain('bm.agent guard_cancel')
    expect(screen.getByRole('alertdialog')).toHaveAccessibleDescription(/Everything changed since then is undone/)
    fireEvent.click(screen.getAllByRole('button', { name: 'Undo now' }).at(-1)!)
    await settle()
    expect(sent(router)).toContain('bm.agent guard_cancel')
  })

  it('draws the last thirty seconds as expiring', async () => {
    const router = await signedInRouter()
    armGuard(router.store, { now: Date.now(), seconds: 25 })
    render(<GuardBar />)
    await settle()
    expect(document.querySelector('[data-guard]')).toHaveAttribute('data-guard', 'expiring')
    expect(screen.getByRole('timer')).toHaveClass('text-bad-text')
  })

  it('keeps the countdown when a poll fails, and says the reading may be stale', async () => {
    const router = await signedInRouter()
    armGuard(router.store, { now: Date.now(), seconds: 120 })
    render(<GuardBar />)
    await settle()
    router.setScenario('stopped')
    await settle(5000)
    expect(screen.getByRole('timer')).toHaveTextContent('01:55')
    expect(screen.getByText(/The last check did not get an answer: The router has no such service listening/)).toBeInTheDocument()
  })
})
