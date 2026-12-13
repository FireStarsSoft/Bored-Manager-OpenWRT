import { render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { answers } from '../../../../ci/ui/mock-answers.mjs'
import { signIn, useSession } from '../../api/session'
import { refreshAgent, useAgent } from '../../app/agent'
import { App } from '../../app/App'
import { installRouter } from '../../test/router'

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useAgent.setState({ info: null, error: null })
})

afterEach(() => {
  window.location.hash = '#/'
})

type Answers = NonNullable<Parameters<typeof installRouter>[0]>['answers']

async function openOverview(options: Parameters<typeof installRouter>[0] = {}) {
  const router = installRouter(options)
  await signIn('root', 'mock')
  await refreshAgent()
  window.location.hash = '#/'
  render(<App />)
  await screen.findByRole('heading', { level: 1, name: 'Overview' })
  return router
}

/** The pool daemon's 2.5.0 `info`, which the 2.5.0 road reads for its session counts. */
const pppoeInfo250 = () => ({ name: 'bm-pppoe', release: '2.5.0', apiVersion: 5, started: 1_726_700_000, uptime: 3_600, pools: [] })

/** A 2.5.0 agent: no `methods[]` at all, so nothing newer than 2.5.0 is asked (O115). */
function agent250(): Answers {
  return {
    ...answers,
    'bm.agent info': (args, context) => {
      const { methods: _methods, contractRev: _rev, ...rest } = answers['bm.agent info'](args, context) as Record<string, unknown>
      return { ...rest, release: '2.5.0' }
    },
    'bm.pppoe info': pppoeInfo250
  }
}

describe('#/ over the mock router', () => {
  it('draws the figures, the charts and the three daemons from the dashboard', async () => {
    await openOverview()
    const sessions = await screen.findByRole('group', { name: 'PPPoE sessions up' })
    await waitFor(() => expect(sessions).toHaveTextContent('45'))
    expect(sessions).toHaveTextContent('2 dialing, 1 in error, of 48')
    expect(screen.getByRole('group', { name: 'Clients bound' })).toHaveTextContent('380')
    for (const name of ['Agent', 'WAN Binding', 'PPPoE Dialer']) {
      expect(within(await screen.findByRole('region', { name })).getByText('running')).toBeVisible()
    }
    expect(screen.getByRole('region', { name: 'PPPoE Dialer' })).toHaveTextContent('48')
  })

  it('offers the install of a missing group from the requirements card, as a job', async () => {
    await openOverview()
    const card = await screen.findByRole('region', { name: 'Requirements' })
    expect(await within(card).findByRole('button', { name: 'Install PPPoE support' })).toBeEnabled()
    expect(within(card).getByText('PPPoE tools')).toBeVisible()
  })

  it('falls back to the 2.5.0 reads on an agent that does not name the dashboard (O115)', async () => {
    const router = await openOverview({ answers: agent250() })
    await waitFor(() => expect(router.calls.some((c) => c.object === 'bm.pppoe' && c.method === 'info')).toBe(true))
    expect(router.calls.some((c) => c.method === 'dashboard' || c.method === 'readiness')).toBe(false)
    const asked = router.calls.find((c) => c.object === 'bm.pppoe' && c.method === 'info')
    expect(asked?.args).toEqual({ members: false })
  })

  it('falls back the same way when the agent names the dashboard but answers status 3 for it', async () => {
    const { 'bm.agent dashboard': _gone, ...rest } = answers
    const router = await openOverview({ answers: { ...rest, 'bm.pppoe info': pppoeInfo250 } })
    await waitFor(() => expect(router.calls.some((c) => c.object === 'bm.pppoe' && c.method === 'info')).toBe(true), { timeout: 2000 }) // at once, not at the next five-second tick
    expect(await screen.findByRole('group', { name: 'PPPoE sessions up' })).toHaveTextContent('0')
  })

  it('says a feature package that is not installed is missing, and what the router goes without', async () => {
    const withoutBinding: Answers = {
      ...answers,
      'bm.agent info': (args, context) => {
        const info = answers['bm.agent info'](args, context) as { provides: string[]; features: Array<{ name: string }> }
        return { ...info, provides: info.provides.filter((one) => one !== 'binding' && one !== 'direct'), features: info.features.filter((one) => one.name !== 'bm-wanbind') }
      }
    }
    const router = await openOverview({ answers: withoutBinding })
    const card = await screen.findByRole('region', { name: 'WAN Binding' })
    expect(within(card).getByText('not installed')).toBeVisible()
    expect(within(card).getByText(/bm-wanbind is not installed\. Without it there is no WAN Binding on this router/)).toBeVisible()
    expect(router.calls.some((c) => c.object === 'bm.wanbind')).toBe(false)
  })
})
