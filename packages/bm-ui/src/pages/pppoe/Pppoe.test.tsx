import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { toast } from 'sonner'

import { answers } from '../../../../ci/ui/mock-answers.mjs'
import { ARGS } from '../../api/client.gen'
import { signIn, useSession } from '../../api/session'
import { refreshAgent, useAgent } from '../../app/agent'
import { App } from '../../app/App'
import { refreshPppoe, usePppoe } from '../../app/pppoe'
import { installRouter } from '../../test/router'
import { poolFields } from './poolFields'

beforeEach(() => {
  toast.dismiss()
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useAgent.setState({ info: null, error: null })
  usePppoe.setState({ info: null, error: null })
})

afterEach(() => {
  window.location.hash = '#/'
})

async function open(route: string, options: Parameters<typeof installRouter>[0] = {}) {
  const router = installRouter(options)
  await signIn('root', 'mock')
  await refreshAgent()
  window.location.hash = `#${route}`
  render(<App />)
  return router
}

/** The first of the mock router's account names or passwords to reach the page's text - with its surroundings - or null. */
const leaked = (pattern: RegExp) => {
  const text = document.body.textContent ?? ''
  const hit = pattern.exec(text)
  return hit ? text.slice(Math.max(0, hit.index - 40), hit.index + hit[0].length + 40) : null
}

const menuOf = async (name: string) => {
  const trigger = await screen.findByRole('button', { name: `Actions for ${name}` })
  fireEvent.keyDown(trigger, { key: 'Enter' })
  return trigger
}

describe('#/pppoe over the mock router', () => {
  it('lists the pools and never draws an account name the router sent', async () => {
    await open('/pppoe')
    expect(await screen.findByRole('link', { name: 'FPT fibre' })).toHaveAttribute('href', '#/pppoe/fpt')
    expect(screen.getByRole('link', { name: 'VNPT' })).toBeVisible()
    await waitFor(() => expect(document.body.textContent).toContain('FPT fibre'))
    expect(leaked(/fpt-shared-account|vnpt-2\d\d/)).toBeNull()
  })

  it('keeps the three 2.5.0 controls, each on its own verb', async () => {
    const router = await open('/pppoe')
    fireEvent.click(await screen.findByRole('button', { name: 'Refresh from netifd' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'reconcile')).toBe(true))
    fireEvent.click(screen.getByRole('button', { name: 'Enable flow offload' }))
    const offload = await screen.findByRole('alertdialog', { name: 'Turn on fw4 software flow offload?' })
    fireEvent.click(within(offload).getByRole('button', { name: 'Enable flow offload' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'tune_set')?.args).toEqual({ flow_offload: true }))
    const legacy = await screen.findByRole('region', { name: 'Pools from the old model' })
    fireEvent.click(within(legacy).getByRole('button', { name: 'Delete the old pool old1…' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Delete the pool old1?' })
    expect(within(confirm).getByText(/Removes its 8 numbered sessions/)).toBeVisible()
    const verb = within(confirm).getByRole('button', { name: 'Delete it' })
    expect(verb).toBeDisabled()
    fireEvent.change(within(confirm).getByLabelText('Type old1 to delete it'), { target: { value: 'old1' } })
    fireEvent.click(verb)
    await waitFor(() => expect(router.calls.find((c) => c.method === 'pool_delete')?.args).toMatchObject({ id: 'old1' }))
    expect(router.calls.find((c) => c.method === 'pool_delete')?.args).not.toHaveProperty('force')
  })

  it('keeps the filter, the page and the sort in the address, and reads them back (O119)', async () => {
    await open('/pppoe?filter=vn&sort=-members')
    expect(await screen.findByRole('link', { name: 'VNPT' })).toBeVisible()
    expect(screen.queryByRole('link', { name: 'FPT fibre' })).toBeNull()
    expect(screen.getByRole('searchbox', { name: 'Filter the pools' })).toHaveValue('vn')
    const filter = screen.getByRole('searchbox', { name: 'Filter the pools' })
    filter.focus()
    fireEvent.change(filter, { target: { value: 'fpt' } })
    await waitFor(() => expect(window.location.hash).toBe('#/pppoe?filter=fpt&sort=-members'))
    expect(await screen.findByRole('link', { name: 'FPT fibre' })).toBeVisible()
    // The query is not the route: rewriting it is not a move to another page, so focus stays in the box.
    expect(filter).toHaveFocus()
  })

  it('applies the daemon settings through settings_set, and says a number out of bounds under the form', async () => {
    const router = await open('/pppoe')
    const settings = await screen.findByRole('region', { name: 'Daemon settings' })
    const interval = within(settings).getByLabelText('Counter interval (seconds)', { exact: false })
    fireEvent.change(interval, { target: { value: '0' } })
    fireEvent.click(within(settings).getByRole('button', { name: 'Apply' }))
    // Said under the box it is about, which takes the focus - not in a banner under the form.
    await waitFor(() => expect(interval).toHaveAttribute('aria-invalid', 'true'))
    expect(within(settings).getByText('Counter interval (seconds) has to be a whole number from 1 to 300.')).toBeVisible()
    expect(interval).toHaveFocus()
    expect(router.calls.some((c) => c.method === 'settings_set')).toBe(false)
    fireEvent.change(interval, { target: { value: '10' } })
    fireEvent.click(within(settings).getByRole('button', { name: 'Apply' }))
    // With the countdown: settings_set is on the arming list and this router reports a guard policy.
    await waitFor(() => expect(router.calls.find((c) => c.method === 'settings_set')?.args).toEqual({ enabled: true, counter_interval: 10, redial_after: 30, redial_batch: 8, guard: 'arm' }))
  })

  it('says a refused refresh under the title, and keeps a refused offload in its dialog with the router’s sentence', async () => {
    await open('/pppoe', { scenario: 'refusals' })
    fireEvent.click(await screen.findByRole('button', { name: 'Refresh from netifd' }))
    expect(await screen.findByText('The router did not refresh from netifd')).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Enable flow offload' }))
    const offload = await screen.findByRole('alertdialog', { name: 'Turn on fw4 software flow offload?' })
    fireEvent.click(within(offload).getByRole('button', { name: 'Enable flow offload' }))
    expect(await within(offload).findByText('The mock router refuses every change in the refusals scenario.')).toBeVisible()
    expect(screen.getByRole('alertdialog', { name: 'Turn on fw4 software flow offload?' })).toBeVisible()
  })

  it('creates a pool of five hundred through pool_check, then pool_add, and opens its page', async () => {
    const router = await open('/pppoe')
    fireEvent.click(await screen.findByRole('button', { name: 'Create a pool' }))
    const sheet = await screen.findByRole('dialog', { name: 'Create a pool' })
    fireEvent.change(within(sheet).getByLabelText('Pool name', { exact: false }), { target: { value: 'viettel' } })
    fireEvent.click(within(sheet).getByRole('combobox', { name: /^Carrier(?! mode)/ }))
    fireEvent.change(await screen.findByLabelText('Search the carriers'), { target: { value: 'eth2' } })
    fireEvent.click(await screen.findByRole('option', { name: /^eth2/ }))
    fireEvent.change(within(sheet).getByLabelText(/^Shared account$/), { target: { value: 'viettel-shared' } })
    fireEvent.change(within(sheet).getByLabelText(/^Shared account password$/), { target: { value: 'not-a-real-password' } })
    fireEvent.change(within(sheet).getByLabelText('Members', { exact: false }), { target: { value: '1001-1500' } })
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and create' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'pool_add')).toBe(true))
    expect(router.calls.filter((c) => c.method === 'pool_check' || c.method === 'pool_add').map((c) => c.method)).toEqual(['pool_check', 'pool_add'])
    const made = (router.calls.find((c) => c.method === 'pool_add')?.args ?? {}) as { members?: unknown[] }
    expect(made).toMatchObject({ id: 'viettel', carrier: 'eth2', mode: 'multi', username: 'viettel-shared' })
    expect(made.members).toHaveLength(500)
    expect(await screen.findByRole('heading', { level: 1, name: 'viettel' })).toBeVisible()
  })

  it('gives the focus back to Create a pool when its editor is closed', async () => {
    await open('/pppoe')
    const create = await screen.findByRole('button', { name: 'Create a pool' })
    create.focus()
    fireEvent.click(create)
    const sheet = await screen.findByRole('dialog', { name: 'Create a pool' })
    await waitFor(() => expect(sheet.contains(document.activeElement)).toBe(true))
    fireEvent.keyDown(document.activeElement ?? sheet, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Create a pool' })).toBeNull())
    await waitFor(() => expect(create).toHaveFocus())
  })

  it('gives the focus back to the pool’s menu button when an editor opened from it is closed', async () => {
    await open('/pppoe')
    // Focused first, as the keyboard leaves it before Enter opens the menu.
    ;(await screen.findByRole('button', { name: 'Actions for FPT fibre' })).focus()
    const trigger = await menuOf('FPT fibre')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Edit…' }))
    const sheet = await screen.findByRole('dialog', { name: 'Edit pool FPT fibre' })
    await waitFor(() => expect(sheet.contains(document.activeElement)).toBe(true))
    fireEvent.keyDown(document.activeElement ?? sheet, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit pool FPT fibre' })).toBeNull())
    await waitFor(() => expect(trigger).toHaveFocus())
  })
})

describe('unread PPPoE configuration', () => {
  async function unreadOn(route: string) {
    let read = false
    const reason = 'The network configuration could not be read. Restore access to /etc/config/network and refresh.'
    await open(route, { answers: {
      ...answers,
      'bm.pppoe info': (args, context) => ({ ...answers['bm.pppoe info'](args, context), read, ...(read ? {} : { reason }) }),
      'bm.pppoe sessions': (args, context) => ({ ...answers['bm.pppoe sessions'](args, context), read, ...(read ? {} : { reason }) })
    } })
    expect(await screen.findByText(reason)).toBeVisible()
    const errors = screen.getByRole('group', { name: 'In error' })
    expect(within(errors).getByText('—')).toBeVisible()
    expect(within(errors).queryByText('0')).toBeNull()
    expect(await screen.findAllByText('Not read - the current state is unavailable.')).not.toHaveLength(0)
    if (route === '/pppoe') {
      const pool = (await screen.findByRole('link', { name: 'FPT fibre' })).closest('tr')!
      expect(within(pool).getAllByText('—')).toHaveLength(2)
      expect(screen.getByRole('button', { name: 'Create a pool' })).toBeEnabled()
    } else {
      expect(screen.getByRole('heading', { level: 1, name: 'FPT fibre' })).toBeVisible()
      expect(within(screen.getByRole('group', { name: 'Up' })).getByText('—')).toBeVisible()
      expect(screen.getByRole('button', { name: 'Edit' })).toBeEnabled()
    }
    read = true
    await act(() => refreshPppoe())
    await waitFor(() => expect(screen.queryByText(reason)).toBeNull())
    expect(within(errors).queryByText('—')).toBeNull()
  }
  it('retains known pools, hides state counts and recovers on /pppoe', () => unreadOn('/pppoe'))
  it('retains known pools, hides state counts and recovers on /pppoe/fpt', () => unreadOn('/pppoe/fpt'))
})

describe('#/pppoe/<id> over the mock router', () => {
  it('draws a pool of five hundred on one page (scenario 5000)', async () => {
    await open('/pppoe/pool1', { scenario: '5000' })
    expect(await screen.findByText(/1–500 of 500/)).toBeVisible()
  })

  it('sends each of the five actions as `action`, and the pool-wide ones by name', async () => {
    const router = await open('/pppoe/fpt')
    const verbs = [
      ['Start', null],
      ['Stop…', 'Stop'],
      ['Redial…', 'Redial'],
      ['Disable…', 'Disable']
    ] as const
    for (const [item, verb] of verbs) {
      await menuOf('fpt101')
      fireEvent.click(await screen.findByRole('menuitem', { name: item }))
      const dialog = await screen.findByRole('alertdialog')
      fireEvent.click(within(dialog).getByRole('button', { name: verb ?? item }))
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
    }
    await menuOf('fpt101')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Enable' }))
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Enable' }))
    await waitFor(() => expect(router.calls.filter((c) => c.method === 'action')).toHaveLength(5))
    expect(router.calls.filter((c) => c.method === 'action').map((c) => c.args)).toEqual(
      ['up', 'down', 'redial', 'disable', 'enable'].map((action) => ({ action, sections: ['fpt101'] }))
    )
    fireEvent.click(screen.getByRole('button', { name: 'Stop all' }))
    const bulk = await screen.findByRole('alertdialog', { name: 'Stop every session of FPT fibre?' })
    expect(within(bulk).getByText('Stops all 32 sessions of FPT fibre. Anybody using them loses their connection.')).toBeVisible()
    fireEvent.click(within(bulk).getByRole('button', { name: 'Stop all' }))
    await waitFor(() => expect(router.calls.filter((c) => c.method === 'action').at(-1)?.args).toEqual({ action: 'down', id: 'fpt' }))
  })

  it.each([
    ['up', 'Start', 'Start'], ['down', 'Stop…', 'Stop'],
    ['redial', 'Redial…', 'Redial'], ['disable', 'Disable…', 'Disable'],
    ['enable', 'Enable', 'Enable']
  ])('keeps an unacknowledged %s visible without a success notification or automatic retry', async (action, item, verb) => {
    const reason = (action === 'enable' || action === 'disable' ? 'configuration was saved and a network reload was requested. ' : '') +
      'the router did not acknowledge: fpt101 (down). Some requests may already have taken effect; refresh session status before retrying.'
    const router = await open('/pppoe/fpt', { answers: {
      ...answers,
      'bm.pppoe sessions': (args, context) => {
        const response = answers['bm.pppoe sessions'](args, context)
        if (!Array.isArray(response.sessions)) throw new Error('The session fixture must supply rows')
        return { ...response, sessions: response.sessions.map((row: { section: string; autostart: boolean }) =>
          row.section === 'fpt101' ? { ...row, autostart: action !== 'enable' } : row) }
      },
      'bm.pppoe action': () => ({ ok: false, action, pool: 'fpt', sections: ['fpt101'], skipped: [], reason })
    } })
    await menuOf('fpt101')
    fireEvent.click(await screen.findByRole('menuitem', { name: item }))
    const dialog = await screen.findByRole('alertdialog')
    fireEvent.click(within(dialog).getByRole('button', { name: verb }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(reason)
    expect(dialog).toBeVisible()
    expect(document.querySelector('[data-sonner-toast][data-type="success"]')).toBeNull()
    expect(router.calls.filter(call => call.method === 'action')).toHaveLength(1)
    expect(router.calls.some(call => call.method === 'guard_arm')).toBe(false)
  })

  it('draws a control for every argument of pool_set but guard and source, with the credential boxes empty', async () => {
    await open('/pppoe/fpt')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
    const sheet = await screen.findByRole('dialog', { name: 'Edit pool FPT fibre' })
    const fields = poolFields(true)
    for (const key of Object.keys(ARGS['bm.pppoe'].pool_set.args)) {
      if (key === 'guard' || key === 'source') continue
      expect(within(sheet).getAllByText(fields[key].label, { exact: true }).length, key).toBeGreaterThan(0)
    }
    expect(within(sheet).getByLabelText(/^Shared account$/)).toHaveValue('')
    expect(within(sheet).getByLabelText(/^Shared account password$/)).toHaveValue('')
    expect(within(sheet).getByLabelText('Pool name', { exact: false })).toHaveAttribute('readonly')
    expect(leaked(/fpt-shared-account|not-a-real-password/)).toBeNull()
  })

  it('says a mistake in the members box under the box, moves the focus there, and asks the router nothing', async () => {
    const router = await open('/pppoe/fpt')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
    const sheet = await screen.findByRole('dialog', { name: 'Edit pool FPT fibre' })
    const members = within(sheet).getByLabelText('Members', { exact: false })
    fireEvent.change(members, { target: { value: '101-132\n5000' } })
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and write' }))
    await waitFor(() => expect(members).toHaveAttribute('aria-invalid', 'true'))
    expect(within(sheet).getByText('line 2: 5000 is outside 0-4094')).toBeVisible()
    expect(members).toHaveFocus()
    expect(router.calls.some((c) => c.method === 'pool_check' || c.method === 'pool_set')).toBe(false)
  })

  it('round-trips an edit through pool_check before pool_set writes it', async () => {
    const router = await open('/pppoe/fpt')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
    const sheet = await screen.findByRole('dialog', { name: 'Edit pool FPT fibre' })
    fireEvent.change(within(sheet).getByLabelText('Label', { exact: false }), { target: { value: 'FPT fibre east' } })
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and write' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'pool_set')).toBe(true))
    const order = router.calls.filter((c) => c.method === 'pool_check' || c.method === 'pool_set').map((c) => c.method)
    expect(order).toEqual(['pool_check', 'pool_set'])
    const written = router.calls.find((c) => c.method === 'pool_set')?.args ?? {}
    expect(written).toMatchObject({ id: 'fpt', label: 'FPT fibre east', members: expect.any(Array) })
    expect('username' in written || 'password' in written).toBe(false)
    expect(await screen.findByRole('heading', { level: 1, name: 'FPT fibre east' })).toBeVisible()
  })

  it('shows shared carrier impact before writing and invalidates review after an edit', async () => {
    const label = 'Reloading shared carrier eth1 may interrupt other sessions'
    const detail = 'Bare PPPoE sessions can apply IPv6 or MTU settings to the shared carrier during network reload, interrupting its other sessions and VLANs. Schedule this change during maintenance.'
    const router = await open('/pppoe/fpt', { answers: {
      ...answers,
      'bm.pppoe pool_check': () => ({ ok: true, findings: [{ level: 'warning', label, detail }] })
    } })
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
    const sheet = await screen.findByRole('dialog', { name: 'Edit pool FPT fibre' })
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and write' }))
    expect(await within(sheet).findByText(label)).toBeVisible()
    expect(within(sheet).getByText(detail)).toBeVisible()
    expect(await within(sheet).findByRole('button', { name: 'Apply with possible interruption' })).toBeVisible()
    expect(router.calls.filter((c) => c.method === 'pool_set')).toHaveLength(0)
    fireEvent.change(within(sheet).getByLabelText('Label', { exact: false }), { target: { value: 'Reviewed change' } })
    expect(within(sheet).queryByRole('button', { name: 'Apply with possible interruption' })).toBeNull()
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and write' }))
    fireEvent.click(await within(sheet).findByRole('button', { name: 'Apply with possible interruption' }))
    await waitFor(() => expect(router.calls.filter((c) => c.method === 'pool_set')).toHaveLength(1))
    const checks = router.calls.filter((c) => c.method === 'pool_check')
    expect(checks).toHaveLength(2)
    expect(router.calls.find((c) => c.method === 'pool_set')?.args).toMatchObject(checks[1]!.args)
    expect(await screen.findByRole('heading', { level: 1, name: 'Reviewed change' })).toBeVisible()
  })
})

describe('a router without bm-pppoe-pool', () => {
  /** The mock router's answers, with the agent no longer listing the pool daemon - what `bm.agent info` says once the package is removed. */
  const withoutPppoe: NonNullable<Parameters<typeof installRouter>[0]>['answers'] = {
    ...answers,
    'bm.agent info': (args, context) => {
      const info = answers['bm.agent info'](args, context) as { provides: string[]; features: Array<{ name: string }> }
      return { ...info, provides: info.provides.filter((one) => one !== 'pppoe'), features: info.features.filter((one) => one.name !== 'bm-pppoe-pool') }
    }
  }

  /** The page names the package and what the router goes without, and its own poll - waited for - asks the pool daemon nothing. */
  async function saysSoOn(route: string) {
    const router = await open(route, { answers: withoutPppoe })
    expect(await screen.findByText('bm-pppoe-pool is not installed')).toBeVisible()
    expect(screen.getByText(/^Without it this router dials no pools\./)).toBeVisible()
    await act(() => refreshPppoe())
    expect(router.calls.filter((c) => c.object === 'bm.pppoe').map((c) => c.method)).toEqual([])
  }

  it('says so on the PPPoE page, and asks the pool daemon nothing', () => saysSoOn('/pppoe'))
  it('says so on a pool page, and asks the pool daemon nothing', () => saysSoOn('/pppoe/fpt'))

  it('asks it nothing from a pool page opened before the agent has answered', async () => {
    const router = installRouter({ answers: withoutPppoe })
    await signIn('root', 'mock')
    // The agent's answer is held until the page is on screen - a reload landing on a pool's address.
    let release = () => {}
    const held = new Promise<void>((resolve) => {
      release = () => resolve()
    })
    const handle = router.handle
    router.handle = async (body) => {
      if (String(body).includes('"bm.agent","info"')) await held
      return handle(body)
    }
    window.location.hash = '#/pppoe/fpt'
    render(<App />)
    expect(await screen.findByRole('navigation', { name: 'Breadcrumb' })).toBeVisible()
    release()
    expect(await screen.findByText('bm-pppoe-pool is not installed')).toBeVisible()
    await act(() => refreshPppoe())
    expect(router.calls.filter((c) => c.object === 'bm.pppoe').map((c) => c.method)).toEqual([])
  })
})
