import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { answers } from '../../../../ci/ui/mock-answers.mjs'
import { ARGS } from '../../api/client.gen'
import { signIn, useSession } from '../../api/session'
import { refreshAgent, useAgent } from '../../app/agent'
import { App } from '../../app/App'
import { refreshWanbind, useWanbind } from '../../app/wanbind'
import { installRouter } from '../../test/router'
import { bindingFields } from './bindingFields'
import { instanceFields } from './instanceFields'

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useAgent.setState({ info: null, error: null })
  useWanbind.setState({ info: null, error: null })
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

const menuOf = async (name: string) => {
  const trigger = await screen.findByRole('button', { name: `Actions for ${name}` })
  fireEvent.keyDown(trigger, { key: 'Enter' })
  return trigger
}

describe('#/wanbind/instances over the mock router', () => {
  it('lists every instance in the file with its seats as a bar, switched-off ones included', async () => {
    await open('/wanbind/instances')
    const table = await screen.findByRole('table', { name: 'Instances' })
    expect(await within(table).findByRole('button', { name: 'Actions for home' })).toBeInTheDocument()
    expect(within(table).getByRole('button', { name: 'Actions for guest' })).toBeInTheDocument()
    expect(within(table).getByRole('img', { name: '40 bound, 1 held and 3 waiting, of 48 seats' })).toBeInTheDocument()
    expect(within(table).getByText('switched off')).toBeVisible()
  })

  it('draws a control for every argument of instance_set but guard, range_from, range_to and clients_per_wan by name', async () => {
    await open('/wanbind/instances')
    fireEvent.click(await screen.findByRole('button', { name: 'Add an instance' }))
    const sheet = await screen.findByRole('dialog', { name: 'Add an instance' })
    const fields = instanceFields(false)
    for (const key of Object.keys(ARGS['bm.wanbind'].instance_set.args)) {
      if (key === 'guard') continue
      expect(within(sheet).getAllByText(fields[key].label, { exact: true }).length, key).toBeGreaterThan(0)
    }
    expect(within(sheet).getByLabelText('Address range from', { exact: false })).toBeInTheDocument()
    expect(within(sheet).getByLabelText('Address range to', { exact: false })).toBeInTheDocument()
    expect(within(sheet).getByLabelText('Clients per WAN', { exact: false })).toHaveValue(1)
  })

  it('reads an instance back into the editor, and stops to name what an edit moves before it writes', async () => {
    const router = await open('/wanbind/instances')
    await menuOf('home')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Edit…' }))
    const sheet = await screen.findByRole('dialog', { name: 'Edit instance home' })
    expect(within(sheet).getByLabelText('Clients per WAN', { exact: false })).toHaveValue(1)
    fireEvent.change(within(sheet).getByLabelText('Address range from', { exact: false }), { target: { value: '192.168.1.100' } })
    fireEvent.change(within(sheet).getByLabelText('Address range to', { exact: false }), { target: { value: '192.168.1.199' } })
    fireEvent.change(within(sheet).getByLabelText('Clients per WAN', { exact: false }), { target: { value: '2' } })
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and save' }))
    expect(await within(sheet).findByText('This change moves rules that are already on the router')).toBeVisible()
    expect(within(sheet).getByText('range_from')).toBeVisible()
    expect(router.calls.some((c) => c.method === 'instance_set')).toBe(false)
    fireEvent.click(within(sheet).getByRole('button', { name: 'Write it and move them' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'instance_set')?.args).toMatchObject({ id: 'home', range_from: '192.168.1.100', range_to: '192.168.1.199', clients_per_wan: 2 }))
  })

  it('stops an instance only through a dialog that names its bound clients, and deletes one only once its name is typed', async () => {
    const router = await open('/wanbind/instances')
    await menuOf('home')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Stop…' }))
    const stop = await screen.findByRole('alertdialog', { name: 'Stop instance home?' })
    expect(within(stop).getByText(/Its 40 bound client\(s\) go back/)).toBeVisible()
    fireEvent.click(within(stop).getByRole('button', { name: 'Stop' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'instance_set')?.args).toMatchObject({ id: 'home', enabled: false }))
    await menuOf('guest')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Delete…' }))
    const del = await screen.findByRole('alertdialog', { name: 'Delete instance guest?' })
    const verb = within(del).getByRole('button', { name: 'Delete it' })
    expect(verb).toBeDisabled()
    fireEvent.change(within(del).getByLabelText('Type guest to delete it'), { target: { value: 'guest' } })
    fireEvent.click(verb)
    await waitFor(() => expect(router.calls.find((c) => c.method === 'instance_delete')?.args).toMatchObject({ id: 'guest' }))
  })

  it('shows what the file configures when the binder is silent (scenario stopped)', async () => {
    await open('/wanbind/instances', { scenario: 'stopped' })
    expect(await screen.findByText('The bm-wanbind service is not answering')).toBeVisible()
    expect(await screen.findByRole('heading', { name: 'Instances in /etc/config/bm_wanbind' })).toBeVisible()
  })

  it('says the router has not read its interfaces whole yet, and how far the audit has got (scenario 5000)', async () => {
    await open('/wanbind/instances', { scenario: '5000' })
    expect(await screen.findByText('The router has not read its interfaces whole yet')).toBeVisible()
    expect(screen.getByText(/Its audit is at 3,500 of 5,000 interfaces/)).toBeVisible()
  })
})

describe('#/wanbind/bindings over the mock router', () => {
  it('draws a control for every argument of bind but guard, and checks with bind_check before bind writes', async () => {
    const router = await open('/wanbind/bindings')
    fireEvent.click(await screen.findByRole('button', { name: 'Add a binding' }))
    const sheet = await screen.findByRole('dialog', { name: 'Add a binding' })
    const fields = bindingFields(false)
    for (const key of Object.keys(ARGS['bm.wanbind'].bind.args)) {
      if (key === 'guard') continue
      expect(within(sheet).getAllByText(fields[key].label, { exact: true }).length, key).toBeGreaterThan(0)
    }
    fireEvent.change(within(sheet).getByLabelText('Name', { exact: false }), { target: { value: 'desk' } })
    fireEvent.change(within(sheet).getByLabelText('Address', { exact: false }), { target: { value: '192.168.1.60' } })
    fireEvent.click(within(sheet).getByRole('combobox', { name: /^WAN/ }))
    fireEvent.change(await screen.findByLabelText('Search the WANs'), { target: { value: 'fpt101' } })
    fireEvent.click(await screen.findByRole('option', { name: /^fpt101/ }))
    fireEvent.click(within(sheet).getByRole('button', { name: 'Check and add' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'bind')).toBe(true))
    const order = router.calls.filter((c) => c.method === 'bind_check' || c.method === 'bind').map((c) => c.method)
    expect(order).toEqual(['bind_check', 'bind'])
    expect(router.calls.find((c) => c.method === 'bind')?.args).toMatchObject({ id: 'desk', ip: '192.168.1.60', wan: 'fpt101' })
  })

  it('pages five thousand bindings at 500, asking the router for each page (scenario 5000)', async () => {
    const router = await open('/wanbind/bindings?limit=500', { scenario: '5000' })
    expect(await screen.findByText(/1–500 of 5,000/)).toBeVisible()
    const asked = router.calls.filter((c) => c.method === 'bindings')
    expect(asked.at(-1)?.args).toMatchObject({ offset: 0, limit: 500 })
  })

  it('pins an instance’s client to a WAN of its pool, saying who loses the WAN first', async () => {
    const router = await open('/wanbind/bindings?source=home')
    const trigger = await menuOf('02:42:c0:a8:00:01')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Pin…' }))
    const dialog = await screen.findByRole('alertdialog', { name: 'Pin 02:42:c0:a8:00:01 to a WAN?' })
    expect(within(dialog).getByText(/Whoever holds the WAN you choose loses it/)).toBeVisible()
    fireEvent.click(within(dialog).getByRole('combobox', { name: /^WAN/ }))
    fireEvent.click(await screen.findByRole('option', { name: /^fpt105/ }))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Pin it' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'pin')?.args).toEqual({ instance: 'home', mac: '02:42:c0:a8:00:01', wan: 'fpt105' }))
    await waitFor(() => expect(trigger).toHaveFocus())
  })

  it('keeps the queue and the held clients apart, and lets a held one back in', async () => {
    const router = await open('/wanbind/bindings?tab=waiting')
    expect(await screen.findByText('waiting-1')).toBeVisible()
    fireEvent.mouseDown(screen.getByRole('tab', { name: 'Held' }))
    fireEvent.click(screen.getByRole('tab', { name: 'Held' }))
    expect(await screen.findByText('tv-lounge')).toBeVisible()
    expect(screen.queryByText('waiting-1')).toBeNull()
    // The router is asked for the held rows: `waiting` has no selector for them, and a page cut from the
    // queue holds none of them past its first page - the rows above prove nothing about that on a queue
    // short enough to fit on one page.
    expect(router.calls.filter((c) => c.method === 'waiting').at(-1)?.args).toMatchObject({ filter: 'held' })
    await menuOf('02:42:c0:a8:03:b6')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Let back in…' }))
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Let back in' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'release')?.args).toEqual({ instance: 'home', mac: '02:42:c0:a8:03:b6' }))
  })

  it('draws what happened to an instance’s clients from events, once an instance is chosen', async () => {
    const router = await open('/wanbind/bindings?tab=events')
    expect(await screen.findByText('Choose an instance')).toBeVisible()
    expect(router.calls.some((c) => c.method === 'events')).toBe(false)
    window.location.hash = '#/wanbind/bindings?tab=events&source=home'
    window.dispatchEvent(new HashChangeEvent('hashchange'))
    const table = await screen.findByRole('table', { name: 'What happened in home' })
    expect(within(table).getAllByRole('row')).toHaveLength(13)
    expect(router.calls.find((c) => c.method === 'events')?.args).toMatchObject({ instance: 'home', offset: 0, limit: 50 })
  })

  it('deletes a hand-placed binding only once its name is typed, and moves an instance’s client with reassign', async () => {
    const router = await open('/wanbind/bindings')
    await menuOf('printer')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Delete…' }))
    const del = await screen.findByRole('alertdialog', { name: 'Delete binding printer?' })
    expect(within(del).getByRole('button', { name: 'Delete it' })).toBeDisabled()
    fireEvent.change(within(del).getByLabelText('Type printer to delete it'), { target: { value: 'printer' } })
    fireEvent.click(within(del).getByRole('button', { name: 'Delete it' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'unbind')?.args).toMatchObject({ id: 'printer' }))
    await menuOf('02:42:c0:a8:00:02')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Move…' }))
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Move' }))
    await waitFor(() => expect(router.calls.find((c) => c.method === 'reassign')?.args).toEqual({ instance: 'home', mac: '02:42:c0:a8:00:02' }))
  })

  it('switches a hand-placed binding off through bind, after bind_check has seen the same spec', async () => {
    const router = await open('/wanbind/bindings?source=manual')
    await menuOf('printer')
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Disable…' }))
    const dialog = await screen.findByRole('alertdialog', { name: 'Switch binding printer off?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Disable' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'bind')).toBe(true))
    const order = router.calls.filter((c) => c.method === 'bind_check' || c.method === 'bind').map((c) => c.method)
    expect(order).toEqual(['bind_check', 'bind'])
    expect(router.calls.find((c) => c.method === 'bind')?.args).toMatchObject({ id: 'printer', ip: '192.168.1.20', wan: 'vnpt215', enabled: false })
  })
})

describe('a router without bm-wanbind', () => {
  /** The mock router's answers, with the agent no longer listing the binder - what `bm.agent info` says once the package is removed. */
  const withoutBinding: NonNullable<Parameters<typeof installRouter>[0]>['answers'] = {
    ...answers,
    'bm.agent info': (args, context) => {
      const info = answers['bm.agent info'](args, context) as { provides: string[]; features: Array<{ name: string }> }
      return { ...info, provides: info.provides.filter((one) => one !== 'binding' && one !== 'direct'), features: info.features.filter((one) => one.name !== 'bm-wanbind') }
    }
  }

  /** The page names the package and what the router goes without, and its own poll - waited for - asks bm.wanbind nothing. */
  async function saysSoOn(route: string, without: RegExp) {
    const router = await open(route, { answers: withoutBinding })
    expect(await screen.findByText('bm-wanbind is not installed')).toBeVisible()
    expect(screen.getByText(without)).toBeVisible()
    await act(() => refreshWanbind())
    expect(router.calls.filter((c) => c.object === 'bm.wanbind').map((c) => c.method)).toEqual([])
  }

  it('says so on Instances, and asks bm.wanbind nothing', () => saysSoOn('/wanbind/instances', /^Without it there is no WAN Binding on this router/))
  it('says so on Bindings, and asks bm.wanbind nothing', () => saysSoOn('/wanbind/bindings', /^Without it there is no WAN Binding on this router/))
  it('says so on Settings, and asks bm.wanbind nothing', () => saysSoOn('/wanbind/settings', /^Without it there is no WAN Binding on this router/))
  it('says so on the Monitor, and asks bm.wanbind nothing', () => saysSoOn('/wanbind/monitor', /^Without it nothing on this router writes a binding rule/))
})
