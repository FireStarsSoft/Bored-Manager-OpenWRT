import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { answers } from '../../../../ci/ui/mock-answers.mjs'
import { ARGS } from '../../api/client.gen'
import { signIn, useSession } from '../../api/session'
import { refreshAgent, useAgent } from '../../app/agent'
import { App } from '../../app/App'
import { useWanbind } from '../../app/wanbind'
import { installRouter } from '../../test/router'
import { forgetExplanations } from './RuleDrawer'
import { settingsFields } from './settingsFields'

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useAgent.setState({ info: null, error: null })
  useWanbind.setState({ info: null, error: null })
  forgetExplanations()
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

const calls = (router: ReturnType<typeof installRouter>, method: string) => router.calls.filter((c) => c.object === 'bm.wanbind' && c.method === method)

describe('#/wanbind/monitor over the mock router', () => {
  it('loads one page of rules and explains a rule only when its row is opened, once', async () => {
    const router = await open('/wanbind/monitor')
    const table = await screen.findByRole('table', { name: 'Rules on this router' })
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(51))
    expect(calls(router, 'rules')).toHaveLength(1)
    expect(calls(router, 'rules')[0].args).toEqual({ offset: 0, limit: 50, filter: '', sort: '', reasons: false, collapse: true, tables: true })
    expect(calls(router, 'rule_explain')).toHaveLength(0)

    fireEvent.click(within(table).getByText('from 192.168.1.0/24'))
    const drawer = await screen.findByRole('dialog', { name: 'Rule at priority 5000' })
    expect(await within(drawer).findByText(/Nothing on this router claims this rule/)).toBeVisible()
    expect(calls(router, 'rule_explain').map((c) => c.args)).toEqual([{ pref: 5000, cidr: '192.168.1.0/24', dst: '', table: 900 }])

    fireEvent.keyDown(drawer, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    fireEvent.click(within(table).getByText('from 192.168.1.0/24'))
    expect(await within(await screen.findByRole('dialog', { name: 'Rule at priority 5000' })).findByText(/Nothing on this router claims this rule/)).toBeVisible()
    expect(calls(router, 'rule_explain')).toHaveLength(1)
  })

  it('asks the router for the rules a filter names, and links a hand-placed rule to its binding', async () => {
    const router = await open('/wanbind/monitor')
    const table = await screen.findByRole('table', { name: 'Rules on this router' })
    fireEvent.change(screen.getByLabelText('Filter the rules'), { target: { value: 'printer' } })
    await waitFor(() => expect(calls(router, 'rules').at(-1)?.args).toMatchObject({ filter: 'printer', offset: 0, limit: 50 }))
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2))
    fireEvent.click(within(table).getByText('from 192.168.1.20/32'))
    const drawer = await screen.findByRole('dialog', { name: 'Rule at priority 19000' })
    expect(within(drawer).getByRole('link', { name: 'Show its binding' })).toHaveAttribute('href', '#/wanbind/bindings?source=manual&filter=printer')
  })

  it('draws the rules by owner and how full each band is, counted over the whole router', async () => {
    await open('/wanbind/monitor')
    await waitFor(() => expect(screen.getByRole('group', { name: 'Rules on the router' })).toHaveTextContent('193'))
    expect(screen.getByRole('group', { name: 'This package’s' })).toHaveTextContent('44')
    const owners = screen.getByText('Rules by owner').closest('figure') as HTMLElement
    expect(within(owners).getByText('the router itself').closest('li')).toHaveTextContent('144')
    expect(within(owners).getByText('client').closest('li')).toHaveTextContent('40')
    const bands = screen.getByText('Priority bands').closest('figure') as HTMLElement
    expect(within(bands).getByRole('img', { name: 'Instance home: of 999 priorities, 40 taken by this package, 0 by somebody else, 959 free' })).toBeInTheDocument()
    expect(within(bands).getByRole('img', { name: 'Hand-placed bindings: of 1,000 priorities, 1 taken by this package, 0 by somebody else, 999 free' })).toBeInTheDocument()
  })

  it('names the one stranger that is read before this package’s rules', async () => {
    await open('/wanbind/monitor')
    const notice = await screen.findByText('1 rule is read before this package’s and can take a bound client’s traffic')
    expect(notice.closest('[data-tone]')).toHaveTextContent('5000: from 192.168.1.0/24 lookup 900')
  })

  it('runs a pass it waits for, and says what Verify found beside the button', async () => {
    const router = await open('/wanbind/monitor')
    fireEvent.click(await screen.findByRole('button', { name: 'Run a pass now' }))
    await waitFor(() => expect(calls(router, 'reconcile').map((c) => c.args)).toEqual([{ wait: true }]))
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }))
    const result = await screen.findByRole('region', { name: 'What the kernel holds, against what the router meant to write' })
    expect(await within(result).findByText('Every rule is in place')).toBeVisible()
    expect(within(result).getByText(/All 44 rules the router meant to write are in the kernel/)).toBeVisible()
    expect(calls(router, 'verify').map((c) => c.args)).toEqual([{}])
  })

  it('removes every rule only through a Confirm that names how many, and Verify then finds them missing', async () => {
    const router = await open('/wanbind/monitor')
    await screen.findByRole('group', { name: 'This package’s' })
    await waitFor(() => expect(screen.getByRole('group', { name: 'This package’s' })).toHaveTextContent('44'))
    fireEvent.click(screen.getByRole('button', { name: 'Remove every rule…' }))
    const dialog = await screen.findByRole('alertdialog', { name: 'Remove every rule this package wrote?' })
    expect(dialog).toHaveTextContent('Removes 45 ip rules: the 44 this package wrote, the fail-closed catch-alls included, and 1 written into the tables it parks addresses in.')
    expect(calls(router, 'flush')).toHaveLength(0)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove 45 rules' }))
    await waitFor(() => expect(calls(router, 'flush').map((c) => c.args)).toEqual([{}]))
    fireEvent.click(await screen.findByRole('button', { name: 'Verify' }))
    const result = await screen.findByRole('region', { name: 'What the kernel holds, against what the router meant to write' })
    expect(await within(result).findByText('44 missing, 0 unexpected')).toBeVisible()
  })

  it('says Verify compared nothing when the router could not read its rules, rather than that every rule is in place', async () => {
    const blind = () => ({ ok: true, read: false, checked: 0, present: 0, missing: [], extra: [], reason: 'the netlink dump did not answer' })
    await open('/wanbind/monitor', { answers: { ...answers, 'bm.wanbind verify': blind } })
    fireEvent.click(await screen.findByRole('button', { name: 'Verify' }))
    const result = await screen.findByRole('region', { name: 'What the kernel holds, against what the router meant to write' })
    expect(await within(result).findByText('Nothing was compared')).toBeVisible()
    expect(within(result).getByText('the netlink dump did not answer')).toBeVisible()
    expect(within(result).queryByText('Every rule is in place')).toBeNull()
  })

  it('lists the routing tables every rule points into, with what each does with a packet', async () => {
    await open('/wanbind/monitor')
    const tables = await screen.findByRole('table', { name: 'Routing tables' })
    await waitFor(() => expect(within(tables).getAllByRole('row')).toHaveLength(51))
    fireEvent.change(screen.getByLabelText('Filter the routing tables'), { target: { value: 'catch-all' } })
    const fence = await within(tables).findByRole('row', { name: /^3000/ })
    expect(within(tables).getAllByRole('row')).toHaveLength(2)
    expect(fence).toHaveTextContent("an instance's fail-closed catch-all")
    expect(fence).toHaveTextContent('unreachable default - a client landing here is blocked')
    expect(screen.getByText('The router’s own default route leaves by eth0 via 203.0.113.1.')).toBeVisible()
  })

  it('keeps the routing tables when the rules table is paged past the first page', async () => {
    // O120 took the routing-table panel off every page but the first, so the
    // page holds what page one gave it. That hold was written as a closure in
    // `rulesSource` and the view rebuilt the closure on every fetch, which made
    // it a no-op: the panel emptied the moment somebody turned a page, and said
    // the router had named no routing table at all. T85 found it; this is the
    // test that would have.
    const router = await open('/wanbind/monitor')
    const tables = await screen.findByRole('table', { name: 'Routing tables' })
    await waitFor(() => expect(within(tables).getAllByRole('row')).toHaveLength(51))

    const rules = await screen.findByRole('table', { name: 'Rules on this router' })
    await waitFor(() => expect(within(rules).getAllByRole('row').length).toBeGreaterThan(1))
    const firstOnPageOne = within(rules).getAllByRole('row')[1].textContent ?? ''

    fireEvent.click(screen.getAllByLabelText('Next page')[0])

    // The second page asks for no panel, so the router sends the main table
    // alone - and the page must still show what it was given on the first.
    await waitFor(() => expect(calls(router, 'rules').at(-1)?.args).toMatchObject({ offset: 50, tables: false }))

    // WAIT FOR THE SECOND PAGE TO BE ON SCREEN BEFORE READING THE PANEL. A
    // `waitFor` that only asserts the panel still has its rows passes on the
    // render before the reply lands - it would go green against the very
    // defect it exists for, which is how the first draft of this test proved
    // nothing. The rules table showing row 51 is the proof the reply arrived.
    await waitFor(() =>
      expect(within(rules).getAllByRole('row')[1].textContent).not.toBe(firstOnPageOne)
    )

    expect(within(tables).getAllByRole('row')).toHaveLength(51)
    expect(screen.queryByText(/named no routing table at all/)).toBeNull()
  })

  it('says the rules were not read rather than drawing an empty table', async () => {
    const blind = () => ({ ok: false, read: false, count: 0, raw: 0, offset: 0, capped: false, reasonsOmitted: false, limit: 50, rules: [], bands: { direct: { base: 19000, top: 19999 }, local: { base: 18000, top: 18063 }, instances: [] }, main: null, tables: [] })
    await open('/wanbind/monitor', { answers: { ...answers, 'bm.wanbind rules': blind } })
    expect(await screen.findByText('The router could not read its ip rules')).toBeVisible()
    expect(screen.queryByRole('table', { name: 'Rules on this router' })).toBeNull()
    expect(screen.getByRole('group', { name: 'Rules on the router' })).toHaveTextContent('Not read')
  })

  it('pages a router of twenty thousand rules one page at a time, and finds the stranger in its band (scenario 5000)', async () => {
    const router = await open('/wanbind/monitor', { scenario: '5000' })
    await waitFor(() => expect(screen.getByRole('group', { name: 'Rules on the router' })).toHaveTextContent('20,009'))
    expect(calls(router, 'rules')[0].args).toMatchObject({ offset: 0, limit: 50 })
    expect(await screen.findByText('1 rule in this package’s priorities was not written by it')).toBeVisible()
    const bands = screen.getByText('Priority bands').closest('figure') as HTMLElement
    expect(within(bands).getByRole('img', { name: 'Instance home: of 10,000 priorities, 5,000 taken by this package, 1 by somebody else, 4,999 free' })).toBeInTheDocument()
  })
})

describe('#/wanbind/settings over the mock router', () => {
  it('draws a labelled control for every argument of settings_set but guard', async () => {
    await open('/wanbind/settings')
    await screen.findByRole('button', { name: 'Apply' })
    fireEvent.click(screen.getByText('Numbering'))
    const fields = settingsFields()
    for (const key of Object.keys(ARGS['bm.wanbind'].settings_set.args)) {
      if (key === 'guard') continue
      expect(screen.getByLabelText(fields[key].label)).toBeInTheDocument()
    }
  })

  it('writes only what changed, through settings_set with the countdown, and reads the answer back', async () => {
    const router = await open('/wanbind/settings')
    const interval = await screen.findByLabelText('Pass interval (seconds)')
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    expect(await screen.findByText('Nothing changed yet.')).toBeVisible()
    expect(calls(router, 'settings_set')).toHaveLength(0)
    fireEvent.change(interval, { target: { value: '60' } })
    expect(screen.queryByText('Nothing changed yet.')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(calls(router, 'settings_set').map((c) => c.args)).toEqual([{ interval: 60, guard: 'arm' }]))
    await waitFor(() => expect(screen.getByLabelText('Pass interval (seconds)')).toHaveValue(60))
  })

  it('says a number out of bounds under its own box before the router is asked', async () => {
    const router = await open('/wanbind/settings')
    fireEvent.change(await screen.findByLabelText('Pass interval (seconds)'), { target: { value: '2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    expect(await screen.findByText('Pass interval (seconds) has to be a whole number from 5 to 3,600.')).toBeVisible()
    expect(screen.getByLabelText('Pass interval (seconds)')).toHaveAttribute('aria-invalid', 'true')
    expect(calls(router, 'settings_set')).toHaveLength(0)
  })

  it('puts the router’s refusal under the field it names', async () => {
    const router = await open('/wanbind/settings')
    await screen.findByRole('button', { name: 'Apply' })
    fireEvent.click(screen.getByText('Numbering'))
    fireEvent.change(screen.getByLabelText('LAN-local priority base'), { target: { value: '18990' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(calls(router, 'settings_set')).toHaveLength(1))
    expect(await screen.findByText(/local_pref_base 18990 opens a band of 64 that reaches 19053/)).toBeVisible()
    expect(screen.getByLabelText('LAN-local priority base')).toHaveAttribute('aria-invalid', 'true')
  })

  it('asks before switching the instances off, naming the clients who lose their WAN', async () => {
    const router = await open('/wanbind/settings')
    fireEvent.click(await screen.findByLabelText('Hand out WANs to clients'))
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    const dialog = await screen.findByRole('alertdialog', { name: 'Switch the instances off?' })
    expect(dialog).toHaveTextContent('Stops the running instance and takes its rules off the router first: bound clients lose their WAN (40) and waiting ones stop waiting for one (3).')
    expect(calls(router, 'settings_set')).toHaveLength(0)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Switch them off' }))
    await waitFor(() => expect(calls(router, 'settings_set').map((c) => c.args)).toEqual([{ enabled: false, guard: 'arm' }]))
  })

  it('says a refusal that names no field under the form (scenario refusals)', async () => {
    await open('/wanbind/settings', { scenario: 'refusals' })
    fireEvent.change(await screen.findByLabelText('Pass interval (seconds)'), { target: { value: '60' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The mock router refuses every change in the refusals scenario.')
  })
})
