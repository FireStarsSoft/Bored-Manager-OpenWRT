import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { signIn, useSession } from '../../api/session'
import { refreshAgent, useAgent } from '../../app/agent'
import { App } from '../../app/App'
import { useJobs } from '../../app/jobs'
import { answers } from '../../../../ci/ui/mock-answers.mjs'
import { installRouter } from '../../test/router'

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  useAgent.setState({ info: null, error: null })
  useJobs.setState({ jobs: [] })
})

afterEach(() => {
  vi.useRealTimers()
  window.location.hash = '#/'
})

/** Signed in over the mock router, the agent read, and the page drawn at #/maintenance. */
async function openMaintenance(options: Parameters<typeof installRouter>[0] = {}) {
  const router = installRouter(options)
  await signIn('root', 'mock')
  await refreshAgent()
  window.location.hash = '#/maintenance'
  render(<App />)
  await screen.findByRole('heading', { level: 1, name: 'Maintenance' })
  return router
}

const section = (name: string) => screen.findByRole('region', { name })

describe('#/maintenance over the mock router', () => {
  it('round-trips the Scaling section through tune_set and reads the router back', async () => {
    const router = await openMaintenance()
    const scaling = await section('Scaling')
    const field = await within(scaling).findByLabelText('Connection tracking table (conntrack max)')
    expect(field).toHaveValue('65536')
    fireEvent.change(field, { target: { value: '262144' } })
    fireEvent.click(within(scaling).getByRole('button', { name: 'Apply and persist' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'tune_set')).toBe(true))
    const sent = router.calls.find((c) => c.method === 'tune_set')
    expect(sent?.args).toMatchObject({ conntrack_max: 262144, gc_thresh1: 1024, gc_thresh2: 2048, gc_thresh3: 4096, flow_offload: false })
    await waitFor(() => expect(router.calls.filter((c) => c.method === 'tune_get')).toHaveLength(2))
    await waitFor(() => expect(within(scaling).getByLabelText('Connection tracking table (conntrack max)')).toHaveValue('262144'))
  })

  it("says the router's refusal under the conntrack field when the limit is below what it is tracking now", async () => {
    await openMaintenance()
    const scaling = await section('Scaling')
    const field = await within(scaling).findByLabelText('Connection tracking table (conntrack max)')
    fireEvent.change(field, { target: { value: '20000' } })
    fireEvent.click(within(scaling).getByRole('button', { name: 'Apply and persist' }))
    const refusal = await within(scaling).findByText(/conntrack_max 20000 is below the 21430 connections/)
    expect(field.getAttribute('aria-describedby')).toContain(refusal.id)
    expect(field).toHaveAttribute('aria-invalid', 'true')
  })

  it('fills the form from what the capacity report says this router needs', async () => {
    await openMaintenance()
    const scaling = await section('Scaling')
    await within(scaling).findByLabelText('Connection tracking table (conntrack max)')
    // The capacity report has landed once the package releases are listed.
    await within(await section('Updates')).findByText('bm-ui')
    fireEvent.click(within(scaling).getByRole('button', { name: 'Sized for this router' }))
    expect(within(scaling).getByLabelText('Connection tracking table (conntrack max)')).toHaveValue('131072')
    expect(within(scaling).getByLabelText('Refuse new (gc_thresh3)')).toHaveValue('8192')
    expect(within(scaling).getByText(/Filled in from what this router says it needs/)).toBeVisible()
  })

  it("keeps an install job's panel through a 300 s job, then asks again and the group is gone", async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'], shouldAdvanceTime: true })
    const router = await openMaintenance()
    router.store.installSeconds = 100
    const packages = await section('Packages the features need')
    fireEvent.click(await within(packages).findByRole('button', { name: 'Install PPPoE support' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Install PPPoE support on the router?' })
    expect(within(confirm).getByText(/ppp, ppp-mod-pppoe, kmod-pppoe/)).toBeVisible()
    fireEvent.click(within(confirm).getByRole('button', { name: 'Install' }))
    const panel = await screen.findByRole('region', { name: 'Install PPPoE support' })
    await act(async () => {
      await vi.advanceTimersByTimeAsync(150_000)
    })
    expect(panel).toHaveAttribute('data-state', 'running')
    expect(within(packages).getByRole('button', { name: 'Installing…' })).toBeDisabled()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(160_000)
    })
    expect(screen.getByRole('region', { name: 'Install PPPoE support' })).toHaveAttribute('data-state', 'done')
    expect(router.calls.filter((c) => c.method === 'install_package').map((c) => c.args)).toEqual([
      { name: 'ppp', update: true },
      { name: 'ppp-mod-pppoe', update: false },
      { name: 'kmod-pppoe', update: false }
    ])
    expect(await within(packages).findByText('Every package the installed features need is on the router.')).toBeVisible()
  })

  it('checks for an update, runs it as a job through its steps, and the countdown is armed', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'], shouldAdvanceTime: true })
    const router = await openMaintenance()
    const updates = await section('Updates')
    fireEvent.click(within(updates).getByRole('button', { name: 'Check for updates' }))
    expect(await within(updates).findByRole('heading', { name: '2.7.0 is available' })).toBeVisible()
    fireEvent.click(within(updates).getByRole('button', { name: 'Update now…' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Install 2.7.0 now?' })
    fireEvent.click(within(confirm).getByRole('button', { name: 'Update now' }))
    const panel = await screen.findByRole('region', { name: 'Update to 2.7.0' })
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6_000)
    })
    expect(panel).toHaveAttribute('data-state', 'running')
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000)
    })
    expect(screen.getByRole('region', { name: 'Update to 2.7.0' })).toHaveAttribute('data-state', 'done')
    expect(router.calls.find((c) => c.method === 'update_apply')?.args).toMatchObject({ dry_run: false, guard: 'arm', timeout: 180 })
    expect(await screen.findByRole('button', { name: 'Keep these changes' })).toBeVisible()
  })

  it('takes a snapshot, compares one with its credentials hidden, restores after the dry run, and names the time it deletes', async () => {
    const router = await openMaintenance()
    const snapshots = await section('Snapshots')
    await within(snapshots).findAllByRole('button', { name: /Actions for the snapshot of/ })
    fireEvent.click(within(snapshots).getByRole('button', { name: 'Take a snapshot now' }))
    await waitFor(() => expect(within(snapshots).getAllByRole('button', { name: /Actions for the snapshot of/ })).toHaveLength(5))

    const menus = within(snapshots).getAllByRole('button', { name: /Actions for the snapshot of/ })
    fireEvent.keyDown(menus[1], { key: 'Enter' })
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Compare with now' }))
    const diff = await screen.findByRole('dialog', { name: /Changes since/ })
    // The line that comes back and the line that goes: both named, neither value shown.
    expect(await within(diff).findAllByText(/option password '••••••'/)).toHaveLength(2)
    expect(within(diff).queryByText(/not-a-real-password|an-older-password/)).toBeNull()
    fireEvent.click(within(diff).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(menus[1]).toHaveFocus())

    fireEvent.keyDown(menus[1], { key: 'Enter' })
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Restore…' }))
    const restore = await screen.findByRole('alertdialog', { name: /Restore the snapshot from/ })
    expect(await within(restore).findByText(/6 configuration line\(s\) will change, across: bm_pppoe, bm_wanbind/)).toBeVisible()
    fireEvent.click(within(restore).getByRole('button', { name: 'Restore it' }))
    await waitFor(() => expect(router.calls.some((c) => c.method === 'config_restore' && c.args.dry_run === false)).toBe(true))

    const latest = within(snapshots).getAllByRole('button', { name: /Actions for the snapshot of/ })
    fireEvent.keyDown(latest[2], { key: 'Enter' })
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Delete…' }))
    const remove = await screen.findByRole('alertdialog', { name: 'Delete this snapshot?' })
    expect(within(remove).getByText(/Deletes the snapshot (the countdown took|taken) at .+\. There is no way back to it afterwards\./)).toBeVisible()
  })

  it('says every refusal beside the control that was refused (scenario refusals)', async () => {
    await openMaintenance({ scenario: 'refusals' })
    const snapshots = await section('Snapshots')
    fireEvent.click(within(snapshots).getByRole('button', { name: 'Take a snapshot now' }))
    expect(await within(snapshots).findByText('The mock router refuses every change in the refusals scenario.')).toBeVisible()

    const scaling = await section('Scaling')
    const field = await within(scaling).findByLabelText('Connection tracking table (conntrack max)')
    fireEvent.change(field, { target: { value: '262144' } })
    fireEvent.click(within(scaling).getByRole('button', { name: 'Apply and persist' }))
    expect(await within(scaling).findByText('The mock router refuses every change in the refusals scenario.')).toBeVisible()

    const updates = await section('Updates')
    fireEvent.click(within(updates).getByRole('button', { name: 'Check for updates' }))
    expect(await within(updates).findByText('The mock router refuses every change in the refusals scenario.')).toBeVisible()
  })

  it('draws on a router with nothing on it yet - no snapshot, no update, nothing to install', async () => {
    const empty = {
      ...answers,
      'bm.agent config_list': () => ({ snapshots: [] }),
      'bm.agent readiness': (args: Record<string, unknown>, context: Parameters<(typeof answers)[string]>[1]) => ({ ...answers['bm.agent readiness'](args, context), groups: [] })
    }
    await openMaintenance({ answers: empty })
    expect(await within(await section('Snapshots')).findByText('This router has taken no snapshot yet.')).toBeVisible()
    expect(await within(await section('Updates')).findByText(/No update has been applied on this router/)).toBeVisible()
    expect(await within(await section('Packages the features need')).findByText('Every package the installed features need is on the router.')).toBeVisible()
  })
})
