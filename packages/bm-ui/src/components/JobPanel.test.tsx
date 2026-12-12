import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Asked } from '../api/run'
import { dismissJob, JOB_POLL_MS, startJob, useJobs, type JobSnapshot } from '../app/jobs'
import { JobDock } from './JobPanel'

async function settle(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

/** A reader that answers each snapshot in turn, then the last one for ever. */
function readerOf(...answers: Array<Asked<JobSnapshot>>) {
  let i = 0
  return vi.fn(async () => answers[Math.min(i++, answers.length - 1)])
}

const ok = (data: JobSnapshot): Asked<JobSnapshot> => ({ ok: true, data })

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  for (const job of useJobs.getState().jobs) dismissJob(job.id)
  vi.useRealTimers()
})

describe('JobPanel', () => {
  it('polls a job every two seconds until it is done, and then stops asking', async () => {
    const read = readerOf(
      ok({ state: 'queued' }),
      ok({ state: 'running', step: 'Downloading bm-agent 2.7.0', freeKb: 11264 }),
      ok({ state: 'done', step: 'Installed and started' })
    )
    render(<JobDock />)
    act(() => startJob('j1', 'Update to 2.7.0', read))
    await settle()
    expect(screen.getByRole('region', { name: 'Update to 2.7.0' })).toHaveAttribute('data-state', 'queued')
    await settle(JOB_POLL_MS)
    expect(screen.getByText('Downloading bm-agent 2.7.0')).toBeInTheDocument()
    expect(screen.getByText('11 MB free on the router')).toBeInTheDocument()
    await settle(JOB_POLL_MS)
    expect(screen.getByRole('region', { name: 'Update to 2.7.0' })).toHaveAttribute('data-state', 'done')
    await settle(JOB_POLL_MS * 5)
    expect(read).toHaveBeenCalledTimes(3)
  })

  it('shows what a failed step printed, and its exit status', async () => {
    render(<JobDock />)
    act(() => startJob('j2', 'Install bm-wanbind', readerOf(ok({ state: 'failed', reason: 'apk could not verify the package signature.', exit: 99, output: 'UNTRUSTED signature' }))))
    await settle()
    expect(screen.getByText('apk could not verify the package signature.')).toHaveClass('text-bad-text')
    expect(screen.getByText('Exit status 99')).toBeInTheDocument()
    expect(screen.getByText('UNTRUSTED signature')).toBeInTheDocument()
  })

  it('keeps asking through a check that got no answer, and says so', async () => {
    const read = readerOf(
      ok({ state: 'running', step: 'Restarting the daemons' }),
      { ok: false, error: 'The router did not answer. The connection may have gone.', cause: null },
      ok({ state: 'done' })
    )
    render(<JobDock />)
    act(() => startJob('j3', 'Update to 2.7.0', read))
    await settle()
    await settle(JOB_POLL_MS)
    expect(screen.getByText(/The last check did not get an answer/)).toBeInTheDocument()
    expect(screen.getByText('Restarting the daemons')).toBeInTheDocument()
    await settle(JOB_POLL_MS)
    expect(screen.getByRole('region', { name: 'Update to 2.7.0' })).toHaveAttribute('data-state', 'done')
  })

  it('outlives the component that started it: the dock draws every job the store holds', async () => {
    act(() => startJob('j4', 'Install bm-pppoe-pool', readerOf(ok({ state: 'running' }))))
    await settle()
    render(<JobDock />)
    expect(screen.getByRole('region', { name: 'Install bm-pppoe-pool' })).toBeInTheDocument()
  })
})
