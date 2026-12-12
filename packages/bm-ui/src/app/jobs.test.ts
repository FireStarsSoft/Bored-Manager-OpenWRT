import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { dismissJob, isRunning, startJob, useJobs, type JobSnapshot } from './jobs'

beforeEach(() => {
  vi.useFakeTimers()
  useJobs.setState({ jobs: [] })
})

afterEach(() => {
  vi.useRealTimers()
})

describe('jobs', () => {
  it('tells the card that started a job how it ended, once, with the last reading', async () => {
    const readings: JobSnapshot[] = [{ state: 'running', step: 'one' }, { state: 'running', step: 'two' }, { state: 'done', step: 'three' }]
    const settled = vi.fn()
    startJob('install-pppoe', 'Install PPPoE support', async () => ({ ok: true, data: readings.shift() ?? { state: 'done' } }), settled)
    await vi.advanceTimersByTimeAsync(0)
    expect(isRunning(useJobs.getState().jobs[0])).toBe(true)
    await vi.advanceTimersByTimeAsync(10_000)
    expect(settled).toHaveBeenCalledTimes(1)
    expect(settled).toHaveBeenCalledWith({ state: 'done', step: 'three' })
    expect(isRunning(useJobs.getState().jobs[0])).toBe(false)
  })

  it('tells nobody once the panel was dismissed before the job ended', async () => {
    const settled = vi.fn()
    startJob('update', 'Update to 2.7.0', async () => ({ ok: true, data: { state: 'running' } }), settled)
    await vi.advanceTimersByTimeAsync(0)
    dismissJob('update')
    await vi.advanceTimersByTimeAsync(10_000)
    expect(settled).not.toHaveBeenCalled()
    expect(useJobs.getState().jobs).toEqual([])
  })
})
