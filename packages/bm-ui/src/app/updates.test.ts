import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { answers } from '../../../ci/ui/mock-answers.mjs'
import type { Asked } from '../api/run'
import { signIn, useSession } from '../api/session'
import { installRouter } from '../test/router'
import { GIVE_UP_MS, updateJob } from './updates'

let record: Record<string, unknown> = {}

beforeEach(async () => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  record = { at: 0, from: '2.6.0', to: '2.6.0', packages: [] }
  installRouter({ answers: { ...answers, 'bm.agent update_status': () => record } })
  await signIn('root', 'mock')
})

afterEach(() => {
  vi.useRealTimers()
})

const pending = () => new Promise<Asked<Record<string, unknown>>>(() => {})
const answered = (data: Record<string, unknown>) => () => Promise.resolve<Asked<Record<string, unknown>>>({ ok: true, data })

describe('an update watched as a job', () => {
  it('reads a live walk as running even while the record still carries the previous job id', async () => {
    record = { state: 'installing', step: 'download', job: 'update-1', from: '2.5.0', to: '2.6.0', packages: [] }
    const read = updateJob('update', 'update-1', pending)
    const answer = await read()
    expect(answer).toEqual({ ok: true, data: { state: 'running', step: 'Downloading the packages' } })
  })

  it("never reads the previous update's finished record as this one's", async () => {
    record = { state: 'done', job: 'update-1', from: '2.5.0', to: '2.6.0', packages: [], migrated: true }
    const read = updateJob('update', 'update-1', pending)
    expect((await read()).ok && (await read()).ok).toBe(true)
    const answer = await read()
    expect(answer.ok && answer.data.state).toBe('queued')
  })

  it('reads a finished record with a new job id as this job, done', async () => {
    record = { state: 'done', job: 'update-2', from: '2.6.0', to: '2.7.0', packages: [], migrated: true }
    const answer = await updateJob('update', 'update-1', pending)()
    expect(answer.ok && answer.data).toMatchObject({ state: 'done', step: 'Installed 2.7.0.' })
  })

  it("reads the send's own refusal as failed, with its reason and its hint", async () => {
    const read = updateJob('update', null, answered({ ok: false, reason: 'the manifest signature does not verify', hint: 'Check the key.' }))
    await Promise.resolve()
    const answer = await read()
    expect(answer.ok && answer.data).toEqual({ state: 'failed', reason: 'the manifest signature does not verify Check the key.' })
  })

  it('gives up with the transport sentence once the send failed and no record moved for 90 s', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    const read = updateJob('update', null, () => Promise.resolve({ ok: false, error: 'The router did not answer.', cause: null }))
    await Promise.resolve()
    const early = await read()
    expect(early.ok && early.data.state).toBe('queued')
    vi.setSystemTime(Date.now() + GIVE_UP_MS + 1_000)
    const late = await read()
    expect(late.ok && late.data).toEqual({ state: 'failed', reason: 'The router never recorded it: The router did not answer.' })
  })
})
