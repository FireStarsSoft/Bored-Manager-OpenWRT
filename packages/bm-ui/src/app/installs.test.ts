import { beforeEach, describe, expect, it, vi } from 'vitest'

import { answers } from '../../../ci/ui/mock-answers.mjs'
import { signIn, useSession } from '../api/session'
import { installRouter } from '../test/router'
import { installReader } from './installs'

beforeEach(async () => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
})

describe('a group installed as a sequence of jobs', () => {
  it('installs the packages one after another, refreshing the package index only for the first', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    const router = installRouter()
    router.store.installSeconds = 4
    await signIn('root', 'mock')
    const read = installReader(['ppp', 'ppp-mod-pppoe'])
    const first = await read()
    expect(first.ok && first.data.step).toBe('ppp (1 of 2): Checking the free space on the router')
    vi.setSystemTime(Date.now() + 5_000)
    const second = await read()
    expect(second.ok && second.data.state).toBe('running')
    const started = await read()
    expect(started.ok && started.data.step).toMatch(/^ppp-mod-pppoe \(2 of 2\): /)
    vi.setSystemTime(Date.now() + 5_000)
    const done = await read()
    expect(done.ok && done.data.state).toBe('done')
    expect(router.calls.filter((c) => c.method === 'install_package').map((c) => c.args)).toEqual([
      { name: 'ppp', update: true },
      { name: 'ppp-mod-pppoe', update: false }
    ])
    vi.useRealTimers()
  })

  it("fails at once with the router's own reason when it will not start", async () => {
    installRouter({ answers: { ...answers, 'bm.agent install_package': () => ({ ok: false, reason: 'an install is already running (install-3); wait for it to finish' }) } })
    await signIn('root', 'mock')
    const answer = await installReader(['ppp'])()
    expect(answer.ok && answer.data).toEqual({ state: 'failed', reason: 'an install is already running (install-3); wait for it to finish' })
  })

  it('carries what the failed step printed', async () => {
    const failed = { ok: true, jobs: [{ job: 'install-1', state: 'failed', step: 'add', reason: 'apk add failed', steps: [{ step: 'space', ok: true, detail: '' }, { step: 'add', ok: false, detail: 'ERROR: unable to select packages' }] }], running: '', max: 20 }
    installRouter({ answers: { ...answers, 'bm.agent install_status': () => failed } })
    await signIn('root', 'mock')
    const read = installReader(['ppp'])
    await read()
    const answer = await read()
    expect(answer.ok && answer.data).toMatchObject({ state: 'failed', reason: 'apk add failed', output: 'ERROR: unable to select packages', step: 'Installing ppp with apk' })
  })
})
