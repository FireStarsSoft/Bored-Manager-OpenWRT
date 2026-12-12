/**
 * The pool spec reaches the router as a 0600 file, and only that way.
 *
 * `bm.pppoe pool_check`/`pool_create`/`pool_set` take the path of a spec file
 * rather than the spec itself, and the router reads it through
 * `bm.api.fs_temp.takePayload`, which refuses a file that is not mode 0600 and
 * owned by root (`packages/bm-agent/files/usr/share/ucode/bm/api/fs_temp.uc:342-349`):
 * `/tmp` is mode 01777, so a looser file is one anybody on the router could
 * have read or swapped before the daemon did. OpenWrt's root shell runs with
 * umask 0022, so a plain redirect would make a 0644 file and every pool this
 * module creates would be refused where it used to succeed.
 *
 * What this pins is the half of that contract that lives here
 * (`openwrt/main/agent/pppoe.ts:139-160`): the temporary name comes from
 * `mktemp` under `umask 077`, the spec is written under the same umask, it
 * travels on stdin and never on a command line, and the file is removed when
 * the call never reached the daemon.
 */
import { describe, expect, it } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import { poolCreate, type AgentDeps } from '../../openwrt/main/agent'
import type { PoolSpec } from '../../openwrt/main/agent'
import { moduleHarness } from '../helpers/module-harness'
import { bindingCapability } from '../helpers/wanbind'

const OK = (stdout = ''): ModuleExecResult => ({ code: 0, stdout, stderr: '' })

function router(poolAnswer: ModuleExecResult) {
  const harness = moduleHarness('openwrt', (command) => {
    if (command.includes('mktemp /tmp/bm-pool.XXXXXX')) return OK('/tmp/bm-pool.Ab12Cd\n')
    if (command.startsWith('umask 077; cat > ')) return OK()
    if (command.startsWith('rm -f ')) return OK()
    if (command.includes('bm.pppoe pool_create')) return poolAnswer
    return { code: 1, stdout: '', stderr: `unexpected command: ${command}` }
  })
  const capability = bindingCapability({
    provides: ['pppoe'],
    features: [{ name: 'bm-pppoe-pool', version: '2.7.0', apiVersion: 6, provides: ['pppoe'] }]
  })
  const deps: AgentDeps = { ctx: harness.ctx, capability: () => capability }
  return { harness, deps }
}

const SPEC = { mode: 'multi', prefix: 'fpt', carrier: 'eth1', username: 'u@isp', password: 'secret' } as unknown as PoolSpec

describe('openwrt pool spec push', () => {
  it('the pool spec is written as a 0600 file under umask 077 and travels on stdin', async () => {
    const { harness, deps } = router(OK(JSON.stringify({ ok: true, id: 'fpt1', created: 3 })))

    const reply = await poolCreate(deps, 'fpt1', SPEC)

    expect(reply.ok).toBe(true)
    const calls = harness.exec.mock.calls.map(([command, options]) => ({ command, options }))
    const made = calls.find((call) => call.command.includes('mktemp'))
    const written = calls.find((call) => call.command.startsWith('umask 077; cat > '))
    expect(made?.command).toBe('umask 077; mktemp /tmp/bm-pool.XXXXXX')
    expect(written?.command).toBe("umask 077; cat > '/tmp/bm-pool.Ab12Cd'")
    // The password is in the spec, so it must never be on a command line.
    expect(written?.options?.stdin).toContain('"password":"secret"')
    for (const call of calls) expect(call.command).not.toContain('secret')
    // The daemon is handed the path, and the path only.
    const create = calls.find((call) => call.command.includes('bm.pppoe pool_create'))
    expect(create?.command).toContain('"source":"/tmp/bm-pool.Ab12Cd"')
  })

  it('the spec file is removed when the pool call never reached the daemon', async () => {
    const { harness, deps } = router({ code: 255, stdout: '', stderr: 'Connection closed' })

    const reply = await poolCreate(deps, 'fpt1', SPEC)

    expect(reply.ok).toBe(false)
    const commands = harness.exec.mock.calls.map(([command]) => command)
    expect(commands).toContain("rm -f '/tmp/bm-pool.Ab12Cd'")
  })
})
