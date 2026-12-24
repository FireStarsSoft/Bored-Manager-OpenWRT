import { describe, expect, it } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import activate from '../../openwrt/main/index'
import { moduleHarness, sharedModuleConfig } from '../helpers/module-harness'

/**
 * These drive the module through its real context rather than calling parsers,
 * because every bug here is about what the module does with an answer it did
 * not expect: a package manager it has never heard of, a truncated command, a
 * router that is not a router.
 *
 * The PPPoE flows that used to live below - chunked creates that abort part
 * way, delete waves against half-written records - are gone with the SSH path
 * itself: pools are owned by bm-pppoe-pool on the router, whose lifecycle is
 * proved by the ucode probes in packages/ci, and the module's half of the
 * contract is proved in openwrt-pppoe-guards.test.ts.
 */

const ok = (stdout: string, stderr = '', code = 0): ModuleExecResult => ({
  code,
  stdout,
  stderr
})

/** Lets pending exec promises and the job runner settle between assertions. */
const settle = async (rounds = 10): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/**
 * The opening round trip's answer for a machine that is not OpenWrt at all -
 * `DISTRIB_ID` absent, so `isOpenwrt` reads false and nothing about tools,
 * PPP or a package manager is asked: since T83 there is no longer a longer
 * command behind the opening one to fall through to for any of that.
 */
function notARouter(): string {
  return ['===REL===', '===PKG===', '===IDU===', '===AGENT===', '===DONE==='].join('\n')
}

describe('openwrt poller startup on a machine that is not a router', () => {
  it('probes once however many times applyPollers is called', async () => {
    // applyPollers() runs on connect, on every settings change, on every tab
    // and machine switch in every browser, and on every module toggle. With no
    // key recorded for a machine that answered "not a router", each of those
    // paid for another opening round trip, forever.
    const harness = moduleHarness('openwrt', () => ok(notARouter()), {
      config: sharedModuleConfig(null)
    })
    const runtime = activate(harness.ctx)

    runtime.applyPollers?.()
    await settle()
    runtime.applyPollers?.()
    runtime.applyPollers?.()
    await settle()

    // One command, one probe: the opening four questions are the whole of it
    // now - a machine that is not OpenWrt has no agent to ask anything else of.
    expect(harness.exec).toHaveBeenCalledTimes(1)
    expect(harness.pollers.every((poller) => poller.start.mock.calls.length === 0)).toBe(true)
    runtime.dispose?.()
  })

  it('keeps retrying when the probe itself failed rather than the router answering', async () => {
    // An SSH hiccup looks exactly like "not an OpenWRT router" from here, and
    // latching that verdict would leave the module dark until a reconnect.
    const harness = moduleHarness('openwrt', () => ok('', 'ssh: connection closed', 255), {
      config: sharedModuleConfig(null)
    })
    const runtime = activate(harness.ctx)

    runtime.applyPollers?.()
    await settle()
    runtime.applyPollers?.()
    await settle()

    // Two cycles of one command each: the retry is a whole cycle, not a
    // second attempt at the opening round trip alone.
    expect(harness.exec).toHaveBeenCalledTimes(2)
    runtime.dispose?.()
  })
})

// The dump cadence, its retry back-off and its per-tick byte budget this
// describe block used to cover were `fast.ts`'s own: one large shell command
// with an executor output cap to overflow. T83 replaced it with two bounded
// ubus walks (`service/model.ts sampleModel`) that page instead of
// overflowing, so there is no back-off state machine left here to test -
// `openwrt-poll-road.test.ts` covers what a failed walk does instead.
