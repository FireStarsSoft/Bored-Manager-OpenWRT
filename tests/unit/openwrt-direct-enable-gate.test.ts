import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import type { OkResult } from '@shared/types'
import activate from '../../openwrt/main/index'
import type { DirectRow } from '../../openwrt/main/wanbind'
import { fakeAgent, healthyReadiness } from '../helpers/agent'
import { moduleHarness, sharedModuleConfig, type ModuleHarness } from '../helpers/module-harness'
import { BINDING_AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } from '../helpers/router'
import { binding, fakeWanbind, type WanbindDaemon } from '../helpers/wanbind'

/**
 * Two doors into one action.
 *
 * A one-to-one binding is switched back on from the row's Enable button, and
 * also from the Enabled checkbox on the row's edit form - and both end the same
 * way, with a rule standing at the same priority for the same address. Only the
 * button was ever gated. So on the router this was first reported from, Enable
 * answered "This router cannot steer traffic by routing table" and told the
 * user what to install, while ticking Enabled and pressing Save answered "Save:
 * done" and then failed somewhere nobody sees.
 *
 * The rule that writes it is the daemon's from packages 2.4.0, so the half of
 * this file that was about a pass this module ran, a record it kept and a rule
 * it wrote is gone with the code: `bind` carries the rename, the down behaviour
 * and the switch in one call, which is why there is no longer a "the rename was
 * saved, the switch-on was not" to word. What is left is what the two doors
 * still share, and it is the part that was actually wrong in the first place:
 * one refusal, in one wording, from one table - and neither door writing a
 * thing when it refuses.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

const settle = async (rounds = 30): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/**
 * Only `Date` is faked, and only so the clock can be moved on by hand.
 *
 * The domain refetches from the daemon at most once every two seconds, which is
 * right on a router and wrong here: two ticks a few milliseconds apart are one
 * fetch, so a row read after a Save would be the row from before it and the
 * idempotence case below would report a change that had in fact landed. Timers
 * stay real because `settle` is built out of them.
 */
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
})

afterEach(() => {
  vi.useRealTimers()
})

/** The id the daemon answers to, which is the only id this side has. */
const SECTION = 'bmdir_nas'

/** Switched off on the router, and so one tick of a checkbox away from a rule. */
function offBinding(): ReturnType<typeof binding> {
  return binding({
    id: SECTION,
    name: 'NAS',
    ip: '10.0.0.20',
    label: '10.0.0.20',
    wan: 'wan1',
    enabled: false,
    state: 'disabled'
  })
}

interface Router {
  harness: ModuleHarness
  daemon: WanbindDaemon
  call(method: string, ...args: unknown[]): Promise<unknown>
  /** The row the page draws, so a claim about the binding is read as a person reads it. */
  row(id: string): Promise<DirectRow>
  /** What the job list says went wrong, which is where a mutation reports. */
  lastJobFailure(): string
  commands(): string[]
  /** A rule write would run as one `sh -s` script, so the verbs are on stdin. */
  stdins(): string[]
  /** Ask the router again, the way the fast poller does. */
  sweep(): Promise<void>
  dispose(): void
}

interface RouterOptions {
  /** Omitted means packages 2.4.0; `null` is the router with no daemon at all. */
  agent?: Record<string, unknown> | null
  /** Tool names to leave out of the readiness road's facts, e.g. `['fw4']`. */
  without?: readonly string[]
  daemon?: WanbindDaemon
}

/** `bm.agent readiness`'s reply for a router missing exactly `without`. */
function readinessReplyFrom(without: readonly string[] = []): Record<string, unknown> {
  const gone = new Set(without)
  return healthyReadiness({
    facts: {
      policyRouting: !gone.has('ip-full'),
      tools: [
        'ubus', 'uci', 'ip', 'netifd', 'logread', 'pppd',
        ...(gone.has('fw4') ? [] : ['fw4']),
        ...(gone.has('nft') ? [] : ['nft']),
        ...(gone.has('dnsmasq') ? [] : ['dnsmasq'])
      ],
      services: {
        netifd: 'running',
        dnsmasq: gone.has('dnsmasq') ? 'unknown' : 'running',
        fw4: gone.has('fw4') || gone.has('nft') ? 'unknown' : 'running'
      }
    }
  })
}

async function router(options: RouterOptions = {}): Promise<Router> {
  const daemon = options.daemon ?? fakeWanbind({ bindings: [offBinding()] })
  // `agent` defaults to packages 2.4.0 rather than to nothing, because a
  // router with no daemon refuses every case here for one reason and the
  // cases that are about a second reason would never reach it. Every
  // agent-info fixture publishes `dashboard` and `readiness` now, so this
  // fake also answers both - the fast tick needs the first to run `onSample`
  // and read the daemon above at all, and `readRouter` needs the second for
  // the facts `without` varies.
  const agent = fakeAgent()
  agent.on('readiness', () => readinessReplyFrom(options.without))
  const harness = moduleHarness('openwrt', () => ok(), {
    hostData: null,
    config: sharedModuleConfig(null)
  })
  harness.exec.mockImplementation(async (command) => {
    if (isBootstrapCommand(command)) {
      return ok(routerBootstrapOutput({ agent: options.agent === undefined ? BINDING_AGENT_INFO : options.agent }))
    }
    const answered = daemon.answer(command)
    if (answered) return answered
    const agentAnswered = agent.answer(command)
    if (agentAnswered) return agentAnswered
    return ok()
  })

  const runtime = activate(harness.ctx)
  runtime.applyPollers?.()
  await settle()
  const sweep = async (): Promise<void> => {
    vi.setSystemTime(Date.now() + 5_000)
    for (const tick of harness.ticks) await tick()
    await settle()
  }
  // One sweep, so the module is holding this router's bindings. Without one
  // every edit answers "no such one-to-one binding" instead, which is a true
  // sentence about a different situation.
  await sweep()

  return {
    harness,
    daemon,
    call: async (method, ...args) => harness.handlers.get(method)?.(...args),
    row: async (id) => {
      const rows = (await harness.handlers.get('directRows')?.()) as DirectRow[]
      const row = rows.find((entry) => entry.id === id)
      if (!row) throw new Error(`no row for ${id}`)
      return row
    },
    lastJobFailure: () => {
      const payloads = harness.emit.mock.calls
        .filter((call) => call[0] === 'jobs')
        .map((call) => call[1] as { finished?: Array<{ items?: Array<{ message?: string }> }> })
      for (const payload of payloads.reverse()) {
        for (const job of payload.finished ?? []) {
          for (const item of job.items ?? []) {
            if (item.message) return item.message
          }
        }
      }
      return ''
    },
    commands: () => harness.exec.mock.calls.map((call) => String(call[0])),
    stdins: () =>
      harness.exec.mock.calls.map((call) => String((call[1] as { stdin?: string })?.stdin ?? '')),
    sweep,
    dispose: () => runtime.dispose?.()
  }
}

const errorOf = (result: unknown): string => (result as OkResult).error ?? ''

/**
 * The edit form sends one argument per field, in the order it lists them:
 * Binding name, When that WAN is down, Enabled. A field left out is a field the
 * form did not send, and the binding keeps what the router's section has.
 */
const save = (owrt: Router, ...fields: unknown[]): Promise<unknown> =>
  owrt.call('directUpdate', SECTION, ...fields)

/**
 * Nothing anywhere in this module reached the kernel's rule table.
 *
 * Both halves of every call are searched, because a rule write ran as one
 * `sh -s` script with its verbs on stdin - a check that read the command lines
 * alone would have called the very fault this module was rebuilt to remove
 * clean.
 */
function wroteNoRule(owrt: Router): boolean {
  const everything = [...owrt.commands(), ...owrt.stdins()].join('\n')
  return !everything.includes('ip -4 rule add') && !everything.includes('ip -4 rule del')
}

describe('ticking Enabled is the same action as pressing Enable', () => {
  it('refuses the save in the sentence the button would have refused with', async () => {
    const owrt = await router({ agent: null })

    const button = await owrt.call('directEnable', SECTION)
    const form = await save(owrt, 'NAS', 'hold', true)

    expect((form as OkResult).ok).toBe(false)
    // The same words, not merely a refusal of its own: both read the sentence
    // off one entry in the requirements table, so neither can be reworded
    // without the other.
    expect(errorOf(form)).toBe(errorOf(button))
    expect(errorOf(form)).toContain('The binding daemon this module drives is not on this router')
    expect(errorOf(form)).toContain('Install the router packages')
    owrt.dispose()
  })

  it('leaves the binding as the router holds it when it refuses', async () => {
    // A refusal that had gone as far as the call would leave the page showing a
    // binding that is on and a router with no rule under it. There is no record
    // on this side any more, so the proof is that the router was asked nothing.
    const owrt = await router({ agent: null })

    await save(owrt, 'NAS', 'hold', true)
    await settle()

    expect(owrt.daemon.calls).toEqual([])
    expect(wroteNoRule(owrt)).toBe(true)
    owrt.dispose()
  })

  it('goes through as one call on a router whose daemon takes it', async () => {
    const owrt = await router()

    const first = await save(owrt, 'NAS', 'hold', true)
    await settle()
    await owrt.sweep()
    // Proof the switch actually landed rather than being quietly dropped: the
    // same save a second time now finds nothing left to change.
    const second = await save(owrt, 'NAS', 'hold', true)

    expect(first).toMatchObject({ ok: true })
    expect(second).toMatchObject({ ok: true, data: 'nothing changed' })
    // All three fields in one `bind`, which is why there is no half-saved
    // binding to explain: the router either has the change or it does not.
    expect(owrt.daemon.count('bind')).toBe(1)
    expect(owrt.daemon.payloads('bind')[0]).toMatchObject({
      id: SECTION,
      name: 'NAS',
      when_down: 'hold',
      enabled: true
    })
    // And the priority is not restated. The rule the daemon allocated is not
    // this module's to re-derive, and a guess here is the one way to collide
    // with a binding somebody made at a router shell.
    expect(owrt.daemon.payloads('bind')[0]).not.toHaveProperty('pref')
    expect(await owrt.row(SECTION)).toMatchObject({ enabled: true })
    expect(wroteNoRule(owrt)).toBe(true)
    owrt.dispose()
  })
})

describe('the router that has the daemon and nothing else', () => {
  // The case the whole file is named for, and the one it could not actually
  // see until now.
  //
  // Its first describe block asserts that both doors refuse in the same words,
  // and that assertion passed while being blind: its router has no daemon at
  // all, so both requirement lists fail on the entry they share
  // (`bindingDaemon`) and would have agreed however far apart the rest of the
  // lists had drifted. `directEnable` carries fw4 and `directUpdate` does not,
  // so a router one requirement short is where the two doors part company - and
  // on that router the button refused while the checkbox went through, wrote
  // the rule over netlink, and left the row reading `bound` and green with no
  // firewall path behind it.

  it('refuses the tick in the sentence the button refuses with', async () => {
    const owrt = await router({ without: ['fw4'] })

    const button = await owrt.call('directEnable', SECTION)
    const form = await save(owrt, 'NAS', 'hold', true)
    await settle()

    expect((button as OkResult).ok).toBe(false)
    expect((form as OkResult).ok).toBe(false)
    expect(errorOf(form)).toBe(errorOf(button))
    expect(errorOf(form)).toContain('Firewall4 is required')
    owrt.dispose()
  })

  it('asks the router nothing when it refuses the tick', async () => {
    const owrt = await router({ without: ['fw4'] })
    const before = owrt.daemon.count('bind')

    await save(owrt, 'NAS', 'hold', true)
    await settle()

    expect(owrt.daemon.count('bind')).toBe(before)
    expect(wroteNoRule(owrt)).toBe(true)
    owrt.dispose()
  })

  it('still renames a binding that is already switched on', async () => {
    // The gate is on the transition and never on the submitted value, and this
    // is the case that tells the two apart. The row's form posts all three
    // fields on every Save, so a gate that read `enabled: true` alone would
    // refuse every rename of every working binding on this router - which is
    // the thing the block below forbids, arrived at from the other side.
    const owrt = await router({
      without: ['fw4'],
      daemon: fakeWanbind({ bindings: [binding({ id: SECTION, name: 'NAS', enabled: true })] })
    })

    const result = await save(owrt, 'Media box', 'hold', true)
    await settle()

    expect(result).toMatchObject({ ok: true })
    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({ name: 'Media box' })
    owrt.dispose()
  })
})

describe('what a Save sends about the switch', () => {
  it('takes Enabled from the router on a rename, not from the cached row', async () => {
    // The rule at the top of `wanbind/direct.ts` says a change restates the
    // identifying fields from a fresh read rather than from the cached row,
    // which is up to one tick old. `enabled` was breaking it, and silently:
    // `boolField` always returns a boolean, so `changes.enabled` was always
    // set, so `directEdit`'s `changes.enabled ?? current.enabled` could never
    // reach the value it had just fetched off the router.
    //
    // The cost is below, and it is the sharpest kind of wrong: somebody
    // switches a binding off at a router shell; inside the same tick somebody
    // else renames it in the app; the rename carries the cache's `true` and
    // switches it back on, answering "Save: done". Nobody asked for that and
    // nothing on any surface said it happened.
    const owrt = await router({
      daemon: fakeWanbind({ bindings: [binding({ id: SECTION, name: 'NAS', enabled: true })] })
    })

    // Switched off underneath this module, the way a router shell does it, with
    // no sweep in between - so the cache still says it is on.
    owrt.daemon.state.bindings = [binding({ id: SECTION, name: 'NAS', enabled: false })]
    expect((await owrt.row(SECTION)).enabled).toBe(true)

    const result = await save(owrt, 'Media box')
    await settle()

    expect(result).toMatchObject({ ok: true })
    const sent = owrt.daemon.payloads('bind').at(-1)
    expect(sent).toMatchObject({ name: 'Media box' })
    // The router's own answer, not the stale row's. Sending `true` here is the
    // rename switching a binding back on behind the user's back.
    expect(sent).toMatchObject({ enabled: false })
    owrt.dispose()
  })

  it('sends Enabled when the Save is actually about the switch', async () => {
    const owrt = await router()

    await save(owrt, 'NAS', 'hold', true)
    await settle()

    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({ enabled: true })
    owrt.dispose()
  })

  it('switches one off even when the cached row already thought it was off', async () => {
    // The way out of a broken state is never refused, and it must not be
    // quietly dropped either - which is subtler and was briefly worse.
    //
    // The first attempt at the fix above omitted `enabled` whenever it matched
    // the cached row. On a row the cache had stale-off - a switch-on made in
    // another window, or the gap between an Enable job finishing and the next
    // dump - an explicit untick matched the stale value, was omitted, and the
    // router's own `true` was restated in its place. The binding stayed on and
    // the Save said it had worked.
    const owrt = await router({
      daemon: fakeWanbind({ bindings: [binding({ id: SECTION, name: 'NAS', enabled: false })] })
    })

    // Switched on underneath this module, with no sweep, so the row is stale.
    owrt.daemon.state.bindings = [binding({ id: SECTION, name: 'NAS', enabled: true })]
    expect((await owrt.row(SECTION)).enabled).toBe(false)

    const result = await save(owrt, 'NAS', 'hold', false)
    await settle()

    expect(result).toMatchObject({ ok: true })
    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({ enabled: false })
    owrt.dispose()
  })

  it('does not revert When that WAN is down while renaming', async () => {
    // The same fault as the switch, one field over, and it was the older of the
    // two: `whenDown` fell back to the cached row and was sent on every Save,
    // so a rename typed inside one tick of somebody choosing `fallback` at a
    // router shell put the binding back to `hold` - fail-closed again, without
    // anybody asking, on the field whose entire job is to say what happens when
    // a WAN dies.
    const owrt = await router({
      daemon: fakeWanbind({
        bindings: [binding({ id: SECTION, name: 'NAS', enabled: true, whenDown: 'hold' })]
      })
    })

    owrt.daemon.state.bindings = [
      binding({ id: SECTION, name: 'NAS', enabled: true, whenDown: 'fallback' })
    ]
    expect((await owrt.row(SECTION)).whenDown).toBe('hold')

    const result = await save(owrt, 'Media box')
    await settle()

    expect(result).toMatchObject({ ok: true })
    const sent = owrt.daemon.payloads('bind').at(-1)
    expect(sent).toMatchObject({ name: 'Media box', when_down: 'fallback' })
    owrt.dispose()
  })

  it('does not revert a rename made on the router while changing the switch', async () => {
    const owrt = await router({
      daemon: fakeWanbind({ bindings: [binding({ id: SECTION, name: 'NAS', enabled: true })] })
    })

    owrt.daemon.state.bindings = [binding({ id: SECTION, name: 'Renamed at a shell', enabled: true })]

    await save(owrt, undefined, undefined, false)
    await settle()

    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({
      name: 'Renamed at a shell',
      enabled: false
    })
    owrt.dispose()
  })
})

describe('what the gate must not stop', () => {
  /** Everything gone but the daemon, which is the router this form is opened on. */
  const HOPELESS: RouterOptions = { without: ['dnsmasq', 'fw4', 'nft', 'ip-full'] }

  it('renames a binding on a router that can do nothing else at all', async () => {
    // A rename changes no rule, no table and no firewall path, and the edit
    // form is a page a user reaches precisely when something is already wrong.
    const owrt = await router(HOPELESS)

    const result = await save(owrt, 'Media box')
    await settle()

    expect(result).toMatchObject({ ok: true })
    expect(errorOf(result)).toBe('')
    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({ name: 'Media box' })
    owrt.dispose()
  })

  it('changes When that WAN is down on the same hopeless router', async () => {
    const owrt = await router(HOPELESS)

    const result = await save(owrt, 'NAS', 'fallback')
    await settle()

    expect(result).toMatchObject({ ok: true })
    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({ when_down: 'fallback' })
    owrt.dispose()
  })

  it('switches one off from the form on a router the Enable button refuses', async () => {
    // Off is not the mirror of on, and the difference is on purpose. Switching
    // off is how a person stops the router steering an address, this form is
    // the surface they have open when they want that, and the checkbox may not
    // be stricter than the button: a router with no firewall to write a
    // forwarding into cannot be switched on, and must still be switchable off.
    const owrt = await router({
      without: ['fw4'],
      daemon: fakeWanbind({ bindings: [binding({ id: SECTION, name: 'NAS', enabled: true })] })
    })

    const button = await owrt.call('directEnable', SECTION)
    const form = await owrt.call('directUpdate', SECTION, 'NAS', 'hold', false)
    await settle()

    expect((button as OkResult).ok).toBe(false)
    expect(errorOf(button)).toContain('Firewall4 is required')
    expect(form).toMatchObject({ ok: true })
    expect(owrt.daemon.payloads('bind').at(-1)).toMatchObject({ enabled: false })
    owrt.dispose()
  })
})

/**
 * The router that takes the call and will not take the change.
 *
 * Everything DIRECT_CREATE asks for is here and the daemon is answering, and
 * the section is still refused - because the priority it would need is inside
 * an instance's band, because the WAN it names is one of this router's own
 * LANs, or for any of the reasons only the half that owns the rules can see.
 * Both doors have to end in the same place: the binding as it was, nothing
 * written from here, and the daemon's own sentence carried rather than reworded
 * into one of this module's.
 */
describe('a daemon that answers, and still will not take the change', () => {
  const REFUSING = (): WanbindDaemon => {
    const daemon = fakeWanbind({ bindings: [offBinding()] })
    daemon.on('bind', () => ({
      ok: false,
      reason: 'pref 19000 is not below binding instance bmi_office, which numbers its clients from 19000'
    }))
    return daemon
  }

  it('files what the router said, and leaves the binding switched off', async () => {
    const owrt = await router({ daemon: REFUSING() })

    const result = await save(owrt, 'NAS', 'hold', true)
    await settle()
    await owrt.sweep()

    // The submission itself succeeds, because it became a job the instant the
    // job started - which is why the sentence has to reach the job list, and
    // why a test that only read the return value would prove nothing at all.
    expect(result).toMatchObject({ ok: true })
    expect(owrt.lastJobFailure()).toContain('not below binding instance')
    expect(await owrt.row(SECTION)).toMatchObject({ enabled: false })
    owrt.dispose()
  })

  it('carries the same sentence whichever door it came through', async () => {
    const owrt = await router({ daemon: REFUSING() })

    await owrt.call('directEnable', SECTION)
    await settle()
    const button = owrt.lastJobFailure()
    await save(owrt, 'NAS', 'hold', true)
    await settle()

    // Not merely a refusal of its own: both doors send the same `bind` and both
    // quote the answer, rather than one of them writing a flag and leaving
    // something later to find out.
    expect(button).toContain('not below binding instance')
    expect(owrt.lastJobFailure()).toBe(button)
    owrt.dispose()
  })

  it('never writes an ip rule for the binding it could not get taken', async () => {
    // The temptation is to steer the address from here until the router takes
    // the section. It is the wrong answer and it is the whole of the 3.4.0
    // changeover: the daemon sweeps this priority band on every pass, so a rule
    // written from here is removed thirty seconds later and put back on the
    // next tick, for ever, with every surface green. Nothing in this module may
    // write one - not on a create, not on an edit, not on a delete.
    const owrt = await router({ daemon: REFUSING() })

    await save(owrt, 'NAS', 'hold', true)
    await settle()
    await owrt.call('directEnable', SECTION)
    await settle()
    await owrt.call('directDelete', SECTION)
    await settle()

    expect(wroteNoRule(owrt)).toBe(true)
    // Nor through UCI: the daemon writes its own sections and its own
    // `option ip4table`, and two writers of one option are two numbers that do
    // not have to agree.
    expect(owrt.commands()).not.toContain('uci batch')
    owrt.dispose()
  })
})
