import { describe, expect, it } from 'vitest'
import type { ModuleCheckReport } from '@shared/check'
import type { ModuleExecResult } from '@shared/modules'
import type { OkResult } from '@shared/types'
import activate from '../../openwrt/main/index'
import type { JobsSnapshot } from '../../openwrt/main/jobs'
import { fakeAgent, healthyReadiness, type AgentDaemon } from '../helpers/agent'
import { moduleHarness, sharedModuleConfig, type ModuleHarness } from '../helpers/module-harness'

/**
 * Installing what a router is missing.
 *
 * Every package the user ticks is one `bm.agent install_package` call now,
 * polled with `install_status` until the router says it is done or failed -
 * `setup/install.ts` sends no shell command at all, which is most of what
 * changed here. The check side is nearly the file it always was: the form
 * still contributes three booleans and nothing else, and the plan a check
 * produced is still the plan the apply spends.
 */

const ok = (stdout: string, stderr = '', code = 0): ModuleExecResult => ({
  code,
  stdout,
  stderr
})

const settle = async (rounds = 40): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/**
 * The verify step asks the router a second time after a real delay, so a probe
 * that was already in flight when the install finished cannot answer it.
 * Nothing here can be pumped with zero-length rounds; the wait has to be
 * waited out.
 */
const settleVerifyRetry = async (): Promise<void> => {
  await new Promise((resolve) => setTimeout(resolve, 3_500))
  await settle()
}

/** A promise a test releases by hand, standing in for an `install_package` call still on the wire. */
function gate(): { held: Promise<void>; release: () => void } {
  let release = (): void => {}
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  return { held, release }
}

/**
 * What `bm.agent info` answers for every router below unless a test says
 * otherwise. `methods` names the three verbs a 2.6.0 router publishes that
 * this file's cases reach: `readiness` is what `probe/road.ts readRouter`
 * checks for before it asks the question at all, and `install_package`/
 * `install_status` are the install door itself. apiVersion 3 is the floor
 * both of the latter are declared at (`packages/contract/bm.agent.json`); a
 * fixture below it would have the fake's own policy refuse them with "Not
 * found", which a router genuinely that old would too.
 */
const USABLE_AGENT: Record<string, unknown> = {
  name: 'bm-agent',
  release: '2.6.0',
  apiVersion: 3,
  schema: 2,
  dataSchema: 2,
  provides: [],
  features: [],
  guard: { armed: false },
  methods: ['readiness', 'install_package', 'install_status']
}

interface Router {
  pppoe: boolean
  ipRule: boolean
  dnsmasq: boolean
  uid: string
  pkgDb: string[]
  managers: string[]
  release: string
  freeKb: number
  /** `bm.agent info`'s body, or `null` for a router with no agent at all. */
  agent: Record<string, unknown> | null
}

function router(patch: Partial<Router> = {}): Router {
  return {
    pppoe: false,
    ipRule: true,
    dnsmasq: true,
    uid: '0',
    pkgDb: ['apkdb'],
    managers: ['/usr/bin/apk'],
    release: '25.12.5',
    freeKb: 8_192,
    agent: USABLE_AGENT,
    ...patch
  }
}

/**
 * The opening round trip's answer. Since T83 this is the whole of what a
 * shell command tells the module about this router - no tools, no PPP, no
 * space, no ip rule, because the readiness road answers every one of those
 * over ubus instead (`readinessReplyFor` below).
 */
function probeOutput(state: Router): string {
  return [
    '===REL===',
    "DISTRIB_ID='OpenWrt'",
    `DISTRIB_RELEASE='${state.release}'`,
    '===PKG===',
    ...state.pkgDb,
    '===IDU===',
    state.uid,
    '===AGENT===',
    ...(state.agent ? [JSON.stringify(state.agent)] : []),
    '===DONE==='
  ].join('\n')
}

/**
 * `bm.agent readiness`'s reply for this router, read live off `state` so a
 * capability a package install reveals (`REVEALS` below) is there the moment
 * the verify step reprobes - a router really would answer differently the
 * second time too.
 */
function readinessReplyFor(state: Router): Record<string, unknown> {
  const hasApk = state.pkgDb.includes('apkdb') || state.pkgDb.includes('apkworld')
  const hasOpkg = state.pkgDb.includes('opkgdb')
  const uid = Number(state.uid)
  const groups: Array<Record<string, unknown>> = []
  if (!state.pppoe) {
    groups.push({
      key: 'pppoe',
      title: 'PPPoE support',
      packages: ['ppp', 'ppp-mod-pppoe', 'kmod-pppoe'],
      purpose: 'Dialing PPPoE sessions'
    })
  }
  if (!state.dnsmasq) {
    groups.push({
      key: 'dnsmasq',
      title: 'DHCP leases',
      packages: ['dnsmasq'],
      purpose: 'Discovering LAN devices from DHCP leases'
    })
  }
  const problem = !hasApk
    ? hasOpkg
      ? `This module needs OpenWrt 25.12 or newer. This router runs ${state.release || 'an unknown release'} and still uses opkg.`
      : 'No apk package database on this router. This module needs OpenWrt 25.12 or newer, which replaced opkg with apk.'
    : ''
  const verdictState = problem ? 'blocked' : groups.length > 0 ? 'attention' : 'ready'

  return healthyReadiness({
    state: verdictState,
    problem,
    groups,
    facts: {
      release: state.release,
      pkgDb: { apk: hasApk, opkg: hasOpkg },
      uid: Number.isFinite(uid) ? uid : -1,
      overlayFreeKb: state.freeKb,
      policyRouting: state.ipRule,
      ppp: { plugin: state.pppoe, kmod: state.pppoe, macvlan: false },
      tools: [
        'ubus',
        'uci',
        'ip',
        'fw4',
        'nft',
        'netifd',
        'logread',
        ...(state.pppoe ? ['pppd'] : []),
        ...(state.dnsmasq ? ['dnsmasq'] : [])
      ],
      services: { netifd: 'running', dnsmasq: state.dnsmasq ? 'running' : 'stopped', fw4: 'running' }
    }
  })
}

/** A router that answers the opening round trip, `bm.agent readiness` and any other `bm.agent` ubus call. */
function newRouter(
  state: Router,
  options: { activeStreams?: string[]; beforeExec?: (command: string) => Promise<void> } = {}
): { harness: ModuleHarness; runtime: ReturnType<typeof activate>; agent: AgentDaemon } {
  const agent = fakeAgent({ apiVersion: 3, methods: ['readiness', 'install_package', 'install_status'] })
  agent.on('readiness', () => readinessReplyFor(state))
  const harness = moduleHarness(
    'openwrt',
    async (command) => {
      if (options.beforeExec) await options.beforeExec(command)
      if (command.includes("echo '===REL==='")) return ok(probeOutput(state))
      return agent.answer(command) ?? ok('')
    },
    { config: sharedModuleConfig(null), activeStreams: options.activeStreams }
  )
  const runtime = activate(harness.ctx)
  return { harness, runtime, agent }
}

const check = async (
  harness: ModuleHarness,
  values: unknown
): Promise<ModuleCheckReport> =>
  (await harness.handlers.get('setupCheck')?.(values)) as ModuleCheckReport

const apply = async (harness: ModuleHarness, payload: unknown): Promise<OkResult> =>
  (await harness.handlers.get('setupApply')?.(payload)) as OkResult

/** The last jobs payload the module pushed. */
function lastJobs(harness: ModuleHarness): JobsSnapshot {
  const pushes = harness.emit.mock.calls.filter((call) => call[0] === 'jobs')
  return pushes[pushes.length - 1]?.[1] as JobsSnapshot
}

const labels = (report: ModuleCheckReport, level: string): string[] =>
  report.findings.filter((finding) => finding.level === level).map((finding) => finding.label)

interface InstallSim {
  /** name -> refuse the call outright: `{ok:false, reason}`, no job starts. */
  refuse?: Record<string, string>
  /** name -> the job runs and settles `failed` with this reason. */
  fail?: Record<string, string>
  /** name -> `lockedRetry:true` on that job's ring entry. */
  locked?: readonly string[]
  /** The first package's own `update` step failed with this detail. */
  updateFailDetail?: string
  /**
   * A package that answers success without the router ever gaining the
   * capability - a kmod built for the wrong kernel looks exactly like this.
   * Without it every successful install "reveals" the matching capability the
   * way a real router would, via `REVEALS` below.
   */
  noReveal?: boolean
}

/** The one router fact each installable package is standing in for, once it lands. */
const REVEALS: Record<string, (state: Router) => void> = {
  'kmod-pppoe': (state) => {
    state.pppoe = true
  },
  'ip-full': (state) => {
    state.ipRule = true
  },
  dnsmasq: (state) => {
    state.dnsmasq = true
  }
}

/**
 * `install_package`/`install_status`, answering the way every router this
 * module ships against does today: `one()` still runs its steps inline
 * (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/install.uc`, its own
 * header comment at `:48-58`), so every job here settles in the same call and
 * `install_status` is never asked for. The one test that drives a deferred
 * reply scripts its own pair instead of this one.
 */
function installFake(agent: AgentDaemon, state: Router, sim: InstallSim = {}): void {
  let seq = 0
  agent.on('install_package', (args) => {
    const name = typeof args.name === 'string' ? args.name : ''
    if (sim.refuse?.[name]) return { ok: false, reason: sim.refuse[name] }
    seq += 1
    const failDetail = sim.fail?.[name] ?? null
    const steps: Array<{ step: string; ok: boolean; detail: string }> = [
      { step: 'space', ok: true, detail: `${state.freeKb} KB free` }
    ]
    if (args.update === true) {
      const failedUpdate = typeof sim.updateFailDetail === 'string'
      steps.push({
        step: 'update',
        ok: !failedUpdate,
        detail: failedUpdate ? (sim.updateFailDetail as string) : 'index refreshed'
      })
    }
    steps.push({ step: 'add', ok: !failDetail, detail: failDetail ?? 'installed' })
    if (!failDetail && !sim.noReveal) REVEALS[name]?.(state)
    return {
      ok: !failDetail,
      job: `install-${seq}`,
      at: 1_700_000_000,
      kind: 'one',
      subject: name,
      packages: [name],
      state: failDetail ? 'failed' : 'done',
      step: steps[steps.length - 1]?.step ?? '',
      steps,
      reason: failDetail ?? '',
      freeKb: state.freeKb,
      lockedRetry: sim.locked?.includes(name) ?? false,
      name,
      group: '',
      started: true
    }
  })
}

describe('openwrt setup check: what would be installed, and whether it can be', () => {
  it('refuses when the login is not root, and says which login it is', async () => {
    const { harness, runtime } = newRouter(router({ uid: '1000' }))
    runtime.applyPollers?.()
    await settle(6)

    const report = await check(harness, { pppoe: true })

    expect(report.ok).toBe(false)
    expect(report.findings[0].detail).toContain('uid 1000')
    runtime.dispose?.()
  })

  it('refuses a router that still uses opkg, and names the release it runs', async () => {
    // 25.12 replaced opkg with apk. Half-supporting the old one means offering
    // an install flow that speaks a package manager this router does not have,
    // so it is refused here with the one thing the user can act on: which
    // release they are on, and which one this needs.
    const { harness, runtime, agent } = newRouter(
      router({ release: '24.10.2', pkgDb: ['opkgdb'], managers: ['/bin/opkg'] })
    )
    runtime.applyPollers?.()
    await settle(6)

    const report = await check(harness, { pppoe: true })

    expect(report.ok).toBe(false)
    expect(report.findings[0].detail).toBe(
      'This module needs OpenWrt 25.12 or newer. This router runs 24.10.2 and still uses opkg.'
    )
    expect(agent.count('install_package')).toBe(0)
    runtime.dispose?.()
  })

  it('refuses a router with no package database at all', async () => {
    const { harness, runtime } = newRouter(router({ pkgDb: [], managers: [] }))
    runtime.applyPollers?.()
    await settle(6)

    const report = await check(harness, { pppoe: true })

    expect(report.ok).toBe(false)
    expect(report.findings[0].detail).toContain('No apk package database on this router.')
    expect(report.findings[0].detail).toContain('25.12')
    runtime.dispose?.()
  })

  it('setup check refuses without a usable agent', async () => {
    // Every install now ends at `bm.agent install_package`, so a router with
    // no agent to answer it cannot run any of what follows - the SSH install
    // path this page used to fall back to is exactly what this module gave up.
    const { harness, runtime } = newRouter(router({ agent: null }))
    runtime.applyPollers?.()
    await settle(6)

    const report = await check(harness, { pppoe: true })

    expect(report.ok).toBe(false)
    expect(report.findings[0].label).toBe('Installing packages needs the router packages')
    expect(report.findings[0].detail).toContain('Router packages')
    runtime.dispose?.()
  })

  it('refuses an empty selection, and one that is already installed', async () => {
    const { harness, runtime } = newRouter(router({ pppoe: true }))
    runtime.applyPollers?.()
    await settle(6)

    expect((await check(harness, {})).findings[0].label).toBe('Nothing selected')
    expect((await check(harness, { pppoe: true })).findings[0].label).toContain(
      'already installed'
    )
    runtime.dispose?.()
  })

  it('lists every package it would install and changes nothing while checking', async () => {
    const { harness, runtime, agent } = newRouter(router())
    runtime.applyPollers?.()
    await settle(6)

    const report = await check(harness, { pppoe: true })

    expect(report.ok).toBe(true)
    expect(report.token).toBeTruthy()
    expect(labels(report, 'pass')).toEqual([
      'Install ppp',
      'Install ppp-mod-pppoe',
      'Install kmod-pppoe'
    ])
    expect(labels(report, 'info')[0]).toContain('The router refreshes its package index first')
    // Refreshing the index is itself a change, and a slow one. It belongs to
    // the job the user confirms, not to the report they are reading.
    expect(agent.count('install_package')).toBe(0)
    runtime.dispose?.()
  })

  it('setup check reads free space from the readiness facts', async () => {
    // There is no dedicated preflight command any more: the same `===SPACE===`
    // reading the capability probe already took is what this gate reads.
    const empty = newRouter(router({ freeKb: 200 }))
    empty.runtime.applyPollers?.()
    const tight = newRouter(router({ freeKb: 1_024 }))
    tight.runtime.applyPollers?.()
    await settle(6)

    const blocked = await check(empty.harness, { pppoe: true })
    const warned = await check(tight.harness, { pppoe: true })

    expect(blocked.ok).toBe(false)
    expect(labels(blocked, 'error')[0]).toContain('200 KB free')
    expect(warned.ok).toBe(true)
    expect(labels(warned, 'warning')[0]).toContain('1 MB free')
    empty.runtime.dispose?.()
    tight.runtime.dispose?.()
  })

  it('warns when a kmod install targets a snapshot kernel', async () => {
    // A kmod built for yesterday's snapshot kernel is refused by the manager,
    // which is worth saying before the job rather than in step two of four.
    const { harness, runtime } = newRouter(router({ release: 'SNAPSHOT r28000' }))
    runtime.applyPollers?.()
    await settle(6)

    const kernel = await check(harness, { pppoe: true })

    expect(kernel.ok).toBe(true)
    expect(labels(kernel, 'warning')[0]).toContain('Kernel modules on a snapshot build')
    runtime.dispose?.()
  })
})

describe('openwrt setup apply: install_package per package, and nothing else', () => {
  it('setup install sends install_package per package and polls install_status to done', async () => {
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    const values = { pppoe: true }
    const report = await check(harness, values)

    // `ppp` is deferred once, the way a router running T43's executor would
    // answer it - `running` first, `install_status` polled until `done`. The
    // other two settle inline, which is what every router ships with today.
    agent.on('install_package', (args) => {
      const name = typeof args.name === 'string' ? args.name : ''
      if (name !== 'ppp') {
        // The verify step's reprobe has to find the capability now present,
        // the way a real router would once every package actually landed.
        if (name === 'kmod-pppoe') state.pppoe = true
        return {
          ok: true,
          job: `job-${name}`,
          state: 'done',
          steps: [{ step: 'add', ok: true, detail: 'installed' }],
          reason: '',
          lockedRetry: false,
          name
        }
      }
      return { ok: true, job: 'job-ppp', state: 'running', steps: [], reason: '', name }
    })
    let polls = 0
    agent.on('install_status', (args) => {
      polls += 1
      return {
        ok: true,
        jobs: [
          {
            job: args.job,
            state: 'done',
            steps: [{ step: 'add', ok: true, detail: 'installed' }],
            reason: '',
            lockedRetry: false,
            name: 'ppp'
          }
        ],
        running: '',
        max: 20
      }
    })

    const started = await apply(harness, { token: report.token, values })
    expect(started.ok).toBe(true)
    // One poll interval, waited out for real: the job runner's own `cancelled`
    // check between polls has to see actual time pass.
    await new Promise((resolve) => setTimeout(resolve, 1_300))
    await settle(80)

    expect(polls).toBe(1)
    expect(agent.payloads('install_package').map((call) => call.name)).toEqual([
      'ppp',
      'ppp-mod-pppoe',
      'kmod-pppoe'
    ])
    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('done')
    expect(job.items.map((item) => item.status)).toEqual(['ok', 'ok', 'ok', 'ok'])
    expect(job.items[3].name).toContain('Verify')
    runtime.dispose?.()
  })

  it('setup install refreshes the index only with the first package', async () => {
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state)
    const values = { pppoe: true }
    const report = await check(harness, values)

    await apply(harness, { token: report.token, values })
    await settle(80)

    expect(agent.payloads('install_package').map((call) => call.update)).toEqual([
      true,
      false,
      false
    ])
    runtime.dispose?.()
  })

  it('setup install sends no shell command', async () => {
    // The checkboxes choose which frozen group runs; they are never part of a
    // call. Anything that is not exactly a truthy checkbox is simply off.
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state)
    const values = {
      pppoe: true,
      ipfull: '; rm -rf / #',
      dnsmasq: '$(reboot)',
      packages: ['evil-package'],
      name: '`id`'
    }
    const report = await check(harness, values)

    const before = harness.exec.mock.calls.length
    const started = await apply(harness, { token: report.token, values })
    await settle(80)

    expect(started.ok).toBe(true)
    // Every command the install phase sent, the general capability probe
    // aside (the verify step's reprobe uses it too, and that is not a shell
    // command this file builds - it is the same probe every other page runs).
    const seen = harness.exec.mock.calls
      .slice(before)
      .map((call) => String(call[0]))
      .filter((command) => !command.includes("echo '===REL==='"))
    expect(seen.length).toBeGreaterThan(0)
    for (const command of seen) {
      expect(command.startsWith('ubus -S call bm.agent')).toBe(true)
    }
    const everything = seen.join(' ')
    expect(everything).not.toContain('rm -rf')
    expect(everything).not.toContain('reboot')
    expect(everything).not.toContain('evil-package')
    expect(agent.payloads('install_package').map((call) => call.name)).toEqual([
      'ppp',
      'ppp-mod-pppoe',
      'kmod-pppoe'
    ])
    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('done')
    runtime.dispose?.()
  })

  it('setup install warns when the index refresh fails, and installs anyway', async () => {
    // One unreachable feed used to cancel the whole job, including packages the
    // router already had cached. An index that is genuinely unusable is
    // reported by the install steps themselves, which are the ones that need it.
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state, { updateFailDetail: 'unable to fetch https://feed/x86_64' })
    const values = { pppoe: true }
    const report = await check(harness, values)

    await apply(harness, { token: report.token, values })
    await settle(80)

    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('done')
    expect(job.items[0].status).toBe('warning')
    expect(job.items[0].message).toContain('unable to fetch')
    expect(job.items.slice(1).every((item) => item.status === 'ok')).toBe(true)
    runtime.dispose?.()
  })

  it('setup install mentions a retried database lock', async () => {
    const state = router({ dnsmasq: false })
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state, { locked: ['dnsmasq'] })
    const values = { dnsmasq: true }
    const report = await check(harness, values)

    await apply(harness, { token: report.token, values })
    await settle(80)

    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('done')
    expect(job.items[0].status).toBe('ok')
    expect(job.items[0].message).toContain('locked once')
    runtime.dispose?.()
  })

  it('setup install stops at the first package that will not install', async () => {
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state, {
      refuse: { 'ppp-mod-pppoe': 'unable to select packages: kmod-pppoe (no such package)' }
    })
    const values = { pppoe: true }
    const report = await check(harness, values)

    await apply(harness, { token: report.token, values })
    await settle(80)

    expect(agent.payloads('install_package').map((call) => call.name)).toEqual([
      'ppp',
      'ppp-mod-pppoe'
    ])
    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('partial')
    expect(job.items[0].status).toBe('ok')
    expect(job.items[1].status).toBe('error')
    // The reason lives only in the router's own answer, repeated back exactly.
    expect(job.items[1].message).toContain('unable to select packages')
    expect(job.items.slice(2).every((item) => item.status === 'skipped')).toBe(true)
    runtime.dispose?.()
  })

  it('fails the verify step when the router still cannot do it', async () => {
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    // Every install call succeeds and the capability never appears - a kmod
    // that installed against the wrong kernel looks exactly like this.
    installFake(agent, state, { noReveal: true })
    const values = { pppoe: true }
    const report = await check(harness, values)

    await apply(harness, { token: report.token, values })
    await settleVerifyRetry()

    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('partial')
    expect(job.items[3].status).toBe('error')
    expect(job.items[3].message).toContain('PPPoE support still not available')
    runtime.dispose?.()
  })

  it('reads the router twice before calling a capability missing', async () => {
    // `refreshCapabilities` joins a probe that is already in flight, and the
    // readiness poller is guaranteed to be running while this page is open. A
    // tick whose probe went out before the install finished would otherwise
    // answer the verify step with what was true before it.
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state, { noReveal: true })
    const values = { pppoe: true }
    const report = await check(harness, values)

    let probes = 0
    agent.on('readiness', () => {
      probes += 1
      // Stale on the first read after the install, current on the second.
      return readinessReplyFor({ ...state, pppoe: probes > 1 })
    })

    await apply(harness, { token: report.token, values })
    await settleVerifyRetry()

    expect(lastJobs(harness).finished[0].state).toBe('done')
    runtime.dispose?.()
  })

  it('will not apply a token twice, or one whose form changed', async () => {
    // Both groups are missing here, so ticking the second box is a real change
    // to what would run - and what runs must be what the report described.
    const state = router({ ipRule: false })
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state)
    const values = { pppoe: true }

    const first = await check(harness, values)
    const tampered = await apply(harness, {
      token: first.token,
      values: { ...values, ipfull: true }
    })
    await settle(4)

    expect(first.ok).toBe(true)
    expect(tampered).toMatchObject({ ok: false })
    expect(agent.count('install_package')).toBe(0)

    const second = await check(harness, values)
    const started = await apply(harness, { token: second.token, values })
    await settle(80)
    const replay = await apply(harness, { token: second.token, values })

    expect(started.ok).toBe(true)
    expect(replay).toMatchObject({ ok: false })
    expect(agent.count('install_package')).toBe(3)
    runtime.dispose?.()
  })
})

describe('openwrt readiness poller', () => {
  it('watches a router that is missing something, but only while a surface reads it', async () => {
    const { harness, runtime } = newRouter(router(), { activeStreams: ['capabilities'] })
    runtime.applyPollers?.()
    await settle(6)

    // Pollers 0 and 1 are the fast and slow collectors.
    expect(harness.pollers[2].start).toHaveBeenCalledWith(30_000)
    const before = harness.exec.mock.calls.length
    await harness.ticks[2]()
    // One readiness cycle: the opening round trip, then `bm.agent readiness`.
    expect(harness.exec.mock.calls.length).toBe(before + 2)
    runtime.dispose?.()
  })

  it('costs nothing when nobody is looking at the readiness page', async () => {
    const { harness, runtime } = newRouter(router(), { activeStreams: ['overview'] })
    runtime.applyPollers?.()
    await settle(6)

    const before = harness.exec.mock.calls.length
    await harness.ticks[2]()

    expect(harness.exec.mock.calls.length).toBe(before)
    runtime.dispose?.()
  })

  it('stops watching once the router has everything', async () => {
    const { harness, runtime } = newRouter(router({ pppoe: true }), {
      activeStreams: ['capabilities']
    })
    runtime.applyPollers?.()
    await settle(6)

    expect(harness.pollers[2].start).not.toHaveBeenCalled()
    runtime.dispose?.()
  })

  it('does not re-probe a machine that answered and is not a router', async () => {
    // It answered. It will not become a router while the page is open, and
    // asking every thirty seconds is the hammering the poller latch exists to
    // prevent.
    const harness = moduleHarness('openwrt', () => ok('===REL===\nID=debian\n===BOARD===\n===DONE==='), {
      config: sharedModuleConfig(null),
      activeStreams: ['capabilities']
    })
    const runtime = activate(harness.ctx)

    runtime.applyPollers?.()
    await settle(6)

    expect(harness.pollers.every((poller) => poller.start.mock.calls.length === 0)).toBe(true)
    runtime.dispose?.()
  })
})

/** What is left of "running the install again" once the SSH preflight is gone. */
describe('openwrt setup: running the install again', () => {
  it('refuses a present group without repair, and plans it with repair', async () => {
    const { harness, runtime } = newRouter(router({ pppoe: true }))
    runtime.applyPollers?.()
    await settle(6)

    // What this page said, and only said, to somebody whose ppp is installed
    // and not working.
    const plain = await check(harness, { pppoe: true })
    expect(plain.ok).toBe(false)
    expect(plain.findings[0].detail).toContain('Run the install again')

    const repaired = await check(harness, { pppoe: true, repair: true })
    expect(repaired.ok).toBe(true)
    // Named for what it is, and honest about which router it is talking to:
    // `--force-reinstall` genuinely unpacks the files again, and it arrived in
    // OpenWrt 25.12.3, so the detail says what an older apk will do instead -
    // on the router now, but still true of it.
    expect(labels(repaired, 'warning')).toContain(
      'Running the install again, including what is already present'
    )
    expect(repaired.findings.map((one) => one.detail).join(' ')).toContain('25.12.3')
    expect(labels(repaired, 'pass')).toEqual([
      'Run the install again for ppp',
      'Run the install again for ppp-mod-pppoe',
      'Run the install again for kmod-pppoe'
    ])
    runtime.dispose?.()
  })

  it('setup install passes force for run the install again', async () => {
    const state = router({ pppoe: true })
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state)

    const report = await check(harness, { pppoe: true, repair: true })
    const started = await apply(harness, {
      token: report.token,
      values: { pppoe: true, repair: true }
    })
    await settle(80)

    expect(started.ok).toBe(true)
    expect(agent.payloads('install_package')).toEqual([
      { name: 'ppp', force: true, update: true },
      { name: 'ppp-mod-pppoe', force: true, update: false },
      { name: 'kmod-pppoe', force: true, update: false }
    ])
    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('done')
    runtime.dispose?.()
  })

  it('keeps the repair flag inside the token, not just the form', async () => {
    const state = router({ pppoe: true })
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    installFake(agent, state)

    const report = await check(harness, { pppoe: true, repair: true })
    // The values the apply carries have to be the values that were checked, so
    // an apply that quietly drops the flag is refused rather than run as a
    // different plan.
    expect(await apply(harness, { token: report.token, values: { pppoe: true } })).toMatchObject({
      ok: false
    })
    expect(agent.count('install_package')).toBe(0)
    runtime.dispose?.()
  })

  it('setup install stops between packages when cancelled', async () => {
    const state = router()
    const firstInstall = gate()
    let gated = false
    const { harness, runtime, agent } = newRouter(state, {
      beforeExec: async (command) => {
        if (!gated && command.includes('install_package') && command.includes('"name":"ppp"')) {
          gated = true
          await firstInstall.held
        }
      }
    })
    installFake(agent, state)
    runtime.applyPollers?.()
    await settle(6)
    const values = { pppoe: true }
    const report = await check(harness, values)

    const started = await apply(harness, { token: report.token, values })
    expect(started.ok).toBe(true)
    await settle(5)
    // The first package's call is held on the wire; cancel while it is still
    // in flight, then let it land. Work already in flight is never killed.
    harness.handlers.get('jobCancel')?.(started.data)
    firstInstall.release()
    await settle(80)

    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('cancelled')
    expect(agent.count('install_package')).toBe(1)
    expect(job.items.map((item) => item.status)).toEqual(['ok', 'cancelled', 'cancelled', 'cancelled'])
    runtime.dispose?.()
  })

  it('setup install stops polling a package the job cancelled', async () => {
    // The other cancel test stops the job between packages, which the runner
    // itself does. This one is about the wait: the router took the install and
    // is still working on it, so this side is inside its own poll loop, and a
    // cancel has to end that loop rather than sit through the whole deadline.
    const state = router()
    const { harness, runtime, agent } = newRouter(state)
    runtime.applyPollers?.()
    await settle(6)
    const values = { pppoe: true }
    const report = await check(harness, values)

    agent.on('install_package', (args) => ({
      ok: true,
      job: 'job-ppp',
      state: 'running',
      steps: [],
      reason: '',
      name: typeof args.name === 'string' ? args.name : ''
    }))
    let polls = 0
    agent.on('install_status', (args) => {
      polls += 1
      return {
        ok: true,
        jobs: [{ job: args.job, state: 'running', steps: [], reason: '', lockedRetry: false, name: 'ppp' }],
        running: String(args.job ?? ''),
        max: 20
      }
    })

    const started = await apply(harness, { token: report.token, values })
    expect(started.ok).toBe(true)
    // One poll interval of real time, so the loop is inside its own wait.
    await new Promise((resolve) => setTimeout(resolve, 1_300))
    await settle(20)
    const before = polls
    expect(before).toBeGreaterThanOrEqual(1)

    harness.handlers.get('jobCancel')?.(started.data)
    await new Promise((resolve) => setTimeout(resolve, 1_300))
    await settle(40)

    const job = lastJobs(harness).finished[0]
    expect(job.state).toBe('cancelled')
    // The router is left installing - work already on the wire is never killed -
    // but nothing here asks it again, and no later package is started.
    expect(polls).toBeLessThanOrEqual(before + 1)
    expect(agent.count('install_package')).toBe(1)
    expect(job.items[0]?.status).toBe('cancelled')
    runtime.dispose?.()
  })
})
