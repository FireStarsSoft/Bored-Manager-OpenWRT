import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import {
  AGENT_API,
  BOOTSTRAP_COMMAND,
  MIN_AGENT_RELEASE,
  bootstrapReadiness,
  emptyAgentFacts,
  emptyCapabilities,
  judgeAgent,
  readBootstrap,
  readRouter,
  type AgentFacts,
  type BootstrapFacts,
  type OpenWrtCapabilities
} from '../../openwrt/main/probe'
import { fakeAgent } from '../helpers/agent'
import { moduleHarness } from '../helpers/module-harness'

/**
 * What the module believes about a router before it touches it, and how much
 * of that a router can now say about itself.
 *
 * Since T83 there is one road: the opening round trip (`probe/bootstrap.ts`),
 * then - on a router new enough to answer it - `bm.agent readiness` over
 * ubus. `bootstrapReadiness` is what a router that cannot answer that second
 * question is still owed: a router that is merely missing an optional
 * package looked exactly like a machine that is not a router before this
 * module had states for either, and a router whose shell answered badly used
 * to look like one that failed outright.
 */

const ok = (stdout: string, stderr = '', code = 0): ModuleExecResult => ({
  code,
  stdout,
  stderr
})

const check = (caps: OpenWrtCapabilities, key: string): OpenWrtCapabilities['checks'][number] => {
  const found = caps.checks.find((entry) => entry.key === key)
  if (!found) throw new Error(`no check named ${key}`)
  return found
}

/**
 * The opening round trip's answer, everything else the same fixture every
 * test in this file trusts: OpenWrt, apk, root, whatever `agent` says.
 */
function probeOutput(options: { openwrt?: boolean; release?: string; agent?: Record<string, unknown> | null } = {}): string {
  const openwrt = options.openwrt ?? true
  return [
    '===REL===',
    ...(openwrt ? [`DISTRIB_ID='OpenWrt'`, `DISTRIB_RELEASE='${options.release ?? '25.12.0'}'`] : []),
    '===PKG===',
    'apkdb',
    '===IDU===',
    '0',
    '===AGENT===',
    ...(options.agent ? [JSON.stringify(options.agent)] : []),
    '===DONE==='
  ].join('\n')
}

describe('openwrt readiness: the opening round trip', () => {
  const OPENING = [
    '===REL===',
    "DISTRIB_ID='OpenWrt'",
    "DISTRIB_RELEASE='25.12.5'",
    "DISTRIB_TARGET='x86/64'",
    '===PKG===',
    'apkdb',
    '===IDU===',
    '0',
    '===AGENT===',
    JSON.stringify({ release: '2.6.0', apiVersion: 3, schema: 2, dataSchema: 2, provides: [], methods: ['info', 'readiness'] }),
    '===DONE==='
  ].join('\n')

  it('reads the four answers and the method list the agent published', () => {
    const boot = readBootstrap(OPENING)

    expect(boot.probed).toBe(true)
    expect(boot.uid).toBe(0)
    expect(boot.release).toBe('25.12.5')
    expect(boot.board).toBe('x86/64')
    expect(boot.isOpenwrt).toBe(true)
    expect(boot.pkgDb).toEqual({ opkg: false, apk: true })
    expect(boot.agent.installed).toBe(true)
    expect(boot.agent.release).toBe('2.6.0')
    expect(boot.methods).toEqual(['info', 'readiness'])
  })

  it('reads the router clock off started/uptime, and null when either is missing', () => {
    const withClock = readBootstrap(
      OPENING.replace(
        JSON.stringify({ release: '2.6.0', apiVersion: 3, schema: 2, dataSchema: 2, provides: [], methods: ['info', 'readiness'] }),
        JSON.stringify({
          release: '2.6.0',
          apiVersion: 3,
          schema: 2,
          dataSchema: 2,
          provides: [],
          methods: ['info', 'readiness'],
          started: 1_700_000_000,
          uptime: 600
        })
      )
    )
    expect(withClock.agent.clock).toEqual({ routerSec: 1_700_000_600, at: expect.any(Number) })

    const boot = readBootstrap(OPENING)
    expect(boot.agent.clock ?? null).toBeNull()
  })

  it('does not read a half-carried answer as a router that answered', () => {
    // The terminator is the only proof there is a whole answer: without it the
    // missing sections read as facts about the router rather than about the
    // connection, which is how a healthy router gets reported as a broken one.
    const boot = readBootstrap(OPENING.replace('\n===DONE===', ''))

    expect(boot.probed).toBe(false)
    expect(boot.connected).toBe(true)
  })

  it('answers an empty method list for an agent too old to publish one', () => {
    const boot = readBootstrap(OPENING.replace(/,"methods":\[[^\]]*\]/, ''))

    expect(boot.agent.installed).toBe(true)
    expect(boot.methods).toEqual([])
  })

  it('is the only command this module sends outside bm.agent', () => {
    for (const section of ['===REL===', '===PKG===', '===IDU===', '===AGENT===', '===DONE===']) {
      expect(BOOTSTRAP_COMMAND).toContain(section)
    }
    expect(BOOTSTRAP_COMMAND).not.toContain('===TOOLS===')
    expect(BOOTSTRAP_COMMAND).not.toContain('===CONFLICT===')
  })
})

describe('probe/readiness: judgeAgent', () => {
  /** A router that clears every floor: 2.6.0, apiVersion 3, running, schemas agree. */
  const facts = (patch: Partial<AgentFacts> = {}): AgentFacts => ({
    ...emptyAgentFacts(),
    installed: true,
    running: true,
    release: '2.6.0',
    apiVersion: 3,
    schema: 2,
    dataSchema: 2,
    methods: ['info', 'readiness', 'dashboard'],
    ...patch
  })

  it('is not a fault when the agent is simply not there', () => {
    const capability = judgeAgent(facts({ installed: false, running: false }))

    expect(capability.usable).toBe(false)
    expect(capability.problem).toBeNull()
  })

  it('names the service, not SSH, when the agent is installed but stopped', () => {
    const capability = judgeAgent(facts({ running: false }))

    expect(capability.usable).toBe(false)
    expect(capability.problem).not.toContain('SSH')
    expect(capability.problem).toContain('/etc/init.d/bm-agent start')
    expect(capability.problem).toContain('logread -e bm-agent')
  })

  it('refuses data written by a newer build than the one installed', () => {
    const capability = judgeAgent(facts({ schema: 1, dataSchema: 4 }))

    expect(capability.usable).toBe(false)
    expect(capability.problem).toContain('schema 4')
  })

  it('refuses a contract version below what this module needs', () => {
    const capability = judgeAgent(facts({ apiVersion: AGENT_API.min - 1 }))

    expect(capability.usable).toBe(false)
    expect(capability.problem).toContain(`needs at least ${AGENT_API.min}`)
    expect(capability.problem).toContain('Update the router packages.')
  })

  it('an agent older than 2.6.0 is refused with the update sentence', () => {
    // R17: this module manages nothing over a second transport any more, so
    // an agent whose release is below the floor is refused outright, not
    // merely driven with a smaller checklist.
    const capability = judgeAgent(facts({ release: '2.5.0' }))

    expect(capability.usable).toBe(false)
    expect(capability.problem).toContain(MIN_AGENT_RELEASE)
    expect(capability.problem).toContain('Install a newer release')
    expect(capability.problem).toContain('Router packages, in Module settings')
  })

  it('reads an unparseable release as older than the floor, never as newer', () => {
    const capability = judgeAgent(facts({ release: 'SNAPSHOT' }))

    expect(capability.usable).toBe(false)
    expect(capability.problem).toContain(MIN_AGENT_RELEASE)
  })

  it('is usable with nothing to say at exactly the newest version it knows', () => {
    const capability = judgeAgent(facts({ apiVersion: AGENT_API.max }))

    expect(capability.usable).toBe(true)
    expect(capability.problem).toBeNull()
    expect(capability.warning).toBeUndefined()
  })

  it('an agent newer than this module is driven and warns', () => {
    // Not a refusal: an app from last month must not stop a router working
    // because somebody updated its packages, so what M describes keeps being
    // driven and the warning is the whole of what changes.
    const capability = judgeAgent(facts({ apiVersion: AGENT_API.max + 5 }))

    expect(capability.usable).toBe(true)
    expect(capability.problem).toBeNull()
    expect(capability.warning).toContain(`speaks version ${AGENT_API.max + 5}`)
    expect(capability.warning).toContain(`knows up to ${AGENT_API.max}`)
    expect(capability.warning).toContain("Update Bored Manager's OpenWRT module")
  })

  it('warns about missing dashboard while keeping the agent and installer usable', () => {
    const capability = judgeAgent(facts({ methods: ['info', 'readiness'] }))
    expect(capability.usable).toBe(true)
    expect(capability.problem).toBeNull()
    expect(capability.warning).toContain('does not publish dashboard')
    expect(capability.warning).toContain('Setup and package installation remain available')
  })
})

describe('probe/readiness: bootstrapReadiness', () => {
  const boot = (patch: Partial<BootstrapFacts> = {}): BootstrapFacts => ({
    connected: true,
    probed: true,
    uid: 0,
    release: '25.12.0',
    board: 'Test Router',
    isOpenwrt: true,
    pkgDb: { opkg: false, apk: true },
    agent: emptyAgentFacts(),
    methods: [],
    transportError: '',
    ...patch
  })

  it('is connecting before anything has been asked', () => {
    const caps = bootstrapReadiness(boot({ connected: false, probed: false }), judgeAgent(emptyAgentFacts()))

    expect(caps.state).toBe('connecting')
    expect(caps.ready).toBe(false)
    expect(caps.problem).toBe('Not connected to a router yet.')
  })

  it('is checking - not blocked - when the router said nothing back', () => {
    const caps = bootstrapReadiness(
      boot({ probed: false, transportError: 'ssh channel closed' }),
      judgeAgent(emptyAgentFacts())
    )

    expect(caps.state).toBe('checking')
    expect(caps.problem).toBe('ssh channel closed')
    expect(caps.ready).toBe(false)
  })

  it('blames the transport for a silent answer instead of the router', () => {
    const caps = bootstrapReadiness(boot({ probed: false, transportError: '' }), judgeAgent(emptyAgentFacts()))

    expect(caps.problem).toBe('The router did not answer the opening questions.')
    expect(caps.state).toBe('checking')
  })

  it('a router that is not OpenWrt is blocked on the bootstrap alone', () => {
    const caps = bootstrapReadiness(boot({ isOpenwrt: false }), judgeAgent(emptyAgentFacts()))

    expect(caps.state).toBe('blocked')
    expect(caps.problem).toContain('not an OpenWRT router')
    expect(caps.ready).toBe(false)
  })

  it('is blocked, naming the release, on a router still using opkg', () => {
    const caps = bootstrapReadiness(
      boot({ release: '24.10.2', pkgDb: { opkg: true, apk: false } }),
      judgeAgent(emptyAgentFacts())
    )

    expect(caps.state).toBe('blocked')
    expect(caps.problem).toContain('24.10.2')
    expect(caps.problem).toContain('opkg')
  })

  it('is blocked with no apk database and none of opkg either', () => {
    const caps = bootstrapReadiness(boot({ pkgDb: { opkg: false, apk: false } }), judgeAgent(emptyAgentFacts()))

    expect(caps.state).toBe('blocked')
    expect(caps.problem).toContain('No apk package database on this router.')
  })

  it('a router without the agent reads attention and offers the router packages', () => {
    const caps = bootstrapReadiness(boot(), judgeAgent(emptyAgentFacts()))

    expect(caps.state).toBe('attention')
    expect(caps.ready).toBe(true)
    expect(caps.problem).toBeNull()
    expect(caps.agent.usable).toBe(false)
    expect(check(caps, 'agent').status).toBe('warn')
    expect(check(caps, 'agent').detail).toContain('No Bored Manager router packages on this router')
    expect(check(caps, 'agent').detail).toContain('Router packages, in Module settings')
  })

  it('carries the agent capability\'s own problem onto the agent row', () => {
    const agent = judgeAgent({ ...emptyAgentFacts(), installed: true, running: false })
    const caps = bootstrapReadiness(boot(), agent)

    expect(check(caps, 'agent').status).toBe('bad')
    expect(check(caps, 'agent').detail).toBe(agent.problem)
  })

  it('names why, when the agent is usable but the readiness call itself failed', () => {
    const agent = judgeAgent({ ...emptyAgentFacts(), installed: true, running: true, release: '2.6.0', apiVersion: 3 })
    const caps = bootstrapReadiness(boot(), agent, 'the agent did not answer')

    expect(caps.state).toBe('attention')
    expect(check(caps, 'agent').status).toBe('bad')
    expect(check(caps, 'agent').detail).toBe('the agent did not answer')
  })

  it('claims nothing about tools, services or packages it never asked about', () => {
    const caps = bootstrapReadiness(boot(), judgeAgent(emptyAgentFacts()))

    expect(caps.tools).toEqual([])
    expect(caps.hasPppoe).toBe(false)
    expect(caps.hasFw4).toBe(false)
    expect(caps.hasDnsmasq).toBe(false)
    expect(caps.hasIpRule).toBe(false)
    expect(caps.services).toEqual({ dnsmasq: 'unknown', netifd: 'unknown', fw4: 'unknown' })
    expect(caps.overlayFreeKb).toBe(-1)
    expect(caps.mwan3).toEqual({ config: false, running: false })
    expect(caps.foreignRules).toEqual([])
    expect(caps.foreignRuleCount).toBe(0)
    expect(caps.foreignRulesRead).toBe(false)
    expect(caps.missingPackages).toEqual([])
    expect(caps.setupNeeded).toBe(false)
    expect(caps.missingFor).toEqual({ pppoe: false, binding: false })
  })

  it('lets a root apk login install once the agent is there', () => {
    const caps = bootstrapReadiness(boot({ uid: 0 }), judgeAgent(emptyAgentFacts()))
    expect(caps.canInstall).toBe(true)

    const notRoot = bootstrapReadiness(boot({ uid: 1_000 }), judgeAgent(emptyAgentFacts()))
    expect(notRoot.canInstall).toBe(false)
    expect(check(notRoot, 'root').status).toBe('warn')
  })

  it('is the connecting verdict, empty', () => {
    const caps = emptyCapabilities()

    expect(caps.state).toBe('connecting')
    expect(caps.ready).toBe(false)
    expect(caps.problem).toBe('Not connected to a router yet.')
    expect(caps.agent.installed).toBe(false)
  })
})

/**
 * The road a router with a 2.6.0 agent takes: it answers the readiness
 * question itself, over ubus, and no command beyond the opening round trip
 * ever runs.
 *
 * What is asserted here is the SHAPE of that answer reaching the module -
 * every row, card, group and state the router decided - and, just as much,
 * every way the road falls back to `bootstrapReadiness`. A fall back is never
 * an error: it is what a router this module cannot fully ask about is still
 * owed, an honest verdict built from the four opening questions alone.
 */
describe('openwrt readiness: the agent answers for itself', () => {
  const ROWS = [
    { card: 'core', key: 'openwrt', title: 'OpenWRT firmware', status: 'ok' as const, detail: 'OpenWrt 25.12.5 - Test Router', group: '' },
    { card: 'core', key: 'ubus', title: 'ubus system bus', status: 'ok' as const, detail: 'Present', group: '' },
    { card: 'pppoe', key: 'pppoe', title: 'PPPoE dialing stack', status: 'warn' as const, detail: 'Missing the pppd daemon.', group: 'pppoe' },
    { card: 'extras', key: 'dnsmasq', title: 'DHCP leases (dnsmasq)', status: 'ok' as const, detail: 'Present', group: '' }
  ]
  const CARDS = [
    { key: 'core', title: 'Core', okNote: 'This is an OpenWRT router and every required tool answered.' },
    { key: 'pppoe', title: 'PPPoE dialing', okNote: 'The router can dial PPPoE sessions.' },
    { key: 'extras', title: 'Extras', okNote: 'Device discovery and router logs are available.' }
  ]
  const GROUPS = [
    { key: 'pppoe', title: 'PPPoE support', packages: ['ppp', 'ppp-mod-pppoe', 'kmod-pppoe'], purpose: 'dial PPPoE sessions' }
  ]
  const FACTS = {
    isOpenwrt: true,
    release: '25.12.5',
    board: 'Test Router',
    tools: ['ubus', 'uci', 'ip', 'netifd', 'fw4', 'nft', 'logread', 'dnsmasq', 'apk'],
    services: { netifd: 'running', dnsmasq: 'running', fw4: '' },
    ppp: { plugin: false, kmod: false, macvlan: null },
    policyRouting: true,
    conflict: { read: true, foreign: 2 },
    mwan3: { config: false, running: false },
    pkgDb: { apk: true, opkg: false },
    uid: 0,
    overlayFreeKb: 8_192,
    signing: { usign: true, key: true },
    cabundle: true
  }
  const REPLY = { ok: true, rows: ROWS, groups: GROUPS, cards: CARDS, state: 'attention', problem: '', hookArmed: { armed: true, read: true, hook: true, configs: 1, readConfigs: 1, reason: null }, facts: FACTS }

  /** What `bm.agent info` answers on the opening round trip, which is how it is found at all. */
  const INFO = { release: '2.6.0', apiVersion: 3, schema: 2, dataSchema: 2, provides: [], methods: ['info', 'readiness', 'dashboard'] }

  /**
   * A harness where ubus reaches the daemon and the opening round trip is
   * the only other command.
   *
   * The split matters: `bm.agent info` is answered from inside the opening
   * round trip's own text, not over ubus, so a harness that routed on
   * "mentions ubus" would answer that section with a JSON blob meant for a
   * live call and get neither road right.
   */
  const withAgent = (reply: unknown, info: Record<string, unknown> = INFO) => {
    const daemon = fakeAgent()
    if (reply !== undefined) daemon.on('readiness', () => reply as Record<string, unknown>)
    const harness = moduleHarness('openwrt', (command: string) =>
      command.trimStart().startsWith('ubus -S call')
        ? (daemon.answer(command) ?? ok(''))
        : ok(probeOutput({ agent: info }))
    )
    return { daemon, harness }
  }

  /**
   * The keys the router's own probe recorded for this verb, read off the
   * recording rather than retyped here.
   *
   * `packages/ci/fixtures/replies-agent.json` is written by
   * `packages/ci/probes/view/agent_ubus.uc` calling every `bm.agent` method on
   * a fake bus, so it is the one list in the tree that nobody maintains by
   * hand. A key that appears there and is read by nothing on this side is not
   * a failure - `ok` is the envelope and `hookArmed` is the lease-hook answer
   * no capability field carries - but it has to be a key this test NAMES, so
   * that a key the router starts answering with cannot arrive unnoticed.
   */
  it('reads, or knowingly ignores, every key the router records for this verb', () => {
    const recorded = JSON.parse(
      readFileSync(new URL('../../packages/ci/fixtures/replies-agent.json', import.meta.url), 'utf8')
    ) as Record<string, string[]>
    const read = ['rows', 'groups', 'cards', 'state', 'problem', 'facts']
    const ignored = [
      // The envelope every agent reply carries; the projection reads the reply
      // itself, and a refusal never reaches it (`agentCall` answers `ok:false`).
      'ok',
      // Whether dnsmasq is actually calling the lease hook: a fact about the
      // router that no field of the capability object carries, and the row set
      // deliberately has no row for it (`ctl/readiness.uc` says why).
      'hookArmed'
    ]

    expect([...recorded['bm.agent.readiness']].sort()).toEqual([...read, ...ignored].sort())
  })

  it('takes the router verdict and asks for nothing beyond it', async () => {
    const { harness } = withAgent(REPLY)

    const caps = await readRouter(harness.ctx)

    expect(caps.state).toBe('attention')
    expect(caps.probed).toBe(true)
    expect(caps.release).toBe('25.12.5')
    expect(caps.board).toBe('Test Router')
  })

  it('the readiness road never sends a shell command beyond the bootstrap', async () => {
    const { harness } = withAgent(REPLY)

    await readRouter(harness.ctx)

    for (const call of harness.exec.mock.calls) {
      const command = String(call[0])
      expect(command.startsWith('ubus -S call bm.agent') || command.includes("echo '===REL==='")).toBe(true)
    }
  })

  it('draws the checklist from the rows the router decided', async () => {
    const { harness } = withAgent(REPLY)

    const caps = await readRouter(harness.ctx)

    // The router's own four rows, plus this module's own about the agent.
    expect(caps.checks.map((one) => one.key)).toEqual(['openwrt', 'ubus', 'pppoe', 'dnsmasq', 'agent'])
    expect(check(caps, 'pppoe').status).toBe('warn')
    expect(check(caps, 'pppoe').install).toBe('pppoe')
    // A row a package cannot fix carries no install, whatever its status.
    expect(check(caps, 'ubus').install).toBeNull()
    // `required` is this side's own idea and stays with the core rows.
    expect(check(caps, 'ubus').required).toBe(true)
    expect(check(caps, 'pppoe').required).toBe(false)
  })

  it('rolls the cards up the way the rows fell, and appends its own', async () => {
    const { harness } = withAgent(REPLY)

    const caps = await readRouter(harness.ctx)
    const pppoe = caps.cards.find((card) => card.key === 'pppoe')
    const agent = caps.cards.find((card) => card.key === 'agent')

    expect(caps.cards.map((card) => card.key)).toEqual(['core', 'pppoe', 'extras', 'agent'])
    expect(pppoe?.status).toBe('warn')
    expect(pppoe?.subtitle).toBe('0/1 ok')
    expect(pppoe?.note).toContain('Missing the pppd daemon.')
    expect(caps.cards.find((card) => card.key === 'core')?.status).toBe('ok')
    // The module's own card: a clean 2.6.0 agent with nothing to warn about.
    expect(agent?.status).toBe('ok')
    expect(agent?.subtitle).toBe('1/1 ok')
  })

  it('offers exactly the packages the router said would close a gap', async () => {
    const { harness } = withAgent(REPLY)

    const caps = await readRouter(harness.ctx)

    expect(caps.missingPackages.map((one) => one.name)).toEqual(['ppp', 'ppp-mod-pppoe', 'kmod-pppoe'])
    expect(caps.setupNeeded).toBe(true)
    expect(caps.missingFor).toEqual({ pppoe: true, binding: false })
    expect(caps.canInstall).toBe(true)
  })

  it('reads the raw facts the verdict was taken off, so nothing asks twice', async () => {
    const { harness } = withAgent(REPLY)

    const caps = await readRouter(harness.ctx)

    expect(caps.hasIpRule).toBe(true)
    expect(caps.hasDnsmasq).toBe(true)
    expect(caps.hasPppoe).toBe(false)
    expect(caps.hasMacvlan).toBe(false)
    // `''` is the router's "pidof never answered", which is this side's unknown
    // - and must not read as stopped.
    expect(caps.services).toEqual({ dnsmasq: 'running', netifd: 'running', fw4: 'unknown' })
    expect(caps.foreignRuleCount).toBe(2)
    expect(caps.foreignRulesRead).toBe(true)
    expect(caps.foreignRulesSource).toBe('daemon')
    // Never populated on this road: the router's reply carries the count, not
    // the text of a rule - that stays on `bm.wanbind rules`, on the Monitor.
    expect(caps.foreignRules).toEqual([])
    expect(caps.overlayFreeKb).toBe(8_192)
    expect(caps.isRoot).toBe(true)
    expect(caps.pkgManager).toBe('apk')
  })

  it('reports blocked with the router\'s own sentence, and is not ready', async () => {
    const { harness } = withAgent({ ...REPLY, state: 'blocked', problem: 'OpenWRT is missing required command(s): ubus.' })

    const caps = await readRouter(harness.ctx)

    expect(caps.state).toBe('blocked')
    expect(caps.ready).toBe(false)
    expect(caps.problem).toBe('OpenWRT is missing required command(s): ubus.')
    expect(caps.stateLabel).toBe('Cannot manage this machine')
  })

  it('drives an agent newer than this module end to end, and the warning turns ready into attention', async () => {
    // Ready would otherwise hide it: the router has nothing wrong, so its own
    // verdict is `ready`, and it is this module's own appended row that turns
    // that into `attention` - the one thing a router cannot say about itself.
    const { harness } = withAgent(
      { ...REPLY, state: 'ready', problem: '' },
      { ...INFO, apiVersion: AGENT_API.max + 3 }
    )

    const caps = await readRouter(harness.ctx)

    expect(caps.agent.usable).toBe(true)
    expect(caps.agent.warning).toContain(`speaks version ${AGENT_API.max + 3}`)
    expect(caps.state).toBe('attention')
    expect(check(caps, 'agent').status).toBe('warn')
    expect(check(caps, 'agent').detail).toBe(caps.agent.warning)
  })

  it('takes the bootstrap-only road end to end for an agent older than 2.6.0', async () => {
    const { harness } = withAgent(REPLY, { ...INFO, release: '2.5.0', methods: [] })

    const caps = await readRouter(harness.ctx)

    expect(caps.agent.usable).toBe(false)
    expect(caps.problem).toBeNull()
    expect(caps.state).toBe('attention')
    expect(check(caps, 'agent').detail).toContain(MIN_AGENT_RELEASE)
  })

  it('renders missing dashboard as attention without a global refusal or disabled setup', async () => {
    const { harness } = withAgent({ ...REPLY, state: 'ready', problem: '' }, { ...INFO, methods: ['info', 'readiness'] })
    const caps = await readRouter(harness.ctx)
    expect(caps.state).toBe('attention')
    expect(caps.problem).toBeNull()
    expect(caps.ready).toBe(true)
    expect(caps.canInstall).toBe(true)
    expect(check(caps, 'agent')).toMatchObject({ status: 'warn', required: false })
    expect(check(caps, 'agent').detail).toContain('Router packages')
  })

  it('falls back to the bootstrap verdict when the agent does not publish the method', async () => {
    const { harness } = withAgent(REPLY, { ...INFO, methods: ['info', 'stats'] })

    const caps = await readRouter(harness.ctx)

    expect(caps.probed).toBe(true)
    expect(caps.agent.usable).toBe(true)
    expect(caps.state).toBe('attention')
    expect(check(caps, 'agent').detail).toContain('does not describe the router')
    // The release is the opening round trip's own reading and survives; the
    // tools a full readiness reply would have named do not, because the
    // bootstrap never asked about them.
    expect(caps.release).toBe('25.12.0')
    expect(caps.tools).toEqual([])
  })

  it('a readiness reply without facts falls back to the bootstrap verdict with the reason', async () => {
    const { facts: _dropped, ...withoutFacts } = REPLY
    const { harness } = withAgent(withoutFacts)

    const caps = await readRouter(harness.ctx)

    expect(caps.agent.usable).toBe(true)
    expect(check(caps, 'agent').detail).toContain('without the facts this module reads')
    expect(caps.tools).toEqual([])
  })

  it('falls back to the bootstrap verdict when the call itself is refused', async () => {
    const harness = moduleHarness('openwrt', (command: string) =>
      command.trimStart().startsWith('ubus -S call')
        ? { code: 1, stdout: '', stderr: 'Command failed: Not found' }
        : ok(probeOutput({ agent: INFO }))
    )

    const caps = await readRouter(harness.ctx)

    expect(caps.agent.usable).toBe(true)
    expect(check(caps, 'agent').detail).toContain('Not found')
    expect(caps.release).toBe('25.12.0')
    expect(caps.tools).toEqual([])
  })

  it('reaches the same attention verdict end to end when there is no agent to ask', async () => {
    const harness = moduleHarness('openwrt', () => ok(probeOutput({ agent: null })))

    const caps = await readRouter(harness.ctx)

    expect(caps.agent.installed).toBe(false)
    expect(caps.state).toBe('attention')
    expect(caps.ready).toBe(true)
    expect(check(caps, 'agent').detail).toContain('Install them from Router packages')
  })

  it('reaches the same blocked verdict end to end for a machine that is not OpenWrt', async () => {
    const harness = moduleHarness('openwrt', () => ok(probeOutput({ openwrt: false, agent: null })))

    const caps = await readRouter(harness.ctx)

    expect(caps.state).toBe('blocked')
    expect(caps.problem).toContain('not an OpenWRT router')
  })
})
