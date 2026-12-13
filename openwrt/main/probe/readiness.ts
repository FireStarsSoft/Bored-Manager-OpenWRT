/**
 * The verdict: raw answers in, a readiness report out.
 *
 * Two roads produce raw answers, and one function turns each into the same
 * `OpenWrtCapabilities` shape a surface renders. `capabilitiesFromAgent` reads
 * the router's own verdict, `bm.agent readiness` - the ordinary road for every
 * router this module still manages. `bootstrapReadiness` is the other one: a
 * router that cannot answer `readiness` for itself - no agent, one too old for
 * R17, one whose service is not running, or a 2.6.0+ agent whose call to it
 * failed - still gets a verdict, built from nothing but the four questions
 * `probe/bootstrap.ts` opened with. Neither function does any I/O; `road.ts`
 * decides which one a live router gets.
 *
 * Pure by design, both of them - no context, no clock beyond the timestamp -
 * because the interesting branches belong to routers that are hard to keep
 * around: one with no agent at all, one on packages a release behind the
 * floor, one that answered nothing. A function of its arguments is a function
 * a test can reach.
 *
 * The sentences live in `text.ts` and the card shapes in `checks.ts`; both are
 * re-exported below, so the split is an arrangement of this folder rather than
 * something every caller has to know about.
 */
import type { AgentReplies } from '../agent/contract'
import { DEFAULT_RULES } from '../config'
import { PACKAGE_GROUPS, type PackageGroupKey } from '../packages'
import { emptyBootstrap, type BootstrapFacts } from './bootstrap'
import { CARDS } from './checks'
import {
  APK_REQUIRED,
  NOT_CONNECTED,
  NOT_OPENWRT,
  opkgNotSupported
} from './text'
import { releaseAtLeast } from '../agent'
import {
  AGENT_API,
  AGENT_API_GUARD,
  AGENT_API_UPDATE,
  MIN_AGENT_RELEASE,
  emptyAgentFacts,
  type AgentCapability,
  type AgentFacts,
  type MissingPackage,
  type OpenWrtCapabilities,
  type PackageManager,
  type ReadinessCard,
  type ReadinessCheck,
  type ReadinessState,
  type ServiceState,
  type ReadinessStatus
} from './types'

/**
 * Whether `release` is at least `minimum`, part by part.
 *
 * Re-exported rather than defined here since T85: `agent/install.ts` runs the
 * same comparison on this build's own pinned set, and `agent/` may not import
 * from `probe/`. The one implementation is `agent/release.ts`, which also
 * absorbed the character-for-character copy `agent/tune.ts agentAtLeast` used
 * to carry. `judgeAgent` below calls it, so it is imported as well as passed
 * on - a bare `export ... from` would not put the name in this file's scope.
 */
export { releaseAtLeast }

/**
 * What the module does with the agent it found, and why.
 *
 * Every branch that ends in `usable: false` refuses this router outright:
 * since T83 there is no second transport, so an agent this module cannot
 * drive is a router it cannot manage, full stop. The one branch that is not a
 * refusal is `apiVersion > AGENT_API.max` - the agent is from a release this
 * module has not met, and driving what it recognises while leaving the rest
 * alone is the only honest answer.
 */
export function judgeAgent(facts: AgentFacts): AgentCapability {
  const base = { ...facts, canGuard: false, canUpdate: false }

  if (!facts.installed) {
    return { ...base, usable: false, problem: null }
  }

  if (!facts.running) {
    return {
      ...base,
      usable: false,
      problem:
        'The Bored Manager agent is installed but its service is not running, so this module cannot manage this router until it does. `/etc/init.d/bm-agent start` at a router shell, or check `logread -e bm-agent` for why it stopped.'
    }
  }

  // Data written by a newer build than the one installed. The agent refuses to
  // start on this and says so; if it is somehow running anyway, the module is
  // not going to be the one that writes through it.
  if (facts.dataSchema !== null && facts.schema > 0 && facts.dataSchema > facts.schema) {
    return {
      ...base,
      usable: false,
      problem: `This router's data is at schema ${facts.dataSchema} and the installed agent only understands ${facts.schema}. Install the newer packages again, or restore a snapshot taken before the downgrade.`
    }
  }

  if (facts.apiVersion < AGENT_API.min) {
    return {
      ...base,
      usable: false,
      problem: `The agent on this router speaks version ${facts.apiVersion} of the module API and this module needs at least ${AGENT_API.min}. Update the router packages.`
    }
  }

  // R17: module 3.7.0 manages routers with packages 2.6.0 or newer only.
  // Checked by release rather than by `apiVersion`, which does not move
  // release to release as often as the floor does - a router two releases
  // behind the floor can still answer the same `apiVersion` as one on it.
  if (!releaseAtLeast(facts.release, MIN_AGENT_RELEASE)) {
    return {
      ...base,
      usable: false,
      problem: `The router packages on this router are ${facts.release}; this module manages routers with ${MIN_AGENT_RELEASE} or newer. Install a newer release from Router packages, in Module settings - the release pinned to this module or a bundle.`
    }
  }

  return {
    ...base,
    usable: true,
    problem: null,
    warning: [
      facts.apiVersion > AGENT_API.max
        ? `The agent on this router speaks version ${facts.apiVersion} of the module API and this module knows up to ${AGENT_API.max}; what ${AGENT_API.max} describes is driven, and anything newer is left alone. Update Bored Manager's OpenWRT module.`
        : '',
      !facts.methods.includes('dashboard')
        ? 'The router agent does not publish dashboard, so dashboard readings are unavailable. Reinstall or update the router packages from Module settings → Router packages, then refresh readiness. Setup and package installation remain available.'
        : ''
    ].filter(Boolean).join(' ') || undefined,
    canGuard: facts.apiVersion >= AGENT_API_GUARD,
    canUpdate: facts.apiVersion >= AGENT_API_UPDATE
  }
}

const RANK: Record<ReadinessStatus, number> = { bad: 0, warn: 1, unknown: 2, ok: 3 }

function worst(statuses: readonly ReadinessStatus[]): ReadinessStatus {
  let out: ReadinessStatus = 'ok'
  for (const status of statuses) if (RANK[status] < RANK[out]) out = status
  return out
}

function stateLabelFor(state: ReadinessState): string {
  if (state === 'connecting') return 'Waiting for a connection'
  if (state === 'checking') return 'Checking the router'
  if (state === 'blocked') return 'Cannot manage this machine'
  return state === 'attention' ? 'Needs attention' : 'Ready'
}

/** One card, rolled up from the rows the caller already placed in it. */
function rollCard(shape: { key: string; title: string; okNote: string }, rows: readonly ReadinessCheck[]): ReadinessCard {
  const failing = rows.filter((row) => row.status !== 'ok')
  return {
    key: shape.key,
    title: shape.title,
    status: worst(rows.map((row) => row.status)),
    subtitle: `${rows.length - failing.length}/${rows.length} ok`,
    note: failing.length ? failing.map((row) => `${row.title}: ${row.detail}`).join(' ') : shape.okNote,
    checks: rows.map((row) => ({ label: row.title, status: row.status, pinned: row.status !== 'ok' }))
  }
}

const CORE_CARD = CARDS.find((shape) => shape.key === 'core')!
const AGENT_CARD = CARDS.find((shape) => shape.key === 'agent')!

/**
 * The verdict for a router that cannot answer `readiness` itself.
 *
 * Called whenever the ordinary road is not open: no agent, one too old for
 * R17, one whose service is stopped, one whose data outran its own schema, or
 * a 2.6.0+ agent that published the verb but whose call to it failed or came
 * back without the facts this module reads (`why`, in that last case, names
 * the reason). Built from the opening round trip alone - it never pretends to
 * know which tools, services or packages this router has, because it never
 * asked.
 */
export function bootstrapReadiness(
  boot: BootstrapFacts,
  agent: AgentCapability,
  why?: string
): OpenWrtCapabilities {
  let state: ReadinessState
  let problem: string | null

  if (!boot.connected) {
    state = 'connecting'
    problem = NOT_CONNECTED
  } else if (!boot.probed) {
    state = 'checking'
    problem = boot.transportError || 'The router did not answer the opening questions.'
  } else if (!boot.isOpenwrt) {
    state = 'blocked'
    problem = NOT_OPENWRT
  } else if (!boot.pkgDb.apk) {
    state = 'blocked'
    problem = boot.pkgDb.opkg ? opkgNotSupported(boot.release) : APK_REQUIRED
  } else {
    state = 'attention'
    problem = null
  }

  const probed = boot.probed
  const ready = probed && problem === null
  const isRoot = boot.uid === 0
  const pkgManager: PackageManager | null = boot.pkgDb.apk ? 'apk' : null
  const releaseLabel = [boot.release, boot.board].filter(Boolean).join(' · ') || 'OpenWRT'

  const openwrtRow: ReadinessCheck = !probed
    ? { key: 'openwrt', title: 'OpenWRT firmware', status: 'unknown', detail: 'The router has not answered yet.', required: true, install: null }
    : !boot.isOpenwrt
      ? { key: 'openwrt', title: 'OpenWRT firmware', status: 'bad', detail: NOT_OPENWRT, required: true, install: null }
      : { key: 'openwrt', title: 'OpenWRT firmware', status: 'ok', detail: releaseLabel, required: true, install: null }

  const pkgmgrRow: ReadinessCheck = !probed
    ? { key: 'pkgmgr', title: 'Package manager (apk)', status: 'unknown', detail: 'The router has not answered yet.', required: true, install: null }
    : pkgManager
      ? { key: 'pkgmgr', title: 'Package manager (apk)', status: 'ok', detail: 'apk is available', required: true, install: null }
      : {
          key: 'pkgmgr',
          title: 'Package manager (apk)',
          status: 'bad',
          detail: boot.pkgDb.opkg ? opkgNotSupported(boot.release) : APK_REQUIRED,
          required: true,
          install: null
        }

  const rootRow: ReadinessCheck = !probed
    ? { key: 'root', title: 'Root access', status: 'unknown', detail: 'The router has not answered yet.', required: false, install: null }
    : boot.uid < 0
      ? { key: 'root', title: 'Root access', status: 'unknown', detail: 'The router did not report a user id.', required: false, install: null }
      : isRoot
        ? { key: 'root', title: 'Root access', status: 'ok', detail: 'Logged in as root', required: false, install: null }
        : {
            key: 'root',
            title: 'Root access',
            status: 'warn',
            detail: `Logged in as uid ${boot.uid}. Installing packages needs root.`,
            required: false,
            install: null
          }

  // Absent is a warning - a router nobody has set the agent up on yet is not
  // broken - and every other reason this road is the one in force is a real
  // fault, said in the agent's own words when it has one to give.
  const agentDetail =
    why ??
    (agent.problem ??
      'No Bored Manager router packages on this router. Install them from Router packages, in Module settings - everything else on this page is read off them.')
  const agentRow: ReadinessCheck = !probed
    ? { key: 'agent', title: 'Bored Manager agent', status: 'unknown', detail: 'The router has not answered yet.', required: false, install: null }
    : {
        key: 'agent',
        title: 'Bored Manager agent',
        status: why === undefined && !agent.installed ? 'warn' : 'bad',
        detail: agentDetail,
        required: false,
        install: null
      }

  const checks = [openwrtRow, pkgmgrRow, rootRow, agentRow]
  const cards = [rollCard(CORE_CARD, [openwrtRow, pkgmgrRow, rootRow]), rollCard(AGENT_CARD, [agentRow])]

  const canInstall = probed && boot.isOpenwrt && pkgManager !== null && isRoot

  return {
    t: Date.now(),
    connected: boot.connected,
    isOpenwrt: probed && boot.isOpenwrt,
    release: boot.release,
    board: boot.board,
    hasUbus: false,
    hasUci: false,
    hasIp: false,
    hasLogread: false,
    hasNetifd: false,
    hasPppd: false,
    hasFw4: false,
    hasPppoe: false,
    hasMacvlan: false,
    hasDnsmasq: false,
    hasIpRule: false,
    ip: { path: '', real: '', fullPresent: false, fullWorks: false },
    services: { dnsmasq: 'unknown', netifd: 'unknown', fw4: 'unknown' },
    foreignRules: [],
    foreignRuleCount: 0,
    foreignRulesRead: false,
    foreignRulesSource: '',
    foreignRulesBelow: 0,
    mwan3: { config: false, running: false },
    rulePrefBase: DEFAULT_RULES.rulePrefBase,
    agent,
    uid: boot.uid,
    isRoot,
    pkgManager,
    overlayFreeKb: -1,
    tools: [],
    probed,
    problem,
    state,
    stateLabel: stateLabelFor(state),
    ready,
    checks,
    cards,
    missingPackages: [],
    setupNeeded: false,
    missingFor: { pppoe: false, binding: false },
    canInstall
  }
}

export function emptyCapabilities(): OpenWrtCapabilities {
  return bootstrapReadiness(emptyBootstrap(), judgeAgent(emptyAgentFacts()))
}

/**
 * The rows the module treats as load-bearing.
 *
 * The router's own row set carries no such flag, and it does not need one: a
 * missing core tool is already `blocked` in its verdict. This is only what
 * `ReadinessCheck.required` has always meant on this side, kept so the two
 * roads hand a surface the same shape.
 */
const REQUIRED_ROWS = new Set(['openwrt', 'ubus', 'uci', 'ip', 'netifd', 'pkgmgr'])

/** A package group key the module knows, or `null` for one it does not. */
function groupKey(name: string): PackageGroupKey | null {
  const group = PACKAGE_GROUPS.find((entry) => entry.key === name)
  return group ? group.key : null
}

/** `''` is the router's "pidof never answered", which is this side's `unknown`. */
function serviceState(value: string | undefined): ServiceState {
  return value === 'running' || value === 'stopped' ? value : 'unknown'
}

/**
 * The router's own verdict, as this module's capability object.
 *
 * This is the whole point of `bm.agent readiness`: the checklist a surface
 * draws, the state it colours, and the packages it offers are computed once -
 * on the router, off the router's own facts - instead of being derived twice
 * from two readings taken at two different moments. What stays this side is
 * what is genuinely this side's: whether the module can drive the agent it
 * found (`judgeAgent`), whether an install could actually run from here, and
 * one row this side appends about the agent itself - the router has no way to
 * say what ITS OWN version means to a module that might be older or newer.
 *
 * `null` when the reply is not one this projection can read - an agent that
 * serves `readiness` but not its `facts` (a 2.6.0 build from before T71), or a
 * half-carried reply. The caller (`road.ts`) then falls back to
 * `bootstrapReadiness`, which is the road every router took before 2.6.0 and
 * the one a 2.6.0+ agent takes when this call itself is the thing failing.
 *
 * Two facts the old shell probe used to read that this road does not, both
 * deliberate: `ip.path`/`ip.real` (the router's verdict is `policyRouting`,
 * the capability itself rather than which binary provides it -
 * `model/readiness.uc` says so in the policy row) and the text of a competing
 * rule (the count is here; the rules themselves are `bm.wanbind rules`, which
 * this call does not make). Both stay `''`/empty rather than being guessed at.
 */
export function capabilitiesFromAgent(
  boot: BootstrapFacts,
  reply: AgentReplies.ReadinessReply
): OpenWrtCapabilities | null {
  const facts = reply.facts
  const rows = reply.rows
  const shapes = reply.cards
  if (!facts || !rows || !shapes || !reply.state) return null

  const tools = new Set(facts.tools ?? [])
  const agent = judgeAgent(boot.agent)
  const isRoot = facts.uid === 0
  const pkgManager: PackageManager | null = facts.pkgDb.apk ? 'apk' : null

  const missingPackages: MissingPackage[] = []
  for (const group of reply.groups ?? []) {
    const key = groupKey(group.key)
    if (!key) continue
    for (const name of group.packages) missingPackages.push({ name, group: key, for: group.purpose })
  }

  const checks: ReadinessCheck[] = rows.map((row) => ({
    key: row.key,
    title: row.title,
    status: row.status,
    detail: row.detail,
    required: REQUIRED_ROWS.has(row.key),
    install: row.group ? groupKey(row.group) : null
  }))

  const cards: ReadinessCard[] = shapes.map((shape) => {
    const own = rows.filter((row) => row.card === shape.key)
    const failing = own.filter((row) => row.status !== 'ok')
    return {
      key: shape.key,
      title: shape.title,
      status: worst(own.map((row) => row.status)),
      subtitle: `${own.length - failing.length}/${own.length} ok`,
      note: failing.length ? failing.map((row) => `${row.title}: ${row.detail}`).join(' ') : shape.okNote,
      checks: own.map((row) => ({ label: row.title, status: row.status, pinned: row.status !== 'ok' }))
    }
  })

  // One more row and card, this side's own: the router has no way to know
  // what ITS release means to the module reading it, so the module says so.
  // A capability warning (newer API or missing dashboard) turns an
  // otherwise-clean `ready` router into `attention`,
  // the same way a `bad` check or a missing package always has.
  const agentWarn = agent.warning !== undefined
  const agentRow: ReadinessCheck = {
    key: 'agent',
    title: 'Router packages',
    status: agentWarn ? 'warn' : 'ok',
    detail: agentWarn ? agent.warning! : `Release ${agent.release}, driven through the agent.`,
    required: false,
    install: null
  }
  const agentCard: ReadinessCard = {
    key: 'agent',
    title: 'Router packages',
    status: agentRow.status,
    subtitle: agentWarn ? '0/1 ok' : '1/1 ok',
    note: agentWarn ? agentRow.detail : 'The agent is installed and this module is driving the router through it.',
    checks: [{ label: agentRow.title, status: agentRow.status, pinned: agentWarn }]
  }

  const problem = reply.problem ? reply.problem : null
  const missingGroups = new Set(missingPackages.map((entry) => entry.group))
  const canInstall = reply.state !== 'blocked' && pkgManager !== null && isRoot
  const state: ReadinessState = agentWarn && reply.state === 'ready' ? 'attention' : reply.state
  const ready = state !== 'blocked'

  return {
    t: Date.now(),
    connected: true,
    isOpenwrt: facts.isOpenwrt === true,
    release: facts.release,
    board: facts.board,
    hasUbus: tools.has('ubus'),
    hasUci: tools.has('uci'),
    hasIp: tools.has('ip'),
    hasLogread: tools.has('logread'),
    hasNetifd: tools.has('netifd'),
    hasPppd: tools.has('pppd'),
    hasFw4: tools.has('fw4') && tools.has('nft'),
    hasPppoe: tools.has('pppd') && facts.ppp.plugin === true && facts.ppp.kmod === true,
    hasMacvlan: facts.ppp.macvlan === true,
    hasDnsmasq: tools.has('dnsmasq'),
    hasIpRule: facts.policyRouting === true,
    ip: { path: '', real: '', fullPresent: false, fullWorks: false },
    services: {
      dnsmasq: serviceState(facts.services.dnsmasq),
      netifd: serviceState(facts.services.netifd),
      fw4: serviceState(facts.services.fw4)
    },
    foreignRules: [],
    foreignRuleCount: facts.conflict.foreign,
    foreignRulesRead: facts.conflict.read,
    foreignRulesSource: facts.conflict.read ? 'daemon' : '',
    foreignRulesBelow: 0,
    mwan3: { config: facts.mwan3.config === true, running: facts.mwan3.running === true },
    agent,
    rulePrefBase: DEFAULT_RULES.rulePrefBase,
    uid: facts.uid,
    isRoot,
    pkgManager,
    overlayFreeKb: facts.overlayFreeKb,
    tools: [...tools].sort(),
    probed: true,
    problem,
    state,
    stateLabel: stateLabelFor(state),
    ready,
    checks: [...checks, agentRow],
    cards: [...cards, agentCard],
    missingPackages,
    setupNeeded: canInstall && missingPackages.length > 0,
    missingFor: {
      pppoe: canInstall && missingGroups.has('pppoe'),
      binding: canInstall && missingGroups.has('dnsmasq')
    },
    canInstall
  }
}

export {
  APK_REQUIRED,
  FW4_MISSING,
  SPACE_BAD_KB,
  SPACE_WARN_KB,
  opkgNotSupported
} from './text'
