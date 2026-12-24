/**
 * What the module knows about a connected machine, and the vocabulary the
 * verdict is built from.
 *
 * `BootstrapFacts` (`bootstrap.ts`) and `AgentReplies.ReadinessReply` (the
 * router's own answer) are the two shapes of raw answer that exist since T83;
 * `OpenWrtCapabilities` is the judgement made about either one. Keeping that
 * judgement a pure function of its argument (`bootstrapReadiness` and
 * `capabilitiesFromAgent` in `readiness.ts`) is what makes every branch of the
 * verdict - including the ones only a broken router reaches - testable without
 * a router.
 */
import type { PackageGroupKey } from '../packages'

/** The vocabulary the `statusCards` block tints its rows and chips with. */
export type ReadinessStatus = 'ok' | 'warn' | 'bad' | 'unknown'

/**
 * Whether something that has to be *running* actually is.
 *
 * `unknown` is a state of its own rather than a pessimistic `stopped` because
 * the answer comes from `pidof`, and a router without it would otherwise be
 * told its dnsmasq is down - a refusal invented out of a missing BusyBox
 * applet. Nothing may block on `unknown`; it is reported and moved past.
 */
export type ServiceState = 'running' | 'stopped' | 'unknown'

/**
 * An `ip rule` read before every rule this module writes, which could take
 * traffic from an address it has placed.
 *
 * Both halves of that matter. The lowest preference wins, so one of these
 * silently outranks every rule the binding engine installs - and the fast sweep
 * cannot see it, because it filters `ip rule show` down to the managed window
 * on the router before sending anything back. That is the whole failure mode:
 * green everywhere, packets leaving by another WAN.
 *
 * But a low preference alone does not earn the accusation. netifd writes three
 * rules per interface carrying `option ip4table` - which this module's own
 * daemon puts there - and every one of them selects that interface's own
 * address, so none can ever match a LAN client. Counting those reported
 * thirty-four competitors on a router with thirty-four working WANs. So the
 * selector is asked what it covers - bm-wanbind classifies every rule on the
 * router before this module ever sees the count.
 *
 * The shell's own reading by shape, for the router with nothing to ask, went
 * at T83 with the road that ran it: every router this module still manages
 * answers `bm.agent readiness` for itself, so `OpenWrtCapabilities.foreignRules`
 * is an empty array on both live roads today and this type exists for its
 * shape rather than for anything populated in it - `bm.wanbind rules` is
 * where the text of a competing rule still lives, on the Monitor page rather
 * than on this one.
 */
export interface ForeignRule {
  pref: number
  /** The rest of the line as the router printed it, trimmed and capped. */
  text: string
}

/**
 * The range of agent API versions this module knows how to drive.
 *
 * Declared here rather than in `agent/` because the probe has to judge an
 * answer the moment it reads one, and `agent/` reads the verdict rather than
 * the other way round - the import has to point one way or the folders cannot
 * be split at all.
 *
 * Below `min` is a refusal: this module manages nothing over a second
 * transport any more, so an agent whose contract it cannot drive is a router
 * it cannot manage, full stop (`MIN_AGENT_RELEASE` below is the same floor
 * stated as a release rather than as a contract number, and is the one that
 * actually stops most pre-3.7.0 routers - every agent below it also answers
 * below `min`). Above `max` is not a refusal: the agent is from a release this
 * module has not met, and driving what it recognises while leaving the rest
 * alone is the only honest answer - an app from last month must not stop a
 * router from working because somebody updated its packages. See `judgeAgent`
 * in `readiness.ts` for both branches.
 */
export const AGENT_API = { min: 3, max: 4 } as const

/**
 * The oldest router packages release module 3.7.0 manages (R17), re-exported
 * here because this is where every probe reader looks for it.
 *
 * It is DEFINED one layer down, in `agent/release.ts`, with the reasoning:
 * `agent/install.ts` asks the same question about the set this build pins,
 * and `agent/` may not import from `probe/` (T85, `openwrt/README.md#Code
 * map`). `releaseAtLeast` moved with it, for the same reason and because
 * `agent/tune.ts` held a second copy of the same loop.
 */
export { MIN_AGENT_RELEASE } from '../agent'

/** Which agent calls exist, by the version that introduced them. */
export const AGENT_API_GUARD = 2
export const AGENT_API_UPDATE = 3

/** The commit-confirm countdown, as the agent reports it. */
export interface AgentGuard {
  armed: boolean
  snapshot: string
  reason: string
  /** Seconds left; negative once it is overdue and restoring. */
  remaining: number
}

/**
 * What `ubus call bm.agent info` said, or what `bmctl info --json` said when
 * the service is installed but not running.
 *
 * `installed` and `running` are separate for the reason they always are here: a
 * package that is present with its service stopped is a different problem with
 * a different fix from a package that was never installed, and one field cannot
 * say both.
 */
export interface AgentFacts {
  installed: boolean
  running: boolean
  release: string
  apiVersion: number
  /** The schema the installed build understands. */
  schema: number
  /** What is actually written on the disk; null on a router with no data yet. */
  dataSchema: number | null
  /** Capability names the installed feature packages claim. */
  provides: string[]
  /**
   * The feature descriptors themselves, one per installed package, because a
   * capability name alone cannot say which generation of the package claims
   * it: `pppoe` from bm-pppoe-pool 1.x speaks a contract this module no
   * longer drives, and the difference is the descriptor's own `apiVersion`.
   */
  features: AgentFeatureInfo[]
  /**
   * The verbs the agent publishes, or empty.
   *
   * `bm.agent info` gained `methods` at 2.6.0 and it is the honest gate for a
   * verb that arrived without moving `apiVersion` - which is most of them,
   * because the policy is that a new key or a new method bumps `contractRev`
   * and leaves `apiVersion` alone. `dashboard`, `devices` and `interfaces` are
   * exactly that case: the contract records them at apiVersion 3, and so is
   * every 2.5.0 agent, which has none of the three. A version number cannot
   * tell those two routers apart and this list can.
   *
   * Empty on every agent older than 2.6.0, which is the same answer as "does
   * not have it" for every caller that reads this.
   */
  methods: string[]
  guard: AgentGuard | null
  /**
   * This router's own clock, read off `bm.agent info`'s `started`/`uptime` at
   * the moment the opening round trip answered - `routerSec = started +
   * uptime`, `at = Date.now()` on this side. Optional so the dozens of
   * capability literals across the tests stay valid; absent reads as null, the
   * same as a stopped service whose `bmctl info --json` carries no `started`
   * at all. B2's model half seeds `runtime.routerClock` from it, so a lease
   * expiry the router reports against its own uptime lands on this module's
   * clock instead of drifting by however long the two have been apart.
   */
  clock?: { routerSec: number; at: number } | null
}

/**
 * The facts plus the judgement: whether this module will drive that agent, and
 * which of its calls exist.
 */
export interface AgentCapability extends AgentFacts {
  /** Ordinary management is allowed. An in-flight rollback may still finish its own poll/confirm. */
  usable: boolean
  /** Why the module is not using it, in a sentence. Null when it is. */
  problem: string | null
  canGuard: boolean
  canUpdate: boolean
  /**
   * Something worth saying even though the agent IS being driven - today only
   * an `apiVersion` newer than `AGENT_API.max`: everything this module
   * recognises is still applied, and this is the sentence a surface shows
   * about the rest. Optional so the many capability literals across the tests
   * that never set it stay valid; absent means there is nothing to say.
   */
  warning?: string
}

/**
 * What the surfaces show instead of deciding for themselves from `problem`.
 *
 * `connecting` and `checking` exist because "we have not looked yet" used to be
 * indistinguishable from "this router is unusable": both left `problem` set, so
 * every page replaced itself with an error panel during a perfectly normal
 * startup. `attention` is a router that works but is missing something optional.
 */
export type ReadinessState = 'connecting' | 'checking' | 'ready' | 'attention' | 'blocked'

/**
 * The only installer this module drives. OpenWRT 25.12 replaced opkg with apk,
 * and a router still on opkg is refused rather than half-supported: the two
 * disagree about package names, about what an index refresh does, and about
 * what an already-installed package means, so a shared code path was a guess
 * dressed up as support.
 */
export type PackageManager = 'apk'

/** One row of the requirements checklist. */
export interface ReadinessCheck {
  key: string
  title: string
  status: ReadinessStatus
  detail: string
  /** A failure here stops the module entirely; it becomes `problem`. */
  required: boolean
  /** The package group that fixes it, when there is one. */
  install: PackageGroupKey | null
}

export interface ReadinessChip {
  label: string
  status: ReadinessStatus
  /** Set on anything not `ok`, so the card's "pinned only" switch shows faults. */
  pinned: boolean
}

/** A `statusCards` card: one group of checks. */
export interface ReadinessCard {
  key: string
  title: string
  status: ReadinessStatus
  subtitle: string
  note: string
  checks: ReadinessChip[]
}

export interface MissingPackage {
  /** Exactly as it appears in the install allowlist. */
  name: string
  group: PackageGroupKey
  /** What it is needed for, in a sentence. */
  for: string
}

export interface OpenWrtCapabilities {
  t: number
  connected: boolean
  isOpenwrt: boolean
  release: string
  board: string
  hasUbus: boolean
  hasUci: boolean
  hasIp: boolean
  hasLogread: boolean
  hasNetifd: boolean
  hasPppd: boolean
  hasFw4: boolean
  hasPppoe: boolean
  hasMacvlan: boolean
  hasDnsmasq: boolean
  /**
   * This router's `ip` accepts a numeric routing table, which is the only
   * thing WAN binding ever asks of it. Deliberately not "`ip rule` answers":
   * BusyBox's applet lists rules perfectly well and then refuses the tables.
   */
  hasIpRule: boolean
  /**
   * Where `ip` resolves, and whether an unused iproute2 sits beside it -
   * always the empty/false shape now. The shell road that could read either
   * one is gone (R21); the router's own verdict answers `policyRouting` as a
   * kernel capability instead, which is what `hasIpRule` above carries.
   */
  ip: { path: string; real: string; fullPresent: boolean; fullWorks: boolean }
  /**
   * The three things a binary in PATH says nothing about. An installed dnsmasq
   * with a stopped service is the case that used to read as `hasDnsmasq: true`
   * and then show an empty device table with no reason given.
   */
  services: { dnsmasq: ServiceState; netifd: ServiceState; fw4: ServiceState }
  /** Rules that outrank this module's, most important first; capped. */
  foreignRules: ForeignRule[]
  /** How many there were in total, which may exceed what `foreignRules` holds. */
  foreignRuleCount: number
  /** Whether the competing-rule scan ran at all, as opposed to finding none. */
  foreignRulesRead: boolean
  /**
   * How that count was arrived at, because it changes what it can be trusted
   * about. `daemon` is bm-wanbind's own classification of every rule on the
   * router, read through `bm.agent readiness` - it holds the sections, the
   * bands and netifd's dump, so it knows whose each rule is. Empty when nobody
   * looked: no agent, or a router stuck on the bootstrap-only road. The
   * shell's own reading by shape (`shell`) went with `probe/conflict.ts` at
   * T83 - every router this module still manages answers `bm.agent readiness`
   * for itself.
   */
  foreignRulesSource: 'daemon' | ''
  /**
   * The preference below which that count was taken.
   *
   * Not the same number on the two halves. The shell counts below
   * `rulePrefBase` with the one-to-one and LAN-local bands cut out of it, so the
   * ceiling it reports is `rulePrefBase` itself; the daemon counts below its
   * one-to-one band base (`direct_pref_base`, 19000 by default), which is lower.
   * That is not the daemon's lowest band - the LAN-local escapes sit below it
   * and are left out by ownership rather than by the ceiling. A verdict has to
   * name the number that was used rather than assume the two agree.
   */
  foreignRulesBelow: number
  /** mwan3 on this router. It writes rules far below anything managed here. */
  mwan3: { config: boolean; running: boolean }
  /** What "below the managed window" meant when this verdict was reached. */
  rulePrefBase: number
  /**
   * The router-side agent. Always present, `installed: false` when there is
   * none - a surface asking "is there an agent" must not have to tell an absent
   * object from an object saying no.
   */
  agent: AgentCapability
  /** -1 when `id -u` said nothing. */
  uid: number
  isRoot: boolean
  pkgManager: PackageManager | null
  /** Free kilobytes on /overlay (or / when there is no overlay); -1 unknown. */
  overlayFreeKb: number
  tools: string[]
  /**
   * Whether the router actually answered. False when the probe threw or came
   * back empty - a verdict the caller must keep retrying rather than latch,
   * since an SSH hiccup looks exactly like "not an OpenWRT router" here.
   */
  probed: boolean
  problem: string | null
  state: ReadinessState
  stateLabel: string
  /** Probed, and nothing blocking. The collector runs exactly when this is true. */
  ready: boolean
  checks: ReadinessCheck[]
  cards: ReadinessCard[]
  missingPackages: MissingPackage[]
  /** Something is missing that this module knows how to install from here. */
  setupNeeded: boolean
  /**
   * Which automation is being held back by something installable, so each one
   * can offer the installer on its own tab rather than sending the user to
   * another page - or showing an installer for a package it does not use.
   *
   * A spec cannot ask "either of these two", and binding needs both `ip rule`
   * and dnsmasq, so the disjunction is decided here rather than duplicated into
   * two identical conditionals in the page.
   */
  missingFor: { pppoe: boolean; binding: boolean }
  /**
   * Whether an install could run at all: a working router, with apk, logged
   * in as root. `setupNeeded` is this plus "and something is missing", and
   * folding the two together left the install form unreachable on a router
   * where nothing is missing - which is exactly the router somebody wants to
   * reinstall a group on.
   */
  canInstall: boolean
}

/** One entry of `/usr/share/bm/features/`, as the agent relays it. */
export interface AgentFeatureInfo {
  name: string
  version: string
  apiVersion: number
  provides: string[]
}

/**
 * The contract generation of the package answering `capability`, 0 when no
 * installed package claims it. The highest wins on the theoretical router
 * with two packages claiming one capability - the newer contract is the one
 * the module would drive.
 */
export function featureApi(facts: AgentFacts, capability: string): number {
  let best = 0
  for (const entry of facts.features) {
    if (entry.provides.includes(capability) && entry.apiVersion > best) {
      best = entry.apiVersion
    }
  }
  return best
}

/**
 * The pool contract this module drives: pools of VLAN members, validated and
 * reconciled on the router. bm-pppoe-pool 1.x spoke a different shape -
 * numbered session runs, no firewall, no member edits - and this module no
 * longer carries the SSH code that drove it, so 1.x reads as "update needed"
 * rather than as a pool daemon.
 */
export const PPPOE_POOL_API = 2

/** The contract version that added `carrier_mode` (vlan | direct). */
export const PPPOE_DIRECT_API = 3

/**
 * The contract version whose `pool_set` takes `force`.
 *
 * ucode's `publish` refuses any named argument a method's template does not
 * declare, and answers UBUS_STATUS_INVALID_ARGUMENT - so sending `force` to an
 * older pool daemon does not degrade, it fails the whole call. This project
 * found that on a real router once already; the number exists so nothing has to
 * find it again.
 */
export const PPPOE_FORCE_API = 5

export function hasPoolDaemon(agent: AgentCapability): boolean {
  return (
    agent.usable &&
    agent.provides.includes('pppoe') &&
    featureApi(agent, 'pppoe') >= PPPOE_POOL_API
  )
}

/** No agent, said in the shape a reader expects rather than as a null. */
export function emptyAgentFacts(): AgentFacts {
  return {
    installed: false,
    running: false,
    release: '',
    apiVersion: 0,
    schema: 0,
    dataSchema: null,
    provides: [],
    features: [],
    methods: [],
    guard: null,
    clock: null
  }
}
