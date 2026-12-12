/**
 * A healthy router's answer to the opening round trip, as one string.
 *
 * Every test that reaches a method which writes to the router needs one now:
 * the module routes each `ctx.handle` through the requirements gate in
 * `openwrt/main/requirements.ts`, and a router nobody has probed is refused
 * with "The router has not been checked yet" rather than let through. That is
 * the point of the gate - but it means a harness whose `exec` answers nothing
 * is no longer a stand-in for a working router, it is a stand-in for one the
 * module has never seen.
 *
 * Since T83 the opening round trip (`probe/bootstrap.ts`) is the only shell
 * command this module ever sends outside `bm.agent`'s own ubus objects, so
 * this file shrank with it: the long shell probe's tool list, service state
 * and competing-rule sections are gone, and what is left is the four sections
 * `BOOTSTRAP_COMMAND` actually carries. A router whose agent publishes
 * `readiness` answers the rest of the checklist itself, over ubus - a test
 * that wants a fully-ready router seeds `fakeAgent()`'s default `readiness`
 * handler (`tests/helpers/agent.ts` `healthyReadiness`) alongside this.
 */
import { methodNames } from './contract'

export interface RouterBootstrapOptions {
  /** `id -u`. Anything but 0 is a login that cannot install packages. */
  uid?: string
  /**
   * What `bm.agent info` answers. Omitted means a router with no agent, which
   * is what every router looks like before the packages are installed - and
   * `null` says so explicitly for a test that is about exactly that.
   */
  agent?: Record<string, unknown> | null
}

/**
 * A healthy, current agent, as the opening round trip would read it back.
 *
 * `release` sits at the R17 floor rather than at whatever this module ships
 * beside, deliberately: 2.6.0 is the oldest router packages release this
 * module manages at all, so a fixture pinned there is the fixture that proves
 * the floor rather than a router comfortably above it. `methods` is what
 * every agent at or past that floor publishes, and it is what tells
 * `probe/road.ts readRouter` this router can answer `bm.agent readiness`
 * itself - the long shell probe this module used to fall back to is gone, so
 * a fixture without it is no longer a router this module can manage at all.
 */
export const AGENT_INFO: Record<string, unknown> = {
  name: 'bm-agent',
  release: '2.6.0',
  apiVersion: 3,
  schema: 2,
  dataSchema: 2,
  provides: [],
  features: [],
  guard: { armed: false },
  methods: methodNames('bm.agent'),
  // `agentFactsFrom` seeds `AgentFacts.clock` from these when both are
  // numbers - the router's own `time()` at this call, on its own clock.
  started: 1_700_000_000,
  uptime: 600
}

/** The same agent with the 2.x pool daemon beside it, features and all. */
export const POOL_AGENT_INFO: Record<string, unknown> = {
  ...AGENT_INFO,
  provides: ['pppoe'],
  features: [
    // The numbers `packages/bm-pppoe-pool/files/usr/share/bm/features/bm-pppoe-pool.json` carries today.
    { name: 'bm-pppoe-pool', version: '2.7.0', apiVersion: 6, provides: ['pppoe'] }
  ]
}

/**
 * The same agent with the binding daemon beside it, which binds over netlink.
 *
 * `apiVersion: 4` is what `packages/bm-wanbind/files/usr/share/bm/features/bm-wanbind.json`
 * carries today, and it is what `hasBindingDaemon` measures against
 * `WANBIND_API`, so a fixture left below it is a router this module refuses
 * to drive - every binding surface reads "update the router packages" and no
 * test about a table gets as far as a table.
 */
export const BINDING_AGENT_INFO: Record<string, unknown> = {
  ...AGENT_INFO,
  provides: ['binding', 'direct'],
  features: [
    { name: 'bm-wanbind', version: '2.7.0', apiVersion: 4, provides: ['binding', 'direct'] }
  ]
}

/**
 * A router on packages older than R17's floor: the agent is there and
 * running, and this module refuses it anyway, because the floor is a release
 * number rather than a contract version. It carries no `methods` for the same
 * reason a real router that old does not - `methods` arrived at 2.6.0 - so
 * even the read side of `judgeAgent` would have refused this agent the
 * opening round trip before that field existed to check.
 *
 * Kept because "a router packages release this module will not manage" is a
 * router somebody will really have, and it is the one that gets the R17
 * sentence - "Install a newer release from Router packages, in Module
 * settings" - rather than a router with no agent at all.
 */
export const OLD_BINDING_AGENT_INFO: Record<string, unknown> = {
  name: 'bm-agent',
  release: '2.3.0',
  apiVersion: 3,
  schema: 2,
  dataSchema: 2,
  provides: ['binding', 'direct'],
  features: [
    { name: 'bm-wanbind', version: '2.3.0', apiVersion: 1, provides: ['binding', 'direct'] }
  ],
  guard: { armed: false }
}

/**
 * `AGENT_INFO` and `BINDING_AGENT_INFO`, named for the tests that were
 * written when only a 2.6.0+ agent published its method list at all - every
 * fixture in this file does now, so these are the same object as the ones
 * above rather than a second copy that could drift from them.
 */
export const DASHBOARD_AGENT_INFO: Record<string, unknown> = AGENT_INFO
export const DASHBOARD_BINDING_AGENT_INFO: Record<string, unknown> = BINDING_AGENT_INFO

export function routerBootstrapOutput(options: RouterBootstrapOptions = {}): string {
  return [
    '===REL===',
    "DISTRIB_ID='OpenWrt'",
    "DISTRIB_RELEASE='25.12.0'",
    '===PKG===',
    'apkdb',
    '===IDU===',
    options.uid ?? '0',
    '===AGENT===',
    ...(options.agent ? [JSON.stringify(options.agent)] : []),
    // The sentinel that tells a router which answered from one which never did.
    // Without it every capability reads unknown and every gate refuses.
    '===DONE==='
  ].join('\n')
}

/** True for the opening round trip, whatever else a test answers. */
export function isBootstrapCommand(command: string): boolean {
  return command.includes("echo '===REL==='")
}
