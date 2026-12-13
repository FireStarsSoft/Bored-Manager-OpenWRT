/**
 * The four questions asked before anything decides how to ask the rest.
 *
 * A router with a 2.6.0 agent can answer the whole readiness question itself,
 * over ubus, in one call (`bm.agent readiness`) - but nothing can know that
 * until it knows there is an agent, and asking the agent is itself a command on
 * a connection that may not even be up. So this is the smallest honest opening:
 * who the login is, what the firmware says it is, which package database is on
 * disk, and what `bm.agent info` answers. Four answers, one round trip.
 *
 * Since T83 this is also the ONLY command this module ever sends outside
 * `bm.agent`'s own ubus objects: `road.ts readRouter` takes this reading and
 * either has enough to call `bm.agent readiness` or hands what it has to
 * `bootstrapReadiness` in `readiness.ts`. There is no longer a longer command
 * behind it - the four sections here are the whole of what this module asks
 * without going through the agent.
 *
 * What this file does NOT do is judge. `judgeAgent` and the verdict live in
 * `readiness.ts`; this is the reading.
 */
import type { ModuleContext } from '@shared/modules'
import { splitSections } from '@shared/shell'
import { emptyAgentFacts, type AgentFacts } from './types'

/** The four sections, spelled once. */
export const REL_SECTION = `echo '===REL==='; cat /etc/openwrt_release 2>/dev/null`
export const PKG_SECTION = `echo '===PKG==='; if [ -f /usr/lib/opkg/status ]; then echo opkgdb; fi; if [ -f /lib/apk/db/installed ] || [ -f /usr/lib/apk/db/installed ]; then echo apkdb; fi; if [ -f /etc/apk/world ]; then echo apkworld; fi`
export const IDU_SECTION = `echo '===IDU==='; id -u 2>/dev/null`
export const AGENT_SECTION = `echo '===AGENT==='; ubus -S call bm.agent info 2>/dev/null || { [ -x /usr/sbin/bmctl ] && bmctl info --json 2>/dev/null; } || true`

/** `DISTRIB_ID='OpenWrt'` and its friends, quotes stripped. */
export function releaseValues(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/)
    if (!match) continue
    let value = match[2].trim()
    if (
      value.length >= 2 &&
      ((value.startsWith("'") && value.endsWith("'")) ||
        (value.startsWith('"') && value.endsWith('"')))
    ) {
      value = value.slice(1, -1)
    }
    out[match[1]] = value
  }
  return out
}

/**
 * The `===AGENT===` body: whatever `bm.agent info` answered.
 *
 * An empty body is a router with no agent, and so is anything that does not
 * parse - a half-written blob and an absent one lead to the same place, which
 * is a router this module cannot manage until the agent is there
 * (`bootstrapReadiness` in `readiness.ts` says so). `running` is decided by
 * which of the two commands produced the answer: `bmctl` sets `service`, ubus
 * does not, because ubus answering *is* the service running.
 */
export function agentFactsFrom(body: string): AgentFacts {
  const text = body.trim()
  if (!text) return emptyAgentFacts()

  let info: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(text)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return emptyAgentFacts()
    info = parsed as Record<string, unknown>
  } catch {
    return emptyAgentFacts()
  }

  const release = typeof info.release === 'string' ? info.release : ''
  if (!release) return emptyAgentFacts()

  const number = (value: unknown): number =>
    typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : 0

  const guard = info.guard
  const guardRecord =
    guard && typeof guard === 'object' && !Array.isArray(guard)
      ? (guard as Record<string, unknown>)
      : null

  const features = (Array.isArray(info.features) ? info.features : [])
    .map((entry): AgentFacts['features'][number] | null => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null
      const record = entry as Record<string, unknown>
      const name = typeof record.name === 'string' ? record.name : ''
      if (!name) return null
      return {
        name,
        version: typeof record.version === 'string' ? record.version : '',
        apiVersion: number(record.apiVersion),
        provides: Array.isArray(record.provides)
          ? record.provides.filter((value): value is string => typeof value === 'string')
          : []
      }
    })
    .filter((entry): entry is AgentFacts['features'][number] => entry !== null)

  // The router's own clock, on the terms `bm.agent info` states them: `time()`
  // at the moment of this call is `started + uptime`
  // (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/info.uc:522-523`).
  // Both have to be numbers - a stopped service's `bmctl info --json` carries
  // `started:null` - and `at` is stamped now, on this side, so the two clocks
  // can be compared later without either of them drifting while this call was
  // in flight.
  const clock =
    typeof info.started === 'number' &&
    Number.isFinite(info.started) &&
    typeof info.uptime === 'number' &&
    Number.isFinite(info.uptime)
      ? { routerSec: Math.trunc(info.started) + Math.trunc(info.uptime), at: Date.now() }
      : null

  return {
    installed: true,
    // `bmctl info --json` carries `service`; a ubus reply does not, and a ubus
    // reply is itself proof the daemon is up.
    running: typeof info.service === 'string' ? info.service === 'running' : true,
    release,
    apiVersion: number(info.apiVersion),
    schema: number(info.schema),
    dataSchema: typeof info.dataSchema === 'number' ? Math.trunc(info.dataSchema) : null,
    provides: Array.isArray(info.provides)
      ? info.provides.filter((name): name is string => typeof name === 'string')
      : [],
    features,
    methods: methodsFrom(body),
    guard:
      guardRecord && guardRecord.armed === true
        ? {
            armed: true,
            snapshot: typeof guardRecord.snapshot === 'string' ? guardRecord.snapshot : '',
            reason: typeof guardRecord.reason === 'string' ? guardRecord.reason : '',
            remaining: number(guardRecord.remaining)
          }
        : null,
    clock
  }
}

/** Long enough for a busy router, short enough that a dead one does not hold a readiness tick. */
const BOOTSTRAP_TIMEOUT_MS = 10_000

/**
 * What the opening round trip established.
 *
 * `probed` is the sentinel, not "something came back": a half-carried answer
 * parses exactly like a whole one, and the section that is missing is then read
 * as a fact about the router rather than about the connection - which is why
 * `===DONE===` exists at all: it is the only line that proves the rest of the
 * answer is whole rather than cut short.
 */
export interface BootstrapFacts {
  connected: boolean
  probed: boolean
  /** -1 when the login did not say. */
  uid: number
  release: string
  board: string
  isOpenwrt: boolean
  pkgDb: { opkg: boolean; apk: boolean }
  agent: AgentFacts
  /**
   * The method names the agent published, when it published them at all.
   *
   * `bm.agent info` gained `methods` at 2.6.0, and it is the honest gate for
   * "can this router answer the readiness question itself": a release string
   * says which build is installed, this says what that build actually serves.
   * Empty for an older agent, which is the same answer as "does not have it".
   */
  methods: readonly string[]
  /** Why nothing came back, when the executor said. */
  transportError: string
}

export function emptyBootstrap(): BootstrapFacts {
  return {
    connected: false,
    probed: false,
    uid: -1,
    release: '',
    board: '',
    isOpenwrt: false,
    pkgDb: { opkg: false, apk: false },
    agent: emptyAgentFacts(),
    methods: [],
    transportError: ''
  }
}

/** The command itself: the four sections above, and its terminator. */
export const BOOTSTRAP_COMMAND = [REL_SECTION, PKG_SECTION, IDU_SECTION, AGENT_SECTION, `echo '===DONE==='`].join('; ')

/** The method list off a `bm.agent info` body, or empty - `methods` arrived at 2.6.0. */
function methodsFrom(body: string): string[] {
  const text = body.trim()
  if (!text) return []
  try {
    const parsed: unknown = JSON.parse(text)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return []
    const methods = (parsed as Record<string, unknown>).methods
    return Array.isArray(methods) ? methods.filter((one): one is string => typeof one === 'string') : []
  } catch {
    return []
  }
}

/** One answer into facts. Exported for the tests that drive the parse without a router. */
export function readBootstrap(stdout: string): BootstrapFacts {
  const sections = splitSections(stdout)
  const release = releaseValues(sections.get('REL') ?? '')
  const pkg = new Set((sections.get('PKG') ?? '').split(/\r?\n/).map((line) => line.trim()).filter(Boolean))
  const uid = Number((sections.get('IDU') ?? '').trim())
  const agentBody = sections.get('AGENT') ?? ''
  return {
    connected: true,
    probed: sections.has('DONE'),
    uid: Number.isFinite(uid) ? uid : -1,
    release: release.DISTRIB_RELEASE ?? '',
    board: release.DISTRIB_TARGET ?? '',
    isOpenwrt: (release.DISTRIB_ID ?? '').toLowerCase() === 'openwrt',
    pkgDb: { opkg: pkg.has('opkgdb'), apk: pkg.has('apkdb') || pkg.has('apkworld') },
    agent: agentFactsFrom(agentBody),
    methods: methodsFrom(agentBody),
    transportError: ''
  }
}

/**
 * Ask the router the opening four questions.
 *
 * A failure here is not thrown: the caller reads `probed` and, finding it
 * false, hands what little it has to `bootstrapReadiness`, which is built to
 * say something honest about a router that has not answered a single question
 * yet - `connecting` while there is no connection at all, `checking` while
 * there is one and nothing has come back.
 */
export async function bootstrapRouter(ctx: ModuleContext): Promise<BootstrapFacts> {
  if (!ctx.connected) return emptyBootstrap()
  try {
    const result = await ctx.exec(BOOTSTRAP_COMMAND, { timeoutMs: BOOTSTRAP_TIMEOUT_MS })
    return readBootstrap(result.stdout)
  } catch (error) {
    return {
      ...emptyBootstrap(),
      connected: true,
      transportError: error instanceof Error ? error.message : String(error)
    }
  }
}
