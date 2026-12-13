/**
 * Calling the router-side agent, and refusing to when it is not there.
 *
 * Every call is one `ubus -S call <object> <method>` over the connection the
 * module already has. There is no second transport and no daemon of its own on
 * this side: since T83 this is the only way the module writes to a router at
 * all, carried over the same SSH session as everything else this module runs.
 *
 * Three objects, and which one is reachable is a property of the router rather
 * than of this module: `bm.agent` comes with the agent, and `bm.wanbind` and
 * `bm.pppoe` arrive only with their own packages. A call to one that is not
 * installed is refused here, by name, before anything reaches the router.
 *
 * Two rules run through all of it:
 *
 * - **Never assume the agent is there.** The verdict is read at call time from
 *   the capability latch, because an `apk del` on the router lands between one
 *   readiness cycle and the next, and a call built on a stale yes fails as a
 *   ubus error instead of a sentence.
 * - **A failure here is final for this call, not a fall back.** There is no
 *   second road any more: everything this module writes goes through the
 *   agent, so a call that did not work says so and lets the caller show it,
 *   rather than pretending a slower path will still pick it up.
 */
import type { ModuleContext } from '@shared/modules'
import { shQuote } from '@shared/shell'
import type { AgentCapability } from '../probe'
import { MIN_AGENT_RELEASE, releaseAtLeast } from './release'
import {
  AGENT_GUARD_API,
  AGENT_GUARD_METHODS,
  AGENT_PAGING,
  AGENT_PAGING_API,
  PPPOE_GUARD_API,
  PPPOE_GUARD_METHODS,
  PPPOE_PAGING,
  PPPOE_PAGING_API,
  WANBIND_GUARD_API,
  WANBIND_GUARD_METHODS,
  WANBIND_PAGING,
  WANBIND_PAGING_API
} from './contract'

/**
 * The three ubus objects this module knows how to talk to.
 *
 * `bm.agent` is always there when the agent is; the other two arrive with their
 * own packages and are therefore asked for by capability rather than assumed.
 * The names are constants here so that no caller composes one - a ubus object
 * name reaches a command line, and one built from anything a user typed would
 * be a way to invoke arbitrary router services through this module.
 */
export const AGENT_OBJECT = 'bm.agent'
export const WANBIND_OBJECT = 'bm.wanbind'
export const PPPOE_OBJECT = 'bm.pppoe'

/**
 * A capability name a feature package declares in `provides`.
 *
 * The agent reads `/usr/share/bm/features/` on every `info` call and reports
 * the flat list, so this is what the module branches on rather than a package
 * name: a capability can move between packages later without this side having
 * to learn the new arrangement.
 */
export type AgentFeature = 'binding' | 'pppoe' | 'direct'

/** ubus is local to the router; anything slower than this is a fault. */
const CALL_TIMEOUT_MS = 30_000

export interface AgentCallResult<T = Record<string, unknown>> {
  ok: boolean
  /** Parsed reply on success. */
  data: T | null
  /** Why not, in a sentence a surface can show. */
  error: string | null
  /** Exit status from ubus over SSH; `ubus -S` suppresses error text. */
  exitCode?: number
  /**
   * The call worked and something about it still needs saying.
   *
   * One thing says it today: a write that armed the router's own guard and
   * whose confirm did not land, which means the change is on the router now
   * and will be taken off it when the countdown runs out. That is not a
   * failure - the write happened - and it is not a success a surface should
   * report without the second half.
   */
  warning?: string
}

/** What the client needs, so it can be built from a test without a runtime. */
export interface AgentDeps {
  ctx: ModuleContext
  /** Read per call, never captured: an agent can be removed under this. */
  capability: () => AgentCapability
  /**
   * Only the already-started package job owns this phase. A rollback can
   * restore an agent below the management floor while leaving its guard armed.
   * Polling may only read its record; confirming is enabled after completion
   * and read-back. This never enables ordinary management on an old release.
   */
  completingUpdate?: 'poll' | 'confirm'
  /**
   * A snapshot id a job armed, or `'off'` for a write that deliberately runs
   * unguarded (the handover's `bind_many`) - `''` on the deps a single write
   * builds, meaning neither: there is no job, nothing has been armed, and the
   * daemon's own policy decides (`objectCall` below).
   *
   * Read per call for the same reason `capability` is: a job arms a guard,
   * runs several writes under it and confirms at the end, so the answer is
   * different at three points inside one object's lifetime.
   *
   * Never a snapshot this module did not arm. Joining somebody else's guard
   * would confirm their change with this one's success. `'off'` is not a
   * snapshot at all - `guardArgs` below sends it through unchanged, so the
   * router receives a literal `guard:"off"` rather than a joined id - and it
   * is built deliberately, by a caller that has decided this particular write
   * must never arm a countdown.
   */
  guard?: () => string
}

/**
 * Per object: which of its methods take a `guard`, which of them page, and the
 * two floors below which neither key may be sent.
 *
 * Every entry is generated from `packages/contract/*.json`. The app used to be
 * able to hold a second copy of §5.2's arming list, and a second copy is a
 * copy that drifts - in the direction that costs most, because ubus refuses
 * the WHOLE call for an argument a method's template does not declare
 * (`ucode-src/lib/ubus.c:1440-1502`), so a `guard` sent to the wrong method
 * does not weaken the write, it stops it.
 */
interface ObjectContract {
  api: (capability: AgentCapability) => number
  guardApi: number
  guardMethods: readonly string[]
  pagingApi: number
  paging: Readonly<Record<string, readonly string[]>>
}

/**
 * The contract generation of the package claiming `feature`, or 0.
 *
 * `probe/types.ts` has the same three lines under the name `featureApi`, and
 * this is not that function imported: `agent/` sits at the `shared/` level of
 * the layer map and `probe/` is above it, so a VALUE import would run the wrong
 * way (`openwrt/README.md:2241-2247`, and `check-size.mjs` refuses it). The
 * type import beside it is erased and is allowed. Three lines duplicated
 * against a rule about direction is the cheaper of the two.
 */
function claimedApi(capability: AgentCapability, feature: string): number {
  let best = 0
  for (const entry of capability.features) {
    if (entry.provides.includes(feature) && entry.apiVersion > best) best = entry.apiVersion
  }
  return best
}

const CONTRACT: Readonly<Record<string, ObjectContract>> = {
  [AGENT_OBJECT]: {
    api: (capability) => capability.apiVersion,
    guardApi: AGENT_GUARD_API,
    guardMethods: AGENT_GUARD_METHODS,
    pagingApi: AGENT_PAGING_API,
    paging: AGENT_PAGING
  },
  [WANBIND_OBJECT]: {
    // Either capability is evidence of the package, and the object's contract
    // generation is the newer of the two descriptors that claim one - the same
    // rule `wanbindApi` states for `binding` alone, widened here because
    // `direct` arrived in a later release of the same package.
    api: (capability) => Math.max(claimedApi(capability, 'binding'), claimedApi(capability, 'direct')),
    guardApi: WANBIND_GUARD_API,
    guardMethods: WANBIND_GUARD_METHODS,
    pagingApi: WANBIND_PAGING_API,
    paging: WANBIND_PAGING
  },
  [PPPOE_OBJECT]: {
    api: (capability) => claimedApi(capability, 'pppoe'),
    guardApi: PPPOE_GUARD_API,
    guardMethods: PPPOE_GUARD_METHODS,
    pagingApi: PPPOE_PAGING_API,
    paging: PPPOE_PAGING
  }
}

/**
 * The contract generation of the package answering `object` on this router, or
 * 0 when nothing does.
 *
 * Read off the feature descriptors rather than off a release string, because
 * the two move for different reasons: a package that added a ubus call without
 * changing the shape of an existing one is one this module can still drive.
 */
export function objectApi(capability: AgentCapability, object: string): number {
  return CONTRACT[object]?.api(capability) ?? 0
}

/**
 * Whether `method` on `object` takes `limit`/`offset` on THIS router, and
 * whether the walk may therefore ask for a window at all.
 *
 * Three states, not two, which is why this returns a record rather than a
 * boolean: a method that pages here (`windowed`), one that pages only in a
 * later release but has always taken the two keys (`waiting`, `rules` -
 * `declaredBefore`, so a window is still safe to ask for and the daemon caps
 * it at its own legacy limit), and one that would refuse the keys outright.
 */
export function pagingOf(
  capability: AgentCapability,
  object: string,
  method: string
): { pages: boolean; sendLimit: boolean; sendOffset: boolean } {
  const entry = CONTRACT[object]
  const before = entry?.paging[method]
  if (!entry || !before) return { pages: false, sendLimit: false, sendOffset: false }
  if (entry.api(capability) >= entry.pagingApi) {
    return { pages: true, sendLimit: true, sendOffset: true }
  }
  return {
    pages: false,
    sendLimit: before.includes('limit'),
    sendOffset: before.includes('offset')
  }
}

/**
 * The `guard` key for one call, or nothing.
 *
 * Nothing in three cases, and all three are ordinary: the caller is not inside
 * a job that armed one, the method takes no `guard` at all, or the installed
 * package is older than the release that declared the key. The last is the one
 * worth stating: `bm.agent` was below its own floor until packages 3.0.0
 * declared apiVersion 4, so on a 2.x router this still answers `{}` for every
 * `bm.agent` method and the module sends no `guard` at all - which is exactly
 * what the design asks for, because a 2.x agent refuses the whole call over an
 * undeclared key.
 */
export function guardArgs(
  capability: AgentCapability,
  object: string,
  method: string,
  snapshot: string
): Record<string, unknown> {
  if (!snapshot) return {}
  const entry = CONTRACT[object]
  if (!entry || !entry.guardMethods.includes(method)) return {}
  return entry.api(capability) >= entry.guardApi ? { guard: snapshot } : {}
}

/**
 * The `guard` key `update_apply` and `update_rollback` take, in the spelling
 * this router understands.
 *
 * Not `guardArgs` above, because those two are the one pair that cannot JOIN a
 * snapshot somebody else armed - they arm one of their own, named after the
 * release they install, and the router refuses an id by name
 * (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/update.uc`). So the
 * only question here is which spelling of "arm" the router reads: the word,
 * from agent apiVersion 4, and the bool it was before that. Both mean arm;
 * sending the word to a 2.x agent would be refused for the type, and sending
 * the bool forever would leave the module the last caller of a shape the
 * cut-over retired.
 */
export function updateGuardKey(capability: AgentCapability): string | boolean {
  return capability.apiVersion >= AGENT_GUARD_API ? 'arm' : true
}

/** The guard record a guarded reply hangs off itself; absent on every other. */
interface GuardedReply {
  guard?: { armed?: unknown; joined?: unknown }
}

/**
 * Whether this reply left a countdown running on the router that nobody has
 * promised to confirm.
 *
 * True only for a guard the DAEMON armed on its own - the `auto` policy's row.
 * A `joined` one is this module's own, armed by the job around the call and
 * confirmed by that job's last item; confirming it here would keep a change
 * whose later items have not run yet.
 */
function armedUnjoined(data: unknown): boolean {
  const guard = (data as GuardedReply | null)?.guard
  if (!guard || typeof guard !== 'object') return false
  return guard.armed === true && guard.joined !== true
}

function refusal(message: string): AgentCallResult {
  return { ok: false, data: null, error: message }
}

/**
 * Whether the router has the package that answers `feature`.
 *
 * Separate from `usable` because they fail differently and for different
 * reasons: no agent at all is one sentence about this router, and an agent with
 * no `bm-wanbind` beside it is another about one package. Collapsing them would
 * send somebody to reinstall the agent they already have.
 */
export function hasFeature(capability: AgentCapability, feature: AgentFeature): boolean {
  return capability.usable && capability.provides.includes(feature)
}

/** The one sentence for a router whose agent is there but the package is not. */
export function missingFeature(feature: AgentFeature): string {
  if (feature === 'binding') {
    return 'This router has the Bored Manager agent but not bm-wanbind, so binding cannot run here. Install it from Module settings, Router packages.'
  }
  if (feature === 'direct') {
    // Worded about the *version* rather than about the package, because the
    // router this fires on almost always has bm-wanbind: it has the one that
    // owns instances and not the one that owns one-to-one bindings. Telling
    // somebody to install a package they can see installed is how a sentence
    // stops being read.
    return 'This router has bm-wanbind, but not a version new enough to own one-to-one bindings, so they cannot be written here. Update it from Module settings, Router packages.'
  }
  return 'This router has the Bored Manager agent but not bm-pppoe-pool, so PPPoE Dialer pools cannot be created here. Install it from Module settings, Router packages.'
}

/**
 * A refusal in the transport's own shape, for a call that never left because
 * the router does not have the feature it needs.
 *
 * Published so that `wanbind.ts` can gate a *method* the way `objectCall` gates
 * an *object*: `bm.wanbind` exists as soon as the package does, and the four
 * one-to-one methods arrived a release later than the rest of it. A router with
 * the older package answers them with a shell error about an unknown method,
 * and one sentence about the version is worth more than that.
 */
export function featureRefusal<T = Record<string, unknown>>(
  feature: AgentFeature
): AgentCallResult<T> {
  return refusal(missingFeature(feature)) as AgentCallResult<T>
}

/**
 * One ubus call, to one of the three objects above.
 *
 * Arguments go as one JSON document rather than as a command line, quoted
 * exactly once here. Nothing a user typed is ever spliced into the string: the
 * object and the method name come from this module and the payload is
 * serialized, so there is no path from a form field to a shell token.
 */
/**
 * The command one ubus call becomes, and the only place that shape is written.
 *
 * Exported because a caller sending a list has to know how big the call will be
 * *before* it makes it: the whole payload travels as one shell argument, and an
 * SSH server refuses an exec request whose command is longer than a few
 * kilobytes - before any shell runs, so there is no output to read and nothing
 * on the router to look at afterwards. Measuring anything less than this - the
 * unquoted JSON, or its length in characters rather than in bytes - under-counts:
 * a name typed in Thai costs three bytes a character, and an apostrophe costs
 * four once it is quoted.
 */
export function ubusCommand(object: string, method: string, args: unknown): string {
  return `ubus -S call ${object} ${method} ${shQuote(JSON.stringify(args))}`
}

/** That command's length on the wire, in bytes rather than in characters. */
export function ubusCommandBytes(object: string, method: string, args: unknown): number {
  return new TextEncoder().encode(ubusCommand(object, method, args)).length
}

export async function objectCall<T = Record<string, unknown>>(
  deps: AgentDeps,
  object: string,
  method: string,
  args: Record<string, unknown> = {},
  timeoutMs = CALL_TIMEOUT_MS
): Promise<AgentCallResult<T>> {
  const capability = deps.capability()

  const completingLegacyUpdate = object === AGENT_OBJECT &&
    ((deps.completingUpdate === 'poll' && method === 'update_status') ||
      (deps.completingUpdate === 'confirm' && method === 'guard_confirm')) &&
    capability.installed && capability.running && capability.apiVersion >= 3 &&
    releaseAtLeast(capability.release, '2.4.1') &&
    !releaseAtLeast(capability.release, MIN_AGENT_RELEASE) &&
    capability.schema > 0 && capability.dataSchema !== null &&
    capability.dataSchema <= capability.schema

  if (!capability.usable && !completingLegacyUpdate) {
    return refusal(
      capability.problem ??
        'There is no Bored Manager agent on this router. Install the router packages from Router packages, in Module settings.'
    ) as AgentCallResult<T>
  }

  // The object, not the method. `bm.wanbind` is there as soon as the package
  // is, and the package has claimed `binding` since 2.0.0 and `direct` since
  // 2.3.0 - so either capability is evidence the object exists. Which methods
  // it answers is a finer question, and `wanbind.ts` asks it per call.
  if (
    object === WANBIND_OBJECT &&
    !hasFeature(capability, 'binding') &&
    !hasFeature(capability, 'direct')
  ) {
    return refusal(missingFeature('binding')) as AgentCallResult<T>
  }

  if (object === PPPOE_OBJECT && !hasFeature(capability, 'pppoe')) {
    return refusal(missingFeature('pppoe')) as AgentCallResult<T>
  }

  if (!deps.ctx.connected) {
    return refusal('Not connected to the router.') as AgentCallResult<T>
  }

  // The guard key is added here and nowhere else, so that a write inside a job
  // cannot be made to forget it by the one caller that builds its own args.
  // Absent unless all three are true: a job has armed a snapshot, this method
  // takes a `guard`, and the installed package declares the key.
  const sent = { ...args, ...guardArgs(capability, object, method, deps.guard?.() ?? '') }
  const command = ubusCommand(object, method, sent)

  try {
    const result = await deps.ctx.exec(command, { timeoutMs })

    if (result.code !== 0) {
      // Simplified ubus output can contain no diagnostic at all. Preserve
      // the status so an update can recognise a timeout after daemon replacement.
      const reason = (result.stderr || result.stdout || '').replace(/\s+/g, ' ').trim()
      return {
        ...refusal(`The agent refused ${method}: ${reason ? reason.slice(0, 300) : `ubus exited with status ${result.code}`}`),
        exitCode: result.code
      } as AgentCallResult<T>
    }

    const text = (result.stdout || '').trim()
    // A ubus method with nothing to say answers with no body at all, which is a
    // success rather than a parse failure.
    if (!text) return { ok: true, data: null, error: null }

    let data: T
    try {
      data = JSON.parse(text) as T
    } catch {
      return refusal(
        `The agent answered ${method} with something that is not JSON.`
      ) as AgentCallResult<T>
    }

    if (!armedUnjoined(data)) return { ok: true, data, error: null }

    // The daemon armed a countdown of its own around this write, because the
    // router's guard policy is `auto` and nothing named a snapshot. Nobody
    // else is going to confirm it: a job confirms the guard IT armed, and this
    // call is not inside one. Left alone, the router would put back the
    // configuration it had - network, firewall, dhcp and this module's own -
    // about two minutes after a change the user watched succeed.
    //
    // No liveness probe before it, unlike `confirmGuard`: this IS one. The
    // confirm travels over the same connection the write just used, so a
    // confirm that comes back is the proof a separate `true` would have been
    // asked for, and a confirm that does not is the case where the router
    // undoing the change is the right outcome.
    const kept = await agentCall(deps, 'guard_confirm')
    if (kept.ok) return { ok: true, data, error: null }

    const warning =
      `${method} was applied under the router's own guard and the confirm did not land ` +
      `(${kept.error ?? 'the agent did not answer'}), so this router will put back the ` +
      'configuration it had before it, within the guard\'s timeout.'
    deps.ctx.log(`openwrt: ${warning}`)
    return { ok: true, data, error: null, warning }
  } catch (error) {
    const reason = (error instanceof Error ? error.message : String(error))
      .replace(/\s+/g, ' ')
      .trim()
    return refusal(`Could not reach the agent: ${reason.slice(0, 200)}`) as AgentCallResult<T>
  }
}

/**
 * The same call, to `bm.agent`.
 *
 * Kept as its own name because it is by far the most common one and reads
 * better at every call site than repeating the object; everything about the
 * agent itself - snapshots, the guard, updates - goes through here.
 */
export async function agentCall<T = Record<string, unknown>>(
  deps: AgentDeps,
  method: string,
  args: Record<string, unknown> = {},
  timeoutMs = CALL_TIMEOUT_MS
): Promise<AgentCallResult<T>> {
  return objectCall<T>(deps, AGENT_OBJECT, method, args, timeoutMs)
}

/**
 * The agent's own answers carry `{ ok: false, reason }` inside a successful
 * ubus call - the call worked, the thing it asked for did not. Folding that
 * into the transport result here means one shape reaches every caller instead
 * of two levels of "did it work".
 */
export function unwrap<T>(result: AgentCallResult<T>): AgentCallResult<T> {
  if (!result.ok || !result.data) return result

  // Read defensively rather than through a type constraint. Every reply this
  // module reads carries `ok` and `reason` when it refuses and neither when it
  // succeeds, so a constraint that demanded them would force every caller to
  // widen its own return type to include fields it never sees.
  const body = result.data as { ok?: unknown; reason?: unknown }
  if (body.ok !== false) return result

  return {
    ok: false,
    data: result.data,
    error:
      typeof body.reason === 'string' ? body.reason : 'The agent refused, without saying why.'
  }
}
