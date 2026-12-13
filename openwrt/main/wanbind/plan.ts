/**
 * The two check gates: turn form fields into a spec the daemon understands, let
 * the router say whether it would take it, and freeze the exact spec behind a
 * one-use token.
 *
 * Validation of record lives on the router - `instance_check` and `bind_check`
 * in bm-wanbind - so the findings these gates show are the same sentences
 * `bmwan check` shows at a router shell, worded once. **The daemon's findings
 * are the router's own reading of itself: they are shown and never argued
 * with.** A check that disagreed with the apply would be worse than no check at
 * all, because the operator would have read a report about a router that then
 * did something else.
 *
 * What stays on this side is only what needs no router to decide: a name that
 * is not one line of text, a range whose endpoints do not parse or run
 * backwards, a target another binding already follows. Everything about the
 * router's interfaces, zones, priorities, lease ceilings and tables is asked
 * for rather than worked out here - this module used to decide which side of
 * the router an interface was on from its device name, which was true of a
 * stock build and of nothing else.
 *
 * Ids are generated here because a create has to name its section before the
 * check can ask about it, and the same id has to reach the apply: the token is
 * what carries it, so what is created is what was read about.
 */
import { hasBlockingFinding, type ModuleCheckFinding, type ModuleCheckReport } from '@shared/check'
import { wanbindInstanceCheck, type WanbindInstanceSpec } from '../agent'
import { isSafeUciValue } from '../uci'
import { ipv4ToInt, isRecord, textField } from '../util'
import { findingsOf, makeId, notReady } from './plan-findings'
import { agentDeps } from './runtime'
import type { BindingRuntime } from './types'



const INSTANCE_PREFIX = 'bmi_'

/** A pool of one WAN each is 4096 rules; past that is a typo, not a plan. */
const CLIENTS_PER_WAN_MAX = 4096

/** Enough to read; more is a wall of text nobody finishes. */
const SHOWN_DETAILS = 8

/**
 * What a passed instance check freezes.
 *
 * The daemon takes an instance's id *beside* its spec rather than inside it -
 * `instance_set(id, spec)` - so a token carrying only the spec would leave the
 * apply to invent a second id, and it would create a different instance from
 * the one the report described. The session is typed for the spec, and this is
 * that spec plus the two things the daemon keeps outside it, so it is still
 * what the session accepts; `takeInstancePlan` is the one place that reads the
 * extra fields back.
 */
export interface InstancePlan extends WanbindInstanceSpec {
  id: string
  /** False would be an edit, which does not go through a token at all yet. */
  creating: boolean
}

/**
 * Spend an instance token, and get back what the check resolved.
 *
 * The narrowing is here rather than at each call site because it is the only
 * place in this folder that knows the session holds a plan rather than a bare
 * spec, and one cast somebody can read beats three nobody notices.
 */
export function takeInstancePlan(
  runtime: BindingRuntime,
  token: string,
  values: unknown
): InstancePlan | null {
  const taken = runtime.instanceSession.take(token, values)
  return taken ? (taken.payload as InstancePlan) : null
}


/** A checkbox sends a boolean; an invoke made by hand may send its text. */
function boolField(values: Record<string, unknown>, key: string, fallback: boolean): boolean {
  const value = values[key]
  if (typeof value === 'boolean') return value
  if (value === 'true' || value === 'on' || value === '1') return true
  if (value === 'false' || value === 'off' || value === '0') return false
  return fallback
}

function has(values: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(values, key)
}


/**
 * The scope half of the create form: whole LAN, or a window inside it.
 *
 * Only the two things the router cannot be asked about are decided here - that
 * the endpoints are IPv4 at all, and that they are the right way round. Whether
 * they sit inside the LAN's subnet is the daemon's to answer, because only it
 * knows what that subnet is this second, and a second opinion computed from a
 * sample one tick old is how a form comes to refuse an address that is fine.
 */
function scopeKeys(
  values: Record<string, unknown>,
  spec: WanbindInstanceSpec,
  findings: ModuleCheckFinding[]
): void {
  const source = textField(values, 'source')
  if (source && source !== 'lan' && source !== 'range') {
    findings.push({
      level: 'error',
      label: 'Choose either every DHCP client on the LAN or an address range on it'
    })
    return
  }
  if (source !== 'range') return

  const from = textField(values, 'from')
  const to = textField(values, 'to')
  const low = ipv4ToInt(from)
  const high = ipv4ToInt(to)
  if (low == null || high == null) {
    findings.push({
      level: 'error',
      // The one refusal here that does not quote the value back, because at
      // this branch it is still unparsed text of unknown shape.
      label: 'The range start and end must both be IPv4 addresses',
      detail: 'Write them in dotted form, for example 192.168.1.50 and 192.168.1.99.'
    })
    return
  }
  if (low > high) {
    findings.push({ level: 'error', label: `The range runs backwards: ${from} is above ${to}` })
    return
  }
  spec.range_from = from
  spec.range_to = to
}

/**
 * How many clients share one WAN. Absent leaves the daemon's own default alone,
 * which is what an unticked form key has to mean while the create form has no
 * field for this at all.
 */
function capacityKey(
  values: Record<string, unknown>,
  spec: WanbindInstanceSpec,
  findings: ModuleCheckFinding[]
): void {
  if (!has(values, 'clientsPerWan')) return
  const text = textField(values, 'clientsPerWan')
  if (!text) return
  const value = Number(text)
  if (!Number.isInteger(value) || value < 0 || value > CLIENTS_PER_WAN_MAX) {
    findings.push({
      level: 'error',
      label: `Clients per WAN must be a whole number 0-${CLIENTS_PER_WAN_MAX}`,
      detail: '1 gives every client a WAN of its own; a larger number shares one; 0 is no limit.'
    })
    return
  }
  spec.clients_per_wan = value
}

/**
 * What applying this would move, and what it would fence and hand out.
 *
 * These are reply fields rather than findings, which is the daemon saying they
 * are the caller's to render: `moves` in particular is a list rather than a
 * flag precisely so that a page can say what would be disturbed instead of only
 * that something would be.
 */
function planFindings(
  data: {
    moves?: Array<{ field: string; from: string; to: string }>
    pool?: string[]
    scope?: { lanCidr: string; cidrs: string[] } | null
  },
  findings: ModuleCheckFinding[]
): void {
  const moves = data.moves ?? []
  if (moves.length) {
    findings.push({
      level: 'warning',
      label: `${moves.length} setting(s) this instance is stamped with would move`,
      detail: `${moves
        .slice(0, SHOWN_DETAILS)
        .map((move) => `${move.field}: ${move.from} -> ${move.to}`)
        .join(
          '; '
        )}. Every rule standing on the router for this instance was written at the old numbers, so they are flushed and written again.`
    })
  }

  const pool = data.pool ?? []
  if (pool.length) {
    findings.push({
      level: 'pass',
      label: `${pool.length} WAN(s) go into this instance's pool`,
      detail: pool.slice(0, SHOWN_DETAILS).join(', ')
    })
  }

  const scope = data.scope
  if (scope) {
    findings.push({
      level: 'pass',
      label: scope.cidrs.length
        ? `${scope.cidrs.length} address block(s) on ${scope.lanCidr} are fenced by this instance`
        : `The whole of ${scope.lanCidr} is fenced by this instance`,
      detail:
        'Devices inside the fence with no WAN of their own are held off the internet rather than leaking onto the router\'s own connection; devices outside it are left completely alone.'
    })
  }
}

/** Ask the router, fold its findings in, and freeze the plan when it passes. */
async function checkInstanceWithDaemon(
  runtime: BindingRuntime,
  id: string,
  spec: WanbindInstanceSpec,
  values: Record<string, unknown>,
  local: ModuleCheckFinding[]
): Promise<ModuleCheckReport> {
  const reply = await wanbindInstanceCheck(agentDeps(runtime), id, spec)

  // `ok: false` with data is the daemon refusing and saying why; only a reply
  // with nothing in it at all is the call itself having failed.
  if (!reply.ok && !reply.data) {
    return {
      ok: false,
      findings: [
        ...local,
        {
          level: 'error',
          label: 'The router could not check this instance',
          detail: reply.error ?? 'It did not answer.'
        }
      ]
    }
  }

  const data = reply.data
  const findings = [...local, ...findingsOf(data ?? {})]
  if (data) planFindings(data, findings)
  if (data?.reason) findings.push({ level: 'info', label: data.reason })

  const ok = data?.ok === true && !hasBlockingFinding(findings)
  if (!ok) return { ok: false, findings }

  const plan: InstancePlan = { ...spec, id, creating: true }
  return { ok: true, token: runtime.instanceSession.issue(values, plan), findings }
}

/** The create gate for a WAN Binding instance. */
export async function checkInstance(
  runtime: BindingRuntime,
  raw: unknown
): Promise<ModuleCheckReport> {
  const refusal = notReady(runtime, 'instance')
  if (refusal) return refusal

  const values = isRecord(raw) ? raw : {}
  const findings: ModuleCheckFinding[] = []
  // The router's own list, which is the only list there is: this module keeps
  // no record of an instance any more, so a name clash or a taken id can only
  // be told from what the daemon last answered with.
  const configured = runtime.cache.info?.configured ?? []

  const name = textField(values, 'name')
  if (!name || name.length > 80 || !isSafeUciValue(name)) {
    findings.push({
      level: 'error',
      // The value is deliberately not echoed back: this name reaches job
      // labels, event rows and `ctx.log` on this side before it is ever a UCI
      // value on the router, and a newline inside it forges a whole log line
      // here whatever the daemon would have made of it.
      label: 'Instance name must contain 1-80 characters on one line'
    })
  } else if (configured.some((entry) => entry.name.toLowerCase() === name.toLowerCase())) {
    findings.push({ level: 'error', label: `An instance named "${name}" already exists` })
  }

  const lan = textField(values, 'lan')
  const carrier = textField(values, 'carrier')
  if (!lan || !carrier) {
    findings.push({
      level: 'error',
      label: 'Choose exactly one LAN interface and one WAN carrier'
    })
  } else if (lan === carrier) {
    findings.push({
      level: 'error',
      label: 'The LAN logical interface and WAN carrier must be different'
    })
  }

  const spec: WanbindInstanceSpec = {
    name,
    lan,
    carrier,
    sticky: boolField(values, 'sticky', true),
    remap: boolField(values, 'remap', true),
    // A create says so outright. Every other verb here omits what it is not
    // changing, but there is no section yet whose value could be kept.
    enabled: true
  }
  if (values.raiseDhcpLimits === true) spec.raise_dhcp_limits = true
  scopeKeys(values, spec, findings)
  capacityKey(values, spec, findings)

  if (hasBlockingFinding(findings)) return { ok: false, findings }

  const id = makeId(INSTANCE_PREFIX, new Set(configured.map((entry) => entry.id)))
  return checkInstanceWithDaemon(runtime, id, spec, values, findings)
}
