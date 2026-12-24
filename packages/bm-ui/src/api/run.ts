/**
 * How a page makes a call: `ask()` for a read, `run()` for a change. Neither
 * ever rejects - every failure comes back as a finished sentence the page
 * shows next to the control that failed, so no page needs a `catch` of its own
 * and none can forget one. Ported from the retired `bm/rpc.js` (`ask`, `run`,
 * `version`, `supports`) with its semantics kept; what changed is that the
 * answer is returned to the page to draw rather than raised as a LuCI
 * notification.
 *
 * `run()` also carries the commit-confirm guard (design §6b, §5.2, F08, F20):
 * on a method of the arming list it sends `guard: 'arm'` when the object's
 * `apiVersion` carries the key and the router reports a guard policy, and after
 * a write that armed it confirms through the caller's `confirm` - which reads
 * `info` first, so a change that cut the connection is never confirmed from a
 * page that can no longer reach the router.
 */
import { GUARD, SINCE } from './client.gen'
import { describeError, refusal, type Refusal } from './describe'

export type Asked<T> = { ok: true; data: T } | { ok: false; error: string; cause: unknown }

/** Makes a call and never rejects. Port of `bm/rpc.js` `ask()`. */
export async function ask<A, R>(fn: (args: A) => Promise<R>, args: A): Promise<Asked<R>> {
  try {
    const data = await fn(args)
    return { ok: true, data: (data ?? {}) as R }
  } catch (cause) {
    return { ok: false, error: describeError(cause), cause }
  }
}

/** What an `info` reply says about the object that sent it. */
export type InfoLike = {
  apiVersion?: unknown
  methods?: unknown
  guardPolicy?: unknown
}

/** The object's own `apiVersion`, or null when the reply carries nothing sane. */
export function version(info: InfoLike | null | undefined): number | null {
  const v = info?.apiVersion
  return typeof v === 'number' && Number.isInteger(v) ? v : null
}

/**
 * Whether this router serves `object method`, from an `info` reply already in
 * hand. `methods[]` wins whenever the reply carries one: a new METHOD moves
 * `contractRev`, not `apiVersion`, so a version number alone cannot tell two
 * releases that share one `apiVersion` apart (`bm.agent` 2.5.0 and 2.6.0 both
 * answer 3). Without `methods[]` the floor is the contract's `since` - and a
 * method this client does not carry at all (not `ui:true`) is `false`.
 */
export function supports(info: InfoLike | null | undefined, object: string, method: string): boolean {
  if (!info || typeof info !== 'object') return false
  if (Array.isArray(info.methods)) return info.methods.includes(method)
  const since = (SINCE as Readonly<Record<string, Readonly<Record<string, number>>>>)[object]?.[method]
  if (since == null) return false
  const v = version(info)
  return v !== null && v >= since
}

/**
 * `{guard: 'arm'}` when `object method` is on the arming list, the router
 * reports a guard policy at all, and the object's `apiVersion` carries the
 * key; `{}` otherwise. Sending the key to a daemon that does not declare it
 * would have ubus refuse the whole call.
 */
export function guardArgs(object: string, method: string, info: InfoLike | null | undefined): { guard?: 'arm' } {
  const since = (GUARD as Readonly<Record<string, Readonly<Record<string, number | null>>>>)[object]?.[method]
  if (since == null) return {}
  if (typeof info?.guardPolicy !== 'string') return {}
  const v = version(info)
  return v !== null && v >= since ? { guard: 'arm' } : {}
}

export type RunOptions = {
  /** Arm the commit-confirm guard for this write when the router can. */
  guard?: {
    object: string
    method: string
    info: InfoLike | null | undefined
    /** Reads `info`, then confirms - called only when the reply says it armed. */
    confirm: () => Promise<void>
  }
}

export type Ran<T> =
  /** The router did it. `unconfirmed` is set when it armed the guard and the
   * confirm failed: the change stands until the guard's deadline undoes it. */
  | { status: 'done'; data: T; unconfirmed?: string }
  /** The router answered, and would not: its reason and findings. */
  | { status: 'refused'; data: T; refusal: Refusal }
  /** The call never got an answer, or got an error instead of one. */
  | { status: 'failed'; error: string; cause: unknown }

type WriteReply = { ok?: unknown; reason?: unknown; findings?: unknown; guard?: { armed?: unknown } | null }

/**
 * Makes a call that changes something. A call that never arrived is `failed`;
 * a call the daemon answered `{ok: false, reason}` is `refused` - the router
 * is fine and has said why it would not. Port of `bm/rpc.js` `run()`.
 */
export async function run<A extends object, R extends WriteReply>(
  fn: (args: A) => Promise<R>,
  args: A,
  options: RunOptions = {}
): Promise<Ran<R>> {
  const guard = options.guard
  const sent = guard ? ({ ...args, ...guardArgs(guard.object, guard.method, guard.info) } as A) : args
  const answer = await ask(fn, sent)
  if (!answer.ok) return { status: 'failed', error: answer.error, cause: answer.cause }
  const data = answer.data
  if (data.ok === false) return { status: 'refused', data, refusal: refusal(data) }
  if (guard && data.guard && data.guard.armed === true) {
    try {
      await guard.confirm()
    } catch (cause) {
      return { status: 'done', data, unconfirmed: describeError(cause) }
    }
  }
  return { status: 'done', data }
}
