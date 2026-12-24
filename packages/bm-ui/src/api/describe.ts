/**
 * Every way a call can fail, as a sentence a person can act on.
 *
 * Ported from the retired `bm/rpc.js` `describe()` (itself a port of 2.5.0's
 * `bm/api.js`), keeping its sentences wherever they are still true so the
 * Vietnamese written for them carries over, and re-keyed on the shape of this
 * page's own transport (`./ubus`): a ubus status is a number in the reply
 * rather than "ubus code N" inside a LuCI error string, and uhttpd's own
 * JSON-RPC refusals are told apart from it. The transport timeout is still
 * never "the router said no": a write whose reply never arrived may well have
 * gone through, and the sentence says so.
 *
 * `refusal()` is the other half: a call that arrived and was answered
 * `{ok: false, reason, findings}` - the router is fine and has said why it
 * would not do that.
 */
import { t } from '../i18n/t'
import { ACCESS_DENIED, MAX_POST_BYTES, TRANSPORT_TIMEOUT_MS, UbusError } from './ubus'

/** libubus's own status numbers (`ubusmsg.h`), the ones a sentence names. */
const UBUS_INVALID_ARGUMENT = 2
const UBUS_METHOD_NOT_FOUND = 3
const UBUS_NOT_FOUND = 4
const UBUS_PERMISSION_DENIED = 6
const UBUS_TIMEOUT = 7
const UBUS_UNKNOWN_ERROR = 9

/** uhttpd's own JSON-RPC refusals besides `ACCESS_DENIED`. */
const RPC_OBJECT_NOT_FOUND = -32000
const RPC_UBUS_TIMEOUT = -32003

export function describeError(error: unknown): string {
  if (error instanceof UbusError) {
    switch (error.kind) {
      case 'status':
        switch (error.code) {
          case UBUS_NOT_FOUND:
            return t('The router has no such service listening. It may have stopped, or the package may have just been removed.')
          case UBUS_PERMISSION_DENIED:
            return t('This login is not allowed to make that call. The ACL that grants it is bm-ui.')
          case UBUS_INVALID_ARGUMENT:
            return t('The router rejected the arguments of that call.')
          // A method the running daemon has never heard of: the packages
          // predate it.
          case UBUS_METHOD_NOT_FOUND:
            return t('The bm-agent on this router does not have that call yet. Update the router packages from the Maintenance page.')
          case UBUS_TIMEOUT:
            return t('The router took too long to answer.')
          case UBUS_UNKNOWN_ERROR:
            return t('The router failed that call without saying why, and the daemon may have stopped. Run “logread -e bm-” on the router.')
          default:
            return t('The router refused that call with ubus status %d.', error.code ?? 0)
        }
      case 'rpc':
        // uhttpd checks every call against rpcd before it runs it, so this is
        // either a session that has ended (five idle minutes, or a router
        // restart) or a login whose groups do not include the call.
        if (error.code === ACCESS_DENIED)
          return t('The router asked for a new sign-in: the session has ended, or this login is not allowed to make that call.')
        // Nothing is published under that name: the daemon is not running.
        if (error.code === RPC_OBJECT_NOT_FOUND)
          return t('The router has no such service listening. It may have stopped, or the package may have just been removed.')
        if (error.code === RPC_UBUS_TIMEOUT) return t('The router took too long to answer.')
        return t('The router could not read that request: %s.', error.message)
      case 'timeout':
        return t(
          'The router did not answer within %d seconds. If it was making a change, that change may still have gone through - reload this page to see where it got to.',
          TRANSPORT_TIMEOUT_MS / 1000
        )
      case 'network':
        return t('The router did not answer. The connection may have gone.')
      case 'http':
        // No `/ubus` at all: uhttpd is serving these pages without its ubus
        // plugin, which is a package this one depends on.
        if (error.code === 404) return t('The router has no /ubus address. The uhttpd-mod-ubus package may be missing.')
        return t('The router answered with HTTP error %d.', error.code ?? 0)
      case 'malformed':
        return t('The router sent an answer this page cannot read.')
      case 'too-large':
        return t('That request is larger than the router accepts in one call (%d KB).', MAX_POST_BYTES / 1024)
    }
  }
  const text = String((error as { message?: unknown } | null)?.message ?? error ?? '').trim()
  return text.length ? text : t('The call failed and the router did not say why.')
}

/** One line of a refusal's `findings[]` - only the error-level ones are shown. */
export type RefusalFinding = { level?: unknown; label?: unknown; detail?: unknown }

export type Refusal = {
  /** The daemon's own sentence, or a stand-in when it gave none. */
  sentence: string
  /** The error-level findings under it, as text, in the daemon's order. */
  errors: string[]
}

/** A `{ok: false, reason, findings}` answer as the daemon meant it. Port of `bm/api.js:310-334`. */
export function refusal(data: { reason?: unknown; findings?: unknown } | null | undefined): Refusal {
  const reason = typeof data?.reason === 'string' && data.reason.trim() ? data.reason : null
  const findings = Array.isArray(data?.findings) ? (data.findings as RefusalFinding[]) : []
  const errors: string[] = []
  for (const one of findings) {
    if (!one || one.level !== 'error') continue
    const text = String(one.detail || one.label || '').trim()
    if (text.length) errors.push(text)
  }
  return { sentence: reason ?? t('The router would not do that, and did not say why.'), errors }
}
