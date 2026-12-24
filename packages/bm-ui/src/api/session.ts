/** LuCI lends its rpcd session to this frame. It is kept in memory only. */
import { create } from 'zustand'

import { t } from '../i18n/t'
import { describeError } from './describe'
import { inLuciFrame, postHost } from './host'
import { ACCESS_DENIED, call, NULL_SESSION, onAccessDenied, setSessionSource, UbusError } from './ubus'

const SESSION_KEY = 'bm-ui.session'

/** A refusal this soon after signing in is the ACL, not an ended session. */
export const FRESH_SESSION_MS = 10_000

const SID = /^[0-9a-f]{32}$/

export type SessionState = {
  /** rpcd's session id, or null when signed out. */
  sid: string | null
  /** The login name, kept after an ended session so the dialog can offer it. */
  username: string | null
  /** When this session began, by this page's clock. */
  signedInAt: number
  /** Why the sign-in dialog is open over a page that was signed in, or null. */
  ended: string | null
}

const empty: SessionState = { sid: null, username: null, signedInAt: 0, ended: null }
// Remove credentials left by the former standalone UI on upgrade; never read them.
try { window.sessionStorage.removeItem(SESSION_KEY) } catch { /* storage may be disabled */ }
export const useSession = create<SessionState>(() => ({ ...empty }))

export function adoptSession(sid: string, username = ''): boolean {
  if (!SID.test(sid) || sid === NULL_SESSION) return false
  useSession.setState({ sid, username, signedInAt: Date.now(), ended: null })
  return true
}

setSessionSource(() => useSession.getState().sid ?? NULL_SESSION)

let checkingSession = false
onAccessDenied((error) => {
  const { sid, signedInAt } = useSession.getState()
  if (!sid || error.object === 'session') return
  if (!inLuciFrame()) {
    if (Date.now() - signedInAt >= FRESH_SESSION_MS) endSession(describeError(error))
    return
  }
  // A forbidden operation is not proof of expiry. Check a method every live
  // rpcd login may use; a network failure likewise must not log the user out.
  if (checkingSession) return
  checkingSession = true
  void call('session', 'access', { scope: 'ubus', object: 'session', function: 'access' }, sid)
    .catch(failure => {
      if (useSession.getState().sid === sid && failure instanceof UbusError &&
          ((failure.kind === 'rpc' && failure.code === ACCESS_DENIED) ||
           (failure.kind === 'status' && failure.code === 6))) endSession(describeError(error))
    }).finally(() => { checkingSession = false })
})

export type SignInResult = { ok: true } | { ok: false; error: string }

export async function signIn(username: string, password: string): Promise<SignInResult> {
  if (!import.meta.env.DEV || inLuciFrame()) return { ok: false, error: t('Sign in through LuCI to continue.') }
  if (!username.trim() || !password) return { ok: false, error: t('Enter the router login and its password.') }
  try {
    const reply = await call<{ ubus_rpc_session?: unknown }>('session', 'login', { username, password }, NULL_SESSION)
    const sid = reply.ubus_rpc_session
    if (typeof sid !== 'string' || !SID.test(sid)) return { ok: false, error: t('The router signed you in but sent no session back.') }
    useSession.setState({ sid, username, signedInAt: Date.now(), ended: null })
    return { ok: true }
  } catch (error) {
    // rpcd answers PERMISSION_DENIED for a name/password pair it does not know
    // (`rpc_handle_login`), and nothing else here says why.
    if (error instanceof UbusError && error.kind === 'status' && error.code === 6)
      return { ok: false, error: t('The router did not accept that login name and password.') }
    if (error instanceof UbusError && error.kind === 'rpc' && error.code === ACCESS_DENIED)
      return { ok: false, error: t('The router does not let a browser sign in: rpcd has no “unauthenticated” access group. Reinstall the rpcd package.') }
    return { ok: false, error: describeError(error) }
  }
}

/** Ends the session on the router as well as here. A login whose groups do
 * not include `session.destroy`, or a session already gone, lapses by itself
 * within five minutes; either way this page forgets it at once. */
export async function signOut(): Promise<void> {
  if (postHost('logout')) return
  const { sid } = useSession.getState()
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
  if (!sid) return
  try {
    await call('session', 'destroy', {}, sid)
  } catch {
    // see above
  }
}

/** The session is over: forget its id and open the sign-in dialog with `reason`. */
export function endSession(reason: string): void {
  const { username } = useSession.getState()
  useSession.setState({ sid: null, username, signedInAt: 0, ended: reason })
  postHost('session-expired')
}

/**
 * Whether the page is on screen. A poll pauses while it is not, so a tab left
 * hidden stops renewing its session and ends like any other unattended one.
 */
let hostVisible = true
export const usePageVisible = create<{ visible: boolean }>(() => ({
  visible: typeof document === 'undefined' || document.visibilityState !== 'hidden'
}))
export function setHostVisible(visible: boolean): void {
  hostVisible = visible
  usePageVisible.setState({ visible: visible && document.visibilityState !== 'hidden' })
}
if (typeof document !== 'undefined') {
  document.addEventListener('visibilitychange', () => setHostVisible(hostVisible))
}
