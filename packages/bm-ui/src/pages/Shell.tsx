import { Suspense, useRef } from 'react'

import { signOut, useSession } from '../api/session'
import { inLuciFrame, postHost } from '../api/host'
import { useAgent, useAgentPoll } from '../app/agent'
import { match, nav } from '../app/routes'
import { useRoute } from '../app/useHash'
import { AppShell } from '../components/AppShell'
import { focusNextTitle, PageTitle } from '../components/PageTitle'
import { Empty, Loading } from '../components/states'
import { t } from '../i18n/t'
import { SignInDialog } from './SignInDialog'
import { Button } from '../components/ui/button'
import { Dialog, DialogContent, DialogTitle, DialogDescription } from '../components/ui/dialog'

/**
 * Everything a signed-in tab shows: the shell around the page the address
 * names, and - when the session ended under it - the sign-in dialog over it,
 * with the page paused (`inert`, and every poll holding its last answer) until
 * the person signs back in. The top bar names the router by the address it
 * was reached on, which is the name the person typed, and its release by
 * `bm.agent info`.
 */
export function Shell() {
  const route = useRoute()
  const path = route.split('?')[0]
  const ended = useSession((state) => state.ended)
  const release = useAgent((state) => state.info?.release ?? null)
  const shown = useRef(path)
  useAgentPoll()
  const found = match(path)

  // Marked while rendering, not in an effect: a page whose chunk is already
  // loaded mounts in this same commit, and a child's effect runs before its
  // parent's - the heading would look for the mark before it was made.
  if (shown.current !== path) {
    shown.current = path
    focusNextTitle()
  }

  const Page = found?.page
  return (
    <AppShell nav={nav()} route={path} router={{ hostname: window.location.hostname, release }} onSignOut={() => void signOut()}>
      <div inert={ended ? true : undefined}>
        <Suspense fallback={<Loading label={t('Opening the page…')} rows={4} />}>
          {Page ? (
            <Page params={found.params} />
          ) : (
            <div className="flex flex-col gap-4">
              <PageTitle>{t('There is no page at this address')}</PageTitle>
              <Empty title={t('Nothing is drawn here')} sentence={t('The address may have been typed by hand, or saved from an older release.')} />
            </div>
          )}
        </Suspense>
      </div>
      {ended && (inLuciFrame() || !import.meta.env.DEV) && <Dialog open>
        <DialogContent showCloseButton={false}>
          <DialogTitle>{t('Sign in through LuCI to continue.')}</DialogTitle>
          <DialogDescription>{ended}</DialogDescription>
          <Button onClick={() => postHost('session-expired')}>{t('Return to LuCI')}</Button>
        </DialogContent>
      </Dialog>}
      {import.meta.env.DEV && !inLuciFrame() && ended && <SignInDialog reason={ended} />}
    </AppShell>
  )
}
