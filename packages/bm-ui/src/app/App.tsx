import { lazy, Suspense } from 'react'

import { useSession } from '../api/session'
import { inLuciFrame } from '../api/host'
import { Loading } from '../components/states'
import { t } from '../i18n/t'
import { useLanguage } from '../i18n/t'
import { Shell } from '../pages/Shell'
import { SignIn } from '../pages/SignIn'
import { useRoute } from './useHash'

/**
 * The component gallery (`/#/_gallery`, T76) exists in development builds
 * only: `import.meta.env.DEV` is `false` in `npm run ui:build`, so the
 * import below is dead code there and no router ever receives the chunk.
 */
const Gallery = import.meta.env.DEV ? lazy(() => import('../pages/gallery/Gallery')) : null

/**
 * Signed in, signed out, or signed out under an open page. A session that
 * ended (`-32002`, design §6b) keeps the shell and its page and opens the
 * sign-in dialog over them, with the reason and the login name kept; a tab
 * that never signed in, or signed out, gets the sign-in page.
 *
 * The language is part of the key: every `t()` runs again when it changes,
 * which is simpler than threading a hook through every sentence.
 */
export function App() {
  const sid = useSession((state) => state.sid)
  const ended = useSession((state) => state.ended)
  const language = useLanguage((state) => state.language)
  const route = useRoute()
  const [path, query = ''] = route.split('?')
  if (Gallery && path === '/_gallery') {
    return (
      <div key={language}>
        <Suspense fallback={null}>
          <Gallery only={new URLSearchParams(query).get('only')} />
        </Suspense>
      </div>
    )
  }
  if (inLuciFrame() || !import.meta.env.DEV) return <div key={language}>{sid || ended ? <Shell /> : <Loading label={t('Waiting for the LuCI session…')} rows={3} />}</div>
  return <div key={language}>{sid || ended ? <Shell /> : <SignIn />}</div>
}
