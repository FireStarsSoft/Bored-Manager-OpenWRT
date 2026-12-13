import { Notice } from '../components/Notice'
import { t } from '../i18n/t'
import { LanguageSelect } from './LanguageSelect'
import { SignInForm } from './SignInForm'

/** True for a page served from this machine itself, where plain HTTP never crosses a network. */
function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname.startsWith('127.') || hostname === '[::1]' || hostname === '::1'
}

/** The same page over HTTPS: uhttpd listens on 443 with its own certificate by default. */
function secureAddress(): string {
  const secure = new URL(window.location.href)
  secure.protocol = 'https:'
  secure.port = ''
  secure.hash = ''
  return secure.href
}

/** The HTTP warning (design §6b): a password sent over plain HTTP crosses the network readable. */
export function InsecureNotice() {
  const insecure = window.location.protocol === 'http:' && !isLoopback(window.location.hostname)
  if (!insecure) return null
  return (
    <Notice tone="warn" live={false}>
      <span role="note">
        {t('This page came over plain HTTP, so the password crosses the network readable.')}{' '}
        <a className="font-medium underline underline-offset-2 pointer-coarse:inline-flex pointer-coarse:min-h-[44px] pointer-coarse:items-center" href={secureAddress()}>
          {t('Open it over HTTPS instead.')}
        </a>
      </span>
    </Notice>
  )
}

/**
 * The way in, when nobody is signed in on this tab (design §6b). A session
 * that ends while a page is open does not come back here: the shell opens
 * `SignInDialog` over the page instead, so nothing the person was looking at
 * is lost.
 */
export function SignIn({ reason = null }: { reason?: string | null }) {
  return (
    <main className="flex min-h-dvh items-center justify-center bg-background px-4 py-10">
      <div className="flex w-full max-w-sm flex-col gap-5 rounded-lg border bg-card p-5 text-card-foreground">
        <header className="flex flex-col gap-1">
          <p className="text-sm font-semibold text-muted-foreground" translate="no">
            Bored Manager
          </p>
          <h1 className="text-xl font-semibold">{t('Sign in to this router')}</h1>
          <p className="text-sm text-muted-foreground">{t('Use a router login, the same one LuCI or SSH takes.')}</p>
        </header>
        <InsecureNotice />
        {reason && (
          <div role="alert">
            <Notice tone="bad" live={false}>
              {reason}
            </Notice>
          </div>
        )}
        <SignInForm />
        <LanguageSelect />
      </div>
    </main>
  )
}
