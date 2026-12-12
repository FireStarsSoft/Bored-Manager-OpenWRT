import { useId, useState, type FormEvent } from 'react'

import { signIn, useSession } from '../api/session'
import { Notice } from '../components/Notice'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { t } from '../i18n/t'

/**
 * The login form, on the sign-in page and in the dialog that opens over a
 * page whose session ended (design §6b). The password is read from its field
 * once, when the form is sent, and handed to `signIn()` for the request body -
 * it is never held in component state, and the field is cleared whatever the
 * answer. The login name is the one this tab last used, or `root`.
 */
export function SignInForm({ autoFocusPassword = false }: { autoFocusPassword?: boolean }) {
  const remembered = useSession((state) => state.username)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ids = { login: useId(), password: useId(), error: useId() }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const login = String(data.get('login') ?? '')
    const passwordField = form.elements.namedItem('password') as HTMLInputElement | null
    const password = passwordField?.value ?? ''
    if (passwordField) passwordField.value = ''
    setBusy(true)
    setError(null)
    const result = await signIn(login, password)
    setBusy(false)
    if (!result.ok) {
      setError(result.error)
      passwordField?.focus()
    }
  }

  return (
    <form className="flex flex-col gap-4" onSubmit={(event) => void submit(event)} aria-describedby={error ? ids.error : undefined}>
      <div className="flex flex-col gap-1.5">
        <label htmlFor={ids.login} className="text-sm font-medium">
          {t('Login')}
        </label>
        <Input
          id={ids.login}
          name="login"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          required
          defaultValue={remembered ?? 'root'}
          className="min-h-[44px]"
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor={ids.password} className="text-sm font-medium">
          {t('Password')}
        </label>
        <Input
          id={ids.password}
          name="password"
          type="password"
          autoComplete="current-password"
          autoFocus={autoFocusPassword}
          className="min-h-[44px]"
        />
      </div>
      <div id={ids.error} role="alert" aria-live="assertive" className={error ? '' : 'sr-only'}>
        {error && (
          <Notice tone="bad" live={false}>
            {error}
          </Notice>
        )}
      </div>
      <Button type="submit" disabled={busy} aria-busy={busy || undefined} className="min-h-[44px]">
        {busy ? t('Signing in…') : t('Sign in')}
      </Button>
    </form>
  )
}
