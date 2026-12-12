import { signOut } from '../api/session'
import { useReturnFocus } from '../app/useReturnFocus'
import { Notice } from '../components/Notice'
import { Button } from '../components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '../components/ui/dialog'
import { t } from '../i18n/t'
import { InsecureNotice } from './SignIn'
import { SignInForm } from './SignInForm'

/**
 * A session that ended with a page open (design §6b: `-32002` from any call -
 * five idle minutes, or a router restart). The page stays where it was,
 * paused behind this dialog, with the reason as a sentence; signing in again
 * closes it and the page carries on. The dialog cannot be waved away - there
 * is nothing behind it that works without a session - but "Sign out" leaves
 * for the plain sign-in page.
 */
export function SignInDialog({ reason }: { reason: string }) {
  const returnFocus = useReturnFocus()
  return (
    <Dialog open>
      <DialogContent
        showCloseButton={false}
        onCloseAutoFocus={returnFocus}
        onEscapeKeyDown={(event) => event.preventDefault()}
        onPointerDownOutside={(event) => event.preventDefault()}
        overlayClassName="bg-overlay/50"
        className="sm:max-w-sm"
      >
        <DialogHeader>
          <DialogTitle>{t('Sign in again')}</DialogTitle>
          <DialogDescription>{t('The page you were on is kept behind this and carries on once you are signed in.')}</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-4">
          <div role="alert">
            <Notice tone="bad" live={false}>
              {reason}
            </Notice>
          </div>
          <InsecureNotice />
          <SignInForm autoFocusPassword />
          <Button type="button" variant="ghost" onClick={() => void signOut()}>
            {t('Sign out instead')}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
