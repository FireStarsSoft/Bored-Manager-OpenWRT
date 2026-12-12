// Copied from the desktop app (BoredManager-Main, src/components/ui/sonner.tsx, app 0.7.0)
// at T76 and owned here from then on (the UI contract).
// Changed from the app's copy: the theme comes from `src/app/theme.ts`, not the app's settings store.
import { Toaster as Sonner, type ToasterProps } from 'sonner'
import {
  CircleCheckIcon,
  InfoIcon,
  Loader2Icon,
  OctagonXIcon,
  TriangleAlertIcon
} from 'lucide-react'
import { useAppearance } from '@/app/theme'

/**
 * Upstream reads the theme from next-themes; these pages are not Next.js and
 * keep the theme in `src/app/theme.ts`, so it is read from there instead.
 */
const Toaster = ({ ...props }: ToasterProps): React.JSX.Element => {
  const dark = useAppearance((s) => s.theme === 'dark')

  return (
    <Sonner
      theme={dark ? 'dark' : 'light'}
      className="toaster group"
      icons={{
        success: <CircleCheckIcon className="size-4" aria-hidden />,
        info: <InfoIcon className="size-4" aria-hidden />,
        warning: <TriangleAlertIcon className="size-4" aria-hidden />,
        error: <OctagonXIcon className="size-4" aria-hidden />,
        loading: <Loader2Icon className="size-4 animate-spin" aria-hidden />
      }}
      style={
        {
          '--normal-bg': 'var(--popover)',
          '--normal-text': 'var(--popover-foreground)',
          '--normal-border': 'var(--border)',
          '--border-radius': 'var(--radius)'
        } as React.CSSProperties
      }
      toastOptions={{ classNames: { toast: 'cn-toast' } }}
      {...props}
    />
  )
}

export { Toaster }
