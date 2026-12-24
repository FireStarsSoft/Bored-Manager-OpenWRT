import { LogOut, type LucideIcon } from 'lucide-react'

import { hrefOf } from '../app/useHash'
import { t } from '../i18n/t'
import { cn } from '../lib/utils'
import { GuardBar } from './GuardBar'
import { JobDock } from './JobPanel'
import { DensityToggle, LanguageToggle, ThemeToggle } from './toggles'
import { Button } from './ui/button'
import { Toaster } from './ui/sonner'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from './ui/tooltip'

export type NavItem = {
  route: string
  label: string
  icon: LucideIcon
  /** Which routes light this entry, when that is more than the route and what sits under it - one entry for several pages. */
  match?: (route: string) => boolean
}

/** Whether `route` is at or under `item` - the Overview (`/`) only at itself. */
export function isActive(item: string, route: string): boolean {
  return item === '/' ? route === '/' : route === item || route.startsWith(`${item}/`)
}

function NavLink({ item, route, variant }: { item: NavItem; route: string; variant: 'sidebar' | 'rail' | 'bar' }) {
  const active = item.match ? item.match(route) : isActive(item.route, route)
  const link = (
    <a
      href={hrefOf(item.route)}
      aria-current={active ? 'page' : undefined}
      className={cn(
        // The words stay in the foreground colour: the primary blue on the
        // accent surface is under 4.5:1 in both themes, so the blue marks the
        // current page as the icon and the edge (3:1 is enough for those).
        'flex items-center rounded-md text-sm text-sidebar-foreground hover:bg-sidebar-accent',
        variant === 'sidebar' && 'min-h-9 gap-3 border-l-2 border-transparent px-3',
        variant === 'rail' && 'size-10 justify-center',
        variant === 'bar' && 'min-h-14 flex-1 flex-col justify-center gap-0.5 px-1 text-xs',
        active ? 'bg-sidebar-accent font-semibold' : 'font-medium',
        active && variant === 'sidebar' && 'border-sidebar-primary'
      )}
    >
      <item.icon aria-hidden="true" className={cn(variant === 'rail' ? 'size-5' : 'size-4', active && 'text-sidebar-primary')} />
      <span className={cn(variant === 'rail' && 'sr-only', variant === 'bar' && 'max-w-full truncate')}>{item.label}</span>
    </a>
  )
  if (variant !== 'rail') return link
  return (
    <Tooltip>
      <TooltipTrigger asChild>{link}</TooltipTrigger>
      <TooltipContent side="right">{item.label}</TooltipContent>
    </Tooltip>
  )
}

/**
 * Every signed-in page's frame (the UI contract): a skip link, the top bar -
 * the router's name and release, the guard bar, theme, density, language,
 * sign-out - and the navigation, which is a 240 px sidebar from 1280 px, a
 * 56 px icon rail with its labels on focus and hover from 769 px, and a
 * bottom bar of five entries below that. The guard bar is in the top bar of
 * every page because that is where a change that is about to be undone has
 * to be seen (§2 principle 4). The job dock and the toasts are mounted here
 * once, so both outlive the page that started them.
 */
export function AppShell({
  nav,
  route,
  router,
  onSignOut,
  children
}: {
  nav: readonly NavItem[]
  route: string
  router: { hostname?: string | null; release?: string | null }
  onSignOut: () => void
  children: React.ReactNode
}) {
  const where = [router.hostname, router.release].filter(Boolean).join(' · ')
  return (
    <TooltipProvider delayDuration={300}>
      <div className="flex min-h-dvh flex-col bg-background text-foreground">
        <a
          href="#main"
          className="sr-only rounded-md bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50"
        >
          {t('Skip to content')}
        </a>
        <header className="sticky top-0 z-30 border-b bg-background">
          <div className="flex min-h-12 flex-wrap items-center gap-x-3 gap-y-2 px-4 py-1.5 md:px-6">
            <p className="flex min-w-0 items-baseline gap-2">
              <span className="font-semibold whitespace-nowrap" translate="no">
                Bored Manager
              </span>
              {where && (
                <span className="truncate text-sm text-muted-foreground" translate="no" title={where}>
                  {where}
                </span>
              )}
            </p>
            <GuardBar />
            <div className="ml-auto flex items-center gap-0.5">
              <ThemeToggle />
              <DensityToggle />
              <LanguageToggle />
              <Button type="button" variant="ghost" size="icon" aria-label={t('Sign out')} title={t('Sign out')} onClick={onSignOut}>
                <LogOut aria-hidden="true" />
              </Button>
            </div>
          </div>
        </header>
        <div className="flex min-h-0 flex-1">
          <nav aria-label={t('Pages')} className="sticky top-12 hidden h-[calc(100dvh-3rem)] w-60 shrink-0 flex-col gap-1 border-r border-sidebar-border bg-sidebar p-3 min-[1280px]:flex">
            {nav.map((item) => (
              <NavLink key={item.route} item={item} route={route} variant="sidebar" />
            ))}
          </nav>
          <nav aria-label={t('Pages')} className="sticky top-12 hidden h-[calc(100dvh-3rem)] w-14 shrink-0 flex-col items-center gap-1 border-r border-sidebar-border bg-sidebar py-3 min-[769px]:flex min-[1280px]:hidden">
            {nav.map((item) => (
              <NavLink key={item.route} item={item} route={route} variant="rail" />
            ))}
          </nav>
          <main id="main" tabIndex={-1} className="min-w-0 flex-1 px-4 pt-4 pb-24 outline-none focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset md:px-6 min-[769px]:pb-8">
            {children}
          </main>
        </div>
        <nav aria-label={t('Pages')} className="fixed inset-x-0 bottom-0 z-30 flex border-t border-sidebar-border bg-sidebar px-1 pb-[env(safe-area-inset-bottom)] min-[769px]:hidden">
          {nav.slice(0, 5).map((item) => (
            <NavLink key={item.route} item={item} route={route} variant="bar" />
          ))}
        </nav>
        <JobDock />
        <Toaster position="top-center" />
      </div>
    </TooltipProvider>
  )
}
