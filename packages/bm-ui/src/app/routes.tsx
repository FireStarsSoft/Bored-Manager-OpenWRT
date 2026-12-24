import { Activity, Gauge, Network, Waypoints, Wrench } from 'lucide-react'
import { lazy, type ComponentType, type LazyExoticComponent } from 'react'

import type { NavItem } from '../components/AppShell'
import { t } from '../i18n/t'

/**
 * The pages and the navigation (design §6b "Pages (hash routes)"; design-tokens.json
 * §5's five entries). Each page is its own lazy chunk, so the first load pays
 * for the shell and the page it opens on, and nothing else (design §6b: uhttpd
 * sends every byte uncompressed).
 */

export type PageProps = { params: Readonly<Record<string, string>> }
type Page = LazyExoticComponent<ComponentType<PageProps>>

const Overview: Page = lazy(() => import('../pages/overview/Overview'))
const Maintenance: Page = lazy(() => import('../pages/maintenance/Maintenance'))
const Pools: Page = lazy(() => import('../pages/pppoe/Pools'))
const Pool: Page = lazy(() => import('../pages/pppoe/Pool'))
const Instances: Page = lazy(() => import('../pages/wanbind/Instances'))
const Bindings: Page = lazy(() => import('../pages/wanbind/Bindings'))
const Monitor: Page = lazy(() => import('../pages/wanbind/Monitor'))
const WanSettings: Page = lazy(() => import('../pages/wanbind/WanSettings'))

/** Route patterns, first match wins; `:name` captures one path segment. */
const TABLE: ReadonlyArray<[string, Page]> = [
  ['/', Overview],
  ['/maintenance', Maintenance],
  ['/pppoe', Pools],
  ['/pppoe/:id', Pool],
  ['/wanbind/instances', Instances],
  ['/wanbind/bindings', Bindings],
  ['/wanbind/monitor', Monitor],
  ['/wanbind/settings', WanSettings]
]

/** `/wanbind` on its own is the binding pages' first tab. */
const ALIASES: Readonly<Record<string, string>> = { '/wanbind': '/wanbind/instances' }

export function match(route: string): { page: Page; params: Record<string, string> } | null {
  const path = ALIASES[route] ?? route
  const parts = path.split('/').filter(Boolean)
  for (const [pattern, page] of TABLE) {
    const want = pattern.split('/').filter(Boolean)
    if (want.length !== parts.length) continue
    const params: Record<string, string> = {}
    let ok = true
    for (let i = 0; i < want.length && ok; i++) {
      if (want[i].startsWith(':')) params[want[i].slice(1)] = decodeURIComponent(parts[i])
      else ok = want[i] === parts[i]
    }
    if (ok) return { page, params }
  }
  return null
}

/** The five entries, in the page's language - built at render, after a language is chosen. */
export function nav(): NavItem[] {
  return [
    { route: '/', label: t('Overview'), icon: Gauge },
    { route: '/pppoe', label: t('PPPoE'), icon: Network },
    {
      route: '/wanbind/instances',
      label: t('Binding'),
      icon: Waypoints,
      match: (at) => at === '/wanbind' || /^\/wanbind\/(instances|bindings|settings)(\/|$)/.test(at)
    },
    { route: '/wanbind/monitor', label: t('Monitor'), icon: Activity },
    { route: '/maintenance', label: t('Maintenance'), icon: Wrench }
  ]
}
