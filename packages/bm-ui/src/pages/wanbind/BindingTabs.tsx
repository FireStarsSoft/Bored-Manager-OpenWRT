import { t } from '../../i18n/t'
import { cn } from '../../lib/utils'

export type BindingTab = 'instances' | 'bindings' | 'settings'

/**
 * The binding pages' own row of tabs - Instances, Bindings, Settings - under
 * the one "Binding" entry of the navigation (the UI contract). Links, not
 * buttons: each is an address, so it opens in a new tab and Back returns.
 */
export function BindingTabs({ at }: { at: BindingTab }) {
  const tabs: ReadonlyArray<[BindingTab, string]> = [
    ['instances', t('Instances')],
    ['bindings', t('Bindings')],
    ['settings', t('Settings')]
  ]
  return (
    <nav aria-label={t('WAN Binding')} className="-mb-1 overflow-x-auto border-b">
      <ul className="flex min-w-max gap-1">
        {tabs.map(([key, text]) => (
          <li key={key}>
            <a
              href={`#/wanbind/${key}`}
              aria-current={key === at ? 'page' : undefined}
              className={cn(
                'inline-flex min-h-9 items-center border-b-2 px-3 text-sm font-medium outline-none focus-visible:ring-3 focus-visible:ring-ring/50 pointer-coarse:min-h-[44px]',
                key === at ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground'
              )}
            >
              {text}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  )
}
