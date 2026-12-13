import { status } from '../../api/client.gen'
import { ask } from '../../api/run'
import { usePoll } from '../../app/usePoll'
import { Notice } from '../../components/Notice'
import { StatusDot } from '../../components/Status'
import { ErrorState, Loading } from '../../components/states'
import { t } from '../../i18n/t'
import { scopeText } from './words'

type Section = { name: string; options: Record<string, unknown> }

function sectionsOf(reply: { sections?: unknown } | null | undefined): Section[] {
  const out: Section[] = []
  for (const raw of Array.isArray(reply?.sections) ? reply.sections : []) {
    if (!raw || typeof raw !== 'object') continue
    const one = raw as Record<string, unknown>
    out.push({ name: typeof one.name === 'string' ? one.name : '?', options: one.options && typeof one.options === 'object' ? (one.options as Record<string, unknown>) : {} })
  }
  return out
}

const option = (one: Section, key: string) => (typeof one.options[key] === 'string' ? (one.options[key] as string) : '')

/** uci's words for off - every one of them means the same thing. */
const OFF = ['0', 'no', 'off', 'false', 'disabled']

/**
 * The instances as the file on disk describes them, for when bm-wanbind is
 * not answering (design T79: `bm.status config {bm_wanbind, instance}`).
 * rpcd reads the file itself, so this answers with the daemon stopped - which
 * is when somebody comes here to see what the router was meant to be doing.
 * Nothing here says what the daemon is doing: it is not being asked, and the
 * state column says exactly that rather than painting every row red.
 */
export function InstanceFallback() {
  const answer = usePoll(() => ask(status.config, { package: 'bm_wanbind', type: 'instance' }), 10_000)
  if (!answer) return <Loading label={t('Reading /etc/config/bm_wanbind…')} rows={3} />
  if (!answer.ok) return <ErrorState sentence={answer.error} />
  if (answer.data.ok === false) return <Notice tone="bad">{answer.data.reason ?? t('The router would not say why.')}</Notice>
  if (answer.data.read === false) {
    return <Notice tone="bad">{t('Nothing was read: the daemon did not answer and /etc/config/bm_wanbind could not be read either. Whether this router has instances is unknown from here - it is not a router with none.')}</Notice>
  }
  const sections = sectionsOf(answer.data)
  return (
    <section aria-labelledby="wanbind-fallback" className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4">
      <h2 id="wanbind-fallback" className="text-lg font-semibold">
        {t('Instances in /etc/config/bm_wanbind')}
      </h2>
      {sections.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('The file names no instance.')}</p>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full border-collapse text-sm">
            <caption className="sr-only">{t('Instances in /etc/config/bm_wanbind')}</caption>
            <thead className="border-b bg-muted text-xs text-muted-foreground">
              <tr>
                <th scope="col" className="px-2.5 py-2 text-left font-medium">
                  {t('Instance')}
                </th>
                <th scope="col" className="px-2.5 py-2 text-left font-medium">
                  {t('LAN')}
                </th>
                <th scope="col" className="hidden px-2.5 py-2 text-left font-medium sm:table-cell">
                  {t('Carrier')}
                </th>
                <th scope="col" className="hidden px-2.5 py-2 text-left font-medium lg:table-cell">
                  {t('Scope')}
                </th>
                <th scope="col" className="px-2.5 py-2 text-left font-medium">
                  {t('State')}
                </th>
              </tr>
            </thead>
            <tbody>
              {sections.map((one) => (
                <tr key={one.name} className="border-b last:border-0">
                  <td className="px-2.5 py-1.5 font-medium" translate="no">
                    {one.name}
                  </td>
                  <td className="px-2.5 py-1.5" translate="no">
                    {option(one, 'lan') || '-'}
                  </td>
                  <td className="hidden px-2.5 py-1.5 sm:table-cell" translate="no">
                    {option(one, 'carrier') || '-'}
                  </td>
                  <td className="hidden px-2.5 py-1.5 lg:table-cell">{scopeText(option(one, 'range_from'), option(one, 'range_to'))}</td>
                  <td className="px-2.5 py-1.5">
                    {OFF.includes(option(one, 'enabled')) ? (
                      <StatusDot tone="idle">{t('switched off')}</StatusDot>
                    ) : (
                      <StatusDot tone="idle">{t('nothing was asked - the daemon is not answering')}</StatusDot>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
