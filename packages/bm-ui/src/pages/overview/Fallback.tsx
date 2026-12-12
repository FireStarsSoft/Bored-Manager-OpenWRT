import { status } from '../../api/client.gen'
import { ask } from '../../api/run'
import { usePoll } from '../../app/usePoll'
import { Notice } from '../../components/Notice'
import { StatusDot } from '../../components/Status'
import { ErrorState, Loading } from '../../components/states'
import { t } from '../../i18n/t'

type Section = { name: string; options: Record<string, unknown>; hasPassword: boolean }

const PAIRS = [
  ['bm_wanbind', 'instance'],
  ['bm_pppoe', 'pool']
] as const

function sectionsOf(reply: { sections?: unknown } | null | undefined): Section[] {
  const out: Section[] = []
  for (const raw of Array.isArray(reply?.sections) ? reply.sections : []) {
    if (!raw || typeof raw !== 'object') continue
    const one = raw as Record<string, unknown>
    out.push({
      name: typeof one.name === 'string' ? one.name : '?',
      options: one.options && typeof one.options === 'object' ? (one.options as Record<string, unknown>) : {},
      hasPassword: one.hasPassword === true
    })
  }
  return out
}

/** One round of `bm.status`: what is installed, what procd is running, and the two lists a page would have drawn. */
async function readStatus() {
  const [info, ...configs] = await Promise.all([ask(status.info, {}), ...PAIRS.map(([pkg, type]) => ask(status.config, { package: pkg, type }))])
  return { info, configs }
}

/**
 * The page when bm-agent is silent (design §6b). `bm.status` is published
 * by rpcd itself, from a script it loaded when it started, so it still
 * answers with all three daemons stopped - which is exactly when somebody
 * opens this page to find out what the router has. It never shows a
 * credential: the router removes every `username` and `password` option before
 * the reply leaves, and says only whether a password is set.
 */
export function Fallback() {
  const answer = usePoll(readStatus, 10_000)
  if (!answer) return <Loading label={t('Asking the router what it has installed…')} rows={4} />
  if (!answer.info.ok) return <ErrorState sentence={answer.info.error} />
  const info = answer.info.data
  const services = Array.isArray(info.services) ? (info.services as Array<{ name?: unknown; running?: unknown }>) : []
  const features = Array.isArray(info.features) ? (info.features as Array<{ name?: unknown; version?: unknown }>) : []
  return (
    <div className="flex flex-col gap-4">
      <Notice tone="bad" title={t('bm-agent is not answering')}>
        {t('What follows is read by rpcd itself - from procd and from the files on disk - so it is what the router is configured to run, not what the daemons are doing. Start the agent with “/etc/init.d/bm-agent start” at a console, or reinstall it from the app.')}
      </Notice>
      <div className="grid gap-3 lg:grid-cols-2">
        <section aria-label={t('Daemons')} className="flex flex-col gap-2 rounded-lg border bg-card p-3 md:p-4">
          <h2 className="text-lg font-semibold">{t('Daemons')}</h2>
          <ul className="flex flex-col gap-1 text-sm">
            {services.map((one) => (
              <li key={String(one.name)} className="flex justify-between gap-2">
                <span className="font-mono" translate="no">
                  {String(one.name)}
                </span>
                <StatusDot tone={one.running === true ? 'ok' : one.running === false ? 'bad' : 'idle'}>
                  {one.running === true ? t('running') : one.running === false ? t('stopped') : t('unknown')}
                </StatusDot>
              </li>
            ))}
          </ul>
        </section>
        <section aria-label={t('Installed')} className="flex flex-col gap-2 rounded-lg border bg-card p-3 md:p-4">
          <h2 className="text-lg font-semibold">{t('Installed')}</h2>
          {info.featuresRead === false ? (
            <p className="text-sm text-warn-text">{t('The list of installed features could not be read.')}</p>
          ) : (
            <ul className="flex flex-col gap-1 text-sm">
              {features.map((one) => (
                <li key={String(one.name)} className="flex justify-between gap-2">
                  <span className="font-mono" translate="no">
                    {String(one.name)}
                  </span>
                  <span className="tabular-nums text-muted-foreground">{String(one.version ?? '?')}</span>
                </li>
              ))}
            </ul>
          )}
          <p className="text-sm text-muted-foreground">
            {typeof info.dataSchema === 'number' ? t('Data schema on disk: %d.', info.dataSchema) : t('No data schema is stamped on disk.')}
          </p>
        </section>
      </div>
      {PAIRS.map(([pkg, type], i) => {
        const reply = answer.configs[i]
        const sections = reply.ok ? sectionsOf(reply.data) : []
        return (
          <section key={pkg} aria-label={`${pkg} ${type}`} className="flex flex-col gap-2 rounded-lg border bg-card p-3 md:p-4">
            <h2 className="font-mono text-base font-semibold" translate="no">
              {pkg} · {type}
            </h2>
            {!reply.ok ? (
              <Notice tone="warn">{reply.error}</Notice>
            ) : sections.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t('None configured.')}</p>
            ) : (
              <ul className="flex flex-col divide-y text-sm">
                {sections.map((one) => (
                  <li key={one.name} className="flex flex-wrap justify-between gap-x-4 py-1.5">
                    <span className="font-mono" translate="no">
                      {one.name}
                    </span>
                    <span className="text-muted-foreground">
                      {one.options.enabled === '0' ? t('switched off') : t('switched on')}
                      {one.hasPassword ? ` · ${t('a password is set')}` : ''}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )
      })}
    </div>
  )
}
