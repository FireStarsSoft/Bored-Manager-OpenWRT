import type { NativeReport } from '@contract/bm-agent.records.gen'
import { Notice } from '../../components/Notice'
import { t } from '../../i18n/t'

export function Native({ data }: { data?: Partial<NativeReport> | null }) {
  const backend = data?.backend === 'ucode' || data?.backend === 'bmfast' ? data.backend : t('Unknown')
  const rules = data?.rulesSafe === true ? t('Verified') : data?.rulesSafe === false ? t('Unsafe') : t('Unknown')
  const automatic = data?.autoQualified === true ? t('Qualified') : data?.autoQualified === false ? t('Not qualified') : t('Unknown')
  const profile = typeof data?.profile === 'string' && data.profile ? data.profile : t('Unknown')
  const reason = typeof data?.reason === 'string' ? data.reason : ''
  const ruleReason = typeof data?.ruleReason === 'string' ? data.ruleReason : ''
  return (
    <section aria-label={t('Backend and firmware')} className="flex flex-col gap-2 rounded border p-3">
      <h3 className="font-medium">{t('Backend and firmware')}</h3>
      <dl className="grid grid-cols-2 gap-2 text-sm">
        {[[t('Backend in use'), backend], [t('Compatibility profile'), profile],
          [t('Automatic native selection'), automatic], [t('Rule library'), rules]].map(([label, value]) =>
          <div key={label}><dt>{label}</dt><dd className="break-words font-medium">{value}</dd></div>)}
      </dl>
      {reason && <Notice tone="info">{reason}</Notice>}
      {ruleReason && <Notice tone={data?.rulesSafe === false ? 'warn' : 'info'}>{ruleReason}</Notice>}
      {data?.rulesSafe === false && <p className="text-sm">{t('Rule operations are paused until the affected Bored Manager services are restarted. Setup and diagnostics remain available.')}</p>}
    </section>
  )
}
