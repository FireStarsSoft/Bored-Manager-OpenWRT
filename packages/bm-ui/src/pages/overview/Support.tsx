import type { CapacityReply } from '@contract/bm-agent.replies.gen'
import { t } from '../../i18n/t'
import { Notice } from '../../components/Notice'

export function Support({ data }: { data: CapacityReply['support'] }) {
  const count = (value: unknown, read: unknown) =>
    read === true && typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? String(value) : t('Unknown')
  return (
    <section aria-label={t('Support target: whole router')} className="flex flex-col gap-2 rounded border p-3">
      <h3 className="font-medium">{t('Support target: whole router')}</h3>
      <p className="text-sm">{t('500 logical WAN interfaces and 1,000 LAN client IPs across all pools, LANs and instances.')}</p>
      <Notice tone={data?.state === 'within' ? 'info' : 'warn'}>
        {data?.reason || t('Support counts are unavailable. Refresh after the audit or update the router packages.')}
      </Notice>
      <dl className="grid grid-cols-2 gap-2 text-sm">
        {[
          [t('Configured WANs'), count(data?.wan?.configured, data?.wan?.configuredRead)],
          [t('Active WANs'), count(data?.wan?.active, data?.wan?.activeRead)],
          [t('Configured LAN IPs'), count(data?.lan?.configured, data?.lan?.configuredRead)],
          [t('Active LAN IPs'), count(data?.lan?.active, data?.lan?.activeRead)]
        ].map(([label, value]) => <div key={label}><dt>{label}</dt><dd className="font-medium tabular-nums">{value}</dd></div>)}
      </dl>
      <p className="text-xs text-muted-foreground">{t('Exceeding the support target warns. Technical and resource checks still apply. Active clients have a current lease or applied binding; this is not proof of traffic. Hardware estimates below are separate.')}</p>
    </section>
  )
}
