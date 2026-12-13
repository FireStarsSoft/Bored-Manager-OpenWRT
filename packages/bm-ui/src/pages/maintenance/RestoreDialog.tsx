import { useEffect, useState } from 'react'
import { toast } from 'sonner'

import { agent } from '../../api/client.gen'
import { ask, run, type Asked } from '../../api/run'
import { agentGuard } from '../../app/guard'
import type { Snapshot } from '../../app/snapshots'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { t } from '../../i18n/t'
import { formatWhen } from '../../lib/format'
import type { ConfigRestoreReply } from '@contract/bm-agent.replies.gen'

type Restore = ConfigRestoreReply

const names = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.map((one) => (typeof one === 'string' ? one : one && typeof one === 'object' && typeof (one as { package?: unknown }).package === 'string' ? (one as { package: string }).package : '')).filter(Boolean)
    : []

/** What actually came back, and whether every service took it (the retired page's `reportRestore`). */
function report(data: Restore): void {
  const restored = names(data.restored).join(', ') || '-'
  const failed = (Array.isArray(data.reloaded) ? data.reloaded : [])
    .filter((one) => !one || typeof one !== 'object' || (one as { ok?: unknown }).ok !== true)
    .map((one) => String((one as { service?: unknown } | null)?.service ?? '?'))
  if (failed.length) toast.warning(t('Restored %s, but these did not reload: %s. Check “logread -e bm-agent”.', restored, failed.join(', ')))
  else toast.success(t('Restored %s and reloaded what needed it.', restored))
}

/**
 * Putting a snapshot back, in two steps - and the first is the router's own
 * dry run (`config_restore {dry_run:true}`), so the confirmation names what
 * will change rather than asking in the abstract. The write is armed with the
 * countdown when the router can be asked to (`agentGuard`). A refusal is said
 * inside the dialog, beside the button, and the dialog stays open.
 */
export function RestoreDialog({
  entry,
  open,
  onOpenChange,
  returnFocus,
  onRestored
}: {
  entry: Snapshot
  open: boolean
  onOpenChange: (open: boolean) => void
  returnFocus?: React.RefObject<HTMLElement | null>
  onRestored: () => void
}) {
  const [dry, setDry] = useState<Asked<Restore> | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    let live = true
    setDry(null)
    setError(null)
    void ask(agent.configRestore, { id: entry.id, dry_run: true }).then((got) => {
      if (live) setDry(got)
    })
    return () => {
      live = false
    }
  }, [open, entry.id])

  let consequence: string
  let ready = false
  if (dry === null) consequence = t('Asking the router what this would change…')
  else if (!dry.ok) consequence = dry.error
  else if (dry.data.ok === false) consequence = String(dry.data.reason || t('The router would not do it, and did not say why.'))
  else {
    ready = true
    const changes = typeof dry.data.changes === 'number' ? dry.data.changes : 0
    consequence = changes
      ? t('%d configuration line(s) will change, across: %s.', changes, names(dry.data.packages).join(', '))
      : t('Nothing would change: the router already matches this snapshot.')
  }

  return (
    <Confirm
      open={open}
      onOpenChange={onOpenChange}
      returnFocus={returnFocus}
      title={t('Restore the snapshot from %s?', formatWhen(entry.at))}
      consequence={consequence}
      verb={t('Restore it')}
      verbDisabled={!ready}
      onConfirm={async () => {
        setError(null)
        const ran = await run(agent.configRestore, { id: entry.id, dry_run: false }, { guard: agentGuard('config_restore') })
        if (ran.status === 'done') {
          report(ran.data)
          if (ran.unconfirmed) toast.warning(t('Restored, but the change could not be kept: %s. The countdown puts it back unless it is kept.', ran.unconfirmed))
          onRestored()
          return true
        }
        setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
        return false
      }}
    >
      {ready && (
        <p className="text-sm text-muted-foreground">
          {t('Restoring reloads the services behind those packages - network, firewall and dnsmasq as needed. It is a reload rather than a restart, so interfaces are not dropped on the way through, but the connection you are reading this on goes through one of them.')}
        </p>
      )}
      {error && (
        <div role="alert">
          <Notice tone="bad" live={false}>
            {error}
          </Notice>
        </div>
      )}
    </Confirm>
  )
}
