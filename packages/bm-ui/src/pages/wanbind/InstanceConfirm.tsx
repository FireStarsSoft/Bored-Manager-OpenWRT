import { useId, useRef, useState } from 'react'
import { toast } from 'sonner'

import { wanbind } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { wanbindGuard, type InstanceRow } from '../../app/wanbind'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Input } from '../../components/ui/input'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'

export type InstanceChange = { verb: 'stop' | 'start' | 'delete'; row: InstanceRow; from: HTMLElement | null }

/**
 * Stop, start or delete one instance, each through `instance_set` /
 * `instance_delete` and armed with the countdown when the router can be asked
 * to (design T79: enable, disable and delete with consequences). Off is the
 * router's to carry out - it takes the rules off before it writes the
 * section, in that order, inside the one call - so a stopped instance never
 * leaves rules behind that nothing knows are its. Delete asks for the name to
 * be typed, as the retired page did: it takes a LAN's worth of clients off
 * their WANs in one press.
 */
export function InstanceConfirm({ change, onClose, onDone }: { change: InstanceChange; onClose: () => void; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null)
  const [typed, setTyped] = useState('')
  const back = useRef<HTMLElement | null>(change.from)
  const inputId = useId()
  const { row, verb } = change
  const bound = formatNumber(row.live?.bound ?? 0)

  const words =
    verb === 'stop'
      ? {
          title: t('Stop instance %s?', row.id),
          consequence: t('Takes its client rules and its fail-closed catch-all off the router and keeps the section. Its %s bound client(s) go back to being routed the way the rest of the router routes them.', bound),
          verb: t('Stop'),
          destructive: true
        }
      : verb === 'start'
        ? {
            title: t('Start instance %s?', row.id),
            consequence: t('The router prepares its tables and forwardings and runs a pass: clients on %s are handed WANs from the pool on %s.', row.config.lan || '?', row.config.carrier || '?'),
            verb: t('Start'),
            destructive: false
          }
        : {
            title: t('Delete instance %s?', row.id),
            consequence: t('Every client it binds - %s now - goes back to being routed the way the rest of the router routes them, and its fail-closed catch-all goes with it. The router takes its ip rules off, removes the firewall forwardings it made, then removes the section.', bound),
            verb: t('Delete it'),
            destructive: true
          }

  return (
    <Confirm
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={back}
      title={words.title}
      consequence={words.consequence}
      verb={words.verb}
      destructive={words.destructive}
      verbDisabled={verb === 'delete' && typed.trim() !== row.id}
      onConfirm={async () => {
        setError(null)
        if (verb !== 'delete') {
          // The switch is an `instance_set`, so `instance_check` asks first, as the editor does.
          const checked = await ask(wanbind.instanceCheck, { id: row.id, lan: row.config.lan, carrier: row.config.carrier, enabled: verb === 'start' })
          if (!checked.ok) {
            setError(checked.error)
            return false
          }
          const wrong = (checked.data.findings ?? []).filter((one) => one.level === 'error')
          if (checked.data.ok === false || wrong.length) {
            setError(wrong.map((one) => one.label).join(' ') || t('The router would not say why.'))
            return false
          }
        }
        const ran =
          verb === 'delete'
            ? await run(wanbind.instanceDelete, { id: row.id }, { guard: wanbindGuard('instance_delete') })
            : await run(wanbind.instanceSet, { id: row.id, lan: row.config.lan, carrier: row.config.carrier, enabled: verb === 'start' }, { guard: wanbindGuard('instance_set') })
        if (ran.status !== 'done') {
          setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
          return false
        }
        toast.success(
          verb === 'stop'
            ? t('Instance %s is stopped and its rules are off the router.', row.id)
            : verb === 'start'
              ? t('Instance %s is running.', row.id)
              : t('Instance %s is gone.', row.id)
        )
        onDone()
        return true
      }}
    >
      {verb === 'delete' && (
        <div className="flex flex-col gap-1.5">
          <label htmlFor={inputId} className="text-sm font-medium">
            {t('Type %s to delete it', row.id)}
          </label>
          <Input id={inputId} name="confirm-name" autoComplete="off" spellCheck={false} value={typed} onChange={(event) => setTyped(event.target.value)} translate="no" />
        </div>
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
