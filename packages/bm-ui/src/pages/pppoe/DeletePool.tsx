import { useId, useRef, useState } from 'react'
import { toast } from 'sonner'

import { pppoe } from '../../api/client.gen'
import { run } from '../../api/run'
import { pppoeGuard } from '../../app/pppoe'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Checkbox } from '../../components/ui/checkbox'
import { Input } from '../../components/ui/input'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'

/** A pool somebody asked to delete: its name, how these pages call it, its sessions, and the control that asked. */
export type Deleting = { id: string; label: string; sessions: number; legacy: boolean; from: HTMLElement | null }

/**
 * Deleting a pool - a new-model one or one an earlier release made - through
 * `pool_delete`, armed with the countdown when the router can be asked to. Two
 * steps and the second is typed, as the retired page had it: this takes away
 * every interface in the pool, their devices, routing tables and firewall
 * memberships. The router refuses while a WAN Binding instance hands clients
 * to the pool's carrier or a hand-placed binding names one of its sessions;
 * Force is the same box the retired page offered, and the refusal says which.
 */
export function DeletePool({ deleting, onClose, onDone }: { deleting: Deleting; onClose: () => void; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null)
  const [typed, setTyped] = useState('')
  const [force, setForce] = useState(false)
  const typedId = useId()
  const forceId = useId()
  const back = useRef<HTMLElement | null>(deleting.from)
  const count = formatNumber(deleting.sessions)
  return (
    <Confirm
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={back}
      title={t('Delete the pool %s?', deleting.label)}
      consequence={
        deleting.legacy
          ? t('Removes its %s numbered sessions exactly as the release that made them would have - their interfaces, routing tables and firewall entries go with them. Anybody dialling through them loses their connection.', count)
          : t('Removes all %s of its sessions, their devices, their routing tables and their firewall memberships. Anybody dialling through them loses their connection.', count)
      }
      verb={t('Delete it')}
      verbDisabled={typed.trim() !== deleting.id}
      onConfirm={async () => {
        setError(null)
        const ran = await run(pppoe.poolDelete, force ? { id: deleting.id, force: true } : { id: deleting.id }, { guard: pppoeGuard('pool_delete') })
        if (ran.status !== 'done') {
          setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
          return false
        }
        toast.success(t('Pool %s is gone.', deleting.id))
        onDone()
        return true
      }}
    >
      <div className="flex flex-col gap-1.5">
        <label htmlFor={typedId} className="text-sm font-medium">
          {t('Type %s to delete it', deleting.id)}
        </label>
        <Input id={typedId} name="confirm-name" autoComplete="off" spellCheck={false} value={typed} onChange={(event) => setTyped(event.target.value)} translate="no" />
      </div>
      <div className="flex items-start gap-2">
        <Checkbox id={forceId} checked={force} onCheckedChange={(next) => setForce(next === true)} className="mt-0.5" />
        <label htmlFor={forceId} className="text-sm">
          {t('Delete it even while a WAN Binding instance or a hand-placed binding uses its sessions. The router refuses otherwise, and says which.')}
        </label>
      </div>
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
