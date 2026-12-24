import type { Binding } from '@contract/bm-wanbind.records.gen'
import { useRef, useState } from 'react'
import { toast } from 'sonner'

import { wanbind } from '../../api/client.gen'
import { run } from '../../api/run'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { PagedCombobox } from '../../components/PagedCombobox'
import { t } from '../../i18n/t'
import { instanceOf } from './BindingConfirm'
import { loadWans } from './pickers'

/**
 * Pin one of an instance's clients to a WAN (design T79: the pin modal over a
 * paged WAN `PagedCombobox`). The choices are the WANs of the client's own
 * instance - one outside its pool is listed, cannot be chosen, and says why,
 * since the daemon would refuse it - and whoever holds the chosen WAN loses it
 * and goes back in the queue, which the dialog says before anything is sent.
 */
export function PinDialog({ row, from, onClose, onDone }: { row: Binding; from: HTMLElement | null; onClose: () => void; onDone: () => void }) {
  const [wan, setWan] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const back = useRef<HTMLElement | null>(from)
  const instance = instanceOf(row)
  const mac = row.mac ?? ''
  return (
    <Confirm
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={back}
      title={t('Pin %s to a WAN?', mac)}
      consequence={t('It is on %s now. Whoever holds the WAN you choose loses it and goes back in the queue, newest holder first.', row.wan)}
      verb={t('Pin it')}
      destructive={false}
      verbDisabled={!wan}
      onConfirm={async () => {
        if (!wan) return false
        setError(null)
        const ran = await run(wanbind.pin, instance ? { instance, mac, wan } : { mac, wan })
        if (ran.status !== 'done') {
          setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
          return false
        }
        toast.success(ran.data.evicted ? t('%s is pinned to %s; %s went back in the queue.', mac, wan, ran.data.evicted) : t('%s is pinned to %s.', mac, wan))
        onDone()
        return true
      }}
    >
      <PagedCombobox
        label={t('WAN')}
        value={wan}
        onChange={(value) => setWan(value)}
        load={loadWans(instance || undefined)}
        placeholder={t('Choose a WAN of %s’s pool', instance || t('the instance'))}
        searchLabel={t('Search the WANs')}
        emptyText={(query) => (query ? t('No WAN on this router matches “%s”.', query) : t('This instance’s pool has no WAN to offer.'))}
      />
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
