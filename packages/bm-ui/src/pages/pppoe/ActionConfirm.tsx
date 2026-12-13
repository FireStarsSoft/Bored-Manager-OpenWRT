import { useRef, useState } from 'react'
import { toast } from 'sonner'

import { pppoe } from '../../api/client.gen'
import { run } from '../../api/run'
import type { Pool } from '../../app/pools'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'

export type Verb = 'up' | 'down' | 'redial' | 'enable' | 'disable'

/** A change somebody asked for: a pool's sessions in bulk (`sections: null`), or the ones named. */
export type Pending = { verb: Verb; pool: Pool; sections: readonly string[] | null; from: HTMLElement | null }

/** What the change does, with the pool's own count (the UI contract: never a bare "Are you sure?"). */
function consequenceOf({ verb, pool, sections }: Pending): { title: string; consequence: string; verb: string; destructive: boolean } {
  const one = sections && sections.length === 1 ? sections[0] : null
  const count = formatNumber(sections ? sections.length : pool.members)
  switch (verb) {
    case 'up':
      return one
        ? { title: t('Start %s?', one), consequence: t('Dials %s if it is not up already.', one), verb: t('Start'), destructive: false }
        : { title: t('Start every session of %s?', pool.label), consequence: t('Dials each of the %s sessions of %s that is not up already.', count, pool.label), verb: t('Start all'), destructive: false }
    case 'down':
      return one
        ? { title: t('Stop %s?', one), consequence: t('Takes %s down. Anybody using it loses the connection.', one), verb: t('Stop'), destructive: true }
        : { title: t('Stop every session of %s?', pool.label), consequence: t('Stops all %s sessions of %s. Anybody using them loses their connection.', count, pool.label), verb: t('Stop all'), destructive: true }
    case 'redial':
      return one
        ? { title: t('Redial %s?', one), consequence: t('Drops %s and dials it again.', one), verb: t('Redial'), destructive: true }
        : { title: t('Redial every session of %s?', pool.label), consequence: t('Drops all %s sessions of %s and dials each again, a batch at a time.', count, pool.label), verb: t('Redial all'), destructive: true }
    case 'enable':
      return { title: t('Enable %s?', one ?? pool.label), consequence: t('Dials %s now and again after every reboot.', one ?? pool.label), verb: t('Enable'), destructive: false }
    case 'disable':
      return { title: t('Disable %s?', one ?? pool.label), consequence: t('Stops %s now and keeps it stopped across reboots.', one ?? pool.label), verb: t('Disable'), destructive: true }
  }
}

/**
 * The one confirmation the PPPoE pages ask for a change to sessions: the
 * `action` verb, with the pool's name for a bulk change (`id`) or the
 * sessions named (`sections`, 500 at most - a pool's worth). A refusal is
 * said inside the dialog, which stays open. Deleting a pool is its own
 * dialog (`DeletePool`): typed, with Force.
 */
export function ActionConfirm({ pending, onClose, onDone }: { pending: Pending; onClose: () => void; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null)
  const back = useRef<HTMLElement | null>(pending.from)
  const words = consequenceOf(pending)
  return (
    <Confirm
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={back}
      title={words.title}
      consequence={words.consequence}
      verb={words.verb}
      destructive={words.destructive}
      onConfirm={async () => {
        setError(null)
        const ran = await run(pppoe.action, pending.sections ? { action: pending.verb, sections: [...pending.sections] } : { action: pending.verb, id: pending.pool.id })
        if (ran.status !== 'done') {
          setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
          return false
        }
        const skipped = 'skipped' in ran.data && Array.isArray(ran.data.skipped) ? ran.data.skipped.length : 0
        toast.success(skipped ? t('Done; %d session(s) were skipped - the router says which in its log.', skipped) : t('Done.'))
        onDone()
        return true
      }}
    >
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
