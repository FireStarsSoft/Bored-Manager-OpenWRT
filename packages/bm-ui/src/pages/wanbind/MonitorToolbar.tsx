import type { OwnerCount } from '@contract/bm-wanbind.records.gen'
import type { VerifyReply } from '@contract/bm-wanbind.replies.gen'
import { useRef, useState } from 'react'
import { toast } from 'sonner'

import { wanbind } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { FLUSHED, ownerCount } from './ruleWords'
import { VerifyResult } from './VerifyResult'

export type Verified = { kind: 'answer'; data: VerifyReply } | { kind: 'failed'; error: string }

/**
 * What "Remove every rule" does, named concretely (the UI contract `Confirm`):
 * the count comes from `owners`, counted by the router over its whole table,
 * and splits off the holds - rules somebody else wrote into the tables this
 * package parks addresses in, which `flush` takes as well. A binder that does
 * not count says the same thing without the number.
 */
function flushWords(owners: readonly OwnerCount[] | null, interval: number | null): { consequence: string; verb: string } {
  const back = interval ? t('Every bound client loses its WAN until the next pass puts the rules back, within %s seconds.', formatNumber(interval)) : t('Every bound client loses its WAN until the next pass puts the rules back.')
  const stays = t('Rules netifd, the kernel and other software wrote stay.')
  if (!owners) return { consequence: `${t('Removes every ip rule this package wrote, the fail-closed catch-alls included.')} ${back} ${stays}`, verb: t('Remove every rule') }
  const all = ownerCount(owners, FLUSHED)
  const holds = ownerCount(owners, ['hold'])
  const what =
    holds > 0
      ? t('Removes %s ip rules: the %s this package wrote, the fail-closed catch-alls included, and %s written into the tables it parks addresses in.', formatNumber(all), formatNumber(all - holds), formatNumber(holds))
      : t('Removes the %s ip rules this package wrote, the fail-closed catch-alls included.', formatNumber(all))
  return { consequence: `${what} ${back} ${stays}`, verb: all === 1 ? t('Remove 1 rule') : t('Remove %s rules', formatNumber(all)) }
}

/**
 * The monitor's three verbs (the retired page's toolbar, kept): a pass run
 * now and waited for, a comparison of what the router meant to write with
 * what the kernel holds, and every rule this package wrote taken off. A
 * binder older than 2.4.0 cannot verify, and the button is not drawn; the
 * other two are as old as the daemon.
 */
export function MonitorToolbar({ owners, interval, canVerify, onChanged }: {
  owners: readonly OwnerCount[] | null
  interval: number | null
  canVerify: boolean
  onChanged: () => void
}) {
  const [busy, setBusy] = useState<'pass' | 'verify' | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [verified, setVerified] = useState<Verified | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [flushRefused, setFlushRefused] = useState<string | null>(null)
  const removeButton = useRef<HTMLButtonElement>(null)

  async function pass() {
    setBusy('pass')
    setRefused(null)
    // `wait`, because a person pressed this and is watching: without it the
    // daemon folds the request into the pass already due and answers "in a
    // moment", which is what the hotplug hooks want and not what a button does.
    const ran = await run(wanbind.reconcile, { wait: true })
    setBusy(null)
    if (ran.status === 'done') {
      toast.success(ran.data.pending ? t('A pass is due in %s seconds.', formatNumber(ran.data.due ?? 0)) : t('The router has run a full pass.'))
      onChanged()
    } else setRefused(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
  }

  async function verify() {
    setBusy('verify')
    setRefused(null)
    // Not `run`: a verify that finds something missing is not a refusal - the
    // call worked and the answer is bad news about the router.
    const answer = await ask(wanbind.verify, {})
    setBusy(null)
    setVerified(answer.ok ? { kind: 'answer', data: answer.data } : { kind: 'failed', error: answer.error })
  }

  async function flush(): Promise<boolean> {
    setFlushRefused(null)
    const ran = await run(wanbind.flush, {})
    if (ran.status !== 'done') {
      setFlushRefused(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
      return false
    }
    toast.success(t('%s rules are off the router. The next pass puts them back.', formatNumber(ran.data.removed ?? 0)))
    setVerified(null)
    onChanged()
    return true
  }

  const words = flushWords(owners, interval)

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap gap-2" role="group" aria-label={t('What the router can do now')}>
        <Button type="button" onClick={() => void pass()} disabled={busy !== null} aria-busy={busy === 'pass' || undefined}>
          {busy === 'pass' ? t('Running a pass…') : t('Run a pass now')}
        </Button>
        {canVerify && (
          <Button type="button" variant="outline" onClick={() => void verify()} disabled={busy !== null} aria-busy={busy === 'verify' || undefined}>
            {busy === 'verify' ? t('Comparing…') : t('Verify')}
          </Button>
        )}
        <Button ref={removeButton} type="button" variant="destructive" onClick={() => setConfirming(true)} disabled={busy !== null}>
          {t('Remove every rule…')}
        </Button>
      </div>
      {refused && (
        <div role="alert">
          <Notice tone="bad" live={false}>
            {refused}
          </Notice>
        </div>
      )}
      {verified && <VerifyResult verified={verified} onClose={() => setVerified(null)} />}
      <Confirm
        open={confirming}
        onOpenChange={(open) => {
          setConfirming(open)
          if (!open) setFlushRefused(null)
        }}
        returnFocus={removeButton}
        title={t('Remove every rule this package wrote?')}
        consequence={words.consequence}
        verb={words.verb}
        onConfirm={flush}
      >
        {flushRefused && (
          <div role="alert">
            <Notice tone="bad" live={false}>
              {flushRefused}
            </Notice>
          </div>
        )}
      </Confirm>
    </div>
  )
}
