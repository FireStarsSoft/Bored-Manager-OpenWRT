import type { BindArgs } from '@contract/bm-wanbind.args.gen'
import type { Binding } from '@contract/bm-wanbind.records.gen'
import { useId, useRef, useState } from 'react'
import { toast } from 'sonner'

import { wanbind } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { wanbindGuard } from '../../app/wanbind'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Input } from '../../components/ui/input'
import { t } from '../../i18n/t'

/** A change to one binding: a hand-placed one switched or deleted, or an instance's client moved or held. */
export type BindingChange = { verb: 'enable' | 'disable' | 'delete' | 'move' | 'hold'; row: Binding; from: HTMLElement | null }

/** The address a binding follows, whichever kind it is. */
export function addressOf(row: Binding): string {
  return row.ip || row.label || row.mac || '-'
}

/** Which instance a row belongs to: named on a seated client, or the source that is not "manual". */
export function instanceOf(row: Binding): string {
  if (row.instance) return row.instance
  return row.source && row.source !== 'manual' ? row.source : ''
}

/** A binding placed by hand - a section, edited and deleted - as against one an instance grew from a lease. */
export function isManual(row: Binding): boolean {
  return !row.source || row.source === 'manual'
}

/**
 * On and off is `bind` with the one key changed, because there is one method
 * for writing a binding (the retired page's reasoning, kept): the address and
 * the WAN travel with it, since `bind` needs a target and a WAN on every call.
 */
function toggleArgs(row: Binding, enabled: boolean): BindArgs {
  const args: BindArgs = { id: row.id, wan: row.wan, enabled }
  if (row.targetKind === 'mac') args.mac = row.mac ?? row.label
  else args.ip = row.ip || row.label
  return args
}

/**
 * The confirmations of the bindings table, each naming what happens to the
 * address and to the client on it (the UI contract). A hand-placed binding is a
 * section: switched with `bind` after `bind_check`, deleted with `unbind` - typed, as the
 * retired page had it - and both armed with the countdown when the router can
 * be asked to. One an instance grew is a decision: moved with `reassign` or
 * held out of the pool with `unassign`; deleting it would mean deleting the
 * lease, and the next pass would put it straight back.
 */
export function BindingConfirm({ change, onClose, onDone }: { change: BindingChange; onClose: () => void; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null)
  const [typed, setTyped] = useState('')
  const typedId = useId()
  const back = useRef<HTMLElement | null>(change.from)
  const { row, verb } = change
  const address = addressOf(row)
  const client = row.mac || address
  const instance = instanceOf(row)

  const words = {
    enable: {
      title: t('Put binding %s back in force?', row.id),
      consequence: t('The router writes its rule again: %s leaves by %s from the next pass.', address, row.wan),
      verb: t('Enable'),
      destructive: false
    },
    disable: {
      title: t('Switch binding %s off?', row.id),
      consequence: t('The router takes its rule off, and %s is routed the way the rest of the router routes it. The section stays, to be switched back on.', address),
      verb: t('Disable'),
      destructive: true
    },
    delete: {
      title: t('Delete binding %s?', row.id),
      consequence: t('The router takes its rule off first, then removes the section: %s goes back to being routed the way the rest of the router routes it.', address),
      verb: t('Delete it'),
      destructive: true
    },
    move: {
      title: t('Move %s off %s?', client, row.wan),
      consequence: t('The router gives it the next free WAN of %s’s pool. Anything it has open over %s is cut.', instance, row.wan),
      verb: t('Move'),
      destructive: true
    },
    hold: {
      title: t('Hold %s out of the pool?', client),
      consequence: t('It loses %s and is given no other WAN until it is let back in - it is blocked, not sent out another way.', row.wan),
      verb: t('Hold'),
      destructive: true
    }
  }[verb]

  async function confirm(): Promise<boolean> {
    setError(null)
    const mac = row.mac ?? ''
    // Switching is a write through `bind`, so `bind_check` asks first (design T79: before every write), and
    // what it finds is said here instead of the write.
    if (verb === 'enable' || verb === 'disable') {
      const checked = await ask(wanbind.bindCheck, toggleArgs(row, verb === 'enable'))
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
      verb === 'enable' || verb === 'disable'
        ? await run(wanbind.bind, toggleArgs(row, verb === 'enable'), { guard: wanbindGuard('bind') })
        : verb === 'delete'
          ? await run(wanbind.unbind, { id: row.id }, { guard: wanbindGuard('unbind') })
          : verb === 'move'
            ? await run(wanbind.reassign, instance ? { instance, mac } : { mac })
            : await run(wanbind.unassign, instance ? { instance, mac } : { mac })
    if (ran.status !== 'done') {
      setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
      return false
    }
    toast.success(
      {
        enable: t('Binding %s is in force.', row.id),
        disable: t('Binding %s is switched off and its rule is off the router.', row.id),
        delete: t('Binding %s is gone.', row.id),
        move: 'wan' in ran.data && typeof ran.data.wan === 'string' && ran.data.wan ? t('%s is on %s now.', client, ran.data.wan) : t('Asked the router to move %s off %s.', client, row.wan),
        hold: t('%s is held out of the pool.', client)
      }[verb]
    )
    onDone()
    return true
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
      onConfirm={confirm}
    >
      {verb === 'delete' && (
        <div className="flex flex-col gap-1.5">
          <label htmlFor={typedId} className="text-sm font-medium">
            {t('Type %s to delete it', row.id)}
          </label>
          <Input id={typedId} name="confirm-name" autoComplete="off" spellCheck={false} value={typed} onChange={(event) => setTyped(event.target.value)} translate="no" />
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
