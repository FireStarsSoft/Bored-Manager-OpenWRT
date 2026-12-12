import type { InstanceCheckArgs, InstanceSetArgs } from '@contract/bm-wanbind.args.gen'
import type { InstanceConfig, InstanceMove } from '@contract/bm-wanbind.records.gen'
import type { InstanceCheckReply, InstanceSetReply } from '@contract/bm-wanbind.replies.gen'
import { useMemo, useState, type FormEvent } from 'react'
import { toast } from 'sonner'

import { ARGS, wanbind } from '../../api/client.gen'
import { useCheckThenWrite } from '../../app/useCheckThenWrite'
import { useReturnFocus } from '../../app/useReturnFocus'
import { DIRTY_PHASES, useUnsavedGuard } from '../../app/useUnsavedGuard'
import { wanbindGuard } from '../../app/wanbind'
import { FieldsFromArgs, type FieldValue } from '../../components/FieldsFromArgs'
import { Findings, type Finding } from '../../components/Findings'
import { Notice } from '../../components/Notice'
import { PagedCombobox } from '../../components/PagedCombobox'
import { Button } from '../../components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '../../components/ui/sheet'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { BASIC_KEYS, BOUNDS, instanceFields, NEVER, ROUTER_PICKS } from './instanceFields'
import { loadCarriers, loadLans, typedOption } from './pickers'

type Values = Record<string, FieldValue>

function blank(): Values {
  return {
    id: '',
    name: '',
    enabled: true,
    lan: '',
    carrier: '',
    clients_per_wan: 1,
    range_from: '',
    range_to: '',
    sticky: true,
    remap: true,
    rule_pref_base: '',
    catch_all_pref: '',
    catch_all_table: '',
    wan_warn_uptime: '',
    wan_error_grace: '',
    release_grace: '',
    raise_dhcp_limits: false
  }
}

/** A stamped number, or empty when the section carries none (0 is the reader's "unset"). */
const held = (value: number) => (value > 0 ? value : '')

/**
 * The editor's starting values for an instance the router holds. The numbers
 * the router stamped on it at creation are shown as they are, so an edit that
 * does not touch them sends them back unchanged and moves nothing.
 */
function from(one: InstanceConfig): Values {
  return {
    id: one.id,
    name: one.name,
    enabled: one.enabled,
    lan: one.lan,
    carrier: one.carrier,
    clients_per_wan: one.clientsPerWan,
    range_from: one.rangeFrom,
    range_to: one.rangeTo,
    sticky: one.sticky,
    remap: one.remap,
    rule_pref_base: held(one.rulePrefBase),
    catch_all_pref: held(one.catchAllPref),
    catch_all_table: held(one.catchAllTable),
    wan_warn_uptime: one.wanWarnUptime,
    wan_error_grace: one.wanErrorGrace,
    release_grace: one.releaseGrace,
    raise_dhcp_limits: false
  }
}

const text = (value: FieldValue) => (typeof value === 'string' ? value.trim() : typeof value === 'number' ? String(value) : '')

/**
 * The form as `instance_set`'s arguments, or the fields that are wrong. A
 * number left empty under Advanced is left out, which is how this form says
 * "the router picks one": absent is not zero, and zero is a real answer to
 * clients per WAN. The two range ends are always sent - empty is the only way
 * to say "the whole LAN again", where absent would keep the range it has.
 */
export function argsOf(values: Values, editing: boolean, fieldLabel: (key: string) => string): { args: Record<string, unknown>; errors: Record<string, Finding[]> } {
  const args: Record<string, unknown> = {}
  const errors: Record<string, Finding[]> = {}
  const wrong = (key: string, sentence: string) => {
    errors[key] = [{ level: 'error', label: sentence, detail: '' }]
  }
  args.id = text(values.id)
  if (!args.id) wrong('id', t('Name the instance. The section name is what every other surface calls it by.'))
  const name = text(values.name)
  if (editing || name) args.name = name
  args.enabled = values.enabled === true
  args.lan = text(values.lan)
  args.carrier = text(values.carrier)
  args.sticky = values.sticky === true
  args.remap = values.remap === true
  args.raise_dhcp_limits = values.raise_dhcp_limits === true
  args.range_from = text(values.range_from)
  args.range_to = text(values.range_to)
  for (const [key, [low, high]] of Object.entries(BOUNDS)) {
    const raw = text(values[key])
    if (!raw && ROUTER_PICKS.includes(key)) continue
    const value = Number(raw)
    if (!raw || !Number.isInteger(value) || value < low || value > high) {
      wrong(key, t('%s has to be a whole number from %s to %s.', fieldLabel(key), formatNumber(low), formatNumber(high)))
      continue
    }
    args[key] = value
  }
  return { args, errors }
}

/** What a passing check moves: the rules already on the router were written against these. */
function movesOf(reply: InstanceCheckReply | null): InstanceMove[] {
  return Array.isArray(reply?.moves) ? reply.moves : []
}

const unsetOr = (value: string) => (value ? value : t('unset'))

/**
 * Adding or editing an instance through the daemon (design T79): every
 * argument of `instance_set` but `guard` has a control (`FieldsFromArgs`),
 * the LAN and the carrier are picked from the router's own paged lists - or
 * typed, since an interface about to exist is a fine answer - and Save is
 * gated behind `instance_check`. A check that says the edit moves what the
 * rules on the router were written against stops, names each move, and
 * writes only when asked again: bound clients lose their route for a pass.
 */
export function InstanceEditor({ instance, open, onOpenChange, onSaved }: {
  instance: InstanceConfig | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: (id: string) => void
}) {
  const editing = instance !== null
  const returnFocus = useReturnFocus()
  const fields = useMemo(() => instanceFields(editing), [editing])
  const [values, setValues] = useState<Values>(() => (instance ? from(instance) : blank()))
  const [errors, setErrors] = useState<Record<string, Finding[]>>({})
  const form = useCheckThenWrite(
    (args: Record<string, unknown>) => wanbind.instanceCheck(args as unknown as InstanceCheckArgs),
    (args: Record<string, unknown>) => wanbind.instanceSet(args as unknown as InstanceSetArgs),
    { guard: wanbindGuard('instance_set') },
    { hold: (reply) => movesOf(reply).length > 0, onWritten: (reply, args) => done(String(args.id), reply) }
  )
  const busy = form.phase === 'checking' || form.phase === 'saving'
  useUnsavedGuard(open && DIRTY_PHASES.includes(form.phase))
  const spec = ARGS['bm.wanbind'].instance_set
  const advanced = Object.keys(spec.args).filter((key) => !BASIC_KEYS.includes(key) && !NEVER.includes(key))

  function change(name: string, value: FieldValue) {
    setValues((before) => ({ ...before, [name]: value }))
    setErrors((before) => {
      if (!(name in before)) return before
      const next = { ...before }
      delete next[name]
      return next
    })
    form.touch()
  }

  function done(id: string, saved: InstanceSetReply) {
    const stamped = saved.instance
    if (!editing && stamped && stamped.rulePrefBase > 0) {
      toast.success(
        t(
          'Instance %s created, with client priority %s, catch-all priority %s and catch-all table %s.',
          id,
          String(stamped.rulePrefBase),
          String(stamped.catchAllPref),
          String(stamped.catchAllTable)
        )
      )
    } else toast.success(editing ? t('Instance %s saved.', id) : t('Instance %s created. The router has prepared it and run a pass.', id))
    if (typeof saved.unverified === 'number' && saved.unverified > 0) {
      toast.warning(t('The kernel does not have %s of the rules the router wrote for it - the monitor shows which.', formatNumber(saved.unverified)))
    }
    onSaved(id)
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const { args, errors: wrong } = argsOf(values, editing, (key) => fields[key]?.label ?? key)
    setErrors(wrong)
    if (Object.keys(wrong).length) return
    await form.submit(args)
  }

  const picker = (key: 'lan' | 'carrier') => (
    <PagedCombobox
      label={fields[key].label}
      value={text(values[key]) || null}
      valueLabel={text(values[key]) || undefined}
      onChange={(value) => change(key, value)}
      load={key === 'lan' ? loadLans() : loadCarriers()}
      freeText={typedOption}
      placeholder={key === 'lan' ? t('Choose the LAN') : t('Choose the carrier')}
      searchLabel={key === 'lan' ? t('Search the interfaces') : t('Search the carriers')}
      emptyText={(query) => (query ? t('Nothing on this router matches “%s”.', query) : t('The router lists nothing to choose from here.'))}
      disabled={busy || form.phase === 'confirm'}
    />
  )
  const withPickers = { ...fields, lan: { ...fields.lan, control: () => picker('lan') }, carrier: { ...fields.carrier, control: () => picker('carrier') } }
  const moves = form.phase === 'confirm' ? movesOf(form.checked) : []
  const title = editing ? t('Edit instance %s', instance.id) : t('Add an instance')

  return (
    <Sheet open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <SheetContent side="right" onCloseAutoFocus={returnFocus} className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>
            {t('One instance is one LAN, or one range of it, and one pool of WANs on one carrier. The router checks it before anything is written.')}
          </SheetDescription>
        </SheetHeader>
        <form className="flex flex-col gap-4 px-4 pb-4" onSubmit={(event) => void submit(event)} noValidate>
          <FieldsFromArgs spec={spec} fields={withPickers} values={values} onChange={change} mode={editing ? 'edit' : 'create'} omit={[...NEVER, ...advanced]} findings={errors} disabled={busy} />
          <details className="rounded-md border p-3" open={advanced.some((key) => key in errors) || undefined}>
            <summary className="cursor-pointer text-sm font-medium">{t('Advanced')}</summary>
            <p className="mt-2 text-sm text-muted-foreground">
              {t('Every number here may be left empty, and empty is the right answer unless something on this router already owns the numbers. The router allocates a range nothing else is using and stamps it on the section, where it stays for the life of the instance.')}
            </p>
            <FieldsFromArgs className="mt-3" spec={spec} fields={withPickers} values={values} onChange={change} mode={editing ? 'edit' : 'create'} omit={[...NEVER, ...BASIC_KEYS]} findings={errors} disabled={busy} />
          </details>
          {form.findings.length > 0 && <Findings findings={form.findings} />}
          {moves.length > 0 && (
            <Notice tone="warn" title={t('This change moves rules that are already on the router')}>
              <p>{t('The router takes those rules off before it writes and puts them back on the pass after, so bound clients lose their route for a few seconds. What moves:')}</p>
              <ul className="mt-1 list-disc pl-5">
                {moves.map((one) => (
                  <li key={one.field}>
                    <span className="font-mono" translate="no">
                      {one.field}
                    </span>{' '}
                    {t('%s becomes %s', unsetOr(one.from), unsetOr(one.to))}
                  </li>
                ))}
              </ul>
            </Notice>
          )}
          {form.refusal && (
            <div role="alert">
              <Notice tone="bad" live={false}>
                {form.refusal.sentence}
              </Notice>
            </div>
          )}
          {form.error && (
            <div role="alert">
              <Notice tone="bad" live={false}>
                {form.error}
              </Notice>
            </div>
          )}
          <SheetFooter className="flex-row flex-wrap justify-end gap-2 p-0">
            <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
              {t('Cancel')}
            </Button>
            {form.phase === 'confirm' ? (
              <Button type="button" onClick={() => void form.proceed()}>
                {t('Write it and move them')}
              </Button>
            ) : (
              <Button type="submit" disabled={busy} aria-busy={busy || undefined}>
                {form.phase === 'checking' ? t('Checking…') : form.phase === 'saving' ? t('Writing…') : editing ? t('Check and save') : t('Check and create')}
              </Button>
            )}
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  )
}
