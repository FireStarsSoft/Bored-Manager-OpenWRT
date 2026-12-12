import type { BindArgs, BindCheckArgs } from '@contract/bm-wanbind.args.gen'
import type { Binding } from '@contract/bm-wanbind.records.gen'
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
import { BASIC_KEYS, bindingFields, NEVER, NUMBERS } from './bindingFields'
import { loadLans, loadWans, typedOption } from './pickers'

type Values = Record<string, FieldValue>

const blank = (): Values => ({ id: '', name: '', ip: '', mac: '', wan: '', lan: '', when_down: 'hold', enabled: true, pref: '', table: '' })

/**
 * A hand-placed binding as the editor starts from it: the address it follows
 * in whichever box its kind is, and the router's numbers left out - an empty
 * box keeps what the section has, where sending the stamped number back would
 * pin it on the section for good.
 */
function from(row: Binding): Values {
  const byMac = row.targetKind === 'mac'
  return {
    id: row.id,
    name: row.name && row.name !== row.id ? row.name : '',
    ip: byMac ? '' : row.ip || row.label,
    mac: byMac ? (row.mac ?? row.label) : '',
    wan: row.wan,
    lan: row.lanInferred ? '' : row.lan,
    when_down: row.whenDown || 'hold',
    enabled: row.enabled,
    pref: '',
    table: ''
  }
}

const text = (value: FieldValue) => (typeof value === 'string' ? value.trim() : typeof value === 'number' ? String(value) : '')

/**
 * The form as `bind`'s arguments, or the fields that are wrong - said before
 * the router is asked: a name, exactly one of address and device, a WAN, and
 * numbers in range. `name` and `lan` are sent whenever the section exists, so
 * an emptied box empties the section's option rather than keeping it.
 */
export function bindArgsOf(values: Values, editing: boolean, fieldLabel: (key: string) => string): { args: Record<string, unknown>; errors: Record<string, Finding[]> } {
  const args: Record<string, unknown> = {}
  const errors: Record<string, Finding[]> = {}
  const wrong = (key: string, sentence: string) => {
    errors[key] = [{ level: 'error', label: sentence, detail: '' }]
  }
  args.id = text(values.id)
  if (!args.id) wrong('id', t('Name the binding. The section name is its identity here, in the app and in every log line about it.'))
  const ip = text(values.ip)
  const mac = text(values.mac)
  if (ip && mac) wrong('mac', t('Fill in the address or the device, not both: a binding follows one of them.'))
  else if (!ip && !mac) wrong('ip', t('Give it an address or a device. There is nothing for this binding to follow otherwise.'))
  if (ip) args.ip = ip
  if (mac) args.mac = mac
  args.wan = text(values.wan)
  if (!args.wan) wrong('wan', t('Name the WAN this binding leaves through.'))
  const name = text(values.name)
  if (editing || name) args.name = name
  const lan = text(values.lan)
  if (editing || lan) args.lan = lan
  args.when_down = text(values.when_down) || 'hold'
  args.enabled = values.enabled === true
  for (const [key, [low, high]] of Object.entries(NUMBERS)) {
    const raw = text(values[key])
    if (!raw) continue
    const value = Number(raw)
    if (!Number.isInteger(value) || value < low || value > high) wrong(key, t('%s has to be a whole number from %s to %s, or empty.', fieldLabel(key), formatNumber(low), formatNumber(high)))
    else args[key] = value
  }
  return { args, errors }
}

/**
 * Adding or editing a hand-placed binding (design T79): every argument of
 * `bind` but `guard` has a control, the WAN and the LAN are picked from the
 * router's own paged lists - or typed - and Save is gated behind
 * `bind_check`, which writes nothing and says what it found.
 */
export function BindingEditor({ binding, open, onOpenChange, onSaved }: {
  binding: Binding | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: (id: string) => void
}) {
  const editing = binding !== null
  const returnFocus = useReturnFocus()
  const fields = useMemo(() => bindingFields(editing), [editing])
  const [values, setValues] = useState<Values>(() => (binding ? from(binding) : blank()))
  const [errors, setErrors] = useState<Record<string, Finding[]>>({})
  const form = useCheckThenWrite(
    (args: Record<string, unknown>) => wanbind.bindCheck(args as unknown as BindCheckArgs),
    (args: Record<string, unknown>) => wanbind.bind(args as unknown as BindArgs),
    { guard: wanbindGuard('bind') },
    {
      onWritten: (_reply, args) => {
        const id = String(args.id)
        toast.success(editing ? t('Binding %s saved.', id) : t('Binding %s written. The router has put its rule in.', id))
        onSaved(id)
      }
    }
  )
  const busy = form.phase === 'checking' || form.phase === 'saving'
  useUnsavedGuard(open && DIRTY_PHASES.includes(form.phase))
  const spec = ARGS['bm.wanbind'].bind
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

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const { args, errors: wrong } = bindArgsOf(values, editing, (key) => fields[key]?.label ?? key)
    setErrors(wrong)
    if (Object.keys(wrong).length) return
    await form.submit(args)
  }

  const picker = (key: 'wan' | 'lan') => (
    <PagedCombobox
      label={fields[key].label}
      value={text(values[key]) || null}
      valueLabel={text(values[key]) || undefined}
      onChange={(value) => change(key, value)}
      load={key === 'wan' ? loadWans() : loadLans()}
      freeText={typedOption}
      placeholder={key === 'wan' ? t('Choose the WAN') : t('The router works it out')}
      searchLabel={key === 'wan' ? t('Search the WANs') : t('Search the interfaces')}
      emptyText={(query) => (query ? t('Nothing on this router matches “%s”.', query) : t('The router lists nothing to choose from here.'))}
      disabled={busy}
    />
  )
  const withPickers = { ...fields, wan: { ...fields.wan, control: () => picker('wan') }, lan: { ...fields.lan, control: () => picker('lan') } }

  return (
    <Sheet open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <SheetContent side="right" onCloseAutoFocus={returnFocus} className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{editing ? t('Edit binding %s', binding.id) : t('Add a binding')}</SheetTitle>
          <SheetDescription>{t('One address, or one device, and the WAN it leaves by, written into the router’s own configuration. The router checks it before anything is written.')}</SheetDescription>
        </SheetHeader>
        <form className="flex flex-col gap-4 px-4 pb-4" onSubmit={(event) => void submit(event)} noValidate>
          <FieldsFromArgs spec={spec} fields={withPickers} values={values} onChange={change} mode={editing ? 'edit' : 'create'} omit={[...NEVER, ...advanced]} findings={errors} disabled={busy} />
          <details className="rounded-md border p-3" open={advanced.some((key) => key in errors) || undefined}>
            <summary className="cursor-pointer text-sm font-medium">{t('Advanced')}</summary>
            <FieldsFromArgs className="mt-3" spec={spec} fields={withPickers} values={values} onChange={change} mode={editing ? 'edit' : 'create'} omit={[...NEVER, ...BASIC_KEYS]} findings={errors} disabled={busy} />
          </details>
          {form.findings.length > 0 && <Findings findings={form.findings} />}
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
            <Button type="submit" disabled={busy} aria-busy={busy || undefined}>
              {form.phase === 'checking' ? t('Checking…') : form.phase === 'saving' ? t('Writing…') : editing ? t('Check and save') : t('Check and add')}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  )
}
