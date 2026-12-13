import type { PoolAddArgs, PoolCheckArgs, PoolSetArgs } from '@contract/bm-pppoe.args.gen'
import { useMemo, useState, type FormEvent } from 'react'
import { toast } from 'sonner'

import { ARGS, pppoe } from '../../api/client.gen'
import { ask } from '../../api/run'
import { compressVlans, parseMembers, vlansOf, type Pool } from '../../app/pools'
import { pppoeGuard } from '../../app/pppoe'
import { findingsIn, useCheckThenWrite } from '../../app/useCheckThenWrite'
import { useReturnFocus } from '../../app/useReturnFocus'
import { DIRTY_PHASES, useUnsavedGuard } from '../../app/useUnsavedGuard'
import { FieldsFromArgs, type FieldValue } from '../../components/FieldsFromArgs'
import { Findings } from '../../components/Findings'
import { Notice } from '../../components/Notice'
import { PagedCombobox } from '../../components/PagedCombobox'
import { Button } from '../../components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '../../components/ui/sheet'
import { t } from '../../i18n/t'
import { BASIC_KEYS, NEVER, poolFields, WRITE_KEYS } from './poolFields'

type Values = Record<string, FieldValue>

/** A new pool's starting values: every key of the verb, blank or the daemon's default. */
function blank(): Values {
  return { id: '', mode: 'multi', carrier_mode: 'vlan', mac_mode: 'auto', ipv6: 'auto', peerdns: true, masq: true, mtu_fix: true, lan_forward: true, members: [] }
}

/**
 * The editor's starting values for a pool the router holds: its settings, the
 * VLANs of its members written back as ranges, and NEVER a credential - the
 * account and password boxes start empty, and an empty one keeps what the
 * router holds (`bm/pppoe/model/record.uc` `mergeSpec`).
 */
function from(pool: Pool, vlans: readonly number[]): Values {
  const values: Values = {}
  for (const [key, value] of Object.entries(pool.spec)) {
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') values[key] = value
    else if (Array.isArray(value)) values[key] = value.map(String)
  }
  values.members = vlans.length ? [compressVlans(vlans)] : []
  values.username = ''
  values.password = ''
  return values
}

/** The form's values as the verb's arguments: numbers as numbers, members as rows, empty optional text left out. */
function argsOf(values: Values, editing: boolean, direct: boolean): { args: Record<string, unknown>; memberErrors: string[] } {
  const args: Record<string, unknown> = {}
  let memberErrors: string[] = []
  const types = (editing ? ARGS['bm.pppoe'].pool_set : ARGS['bm.pppoe'].pool_add).args as Readonly<Record<string, string>>
  for (const [key, type] of Object.entries(types)) {
    if (NEVER.includes(key)) continue
    const value = values[key]
    if (key === 'members') {
      const text = Array.isArray(value) ? value.join('\n') : ''
      const parsed = parseMembers(text, direct)
      memberErrors = parsed.errors
      if (!editing || text.trim()) args.members = parsed.rows
      continue
    }
    if (value === null || value === undefined) continue
    if (type === 'int') {
      if (value === '' ) continue
      args[key] = Number(value)
    } else if (type === 'bool') args[key] = value === true
    else if (type === 'array') args[key] = (Array.isArray(value) ? value : String(value).split('\n')).map((one) => String(one).trim()).filter(Boolean)
    else if (typeof value === 'string') {
      if ((key === 'username' || key === 'password') && !value) continue
      args[key] = value
    }
  }
  return { args, memberErrors }
}

/**
 * Creating or editing a pool (design T78): every argument of `pool_add` /
 * `pool_set` but `guard` and `source` becomes a field (`FieldsFromArgs`), the
 * carrier is chosen from the router's own paged list, and Save is gated behind
 * `pool_check` the way the daemon gates it. The settings a pool is first made
 * with are drawn open; the rest sit under "More settings", in the DOM, so every
 * argument has its control whether or not it is open.
 */
export function PoolEditor({ pool, memberInfo, open, onOpenChange, onSaved }: {
  pool: Pool | null
  memberInfo?: Parameters<typeof vlansOf>[0]
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: (id: string) => void
}) {
  const editing = pool !== null
  const returnFocus = useReturnFocus()
  const fields = useMemo(() => poolFields(editing), [editing])
  const [values, setValues] = useState<Values>(() => (pool ? from(pool, vlansOf(memberInfo)) : blank()))
  const [memberErrors, setMemberErrors] = useState<string[]>([])
  const spec = editing ? ARGS['bm.pppoe'].pool_set : ARGS['bm.pppoe'].pool_add
  // One form for two verbs: the arguments are built from the contract's own
  // template (`argsOf`), so they are handed to whichever verb this form is for.
  const form = useCheckThenWrite(
    (args: Record<string, unknown>) => pppoe.poolCheck(args as unknown as PoolCheckArgs),
    (args: Record<string, unknown>) => (editing ? pppoe.poolSet(args as unknown as PoolSetArgs) : pppoe.poolAdd(args as unknown as PoolAddArgs)),
    { guard: pppoeGuard(editing ? 'pool_set' : 'pool_add') },
    {
      // This warning concerns other pools. Keep it visible before reload can
      // cut their connections; proceed() uses the spec that produced it.
      hold: (reply) => findingsIn(reply).some((one) => one.level === 'warning' &&
        typeof one.label === 'string' && one.label.startsWith('Reloading shared carrier ')),
      onWritten: (_reply, args) => {
        toast.success(editing ? t('Pool %s written.', String(args.id)) : t('Pool %s created.', String(args.id)))
        onSaved(String(args.id))
      }
    }
  )
  const direct = values.carrier_mode === 'direct'
  const advanced = Object.keys(spec.args).filter((key) => !BASIC_KEYS.includes(key) && !NEVER.includes(key) && !WRITE_KEYS.includes(key))
  const settings = Object.keys(spec.args).filter((key) => !WRITE_KEYS.includes(key))
  useUnsavedGuard(open && DIRTY_PHASES.includes(form.phase))
  // What the members box got wrong, said under the box itself and taking the
  // focus there (web-design-guidelines: errors inline, focus the first).
  const fieldErrors = useMemo(
    () => (memberErrors.length ? { members: memberErrors.map((label) => ({ level: 'error', label, detail: '' })) } : undefined),
    [memberErrors]
  )

  function change(name: string, value: FieldValue) {
    setValues((before) => ({ ...before, [name]: value }))
    form.touch()
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const { args, memberErrors: errors } = argsOf(values, editing, direct)
    setMemberErrors(errors)
    if (errors.length) return
    await form.submit(args)
  }

  const carrierControl = (
    <PagedCombobox
      label={fields.carrier.label}
      value={typeof values.carrier === 'string' && values.carrier ? values.carrier : null}
      valueLabel={typeof values.carrier === 'string' ? values.carrier : undefined}
      onChange={(value) => change('carrier', value)}
      load={async ({ filter, offset, limit }) => {
        const answer = await ask(pppoe.carriers, { filter, offset, limit, sort: 'name' })
        if (!answer.ok) return answer
        return {
          ok: true,
          data: {
            options: (answer.data.carriers ?? []).map((one) => ({ value: one.name, label: one.name, hint: one.up ? one.macaddr : t('down') })),
            total: typeof answer.data.filtered === 'number' ? answer.data.filtered : (answer.data.total ?? null)
          }
        }
      }}
      placeholder={t('Choose the carrier')}
      searchLabel={t('Search the carriers')}
      emptyText={(query) => (query ? t('No device on this router matches “%s”.', query) : t('This router reports no device to dial over.'))}
      disabled={form.phase === 'checking' || form.phase === 'saving'}
    />
  )
  const withCarrier = { ...fields, carrier: { ...fields.carrier, control: () => carrierControl } }
  const busy = form.phase === 'checking' || form.phase === 'saving'

  return (
    <Sheet open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <SheetContent side="right" onCloseAutoFocus={returnFocus} className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{editing ? t('Edit pool %s', pool.label) : t('Create a pool')}</SheetTitle>
          <SheetDescription>
            {t('The router checks the pool before anything is written; what it finds is said here, and Save waits for a pool it would take.')}
          </SheetDescription>
        </SheetHeader>
        <form className="flex flex-col gap-4 px-4 pb-4" onSubmit={(event) => void submit(event)} noValidate>
          <FieldsFromArgs
            spec={spec}
            fields={withCarrier}
            values={values}
            onChange={change}
            mode={editing ? 'edit' : 'create'}
            omit={[...NEVER, ...advanced, ...WRITE_KEYS]}
            findings={fieldErrors}
            disabled={busy}
          />
          <details className="rounded-md border p-3">
            <summary className="cursor-pointer text-sm font-medium">{t('More settings')}</summary>
            <FieldsFromArgs
              className="mt-3"
              spec={spec}
              fields={withCarrier}
              values={values}
              onChange={change}
              mode={editing ? 'edit' : 'create'}
              omit={[...NEVER, ...BASIC_KEYS, ...WRITE_KEYS]}
              disabled={busy}
            />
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
          {WRITE_KEYS.some((key) => key in spec.args) && (
            <FieldsFromArgs spec={spec} fields={withCarrier} values={values} onChange={change} mode={editing ? 'edit' : 'create'} omit={settings} disabled={busy} />
          )}
          <SheetFooter className="flex-row justify-end gap-2 p-0">
            <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
              {t('Cancel')}
            </Button>
            {form.phase === 'confirm' ? (
              <Button type="button" onClick={() => void form.proceed()}>
                {t('Apply with possible interruption')}
              </Button>
            ) : (
              <Button type="submit" disabled={busy} aria-busy={busy || undefined}>
                {form.phase === 'checking' ? t('Checking…') : form.phase === 'saving' ? t('Writing…') : editing ? t('Check and write') : t('Check and create')}
              </Button>
            )}
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  )
}
