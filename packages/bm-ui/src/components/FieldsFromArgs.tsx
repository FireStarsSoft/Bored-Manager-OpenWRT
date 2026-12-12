import { useEffect, useId, useRef, useState } from 'react'

import { t } from '../i18n/t'
import { cn } from '../lib/utils'
import { Findings, type Finding } from './Findings'
import { Checkbox } from './ui/checkbox'
import { Input } from './ui/input'
import { Textarea } from './ui/textarea'

/** One method's argument template from `client.gen.ts`'s `ARGS` - the contract's `args`, `required`, `requiredOneOf`. */
export type ArgsSpec = {
  readonly args: Readonly<Record<string, string>>
  readonly required: readonly string[]
  readonly requiredOneOf: ReadonlyArray<readonly string[]>
}

export type FieldKind = 'text' | 'number' | 'secret' | 'toggle' | 'lines' | 'choice'

/** How a page wants one argument drawn - its words, and anything the contract type alone cannot say. */
export type FieldSpec = {
  label: string
  help?: string
  kind?: FieldKind
  options?: ReadonlyArray<{ value: string; label: string }>
  placeholder?: string
  /** Read-only once the record exists - an `id` is (the UI contract `FieldsFromArgs`). */
  fixedOnEdit?: boolean
  /**
   * The page's own control in this field's place - a picker over a list the
   * router pages (T78: the carrier). It draws its own label; the field keeps
   * its help and its findings under it, and its place in the contract's order.
   */
  control?: () => React.ReactNode
}

export type FieldValue = string | number | boolean | readonly string[] | null

/** One empty object for every form with no findings, so the default never looks like a new answer. */
const NO_FINDINGS: Readonly<Record<string, readonly Finding[]>> = {}

/** What a contract type draws as when the page does not say otherwise. */
export function kindOf(type: string | undefined): FieldKind {
  if (type === 'bool') return 'toggle'
  if (type === 'int' || type === 'double') return 'number'
  if (type === 'array') return 'lines'
  return 'text'
}

/**
 * A form built from the contract rather than from a hand list (design §6b,
 * the UI contract `FieldsFromArgs`): one control per argument of the method,
 * in the contract's own order, minus what the page omits (`guard` always -
 * `run()` adds it). A new argument in the contract is a new field here
 * without anybody remembering to add it; a field the page has no words for
 * still draws, under its wire name, so a missing label is visible rather
 * than a missing control. Findings sit under the field they are about, in
 * the router's words.
 */
export function FieldsFromArgs({
  spec,
  fields,
  values,
  onChange,
  mode,
  omit = ['guard'],
  findings = NO_FINDINGS,
  disabled = false,
  className
}: {
  spec: ArgsSpec
  fields: Readonly<Record<string, FieldSpec>>
  values: Readonly<Record<string, FieldValue>>
  onChange: (name: string, value: FieldValue) => void
  mode: 'create' | 'edit'
  omit?: readonly string[]
  findings?: Readonly<Record<string, readonly Finding[]>>
  disabled?: boolean
  className?: string
}) {
  const names = Object.keys(spec.args).filter((name) => !omit.includes(name))
  const label = (name: string) => fields[name]?.label ?? name
  const box = useRef<HTMLDivElement>(null)
  const answered = useRef(findings)
  // A check that came back with an error moves focus to the first field it
  // is about - the one the reader has to change - rather than leaving them on
  // the button that asked (web-design-guidelines: focus first error on submit).
  // Only an answer that ARRIVES does: a form opened with findings already in
  // hand does not take the focus, or scroll the page, as it draws (and the
  // development build's second run of every effect sees the same object).
  useEffect(() => {
    if (answered.current === findings) return
    answered.current = findings
    box.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }, [findings])
  return (
    <div ref={box} className={cn('grid gap-3', className)}>
      {spec.requiredOneOf
        .filter((group) => group.some((name) => names.includes(name)))
        .map((group) => (
          <p key={group.join('|')} className="text-sm text-muted-foreground">
            {t('Fill in at least one of: %s.', group.map(label).join(', '))}
          </p>
        ))}
      {names.map((name) => (
        <Field
          key={name}
          name={name}
          type={spec.args[name]}
          spec={fields[name] ?? { label: name }}
          value={values[name] ?? null}
          required={spec.required.includes(name)}
          readOnly={mode === 'edit' && (fields[name]?.fixedOnEdit ?? name === 'id')}
          findings={findings[name] ?? []}
          disabled={disabled}
          onChange={(value) => onChange(name, value)}
        />
      ))}
    </div>
  )
}

function Field({
  name,
  type,
  spec,
  value,
  required,
  readOnly,
  findings,
  disabled,
  onChange
}: {
  name: string
  type: string | undefined
  spec: FieldSpec
  value: FieldValue
  required: boolean
  readOnly: boolean
  findings: readonly Finding[]
  disabled: boolean
  onChange: (value: FieldValue) => void
}) {
  const id = useId()
  const kind = spec.kind ?? kindOf(type)
  const helpId = spec.help ? `${id}-help` : undefined
  const findingsId = findings.length ? `${id}-findings` : undefined
  const describedBy = [helpId, findingsId].filter(Boolean).join(' ') || undefined
  const invalid = findings.some((one) => one?.level === 'error') || undefined
  const common = { id, name, disabled, 'aria-describedby': describedBy, 'aria-invalid': invalid, 'aria-required': required || undefined }

  let control: React.ReactNode
  if (spec.control) {
    return (
      <div className="flex flex-col gap-1" data-field={name}>
        {spec.control()}
        {spec.help && (
          <p id={helpId} className="text-xs text-muted-foreground">
            {spec.help}
          </p>
        )}
        {findingsId && (
          <div id={findingsId}>
            <Findings findings={findings} />
          </div>
        )}
      </div>
    )
  } else if (kind === 'toggle') {
    return (
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="flex min-h-8 cursor-pointer items-center gap-2 text-sm font-medium pointer-coarse:min-h-[44px]">
          <Checkbox {...common} checked={value === true} disabled={disabled || readOnly} onCheckedChange={(next) => onChange(next === true)} />
          {spec.label}
        </label>
        {spec.help && (
          <p id={helpId} className="pl-6 text-xs text-muted-foreground">
            {spec.help}
          </p>
        )}
        {findingsId && (
          <div id={findingsId} className="pl-6">
            <Findings findings={findings} />
          </div>
        )}
      </div>
    )
  } else if (kind === 'lines') {
    control = <LinesBox common={common} value={value} readOnly={readOnly} placeholder={spec.placeholder} onChange={onChange} />
  } else if (kind === 'choice') {
    control = (
      <select
        {...common}
        value={typeof value === 'string' ? value : ''}
        disabled={disabled || readOnly}
        onChange={(event) => onChange(event.target.value)}
        className="h-8 w-full rounded-lg border border-input bg-field px-2 text-sm text-foreground"
      >
        {!required && <option value="">{t('Not set')}</option>}
        {(spec.options ?? []).map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    )
  } else {
    const text = value === null || value === undefined ? '' : String(value)
    control = (
      <Input
        {...common}
        type={kind === 'secret' ? 'password' : kind === 'number' ? 'number' : 'text'}
        inputMode={kind === 'number' ? 'numeric' : undefined}
        autoComplete={kind === 'secret' ? 'new-password' : 'off'}
        spellCheck={false}
        value={text}
        readOnly={readOnly}
        required={required}
        placeholder={spec.placeholder}
        onChange={(event) => {
          const raw = event.target.value
          onChange(kind === 'number' ? (raw.trim() === '' ? null : Number(raw)) : raw)
        }}
        className={cn(kind === 'number' && 'tabular-nums', readOnly && 'bg-muted')}
      />
    )
  }

  return (
    <div className="flex flex-col gap-1" data-field={name}>
      <div className="flex items-baseline gap-2">
        <label htmlFor={id} className="text-sm font-medium">
          {spec.label}
        </label>
        {/* Said to a screen reader by aria-required on the control itself. */}
        {required && (
          <span aria-hidden="true" className="text-xs text-muted-foreground">
            {t('required')}
          </span>
        )}
      </div>
      {control}
      {spec.help && (
        <p id={helpId} className="text-xs text-muted-foreground">
          {spec.help}
        </p>
      )}
      {findingsId && (
        <div id={findingsId}>
          <Findings findings={findings} />
        </div>
      )}
    </div>
  )
}

const linesOf = (text: string): string[] =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)

/**
 * A list, one item a line. What is typed stays exactly as typed - a new line,
 * a space before the next word - and what goes back to the form is its lines,
 * trimmed, empty ones left out. (T76 handed the trimmed lines straight back to
 * the box, so every keystroke that ended in a newline or a space was undone.)
 * A value that changes from outside - a form reset, "Sized for this router" -
 * replaces the text.
 */
function LinesBox({
  common,
  value,
  readOnly,
  placeholder,
  onChange
}: {
  common: React.ComponentProps<'textarea'>
  value: FieldValue
  readOnly: boolean
  placeholder?: string
  onChange: (value: FieldValue) => void
}) {
  const outside = Array.isArray(value) ? value.join('\n') : typeof value === 'string' ? value : ''
  const [text, setText] = useState(outside)
  useEffect(() => {
    setText((typed) => (linesOf(typed).join('\n') === linesOf(outside).join('\n') ? typed : outside))
  }, [outside])
  return (
    <Textarea
      {...common}
      value={text}
      readOnly={readOnly}
      rows={4}
      placeholder={placeholder}
      onChange={(event) => {
        setText(event.target.value)
        onChange(linesOf(event.target.value))
      }}
      className="font-mono text-sm"
    />
  )
}
