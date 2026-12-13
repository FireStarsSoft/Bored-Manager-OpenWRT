import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import wanbind from '../../../contract/bm.wanbind.json'
import { FieldsFromArgs, kindOf, type ArgsSpec } from './FieldsFromArgs'

/** `bm.wanbind bind` as the contract states it - the template T79's editor is built from. */
const bind = wanbind.methods.bind as unknown as ArgsSpec

describe('FieldsFromArgs', () => {
  it('draws one control per argument of bm.wanbind bind, guard left out, each named by the page', () => {
    const names = Object.keys(bind.args)
    expect(names).toContain('guard')
    const fields = Object.fromEntries(names.map((name) => [name, { label: `Label for ${name}` }]))
    render(<FieldsFromArgs spec={bind} fields={fields} values={{}} onChange={() => undefined} mode="create" />)
    for (const name of names.filter((one) => one !== 'guard')) {
      expect(screen.getByLabelText(new RegExp(`^Label for ${name}\\b`))).toBeInTheDocument()
    }
    expect(screen.queryByLabelText(/Label for guard/)).not.toBeInTheDocument()
    expect(document.querySelectorAll('[data-field], button[role="checkbox"]')).toHaveLength(names.length - 1)
  })

  it('draws an argument the page has no words for under its wire name, rather than dropping it', () => {
    render(<FieldsFromArgs spec={bind} fields={{}} values={{}} onChange={() => undefined} mode="create" />)
    expect(screen.getByLabelText(/^when_down/)).toBeInTheDocument()
  })

  it('keeps the id read-only on edit, and a field the check flagged points at its findings', () => {
    render(
      <FieldsFromArgs
        spec={bind}
        fields={{ id: { label: 'Binding id' }, ip: { label: 'Address' } }}
        values={{ id: 'b1', ip: '192.168.1.20' }}
        onChange={() => undefined}
        mode="edit"
        findings={{ ip: [{ level: 'error', label: 'Another binding already has 192.168.1.20' }] }}
      />
    )
    expect(screen.getByLabelText('Binding id')).toHaveAttribute('readonly')
    const ip = screen.getByLabelText('Address')
    expect(ip).toHaveAttribute('aria-invalid', 'true')
    const described = document.getElementById(ip.getAttribute('aria-describedby') ?? '')
    expect(described).toHaveTextContent('Another binding already has 192.168.1.20')
  })

  it('reads each contract type as its control, and a number field hands back a number', () => {
    expect([kindOf('bool'), kindOf('int'), kindOf('array'), kindOf('string')]).toEqual(['toggle', 'number', 'lines', 'text'])
    const onChange = vi.fn()
    render(<FieldsFromArgs spec={bind} fields={{ pref: { label: 'Priority' } }} values={{ pref: 20000 }} onChange={onChange} mode="create" />)
    fireEvent.change(screen.getByLabelText('Priority'), { target: { value: '20010' } })
    expect(onChange).toHaveBeenCalledWith('pref', 20010)
  })

  it('never shows a secret: a secret field is a password input that starts from what the page passed', () => {
    const spec: ArgsSpec = { args: { username: 'string', password: 'string' }, required: [], requiredOneOf: [] }
    render(
      <FieldsFromArgs
        spec={spec}
        fields={{ password: { label: 'Password', kind: 'secret', placeholder: 'Unchanged - type to replace it' } }}
        values={{ password: '' }}
        onChange={() => undefined}
        mode="edit"
      />
    )
    const password = screen.getByLabelText('Password')
    expect(password).toHaveAttribute('type', 'password')
    expect(password).toHaveValue('')
    expect(password).toHaveAttribute('autocomplete', 'new-password')
  })

  it('moves focus to the first field a check refused when the answer arrives - and not when a form opens with findings in hand', () => {
    const fields = { name: { label: 'Name' }, ip: { label: 'Address' } }
    const refused = { ip: [{ level: 'error', label: 'Another binding already has 192.168.1.20' }] }
    const { rerender, unmount } = render(<FieldsFromArgs spec={bind} fields={fields} values={{}} onChange={() => undefined} mode="create" />)
    expect(screen.getByLabelText('Address')).not.toHaveFocus()
    rerender(<FieldsFromArgs spec={bind} fields={fields} values={{}} onChange={() => undefined} mode="create" findings={refused} />)
    expect(screen.getByLabelText('Address')).toHaveFocus()
    unmount()
    render(<FieldsFromArgs spec={bind} fields={fields} values={{}} onChange={() => undefined} mode="create" findings={refused} />)
    expect(screen.getByLabelText('Address')).not.toHaveFocus()
  })

  it('names the one-of groups the contract requires', () => {
    render(<FieldsFromArgs spec={{ args: { ip: 'string', mac: 'string' }, required: [], requiredOneOf: [['ip', 'mac']] }} fields={{ ip: { label: 'Address' }, mac: { label: 'Device' } }} values={{}} onChange={() => undefined} mode="create" />)
    expect(screen.getByText('Fill in at least one of: Address, Device.')).toBeInTheDocument()
  })

  it('keeps what is typed in a lines box - a new line, a trailing space - and hands back its lines, trimmed (T78)', () => {
    const spec: ArgsSpec = { args: { dns: 'array' }, required: [], requiredOneOf: [] }
    const fields = { dns: { label: 'DNS servers' } }
    const onChange = vi.fn()
    const { rerender } = render(<FieldsFromArgs spec={spec} fields={fields} values={{ dns: ['1.1.1.1'] }} onChange={onChange} mode="create" />)
    const box = screen.getByLabelText('DNS servers')
    fireEvent.change(box, { target: { value: '1.1.1.1\n' } })
    expect(onChange).toHaveBeenLastCalledWith('dns', ['1.1.1.1'])
    // The form hands the trimmed lines back, as a real one does; the new line stays.
    rerender(<FieldsFromArgs spec={spec} fields={fields} values={{ dns: ['1.1.1.1'] }} onChange={onChange} mode="create" />)
    expect(box).toHaveValue('1.1.1.1\n')
    fireEvent.change(box, { target: { value: '1.1.1.1\n8.8.8.8 ' } })
    expect(onChange).toHaveBeenLastCalledWith('dns', ['1.1.1.1', '8.8.8.8'])
    expect(box).toHaveValue('1.1.1.1\n8.8.8.8 ')
    // A value that changes from outside - a reset, "Sized for this router" - replaces the text.
    rerender(<FieldsFromArgs spec={spec} fields={fields} values={{ dns: ['9.9.9.9'] }} onChange={onChange} mode="create" />)
    expect(box).toHaveValue('9.9.9.9')
  })
})
