import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { wanOptions } from '../pages/gallery/sources'
import { intersect } from '../test/observers'
import { PagedCombobox } from './PagedCombobox'

async function settle(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

function Picker({ load, onChange = () => undefined, value = null, valueLabel }: { load: ReturnType<typeof wanOptions>; onChange?: (value: string) => void; value?: string | null; valueLabel?: string }) {
  return (
    <PagedCombobox
      label="WAN"
      value={value}
      valueLabel={valueLabel}
      onChange={onChange}
      load={load}
      placeholder="Choose a WAN"
      searchLabel="Search the WANs"
      emptyText={(query) => `No WAN matches "${query}"`}
    />
  )
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
})

describe('PagedCombobox', () => {
  it('loads the next page when the load-more sentinel scrolls into view', async () => {
    const load = vi.fn(wanOptions(500))
    render(<Picker load={load} />)
    fireEvent.click(screen.getByRole('combobox', { name: /WAN/ }))
    await settle()
    expect(screen.getAllByRole('option')).toHaveLength(51)
    const sentinel = screen.getByText('Load more (50 of 500 shown)')
    expect(intersect(sentinel)).toBeGreaterThan(0)
    await settle()
    expect(load).toHaveBeenLastCalledWith({ filter: '', offset: 50, limit: 50 })
    expect(screen.getByText('Load more (100 of 500 shown)')).toBeInTheDocument()
  })

  it('is complete from the keyboard: opens on ArrowDown, filters as typed, loads more and chooses with Enter', async () => {
    const load = vi.fn(wanOptions(500))
    const onChange = vi.fn()
    render(<Picker load={load} onChange={onChange} />)
    const trigger = screen.getByRole('combobox', { name: /WAN/ })
    trigger.focus()
    fireEvent.keyDown(trigger, { key: 'ArrowDown' })
    await settle()
    const search = screen.getByLabelText('Search the WANs')
    fireEvent.change(search, { target: { value: 'wan4' } })
    await settle(250)
    expect(load).toHaveBeenLastCalledWith({ filter: 'wan4', offset: 0, limit: 50 })
    // wan4, wan40-wan49, wan400-wan499: 111 match, 50 shown
    expect(screen.getByText('Load more (50 of 111 shown)')).toBeInTheDocument()
    fireEvent.keyDown(search, { key: 'End' })
    fireEvent.keyDown(search, { key: 'Enter' })
    await settle()
    expect(load).toHaveBeenLastCalledWith({ filter: 'wan4', offset: 50, limit: 50 })
    fireEvent.keyDown(search, { key: 'Home' })
    fireEvent.keyDown(search, { key: 'Enter' })
    expect(onChange).toHaveBeenCalledWith('wan4', expect.objectContaining({ value: 'wan4' }))
  })

  it('says so when nothing matches the query', async () => {
    render(<Picker load={wanOptions(500)} />)
    fireEvent.click(screen.getByRole('combobox', { name: /WAN/ }))
    await settle()
    fireEvent.change(screen.getByLabelText('Search the WANs'), { target: { value: 'eth' } })
    await settle(250)
    expect(screen.getByRole('status')).toHaveTextContent('No WAN matches "eth"')
  })

  it('shows a chosen value that is not on a loaded page', () => {
    render(<Picker load={wanOptions(500)} value="wan777" valueLabel="wan777 (pppoe-z9)" />)
    expect(screen.getByRole('combobox', { name: /WAN wan777 \(pppoe-z9\)/ })).toBeInTheDocument()
  })

  it('offers a name the router does not list when the page takes typed values, and hands it back as typed (T79)', async () => {
    const onChange = vi.fn()
    render(
      <PagedCombobox
        label="Carrier"
        value={null}
        onChange={onChange}
        load={async () => ({ ok: true, data: { options: [{ value: 'eth1', label: 'eth1' }], total: 1 } })}
        freeText={(query) => ({ value: query, label: `Use “${query}”` })}
        placeholder="Choose the carrier"
        searchLabel="Search the carriers"
        emptyText={() => 'Nothing'}
      />
    )
    fireEvent.click(screen.getByRole('combobox', { name: /Carrier/ }))
    await settle()
    fireEvent.change(screen.getByLabelText('Search the carriers'), { target: { value: 'eth9' } })
    await settle(250)
    fireEvent.click(screen.getByRole('option', { name: 'Use “eth9”' }))
    expect(onChange).toHaveBeenCalledWith('eth9', expect.objectContaining({ value: 'eth9' }))
  })

  it('says above its options that the list is not the whole router yet (T79)', async () => {
    render(<Picker load={async () => ({ ok: true, data: { options: [{ value: 'wan1', label: 'wan1' }], total: 1, notice: 'The router has read 350 of 5,000 interfaces so far - this list may be short.' } })} />)
    fireEvent.click(screen.getByRole('combobox', { name: /WAN/ }))
    await settle()
    expect(screen.getByText('The router has read 350 of 5,000 interfaces so far - this list may be short.')).toBeInTheDocument()
  })
})
