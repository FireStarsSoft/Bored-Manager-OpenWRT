import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Asked } from '../api/run'
import { usePagedSource, type Page, type PageFetch, type PageQuery } from '../app/usePagedSource'
import { sessionRows, sessionSource, type SessionRow, type SourceShape } from '../pages/gallery/sources'
import { PagedTable, type Column } from './PagedTable'

const COLUMNS: ReadonlyArray<Column<SessionRow>> = [
  { id: 'section', header: 'Section', sortKey: 'section', cell: (row) => row.section, titleOf: (row) => row.section },
  { id: 'status', header: 'Status', sortKey: 'status', cell: (row) => row.status },
  { id: 'vlan', header: 'VLAN', sortKey: 'vlan', numeric: true, cell: (row) => row.vlan, priority: 3 }
]

function Table({ fetchPage, onOpen }: { fetchPage: PageFetch<SessionRow>; onOpen?: (row: SessionRow) => void }) {
  const source = usePagedSource(fetchPage, { pageSize: 50 })
  return (
    <PagedTable
      source={source}
      columns={COLUMNS}
      rowKey={(row) => row.section}
      rowLabel={(row) => row.section}
      caption="Sessions"
      filterLabel="Filter sessions"
      empty={{ title: 'No sessions yet', sentence: 'Create a pool to see its sessions here.' }}
      onOpen={onOpen}
    />
  )
}

const ROWS = sessionRows(1200)

async function settle(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

function bodyRows() {
  return within(screen.getByRole('table')).getAllByRole('row').slice(1)
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
})

describe('PagedTable', () => {
  it('pages through a 1200-row source fifty at a time, asking the router for each page', async () => {
    const fetchPage = vi.fn(sessionSource(ROWS))
    render(<Table fetchPage={fetchPage} />)
    await settle()
    expect(screen.getByText('1–50 of 1,200')).toBeInTheDocument()
    expect(bodyRows()).toHaveLength(50)
    expect(bodyRows()[0]).toHaveTextContent('pool-a_0001')

    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    await settle()
    expect(screen.getByText('51–100 of 1,200')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    await settle()
    expect(screen.getByText('101–150 of 1,200')).toBeInTheDocument()
    expect(bodyRows()[0]).toHaveTextContent('pool-b_0101')

    const offsets = fetchPage.mock.calls.map(([query]) => (query as PageQuery).offset)
    expect(offsets).toEqual([0, 50, 100])
    for (const [query] of fetchPage.mock.calls) expect((query as PageQuery).limit).toBe(50)
  })

  it('drops a reply that arrives after a newer question was asked', async () => {
    const answers: Array<(page: Asked<Page<SessionRow>>) => void> = []
    const fetchPage = vi.fn((_query: PageQuery) => new Promise<Asked<Page<SessionRow>>>((resolve) => answers.push(resolve)))
    render(<Table fetchPage={fetchPage} />)
    await settle()
    fireEvent.change(screen.getByLabelText('Filter sessions'), { target: { value: 'pool-b' } })
    await settle(250)
    expect(fetchPage).toHaveBeenCalledTimes(2)
    const page = (rows: SessionRow[]): Asked<Page<SessionRow>> => ({
      ok: true,
      data: { rows, total: 1200, matching: rows.length, capped: false, read: true, auditing: null, sort: '' }
    })
    await act(async () => {
      answers[1](page(ROWS.filter((row) => row.pool === 'pool-b').slice(0, 50)))
    })
    await act(async () => {
      answers[0](page(ROWS.slice(0, 50)))
    })
    expect(bodyRows()[0]).toHaveTextContent('pool-b_0002')
  })

  it('says how many rows match the filter, and sends it to the router rather than filtering here', async () => {
    const fetchPage = vi.fn(sessionSource(ROWS))
    render(<Table fetchPage={fetchPage} />)
    await settle()
    fireEvent.change(screen.getByLabelText('Filter sessions'), { target: { value: 'pool-c' } })
    await settle(250)
    expect(screen.getByText(/400 of 1,200 rows match the filter/)).toBeInTheDocument()
    expect((fetchPage.mock.calls.at(-1)?.[0] as PageQuery).filter).toBe('pool-c')
  })

  async function noticeOf(shape: SourceShape) {
    render(<Table fetchPage={sessionSource(ROWS, shape)} />)
    await settle()
  }

  it('shows the capped notice', async () => {
    await noticeOf({ capped: true })
    expect(screen.getByText(/listed the first 50 rows and did not say how many more there are/)).toBeInTheDocument()
  })

  it('shows the read:false notice', async () => {
    await noticeOf({ outcome: 'not-read' })
    expect(screen.getByText(/Not read yet - the daemon has not read this list/)).toBeInTheDocument()
  })

  it('shows the auditing notice', async () => {
    await noticeOf({ auditing: true })
    expect(screen.getByText(/still checking this list against the kernel \(312 of 1,200 done\)/)).toBeInTheDocument()
  })

  it('draws a list the daemon has not read as not read, never as an empty list', async () => {
    render(<Table fetchPage={sessionSource(ROWS, { outcome: 'not-read' })} />)
    await settle()
    expect(screen.queryByText('No sessions yet')).not.toBeInTheDocument()
    expect(screen.getByText('Not read - the current state is unavailable.')).toBeInTheDocument()
  })

  it('shows the empty state, and a way out of a filter that matches nothing', async () => {
    const { unmount } = render(<Table fetchPage={sessionSource([])} />)
    await settle()
    expect(screen.getByText('No sessions yet')).toBeInTheDocument()
    unmount()
    render(<Table fetchPage={sessionSource(ROWS)} />)
    await settle()
    fireEvent.change(screen.getByLabelText('Filter sessions'), { target: { value: 'no-such-row' } })
    await settle(250)
    expect(screen.getByText('No rows match “no-such-row”.')).toBeInTheDocument()
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear the filter' }).at(-1)!)
    await settle(250)
    expect(screen.getByText('1–50 of 1,200')).toBeInTheDocument()
  })

  it('shows a failure with Retry, and asks again when it is pressed', async () => {
    const fetchPage = vi.fn(sessionSource(ROWS, { outcome: 'fails' }))
    render(<Table fetchPage={fetchPage} />)
    await settle()
    expect(screen.getByRole('alert')).toHaveTextContent('The router did not answer. The connection may have gone.')
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    await settle()
    expect(fetchPage).toHaveBeenCalledTimes(2)
  })

  it('sorts on the router: a header press sends key, then -key, and marks aria-sort', async () => {
    const fetchPage = vi.fn(sessionSource(ROWS))
    render(<Table fetchPage={fetchPage} />)
    await settle()
    const header = screen.getByRole('columnheader', { name: /Section/ })
    fireEvent.click(within(header).getByRole('button'))
    await settle()
    expect((fetchPage.mock.calls.at(-1)?.[0] as PageQuery).sort).toBe('section')
    expect(header).toHaveAttribute('aria-sort', 'ascending')
    fireEvent.click(within(header).getByRole('button'))
    await settle()
    expect((fetchPage.mock.calls.at(-1)?.[0] as PageQuery).sort).toBe('-section')
    expect(header).toHaveAttribute('aria-sort', 'descending')
  })

  it('moves between rows with the arrow keys and opens one with Enter', async () => {
    const onOpen = vi.fn()
    render(<Table fetchPage={sessionSource(ROWS)} onOpen={onOpen} />)
    await settle()
    const rows = bodyRows()
    expect(rows[0]).toHaveAttribute('tabindex', '0')
    expect(rows[1]).toHaveAttribute('tabindex', '-1')
    rows[0].focus()
    fireEvent.keyDown(rows[0], { key: 'ArrowDown' })
    await settle(20)
    expect(bodyRows()[1]).toHaveAttribute('tabindex', '0')
    fireEvent.keyDown(bodyRows()[1], { key: 'Enter' })
    expect(onOpen).toHaveBeenCalledWith(expect.objectContaining({ section: 'pool-b_0002' }))
  })

  it('hands a row action the menu button it was chosen from, so a dialog it opens can give focus back to it (T78)', async () => {
    const onSelect = vi.fn()
    function WithActions() {
      const source = usePagedSource(sessionSource(ROWS.slice(0, 3)), { pageSize: 50 })
      return (
        <PagedTable
          source={source}
          columns={COLUMNS}
          rowKey={(row) => row.section}
          rowLabel={(row) => row.section}
          caption="Sessions"
          filterLabel="Filter sessions"
          empty={{ title: 'No sessions yet' }}
          rowActions={() => [{ label: 'Stop…', onSelect }]}
        />
      )
    }
    render(<WithActions />)
    await settle()
    const trigger = screen.getByRole('button', { name: 'Actions for pool-b_0002' })
    fireEvent.keyDown(trigger, { key: 'Enter' })
    await settle()
    fireEvent.click(screen.getByRole('menuitem', { name: 'Stop…' }))
    await settle()
    expect(onSelect).toHaveBeenCalledWith(expect.objectContaining({ section: 'pool-b_0002' }), trigger)
  })

  it('draws no filter box for a list the router cannot filter (T79)', async () => {
    function Unfiltered() {
      const source = usePagedSource(sessionSource(ROWS.slice(0, 3)), { pageSize: 50 })
      return <PagedTable source={source} columns={COLUMNS} rowKey={(row) => row.section} rowLabel={(row) => row.section} caption="Events" empty={{ title: 'Nothing yet' }} />
    }
    render(<Unfiltered />)
    await settle()
    expect(bodyRows()).toHaveLength(3)
    expect(screen.queryByRole('searchbox')).toBeNull()
  })

  it('does not open a row when one of its actions is chosen from the menu (T79)', async () => {
    const onSelect = vi.fn()
    const onOpen = vi.fn()
    function Both() {
      const source = usePagedSource(sessionSource(ROWS.slice(0, 3)), { pageSize: 50 })
      return (
        <PagedTable
          source={source}
          columns={COLUMNS}
          rowKey={(row) => row.section}
          rowLabel={(row) => row.section}
          caption="Sessions"
          filterLabel="Filter sessions"
          empty={{ title: 'No sessions yet' }}
          rowActions={() => [{ label: 'Stop…', onSelect }]}
          onOpen={onOpen}
        />
      )
    }
    render(<Both />)
    await settle()
    fireEvent.keyDown(screen.getByRole('button', { name: 'Actions for pool-a_0001' }), { key: 'Enter' })
    await settle()
    fireEvent.click(screen.getByRole('menuitem', { name: 'Stop…' }))
    await settle()
    expect(onSelect).toHaveBeenCalledTimes(1)
    expect(onOpen).not.toHaveBeenCalled()
    fireEvent.click(bodyRows()[0])
    expect(onOpen).toHaveBeenCalledWith(expect.objectContaining({ section: 'pool-a_0001' }))
  })
})
