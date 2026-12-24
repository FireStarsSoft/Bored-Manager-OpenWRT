import { useVirtualizer } from '@tanstack/react-virtual'
import { MoreHorizontal } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'

import type { PagedSource } from '../app/usePagedSource'
import { t } from '../i18n/t'
import { cn } from '../lib/utils'
import { FilterBox, HeaderCell, PageNotices, Pager } from './PagedTableParts'
import { Empty, ErrorState } from './states'
import { Notice } from './Notice'
import { Button } from './ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from './ui/dropdown-menu'
import { Skeleton } from './ui/skeleton'

export type Column<Row> = {
  id: string
  header: string
  cell: (row: Row) => React.ReactNode
  /** The router's sort key for this column; a column without one is not sortable. */
  sortKey?: string
  /** A number: right-aligned, tabular figures (the UI contract). */
  numeric?: boolean
  /** An identifier that can be long: truncated, with the whole of it as the cell's title. */
  titleOf?: (row: Row) => string
  /** 1 is always shown; 2 from 640 px; 3 from 1024 px - how a table collapses to 360 px (§5). */
  priority?: 1 | 2 | 3
}

/** `from` is the row's menu button: a dialog the action opens gives focus back to it when it closes (the menu item is gone by then). */
export type RowAction<Row> = { label: string; onSelect: (row: Row, from: HTMLElement | null) => void; destructive?: boolean; disabled?: boolean }

/** Past this many rows on a page, only the rows in view are in the document. */
export const VIRTUAL_FROM = 50
const ROW_HEIGHT = 36

const PRIORITY: Record<1 | 2 | 3, string> = { 1: '', 2: 'hidden sm:table-cell', 3: 'hidden lg:table-cell' }

/**
 * A list the router pages (the UI contract `PagedTable`): loading as skeleton
 * rows of a real row's height, rows, empty (what would fill it, and the
 * action), an error (the sentence and Retry), filtered ("12 of 512 rows
 * match"), and the capped, not-read and auditing notices. Rows are
 * focusable - arrow keys move, Home and End jump, Enter opens - and a row's
 * actions sit in a menu, never as a row of icons.
 */
export function PagedTable<Row>({
  source,
  columns,
  rowKey,
  rowLabel,
  caption,
  filterLabel,
  filterPlaceholder,
  empty,
  rowActions,
  onOpen,
  toolbar,
  className
}: {
  source: PagedSource<Row>
  columns: ReadonlyArray<Column<Row>>
  rowKey: (row: Row) => string
  /** How a row is named in a sentence ("Actions for pool-a"). */
  rowLabel: (row: Row) => string
  caption: string
  /** The filter box's label; none for a verb the router cannot filter (T79: `events`). */
  filterLabel?: string
  filterPlaceholder?: string
  empty: { title: string; sentence?: string; action?: React.ReactNode }
  rowActions?: (row: Row) => ReadonlyArray<RowAction<Row>>
  onOpen?: (row: Row) => void
  toolbar?: React.ReactNode
  className?: string
}) {
  const { page, error, loading, query } = source
  const rows = page?.rows ?? []
  const virtual = rows.length > VIRTUAL_FROM
  const scroller = useRef<HTMLDivElement>(null)
  const body = useRef<HTMLTableSectionElement>(null)
  const [active, setActive] = useState(0)
  const menus = useRef(new Map<string, HTMLButtonElement>())
  const virtualizer = useVirtualizer({
    count: virtual ? rows.length : 0,
    getScrollElement: () => scroller.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
    initialRect: { width: 1024, height: 640 }
  })

  useEffect(() => setActive(0), [page])

  function focusRow(index: number) {
    const next = Math.max(0, Math.min(rows.length - 1, index))
    setActive(next)
    if (virtual) virtualizer.scrollToIndex(next)
    requestAnimationFrame(() => body.current?.querySelector<HTMLElement>(`tr[data-index="${next}"]`)?.focus())
  }

  function onRowKey(event: React.KeyboardEvent<HTMLTableRowElement>, index: number, row: Row) {
    if (event.target !== event.currentTarget) return
    const moves: Record<string, number> = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: rows.length - 1 }
    if (event.key in moves) {
      event.preventDefault()
      focusRow(moves[event.key])
    } else if (event.key === 'Enter' && onOpen) {
      event.preventDefault()
      onOpen(row)
    }
  }

  const width = columns.length + (rowActions ? 1 : 0)
  const cellClass = (column: Column<Row>) =>
    cn('px-2.5 py-1.5 align-middle', column.numeric ? 'text-right tabular-nums' : 'text-left', PRIORITY[column.priority ?? 1])

  function renderRow(row: Row, index: number, style?: React.CSSProperties) {
    const actions = rowActions?.(row) ?? []
    return (
      <tr
        key={rowKey(row)}
        data-index={index}
        tabIndex={index === active ? 0 : -1}
        style={style}
        onKeyDown={(event) => onRowKey(event, index, row)}
        onFocus={() => setActive(index)}
        onClick={
          onOpen
            ? (event) => {
                // Only a click ON the row opens it. React bubbles a click through its own tree, so a
                // menu item chosen from the row's actions menu - rendered in a portal, outside the
                // row in the page - arrives here too, and opened the row under the dialog the item
                // had just asked for (T79). A link or a button inside the row is its own action.
                const target = event.target as HTMLElement
                if (!event.currentTarget.contains(target) || target.closest('a, button, input, select, textarea')) return
                onOpen(row)
              }
            : undefined
        }
        className={cn('border-b last:border-0 hover:bg-accent/60 focus-visible:bg-accent', onOpen && 'cursor-pointer')}
      >
        {columns.map((column) => {
          const title = column.titleOf?.(row)
          return (
            <td key={column.id} className={cellClass(column)}>
              {title !== undefined ? (
                <span className="block max-w-[18rem] truncate" title={title} translate="no">
                  {column.cell(row)}
                </span>
              ) : (
                column.cell(row)
              )}
            </td>
          )
        })}
        {rowActions && (
          <td className="w-10 px-1 text-right">
            {actions.length > 0 && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    ref={(button) => {
                      if (button) menus.current.set(rowKey(row), button)
                      else menus.current.delete(rowKey(row))
                    }}
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t('Actions for %s', rowLabel(row))}
                    onClick={(event) => event.stopPropagation()}
                  >
                    <MoreHorizontal aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {actions.map((action) => (
                    <DropdownMenuItem
                      key={action.label}
                      variant={action.destructive ? 'destructive' : 'default'}
                      disabled={action.disabled}
                      onSelect={() => action.onSelect(row, menus.current.get(rowKey(row)) ?? null)}
                    >
                      {action.label}
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuContent>
              </DropdownMenu>
            )}
          </td>
        )}
      </tr>
    )
  }

  let content: React.ReactNode
  if (!page && loading) {
    content = Array.from({ length: 5 }, (_, i) => (
      <tr key={i} aria-hidden="true" className="border-b last:border-0">
        <td colSpan={width} className="px-2.5 py-1.5">
          <Skeleton className="h-6 w-full" />
        </td>
      </tr>
    ))
  } else if (!page) {
    content = (
      <tr>
        <td colSpan={width}>
          <ErrorState sentence={error ?? t('The call failed and the router did not say why.')} onRetry={source.refresh} />
        </td>
      </tr>
    )
  } else if (!page.read) {
    content = (
      <tr>
        <td colSpan={width} className="px-2.5 py-6 text-center text-muted-foreground">
          {t('Not read - the current state is unavailable.')}
        </td>
      </tr>
    )
  } else if (!rows.length) {
    content = (
      <tr>
        <td colSpan={width}>
          {query.filter ? (
            <Empty
              title={t('No rows match “%s”.', query.filter)}
              action={
                <Button type="button" variant="outline" onClick={() => source.setFilterText('')}>
                  {t('Clear the filter')}
                </Button>
              }
            />
          ) : (
            <Empty title={empty.title} sentence={empty.sentence} action={empty.action} />
          )}
        </td>
      </tr>
    )
  } else if (virtual) {
    const items = virtualizer.getVirtualItems()
    const before = items.length ? items[0].start : 0
    const after = items.length ? virtualizer.getTotalSize() - items[items.length - 1].end : 0
    content = (
      <>
        {before > 0 && <tr aria-hidden="true" style={{ height: before }} />}
        {items.map((item) => renderRow(rows[item.index], item.index, { height: ROW_HEIGHT }))}
        {after > 0 && <tr aria-hidden="true" style={{ height: after }} />}
      </>
    )
  } else {
    content = rows.map((row, index) => renderRow(row, index))
  }

  return (
    <div className={cn('flex min-w-0 flex-col gap-2', className)}>
      <div className="flex flex-wrap items-center gap-2">
        {filterLabel !== undefined && <FilterBox label={filterLabel} placeholder={filterPlaceholder} source={source} />}
        {toolbar}
      </div>
      {page && <PageNotices page={page} />}
      {page && error && (
        <Notice
          tone="bad"
          action={
            <Button type="button" variant="outline" size="sm" onClick={source.refresh}>
              {t('Try again')}
            </Button>
          }
        >
          {error}
        </Notice>
      )}
      <div ref={scroller} className={cn('min-w-0 rounded-lg border bg-card', virtual ? 'max-h-[70vh] overflow-auto' : 'overflow-x-auto')}>
        <table className="w-full border-collapse text-sm" aria-busy={loading || undefined} aria-rowcount={page?.matching ?? page?.total ?? undefined}>
          <caption className="sr-only">{caption}</caption>
          <thead className="sticky top-0 z-10 border-b bg-muted">
            <tr>
              {columns.map((column) => (
                <HeaderCell
                  key={column.id}
                  header={column.header}
                  sortKey={column.sortKey}
                  numeric={column.numeric}
                  sort={query.sort}
                  onSort={source.setSort}
                  className={PRIORITY[column.priority ?? 1]}
                />
              ))}
              {rowActions && (
                <th scope="col" className="w-10">
                  <span className="sr-only">{t('Actions')}</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody ref={body}>{content}</tbody>
        </table>
      </div>
      <Pager source={source as PagedSource<unknown>} />
    </div>
  )
}
