import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Search, X } from 'lucide-react'
import { useId } from 'react'

import { nextSort, PAGE_SIZES, type Page, type PagedSource } from '../app/usePagedSource'
import { t } from '../i18n/t'
import { formatNumber } from '../lib/format'
import { cn } from '../lib/utils'
import { Notice } from './Notice'
import { Button } from './ui/button'
import { Input } from './ui/input'

/** The filter box: a search field with its label, and a clear button once it holds something. */
export function FilterBox({
  label,
  placeholder,
  source
}: {
  label: string
  placeholder?: string
  source: Pick<PagedSource<unknown>, 'filterText' | 'setFilterText'>
}) {
  const id = useId()
  return (
    <div className="relative min-w-0 flex-1 basis-56 sm:max-w-sm">
      <label htmlFor={id} className="sr-only">
        {label}
      </label>
      <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
      <Input
        id={id}
        type="search"
        name="filter"
        autoComplete="off"
        spellCheck={false}
        value={source.filterText}
        placeholder={placeholder ?? `${label}…`}
        onChange={(event) => source.setFilterText(event.target.value)}
        className="pr-9 pl-8"
      />
      {source.filterText && (
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={t('Clear the filter')}
          onClick={() => source.setFilterText('')}
          className="absolute top-1/2 right-1 -translate-y-1/2"
        >
          <X aria-hidden="true" />
        </Button>
      )}
    </div>
  )
}

/** A header cell; a sortable one is a button that cycles ascending, descending and the router's order. */
export function HeaderCell({
  header,
  sortKey,
  numeric,
  sort,
  onSort,
  className
}: {
  header: string
  sortKey?: string
  numeric?: boolean
  sort: string
  onSort: (sort: string) => void
  className?: string
}) {
  const base = cn('h-9 px-2.5 text-xs font-medium whitespace-nowrap text-muted-foreground', numeric ? 'text-right' : 'text-left', className)
  if (!sortKey) {
    return (
      <th scope="col" className={base}>
        {header}
      </th>
    )
  }
  const direction = sort === sortKey ? 'ascending' : sort === `-${sortKey}` ? 'descending' : 'none'
  const Icon = direction === 'ascending' ? ArrowUp : direction === 'descending' ? ArrowDown : ArrowUpDown
  return (
    <th scope="col" aria-sort={direction} className={base}>
      <button
        type="button"
        onClick={() => onSort(nextSort(sort, sortKey))}
        className={cn('inline-flex items-center gap-1 rounded-sm hover:text-foreground', numeric && 'flex-row-reverse', direction !== 'none' && 'text-foreground')}
      >
        {header}
        <Icon aria-hidden="true" className="size-3.5" />
      </button>
    </th>
  )
}

/** The sentences a page of a list can carry besides its rows: not read, still auditing, stopped short. */
export function PageNotices({ page }: { page: Page<unknown> }) {
  return (
    <>
      {!page.read && (
        <Notice tone="warn">{t('Not read yet - the daemon has not read this list, so nothing here is shown as empty.')}</Notice>
      )}
      {page.auditing && (
        <Notice tone="info">
          {t(
            'The router is still checking this list against the kernel (%s of %s done); rows may still change.',
            formatNumber(page.auditing.done),
            formatNumber(page.auditing.total)
          )}
        </Notice>
      )}
      {page.capped && page.total === null && (
        <Notice tone="info">{t('The router listed the first %s rows and did not say how many more there are.', formatNumber(page.rows.length))}</Notice>
      )}
    </>
  )
}

/** "a–b of total", the filter's count, the page size and the two page buttons. */
export function Pager({ source, pageSizes = PAGE_SIZES }: { source: PagedSource<unknown>; pageSizes?: readonly number[] }) {
  const id = useId()
  const { page, query } = source
  // Nothing to page through: a list nobody read, or an empty first page, says
  // so in the table itself - "0–0" under it would only repeat that as noise.
  if (!page || !page.read || (page.rows.length === 0 && query.offset === 0)) return null
  const shown = page.rows.length
  const matching = page.matching ?? page.total
  const first = shown ? query.offset + 1 : 0
  const last = query.offset + shown
  const filtered = query.filter !== '' && page.matching !== null && page.total !== null
  const more = matching !== null ? last < matching : page.capped
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-sm">
      <p className="tabular-nums text-muted-foreground" aria-live="polite">
        {matching !== null
          ? t('%s–%s of %s', formatNumber(first), formatNumber(last), formatNumber(matching))
          : t('%s–%s', formatNumber(first), formatNumber(last))}
        {filtered && (
          <>
            {' · '}
            {t('%s of %s rows match the filter', formatNumber(page.matching ?? 0), formatNumber(page.total ?? 0))}
          </>
        )}
      </p>
      <div className="flex items-center gap-2">
        <label htmlFor={id} className="text-muted-foreground">
          {t('Rows per page')}
        </label>
        <select
          id={id}
          name="pageSize"
          value={query.limit}
          onChange={(event) => source.setPageSize(Number(event.target.value))}
          className="h-8 rounded-md border border-input bg-field px-2 text-sm text-foreground tabular-nums"
        >
          {pageSizes.map((size) => (
            <option key={size} value={size}>
              {size}
            </option>
          ))}
        </select>
        <Button
          type="button"
          variant="outline"
          size="icon-sm"
          aria-label={t('Previous page')}
          disabled={query.offset === 0}
          onClick={() => source.setOffset(query.offset - query.limit)}
        >
          <ChevronLeft aria-hidden="true" />
        </Button>
        <Button type="button" variant="outline" size="icon-sm" aria-label={t('Next page')} disabled={!more} onClick={() => source.setOffset(query.offset + query.limit)}>
          <ChevronRight aria-hidden="true" />
        </Button>
      </div>
    </div>
  )
}
