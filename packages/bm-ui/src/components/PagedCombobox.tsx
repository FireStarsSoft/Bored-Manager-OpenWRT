import { Command as CommandPrimitive } from 'cmdk'
import { ChevronsUpDown, LoaderCircle, Search } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'

import type { Asked } from '../api/run'
import { FILTER_DEBOUNCE_MS } from '../app/usePagedSource'
import { t } from '../i18n/t'
import { formatNumber } from '../lib/format'
import { cn } from '../lib/utils'
import { CommandItem, CommandList } from './ui/command'
import { Popover, PopoverContent, PopoverTrigger } from './ui/popover'

export type Option = { value: string; label: string; hint?: string; disabled?: boolean }

/**
 * A page of options: `total` is how many match the query, or null when the
 * router did not say; `notice` is a sentence about the list itself - that it
 * is not the whole router yet (T79: the binder still reading its interfaces).
 */
export type OptionPage = { options: readonly Option[]; total: number | null; notice?: string | null }

export type OptionFetch = (query: { filter: string; offset: number; limit: number }) => Promise<Asked<OptionPage>>

const MORE = 'bm-ui:load-more'

/**
 * A choice from a list the router pages (the UI contract `PagedCombobox`) - the
 * control for any list that can pass about twenty items (the WANs of a
 * 500-member pool, the carriers). The query is the verb's own `filter`, so
 * cmdk filters nothing itself (`shouldFilter={false}`); the next page loads
 * when the last row scrolls into view, or when "Load more" is chosen from
 * the keyboard. A value that is not on a loaded page still shows on the
 * trigger, from `valueLabel`.
 */
export function PagedCombobox({
  label,
  value,
  valueLabel,
  onChange,
  load,
  placeholder,
  searchLabel,
  emptyText,
  pageSize = 50,
  disabled = false,
  freeText,
  className
}: {
  label: string
  value: string | null
  valueLabel?: string
  onChange: (value: string, option: Option) => void
  load: OptionFetch
  placeholder: string
  searchLabel: string
  emptyText: (query: string) => string
  pageSize?: number
  disabled?: boolean
  /**
   * What typing a value the list does not hold offers - "Use “eth9”" - or
   * absent when only a listed value will do. The router's list is then a
   * suggestion, not a fence: an interface about to exist is a fine answer.
   */
  freeText?: (query: string) => Option | null
  className?: string
}) {
  const id = useId()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('')
  const [options, setOptions] = useState<Option[]>([])
  const [total, setTotal] = useState<number | null>(null)
  const [full, setFull] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const sequence = useRef(0)
  const latest = useRef(load)
  latest.current = load
  const sentinel = useRef<HTMLDivElement>(null)

  async function fetchFrom(offset: number, wanted: string) {
    const mine = ++sequence.current
    setLoading(true)
    const answer = await latest.current({ filter: wanted, offset, limit: pageSize })
    if (mine !== sequence.current) return
    setLoading(false)
    if (!answer.ok) {
      setError(answer.error)
      return
    }
    setError(null)
    setNotice(answer.data.notice ?? null)
    setOptions((before) => (offset === 0 ? [...answer.data.options] : [...before, ...answer.data.options]))
    setTotal(answer.data.total)
    setFull(answer.data.options.length >= pageSize)
  }

  useEffect(() => {
    if (!open) return
    void fetchFrom(0, filter)
    // A new question per open and per filter - nothing else asks one.
  }, [open, filter])

  useEffect(() => {
    if (query === filter) return
    const timer = setTimeout(() => setFilter(query), FILTER_DEBOUNCE_MS)
    return () => clearTimeout(timer)
  }, [query, filter])

  const more = total !== null ? options.length < total : full
  const loadMore = () => {
    if (!loading && more) void fetchFrom(options.length, filter)
  }

  useEffect(() => {
    const node = sentinel.current
    if (!open || !node || !more || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) loadMore()
    })
    observer.observe(node)
    return () => observer.disconnect()
  })

  const chosen = options.find((option) => option.value === value)
  const typed = query.trim()
  const custom = freeText && typed && !options.some((option) => option.value === typed) ? freeText(typed) : null
  const shown = chosen?.label ?? (value ? (valueLabel ?? value) : null)

  return (
    <div className={cn('flex min-w-0 flex-col gap-1.5', className)}>
      <label id={`${id}-label`} htmlFor={`${id}-trigger`} className="text-sm font-medium">
        {label}
      </label>
      <Popover
        open={open}
        onOpenChange={(next) => {
          setOpen(next)
          if (!next) {
            setQuery('')
            setFilter('')
          }
        }}
      >
        <PopoverTrigger asChild>
          <button
            id={`${id}-trigger`}
            type="button"
            role="combobox"
            aria-expanded={open}
            aria-haspopup="listbox"
            aria-controls={`${id}-list`}
            aria-labelledby={`${id}-label ${id}-value`}
            disabled={disabled}
            onKeyDown={(event) => {
              if (event.key === 'ArrowDown' && !open) {
                event.preventDefault()
                setOpen(true)
              }
            }}
            className="flex h-8 w-full min-w-0 items-center justify-between gap-2 rounded-lg border border-input bg-field px-2.5 text-left text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50"
          >
            <span id={`${id}-value`} className={cn('truncate', !shown && 'text-muted-foreground')} title={shown ?? undefined}>
              {shown ?? placeholder}
            </span>
            <ChevronsUpDown aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-[min(28rem,calc(100vw-2rem))] p-0">
          <CommandPrimitive shouldFilter={false} loop className="flex flex-col">
            <div className="relative border-b p-1">
              <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
              <CommandPrimitive.Input
                aria-label={searchLabel}
                name="query"
                value={query}
                onValueChange={setQuery}
                placeholder={`${searchLabel}…`}
                className="h-8 w-full rounded-md bg-transparent pr-2 pl-8 text-sm outline-none placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
              />
            </div>
            {notice && <p className="border-b px-3 py-2 text-xs text-warn-text">{notice}</p>}
            <CommandList id={`${id}-list`} aria-labelledby={`${id}-label`} className="max-h-72">
              {custom && (
                <CommandItem
                  value={`bm-ui:typed:${custom.value}`}
                  onSelect={() => {
                    onChange(custom.value, custom)
                    setOpen(false)
                  }}
                >
                  <span className="max-w-[65%] shrink-0 truncate" title={custom.label}>
                    {custom.label}
                  </span>
                  {custom.hint && (
                    <span className="min-w-0 flex-1 truncate text-right text-xs text-muted-foreground" title={custom.hint}>
                      {custom.hint}
                    </span>
                  )}
                </CommandItem>
              )}
              {options.map((option) => (
                <CommandItem
                  key={option.value}
                  value={option.value}
                  disabled={option.disabled}
                  data-checked={option.value === value}
                  onSelect={() => {
                    onChange(option.value, option)
                    setOpen(false)
                  }}
                >
                  <span className="max-w-[65%] shrink-0 truncate" title={option.label}>
                    {option.label}
                  </span>
                  {option.hint && (
                    <span className="min-w-0 flex-1 truncate text-right text-xs text-muted-foreground" title={option.hint}>
                      {option.hint}
                    </span>
                  )}
                </CommandItem>
              ))}
              {more && !error && (
                <CommandItem value={MORE} onSelect={loadMore} className="justify-center text-muted-foreground">
                  <div ref={sentinel} className="flex items-center gap-2">
                    {loading && <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />}
                    {total !== null
                      ? t('Load more (%s of %s shown)', formatNumber(options.length), formatNumber(total))
                      : t('Load more')}
                  </div>
                </CommandItem>
              )}
            </CommandList>
            <div role="status" aria-live="polite" className="empty:hidden px-3 py-2 text-sm text-muted-foreground">
              {error ? (
                <span className="text-bad-text">{error}</span>
              ) : loading && !options.length ? (
                t('Asking the router…')
              ) : !loading && !options.length && !custom ? (
                emptyText(filter)
              ) : null}
            </div>
          </CommandPrimitive>
        </PopoverContent>
      </Popover>
    </div>
  )
}
