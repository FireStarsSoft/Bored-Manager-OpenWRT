import { useCallback, useEffect, useState } from 'react'
import { replaceRouteQuery } from '../api/host'

/** One key of the hash's query (`#/wanbind/bindings?source=home` -> `home`), or `fallback`. */
export function readHashParam(key: string, fallback = ''): string {
  if (typeof window === 'undefined') return fallback
  const query = window.location.hash.split('?')[1] ?? ''
  return new URLSearchParams(query).get(key) ?? fallback
}

/**
 * Writes `values` into the hash's query - `null` or the fallback removes a
 * key - without a new history entry (O119's rule for a list's own state: a
 * keystroke or a tab is not a place to go Back to). `drop` removes keys that
 * belong to what was on screen before, such as the previous tab's filter.
 */
export function writeHashParams(values: Readonly<Record<string, string | null>>, drop: readonly string[] = []): void {
  const [path, raw = ''] = window.location.hash.replace(/^#/, '').split('?')
  const params = new URLSearchParams(raw)
  for (const key of drop) params.delete(key)
  for (const [key, value] of Object.entries(values)) {
    if (value === null || value === '') params.delete(key)
    else params.set(key, value)
  }
  const next = params.toString()
  replaceRouteQuery(`${path || '/'}${next ? `?${next}` : ''}`)
}

/**
 * A page's own state kept in the address - a tab, an instance filter - so a
 * reload or a pasted link opens the same view (web-design-guidelines: the URL
 * reflects state). Back and Forward (a `hashchange`) are read again.
 */
export function useHashParam(key: string, fallback = ''): [string, (value: string, drop?: readonly string[]) => void] {
  const [value, setValue] = useState(() => readHashParam(key, fallback))
  useEffect(() => {
    const again = () => setValue(readHashParam(key, fallback))
    window.addEventListener('hashchange', again)
    return () => window.removeEventListener('hashchange', again)
  }, [key, fallback])
  const set = useCallback(
    (next: string, drop: readonly string[] = []) => {
      writeHashParams({ [key]: next === fallback ? null : next }, drop)
      setValue(next)
    },
    [key, fallback]
  )
  return [value, set]
}
