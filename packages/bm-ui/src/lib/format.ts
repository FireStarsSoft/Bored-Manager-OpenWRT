/**
 * Numbers, sizes, rates, durations and times as the page's language writes
 * them (the UI contract): through `Intl` for the active
 * language, so a Vietnamese page reads `1.204,5` where an English one reads
 * `1,204.5`, and the words around a duration come from the catalogue.
 *
 * Daemon lifecycle and snapshot times are epoch SECONDS on the router's own clock - every
 * daemon reports `started` and `uptime`, and their sum is what the router
 * believed "now" was when it answered (`routerNow`). An age is worked out
 * against that, never against the browser's clock, which on a router with no
 * RTC and no NTP yet can be years out: an uptime of "-3 years" is how a
 * healthy daemon comes to look broken (the retired `bm/api.js` `routerNow`).
 * Dashboard sample stamps are a separate clock: monotonic milliseconds,
 * converted to browser epoch seconds in overview/figureData before formatting.
 */
import { t, useLanguage } from '../i18n/t'

/** A number and its unit stay on one line (`10 MB`, never `10` / `MB`). */
const NBSP = String.fromCharCode(160)

/** The BCP 47 tag `Intl` formats for: the page's language, in this browser's region for English. */
export function locale(): string {
  if (useLanguage.getState().language === 'vi') return 'vi-VN'
  const own = typeof navigator !== 'undefined' ? navigator.language : ''
  return /^en(-|$)/i.test(own) ? own : 'en'
}

/** A count, grouped the way the language groups digits. */
export function formatNumber(value: number, digits = 0): string {
  if (!Number.isFinite(value)) return '-'
  return new Intl.NumberFormat(locale(), { maximumFractionDigits: digits, minimumFractionDigits: 0 }).format(value)
}

/** 512 B, 3.4 KB, 12.1 MB: powers of 1024, the way the router's own tools count. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '-'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit++
  }
  return `${formatNumber(value, unit === 0 || value >= 100 ? 0 : 1)}${NBSP}${units[unit]}`
}

/** 800 bit/s, 12.5 Mbit/s: powers of 1000, the way a line rate is sold. */
export function formatRate(bitsPerSecond: number): string {
  if (!Number.isFinite(bitsPerSecond) || bitsPerSecond < 0) return '-'
  const units = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']
  let value = bitsPerSecond
  let unit = 0
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000
    unit++
  }
  return `${formatNumber(value, unit === 0 ? 0 : value >= 100 ? 0 : 1)}${NBSP}${units[unit]}`
}

/** 3d 4h, 12m 30s, 45s - two units at most, never an empty string. */
export function formatDuration(seconds: number): string {
  let left = Math.max(0, Math.trunc(Number.isFinite(seconds) ? seconds : 0))
  const days = Math.floor(left / 86400)
  left -= days * 86400
  const hours = Math.floor(left / 3600)
  left -= hours * 3600
  const minutes = Math.floor(left / 60)
  left -= minutes * 60
  if (days) return t('%dd %dh', days, hours)
  if (hours) return t('%dh %dm', hours, minutes)
  if (minutes) return t('%dm %ds', minutes, left)
  return t('%ds', left)
}

/** The countdown's own face: `04:32`, or `1:04:32` past an hour. Never negative. */
export function formatClock(seconds: number): string {
  const whole = Math.max(0, Math.ceil(Number.isFinite(seconds) ? seconds : 0))
  const h = Math.floor(whole / 3600)
  const m = Math.floor((whole % 3600) / 60)
  const s = whole % 60
  const two = (n: number) => String(n).padStart(2, '0')
  return h ? `${h}:${two(m)}:${two(s)}` : `${two(m)}:${two(s)}`
}

/** A router epoch second as a date and a time, in the page's language. */
export function formatWhen(epochSeconds: number): string {
  if (!Number.isFinite(epochSeconds) || epochSeconds <= 0) return '-'
  return new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'medium' }).format(new Date(epochSeconds * 1000))
}

const STEPS: ReadonlyArray<[Intl.RelativeTimeFormatUnit, number]> = [
  ['second', 60],
  ['minute', 3600],
  ['hour', 86400],
  ['day', 86400 * 30],
  ['month', 86400 * 365],
  ['year', Infinity]
]

/**
 * How long ago `at` was, against `now` - both router epoch seconds. '-' for a
 * time that never happened (0, or nothing sane).
 */
export function formatAgo(at: number, now: number): string {
  if (!Number.isFinite(at) || at <= 0 || !Number.isFinite(now)) return '-'
  const delta = at - now
  const size = Math.abs(delta)
  let divisor = 1
  for (const [unit, limit] of STEPS) {
    if (size < limit) {
      return new Intl.RelativeTimeFormat(locale(), { numeric: 'auto' }).format(Math.round(delta / divisor), unit)
    }
    divisor = limit
  }
  return '-'
}

/** What the router believed "now" was when it answered: `started + uptime` (see above). */
export function routerNow(info: { started?: unknown; uptime?: unknown } | null | undefined): number {
  const started = typeof info?.started === 'number' ? info.started : 0
  const uptime = typeof info?.uptime === 'number' ? info.uptime : 0
  return started + uptime
}
