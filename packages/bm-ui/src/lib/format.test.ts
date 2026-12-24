import { afterEach, describe, expect, it } from 'vitest'

const NBSP = String.fromCharCode(160)

import { setLanguage } from '../i18n/t'
import { formatAgo, formatBytes, formatClock, formatDuration, formatNumber, formatRate, routerNow } from './format'

afterEach(async () => {
  await setLanguage('en')
})

describe('format', () => {
  it('groups digits the way the page\'s language does', async () => {
    expect(formatNumber(1204.5, 1)).toBe('1,204.5')
    await setLanguage('vi')
    expect(formatNumber(1204.5, 1)).toBe('1.204,5')
  })

  it('counts bytes in powers of 1024 and line rates in powers of 1000', () => {
    expect(formatBytes(512)).toBe(`512${NBSP}B`)
    expect(formatBytes(3.4 * 1024)).toBe(`3.4${NBSP}KB`)
    expect(formatBytes(11 * 1024 * 1024)).toBe(`11${NBSP}MB`)
    expect(formatBytes(-1)).toBe('-')
    expect(formatRate(800)).toBe(`800${NBSP}bit/s`)
    expect(formatRate(12_500_000)).toBe(`12.5${NBSP}Mbit/s`)
  })

  it('writes a duration in at most two units, never as an empty string', async () => {
    expect(formatDuration(0)).toBe('0s')
    expect(formatDuration(750)).toBe('12m 30s')
    expect(formatDuration(3 * 86400 + 4 * 3600 + 5)).toBe('3d 4h')
    await setLanguage('vi')
    expect(formatDuration(750)).toBe('12 phút 30 giây')
  })

  it('draws the countdown as mm:ss, and h:mm:ss past an hour', () => {
    expect(formatClock(272)).toBe('04:32')
    expect(formatClock(271.2)).toBe('04:32')
    expect(formatClock(3872)).toBe('1:04:32')
    expect(formatClock(-3)).toBe('00:00')
  })

  it('says how long ago against the router\'s clock, and nothing for a time that never happened', () => {
    expect(formatAgo(1000 - 42, 1000)).toBe('42 seconds ago')
    expect(formatAgo(1726740000, 1726740000 + 6 * 3600)).toBe('6 hours ago')
    expect(formatAgo(0, 1000)).toBe('-')
    expect(routerNow({ started: 1726740000, uptime: 60 })).toBe(1726740060)
    expect(routerNow(null)).toBe(0)
  })
})
