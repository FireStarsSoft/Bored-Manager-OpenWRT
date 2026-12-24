import { describe, expect, it } from 'vitest'
import type { ModuleCheckReport } from '@shared/check'
import { ConfigStore, DEFAULT_RULES, RulesEditor } from '../../openwrt/main/config'
import { moduleHarness, sharedModuleConfig } from '../helpers/module-harness'

/**
 * Two ranges are numbered from a base, and each has to end before the
 * catch-all numbering starts: one routing table per WAN, and one ip rule
 * priority per bound device. The floor is the router half's own: `bm-wanbind`
 * refuses an instance whose priority span is narrower than its minimum, and it
 * refuses it silently.
 *
 * From module 3.7.0 none of those numbers is a setting. The Rules editor
 * refuses a payload naming any of the five (`config/editor.ts`,
 * `NUMBERING_KEYS`), because they are handover stamps and this module's
 * reading of its own old rules rather than anything a person tunes; the
 * defaults for a new instance are the daemon's, edited on Connection, under WAN
 * Binding. What still guards the arithmetic is the read: a stored layout that
 * overlaps, or leaves less room than the router half runs with, is dropped when
 * the configuration is loaded, so no stored value can ever reach a check that
 * would then refuse every save with a number nobody can edit any more.
 */

const ok = (): { code: number; stdout: string; stderr: string } => ({
  code: 0,
  stdout: '',
  stderr: ''
})

function editor(stored: unknown = null): {
  rules: RulesEditor
  config: ConfigStore
} {
  const harness = moduleHarness('openwrt', ok, { config: sharedModuleConfig(stored) })
  const config = new ConfigStore(harness.ctx)
  return { rules: new RulesEditor(harness.ctx, config), config }
}

function stored(overrides: Record<string, number | string>): unknown {
  return { version: 1, rules: overrides, ui: { showHints: true } }
}

const labels = (report: ModuleCheckReport): string[] =>
  report.findings
    .filter((finding) => finding.level === 'error')
    .map((finding) => finding.label)

const NARROW = 'The client rule priority range is too narrow'

describe('the numbering keys on the Rules editor', () => {
  it('a narrow priority range is refused as not editable before any arithmetic', () => {
    // The payload that used to earn the "too narrow" sentence. It no longer
    // gets as far as the arithmetic: the number is not the form's to set.
    const report = editor().rules.check({ rulePrefBase: '28960', catchAllPrefBase: '29000' })

    expect(report.ok).toBe(false)
    expect(labels(report)).toEqual(['rulePrefBase is not editable'])
    expect(labels(report)).not.toContain(NARROW)
  })

  it('the catch-all table is refused the same way', () => {
    const report = editor().rules.check({ catchAllTable: '10050' })

    expect(report.ok).toBe(false)
    expect(labels(report)).toEqual(['catchAllTable is not editable'])
  })

  it('an apply carrying a numbering key under a good token changes nothing', () => {
    const { rules, config } = editor()
    const good = rules.check({ stickyCap: '300' })
    expect(good.ok).toBe(true)

    const applied = rules.apply({ token: good.token, values: { rulePrefBase: '24000' } })

    expect(applied.ok).toBe(false)
    expect(config.effectiveRules().rulePrefBase).toBe(DEFAULT_RULES.rulePrefBase)
  })
})

describe('a stored layout the router half would refuse', () => {
  it('is not honoured on read when it overlaps', () => {
    // Hand-edited, or written by a build without the cross-check. Loading it
    // would put every priority this module reads as its own inside the
    // catch-all range.
    const { config } = editor(stored({ rulePrefBase: 29_850 }))

    expect(config.effectiveRules().rulePrefBase).toBe(DEFAULT_RULES.rulePrefBase)
  })

  it('is not honoured on read when it is narrower than the router half runs', () => {
    // Forty priorities between the two bases: legal on their own, and below
    // the floor bm-wanbind holds. Dropped here, so the Rules editor never
    // meets it - a check that refused every save over a number the form can
    // no longer change would leave Reset as the only way out.
    const { config, rules } = editor(stored({ rulePrefBase: 28_960, catchAllPrefBase: 29_000 }))

    expect(config.effectiveRules().rulePrefBase).toBe(DEFAULT_RULES.rulePrefBase)
    expect(config.effectiveRules().catchAllPrefBase).toBe(DEFAULT_RULES.catchAllPrefBase)
    expect(rules.check({ stickyCap: '300' }).ok).toBe(true)
  })

  it('is not honoured on read when the table range reaches the catch-all table', () => {
    const { config } = editor(stored({ catchAllTable: 10_050 }))

    expect(config.effectiveRules().catchAllTable).toBe(DEFAULT_RULES.catchAllTable)
  })

  it('keeps an override that leaves room', () => {
    const { config } = editor(stored({ rulePrefBase: 24_000 }))

    expect(config.effectiveRules().rulePrefBase).toBe(24_000)
  })
})
