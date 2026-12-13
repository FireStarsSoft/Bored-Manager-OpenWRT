import { describe, expect, it } from 'vitest'
import { nativeView } from '../../openwrt/main/capacity/native'
import { emptyCapacitySnapshot, normalizeCapacity } from '../../openwrt/main/capacity/normalize'
import type { RawCapacity } from '../../openwrt/main/agent'
import type { AgentCapability } from '../../openwrt/main/probe'
import type { NativeReport } from '../../openwrt/main/agent/contract/bm-agent.records.gen'

describe('native backend report', () => {
  it('keeps older-agent compatibility and backend unknown', () => {
    expect(nativeView({ available: true })).toMatchObject({ backend: 'unknown', automatic: 'unknown', rules: 'unknown' })
    expect(emptyCapacitySnapshot().native.backend).toBe('unknown')
  })

  it('carries the actual backend, fallback and unsafe-library reason through capacity', () => {
    const raw = { ok: true, software: { native: { available: false, backend: 'ucode', profile: 'x86-tested',
      autoQualified: false, rulesSafe: false, reason: 'native is off', ruleReason: 'Install the matching backport.' } } } as unknown as RawCapacity
    const data = normalizeCapacity(raw, 100, { usable: true, release: '3.0.0' } as AgentCapability)
    expect(data.native).toEqual({ backend: 'ucode', profile: 'x86-tested', automatic: 'not qualified', rules: 'unsafe',
      reason: 'native is off', ruleReason: 'Install the matching backport.', attention: true })
    expect(data.state).toBe('ready')
  })

  it('separates a qualified profile from the selected backend', () => {
    expect(nativeView({ backend: 'ucode', autoQualified: true, rulesSafe: true, reason: 'explicitly disabled' }))
      .toMatchObject({ backend: 'ucode', automatic: 'qualified', rules: 'verified', attention: false, reason: 'explicitly disabled' })
  })

  it('rejects malformed native strings from the transport', () => {
    expect(nativeView({ profile: {}, reason: [], ruleReason: {}, rulesSafe: 'yes' } as unknown as NativeReport))
      .toMatchObject({ profile: 'unknown', reason: '', ruleReason: '', rules: 'unknown' })
  })
})
