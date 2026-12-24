import { describe, expect, it } from 'vitest'

import { isGuard, maskSecret, reasonText, type Snapshot } from './snapshots'

const entry = (reason: string, baseline = false): Snapshot => ({ id: `1-${reason}`, at: 1, reason, baseline, release: '2.6.0', schema: 3, size: 1 })

describe('snapshots as the pages show them', () => {
  it('hides the value of every credential option and keeps its name, so a changed password is still a changed line', () => {
    expect(maskSecret("\toption password 'hunter2'")).toBe("\toption password '••••••'")
    expect(maskSecret("\toption username 'fpt-account-01'")).toBe("\toption username '••••••'")
    expect(maskSecret("\tlist key 'abc'")).toBe("\tlist key '••••••'")
    expect(maskSecret("option wpa_psk 'x y z'")).toBe("option wpa_psk '••••••'")
    expect(maskSecret("\toption vlan '101'")).toBe("\toption vlan '101'")
    expect(maskSecret("config pool 'password'")).toBe("config pool 'password'")
  })

  it("tells the countdown's snapshots by the first segment of the reason, never by a prefix (R20, O69)", () => {
    expect(isGuard(entry('guard'))).toBe(true)
    expect(isGuard(entry('guard-tune_set'))).toBe(true)
    expect(isGuard(entry('guardian'))).toBe(false)
    expect(isGuard(entry('manual'))).toBe(false)
    expect(isGuard(entry('guard', true))).toBe(false)
  })

  it('says why each was taken in words', () => {
    expect(reasonText(entry('baseline', true))).toBe('Before any of this touched the router')
    expect(reasonText(entry('manual'))).toBe('Asked for by hand')
    expect(reasonText(entry('guard-pool_set'))).toBe('Taken by the countdown before pool_set')
    expect(reasonText(entry('guard-guard'))).toBe('Taken by the countdown before a change')
    expect(reasonText(entry('before-restore-17-manual'))).toBe('Kept before restoring 17-manual')
  })
})
