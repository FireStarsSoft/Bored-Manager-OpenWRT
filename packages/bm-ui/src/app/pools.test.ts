import type { PoolInfoEntry } from '@contract/bm-pppoe.records.gen'
import { describe, expect, it } from 'vitest'

import { compressVlans, parseMembers, poolOf, vlansOf } from './pools'

/** A pool as `bm.pppoe info {members:true}` sends it - account names and all (the contract's CREDENTIAL note). */
const ENTRY = {
  id: 'fpt',
  mode: 'multi',
  label: 'FPT fibre',
  prefix: 'fpt',
  carrier: 'eth1',
  carrier_mode: 'vlan',
  mac_mode: 'auto',
  username: 'fpt-shared-account',
  hasPassword: true,
  table_base: 11010,
  members: 3,
  up: 2,
  dialing: 1,
  down: 0,
  error: 0,
  stopped: 0,
  unwritten: 0,
  rate: { rxBps: 1000, txBps: 100 },
  memberList: [
    { vlan: 103, username: 'fpt-103' },
    { vlan: 101, username: 'fpt-101' },
    { vlan: 102, username: 'fpt-102' }
  ]
} as unknown as PoolInfoEntry

describe('pools', () => {
  it('hands a page no account name: a pool record carries neither username nor password (T78)', () => {
    const pool = poolOf(ENTRY)
    expect(pool.spec).not.toHaveProperty('username')
    expect(pool.spec).not.toHaveProperty('password')
    expect(JSON.stringify(pool)).not.toMatch(/fpt-shared-account|fpt-10\d/)
    expect(pool.hasPassword).toBe(true)
    expect(pool.spec).toMatchObject({ carrier: 'eth1', table_base: 11010 })
  })

  it('takes the VLANs of the members and nothing else, and writes them back as ranges', () => {
    expect(vlansOf(ENTRY)).toEqual([101, 102, 103])
    expect(compressVlans([200, 101, 102, 103, 150])).toBe('101-103,150,200')
    expect(compressVlans([])).toBe('')
  })

  it('reads the members box the way the retired page did: ranges, one member per line, comments, and the mistakes named', () => {
    const ok = parseMembers('101-103,200  # the first four\n150, acct-150, pw-150\n', false)
    expect(ok.errors).toEqual([])
    expect(ok.rows).toEqual([
      { vlan: 101, user: '', pass: '' },
      { vlan: 102, user: '', pass: '' },
      { vlan: 103, user: '', pass: '' },
      { vlan: 150, user: 'acct-150', pass: 'pw-150' },
      { vlan: 200, user: '', pass: '' }
    ])
    const bad = parseMembers('101\n101\n5000\nabc\n9-3', false)
    expect(bad.errors).toEqual(['line 2: VLAN 101 appears twice', 'line 3: 5000 is outside 0-4094', 'line 4: expected VLANs, or VLAN, account and password', 'line 5: 9-3 is not a range'])
    // Direct carrier mode has no VLAN 0: every member dials the carrier itself.
    expect(parseMembers('0', true).errors).toEqual(['line 1: 0 is outside 1-4094'])
  })
})
