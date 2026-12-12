import { describe, expect, it } from 'vitest'

import { describeError, refusal } from './describe'
import { UbusError } from './ubus'

const err = (kind: UbusError['kind'], code: number | null, message = '') => new UbusError(kind, code, 'bm.agent', 'info', message)

describe('describeError()', () => {
  it.each([
    [err('status', 4), 'The router has no such service listening.'],
    [err('status', 6), 'The ACL that grants it is bm-ui.'],
    [err('status', 2), 'The router rejected the arguments of that call.'],
    [err('status', 3), 'does not have that call yet. Update the router packages from the Maintenance page.'],
    [err('status', 7), 'The router took too long to answer.'],
    [err('status', 9), 'Run “logread -e bm-” on the router.'],
    [err('status', 12), 'The router refused that call with ubus status 12.'],
    [err('rpc', -32002, 'Access denied'), 'The router asked for a new sign-in'],
    [err('rpc', -32000, 'Object not found'), 'The router has no such service listening.'],
    [err('rpc', -32003, 'ubus request timed out'), 'The router took too long to answer.'],
    [err('rpc', -32602, 'Invalid parameters'), 'The router could not read that request: Invalid parameters.'],
    [err('timeout', null), 'The router did not answer within 20 seconds. If it was making a change, that change may still have gone through'],
    [err('network', null, 'Failed to fetch'), 'The router did not answer. The connection may have gone.'],
    [err('http', 404), 'The uhttpd-mod-ubus package may be missing.'],
    [err('http', 502), 'The router answered with HTTP error 502.'],
    [err('malformed', null), 'The router sent an answer this page cannot read.'],
    [err('too-large', null), 'larger than the router accepts in one call (64 KB).']
  ])('%s', (error, sentence) => {
    expect(describeError(error)).toContain(sentence)
  })

  it('keeps a timeout apart from a ubus timeout status: the router may have done it', () => {
    expect(describeError(err('timeout', null))).not.toBe(describeError(err('status', 7)))
  })

  it('passes an unknown error\'s own message through, and says the call failed when there is none', () => {
    expect(describeError(new Error('something odd'))).toBe('something odd')
    expect(describeError(null)).toBe('The call failed and the router did not say why.')
  })
})

describe('refusal()', () => {
  it('keeps the daemon\'s sentence and lists its error-level findings in order, nothing else', () => {
    expect(
      refusal({
        reason: 'The pool is in use.',
        findings: [
          { level: 'error', label: 'first', detail: 'the first reason' },
          { level: 'warning', label: 'a warning', detail: 'not shown' },
          { level: 'error', label: 'second' },
          { level: 'error', label: '   ' },
          null
        ]
      })
    ).toEqual({ sentence: 'The pool is in use.', errors: ['the first reason', 'second'] })
  })

  it('stands in a sentence when the daemon gave none', () => {
    expect(refusal({ ok: false } as never).sentence).toBe('The router would not do that, and did not say why.')
    expect(refusal(null)).toEqual({ sentence: 'The router would not do that, and did not say why.', errors: [] })
  })
})
