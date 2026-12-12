import { test } from 'node:test'
import assert from 'node:assert/strict'
import { target, pageProblem, bindingInfoProblem, findBindingInfo, RequestWitnesses, bindingOrderProblem, redact, options, withDeadline, findReply, streamedRpcIds, navigationAbandonsRead } from './luci_case.mjs'

test('only timely removal of the exact frame can abandon the documented read-only batch', () => {
  const at = ms => new Date(ms).toISOString()
  const row = { kind: 'json', method: 'POST', path: '/ubus/', framePath: '/bm/', ownerDetachedAtStart: false,
    frameTag: 'frame-3', startedAt: at(1000), methods: [['bm.agent', 'readiness'], ['bm.agent', 'capacity']] }
  const event = { kind: 'detached', phase: 'left-services', frameTag: 'frame-3', at: at(1146) }
  const departure = { frameTag: 'frame-3', path: '/cgi-bin/luci/admin/status/overview', at: at(1100) }
  assert.equal(navigationAbandonsRead(row, event, departure), true)
  for (const change of [{ kind: 'bytes' }, { method: 'GET' }, { path: '/wrong' }, { framePath: '/other' },
    { ownerDetachedAtStart: true }, { frameTag: 'frame-4' }, { finishedAt: at(1050) }, { error: 'timeout' },
    { startedAt: at(1120) }, { methods: [] }, { methods: [['bm.agent', 'config_restore']] },
    { methods: [['system', 'reboot']] }]) assert.equal(navigationAbandonsRead({ ...row, ...change }, event, departure), false)
  for (const change of [{ kind: 'navigated' }, { phase: 'bindings' }, { frameTag: 'frame-9' },
    { at: at(17000) }, { at: at(1001) }]) assert.equal(navigationAbandonsRead(row, { ...event, ...change }, departure), false)
  assert.equal(navigationAbandonsRead(row, event, undefined), false)
})

test('partial response traces expose RPC ids without copying response values', () => {
  const value = '[{"jsonrpc":"2.0","id":4,"result":[0,{"token":"private"}]}, {"jsonrpc":"2.0","id":"next","result":['
  assert.deepEqual(streamedRpcIds(value), [4, 'next'])
  assert.deepEqual(streamedRpcIds(value.slice(0, 10)), [])
})

test('a binding page discarded with its exact Services frame is not a successful RPC', () => {
  const row = { kind: 'json', method: 'POST', path: '/ubus/', framePath: '/bm/', ownerDetachedAtStart: false,
    frameTag: 'frame-3', startedAt: '2026-09-27T06:12:14.746Z', methods: [['bm.wanbind', 'bindings']],
    requestFinishedAt: '2026-09-27T06:12:15.004Z' }
  const event = { kind: 'detached', phase: 'left-services', frameTag: 'frame-3', at: '2026-09-27T06:12:15.062Z' }
  const departure = { frameTag: 'frame-3', path: '/cgi-bin/luci/admin/status/overview', at: '2026-09-27T06:12:14.990Z' }
  assert.equal(navigationAbandonsRead(row, event, departure), true)
  assert.equal(row.outcome, undefined)
  for (const change of [{ finishedAt: '2026-09-27T06:12:15.010Z' }, { error: 'invalid JSON' },
    { methods: [['bm.wanbind', 'bind']] }, { methods: [['bm.wanbind', 'unbind']] },
    { methods: [['bm.wanbind', 'bindings'], ['bm.wanbind', 'bind']] }])
    assert.equal(navigationAbandonsRead({ ...row, ...change }, event, departure), false)
  assert.equal(navigationAbandonsRead(row, { ...event, kind: 'navigated' }, departure), false)
  assert.equal(navigationAbandonsRead(row, event, { ...departure, frameTag: 'frame-4' }), false)
})

test('response matching respects the RPC object, query, successful status and action boundary', () => {
  const rows = [
    { object: 'bm.wanbind', method: 'bindings', status: 0, args: { offset: 0 } },
    { object: 'bm.agent', method: 'capacity', status: 0, args: {}, value: { ok: true } },
    { object: 'bm.wanbind', method: 'bindings', status: 4, args: { offset: 500 } },
  ]
  assert.equal(findReply(rows, 'bm.agent', 'capacity', {}, 1), rows[1])
  assert.equal(findReply(rows, 'bm.wanbind', 'capacity', {}, 1), undefined)
  assert.equal(findReply(rows, 'bm.wanbind', 'bindings', { offset: 0 }, 1), undefined)
  assert.equal(findReply(rows, 'bm.wanbind', 'bindings', { offset: 500 }, 0), undefined)
})

test('response deadlines preserve real failures and stop an unfinished body read', async () => {
  assert.equal(await withDeadline(Promise.resolve(42), 500, 'body'), 42)
  await assert.rejects(withDeadline(Promise.reject(Error('body failed')), 500, 'body'), /body failed/)
  await assert.rejects(withDeadline(new Promise(() => {}), 5, 'GET /bm/'), /GET \/bm\/ exceeded 5 ms/)
})

test('only explicit paired lab SSH/HTTP targets can run browser cases', () => {
  const profile = { schema: 1, role: 'scale', name: 'bm-scale-s500', host: '127.0.0.1', port: 2222, http: 'http://127.0.0.1:18080' }
  assert.equal(target(profile).hostname, 'bm-scale-s500')
  for (const change of [{ host: '192.0.2.1' }, { port: 2223 }, { http: 'http://127.0.0.1:18081' }, { role: 'router' }])
    assert.throws(() => target({ ...profile, ...change }))
})
test('paged binding validation catches missing/truncated/filter counts', () => {
  const expected = { total: 1000, offset: 500, limit: 500 }
  const page = { total: 1000, filteredCount: 1000, offset: 500, limit: 500, bindings: Array(500).fill({}), capped: false }
  assert.equal(pageProblem(page, expected), false)
  for (const change of [{ total: 500 }, { filteredCount: 500 }, { capped: true }, { offset: 0 }, { bindings: [] }, { ok: false }])
    assert.equal(pageProblem({ ...page, ...change }, expected), true)
  assert.equal(pageProblem({ ...page, offset: 0, filteredCount: 1, bindings: [{}] }, { ...expected, offset: 0, filtered: 1 }), false)
})
test('credentials are file inputs and sanitized errors never expose password/session', () => {
  const sid = 'f'.repeat(32), password = 'private value'
  assert.equal(redact(`failed ${password} ${sid}`, password), 'failed [password] [session]')
  assert.throws(() => options(['--password', password]))
  assert.deepEqual(options(['--help']), { help: true })
  for (const bad of ['0', '5001', '1.5', '1000;echo'])
    assert.throws(() => options(['--profile', 'p', '--out', 'o', '--password-file', 's', '--browser', 'b', '--lan', bad]))
  assert.throws(() => options(['--profile', 'p', '--out', 'o', '--password-file', '/private/password', '--browser', 'b', '--lan', '1', '--wsl-distro', 'Ubuntu;echo']))
  assert.throws(() => options(['--profile', 'p', '--out', 'o', '--password-file', 's', '--browser', 'b', '--lan', '1', '--navigation-mode', 'ignore-errors']))
})

function readableInfo() {
  // Contract-supported status subset of actual bm.wanbind.info, not page flags.
  return { object: 'bm.wanbind', method: 'info', args: {}, status: 0, phase: 'bindings',
    framePath: '/bm/', frameTag: 'frame-3', receivedAt: 1000,
    requestStart: { sequence: 1, phase: 'bindings', startedMonotonicMs: 1000, frameTag: 'frame-3',
      framePath: '/bm/', documentGeneration: 1, ownerDetachedAtStart: false },
    value: { read: true, complete: true, auditing: null } }
}

test('binding acceptance requires typed readable complete info, not fabricated page metadata', () => {
  const healthy = readableInfo()
  assert.equal(bindingInfoProblem(healthy), false)
  for (const change of [{ read: false }, { read: 1 }, { read: 'true' }, { read: undefined },
    { complete: false }, { complete: 1 }, { complete: 'true' }, { complete: undefined },
    { auditing: undefined }, { auditing: false }, { auditing: '' },
    { auditing: { done: 100, total: 500, sweep: 0 } }, { ok: false }])
    assert.equal(bindingInfoProblem({ ...healthy, value: { ...healthy.value, ...change } }), true)
  for (const value of [undefined, null, [], 'unread', false]) assert.equal(bindingInfoProblem({ ...healthy, value }), true)
  assert.equal(bindingInfoProblem(undefined), true)
  const page = { total: 1, filteredCount: 1, offset: 0, limit: 500,
    capped: false, bindings: [{ id: 'one' }] }
  assert.equal(pageProblem(page, { total: 1, offset: 0, limit: 500 }), false)
  assert.equal(Object.hasOwn(page, 'read'), false)
  assert.equal(Object.hasOwn(page, 'auditing'), false)
})

test('WAN status must belong to the current bindings document and successful info RPC', () => {
  const healthy = readableInfo()
  const checkpoint = { sequence: 0, checkpointMonotonicMs: 900, frameTag: 'frame-3',
    framePath: '/bm/', documentGeneration: 1, ownerDetached: false }
  assert.equal(findBindingInfo([healthy], 0, checkpoint), healthy)
  assert.equal(bindingInfoProblem(findBindingInfo([healthy], 0, checkpoint)), false)
  assert.equal(findBindingInfo([healthy], 1, checkpoint), undefined)
  for (const change of [{ object: 'bm.agent' }, { method: 'bindings' }, { status: 4 },
    { args: undefined }, { args: [] }, { requestStart: undefined }])
    assert.equal(findBindingInfo([{ ...healthy, ...change }], 0, checkpoint), undefined)
  for (const change of [{ phase: 'authenticated' }, { framePath: '/cgi-bin/luci/admin/status/overview' },
    { frameTag: 'frame-2' }, { frameTag: undefined }, { documentGeneration: 2 },
    { documentGeneration: undefined }, { ownerDetachedAtStart: true }, { ownerDetachedAtStart: undefined },
    { frameUnavailableAtStart: true }, { sequence: 0 }, { sequence: '1' }, { sequence: 0.5 },
    { startedMonotonicMs: 899 }, { startedMonotonicMs: undefined }])
    assert.equal(findBindingInfo([{ ...healthy, requestStart: { ...healthy.requestStart, ...change } }], 0, checkpoint), undefined)
  for (const since of [-1, 0.5, 2, '0']) assert.equal(findBindingInfo([healthy], since, checkpoint), undefined)
  for (const change of [{ frameTag: '' }, { frameTag: 'frame-0' }, { frameTag: 'frame-4' },
    { frameTag: undefined }, { sequence: -1 }, { sequence: '0' }, { sequence: 0.5 },
    { checkpointMonotonicMs: undefined }, { checkpointMonotonicMs: -1 },
    { framePath: '/cgi-bin/luci/admin/status/overview' }, { documentGeneration: 0 },
    { documentGeneration: undefined }, { ownerDetached: true }, { ownerDetached: undefined }])
    assert.equal(findBindingInfo([healthy], 0, { ...checkpoint, ...change }), undefined)
  assert.equal(findBindingInfo([healthy], 0, undefined), undefined)
  const current = { ...healthy, receivedAt: 2000 }
  assert.equal(findBindingInfo([healthy, current], 1, checkpoint), current)
  const unread = { ...current, value: { ...current.value, read: false } }
  assert.equal(findBindingInfo([healthy, unread], 0, checkpoint), unread)
  assert.equal(bindingInfoProblem(findBindingInfo([healthy, unread], 0, checkpoint)), true)
})
function orderFixture() {
  // The explicit WAN groups follow ucode lowercase lexical order: wan_10
  // precedes wan_2. Interleaved original rows make this an actual permutation.
  const original = Array.from({ length: 1000 }, (_, i) => ({ id: 'client_' + i,
    ip: '10.10.' + Math.floor(i / 250) + '.' + (i % 250 + 2),
    mac: '02:00:00:' + String(i).padStart(6, '0').match(/../g).join(':'),
    wan: ['wan_1', 'WAN_10', 'wan_2'][i % 3] }))
  const ordered = ['wan_1', 'WAN_10', 'wan_2'].flatMap(wan => original.filter(row => row.wan === wan))
  const pages = rows => [0, 500].map(offset => ({ total: 1000, filteredCount: 1000,
    offset, limit: 500, capped: offset === 0, sort: 'wan', bindings: rows.slice(offset, offset + 500) }))
  return { original, ordered, pages }
}

test('WAN sorting follows lowercase lexical semantics through all 1000 rows and page boundaries', () => {
  const { original, ordered, pages } = orderFixture()
  assert.equal(bindingOrderProblem(pages(ordered), original), false)
  const reverse = [...ordered].reverse()
  assert.equal(bindingOrderProblem(pages(reverse).map(page => ({ ...page, sort: '-wan' })), original, '-wan'), false)
  const ties = Array.from({ length: 1000 }, (_, i) => ({ ...original[i], wan: i % 2 ? 'WAN_A' : 'wan_a' }))
  assert.equal(bindingOrderProblem(pages([...ties].reverse()), ties), false)
  const crossed = [...ordered.slice(500), ...ordered.slice(0, 500)]
  assert.equal(bindingOrderProblem(pages(crossed), original), true)
  const within = [...ordered]; [within[333], within[334]] = [within[334], within[333]]
  assert.equal(bindingOrderProblem(pages(within), original), true)
  const natural = ['wan_1', 'wan_2', 'WAN_10'].flatMap(wan => original.filter(row => row.wan === wan))
  assert.equal(bindingOrderProblem(pages(natural), original), true)
})

test('sorted-page acceptance refuses bad envelopes and changed, duplicate or malformed client rows', () => {
  const { original, ordered, pages } = orderFixture()
  assert.equal(bindingOrderProblem(pages(ordered), original), false)
  for (const change of [{ total: 999 }, { filteredCount: 999 }, { offset: 1 }, { limit: 100 },
    { capped: false }, { sort: '-wan' }, { sort: 'pref' }, { sort: undefined }, { ok: false },
    { bindings: [] }, { bindings: { length: 500 } }]) {
    const bad = pages(ordered); bad[0] = { ...bad[0], ...change }
    assert.equal(bindingOrderProblem(bad, original), true)
  }
  for (const change of [{ id: 'other' }, { ip: '10.99.0.2' }, { mac: '02:ff:ff:ff:ff:ff' },
    { wan: 'wan_other' }, { wan: 1 }]) {
    const rows = [...ordered]; rows[0] = { ...rows[0], ...change }
    assert.equal(bindingOrderProblem(pages(rows), original), true)
  }
  const duplicate = [...ordered]; duplicate[1] = duplicate[0]
  assert.equal(bindingOrderProblem(pages(duplicate), original), true)
  for (const rows of [null, []])
    assert.equal(bindingOrderProblem([], rows), true)
  for (const change of [null, { ...original[0], wan: 'wän' }, { ...original[0], wan: undefined }]) {
    const badOriginal = [...original]; badOriginal[0] = change
    const badOrdered = ordered.map(row => row.id === original[0].id ? change : row)
    assert.equal(bindingOrderProblem(pages(badOrdered), badOriginal), true)
  }
  assert.equal(bindingOrderProblem(pages(ordered), [...original.slice(0, 999), original[0]]), true)
  assert.equal(bindingOrderProblem([pages(ordered)[0]], original), true)
  assert.equal(bindingOrderProblem(pages(ordered), original, 'pref'), true)
})

test('request-start producer refuses delayed old polls and reused-frame documents before adopting actual next poll', () => {
  let now = 100, detached = false
  const frame = { url: () => 'http://127.0.0.1:18080/bm/#/wanbind/bindings', isDetached: () => detached }
  const starts = new RequestWitnesses(owner => owner === frame ? 'frame-3' : 'frame-4', () => now)
  const request = () => ({ frame: () => frame, postData: () => { throw Error('credentials must not be read') } })
  // These are the actual event producer and same-Request response lookup;
  // only the external browser Frame/Request objects and monotonic clock are fake.
  starts.navigated(frame)
  const previousPage = request()
  starts.start(previousPage, 'bindings')
  now = 200
  const checkpoint = starts.checkpoint(frame)
  const response = (req, value = readableInfo().value) => ({ ...readableInfo(), value,
    receivedAt: 999999, phase: 'bindings', frameTag: 'frame-3', framePath: '/bm/',
    requestStart: starts.get(req) })
  assert.equal(starts.isCurrent(frame, checkpoint), true)
  assert.equal(findBindingInfo([response(previousPage)], 0, checkpoint), undefined)
  now = 300
  const nextPoll = request(), witness = starts.start(nextPoll, 'bindings')
  const next = response(nextPoll)
  assert.equal(findBindingInfo([next], 0, checkpoint), next)
  assert.equal(bindingInfoProblem(next), false)
  assert.equal(Object.isFrozen(witness), true)
  assert.deepEqual(Object.keys(witness).sort(), ['documentGeneration', 'framePath', 'frameTag',
    'ownerDetachedAtStart', 'phase', 'sequence', 'startedMonotonicMs'].sort())
  // Arrival-time phase/path/tag cannot repair a prior-phase request witness.
  now = 400
  const priorPhase = request(); starts.start(priorPhase, 'authenticated')
  assert.equal(findBindingInfo([response(priorPhase)], 0, checkpoint), undefined)
  assert.equal(findBindingInfo([response(request())], 0, checkpoint), undefined)
  const unavailable = { frame: () => { throw Error('no frame') } }
  starts.start(unavailable, 'bindings')
  assert.equal(findBindingInfo([response(unavailable)], 0, checkpoint), undefined)
  // Same Frame identity and same URL do not mean the same observed document.
  starts.navigated(frame)
  assert.equal(starts.isCurrent(frame, checkpoint), false)
  now = 500
  const currentCheckpoint = starts.checkpoint(frame)
  assert.equal(currentCheckpoint.frameTag, checkpoint.frameTag)
  assert.equal(currentCheckpoint.framePath, checkpoint.framePath)
  assert.notEqual(currentCheckpoint.documentGeneration, checkpoint.documentGeneration)
  assert.equal(findBindingInfo([response(nextPoll)], 0, currentCheckpoint), undefined)
  now = 600
  const currentPoll = request(); starts.start(currentPoll, 'bindings')
  const current = response(currentPoll)
  assert.equal(starts.isCurrent(frame, currentCheckpoint), true)
  assert.equal(findBindingInfo([current], 0, currentCheckpoint), current)
  assert.equal(bindingInfoProblem(current), false)
  detached = true
  const detachedPoll = request(); starts.start(detachedPoll, 'bindings')
  assert.equal(starts.isCurrent(frame, currentCheckpoint), false)
  assert.equal(findBindingInfo([response(detachedPoll)], 0, currentCheckpoint), undefined)
  detached = false
  for (const change of [{ read: false }, { read: 1 }, { complete: false }, { complete: 'true' },
    { auditing: undefined }, { auditing: { done: 100, total: 500, sweep: 0 } }]) {
    now++
    const poll = request(); starts.start(poll, 'bindings')
    const actual = response(poll, { ...readableInfo().value, ...change })
    assert.equal(findBindingInfo([actual], 0, currentCheckpoint), actual)
    assert.equal(bindingInfoProblem(actual), true)
  }
  const unobserved = { url: frame.url, isDetached: () => false }
  const noDocument = { frame: () => unobserved }
  const noDocumentCheckpoint = starts.checkpoint(unobserved)
  starts.start(noDocument, 'bindings')
  assert.equal(findBindingInfo([response(noDocument)], 0, noDocumentCheckpoint), undefined)
})