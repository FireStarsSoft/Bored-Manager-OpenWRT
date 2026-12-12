import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { loadContractDir } from '../scripts/gen-contract.mjs'
import { strictJson, pinnedRead, pointer, fieldType, validateReply, replySemantics, loadedPages, compareCompatibility } from './retained_contract.mjs'

const pin = p => ({ path: p, bytes: fs.statSync(p).size,
  sha256: crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex') })
function temporary(fn) { const p = fs.mkdtempSync(path.join(os.tmpdir(), 'bm-retained-contract-')); try { return fn(p) } finally { fs.rmSync(p, { recursive: true, force: true }) } }
const enums = { enums: { state: { direction: 'reply', members: ['up', 'down'] } } }
const schema = { methods: { info: { reply: { enabled: 'bool', count: 'int', rate: 'double', nullable: 'int?',
  rows: 'Row[]', state: "state|''", free: 'object', notes: 'string[]', maybe: 'Row?' } } },
  records: { Row: { fields: { id: 'string', value: 'int', state: 'state', extra: 'bool' }, optional: ['extra'] } } }
const valid = () => ({ enabled: true, count: 0, rate: 1.5, nullable: null,
  rows: [{ id: 'row', value: 1, state: 'up' }], state: '', free: {}, notes: ['a'], maybe: null })

test('existing generator validates every actual current declaration before runtime typing', () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
  const { objects, enums: actual } = loadContractDir(path.join(root, 'packages/contract'))
  assert.equal(objects.length, 4)
  for (const obj of objects) for (const m of Object.values(obj.methods)) for (const type of Object.values(m.reply)) {
    const t = fieldType(type)
    if (t.kind === 'enum' || t.kind === 'enumOrEmpty') assert.ok(['reply', 'both'].includes(actual.enums[t.base].direction))
    if (t.kind === 'record' && obj.records) assert.ok(obj.records[t.base])
  }
})

test('nullable primitive arrays enum and required record fields use the declared vocabulary', () => {
  const good = validateReply(schema, enums, 'info', valid())
  assert.equal(good.valid, true); assert.equal(good.checkedFields, 14)
  for (const [key, value] of [['count', false], ['enabled', 1], ['rate', Infinity], ['state', 'alien'],
    ['nullable', false], ['notes', [1]], ['free', []], ['rows', [{ id: 'x', state: 'up' }]], ['maybe', []]]) {
    const result = validateReply(schema, enums, 'info', { ...valid(), [key]: value })
    assert.equal(result.valid, false, key); assert.ok(result.issues.some(r => r.at.startsWith('/' + key)))
  }
  for (const type of ['array[]', 'object[]', 'state?', '']) assert.throws(() => fieldType(type))
})

test('union keys are optional but missing required row keys remain current failures and legacy unknowns', () => {
  assert.equal(validateReply(schema, enums, 'info', {}).valid, true)
  const partial = { rows: [{ id: 'old', state: 'up' }], extension: 1 }
  const current = validateReply(schema, enums, 'info', partial)
  assert.equal(current.valid, false); assert.deepEqual(current.issues, [{ at: '/rows/0/value', reason: 'required record field absent' }])
  const legacy = validateReply(schema, enums, 'info', partial, 'legacy')
  assert.equal(legacy.valid, true); assert.deepEqual(legacy.legacyUnavailableRecordFields, ['/rows/0/value'])
  assert.deepEqual(legacy.unmodelledFields, ['/extension']); assert.ok(legacy.absentUnionKeys.includes('enabled'))
})

test('strict retained JSON refuses duplicate escaped keys nonfinite trailing and nested malformed bodies', () => {
  assert.deepEqual(strictJson(Buffer.from('{"x":[1,true,null,"value"]}')), { x: [1, true, null, 'value'] })
  for (const body of ['{"x":1,"\\u0078":2}', '{"a":{"x":1,"x":2}}', '1e999', '[]false', '{"x":NaN}', '[1,]', '{"x":"unterminated}', '{"x":01}'])
    assert.throws(() => strictJson(Buffer.from(body)), undefined, body)
  assert.throws(() => strictJson(Buffer.from([255])))
  assert.throws(() => strictJson(Buffer.from('['.repeat(66) + '0' + ']'.repeat(66))), /depth bound/)
})

test('pinned real files are freshly read and same-size tamper malformed pins and bounds refuse', () => temporary(dir => {
  const p = path.join(dir, 'reply.json'); fs.writeFileSync(p, '{"ok":true}'); const q = pin(p)
  assert.deepEqual(strictJson(pinnedRead(q)), { ok: true })
  fs.writeFileSync(p, '{"ok":null}')
  assert.throws(() => pinnedRead(q), /checksum mismatch/)
  for (const change of [{ bytes: -1 }, { sha256: '0' }, { path: 'relative.json' }, { unknown: true }, { bytes: 33 << 20 }])
    assert.throws(() => pinnedRead({ ...q, ...change }))
  assert.throws(() => pinnedRead(pin(p), { files: 8192, bytes: 0 }), /aggregate input bound/)
  assert.throws(() => pinnedRead(pin(p), { files: 0, bytes: 256 << 20 }), /aggregate input bound/)
}))

test('any private-router path segment refuses while a not-private-router segment reads normally', () => temporary(dir => {
  for (const name of ['private-router-x', 'private-router-192.0.2.1']) {
    const p = path.join(dir, name, 'reply.json'); fs.mkdirSync(path.dirname(p)); fs.writeFileSync(p, '{}')
    assert.throws(() => pinnedRead(pin(p)), /private router excluded/, name)
  }
  const q = path.join(dir, 'not-private-router-x', 'reply.json'); fs.mkdirSync(path.dirname(q)); fs.writeFileSync(q, '{}')
  assert.deepEqual(strictJson(pinnedRead(pin(q))), {})
}))

test('reader closes its fd and refuses replacement during an actual read', () => temporary(dir => {
  assert.equal(process.platform, 'linux', 'genuine POSIX filesystem fixture required; no platform skip')
  const p = path.join(dir, 'reply.json'); fs.writeFileSync(p, '{}'); const q = pin(p)
  const read = fs.readSync, close = fs.closeSync; let replaced = false, closed = 0
  fs.readSync = (...args) => {
    const n = read(...args)
    if (!replaced) {
      replaced = true; fs.renameSync(p, p + '.retained'); fs.writeFileSync(p, '{}')
      assert.notEqual(fs.statSync(p + '.retained', { bigint: true }).ino, fs.statSync(p, { bigint: true }).ino)
    }
    return n
  }
  fs.closeSync = fd => { closed++; return close(fd) }
  try { assert.throws(() => pinnedRead(q), /closing identity drift/); assert.equal(replaced, true); assert.equal(closed, 1) }
  finally { fs.readSync = read; fs.closeSync = close }
}))

test('stable hardlinks retain original reader semantics and links or redirected parents refuse', () => temporary(dir => {
  assert.equal(process.platform, 'linux', 'genuine POSIX filesystem fixture required; no platform skip')
  const p = path.join(dir, 'reply.json'); fs.writeFileSync(p, '{}')
  const hard = path.join(dir, 'hard.json'); fs.linkSync(p, hard)
  const a = fs.statSync(p, { bigint: true }), b = fs.statSync(hard, { bigint: true })
  assert.equal(a.dev, b.dev); assert.equal(a.ino, b.ino); assert.ok(a.nlink >= 2n); assert.equal(a.nlink, b.nlink)
  assert.equal(pinnedRead(pin(hard)).toString(), '{}')
  const link = path.join(dir, 'link.json'); fs.symlinkSync(p, link, 'file')
  assert.throws(() => pinnedRead({ ...pin(p), path: link }), /regular input/)
  fs.mkdirSync(path.join(dir, 'real')); fs.writeFileSync(path.join(dir, 'real', 'a.json'), '{}')
  const parent = path.join(dir, 'redirect'); fs.symlinkSync(path.join(dir, 'real'), parent, 'junction')
  assert.throws(() => pinnedRead({ ...pin(path.join(dir, 'real', 'a.json')), path: path.join(parent, 'a.json') }), /ancestry redirected/)
}))

test('readable unread and auditing observations stay distinct and unread cached counts are not zero', () => {
  assert.equal(replySemantics('bm.wanbind', 'info', { read: true, complete: true, auditing: null }).valid, true)
  const unread = replySemantics('bm.pppoe', 'sessions', { sessions: [{ id: 'cached' }], total: 1, filtered: 1,
    offset: 0, limit: 500, sort: '', capped: false, truncated: false, blind: 'status-unread', read: false, complete: false, auditing: null })
  assert.equal(unread.valid, true); assert.ok(unread.observed.includes('reported-page-inventory-unread'))
  const audit = replySemantics('bm.pppoe', 'info', { read: false, complete: false, auditing: { done: 1, total: 2 } })
  assert.equal(audit.valid, true); assert.ok(audit.observed.includes('auditing'))
  for (const auditing of [{ done: true, total: 2 }, { done: -1, total: 2 }, { done: 3, total: 2 }, { total: 2 }])
    assert.equal(replySemantics('bm.pppoe', 'info', { read: false, complete: false, auditing }).valid, false)
  for (const v of [{ read: false, complete: true, auditing: null }, { read: true, complete: true, auditing: {} }, { read: true, complete: true }])
    assert.equal(replySemantics('bm.wanbind', 'info', v).valid, false)
  const old = replySemantics('bm.pppoe', 'info', {}, {}, 'legacy')
  assert.equal(old.valid, true); assert.deepEqual(old.unobserved, ['legacy-read-status-unavailable'])
})

const bindings = (rows, offset = 0, limit = 500, filtered = 1000, sort = 'id') => ({ bindings: rows, total: 1000,
  filteredCount: filtered, offset, limit, capped: offset + rows.length < filtered, sort })
test('empty filtered capped and ordinary pages enforce exact typed request metadata', () => {
  assert.equal(replySemantics('bm.wanbind', 'bindings', { bindings: [], total: 0, filteredCount: 0, offset: 0, limit: 500, capped: false, sort: '' }).valid, true)
  const good = bindings(Array.from({ length: 500 }, () => ({})))
  assert.equal(replySemantics('bm.wanbind', 'bindings', good, { offset: 0, limit: 500, sort: 'id' }).valid, true)
  for (const change of [{ total: false }, { filteredCount: -1 }, { filteredCount: 1001 }, { offset: true }, { limit: 501 }, { capped: false }, { bindings: [] }, { sort: 1 }])
    assert.equal(replySemantics('bm.wanbind', 'bindings', { ...good, ...change }, { offset: 0, limit: 500, sort: 'id' }).valid, false)
  const session = { sessions: [{}], total: 2, filtered: 2, offset: 0, limit: 1, sort: '', capped: true, truncated: true, blind: null, read: true, complete: true, auditing: null }
  assert.equal(replySemantics('bm.pppoe', 'sessions', session).valid, true)
  assert.equal(replySemantics('bm.pppoe', 'sessions', { ...session, truncated: false }).valid, false)
})

test('loaded 1000 page membership joins original sorted and filtered replies with existing predicates', () => {
  const rows = Array.from({ length: 1000 }, (_, i) => ({ id: 'row-' + String(i).padStart(4, '0'), ip: 'client-' + i, mac: 'mac-' + i, wan: 'wan' + String(i % 500).padStart(3, '0') }))
  const call = (value, args) => ({ object: 'bm.wanbind', method: 'bindings', status: 0, value, args })
  const replies = [50, 100, 500].map(n => call(bindings(rows.slice(0, n), 0, n), { offset: 0, limit: n, sort: 'id', filter: '' }))
  replies.push(call(bindings(rows.slice(500), 500), { offset: 500, limit: 500, sort: 'id', filter: '' }))
  const sorted = [...rows].sort((a, b) => a.wan < b.wan ? -1 : a.wan > b.wan ? 1 : 0)
  for (const n of [0, 500]) replies.push(call(bindings(sorted.slice(n, n + 500), n, 500, 1000, 'wan'), { offset: n, limit: 500, sort: 'wan', filter: '' }))
  replies.push(call(bindings([rows[999]], 0, 500, 1, 'wan'), { offset: 0, limit: 500, sort: 'wan', filter: 'row-0999' }))
  assert.equal(loadedPages(replies, 1000).uniqueRows, 1000)
  for (const edit of [r => { r[3].value.bindings[0] = r[0].value.bindings[0] }, r => { r[5].value.bindings.reverse() },
    r => { r[6].value.bindings[0].wan = 'foreign' }, r => { r[2].value.capped = false }, r => { r[0].status = 4 }, r => { r.pop() }]) {
    const changed = structuredClone(replies); edit(changed); assert.throws(() => loadedPages(changed, 1000))
  }
})

test('retained selectors require exact own JSON pointer components without inherited fallback', () => {
  assert.equal(pointer({ a: [{ 'x/y': { '~': 1 } }] }, '/a/0/x~1y/~0'), 1)
  for (const p of ['/missing', '/toString', '/a/1', '/a/0/x~2y']) assert.throws(() => pointer({ a: [{}] }, p))
})

test('genuine/current compatibility preserves common keys API and actual release identities without requiring every baseline branch', () => {
  const expected = [ ['bm.agent', 'bm-agent', 3, 4], ['bm.pppoe', 'bm-pppoe-pool', 4, 6], ['bm.wanbind', 'bm-wanbind', 2, 4] ]
  for (const [objectName, name, oldAPI, newAPI] of expected) {
    const before = { name, release: '2.4.1', apiVersion: oldAPI, uptime: 12 }
    const after = { name, release: '3.0.0', apiVersion: newAPI, uptime: 25, native: {} }
    const baseline = { [objectName]: { info: ['name', 'release', 'apiVersion', 'uptime', 'reason'] } }
    const contract = { object: objectName, apiVersion: newAPI }
    const compare = (old, value, schema = contract) => compareCompatibility(objectName + '.info', old, value, baseline, '2.4.1', '3.0.0', schema)
    assert.notEqual(oldAPI, newAPI); assert.equal(compare(before, after).valid, true)
    assert.deepEqual(compare(before, after).frozenBaselineNotObserved, ['reason'])
    for (const change of [{ name: 'wrong' }, { apiVersion: newAPI + 1 }, { apiVersion: oldAPI }, { release: '2.4.1' }])
      assert.equal(compare(before, { ...after, ...change }).valid, false)
    for (const change of [{ name: 'wrong' }, { apiVersion: oldAPI + 1 }, { apiVersion: newAPI }, { release: '3.0.0' }])
      assert.equal(compare({ ...before, ...change }, after).valid, false)
    assert.equal(compare(before, after, { ...contract, apiVersion: newAPI + 1 }).valid, false)
    assert.equal(compare(before, after, { ...contract, object: 'bm.unknown' }).valid, false)
    const missing = { ...after }; delete missing.uptime; assert.equal(compare(before, missing).valid, false)
    assert.throws(() => compareCompatibility(objectName + '.toString', before, after, baseline, '2.4.1', '3.0.0', contract), /method missing/)
    for (const pair of [['2.4.2', '3.0.0'], ['2.4.1', '3.0.1']])
      assert.throws(() => compareCompatibility(objectName + '.info', before, after, baseline, ...pair, contract), /supported compatibility release pair/)
    const unknown = { 'bm.unknown': { info: ['name', 'release', 'apiVersion'] } }
    assert.equal(compareCompatibility('bm.unknown.info', before, after, unknown, '2.4.1', '3.0.0', { object: 'bm.unknown', apiVersion: newAPI }).valid, false)
  }
  const contract = { apiVersion: 4, methods: { info: { reply: { apiVersion: 'int' } } } }
  assert.equal(validateReply(contract, enums, 'info', { apiVersion: 5 }).valid, false)
  assert.throws(() => validateReply(contract, enums, 'toString', {}), /method absent/)
})

// Noncredential projections of the closed real replies that exposed the three
// declaration mismatches. Runtime values stay null; current generator loading
// remains the authority for their declared types.
function actualContract(objectName) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
  const { objects, enums: actual } = loadContractDir(path.join(root, 'packages/contract'))
  return [objects.find(o => o.object === objectName), actual]
}

test('real successful WAN list accepts null reason, error strings, and rejects other reason types', () => {
  const [contract, actual] = actualContract('bm.wanbind')
  // Sanitized windowed success frame: a one-row page still has two whole-router carriers.
  const value = { ok: true, reason: null, read: true, auditing: null,
    wans: [{ name: 'lan', proto: 'static', device: 'br-lan', l3Device: 'br-lan', carrier: 'br-lan',
      up: true, pending: false, uptime: 0, errorCode: '', ipv4: { addr: '192.0.2.1', mask: 24 },
      table: 0, zone: 'lan', role: 'uplink', evidence: [], instance: '', holders: [], pool: '', bindings: [], state: 'warning' }],
    carriers: [{ device: 'br-lan', up: true, wans: ['lan'] }, { device: 'lo', up: true, wans: ['loopback'] }],
    total: 2, filteredCount: 2, offset: 0, limit: 1, capped: true, sort: '' }
  assert.equal(contract.methods.wans.reply.reason, 'string?')
  assert.equal(validateReply(contract, actual, 'wans', value).valid, true)
  assert.equal(validateReply(contract, actual, 'wans', { ok: false, reason: 'netifd did not answer', wans: [], carriers: [] }).valid, true)
  for (const reason of [false, 0, {}, []]) {
    const result = validateReply(contract, actual, 'wans', { ...value, reason })
    assert.equal(result.valid, false)
    assert.ok(result.issues.some(issue => issue.at === '/reason'))
  }
})

test('real readable WAN verification accepts null reason, unread error strings, and rejects other reason types', () => {
  const [contract, actual] = actualContract('bm.wanbind')
  const value = { ok: true, read: true, checked: 0, present: 0, missing: [], extra: [], reason: null }
  assert.equal(contract.methods.verify.reply.reason, 'string?')
  assert.equal(validateReply(contract, actual, 'verify', value).valid, true)
  assert.equal(validateReply(contract, actual, 'verify', { ...value, ok: false, read: false,
    reason: 'the router\'s ip rules could not be read, so there was nothing to compare against' }).valid, true)
  for (const reason of [false, 0, {}, []]) {
    const result = validateReply(contract, actual, 'verify', { ...value, reason })
    assert.equal(result.valid, false)
    assert.ok(result.issues.some(issue => issue.at === '/reason'))
  }
})

test('real complete PPPoE info null audit is typed and active or malformed audit still refuses', () => {
  const [contract, actual] = actualContract('bm.pppoe')
  const value = { name: 'bm-pppoe-pool', release: '3.0.0', apiVersion: 6, read: true, complete: true, auditing: null }
  assert.equal(contract.methods.info.reply.auditing, 'object?')
  assert.equal(validateReply(contract, actual, 'info', value).valid, true)
  assert.equal(replySemantics('bm.pppoe', 'info', value).valid, true)
  for (const auditing of [false, 0, '', []]) assert.equal(validateReply(contract, actual, 'info', { ...value, auditing }).valid, false)
  assert.equal(replySemantics('bm.pppoe', 'info', { ...value, auditing: { done: 1, total: 2 } }).valid, false)
  assert.equal(replySemantics('bm.pppoe', 'info', { ...value, read: false, complete: false, auditing: { done: 1, total: 2 } }).valid, true)
  assert.equal(replySemantics('bm.pppoe', 'info', { ...value, read: false, complete: false, auditing: { done: 3, total: 2 } }).valid, false)
})

test('real empty PPPoE sessions preserve null audit and typed page or unread semantics', () => {
  const [contract, actual] = actualContract('bm.pppoe')
  const value = { sessions: [], total: 0, filtered: 0, offset: 0, limit: 500, truncated: false, read: true, complete: true, auditing: null, sort: '', capped: false }
  assert.equal(contract.methods.sessions.reply.auditing, 'object?')
  assert.equal(validateReply(contract, actual, 'sessions', value).valid, true)
  assert.equal(replySemantics('bm.pppoe', 'sessions', value).valid, true)
  for (const auditing of [false, 0, '', []]) assert.equal(validateReply(contract, actual, 'sessions', { ...value, auditing }).valid, false)
  assert.equal(replySemantics('bm.pppoe', 'sessions', { ...value, read: false, complete: true }).valid, false)
  assert.equal(replySemantics('bm.pppoe', 'sessions', { ...value, capped: true }).valid, false)
})

test('real idle updater null migrated stays unknown while apply and rollback Boolean contracts stay strict', () => {
  const [contract, actual] = actualContract('bm.agent')
  const value = { state: null, step: null, from: '3.0.0', to: '3.0.0', packages: [], at: 0, job: null, migrated: null, reason: null, detail: null, apkRunning: false, direction: null }
  assert.equal(contract.methods.update_status.reply.migrated, 'bool?')
  assert.equal(validateReply(contract, actual, 'update_status', value).valid, true)
  for (const migrated of [false, true]) assert.equal(validateReply(contract, actual, 'update_status', { ...value, migrated }).valid, true)
  for (const migrated of [0, '', {}, []]) assert.equal(validateReply(contract, actual, 'update_status', { ...value, migrated }).valid, false)
  for (const method of ['update_apply', 'update_rollback']) {
    assert.equal(contract.methods[method].reply.migrated, 'bool')
    assert.equal(validateReply(contract, actual, method, { migrated: null }).valid, false)
    assert.equal(validateReply(contract, actual, method, { migrated: false }).valid, true)
  }
})
