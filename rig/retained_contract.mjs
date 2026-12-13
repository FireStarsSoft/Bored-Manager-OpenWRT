#!/usr/bin/env node
// Offline assessment of pinned, already closed router replies. Never calls a router.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { loadContractDir } from '../scripts/gen-contract.mjs'
import { pageProblem, bindingInfoProblem, bindingOrderProblem } from './luci_case.mjs'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k)
const object = v => !!v && typeof v === 'object' && !Array.isArray(v)
const sha = b => crypto.createHash('sha256').update(b).digest('hex')
function need(ok, why) { if (!ok) throw Error(why) }

// JSON.parse alone silently accepts a duplicate key. Scan the same JSON grammar
// first, including escaped key names, without changing any retained value.
export function strictJson(body) {
  const s = new TextDecoder('utf-8', { fatal: true }).decode(body)
  let i = 0
  const ws = () => { while (/[ \t\r\n]/.test(s[i] ?? '\0')) i++ }
  function string() {
    const start = i++
    while (i < s.length) {
      const c = s[i++]
      if (c === '\\') { i++; continue }
      if (c === '"') return JSON.parse(s.slice(start, i))
    }
    throw Error('unterminated JSON string')
  }
  function value(depth) {
    need(depth <= 64, 'JSON depth bound'); ws()
    if (s[i] === '"') { string(); return }
    if (s[i] === '{') {
      i++; ws(); const keys = new Set()
      if (s[i] === '}') { i++; return }
      for (;;) {
        need(s[i] === '"', 'JSON object key required')
        const k = string(); need(!keys.has(k), 'duplicate JSON key'); keys.add(k)
        ws(); need(s[i++] === ':', 'JSON colon required'); value(depth + 1); ws()
        if (s[i] === '}') { i++; return }
        need(s[i++] === ',', 'JSON object separator required'); ws()
      }
    }
    if (s[i] === '[') {
      i++; ws(); if (s[i] === ']') { i++; return }
      for (;;) { value(depth + 1); ws(); if (s[i] === ']') { i++; return }; need(s[i++] === ',', 'JSON array separator required') }
    }
    const token = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(s.slice(i))
    need(token, 'JSON value required'); i += token[0].length
    if (/^[-0-9]/.test(token[0])) need(Number.isFinite(Number(token[0])), 'nonfinite JSON number')
  }
  value(0); ws(); need(i === s.length, 'trailing JSON input')
  return JSON.parse(s)
}

const stamp = s => [s.dev, s.ino, s.mode, s.uid, s.gid, s.nlink, s.size, s.mtimeNs, s.ctimeNs].map(String).join(':')
export function pinnedRead(q, budget = { files: 0, bytes: 0 }) {
  need(object(q) && Object.keys(q).sort().join(',') === 'bytes,path,sha256'
    && typeof q.path === 'string' && path.isAbsolute(q.path) && Number.isSafeInteger(q.bytes)
    && q.bytes >= 0 && q.bytes <= 32 * 1024 * 1024 && /^[a-f0-9]{64}$/.test(q.sha256), 'exact bounded input descriptor required')
  const p = path.resolve(q.path); need(!p.split(/[\\/]/).some(s => s.startsWith('private-router-')), 'private router excluded')
  const ancestry = []
  for (let d = path.dirname(p);; d = path.dirname(d)) {
    const s = fs.lstatSync(d, { bigint: true }); need(s.isDirectory() && !s.isSymbolicLink(), 'input ancestry redirected')
    ancestry.push([d, [s.dev, s.ino, s.mode, s.uid, s.gid].map(String).join(':')])
    if (path.dirname(d) === d) break
  }
  const before = fs.lstatSync(p, { bigint: true })
  need(before.isFile() && !before.isSymbolicLink() && Number(before.size) === q.bytes, 'bounded regular input required')
  budget.files++; budget.bytes += q.bytes
  need(budget.files <= 8192 && budget.bytes <= 256 * 1024 * 1024, 'aggregate input bound')
  const fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0))
  let body
  try {
    need(stamp(fs.fstatSync(fd, { bigint: true })) === stamp(before), 'input opening identity drift')
    body = Buffer.alloc(q.bytes); let at = 0
    while (at < body.length) { const n = fs.readSync(fd, body, at, body.length - at, null); need(n > 0, 'input short read'); at += n }
    const extra = Buffer.alloc(1); need(fs.readSync(fd, extra, 0, 1, null) === 0, 'input grew')
    need(stamp(fs.fstatSync(fd, { bigint: true })) === stamp(before)
      && stamp(fs.lstatSync(p, { bigint: true })) === stamp(before), 'input closing identity drift')
    need(sha(body) === q.sha256, 'input checksum mismatch')
    for (const [d, old] of ancestry) {
      const s = fs.lstatSync(d, { bigint: true })
      need(s.isDirectory() && !s.isSymbolicLink() && [s.dev, s.ino, s.mode, s.uid, s.gid].map(String).join(':') === old, 'input ancestry attachment drift')
    }
  } finally { fs.closeSync(fd) }
  return body
}

export function pointer(value, p) {
  need(typeof p === 'string' && (p === '' || p.startsWith('/')), 'JSON pointer required')
  for (const raw of p ? p.slice(1).split('/') : []) {
    need(!/~(?![01])/u.test(raw), 'invalid pointer escape')
    const k = raw.replace(/~1/g, '/').replace(/~0/g, '~')
    need((object(value) || Array.isArray(value)) && own(value, k), 'retained JSON pointer absent')
    value = value[k]
  }
  return value
}

// Same four forms as gen-contract.mjs parseFieldType. The existing generator's
// exported loadContractDir validates declarations/enums/records before this is
// used. This projection adds value validation; it changes no contract emitter.
export function fieldType(raw) {
  need(typeof raw === 'string' && raw.length, 'declared field type required')
  const prim = new Set(['string', 'int', 'bool', 'array', 'object', 'double'])
  if (raw.endsWith('?')) { const base = raw.slice(0, -1); need(prim.has(base) || /^[A-Z]/.test(base), 'invalid nullable type'); return { base, nullable: true, array: false, kind: prim.has(base) ? 'prim' : 'record' } }
  if (raw.endsWith("|''")) { const base = raw.slice(0, -3); need(/^[a-z]/.test(base), 'invalid empty enum'); return { base, kind: 'enumOrEmpty' } }
  if (raw.endsWith('[]')) { const base = raw.slice(0, -2); need(['string', 'int', 'double', 'bool'].includes(base) || /^[a-zA-Z]/.test(base) && !prim.has(base), 'invalid array type'); return { base, array: true, nullable: false, kind: prim.has(base) ? 'prim' : /^[A-Z]/.test(base) ? 'record' : 'enum' } }
  return { base: raw, nullable: false, array: false, kind: prim.has(raw) ? 'prim' : /^[A-Z]/.test(raw) ? 'record' : 'enum' }
}

export function validateReply(contract, enums, method, reply, generation = 'current') {
  need(['current', 'legacy'].includes(generation), 'reply generation required')
  need(object(contract?.methods) && own(contract.methods, method), 'method absent from current contract')
  const issues = [], missingLegacy = new Set(), unknown = new Set(), observed = new Set()
  let checkedFields = 0
  const issue = (at, reason) => { need(issues.length < 256, 'reply issue bound'); issues.push({ at, reason }) }
  function typed(v, raw, at, depth = 0) {
    need(depth <= 32, 'record depth bound'); checkedFields++; const t = fieldType(raw)
    if (v === null && t.nullable) return
    if (t.array) { if (!Array.isArray(v)) return issue(at, 'typed array required'); for (let n = 0; n < v.length; n++) typed(v[n], t.base, at + '/' + n, depth + 1); return }
    if (t.kind === 'prim') {
      const valid = t.base === 'string' ? typeof v === 'string' : t.base === 'int' ? Number.isSafeInteger(v)
        : t.base === 'double' ? typeof v === 'number' && Number.isFinite(v) : t.base === 'bool' ? typeof v === 'boolean'
        : t.base === 'array' ? Array.isArray(v) : object(v)
      if (!valid) issue(at, 'expected ' + raw)
      return
    }
    if (t.kind === 'enum' || t.kind === 'enumOrEmpty') {
      const entry = enums.enums?.[t.base]
      need(entry && ['reply', 'both'].includes(entry.direction), 'reply enum declaration required')
      if (!(t.kind === 'enumOrEmpty' && v === '') && !entry.members.includes(v)) issue(at, 'undeclared enum member')
      return
    }
    if (!object(v)) return issue(at, 'record object required')
    const record = contract.records?.[t.base]
    if (!record) { need(!contract.records, 'undefined record'); unknown.add(at + ':untyped-record'); return }
    for (const [k, type] of Object.entries(record.fields)) {
      if (own(v, k)) typed(v[k], type, at + '/' + k, depth + 1)
      else if (!(record.optional ?? []).includes(k)) {
        if (generation === 'legacy') missingLegacy.add(at + '/' + k)
        else issue(at + '/' + k, 'required record field absent')
      }
    }
    for (const k of Object.keys(v)) if (!own(record.fields, k)) unknown.add(at + '/' + k)
  }
  const declared = contract.methods[method].reply
  if (!object(reply)) issue('', 'reply object required')
  else for (const [k, v] of Object.entries(reply)) {
    if (own(declared, k)) { observed.add(k); typed(v, declared[k], '/' + k) }
    else unknown.add('/' + k)
  }
  if (generation === 'current' && method === 'info' && Number.isSafeInteger(contract.apiVersion)
    && reply?.apiVersion !== contract.apiVersion) issue('/apiVersion', 'current object API version differs from contract')
  return { valid: issues.length === 0, issues, checkedFields, observedKeys: [...observed].sort(),
    absentUnionKeys: Object.keys(declared).filter(k => !own(reply ?? {}, k)).sort(),
    legacyUnavailableRecordFields: [...missingLegacy].sort(), unmodelledFields: [...unknown].sort() }
}

const COMPATIBILITY_INFO_IDENTITIES = {
  '2.4.1': { 'bm.agent': { name: 'bm-agent', apiVersion: 3 }, 'bm.pppoe': { name: 'bm-pppoe-pool', apiVersion: 4 }, 'bm.wanbind': { name: 'bm-wanbind', apiVersion: 2 } },
  '3.0.0': { 'bm.agent': { name: 'bm-agent', apiVersion: 4 }, 'bm.pppoe': { name: 'bm-pppoe-pool', apiVersion: 6 }, 'bm.wanbind': { name: 'bm-wanbind', apiVersion: 4 } }
}

export function compareCompatibility(name, before, after, baseline, legacyRelease, currentRelease, currentContract) {
  const i = name.lastIndexOf('.'), obj = name.slice(0, i), method = name.slice(i + 1)
  need(object(before) && object(after) && object(baseline[obj]) && own(baseline[obj], method)
    && Array.isArray(baseline[obj][method]), 'genuine/current/baseline method missing')
  need(legacyRelease === '2.4.1' && currentRelease === '3.0.0', 'exact supported compatibility release pair required')
  const common = Object.keys(before).filter(k => own(after, k)), lost = Object.keys(before).filter(k => !own(after, k))
  const legacyIdentity = COMPATIBILITY_INFO_IDENTITIES[legacyRelease][obj]
  const currentIdentity = COMPATIBILITY_INFO_IDENTITIES[currentRelease][obj]
  const identityValid = method !== 'info' || object(legacyIdentity) && object(currentIdentity)
    && currentContract?.object === obj && currentContract.apiVersion === currentIdentity.apiVersion
    && before.name === legacyIdentity.name && after.name === currentIdentity.name
    && before.apiVersion === legacyIdentity.apiVersion && after.apiVersion === currentIdentity.apiVersion
    && before.release === legacyRelease && after.release === currentRelease
  return { method: name, commonKeys: common.sort(), legacyKeysMissingCurrent: lost.sort(),
    frozenBaselineObserved: baseline[obj][method].filter(k => own(before, k)).sort(),
    frozenBaselineNotObserved: baseline[obj][method].filter(k => !own(before, k)).sort(),
    currentOnlyKeys: Object.keys(after).filter(k => !own(before, k)).sort(), identityValid, valid: lost.length === 0 && identityValid }
}

export function replySemantics(objectName, method, v, args = {}, generation = 'current') {
  const failures = [], observed = [], unobserved = []
  const check = (ok, why) => { if (!ok) failures.push(why) }
  if (!object(v)) return { valid: false, failures: ['reply object required'], observed, unobserved }
  const readable = ['bm.wanbind', 'bm.pppoe'].includes(objectName) && method === 'info'
    || objectName === 'bm.pppoe' && method === 'sessions'
  if (readable && generation === 'current') {
    check(typeof v.read === 'boolean' && typeof v.complete === 'boolean' && own(v, 'auditing'), 'explicit read/complete/auditing required')
    check(v.complete === v.read, 'complete/read disagreement')
    if (v.auditing !== null) check(object(v.auditing) && Number.isSafeInteger(v.auditing.done) && Number.isSafeInteger(v.auditing.total)
      && v.auditing.done >= 0 && v.auditing.total >= v.auditing.done, 'typed audit progress bounds')
    if (v.read === true) { check(v.auditing === null, 'readable inventory has active audit'); observed.push('readable-complete'); unobserved.push('unread/auditing') }
    else { check(v.complete === false, 'unread cannot be complete'); observed.push(v.auditing === null ? 'unread' : 'auditing'); unobserved.push('readable-complete') }
    if (objectName === 'bm.wanbind' && v.read === true) check(!bindingInfoProblem({ value: v }), 'existing binding info predicate')
  } else if (readable) unobserved.push('legacy-read-status-unavailable')
  if (method === 'info' && objectName === 'bm.agent' && generation === 'current') {
    check(typeof v.featuresRead === 'boolean', 'features read status required')
    observed.push(v.featuresRead === true ? 'features-read' : 'features-unread')
    unobserved.push(v.featuresRead === true ? 'features-unread' : 'features-read')
  }
  if ((objectName === 'bm.wanbind' && method === 'bindings') || (objectName === 'bm.pppoe' && method === 'sessions')) {
    if (generation === 'legacy') { unobserved.push('legacy-count/page/capped-status-unavailable'); return { valid: !failures.length, failures, observed, unobserved } }
    if (v.ok === false) { observed.push('refusal'); return { valid: !failures.length, failures, observed, unobserved } }
    const rows = v[method], filtered = v[method === 'sessions' ? 'filtered' : 'filteredCount']
    check(Array.isArray(rows) && Number.isSafeInteger(v.total) && v.total >= 0
      && Number.isSafeInteger(filtered) && filtered >= 0 && filtered <= v.total
      && Number.isSafeInteger(v.offset) && v.offset >= 0 && Number.isSafeInteger(v.limit) && v.limit >= 1 && v.limit <= 500
      && typeof v.capped === 'boolean' && typeof v.sort === 'string', 'typed count/page/capped metadata')
    if (Array.isArray(rows) && Number.isSafeInteger(filtered) && Number.isSafeInteger(v.offset) && Number.isSafeInteger(v.limit)) {
      check(rows.length === Math.min(v.limit, Math.max(0, filtered - v.offset)), 'page row count')
      check(v.capped === (v.offset + rows.length < filtered), 'capped must describe remaining filtered rows')
    }
    if (method === 'bindings') check(!pageProblem(v, { total: v.total, offset: v.offset, limit: v.limit, filtered }), 'existing binding page predicate')
    for (const k of ['offset', 'limit', 'sort']) if (own(args, k)) check(v[k] === args[k], 'request/reply ' + k)
    if (method === 'sessions') check(typeof v.truncated === 'boolean' && v.truncated === v.capped, 'session truncated means remaining pages')
    // An unread response can carry cached rows. Preserve its counts as reported,
    // never turn them into an observed whole-router count or manufacture zero.
    observed.push(v.read === false ? 'reported-page-inventory-unread'
      : v.total === 0 ? 'empty-page' : filtered < v.total ? 'filtered-page' : 'full-population-page')
    observed.push(v.capped ? 'more-pages' : 'last-page')
  }
  return { valid: !failures.length, failures, observed, unobserved }
}

export function loadedPages(replies, expectedClients) {
  need(Number.isSafeInteger(expectedClients) && expectedClients > 0 && expectedClients <= 5000, 'loaded client count required')
  const selected = replies.filter(r => r.object === 'bm.wanbind' && r.method === 'bindings')
  const original = selected.filter(r => r.args?.sort === 'id' && r.args?.filter === '' && r.args?.limit === 500)
  need(original.length === Math.ceil(expectedClients / 500), 'complete loaded original page series required')
  const rows = original.flatMap((r, n) => {
    need(!pageProblem(r.value, { total: expectedClients, offset: n * 500, limit: 500 }), 'loaded original page metadata')
    return r.value.bindings
  })
  need(new Set(rows.map(r => r.id)).size === expectedClients, 'loaded IDs missing or duplicated')
  const sorted = selected.filter(r => r.args?.sort === 'wan' && r.args?.filter === '')
  need(!bindingOrderProblem(sorted.map(r => r.value), rows, 'wan'), 'existing sorted loaded membership/order predicate')
  for (const r of selected) {
    need(r.status === 0 && r.value.total === expectedClients, 'loaded RPC/count mismatch')
    need(replySemantics('bm.wanbind', 'bindings', r.value, r.args).valid, 'loaded page semantics')
    for (const row of r.value.bindings) {
      const old = rows.find(w => w.id === row.id)
      need(old && ['id', 'ip', 'mac', 'wan'].every(k => old[k] === row[k]), 'filtered/page membership changed')
    }
  }
  for (const limit of [50, 100, 500]) need(selected.some(r => r.args?.limit === limit), 'loaded page size absent')
  need(selected.some(r => typeof r.args?.filter === 'string' && r.args.filter && r.value.filteredCount < expectedClients), 'loaded filter observation absent')
  return { complete: true, expectedClients, pageReplies: selected.length, uniqueRows: rows.length,
    limits: [50, 100, 500], sortedMembership: true, filteredMembership: true }
}

function verifySource(q, budget) {
  need(path.resolve(q.path) === path.join(path.dirname(ROOT), 'source-hashes.json'), 'exact candidate source manifest required')
  const m = strictJson(pinnedRead(q, budget)); need(object(m) && Object.keys(m).length > 0, 'source manifest required')
  for (const [name, digest] of Object.entries(m)) {
    need(typeof digest === 'string' && /^[a-f0-9]{64}$/.test(digest) && !path.isAbsolute(name)
      && !name.split(/[\\/]/).some(k => !k || k === '.' || k === '..'), 'source manifest entry invalid')
    const p = path.join(ROOT, name); const s = fs.lstatSync(p)
    pinnedRead({ path: p, bytes: s.size, sha256: digest }, budget)
  }
  return m
}

export function assessRequest(request, budget = { files: 0, bytes: 0 }) {
  need(request.schema === 1 && request.VMContacted === false && request.actualAuthorized === false, 'offline-only request required')
  const manifest = verifySource(request.sourceManifest, budget)
  const contractsDir = path.join(ROOT, 'packages', 'contract')
  const names = fs.readdirSync(contractsDir).filter(n => n.endsWith('.json')).sort()
  need(names.join(',') === Object.keys(manifest).filter(n => /^packages\/contract\/[^/]+\.json$/.test(n)).map(n => path.basename(n)).sort().join(','), 'contract directory census drift')
  const { objects, enums } = loadContractDir(contractsDir) // existing declaration validator, not a second contract catalogue
  const contracts = new Map(objects.map(o => [o.object, o]))
  const baseline = strictJson(pinnedRead(request.baseline, budget))
  need(request.baseline.sha256 === manifest['packages/contract/baseline/2.5.0-replies.frozen.json'], 'frozen baseline must be candidate source')
  need(Array.isArray(request.documents) && request.documents.length >= 1 && request.documents.length <= 16, 'finite documents required')
  const documents = new Map(), pins = []
  for (const d of request.documents) {
    need(typeof d.id === 'string' && !documents.has(d.id) && Array.isArray(d.assertions) && d.assertions.length > 0, 'unique document/assertions required')
    const j = strictJson(pinnedRead(d.pin, budget)); pins.push(d.pin)
    for (const a of d.assertions) need(JSON.stringify(pointer(j, a.pointer)) === JSON.stringify(a.equals), 'closed receipt assertion mismatch: ' + d.id)
    documents.set(d.id, j)
  }
  need(Array.isArray(request.cohorts) && request.cohorts.length > 0 && request.cohorts.length <= 32, 'finite cohorts required')
  const observations = [], cohortMaps = new Map(), loaded = [], seenLabels = new Set(), generations = new Map()
  for (const c of request.cohorts) {
    need(typeof c.id === 'string' && !seenLabels.has(c.id) && documents.has(c.document)
      && ['current', 'legacy'].includes(c.generation), 'unique typed cohort required'); seenLabels.add(c.id)
    const retained = pointer(documents.get(c.document), c.pointer); const values = new Map()
    const replies = c.kind === 'browser' ? retained : c.kind === 'common' && object(retained)
      ? Object.entries(retained).map(([key, value]) => { const i = key.lastIndexOf('.'); return { object: key.slice(0, i), method: key.slice(i + 1), args: {}, value } }) : null
    need(Array.isArray(replies) && replies.length > 0 && replies.length <= 4096, 'retained reply list required')
    for (let n = 0; n < replies.length; n++) {
      const r = replies[n], contract = contracts.get(r.object)
      need(contract && own(contract.methods, r.method) && (c.kind !== 'browser' || r.status === 0) && object(r.args), 'known retained method/browser RPC success required')
      const validation = validateReply(contract, enums, r.method, r.value, c.generation)
      const semantics = replySemantics(r.object, r.method, r.value, r.args, c.generation)
      observations.push({ cohort: c.id, index: n, object: r.object, method: r.method, generation: c.generation,
        rpcSuccessBasis: c.kind === 'browser' ? 'retained status=0' : 'closed common-API decoded mapping; no synthetic status field',
        args: Object.fromEntries(Object.entries(r.args).filter(([k]) => ['offset', 'limit', 'sort'].includes(k))), validation, semantics })
      values.set(r.object + '.' + r.method, r.value)
    }
    cohortMaps.set(c.id, values); generations.set(c.id, c.generation)
    if (c.kind === 'browser') loaded.push({ cohort: c.id, ...loadedPages(replies, c.expectedClients) })
  }
  const comparisons = []
  for (const c of request.comparisons ?? []) {
    const old = cohortMaps.get(c.legacy), current = cohortMaps.get(c.current)
    need(old && current && generations.get(c.legacy) === 'legacy' && generations.get(c.current) === 'current'
      && Array.isArray(c.methods) && c.methods.length > 0, 'explicit compatibility cohorts/methods required')
    for (const name of c.methods) {
      comparisons.push({ legacy: c.legacy, current: c.current,
        ...compareCompatibility(name, old.get(name), current.get(name), baseline, c.legacyRelease, c.currentRelease, contracts.get(name.slice(0, name.lastIndexOf('.')))) })
    }
  }
  const coverage = []
  for (const o of objects) for (const [name, m] of Object.entries(o.methods)) {
    const rows = observations.filter(r => r.object === o.object && r.method === name && r.generation === 'current')
    const keys = new Set(rows.flatMap(r => r.validation.observedKeys))
    coverage.push({ object: o.object, method: name, access: m.access, currentReplies: rows.length,
      observedReplyKeys: [...keys].sort(), unobservedReplyKeys: Object.keys(m.reply).filter(k => !keys.has(k)).sort(),
      observedSemanticBranches: [...new Set(rows.flatMap(r => r.semantics.observed))].sort(),
      unobservedSemanticBranches: [...new Set(rows.flatMap(r => r.semantics.unobserved))].filter(k => !rows.some(r => r.semantics.observed.includes(k))).sort() })
  }
  for (const d of request.documents) pinnedRead(d.pin, budget)
  verifySource(request.sourceManifest, budget)
  return { schema: 1, complete: true,
    selectedRepliesValid: observations.every(r => r.validation.valid && r.semantics.valid) && comparisons.every(r => r.valid),
    fullCurrentContractAcceptance: false, VMContacted: false, actualAuthorized: false,
    scope: 'Pinned closed reply/type/paging and compatibility observations; absent methods/keys/branches are not runtime proof',
    sourceManifest: request.sourceManifest, sourceFiles: Object.keys(manifest).length, inputs: pins,
    observations, comparisons, loaded, coverage, unobservedMethods: coverage.filter(r => !r.currentReplies).map(r => r.object + '.' + r.method),
    physicalRead: { files: budget.files, bytes: budget.bytes }, limitations: [
      'The 2.5.0 frozen baseline is a union of keys from local interpreted branches, not a mandatory key list for every real response.',
      'Legacy absent nested fields and unread/page status remain unavailable; a missing legacy fact is not zero or current support.',
      'Top-level reply keys are branch unions; records enforce required fields. Unknown extension fields are listed, not fabricated as typed.',
      'No unobserved mutation/refusal/unread/auditing branch, current live state, updater transaction, or traffic acceptance is granted.' ] }
}

export function main(argv = process.argv.slice(2)) {
  need(argv.length === 6 && argv[0] === '--request' && argv[2] === '--request-sha256' && argv[4] === '--out', 'exact --request --request-sha256 --out vector required')
  const requestPath = path.resolve(argv[1]), out = path.resolve(argv[5])
  need(!out.startsWith(ROOT + path.sep) && out !== ROOT && !fs.existsSync(out), 'fresh evidence outside source required')
  const q = { path: requestPath, bytes: fs.lstatSync(requestPath).size, sha256: argv[3] }
  const budget = { files: 0, bytes: 0 }, request = strictJson(pinnedRead(q, budget))
  const result = assessRequest(request, budget); pinnedRead(q, budget)
  fs.mkdirSync(out, { recursive: false, mode: 0o700 })
  const body = Buffer.from(JSON.stringify({ ...result, request: q }, null, 2) + '\n')
  need(body.length <= 4 * 1024 * 1024, 'assessment report bound')
  const fd = fs.openSync(path.join(out, 'result.json'), 'wx', 0o600)
  try { fs.writeFileSync(fd, body); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
  console.log(JSON.stringify({ complete: true, selectedRepliesValid: result.selectedRepliesValid,
    replies: result.observations.length, unobservedMethods: result.unobservedMethods.length, result: path.join(out, 'result.json'), VMContacted: false }))
  if (!result.selectedRepliesValid) process.exitCode = 1
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
