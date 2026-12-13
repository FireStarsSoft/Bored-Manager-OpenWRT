#!/usr/bin/env node
// Real browser acceptance; every run uses the same cases and records failures.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { options, target, pageProblem, bindingInfoProblem, findBindingInfo, RequestWitnesses, bindingOrderProblem, redact, prepareOutput, readPassword, withDeadline, findReply, streamedRpcIds, navigationAbandonsRead, FrameReadAbandoned, SERVICES } from './luci_case.mjs'
import { destroyLuciSession } from './http_rpc.mjs'

const opts = options(process.argv.slice(2))
if (opts.help) {
  console.log('node rig/luci-browser.mjs --profile /private/scale.json --out /private/ui-run-01 --lan 1000 --source rig_clients --password-file /private/root-password --browser /path/to/chrome [--contract-rev 16] [--wsl-distro Ubuntu] [--navigation-mode rapid|settled]')
  process.exit(0)
}
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const profile = JSON.parse(fs.readFileSync(opts.profile, 'utf8')), vm = target(profile)
const out = prepareOutput(opts.out, root), base = vm.http
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const sources = () => Object.fromEntries(['rig/luci-browser.mjs', 'rig/luci_case.mjs', 'rig/http_rpc.mjs', 'package-lock.json'].map(p => [p, hash(path.join(root, p))]))
const report = { schema: 1, case: 'luci-paged-bindings', target: vm, complete: false, calibrated: false,
  startedAt: new Date().toISOString(), expectedClients: opts.lan, bindingSource: opts.source, navigationMode: opts['navigation-mode'],
  profileSha256: hash(opts.profile), sourceHashes: sources(), checks: [], replies: [], errors: [],
  rpcErrors: [], resources: [], responseReads: [], abandonedReads: [], httpTrace: [], frameEvents: [], requestStarts: [], controlLoginErrors: [], matchedControlLoginErrors: [] }
const save = () => fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n', { mode: 0o600 })
function check(name, pass, details) {
  report.checks.push({ name, pass: !!pass, ...(details === undefined ? {} : { details }) }); save()
  if (!pass) throw Error(name)
}
save()
let browser, context, page, frame, onResponse, onRequest, password = '', sessionId = '', phase = 'login', collectResources = true
const pending = new Set()
const responseRows = new WeakMap()
const frameTags = new WeakMap()
const abandonReads = new Map()
let nextFrameTag = 1
let bindingDocumentSince = 0
function frameTag(owner) {
  if (!frameTags.has(owner)) frameTags.set(owner, 'frame-' + nextFrameTag++)
  return frameTags.get(owner)
}
const requestWitnesses = new RequestWitnesses(frameTag)
async function responseBody(response, kind, responsePhase, methods = []) {
  const row = { phase: responsePhase, method: response.request().method(), path: new URL(response.url()).pathname,
    kind, methods, startedAt: new Date().toISOString() }
  try {
    const owner = response.request().frame()
    row.framePath = new URL(owner.url()).pathname
    row.frameTag = frameTag(owner)
    row.ownerDetachedAtStart = owner.isDetached()
  } catch { row.frameUnavailableAtStart = true }
  responseRows.set(response.request(), row)
  report.responseReads.push(row)
  try {
    const abandoned = new Promise((_, reject) => abandonReads.set(row, reject))
    const body = await withDeadline(Promise.race([kind === 'json' ? response.json() : response.body(), abandoned]), 15000, row.method + ' ' + row.path)
    row.outcome = 'body-complete'
    return body
  } catch (error) {
    if (error instanceof FrameReadAbandoned) row.outcome = 'abandoned-by-navigation'
    else { row.outcome = 'failed'; row.error = redact(error.message, password) }
    throw error
  } finally {
    abandonReads.delete(row)
    row.finishedAt = new Date().toISOString()
    save()
  }
}
async function mounted() {
  await page.locator('iframe[src^="/bm/"]').waitFor({ timeout: 25000 })
  frame = await page.locator('iframe[src^="/bm/"]').elementHandle().then(x => x.contentFrame())
  await frame.getByRole('button', { name: /Switch to the .* theme/ }).waitFor({ timeout: 25000 })
}
async function reply(method, query, since = 0, object = 'bm.wanbind') {
  const deadline = performance.now() + 25000
  while (performance.now() < deadline) {
    const found = findReply(report.replies, object, method, query, since)
    if (found) return found.value
    await page.waitForTimeout(100)
  }
  throw Error('No actual router response for ' + method + ' ' + JSON.stringify(query))
}
async function bindings(label, value, offset, limit, filtered = opts.lan) {
  check(label, !pageProblem(value, { total: opts.lan, offset, limit, filtered }),
    { offset, limit, rows: value?.bindings?.length, total: value?.total, filtered: value?.filteredCount })
  // Wait for an info request actually started after this page checkpoint.
  // A delayed earlier request or reused Frame's prior document cannot qualify.
  const infoSince = Math.max(bindingDocumentSince, report.replies.length)
  const checkpoint = requestWitnesses.checkpoint(frame)
  const deadline = performance.now() + 25000
  let info
  while (performance.now() < deadline) {
    if (!requestWitnesses.isCurrent(frame, checkpoint)) break
    info = findBindingInfo(report.replies, infoSince, checkpoint)
    if (info) break
    await page.waitForTimeout(100)
  }
  check(label + ' has current-frame readable complete WAN facts', !!info && !bindingInfoProblem(info),
    info ? { checkpoint, minimumReplyIndex: infoSince, replyIndex: report.replies.indexOf(info),
      requestStart: info.requestStart, receivedAt: info.receivedAt,
      read: info.value?.read, complete: info.value?.complete, auditing: info.value?.auditing } : { missing: true, checkpoint })
}
async function route(fragment) {
  await page.waitForFunction(hash => location.hash === hash, '#' + fragment)
  await frame.waitForFunction(hash => location.hash === hash, '#' + fragment)
  check('outer/frame route ' + fragment, page.url() === base + SERVICES + '#' + fragment && frame.url() === base + '/bm/#' + fragment)
}
try {
  password = readPassword(opts)
  if (!password) throw Error('Password file is empty')
  const { chromium } = await import('playwright-core')
  browser = await chromium.launch({ headless: true, executablePath: opts.browser })
  report.browserVersion = browser.version()
  // Independent clean-context control: retain upstream LuCI login errors,
  // and match exact signatures instead of ignoring all pre-login failures.
  const control = await browser.newContext({ locale: 'en-US' })
  const controlPage = await control.newPage()
  controlPage.on('pageerror', error => report.controlLoginErrors.push(redact(error.message, password)))
  await controlPage.goto(base + '/cgi-bin/luci/admin/status/overview')
  await controlPage.locator('input[name="luci_password"]').waitFor()
  await controlPage.waitForTimeout(1500)
  await control.close()
  context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, locale: 'en-US' })
  page = await context.newPage()
  const network = await context.newCDPSession(page), requests = new Map(), streams = new Map()
  const streamAppend = (id, bytes) => {
    const stream = streams.get(id)
    if (!stream || stream.prefix.length > 2 * 1024 * 1024) return
    if (stream.starting) stream.queued.push(bytes)
    else stream.prefix += bytes.toString('utf8')
    if (!stream.starting) requests.get(id).responseEnvelopeIds = streamedRpcIds(stream.prefix)
  }
  await network.send('Network.enable')
  network.on('Network.requestWillBeSent', event => {
    if (event.request.method !== 'POST' || new URL(event.request.url).pathname !== '/ubus/') return
    let calls = []
    try { const value = JSON.parse(event.request.postData); calls = Array.isArray(value) ? value : [value] } catch {}
    const row = { requestId: event.requestId, phase, at: event.timestamp, observedAt: new Date().toISOString(),
      frameId: event.frameId, loaderId: event.loaderId,
      methods: calls.map(x => [x?.params?.[1], x?.params?.[2]]), dataBytes: 0,
      calls: calls.map(x => ({ id: x?.id, object: x?.params?.[1], method: x?.params?.[2] })),
      bmReadArgs: calls.filter(x => x?.params?.[1] === 'bm.agent'
        && ['update_status', 'readiness', 'config_list', 'tune_get', 'capacity'].includes(x?.params?.[2]))
        .map(x => ({ method: x.params[2], args: x.params[3] })) }
    requests.set(event.requestId, row); report.httpTrace.push(row)
  })
  network.on('Network.responseReceived', async event => {
    const row = requests.get(event.requestId)
    if (!row) return
    row.status = event.response.status
    row.headers = Object.fromEntries(Object.entries(event.response.headers)
      .filter(([key]) => ['content-length', 'transfer-encoding', 'content-type', 'connection'].includes(key.toLowerCase())))
    row.responseAt = event.timestamp
    const stream = { prefix: '', queued: [], starting: true }
    streams.set(event.requestId, stream)
    try {
      const result = await network.send('Network.streamResourceContent', { requestId: event.requestId })
      stream.prefix = Buffer.from(result.bufferedData, 'base64').toString('utf8')
      stream.starting = false
      for (const bytes of stream.queued) streamAppend(event.requestId, bytes)
      stream.queued = []
      row.responseEnvelopeIds = streamedRpcIds(stream.prefix)
    } catch (error) { row.streamError = redact(error.message, password) }
  })
  network.on('Network.dataReceived', event => {
    const row = requests.get(event.requestId)
    if (row) row.dataBytes += event.dataLength
    if (event.data) streamAppend(event.requestId, Buffer.from(event.data, 'base64'))
  })
  network.on('Network.loadingFinished', event => {
    const row = requests.get(event.requestId)
    if (row) { row.finishedAt = event.timestamp; row.encodedBytes = event.encodedDataLength; save() }
  })
  network.on('Network.loadingFailed', event => {
    const row = requests.get(event.requestId)
    if (row) { row.failedAt = event.timestamp; row.failure = event.errorText; row.canceled = event.canceled; save() }
  })
  await network.send('Page.enable')
  network.on('Page.frameNavigated', event => {
    let path
    try { path = new URL(event.frame.url).pathname } catch { path = 'non-http' }
    report.frameEvents.push({ kind: 'cdp-navigated', at: new Date().toISOString(), phase,
      frameId: event.frame.id, parentId: event.frame.parentId, loaderId: event.frame.loaderId, type: event.type, path })
    save()
  })
  network.on('Page.frameDetached', event => {
    report.frameEvents.push({ kind: 'cdp-detached', at: new Date().toISOString(), phase,
      frameId: event.frameId, reason: event.reason }); save()
  })
  page.on('framenavigated', owner => {
    const documentGeneration = requestWitnesses.navigated(owner)
    let path
    try { path = new URL(owner.url()).pathname } catch { path = 'non-http' }
    report.frameEvents.push({ kind: 'navigated', at: new Date().toISOString(), phase,
      frameTag: frameTag(owner), documentGeneration, path, parentTag: owner.parentFrame() ? frameTag(owner.parentFrame()) : null }); save()
  })
  page.on('framedetached', owner => {
    const at = new Date().toISOString(), tag = frameTag(owner)
    const event = { kind: 'detached', at, phase, frameTag: tag }
    report.frameEvents.push(event)
    for (const row of report.responseReads) {
      if (row.frameTag === tag && !row.finishedAt) {
        row.ownerDetachedAt = at
        if (navigationAbandonsRead(row, event, report.departure)) {
          row.cancellationProof = { event, departure: report.departure }
          abandonReads.get(row)?.(new FrameReadAbandoned())
        }
      }
    }
    save()
  })
  page.on('pageerror', error => report.errors.push({ phase, message: redact(error.message, password) }))
  page.on('requestfinished', request => {
    const row = responseRows.get(request)
    if (row) { row.requestFinishedAt = new Date().toISOString(); save() }
  })
  page.on('requestfailed', request => {
    const row = responseRows.get(request)
    if (row) { row.requestFailedAt = new Date().toISOString(); row.requestFailure = redact(request.failure()?.errorText, password); save() }
  })
  onRequest = request => {
    if (request.method() !== 'POST' || !/^\/ubus\/?$/.test(new URL(request.url()).pathname)) return
    report.requestStarts.push(requestWitnesses.start(request, phase)); save()
  }
  page.on('request', onRequest)
  onResponse = response => {
    const responsePhase = phase
    const promise = (async () => {
      const request = response.request()
      const requestStart = requestWitnesses.get(request)
      if (request.method() === 'POST') {
        let body
        try { body = request.postDataJSON() } catch { return }
        const calls = Array.isArray(body) ? body : [body]
        if (!calls.some(x => x?.method === 'call' && typeof x?.params?.[1] === 'string')) return
        const answer = await responseBody(response, 'json', responsePhase, calls.map(x => [x?.params?.[1], x?.params?.[2]]))
        for (const answerRow of Array.isArray(answer) ? answer : [answer]) {
          const call = calls.find(x => x?.id === answerRow.id)
          if (!call) continue
          // params[0], HTTP cookies and login requests never enter evidence.
          if (answerRow.error || (Array.isArray(answerRow.result) && answerRow.result[0] !== 0))
            report.rpcErrors.push({ phase: responsePhase, object: call.params[1], method: call.params[2],
              framePath: responseRows.get(request)?.framePath, error: answerRow.error,
              status: answerRow.result?.[0], receivedAt: Date.now() })
          if (call.params[1]?.startsWith('bm.')) report.replies.push({ phase: responsePhase,
            object: call.params[1], method: call.params[2], args: call.params[3],
            status: answerRow.result?.[0], value: answerRow.result?.[1], receivedAt: Date.now(),
            requestStart })
        }
      } else if (collectResources && ['document', 'script', 'stylesheet', 'font'].includes(request.resourceType())) {
        const url = new URL(response.url())
        if (url.origin === base) report.resources.push({ path: url.pathname, bytes: (await responseBody(response, 'bytes', responsePhase)).length,
          type: request.resourceType(), status: response.status() })
      }
    })().catch(error => {
      if (error instanceof FrameReadAbandoned) report.abandonedReads.push(responseRows.get(response.request()))
      else report.errors.push({ phase: responsePhase, message: redact(error.message, password) })
    })
      .finally(() => pending.delete(promise))
    pending.add(promise)
  }
  page.on('response', onResponse)
  await page.goto(base + SERVICES)
  await page.locator('input[name="luci_username"]').fill('root')
  await page.locator('input[name="luci_password"]').fill(password)
  // Give pre-login LuCI calls a chance to settle before identifying app errors.
  await page.waitForTimeout(1500)
  await Promise.allSettled([...pending])
  report.matchedControlLoginErrors = report.errors.filter(e => e.phase === 'login' && report.controlLoginErrors.includes(e.message))
  phase = 'authenticated'
  await page.locator('input[name="luci_password"]').press('Enter')
  await mounted()
  sessionId = await page.evaluate(() => window.L?.env?.sessionid ?? '')
  await page.waitForTimeout(1500)
  await Promise.allSettled([...pending]); collectResources = false
  check('same-origin Services frame and no second login', page.url().startsWith(base + SERVICES)
    && frame.url().startsWith(base + '/bm/') && await frame.locator('input[type="password"]').count() === 0)
  check('session absent from URLs and legacy storage', !/[a-f0-9]{32}/.test(page.url() + frame.url())
    && await frame.evaluate(() => sessionStorage.getItem('bm-ui.session') === null))
  const board = await withDeadline(page.evaluate(async () => {
    const sid = window.L?.env?.sessionid
    if (!sid) throw Error('LuCI session not available for board verification')
    const response = await fetch('/ubus/', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 99001, method: 'call', params: [sid, 'system', 'board', {}] }) })
    const reply = await response.json()
    if (reply?.result?.[0] !== 0) throw Error('Cannot verify HTTP target board')
    return reply.result[1]
  }), 15000, 'HTTP board verification')
  report.board = board
  check('HTTP belongs to the selected QEMU VM', board.hostname === vm.hostname && board.release?.target === 'x86/64' && board.model?.includes('QEMU'))
  const info = report.replies.find(x => x.object === 'bm.agent' && x.method === 'info')?.value
  report.agent = info
  check('agent info received', Number.isInteger(info?.contractRev))
  if (opts['contract-rev']) check('expected candidate contract revision', info.contractRev === Number(opts['contract-rev']))
  const ui = new Map(report.resources.filter(x => x.path.startsWith('/bm/')).map(x => [x.path, x.bytes]))
  report.firstLoad = { bmUiBytes: [...ui.values()].reduce((a, b) => a + b, 0),
    allLuciResourceBytes: report.resources.reduce((a, b) => a + b.bytes, 0),
    scope: 'Decoded document/script/style/font bytes in a fresh VM browser; not LAN/Wi-Fi production evidence.' }
  check('bm-ui first-load within 1024 KiB', report.firstLoad.bmUiBytes > 0 && report.firstLoad.bmUiBytes <= 1024 * 1024)
  phase = 'bindings'
  bindingDocumentSince = report.replies.length
  await page.goto(base + SERVICES + '#/wanbind/bindings?source=' + opts.source)
  await mounted()
  await bindings('first page from router', await reply('bindings', { source: opts.source, offset: 0, limit: 50 }), 0, 50)
  const next = frame.getByRole('button', { name: 'Next page', exact: true }), size = frame.getByLabel('Rows per page', { exact: true })
  for (const limit of [100, 500]) {
    const since = report.replies.length
    await size.selectOption(String(limit))
    await bindings(limit + '-row option', await reply('bindings', { offset: 0, limit }, since), 0, limit)
  }
  let current = await reply('bindings', { offset: 0, limit: 500 }), all = [...current.bindings]
  for (let offset = 500; offset < opts.lan; offset += 500) {
    const since = report.replies.length
    await next.click(); current = await reply('bindings', { offset, limit: 500 }, since)
    await bindings('page offset ' + offset, current, offset, 500); all.push(...current.bindings)
  }
  check('all expected distinct IDs, IPs and MACs', all.length === opts.lan
    && ['id', 'ip', 'mac'].every(k => all.every(x => typeof x[k] === 'string' && x[k]) && new Set(all.map(x => x[k])).size === opts.lan))
  check('last page disables Next', await next.isDisabled())
  let since = report.replies.length
  const wanHeader = frame.getByRole('columnheader', { name: 'WAN', exact: true })
  await wanHeader.getByRole('button').focus(); await page.keyboard.press('Enter')
  const sorted = await reply('bindings', { offset: 0, sort: 'wan' }, since)
  await bindings('keyboard sort reaches router', sorted, 0, 500)
  check('accessible sort state', sorted.sort === 'wan' && await wanHeader.getAttribute('aria-sort') === 'ascending')
  const ordered = [sorted]
  for (let offset = 500; offset < opts.lan; offset += 500) {
    const since = report.replies.length
    await next.click()
    const current = await reply('bindings', { offset, limit: 500, sort: 'wan' }, since)
    await bindings('sorted page offset ' + offset, current, offset, 500)
    ordered.push(current)
  }
  check('all sorted WAN rows and page boundaries preserve current clients', !bindingOrderProblem(ordered, all, 'wan'),
    { pages: ordered.length, rows: ordered.reduce((n, value) => n + value.bindings.length, 0), sort: 'wan' })
  const needle = all.at(-1).mac
  since = report.replies.length
  await frame.getByRole('searchbox', { name: 'Filter the bindings', exact: true }).fill(needle)
  const filtered = await reply('bindings', { offset: 0, filter: needle }, since)
  await bindings('router filter preserves total', filtered, 0, 500, 1)
  check('filter returns exact client', filtered.bindings[0].mac === needle)
  since = report.replies.length
  bindingDocumentSince = since
  await page.reload(); await mounted()
  await frame.getByRole('searchbox', { name: 'Filter the bindings', exact: true }).waitFor()
  check('reload preserves query in Services and frame', await frame.getByRole('searchbox', { name: 'Filter the bindings', exact: true }).inputValue() === needle
    && new URLSearchParams(new URL(page.url()).hash.split('?')[1]).get('filter') === needle)
  await bindings('reload preserves filter/size/sort on router', await reply('bindings', { offset: 0, limit: 500, filter: needle, sort: 'wan' }, since), 0, 500, 1)
  since = report.replies.length
  await frame.getByRole('link', { name: 'Maintenance', exact: true }).first().click(); await route('/maintenance')
  if (opts['navigation-mode'] === 'settled') {
    const capacity = await reply('capacity', {}, since, 'bm.agent')
    check('Maintenance capacity finishes before settled navigation', capacity.ok === true)
  }
  await page.goBack(); await mounted()
  check('Back restores binding query', page.url().includes('/wanbind/bindings')
    && await frame.getByRole('searchbox', { name: 'Filter the bindings', exact: true }).inputValue() === needle)
  since = report.replies.length
  await page.goForward(); await route('/maintenance')
  if (opts['navigation-mode'] === 'settled') {
    const capacity = await reply('capacity', {}, since, 'bm.agent')
    check('Forward capacity finishes before settled navigation', capacity.ok === true)
  }
  await page.setViewportSize({ width: 390, height: 844 })
  await page.screenshot({ path: path.join(out, 'mobile.png'), fullPage: true })
  check('mobile has no horizontal overflow', await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
  phase = 'left-services'
  report.departure = { at: new Date().toISOString(), frameTag: frameTag(frame), path: '/cgi-bin/luci/admin/status/overview' }
  await page.goto(base + '/cgi-bin/luci/admin/status/overview')
  await page.waitForTimeout(1500); const count = report.replies.length
  await page.waitForTimeout(6500)
  check('polling stops after leaving Services', report.replies.length === count && await page.locator('iframe[src^="/bm/"]').count() === 0)
  page.off('response', onResponse)
  await Promise.allSettled([...pending])
  check('Overview RPC finishes in the current document', report.responseReads.some(row => row.phase === 'left-services'
    && row.framePath === '/cgi-bin/luci/admin/status/overview' && row.outcome === 'body-complete'
    && row.methods.some(([object, method]) => object === 'luci' && method === 'getOdhcp6cStats')))
  check('no BM RPC errors', report.rpcErrors.every(e => !e.object?.startsWith('bm.')))
  check('no new browser runtime errors', report.errors.every(e => report.matchedControlLoginErrors.includes(e)))
  check('runner source unchanged', JSON.stringify(sources()) === JSON.stringify(report.sourceHashes))
  check('profile unchanged', hash(opts.profile) === report.profileSha256)
  report.complete = true
} catch (error) {
  report.error = redact(error.stack, password); process.exitCode = 1
  if (page) {
    try {
      fs.writeFileSync(path.join(out, 'failure-body.txt'), redact(await page.locator('body').innerText(), password), { mode: 0o600 })
      await page.screenshot({ path: path.join(out, 'failure.png'), fullPage: true })
    } catch (captureError) { report.captureError = redact(captureError.message, password) }
  }
} finally {
  if (page && onResponse) page.off('response', onResponse)
  if (page && onRequest) page.off('request', onRequest)
  await Promise.allSettled([...pending]); report.finishedAt = new Date().toISOString(); save()
  if (sessionId) {
    try { report.logout = await destroyLuciSession(base, sessionId); report.sessionDestroyed = true }
    catch (error) { report.complete = false; report.logoutError = redact(error.message, password); process.exitCode = 1; save() }
  }
  if (browser) {
    try { await withDeadline(browser.close(), 15000, 'browser close') }
    catch (error) {
      report.complete = false; report.closeError = redact(error.message, password); process.exitCode = 1; save()
    }
  }
  password = ''; sessionId = ''; save()
  console.log(JSON.stringify({ target: vm, complete: report.complete, result: path.join(out, 'result.json'), checks: report.checks.length, error: report.error }))
}
