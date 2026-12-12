#!/usr/bin/env node
// Real Chromium + local chunked HTTP fixture. No router connection.
import fs from 'node:fs'
import path from 'node:path'
import http from 'node:http'
import crypto from 'node:crypto'
import assert from 'node:assert/strict'
import { parseArgs } from 'node:util'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'
import { prepareOutput, withDeadline, navigationAbandonsRead } from './luci_case.mjs'

const { values: opts } = parseArgs({ options: { browser: { type: 'string' }, out: { type: 'string' } } })
if (!opts.browser || !opts.out) throw Error('--browser and new --out required')
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const out = prepareOutput(opts.out, root)
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const sources = () => Object.fromEntries(['rig/test-browser-lifecycle.mjs', 'rig/luci_case.mjs'].map(p => [p, hash(path.join(root, p))]))
const report = { schema: 1, case: 'Chromium frame lifetime', target: 'local loopback HTTP fixture; no VM',
  complete: false, sourceHashes: sources(), cases: [] }
const save = () => fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n')
let mode = 'stalled', current, browser
const sockets = new Set(), timers = new Set()
const server = http.createServer((request, response) => {
  if (request.url === '/') {
    response.setHeader('Content-Type', 'text/html')
    response.end('<iframe src="/bm/"></iframe>')
  } else if (request.url === '/bm/') {
    response.setHeader('Content-Type', 'text/html')
    response.end('<script>fetch("/ubus/", {method:"POST",body:"{}"}).then(r=>r.text()).catch(()=>{});</script>')
  } else if (request.url === '/ubus/') {
    const facts = current
    facts.serverResponseAt = new Date().toISOString()
    response.on('close', () => { facts.serverClosedAt = new Date().toISOString(); save() })
    response.writeHead(200, { 'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked' })
    response.write('[{"jsonrpc":"2.0","id":1,"result":[0,')
    if (mode === 'complete') {
      const timer = setTimeout(() => {
        facts.serverEndAt = new Date().toISOString(); response.end('{}]}]'); timers.delete(timer)
      }, 40)
      timers.add(timer)
    }
  } else { response.writeHead(404); response.end() }
})
server.on('connection', socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)) })
try {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  report.http = 'http://127.0.0.1:' + server.address().port
  browser = await chromium.launch({ headless: true, executablePath: opts.browser })
  report.browserVersion = browser.version()
  for (const name of ['complete-visible', 'stalled-visible', 'removed-frame']) {
    current = { name, passed: false }; report.cases.push(current)
    mode = name === 'complete-visible' ? 'complete' : 'stalled'
    const context = await browser.newContext(), page = await context.newPage()
    try {
      const responseReady = page.waitForResponse(r => r.url() === report.http + '/ubus/')
      await page.goto(report.http)
      const response = await responseReady, owner = response.request().frame()
      const row = { kind: 'json', method: 'POST', path: '/ubus/', framePath: '/bm/', frameTag: 'fixture-frame',
        ownerDetachedAtStart: owner.isDetached(), startedAt: new Date().toISOString(), methods: [['bm.agent', 'readiness']] }
      current.read = row
      if (name === 'complete-visible') {
        assert.deepEqual(await withDeadline(response.json(), 2000, 'complete body'), [{ jsonrpc: '2.0', id: 1, result: [0, {}] }])
        row.finishedAt = new Date().toISOString()
        assert.equal(owner.isDetached(), false)
        assert.equal(navigationAbandonsRead(row, {}, undefined), false)
      } else if (name === 'stalled-visible') {
        await assert.rejects(withDeadline(response.json(), 100, 'visible body'), /exceeded 100 ms/)
        assert.equal(owner.isDetached(), false)
        assert.equal(navigationAbandonsRead(row, {}, undefined), false)
        current.visibleTimeoutRejected = true
      } else {
        const departure = { at: new Date().toISOString(), frameTag: 'fixture-frame', path: '/cgi-bin/luci/admin/status/overview' }
        const removed = new Promise(resolve => page.on('framedetached', gone => {
          if (gone === owner) resolve({ kind: 'detached', phase: 'left-services', frameTag: 'fixture-frame', at: new Date().toISOString() })
        }))
        const pendingBody = withDeadline(response.json(), 500, 'removed body').then(
          () => ({ complete: true }), error => ({ complete: false, error: error.message }))
        await page.locator('iframe').evaluate(element => element.remove())
        const event = await withDeadline(removed, 2000, 'frame removal')
        assert.equal(owner.isDetached(), true)
        assert.equal(navigationAbandonsRead(row, event, departure), true)
        current.event = event; current.departure = departure
        current.rawBodyObservation = await pendingBody
      }
      current.passed = true
    } finally { await withDeadline(context.close(), 5000, 'context close'); save() }
  }
  assert.deepEqual(sources(), report.sourceHashes)
  report.complete = true
} catch (error) { report.error = error.stack; process.exitCode = 1 }
finally {
  if (browser) await withDeadline(browser.close(), 10000, 'browser close')
  for (const timer of timers) clearTimeout(timer)
  for (const socket of sockets) socket.destroy()
  await new Promise(resolve => server.close(resolve))
  save()
  console.log(JSON.stringify({ complete: report.complete, target: report.target, cases: report.cases.length, error: report.error }))
}
