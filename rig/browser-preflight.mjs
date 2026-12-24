#!/usr/bin/env node
// Verify the actual browser dependencies before a controller touches the VM.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { options, target, prepareOutput, readPassword, redact, withDeadline } from './luci_case.mjs'

const args = options(process.argv.slice(2))
if (args.help) {
  console.log('node rig/browser-preflight.mjs --profile /private/scale.json --out /private/new-preflight --lan 1000 --password-file /private/password --browser /path/to/chrome [--wsl-distro Ubuntu]')
  process.exit(0)
}
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const output = prepareOutput(args.out, root)
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
const report = { schema: 1, complete: false, contactedRouter: false, startedAt: new Date().toISOString(),
  target: target(JSON.parse(fs.readFileSync(args.profile, 'utf8'))),
  sourceSha256: hash(fileURLToPath(import.meta.url)), caseSha256: hash(path.join(root, 'rig/luci_case.mjs')),
  lockSha256: hash(path.join(root, 'package-lock.json')), profileSha256: hash(args.profile) }
let browser, secret = ''
try {
  const require = createRequire(import.meta.url)
  const libraryPath = require.resolve('playwright-core/package.json')
  const installed = JSON.parse(fs.readFileSync(libraryPath, 'utf8'))
  const expected = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8')).packages['node_modules/playwright-core']
  if (!expected || installed.version !== expected.version) throw Error('Installed playwright-core differs from the candidate lock')
  report.runtime = { node: process.version, nodeSha256: hash(process.execPath),
    playwright: installed.version, playwrightManifestSha256: hash(libraryPath),
    playwrightEntrySha256: hash(require.resolve('playwright-core')), browserSha256: hash(args.browser) }
  secret = readPassword(args)
  if (!secret) throw Error('Private password file is empty')
  report.privateFileReadable = true
  secret = ''
  const { chromium } = await import('playwright-core')
  browser = await chromium.launch({ executablePath: args.browser, headless: true, timeout: 30000 })
  const page = await browser.newPage()
  await page.goto('about:blank')
  if (await page.evaluate(() => location.href) !== 'about:blank') throw Error('Blank browser document was not ready')
  report.browserVersion = browser.version()
  report.complete = true
} catch (error) {
  report.error = redact(error.stack, secret)
} finally {
  secret = ''
  if (browser) {
    try { await withDeadline(browser.close(), 15000, 'preflight browser close') }
    catch (error) { report.closeError = error.message; report.complete = false }
  }
  report.finishedAt = new Date().toISOString()
  fs.writeFileSync(path.join(output, 'result.json'), JSON.stringify(report, null, 2)+'\n', { mode: 0o600 })
  console.log(JSON.stringify({ complete: report.complete, contactedRouter: false, result: path.join(output, 'result.json'), error: report.error }))
  process.exitCode = report.complete ? 0 : 1
}
