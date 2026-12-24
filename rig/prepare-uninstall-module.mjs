#!/usr/bin/env node
// Offline preparation with the same SDK module compiler as the app build.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'
import { compileModuleAt } from '../vendor/module-compiler.ts'
import { verifySnapshot } from './check-candidate.mjs'

const { values } = parseArgs({ options: { snapshot: { type: 'string' }, 'manifest-sha256': { type: 'string' }, out: { type: 'string' } } })
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const out = path.resolve(values.out ?? '')
if (!values.snapshot || !/^[a-f0-9]{64}$/.test(values['manifest-sha256'] ?? '') || !values.out ||
    !path.isAbsolute(values.out) || !path.relative(root, out).startsWith('..')) throw Error('Frozen snapshot, exact manifest pin and private output required')
const opening = verifySnapshot(values.snapshot, values['manifest-sha256'])
if (path.resolve(opening.root) !== root) throw Error('Execute the preparation helper from the exact frozen candidate')
const pin = p => { const body = fs.readFileSync(p); return { path: p, bytes: body.length, sha256: crypto.createHash('sha256').update(body).digest('hex') } }
const providerPaths = [process.execPath]
for (const dir of ['esbuild', 'tsx', '@esbuild/' + (process.platform === 'win32' ? 'win32-x64' : 'linux-x64')]) {
  const walk = p => { for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
    const target = path.join(p, entry.name)
    if (entry.isDirectory()) walk(target)
    else if (entry.isFile()) providerPaths.push(target)
    else throw Error('Physical installed compiler files required')
    if (providerPaths.length > 128) throw Error('Compiler provider count cap')
  } }
  walk(path.join(root, 'node_modules', dir))
}
const providerOpening = providerPaths.sort().map(pin)
fs.mkdirSync(out, { mode: 0o700 })
await compileModuleAt(path.join(root, 'openwrt'), path.join(out, 'module.mjs'))
await build({ entryPoints: [path.join(root, 'rig/ordinary_uninstall_module.ts')], outfile: path.join(out, 'host.mjs'),
  bundle: true, platform: 'node', format: 'esm', target: 'node22', logLevel: 'silent' })
const closing = verifySnapshot(values.snapshot, opening.manifestSha256)
const providerClosing = providerPaths.map(pin)
if (JSON.stringify(providerOpening) !== JSON.stringify(providerClosing)) throw Error('Compiler provider drift')
const outputs = Object.fromEntries(['module.mjs', 'host.mjs'].map(name => {
  const row = pin(path.join(out, name)); return [name, { bytes: row.bytes, sha256: row.sha256 }]
}))
const receipt = { schema: 1, complete: true, sourceManifestSha256: opening.manifestSha256, opening, closing,
  compiler: 'vendor/module-compiler.ts compileModuleAt', hostTarget: 'node22', providerOpening, providerClosing, outputs,
  scope: 'Offline actual module and fixed headless host preparation; no router transport or acceptance' }
fs.writeFileSync(path.join(out, 'runtime.json'), JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
console.log(JSON.stringify({ complete: true, runtime: path.join(out, 'runtime.json'), sha256: pin(path.join(out, 'runtime.json')).sha256 }))
