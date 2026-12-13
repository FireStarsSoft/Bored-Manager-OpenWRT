#!/usr/bin/env node
// Capture tracked and non-ignored working files, including uncommitted work.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { parseArgs } from 'node:util'

const { values } = parseArgs({ options: { source: { type: 'string' }, out: { type: 'string' }, help: { type: 'boolean' } } })
if (values.help) {
  console.log('node rig/freeze-source.mjs --source /path/to/repo --out /private/candidate-01')
  process.exit(0)
}
if (!values.source || !values.out) throw Error('--source and --out are required')
const source = fs.realpathSync(values.source), out = path.resolve(values.out)
const relative = path.relative(source, out)
if (!relative || (!relative.startsWith('..' + path.sep) && !path.isAbsolute(relative))) throw Error('Snapshot must be outside the source repository')
const files = [...new Set(execFileSync('git', ['-c', 'safe.directory=' + source.replaceAll('\\', '/'),
  'ls-files', '-co', '--exclude-standard', '-z'], { cwd: source, encoding: 'utf8', windowsHide: true }).split('\0').filter(Boolean))].sort()
fs.mkdirSync(out, { recursive: false, mode: 0o700 })
const tree = path.join(out, 'source'), hashes = {}
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex')
const report = { schema: 1, complete: false, source, sourceTree: tree, files: 0, startedAt: new Date().toISOString() }
try {
  for (const file of files) {
    if (path.isAbsolute(file) || file.split(/[\\/]/).includes('..')) throw Error('Unsafe source path')
    const src = path.join(source, file)
    if (!fs.existsSync(src)) continue // A tracked deletion is part of the working tree.
    if (fs.lstatSync(src).isSymbolicLink() || !fs.statSync(src).isFile()) throw Error('Source link/submodule is not a file: ' + file)
    const bytes = fs.readFileSync(src), dest = path.join(tree, file)
    fs.mkdirSync(path.dirname(dest), { recursive: true })
    fs.writeFileSync(dest, bytes)
    hashes[file] = hash(bytes)
  }
  // A changing checkout cannot produce a verified snapshot.
  for (const [file, digest] of Object.entries(hashes))
    if (hash(fs.readFileSync(path.join(source, file))) !== digest) throw Error('Source changed while copying: ' + file)
  const after = [...new Set(execFileSync('git', ['-c', 'safe.directory=' + source.replaceAll('\\', '/'),
    'ls-files', '-co', '--exclude-standard', '-z'], { cwd: source, encoding: 'utf8', windowsHide: true }).split('\0').filter(Boolean))].sort()
    .filter(file => fs.existsSync(path.join(source, file)))
  if (JSON.stringify(after) !== JSON.stringify(Object.keys(hashes))) throw Error('Source file set changed while copying')
  fs.writeFileSync(path.join(out, 'source-hashes.json'), JSON.stringify(hashes, null, 2) + '\n')
  report.manifestSha256 = hash(fs.readFileSync(path.join(out, 'source-hashes.json')))
  report.files = Object.keys(hashes).length
  report.complete = true
} catch (error) {
  report.error = error.message
  process.exitCode = 1
} finally {
  report.finishedAt = new Date().toISOString()
  fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(report, null, 2) + '\n')
  console.log(JSON.stringify(report))
}
