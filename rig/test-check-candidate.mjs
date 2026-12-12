import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { verifySnapshot, commands } from './check-candidate.mjs'

test('frozen source, manifest drift and escaping paths are checked', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bm-candidate-'))
  try {
    fs.mkdirSync(path.join(root, 'source'))
    const source = path.join(root, 'source', 'file.txt'), manifest = path.join(root, 'source-hashes.json')
    fs.writeFileSync(source, 'content')
    const digest = crypto.createHash('sha256').update('content').digest('hex')
    fs.writeFileSync(manifest, JSON.stringify({ 'file.txt': digest }))
    const before = verifySnapshot(root)
    assert.equal(before.files, 1)
    fs.writeFileSync(source, 'changed')
    assert.throws(() => verifySnapshot(root, before.manifestSha256), /Source differs/)
    fs.writeFileSync(source, 'content')
    fs.writeFileSync(manifest, JSON.stringify({ '../file.txt': digest }))
    assert.throws(() => verifySnapshot(root, before.manifestSha256), /manifest changed/)
    assert.throws(() => verifySnapshot(root), /Invalid source/)
    fs.writeFileSync(manifest, '{}')
    assert.throws(() => verifySnapshot(root), /Empty/)
  } finally {
    const relative = path.relative(fs.realpathSync(os.tmpdir()), fs.realpathSync(root))
    assert.match(relative, /^bm-candidate-[^\\/]+$/)
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('test worker limits apply to both UI/module and app suites; no release or C build', () => {
  for (const kind of ['module', 'app']) {
    const steps = commands(kind, 1)
    assert.ok(steps.length >= 8)
    for (const row of steps.filter(row => row.includes('node_modules/vitest/vitest.mjs'))) {
      assert.equal(row[row.indexOf('--maxWorkers') + 1], '1')
    }
    assert.ok(!steps.some(row => row.some(arg => /(?:build-native|pin-packages|git push|release)/.test(arg))))
  }
})
