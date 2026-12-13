import { afterEach, describe, expect, it } from 'vitest'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'

const roots: string[] = []
const checker = readFileSync(resolve('scripts/check-docs.mjs'))
function fixture(doc: string, code?: string) {
  const root = mkdtempSync(join(tmpdir(), 'bm-docs-clone-'))
  roots.push(root)
  const put = (name: string, content: string | Buffer) => {
    const path = join(root, name)
    mkdirSync(join(path, '..'), { recursive: true })
    writeFileSync(path, content)
  }
  put('scripts/check-docs.mjs', checker)
  put('.gitignore', ['openwrt', 'ucode', 'luci', 'netifd', 'firewall4', 'rpcd', 'procd'].map(x => `${x}-src/`).join('\n'))
  put('packages/ci/fixtures/deleted-files.json', '[]')
  put('packages/docs/test.md', doc)
  mkdirSync(join(root, 'packages/contract'), { recursive: true })
  if (code) put('packages/fixture.uc', code)
  const run = () => {
    const result = spawnSync(process.execPath, ['scripts/check-docs.mjs', ...(code ? ['--only', 'packages/fixture.uc'] : ['--docs-only'])], { cwd: root, encoding: 'utf8', timeout: 20_000 })
    return { status: result.status, output: result.stdout + result.stderr }
  }
  return { root, put, run }
}
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }) })

describe('documentation with optional reference clones', () => {
  it('retains an explicitly cited absent path for later basename and continuation', () => {
    const f = fixture('`ucode-src/lib/example.c:10`, `example.c:20`, `:30`.\n')
    const r = f.run()
    expect(r.status, r.output).toBe(0)
    expect(r.output).toContain('not checked - ucode-src/ lives outside this checkout')
  })
  it('keeps the same declared context inside a source comment', () => {
    const f = fixture('Reference fixture.\n', '// `ucode-src/lib/example.c:10`, `example.c:20`, `:30`.\n')
    const r = f.run()
    expect(r.status, r.output).toBe(0)
  })
  it('does not infer undeclared sibling files in an absent clone', () => {
    const r = fixture('`ucode-src/lib/example.c:10`, `unknown.c:20`.\n').run()
    expect(r.status).not.toBe(0)
    expect(r.output).toContain('[bare-name] `unknown.c:20`')
  })
  it('requires a real file and valid line range once the clone is present', () => {
    const f = fixture('`ucode-src/lib/example.c:10`, `example.c:20`.\n')
    f.put('ucode-src/lib/other.c', 'real\n')
    expect(f.run().output).toContain('[file-missing]')
    f.put('ucode-src/lib/example.c', 'one line\n')
    const r = f.run()
    expect(r.status).not.toBe(0)
    expect(r.output).toContain('[line-past-eof]')
  })
  it('still refuses ambiguous existing basenames', () => {
    const f = fixture('`ucode-src/lib/example.c:1`, `example.c:1`.\n')
    f.put('ucode-src/lib/example.c', 'one\n')
    f.put('example.c', 'two\n')
    const r = f.run()
    expect(r.status).not.toBe(0)
    expect(r.output).toContain('could be')
  })
})
