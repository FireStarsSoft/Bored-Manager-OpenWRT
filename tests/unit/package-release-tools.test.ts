import { execFileSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'

const root = fileURLToPath(new URL('../..', import.meta.url))
const temps: string[] = []
function workspace() {
  const dir = mkdtempSync(join(tmpdir(), 'bm-release-tools-'))
  temps.push(dir)
  mkdirSync(join(dir, 'scripts'))
  mkdirSync(join(dir, 'packages'))
  for (const script of ['package-manifest.mjs', 'pin-packages.mjs', 'check-pin.mjs', 'merge-package-builds.mjs']) cpSync(join(root, 'scripts', script), join(dir, 'scripts', script))
  cpSync(join(root, 'packages/native-targets.json'), join(dir, 'packages/native-targets.json'))
  return dir
}
afterAll(() => { for (const dir of temps) rmSync(dir, { recursive: true, force: true }) })
function run(dir: string, script: string, args: string[]) {
  return execFileSync(process.execPath, [join(dir, 'scripts', script), ...args], { encoding: 'utf8', stdio: 'pipe' })
}

describe('pinning verified release metadata', () => {
  it.each([1, 2])('preserves schema %i metadata without modifying the actual checkout pin', schema => {
    const dir = workspace()
    mkdirSync(join(dir, 'openwrt/main/agent'), { recursive: true })
    cpSync(join(root, 'openwrt/main/agent/manifest.ts'), join(dir, 'openwrt/main/agent/manifest.ts'))
    writeFileSync(join(dir, 'packages/version.json'), JSON.stringify({ release: '3.0.0' }))
    const packages = [{ name: 'bm-agent', file: 'bm-agent-3.0.0-r1.apk', sha256: 'a'.repeat(64), size: 4, ...(schema === 2 ? { arch: 'all' } : {}) }]
    if (schema === 2) packages.push({ name: 'bm-native', file: 'bm-native-3.0.0-r1_x86_64.apk', sha256: 'b'.repeat(64), size: 8, arch: 'x86_64', default: false } as typeof packages[number])
    const path = join(dir, 'candidate.json')
    writeFileSync(path, JSON.stringify({ manifestSchema: schema, release: '3.0.0', packages }))
    run(dir, 'pin-packages.mjs', [path])
    expect(run(dir, 'check-pin.mjs', [])).toContain('ok    module pins router packages 3.0.0')
    const pin = readFileSync(join(dir, 'openwrt/main/agent/manifest.ts'), 'utf8')
    if (schema === 2) {
      expect(pin).toContain("arch: 'x86_64'")
      expect(pin).toContain('default: false')
    }
    packages.push(packages[0])
    writeFileSync(path, JSON.stringify({ manifestSchema: schema, release: '3.0.0', packages }))
    expect(() => run(dir, 'pin-packages.mjs', [path])).toThrow(/duplicate package/)
    expect(readFileSync(join(dir, 'openwrt/main/agent/manifest.ts'), 'utf8')).toBe(pin)
  })
})

describe('pinning a package whose size is not known', () => {
  // The pinned size is how much the module reads when it downloads the file.
  it.each([['missing', undefined], ['zero', 0]])('refuses a size that is %s and leaves the pin alone', (_name, size) => {
    const dir = workspace()
    const manifest = join(dir, 'openwrt/main/agent/manifest.ts')
    mkdirSync(join(dir, 'openwrt/main/agent'), { recursive: true })
    cpSync(join(root, 'openwrt/main/agent/manifest.ts'), manifest)
    const before = readFileSync(manifest, 'utf8')
    const path = join(dir, 'candidate.json')
    writeFileSync(path, JSON.stringify({ release: '3.0.0', packages: [{ name: 'bm-agent', file: 'bm-agent-3.0.0-r1.apk', sha256: 'a'.repeat(64), size }] }))
    expect(() => run(dir, 'pin-packages.mjs', [path])).toThrow(/bm-agent-3\.0\.0-r1\.apk: no size/)
    expect(readFileSync(manifest, 'utf8')).toBe(before)
  })
})

describe('merging architecture build artifacts', () => {
  function fixture() {
    const dir = workspace()
    const builds = join(dir, 'builds')
    for (const [id, arch] of [['x86-64', 'x86_64'], ['armsr-armv8', 'aarch64_generic']]) {
      const out = join(builds, id)
      mkdirSync(out, { recursive: true })
      const metadata = [{ file: 'bm-agent-3.0.0-r1.apk', arch: 'all' }, { file: `bm-native-3.0.0-r1_${arch}.apk`, arch }]
      for (const entry of metadata) writeFileSync(join(out, entry.file), id + ':' + entry.file)
      writeFileSync(join(out, 'apk-metadata.json'), JSON.stringify(metadata))
    }
    return { dir, builds }
  }
  it('takes portable bytes from the canonical target and each target native only once', () => {
    const { dir, builds } = fixture()
    const out = join(dir, 'out')
    run(dir, 'merge-package-builds.mjs', [builds, out])
    expect(readFileSync(join(out, 'bm-agent-3.0.0-r1.apk'), 'utf8')).toBe('x86-64:bm-agent-3.0.0-r1.apk')
    expect(JSON.parse(readFileSync(join(out, 'apk-metadata.json'), 'utf8')).map((entry: { arch: string }) => entry.arch).sort()).toEqual(['aarch64_generic', 'all', 'x86_64'])
    expect(() => run(dir, 'merge-package-builds.mjs', [builds, out])).toThrow(/must be empty/)
  })
  it('refuses a missing target and unlisted artifacts', () => {
    const { dir, builds } = fixture()
    writeFileSync(join(builds, 'x86-64/unlisted.apk'), 'stale')
    expect(() => run(dir, 'merge-package-builds.mjs', [builds, join(dir, 'out')])).toThrow(/unlisted/)
    rmSync(join(builds, 'x86-64/unlisted.apk'))
    rmSync(join(builds, 'armsr-armv8'), { recursive: true })
    expect(() => run(dir, 'merge-package-builds.mjs', [builds, join(dir, 'out')])).toThrow(/missing/)
  })
})

describe('versioned and rolling package release assets', () => {
  it('expands the same complete signed artifact set for both release commands', () => {
    const dir = workspace()
    // Independent fixture: include original/patched files and signatures, not
    // just one representative from each glob in the workflow being checked.
    const expected = [
      'dist/bm-agent-3.0.0-r1.apk', 'dist/bm-native-3.0.0-r1_x86_64.apk',
      'dist/bm-packages.json', 'dist/bm-packages.json.sig',
      'dist/bm-packages-3.0.0.apkbundle', 'dist/bm-packages-3.0.0.apkbundle.sha256',
      'dist/compat/rtnl-original.apk', 'dist/compat/rtnl-patched.apk',
      'dist/compat/bm-rtnl-backport.json', 'dist/compat/bm-rtnl-backport.json.sig',
      ...['original.sh', 'patched.sh', 'apply-network-backport.sh', 'bm-network-backport.json', 'bm-network-backport.json.sig']
        .map(name => 'dist/compat/network-shell/' + name),
      ...['luci-original.uc', 'luci-patched.uc', 'apply-luci-backport.sh', 'bm-luci-backport.json', 'bm-luci-backport.json.sig']
        .map(name => 'dist/compat/luci-stats/' + name),
      ...['ubusd-2026.06.28~24864e78-r2.apk', 'ubusd-2026.06.28~24864e78-r95.apk', 'bm-ubusd-backport.json', 'bm-ubusd-backport.json.sig']
        .map(name => 'dist/compat/ubusd/' + name),
    ]
    for (const name of expected) {
      mkdirSync(join(dir, name, '..'), { recursive: true })
      writeFileSync(join(dir, name), 'asset fixture, not a signed package')
    }
    const lines = readFileSync(join(root, '.github/workflows/packages-release.yml'), 'utf8').split(/\r?\n/)
    const commands: string[] = []
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].trimStart().startsWith('gh release create ')) continue
      const command = [lines[i].trimStart()]
      while (lines[i].trimEnd().endsWith('\\')) command.push(lines[++i].trimStart())
      commands.push(command.join('\n'))
    }
    expect(commands).toHaveLength(2)
    const tags: string[] = []
    for (const command of commands) {
      // Run the actual shell expansion. The function intercepts gh, so this
      // test cannot create a release or send any network request.
      const output = execFileSync('sh', ['-eu', '-c', 'gh() { printf "%s\\0" "$@"; }\n' + command], {
        cwd: dir, encoding: 'utf8', env: { ...process.env, GITHUB_REF_NAME: 'pkg-v3.0.0', VERSION: '3.0.0' }, timeout: 10_000,
      })
      const args = output.split('\0').filter(Boolean)
      expect(args.slice(0, 2)).toEqual(['release', 'create'])
      tags.push(args[2])
      const options = args.indexOf('--latest=false')
      expect(options).toBeGreaterThan(3)
      expect(args.slice(3, options).sort(), 'assets for ' + args[2]).toEqual([...expected].sort())
    }
    expect(tags).toEqual(['pkg-v3.0.0', 'pkg-latest'])
  })
})
