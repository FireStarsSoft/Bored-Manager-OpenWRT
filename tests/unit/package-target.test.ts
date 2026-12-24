import { describe, expect, it, vi } from 'vitest'
import { packageMetadata, readPackageTarget, selectPackages } from '../../openwrt/main/agent/package-target'
import { stageBundle } from '../../openwrt/main/agent/stage'
import type { AgentDomainDeps } from '../../openwrt/main/agent/types'

const files = [
  { name: 'legacy' }, { name: 'portable', arch: 'all' }, { name: 'apk-portable', arch: 'noarch' },
  { name: 'native-x86', arch: 'x86_64', default: false },
  { name: 'native-arm', arch: 'aarch64_generic', default: false }
]

describe('package architecture selection', () => {
  it('keeps portable packages with an unknown architecture, including an installed native', () => {
    for (const arch of [null, '']) for (const native of [false, true]) {
      expect(selectPackages(files, { arch, native }).map(x => x.name)).toEqual(['legacy', 'portable', 'apk-portable'])
    }
  })
  it('keeps native optional on fresh install; updates only the matching installed native', () => {
    expect(selectPackages(files, { arch: 'x86_64', native: false })).toHaveLength(3)
    expect(selectPackages(files, { arch: 'x86_64', native: true }).map(x => x.name)).toEqual(['legacy', 'portable', 'apk-portable', 'native-x86'])
    expect(selectPackages([{ arch: 'x86_64', default: true }], { arch: 'x86_64', native: false })).toHaveLength(1)
    expect(selectPackages([{ arch: 'x86_64' }], { arch: null, native: true })).toEqual([])
  })
  it('preserves unread architecture on failed, malformed or rejected reads', async () => {
    const exec = vi.fn().mockResolvedValueOnce({ code: 1, stdout: 'x86_64' }).mockRejectedValueOnce(new Error('disconnected'))
    const deps = { ctx: { exec } } as unknown as AgentDomainDeps
    expect(await readPackageTarget(deps)).toEqual({ arch: null, native: false })
    exec.mockResolvedValueOnce({ code: 0, stdout: 'aarch64_generic\n' }).mockResolvedValueOnce({ code: 0 })
    expect(await readPackageTarget(deps)).toEqual({ arch: 'aarch64_generic', native: true })
    exec.mockResolvedValueOnce({ code: 0, stdout: 'x86_64\nextra' }).mockResolvedValueOnce({ code: 1 })
    expect(await readPackageTarget(deps)).toEqual({ arch: null, native: false })
  })
  it('requires explicit schema 2 architectures and refuses portable native in either schema', () => {
    expect(packageMetadata({}, 1)).toEqual({})
    expect(() => packageMetadata({ name: 'bm-agent' }, 2)).toThrow(/explicit/)
    expect(() => packageMetadata({ name: 'bm-native', arch: 'all' }, 1)).toThrow(/compiled/)
    expect(() => packageMetadata({ name: 'bm-native', arch: 'noarch' }, 2)).toThrow(/compiled/)
    expect(() => packageMetadata({ name: 'bm-native', arch: 'x86_64', default: 'false' }, 2)).toThrow(/boolean/)
  })
})

describe('multi-architecture offline staging', () => {
  const entries = [
    { name: 'bm-agent', file: 'bm-agent.apk', arch: 'all', sha256: 'a'.repeat(64) },
    { name: 'bm-native', file: 'native-x86.apk', arch: 'x86_64', default: false, sha256: 'b'.repeat(64) },
    { name: 'bm-native', file: 'native-arm.apk', arch: 'aarch64_generic', default: false, sha256: 'c'.repeat(64) }
  ]
  function fixture(manifest: unknown, arch: string | null, native = false, refuseRemoval = false) {
    const exec = vi.fn(async (command: string) => {
      const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
      if (command.includes('mktemp')) return ok('/tmp/bm-stage.AbC123\n')
      if (command.includes('bundle.b64')) return ok(JSON.stringify(manifest))
      if (command.includes('sha256sum')) return ok(entries.map(x => `${x.sha256}  ${x.file}`).join('\n'))
      if (command === 'apk --print-arch') return { ...ok(arch ?? ''), code: arch ? 0 : 1 }
      if (command === 'test -f /usr/lib/ucode/bmfast.so') return { ...ok(), code: native ? 0 : 1 }
      if (command.startsWith('rm -f ')) return { ...ok(), code: refuseRemoval ? 1 : 0 }
      return ok()
    })
    return { exec, deps: { ctx: { exec } } as unknown as AgentDomainDeps }
  }
  it.each([['x86_64', true, ['bm-agent.apk', 'native-x86.apk']], ['x86_64', false, ['bm-agent.apk']], [null, true, ['bm-agent.apk']]] as const)(
    'stages %s native=%s and removes every omitted binary before stash', async (arch, native, expected) => {
      const { exec, deps } = fixture({ manifestSchema: 2, release: '3.0.0', packages: entries }, arch, native)
      const result = await stageBundle(deps, 'AAAA')
      expect(result.ok).toBe(true)
      expect(result.files.map(x => x.file)).toEqual(expected)
      const remove = exec.mock.calls.map(x => x[0]).find(x => x.startsWith('rm -f '))!
      for (const entry of entries) expect(remove.includes(`/tmp/bm-stage.AbC123/${entry.file}`)).toBe(!expected.some(file => file === entry.file))
    })
  it('refuses the stage if excluded binaries cannot be removed', async () => {
    const { deps, exec } = fixture({ manifestSchema: 2, packages: entries }, null, false, true)
    expect((await stageBundle(deps, 'AAAA')).ok).toBe(false)
    expect(exec.mock.calls.some(x => x[0].startsWith('rm -rf '))).toBe(true)
  })
  it.each([null, [], { manifestSchema: '2', packages: entries }, { manifestSchema: 2, packages: [...entries, entries[0]] }, { packages: [null] }])('refuses malformed manifests before an install: %j', async manifest => {
    const { deps } = fixture(manifest, 'x86_64')
    expect((await stageBundle(deps, 'AAAA')).ok).toBe(false)
  })
})
