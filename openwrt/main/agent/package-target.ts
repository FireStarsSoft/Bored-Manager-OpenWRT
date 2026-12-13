import type { AgentDomainDeps, StagedPackage } from './types'

export const PACKAGE_ARCH = /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/
export interface PackageTarget { arch: string | null; native: boolean }

/** Unknown architecture may take portable packages, never every binary. */
export function selectPackages<T extends { arch?: string; default?: boolean }>(files: readonly T[], target: PackageTarget): T[] {
  const wanted = target.arch?.trim() || ''
  return files.filter(entry => {
    const arch = entry.arch?.trim() || ''
    return (entry.default !== false || target.native) &&
      (!arch || arch === 'all' || arch === 'noarch' || (!!wanted && arch === wanted))
  })
}

export function needsPackageTarget(files: readonly { arch?: string; default?: boolean }[]): boolean {
  return files.some(entry => entry.default === false || (!!entry.arch && !['all', 'noarch'].includes(entry.arch)))
}

export async function readPackageTarget(deps: AgentDomainDeps): Promise<PackageTarget> {
  const [arch, native] = await Promise.allSettled([
    deps.ctx.exec('apk --print-arch', { timeoutMs: 15_000 }),
    deps.ctx.exec('test -f /usr/lib/ucode/bmfast.so', { timeoutMs: 15_000 })
  ])
  const value = arch.status === 'fulfilled' && arch.value.code === 0 ? arch.value.stdout.trim() : ''
  return {
    arch: PACKAGE_ARCH.test(value) ? value : null,
    native: native.status === 'fulfilled' && native.value.code === 0
  }
}

/** Schema 1 allowed absent/blank arch; schema 2 makes every architecture explicit. */
export function packageMetadata(entry: Record<string, unknown>, schema: number): Pick<StagedPackage, 'arch' | 'default'> {
  if (entry.arch !== undefined && typeof entry.arch !== 'string') throw new Error('A package architecture is not text.')
  if (entry.default !== undefined && typeof entry.default !== 'boolean') throw new Error('A package default flag is not boolean.')
  const arch = typeof entry.arch === 'string' ? entry.arch : undefined
  if (schema === 2 && (!arch || !PACKAGE_ARCH.test(arch))) throw new Error('Schema 2 requires an explicit package architecture.')
  if (schema === 2 && (typeof entry.name !== 'string' || !/^[a-z0-9][a-z0-9+.-]*$/.test(entry.name))) throw new Error('Schema 2 requires a package name.')
  if (entry.name === 'bm-native' && (!arch || arch === 'all' || arch === 'noarch')) throw new Error('bm-native must name a compiled architecture.')
  return { ...(arch ? { arch } : {}), ...(typeof entry.default === 'boolean' ? { default: entry.default } : {}) }
}
