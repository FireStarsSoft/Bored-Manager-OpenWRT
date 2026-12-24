/** Shared release-side validation; device and app readers enforce the same wire contract. */
export const ARCH = /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/
export const FILE = /^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$/
export const NAME = /^[a-z0-9][a-z0-9+.-]*$/

export function validateManifest(value) {
  if (!value || typeof value !== 'object' || !/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(value.release) || !Array.isArray(value.packages)) {
    throw new Error('not a package manifest: a release and package list are required')
  }
  const schema = value.manifestSchema ?? 1
  if (schema !== 1 && schema !== 2) throw new Error('unsupported manifest schema')
  if (!value.packages.length) throw new Error('the manifest lists no packages')
  const files = new Set()
  const variants = new Set()
  for (const entry of value.packages) {
    if (!entry || typeof entry !== 'object' || !NAME.test(entry.name ?? '') || !FILE.test(entry.file ?? '') || !/^[0-9a-f]{64}$/.test(entry.sha256 ?? '')) {
      throw new Error('a package must name a plain APK and a sha256')
    }
    if (entry.arch !== undefined && (typeof entry.arch !== 'string' || (entry.arch !== '' && !ARCH.test(entry.arch)))) throw new Error('invalid package architecture')
    if (schema === 2 && !ARCH.test(entry.arch ?? '')) throw new Error('schema 2 requires explicit package architecture')
    if (entry.default !== undefined && typeof entry.default !== 'boolean') throw new Error('invalid package default flag')
    if (entry.name === 'bm-native' && (!entry.arch || ['all', 'noarch'].includes(entry.arch))) throw new Error('bm-native requires a compiled architecture')
    const variant = `${entry.name}|${entry.arch || 'all'}`
    if (files.has(entry.file) || variants.has(variant)) throw new Error('duplicate package architecture or filename')
    files.add(entry.file)
    variants.add(variant)
    if (entry.size !== undefined && (!Number.isSafeInteger(entry.size) || entry.size < 0)) throw new Error('invalid package size')
  }
  return value
}
