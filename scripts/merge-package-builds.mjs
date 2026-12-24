#!/usr/bin/env node
/** Merge verified SDK outputs: portable packages from x86/64, native from each target. */
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { ARCH, FILE } from './package-manifest.mjs'

const [input, output] = process.argv.slice(2).map(value => resolve(value))
if (!input || !output || input === output) throw new Error('usage: merge-package-builds.mjs <downloaded-artifacts> <empty-output>')
if (existsSync(output) && readdirSync(output).length) throw new Error('output must be empty')
const policy = JSON.parse(readFileSync(new URL('../packages/native-targets.json', import.meta.url), 'utf8'))
const expected = policy.buildTargets.map(target => target.replaceAll('/', '-'))
const directories = readdirSync(input, { withFileTypes: true }).filter(item => item.isDirectory()).map(item => item.name)
if (directories.length !== expected.length || expected.some(id => !directories.includes(id))) throw new Error('missing or unexpected SDK target artifact')
const selected = []
const native = new Set()
for (const id of expected) {
  const dir = join(input, id)
  const metadata = JSON.parse(readFileSync(join(dir, 'apk-metadata.json'), 'utf8'))
  if (!Array.isArray(metadata) || !metadata.length) throw new Error(`${id}: missing APK metadata`)
  const known = new Set()
  let nativeCount = 0
  for (const entry of metadata) {
    if (!entry || !FILE.test(entry.file ?? '') || !ARCH.test(entry.arch ?? '') || known.has(entry.file)) throw new Error(`${id}: invalid/duplicate metadata`)
    known.add(entry.file)
    const portable = ['all', 'noarch'].includes(entry.arch)
    if (!portable) {
      if (!entry.file.startsWith('bm-native-') || native.has(entry.arch)) throw new Error(`${id}: unexpected or duplicate native architecture`)
      native.add(entry.arch)
      nativeCount++
    } else if (entry.file.startsWith('bm-native-')) throw new Error(`${id}: native cannot be portable`)
    if (!existsSync(join(dir, entry.file))) throw new Error(`${id}: ${entry.file} missing`)
    if (!portable || id === 'x86-64') selected.push({ source: join(dir, entry.file), file: entry.file, arch: portable ? 'all' : entry.arch })
  }
  if (nativeCount !== 1) throw new Error(`${id}: expected one native architecture`)
  if (readdirSync(dir).filter(file => file.endsWith('.apk')).some(file => !known.has(file))) throw new Error(`${id}: unlisted APK`)
}
if (new Set(selected.map(entry => entry.file)).size !== selected.length) throw new Error('colliding archive names')
mkdirSync(output, { recursive: true })
for (const entry of selected) copyFileSync(entry.source, join(output, entry.file))
writeFileSync(join(output, 'apk-metadata.json'), JSON.stringify(selected.map(({ source, ...entry }) => entry), null, 2) + '\n')
console.log(`${basename(output)}: ${selected.length} APKs, ${native.size} native architectures; portable source x86/64`)
