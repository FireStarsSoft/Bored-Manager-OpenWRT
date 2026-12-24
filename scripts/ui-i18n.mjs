#!/usr/bin/env node
// ui-i18n.mjs - `npm run ui:i18n`: rewrites `packages/bm-ui/src/i18n/vi.json`
// so its keys are exactly the sentences the router UI's sources mark with
// `t('...')` or `N_('...')` (read off the TypeScript AST by
// `packages/ci/ui/i18n-keys.mjs`).
//
// A key no source uses any more is dropped. A new key takes the Vietnamese
// 2.5.0's LuCI pages already had for the same sentence, from
// `packages/bm-ui/i18n/vi-2.5.0.json` - every translated pair of the retired
// `po/vi/bm.po`, converted once at T75 so that work survives the move - and is
// left empty (English on the page, and a warning from `npm run ui:check`)
// when it is new. A translation already in `vi.json` is never touched.
//
// `scripts/check-ui.mjs` holds `vi.json` to exactly this output, so after a
// page adds or removes a sentence, this is the one step that follows.

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { catalogueKeys } from '../packages/ci/ui/i18n-keys.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const VI_JSON = join(ROOT, 'packages', 'bm-ui', 'src', 'i18n', 'vi.json')
export const RESERVOIR = join(ROOT, 'packages', 'bm-ui', 'i18n', 'vi-2.5.0.json')

const readJson = (path) => (existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {})

/** The catalogue `keys` call for: sorted, each key's Vietnamese kept, else the reservoir's, else empty. */
export function catalogueFor(keys, current, reservoir) {
  const next = {}
  for (const key of [...keys].sort()) next[key] = current[key] || reservoir[key] || ''
  return next
}

/** The one spelling `vi.json` is written in - and the one `ui:check` accepts. */
export function serialise(catalogue) {
  return JSON.stringify(catalogue, null, '\t') + '\n'
}

function main() {
  const { keys, problems } = catalogueKeys({ root: ROOT })
  if (problems.length) {
    for (const problem of problems) console.error(`FAIL  ${problem}`)
    console.error('FAIL  vi.json was not rewritten - fix the sources first')
    process.exit(1)
  }
  const current = readJson(VI_JSON)
  const reservoir = readJson(RESERVOIR)
  const next = catalogueFor(keys.keys(), current, reservoir)

  const added = Object.keys(next).filter((key) => !(key in current))
  const dropped = Object.keys(current).filter((key) => !(key in next))
  const fromReservoir = added.filter((key) => next[key] && next[key] === reservoir[key])
  const untranslated = Object.keys(next).filter((key) => !next[key])

  writeFileSync(VI_JSON, serialise(next))
  for (const key of added) console.log(`add   ${JSON.stringify(key)}${next[key] ? (fromReservoir.includes(key) ? ' (2.5.0 translation)' : '') : ' (untranslated)'}`)
  for (const key of dropped) console.log(`drop  ${JSON.stringify(key)}`)
  console.log(
    `ok    ${Object.keys(next).length} key(s): ${added.length} added (${fromReservoir.length} from the 2.5.0 translations), ${dropped.length} dropped, ${untranslated.length} untranslated`
  )
}

const isMain = (() => {
  try {
    return resolve(process.argv[1] ?? '') === resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isMain) main()
