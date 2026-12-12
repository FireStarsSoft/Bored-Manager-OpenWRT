// @vitest-environment node
//
// i18n-keys.mjs over a scratch tree: the real tsconfig.ui.json and t.ts, and
// sources written to mark sentences every way the reader has to tell apart.

import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterAll, describe, expect, it } from 'vitest'

import { catalogueKeys } from './i18n-keys.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
const temps = []

afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true })
})

function tree(files) {
  const root = mkdtempSync(join(tmpdir(), 'bm-ui-i18n-'))
  temps.push(root)
  cpSync(join(ROOT, 'tsconfig.ui.json'), join(root, 'tsconfig.ui.json'))
  const src = join(root, 'packages', 'bm-ui', 'src')
  mkdirSync(join(src, 'i18n'), { recursive: true })
  cpSync(join(ROOT, 'packages', 'bm-ui', 'src', 'i18n', 't.ts'), join(src, 'i18n', 't.ts'))
  writeFileSync(join(src, 'i18n', 'vi.json'), '{}\n')
  for (const [name, body] of Object.entries(files)) {
    mkdirSync(dirname(join(src, name)), { recursive: true })
    writeFileSync(join(src, name), body)
  }
  return root
}

describe('catalogueKeys()', () => {
  it('collects the literal of every t() and N_() call, through an import alias, with where each is marked', () => {
    const root = tree({
      'pages/A.tsx': "import { t } from '../i18n/t'\nexport const A = () => <p>{t('Sign in')}{t(`Sign out`)}</p>\n",
      'pages/B.ts': "import { N_, t as tr } from '../i18n/t'\nexport const table = [N_('Start all')]\nexport const b = tr('Sign in', 1)\n"
    })
    const { keys, problems } = catalogueKeys({ root })
    expect(problems).toEqual([])
    expect([...keys.keys()].sort()).toEqual(['Sign in', 'Sign out', 'Start all'])
    expect(keys.get('Sign in')).toEqual(['packages/bm-ui/src/pages/A.tsx:2', 'packages/bm-ui/src/pages/B.ts:3'])
  })

  it('ignores a function that merely happens to be called t', () => {
    const root = tree({ 'pages/A.ts': "const t = (s: string) => s\nexport const a = t('Not a catalogue key')\n" })
    expect([...catalogueKeys({ root }).keys.keys()]).toEqual([])
  })

  it('refuses a computed sentence outside src/i18n/, and a marker used without a call', () => {
    const root = tree({
      'pages/A.ts': "import { t } from '../i18n/t'\nconst s = 'x'\nexport const a = t(s)\n",
      'pages/B.ts': "import { t } from '../i18n/t'\nexport const each = ['a'].map(t)\n"
    })
    const { problems } = catalogueKeys({ root })
    expect(problems).toHaveLength(2)
    expect(problems[0]).toMatch(/pages\/A\.ts:3: t\(\) is given a computed sentence/)
    expect(problems[1]).toMatch(/pages\/B\.ts:2: t is used without being called on a literal/)
  })

  it('lets src/i18n/ translate a sentence N_() already marked', () => {
    const root = tree({ 'i18n/labels.ts': "import { N_, t } from './t'\nconst L = { a: N_('Start all') }\nexport const label = (k: 'a') => t(L[k])\n" })
    const { keys, problems } = catalogueKeys({ root })
    expect(problems).toEqual([])
    expect([...keys.keys()]).toEqual(['Start all'])
  })
})
