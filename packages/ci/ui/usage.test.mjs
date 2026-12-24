// @vitest-environment node
//
// usage.mjs over a scratch tree: the real tsconfig.ui.json, the real contract
// and the real generated client, and page files written to exercise one way
// of reaching a client function each.

import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterAll, describe, expect, it } from 'vitest'

import { uiUsage } from './usage.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
const temps = []

afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true })
})

function tree(pages) {
  const root = mkdtempSync(join(tmpdir(), 'bm-ui-usage-'))
  temps.push(root)
  cpSync(join(ROOT, 'tsconfig.ui.json'), join(root, 'tsconfig.ui.json'))
  cpSync(join(ROOT, 'packages', 'contract'), join(root, 'packages', 'contract'), { recursive: true })
  const src = join(root, 'packages', 'bm-ui', 'src')
  mkdirSync(join(src, 'api'), { recursive: true })
  cpSync(join(ROOT, 'packages', 'bm-ui', 'src', 'api', 'client.gen.ts'), join(src, 'api', 'client.gen.ts'))
  writeFileSync(join(src, 'api', 'ubus.ts'), 'export function call<R>(o: string, m: string, a: object): Promise<R> { return Promise.resolve({ o, m, a } as unknown as R) }\n')
  for (const [name, body] of Object.entries(pages)) {
    mkdirSync(dirname(join(src, name)), { recursive: true })
    writeFileSync(join(src, name), body)
  }
  return root
}

describe('uiUsage()', () => {
  it('reads a property access, a string element access, an alias and a destructuring as the method they reach', () => {
    const root = tree({
      'pages/A.ts': "import { agent } from '../api/client.gen'\nexport const a = () => agent.info()\n",
      'pages/B.ts': "import { agent as the } from '../api/client.gen'\nexport const b = () => the['info']()\n",
      'pages/C.ts': "import * as client from '../api/client.gen'\nexport const c = () => client.agent.info()\n",
      'pages/D.ts': "import { agent } from '../api/client.gen'\nconst { info } = agent\nexport const d = info\n"
    })
    const usage = uiUsage({ root })
    expect(usage.problems).toEqual([])
    expect(usage.union).toEqual(['bm.agent info'])
    expect(Object.keys(usage.files).sort()).toEqual([
      'packages/bm-ui/src/pages/A.ts',
      'packages/bm-ui/src/pages/B.ts',
      'packages/bm-ui/src/pages/C.ts',
      'packages/bm-ui/src/pages/D.ts'
    ])
    expect(usage.files['packages/bm-ui/src/pages/D.ts'].reaches[0]).toMatchObject({ object: 'bm.agent', method: 'info', via: '{ info } = agent', line: 2 })
  })

  it('counts a helper that names a function as the reference it is, wherever it is called from (D7)', () => {
    const root = tree({
      'app/helper.ts': "import { agent } from '../api/client.gen'\nexport const readAgent = () => agent.info()\n",
      'pages/Page.ts': "import { readAgent } from '../app/helper'\nexport const p = readAgent\n"
    })
    expect(uiUsage({ root }).union).toEqual(['bm.agent info'])
  })

  it('names a method the client does not carry by the contract\'s own name, so check 8 can say it is ui:false', () => {
    const root = tree({ 'pages/A.ts': "import { agent } from '../api/client.gen'\nexport const b = agent.configList\n" })
    const usage = uiUsage({ root })
    expect(usage.problems).toEqual([])
    expect(usage.union).toEqual(['bm.agent config_list'])
    expect(usage.files['packages/bm-ui/src/pages/A.ts'].reaches).toEqual([{ object: 'bm.agent', method: 'config_list', via: 'agent.configList', line: 2 }])
  })

  it('refuses what no static reading can resolve: a computed member, a namespace handed over whole, a rest destructuring', () => {
    const root = tree({
      'pages/A.ts': "import { agent } from '../api/client.gen'\nconst name = 'info' as const\nexport const a = () => agent[name]()\n",
      'pages/B.ts': "import { agent } from '../api/client.gen'\nexport const all = Object.values(agent)\n",
      'pages/C.ts': "import { agent } from '../api/client.gen'\nconst { ...rest } = agent\nexport const c = rest\n"
    })
    const { problems, union } = uiUsage({ root })
    expect(union).toEqual([])
    expect(problems).toHaveLength(3)
    expect(problems[0]).toMatch(/pages\/A\.ts:3: agent\[\.\.\.\] is a computed member/)
    expect(problems[1]).toMatch(/pages\/B\.ts:2: agent is handed over whole/)
    expect(problems[2]).toMatch(/pages\/C\.ts:2: a rest or computed destructuring of agent/)
  })

  it('does not count the metadata tables, a test file, or src/test/ as a reference', () => {
    const root = tree({
      'pages/A.ts': "import { SINCE, ARGS } from '../api/client.gen'\nexport const a = [SINCE, ARGS]\n",
      'pages/A.test.ts': "import { agent } from '../api/client.gen'\nexport const t = agent.info\n",
      'test/helper.ts': "import { agent } from '../api/client.gen'\nexport const h = agent.info\n"
    })
    const usage = uiUsage({ root })
    expect(usage.problems).toEqual([])
    expect(usage.union).toEqual([])
  })
})
