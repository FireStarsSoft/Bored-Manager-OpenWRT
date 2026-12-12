import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * Every attack `scripts/check-size.mjs` has ever been shown, frozen.
 *
 * Four rounds of adversarial review found thirteen holes, then five more,
 * then three more, then four more, and each round's attacks lived only in
 * that round's report - so the next round had to rediscover them, and a
 * repair could quietly reopen one. Every attack below is a hole the gate
 * really had: a shape that once got an upward, cross-domain or deep import
 * past it, or a shape it could not read and did not refuse. Each case writes
 * a fixture tree in a temp directory, runs the real `scripts/check-size.mjs`
 * against it with `--root`, and asserts BOTH the exit code and the message -
 * a gate that fails for the wrong reason is not a gate that holds.
 *
 * Round four's four were the worst of the lot, because two of them were
 * proven to ship code end to end through esbuild while the gate printed
 * "every import at or below its own rank": a `require('../runtime')` call,
 * which no branch of the scanner had at all, and `export import rt =
 * require('./runtime')`, the one republishing spelling rule 3b classified as
 * a plain import. The third, a lone-CR file, made 5,000 statements and 127 KB
 * count as one line and sail under the 600-line ceiling. The fourth was a
 * `/// <reference path>`, which is not a node at all.
 *
 * Then the round-four repair was attacked in its turn, which is where the
 * last three attacks come from: reading only the NAKED identifier `require`
 * left five spellings of the same hole - `(require)(...)`, `((require))(...)`,
 * `(require as T)(...)`, `require!(...)`, `(<T>require)(...)` - and every one
 * of them bundles runtime/ through esbuild.
 *
 * The eighteen legitimate shapes at the bottom matter exactly as much: the
 * fastest way to lose this gate is to make it fail on a file someone had
 * every right to write, and the first four of them are what the parser
 * rewrite bought - a comment, a string, a template and a regex literal that
 * all mention imports are not statements, so no mask has to be maintained to
 * tell them apart from one. The last five draw round four's new boundaries,
 * each one settled by running esbuild rather than by argument:
 * `require.resolve(...)`, `foo.require(...)` and a call through an alias of
 * `require` pull nothing into the bundle and are not edges, while `import rt =
 * require('./runtime')` in the composition root is one and is allowed.
 */

const GATE = fileURLToPath(new URL('../../scripts/check-size.mjs', import.meta.url))

/**
 * Every folder `LAYERS` in the gate ranks, because rule 4 makes the map and
 * the disk agree exactly in both directions: a fixture missing one of these
 * fails for that reason instead of the one under test. If this list and
 * `LAYERS` ever disagree, every case below says so at once.
 */
const RANKED_FOLDERS = [
  'runtime',
  'service',
  'pppoe',
  'wanbind',
  'scan',
  'capacity',
  'setup',
  'probe',
  'agent',
  'uci',
  'store',
  'config'
]

const roots: string[] = []
afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

/** Repeats a parsable one-line statement, for the line-ceiling cases. */
const lines = (count: number): string =>
  Array.from({ length: count }, (_, i) => `export const v${i} = ${i}`).join('\n')

/**
 * The same statements separated by a LONE CR - the terminator every editor,
 * `tsc` and `esbuild` count as a line break and `split('\n')` does not. Spelt
 * by code point so no editor, formatter or git filter along the way can
 * normalise the one byte the case is about.
 */
const CR = String.fromCharCode(13)
const crLines = (count: number): string =>
  Array.from({ length: count }, (_, i) => `export const v${i} = ${i}`).join(CR)

interface Result {
  exit: number
  failures: string[]
}

/** Builds the fixture tree, then runs the gate that ships against it. */
function runGate(files: Record<string, string>): Result {
  const root = mkdtempSync(join(tmpdir(), 'bm-layer-gate-'))
  roots.push(root)
  for (const folder of RANKED_FOLDERS) {
    mkdirSync(join(root, 'openwrt', 'main', folder), { recursive: true })
  }
  for (const [path, body] of Object.entries(files)) {
    const full = join(root, 'openwrt', 'main', path)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, body)
  }
  try {
    execFileSync(process.execPath, [GATE, '--root', root], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    })
    return { exit: 0, failures: [] }
  } catch (error) {
    const run = error as { status: number; stdout: string; stderr: string }
    return {
      exit: run.status,
      failures: `${run.stdout}${run.stderr}`.split('\n').filter((line) => line.startsWith('FAIL  '))
    }
  }
}

interface Case {
  name: string
  files: Record<string, string>
  /** One fragment per expected failure. Absent means the gate must pass this tree. */
  fails?: string[]
}

/**
 * The attacks. Each one passed the gate at some point in its life, except
 * where the note says the gate only mis-READ it - which is the same defect
 * one step earlier.
 */
const ATTACKS: Case[] = [
  {
    name: 'JSON data cannot conceal executable module source',
    files: { 'agent/policy.json': "import '../runtime'\n" },
    fails: ['agent/policy.json: does not parse as strict JSON data']
  },
  {
    name: 'JSON data remains behind the owning folder barrel',
    files: {
      'agent/policy.json': '{"maxEncodedKiB":4096}\n',
      'probe/read.ts': "import policy from '../agent/policy.json'\n"
    },
    fails: ['probe/read.ts: imports "../agent/policy.json"']
  },
  {
    name: 'JSON data must still fit the source line ceiling',
    files: { 'agent/policy.json': '[\n' + '0,\n'.repeat(600) + '0\n]\n' },
    fails: ['agent/policy.json: 603 lines, over the 600-line limit']
  },
  {
    // Round 2. The exemption is per statement: one `import type` from '../probe'
    // must not make the runtime import of the same module invisible.
    name: 'a type-only import does not launder the runtime import beside it',
    files: {
      'agent/client.ts':
        "import type { Capability } from '../probe'\n" +
        "import { runProbe } from '../probe'\n" +
        'export const go = (): Capability => runProbe()\n'
    },
    fails: ['agent/client.ts: imports "../probe" (probe/) from shared/']
  },
  {
    // Round 2's control for it: an inline `type` modifier leaves the statement
    // itself at runtime, so the whole statement is a runtime edge.
    name: 'a mixed { type A, b } clause is not a type-only statement',
    files: { 'agent/tune.ts': "import { type Capability, runProbe } from '../probe'\n" },
    fails: ['agent/tune.ts: imports "../probe" (probe/) from shared/']
  },
  {
    // Round 2. `import { type A } from` still runs under verbatimModuleSyntax.
    name: 'an all-inline { type A } clause is not a type-only statement either',
    files: { 'agent/types.ts': "import { type Capability } from '../probe'\n" },
    fails: ['agent/types.ts: imports "../probe" (probe/) from shared/']
  },
  {
    // Round 2. An unranked folder used to be skipped in both directions.
    name: 'a brand-new unranked folder fails, and so does the import into it',
    files: {
      'extra/thing.ts': 'export const a = 1\n',
      'agent/reach.ts': "import { a } from '../extra'\nexport const b = a\n"
    },
    fails: [
      'openwrt/main/extra/ is not in the layer map',
      'agent/reach.ts: imports "../extra", and extra/ has no rank in the layer map'
    ]
  },
  {
    // Round 2, rule 5: the compiler resolves these, so the gate walks them.
    name: 'a .tsx file is walked like any other source file',
    files: { 'agent/view.tsx': "import { c } from '../runtime'\nexport const v = c\n" },
    fails: ['agent/view.tsx: imports "../runtime" (runtime/) from shared/']
  },
  {
    name: 'a .js file is walked like any other source file',
    files: { 'agent/legacy.js': "import { c } from '../runtime'\nexport const v = c\n" },
    fails: ['agent/legacy.js: imports "../runtime" (runtime/) from shared/']
  },
  {
    name: 'a .mjs file is walked like any other source file',
    files: { 'agent/loader.mjs': "import { c } from '../runtime'\nexport const v = c\n" },
    fails: ['agent/loader.mjs: imports "../runtime" (runtime/) from shared/']
  },
  {
    // Round 2, three spellings. A resolvable one is ranked...
    name: 'a dynamic import with a plain literal is ranked like a static one',
    files: { 'agent/lazy.ts': "export const later = () => import('../runtime')\n" },
    fails: ['agent/lazy.ts: imports "../runtime" (runtime/) from shared/']
  },
  {
    // ...and an unresolvable one is refused rather than skipped (rule 6).
    name: 'a dynamic import spelled with a template literal is refused',
    files: { 'agent/lazy.ts': 'export const later = () => import(`../runtime`)\n' },
    fails: [
      'agent/lazy.ts: dynamic import(`../runtime`) on line 1 - the specifier is a template literal'
    ]
  },
  {
    name: 'a dynamic import spelled with a variable is refused',
    files: {
      'agent/lazy.ts': "const spec = '../runtime'\nexport const later = () => import(spec)\n"
    },
    fails: [
      'agent/lazy.ts: dynamic import(spec) on line 2 - the specifier is a variable, not a plain'
    ]
  },
  {
    // Round 2, rule 7: Windows and macOS resolve this, so it ships.
    name: 'a case-variant folder name is refused, not silently missed',
    files: { 'jobs.ts': "import { p } from './Probe'\nexport const q = p\n" },
    fails: ['jobs.ts: imports "./Probe", but on disk that is "probe"']
  },
  {
    name: 'a case-variant loose file name is refused too',
    files: {
      'jobs.ts': 'export const p = 1\n',
      'limits.ts': "import { p } from './Jobs'\nexport const q = p\n"
    },
    fails: ['limits.ts: imports "./Jobs", but on disk that is "jobs"']
  },
  {
    // Round 2, rule 3a: rank alone cannot say this - six domains share one.
    name: 'one domain may not import another',
    files: { 'pppoe/plan.ts': "import { bind } from '../wanbind'\nexport const p = bind\n" },
    fails: ['pppoe/plan.ts: imports "../wanbind" - pppoe/ and wanbind/ are both domains/']
  },
  {
    name: 'and not the other way round either',
    files: { 'wanbind/plan.ts': "import { pool } from '../pppoe'\nexport const p = pool\n" },
    fails: ['wanbind/plan.ts: imports "../pppoe" - wanbind/ and pppoe/ are both domains/']
  },
  {
    // Round 2, rule 3b: the carve-out is import-only. A re-export would hand
    // runtime/ to every shared-rank file that imports the composition root.
    name: 'the composition root may not re-export its upward target',
    files: { 'index.ts': "export * from './runtime'\n" },
    fails: ["index.ts: re-exports \"./runtime\" - openwrt/main/index.ts's upward edge to runtime/"]
  },
  {
    name: 'nor reach it through a dynamic import',
    files: { 'index.ts': "export const later = () => import('./runtime')\n" },
    fails: ['index.ts: dynamically imports "./runtime"']
  },
  {
    // Round 2, rule 5's other half: main/ is source the app compiles whole.
    name: 'a file this gate has no rule for is refused by name',
    files: { 'notes.md': 'nothing to see here\n' },
    fails: ['notes.md: openwrt/main/ holds module source only']
  },
  {
    // Round 3, finding 1. vendor/module-compiler.ts resolves the FILE first,
    // so `../agent/contract` builds as a deep import while the gate read it as
    // agent/contract/'s barrel entrance and waved it through.
    name: 'a folder and a file of the same name are ambiguous, and the deep import shows',
    files: {
      'agent/contract/index.ts': 'export const real = 1\n',
      'agent/contract.ts': 'export const smuggled = 1\n',
      'uci/deep.ts': "import { smuggled } from '../agent/contract'\nexport const x = smuggled\n"
    },
    fails: [
      'openwrt/main/agent/contract/ and a file of the same name both exist',
      'uci/deep.ts: imports "../agent/contract", reaching inside agent/'
    ]
  },
  {
    // Round 3, finding 2, and the reason the scanner is a parser now: `of`
    // before a `/` made the old masker read a division as a regex literal and
    // blank the rest of the line - the import statement on it included, which
    // hid the edge from every rule at once.
    name: 'a division the old masker read as a regex cannot hide the import after it',
    files: {
      'agent/masked.ts':
        'const of = 4\n' +
        "const n = of / 2; import { c } from '../runtime'\n" +
        'export const value = n + Number(Boolean(c))\n'
    },
    fails: ['agent/masked.ts: imports "../runtime" (runtime/) from shared/']
  },
  {
    // Round 3, finding 3. Rule 3c exempts a type-only statement from the RANK
    // rules; the README's claim about the domains is that they contain no
    // MENTION of each other, and a type import is a mention.
    name: 'a type-only import of a sibling domain is still a mention',
    files: {
      'pppoe/mention.ts': "import type { Binding } from '../wanbind'\nexport type Echo = Binding\n"
    },
    fails: ['pppoe/mention.ts: imports "../wanbind" - pppoe/ and wanbind/ are both domains/']
  },
  {
    // New with the parser: `import x = require()` carries no `from`, so no
    // pattern the old scanner had could see it at all.
    name: 'an import-equals-require edge is read like any other import',
    files: { 'agent/old.ts': "import c = require('../runtime')\nexport const v = c\n" },
    fails: ['agent/old.ts: imports "../runtime" (runtime/) from shared/']
  },
  {
    // New with the parser: after a parse error the tree is what error recovery
    // guessed at, and a statement can be missing from it.
    name: 'a file that does not parse is refused rather than half-read',
    files: { 'agent/broken.ts': "import { c } from '../probe'\nfunction (\n" },
    fails: ['agent/broken.ts: does not parse:']
  },
  {
    // Rule 2, the barrel rule itself.
    name: 'a cross-folder import may not reach inside a folder',
    files: {
      'agent/thing.ts': 'export const a = 1\n',
      'uci/deep.ts': "import { a } from '../agent/thing'\nexport const b = a\n"
    },
    fails: ['uci/deep.ts: imports "../agent/thing", reaching inside agent/']
  },
  {
    name: 'nothing under main/ may reach past its own root',
    files: { 'jobs.ts': "import { x } from '../../vendor/store'\nexport const y = x\n" },
    fails: ['jobs.ts: imports "../../vendor/store", which resolves outside openwrt/main/']
  },
  {
    name: 'an import that resolves to nothing is refused, not ranked',
    files: { 'jobs.ts': "import { x } from './nowhere'\nexport const y = x\n" },
    fails: ['jobs.ts: imports "./nowhere", which resolves to nothing under openwrt/main/']
  },
  {
    // Rule 3: a loose top-level file ranks shared, as the importer too.
    name: 'a loose file may not reach into a domain folder',
    files: { 'jobs.ts': "import { plan } from './pppoe'\nexport const p = plan\n" },
    fails: ['jobs.ts: imports "./pppoe" (domains/) from shared/']
  },
  {
    // Rule 1, both ceilings.
    name: 'a file over the line limit fails',
    files: { 'store/schema.ts': `${lines(601)}\n` },
    fails: ['store/schema.ts: 601 lines, over the 600-line limit - split it by behaviour']
  },
  {
    name: 'a generated contract file answers to its own ceiling',
    files: { 'agent/contract/big.gen.ts': `${lines(601)}\n` },
    fails: ['big.gen.ts: 601 lines, over the 600-line ceiling for a generated contract file']
  },
  {
    // openwrt/ is hashed byte for byte on the way to the router.
    name: 'a CRLF file fails',
    files: { 'agent/dos.ts': 'export const a = 1\r\nexport const b = 2\r\n' },
    fails: ['agent/dos.ts: contains CRLF']
  },
  {
    // Round 4, finding 1, and the worst hole this gate has had: `require` is a
    // global (tsconfig types node), esbuild resolves the call through the same
    // scope guard as an import and inlines the target, and module-compiler's
    // post-check looks for `import(` only - so this shipped, end to end, while
    // the gate printed "every import at or below its own rank".
    name: 'a require() call is ranked like any other upward edge',
    files: { 'agent/hop.ts': "const rt = require('../runtime')\nexport const v = rt\n" },
    fails: ['agent/hop.ts: imports "../runtime" (runtime/) from shared/']
  },
  {
    // Round 4, finding 1: it walked past the sibling rule too.
    name: 'a require() call between two domains is refused like an import',
    files: { 'pppoe/hop.ts': "const w = require('../wanbind')\nexport const v = w\n" },
    fails: ['pppoe/hop.ts: imports "../wanbind" - pppoe/ and wanbind/ are both domains/']
  },
  {
    // Round 4, finding 1: and past the barrel rule - proven end to end, the
    // bundle carried the marker from agent/client.ts.
    name: 'a require() call may not reach inside a folder either',
    files: {
      'agent/client.ts': 'export const deep = 1\n',
      'uci/hop.ts': "const d = require('../agent/client')\nexport const v = d\n"
    },
    fails: ['uci/hop.ts: imports "../agent/client", reaching inside agent/']
  },
  {
    // Round 4, finding 1: a .js file needs no `declare` for it at all.
    name: 'a require() call in a .js file is ranked too',
    files: { 'agent/hop.js': "const rt = require('../runtime')\nexport const v = rt\n" },
    fails: ['agent/hop.js: imports "../runtime" (runtime/) from shared/']
  },
  {
    // Round 4, finding 1, rule 6: an unreadable require specifier is refused
    // exactly as an unreadable import() one is, rather than skipped.
    name: 'a require() spelled with a template literal is refused',
    files: { 'agent/hop.ts': 'const rt = require(`../runtime`)\nexport const v = rt\n' },
    fails: ['agent/hop.ts: require(`../runtime`) on line 1 - the specifier is a template literal']
  },
  {
    name: 'a require() spelled with a variable is refused',
    files: {
      'agent/hop.ts': "const spec = '../runtime'\nconst rt = require(spec)\nexport const v = rt\n"
    },
    fails: ['agent/hop.ts: require(spec) on line 2 - the specifier is a variable, not a plain']
  },
  {
    // Round 4, finding 2. Classified as kind `import`, this was the one
    // republishing spelling rule 3b's carve-out accepted - and a consumer of
    // index.ts reads `rt` straight out of the bundle, proven end to end.
    name: 'the composition root may not republish its upward target with export import =',
    files: { 'index.ts': "export import rt = require('./runtime')\n" },
    fails: [
      "index.ts: re-exports \"./runtime\" - openwrt/main/index.ts's upward edge to runtime/ is allowed as a statement that only binds it (`import ... from`, or `import x = require('...')`), and `export import x = require('...')` is not one"
    ]
  },
  {
    name: 'nor may requirements.ts republish probe/ that way',
    files: { 'requirements.ts': "export import pr = require('./probe')\n" },
    fails: [
      "requirements.ts: re-exports \"./probe\" - openwrt/main/requirements.ts's upward edge to probe/ is allowed as a statement that only binds it (`import ... from`, or `import x = require('...')`), and `export import x = require('...')` is not one"
    ]
  },
  {
    // Round 4, finding 3. This exact file - 5,000 statements, 127 KB - counted
    // as ONE line and passed the 600-line ceiling with room to spare, because
    // the count split on LF and the CRLF check tests for a PAIR.
    name: 'a lone-CR file is counted by its real lines, not as one of them',
    files: { 'store/schema.ts': `${crLines(5000)}\n` },
    fails: [
      'store/schema.ts: contains a lone CR',
      'store/schema.ts: 5000 lines, over the 600-line limit'
    ]
  },
  {
    // ...and the byte discipline fails on its own account, with no ceiling in
    // sight: openwrt/ is hashed byte for byte on the way to the router.
    name: 'a lone CR fails the byte discipline by itself',
    files: { 'agent/mac.ts': `export const a = 1${CR}export const b = 2\n` },
    fails: ['agent/mac.ts: contains a lone CR (a U+000D with no LF after it)']
  },
  {
    // Round 4, finding 4. tsc honours this - the file it names joins the
    // program - but it is not a node, so `ts.forEachChild` never sees it and
    // the completeness branch of scanImports cannot catch it either.
    name: 'a triple-slash reference path is refused, not silently skipped',
    files: {
      'agent/ref.ts': '/// <reference path="../runtime/index.ts" />\nexport const v = 1\n'
    },
    fails: [
      'agent/ref.ts: the /// <reference path="../runtime/index.ts" /> on line 1 is an edge tsc honours'
    ]
  },
  {
    // Round 4, found attacking round 4's own repair: recognising only the
    // NAKED identifier `require` left five spellings of the same hole. Every
    // wrapper here is erased by the compiler, and every one of these five was
    // put through esbuild and BUNDLED runtime/ - the first three while this
    // gate, one revision old, said nothing.
    name: 'an erased wrapper around require does not hide it',
    files: {
      'agent/paren.ts': "const rt = (require)('../runtime')\nexport const v = rt\n",
      'agent/paren2.ts': "const rt = ((require))('../runtime')\nexport const v = rt\n",
      'agent/cast.ts': "const rt = (require as unknown as (s: string) => unknown)('../runtime')\nexport const v = rt\n",
      'agent/bang.ts': "const rt = require!('../runtime')\nexport const v = rt\n",
      'agent/angle.ts': "const rt = (<(s: string) => unknown>require)('../runtime')\nexport const v = rt\n"
    },
    fails: [
      'agent/paren.ts: imports "../runtime" (runtime/) from shared/',
      'agent/paren2.ts: imports "../runtime" (runtime/) from shared/',
      'agent/cast.ts: imports "../runtime" (runtime/) from shared/',
      'agent/bang.ts: imports "../runtime" (runtime/) from shared/',
      'agent/angle.ts: imports "../runtime" (runtime/) from shared/'
    ]
  },
  {
    // Same round, same repair: the call is not a statement of its own, it is
    // buried in a property access. `ts.forEachChild` reaches it; a scanner
    // looking at statement heads would not.
    name: 'a require() inside a property access is still an edge',
    files: { 'agent/chain.ts': "export const v = require('../runtime').c\n" },
    fails: ['agent/chain.ts: imports "../runtime" (runtime/) from shared/']
  },
  {
    // And nesting does not hide an import-equals either: esbuild bundles this
    // one too.
    name: 'an import-equals inside a namespace is still an edge',
    files: {
      'agent/ns.ts':
        "namespace N { export import rt = require('../runtime') }\nexport const v = N.rt\n"
    },
    fails: ['agent/ns.ts: imports "../runtime" (runtime/) from shared/']
  }
]

/**
 * The shapes that must keep passing. Every one of them is something a person
 * writing this module has a real reason to write, and the first four are the
 * ones a hand-written mask over strings, comments, templates and regexes kept
 * getting wrong in one direction or the other.
 */
const LEGITIMATE: Case[] = [
  {
    name: 'a strict JSON policy can be imported inside its owning folder',
    files: {
      'agent/policy.json': '{"maxEncodedKiB":4096}\n',
      'agent/stage.ts': "import policy from './policy.json'\nexport const limit = policy.maxEncodedKiB\n"
    }
  },
  {
    name: 'a JSON string containing import syntax remains data',
    files: { 'agent/policy.json': JSON.stringify({ description: "import '../runtime'" }) + '\n' }
  },
  {
    name: 'runtime/ may import a domain barrel',
    files: { 'runtime/container.ts': "import { plan } from '../pppoe'\nexport const c = plan\n" }
  },
  {
    name: 'a folder may import its own files directly',
    files: {
      'pppoe/helpers.ts': 'export const h = 1\n',
      'pppoe/plan.ts': "import { h } from './helpers'\nexport const p = h\n"
    }
  },
  {
    name: 'a nested folder is a barrel entrance from both sides',
    files: {
      'agent/contract/index.ts': 'export const c = 1\n',
      'agent/index.ts': "import { c } from './contract'\nexport const a = c\n",
      'uci/store.ts': "import { a } from '../agent'\nexport const u = a\n"
    }
  },
  {
    name: 'loose top-level files may import each other',
    files: {
      'jobs.ts': 'export const j = 1\n',
      'limits.ts': "import { j } from './jobs'\nexport const l = j\n"
    }
  },
  {
    name: 'the composition root wires up runtime/ with a plain import',
    files: { 'index.ts': "import { c } from './runtime'\nexport default c\n" }
  },
  {
    name: 'requirements.ts states its gates by calling probe/',
    files: { 'requirements.ts': "import { hasPoolDaemon } from './probe'\nexport const r = hasPoolDaemon\n" }
  },
  {
    name: 'a whole-statement type import may cross a rank boundary',
    files: {
      'agent/client.ts': "import type { Capability } from '../probe'\nexport type C = Capability\n"
    }
  },
  {
    name: 'a bare side-effect import of a file in the same folder is fine',
    files: {
      'pppoe/helpers.ts': 'export const h = 1\n',
      'pppoe/plan.ts': "import './helpers'\nexport const p = 1\n"
    }
  },
  {
    name: 'a re-export inside one folder is fine',
    files: {
      'pppoe/helpers.ts': 'export const h = 1\n',
      'pppoe/index.ts': "export { h } from './helpers'\nexport type { H } from './helpers'\n"
    }
  },
  {
    name: 'shared-rank folders may import each other',
    files: { 'agent/client.ts': "import { read } from '../uci'\nexport const r = read\n" }
  },
  {
    // The whole masker class in one file: none of these is a statement.
    name: 'a comment, a string, a template and a regex that mention imports are not imports',
    files: {
      'agent/prose.ts':
        "// import { c } from '../runtime'\n" +
        "/* export * from '../runtime' */\n" +
        'export const doc = "import { c } from \'../runtime\'"\n' +
        'export const tpl = `export * from \'../runtime\'`\n' +
        "export const re = /import .* from '..\\/runtime'/\n" +
        "export const field = textField(values, 'from')\n" +
        'declare function textField(v: unknown, k: string): string\n'
    }
  },
  {
    // The F2 shape with nothing to hide: the division is still a division, the
    // import beside it is legal, and `import.meta` is not a module edge.
    name: 'a division after a keyword, beside a legal import, still passes',
    files: {
      'agent/uci-ish.ts': 'export const u = 1\n',
      'agent/math.ts':
        'const of = 4\n' +
        "const n = of / 2; import { u } from './uci-ish'\n" +
        'export const here = import.meta.url\n' +
        'export const value = n + u\n'
    }
  },
  {
    // Round 4: require() is RANKED, not banned. Two shared-rank folders may
    // reach each other by any spelling, this one included.
    name: 'a require() between two shared-rank folders is fine',
    files: { 'agent/reader.ts': "const uci = require('../uci')\nexport const r = uci\n" }
  },
  {
    // Round 4, the other half of rule 3b: the carve-out admits every spelling
    // that only BINDS the target, and this is the second of them. esbuild does
    // bundle it, so it is a real edge - just not a republishing one.
    name: 'the composition root may also bind runtime/ with import x = require()',
    files: { 'index.ts': "import rt = require('./runtime')\nexport const started = Boolean(rt)\n" }
  },
  {
    // Round 4's boundary, checked against esbuild rather than argued: with
    // `require.resolve` the target is NOT pulled into the bundle, so it is not
    // a module edge and the gate matches the bare identifier only.
    name: 'require.resolve is not a module edge',
    files: { 'agent/paths.ts': "export const p = require.resolve('../runtime')\n" }
  },
  {
    // Same boundary from the other side: a method that happens to be called
    // require is a property access, and esbuild pulls nothing in for it.
    name: 'a method named require is not the global one',
    files: {
      'agent/wrap.ts':
        'const io = { require: (s: string): string => s }\n' +
        "export const p = io.require('../runtime')\n"
    }
  },
  {
    // The far side of `bareCallee`: an ALIAS is a different identifier, and
    // esbuild bundles nothing for `r('../runtime')` - checked, along with
    // `(0, require)(...)`, `globalThis.require(...)` and `new require(...)`,
    // none of which pull the target in either. The gate follows the compiler
    // rather than the spelling, in both directions.
    name: 'a call through an alias of require is not an edge',
    files: {
      'agent/alias.ts':
        'declare const require: (s: string) => unknown\n' +
        'const r = require\n' +
        "export const v = r('../runtime')\n"
    }
  },
  {
    // The masker class again, for the spelling round 4 added: a require in a
    // comment or a string is not a call.
    name: 'a require mentioned in a comment or a string is not an edge',
    files: {
      'agent/prose2.ts':
        "// const rt = require('../runtime')\n" +
        "/* require('../runtime') */\n" +
        'export const doc = "require(\'../runtime\')"\n'
    }
  }
]

describe('the app-side layer gate refuses every attack it has been shown', () => {
  it.each(ATTACKS)('$name', (attack) => {
    const expected = attack.fails ?? []
    const result = runGate(attack.files)
    expect({ exit: result.exit, failures: result.failures.length }).toEqual({
      exit: 1,
      failures: expected.length
    })
    const left = [...result.failures]
    for (const fragment of expected) {
      const at = left.findIndex((line) => line.includes(fragment))
      expect(at, `no failure said "${fragment}":\n${result.failures.join('\n')}`).toBeGreaterThan(-1)
      left.splice(at, 1)
    }
  })
})

describe('and passes every shape someone has a reason to write', () => {
  it.each(LEGITIMATE)('$name', (shape) => {
    const result = runGate(shape.files)
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
  })
})
