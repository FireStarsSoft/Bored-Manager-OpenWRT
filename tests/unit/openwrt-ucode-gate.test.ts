import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'
import { BUNDLE_VALIDATE_UCODE } from '../../openwrt/main/agent/bundle-archive'

/**
 * Every evasion `scripts/check-layering.mjs` has ever been shown, frozen.
 *
 * The app-side twin of this file is `openwrt-layer-gate.test.ts`, and it
 * exists for the reason this one does: four rounds of adversarial review each
 * found holes, each round's attacks lived only in that round's report, and so
 * the next round had to rediscover them and a repair could quietly reopen one.
 * Where an evasion here has a twin over there, it is spelled the same way, so
 * the two read alike.
 *
 * Everything this gate refuses, it refuses on the strength of ONE judgement:
 * which bytes of a `.uc` file ucode would execute. That judgement was defeated
 * four separate ways in milestone M0 alone, and all four are below:
 *
 *   D28  a `let system = ...` anywhere in a file turned the shell ban off for
 *        the WHOLE file - the argument was about a scope, the code applied it
 *        to a file.
 *   D29  ONE unpaired apostrophe inside a regex literal (`/[^']+/`) made the
 *        quote walk read everything to the next quote below as a string, and
 *        blank it - a live `system(['/bin/echo', ...])` two functions later
 *        included.
 *   D26  lone-CR line endings made a 48 KB file read as two lines, so every
 *        ceiling and every per-line scan saw almost nothing.
 *   this a backtick template was one opaque string, so `require(`, `system(`
 *        and `popen(` inside a `${ ... }` substitution were blanked before any
 *        rule saw them. ucode really runs that substitution: proven on the
 *        pinned build, where a `system(["/bin/echo", "bm-subst-ran"])` inside
 *        a template nested inside another template's substitution printed
 *        `bm-subst-ran` while the gate said "all clean".
 *
 * The repair replaced both hand-rolled passes with one lexer that walks the
 * file once and tracks every state ucode's own lexer has, read out of
 * `ucode-src/lexer.c` and `ucode-src/compiler.c` rather than assumed from
 * JavaScript. This file is what holds that lexer to it: each case writes a
 * fixture tree in a temp directory, runs the real `scripts/check-layering.mjs`
 * against it with `--root`, and asserts BOTH the exit code and the message - a
 * gate that fails for the wrong reason is not a gate that holds.
 *
 * The legitimate shapes at the bottom matter exactly as much: the fastest way
 * to lose this gate is to make it fail on a file someone had every right to
 * write. The last of them runs the gate over the repository itself, so a lexer
 * that is stricter than the tree is caught here rather than in CI.
 */

const REPO = fileURLToPath(new URL('../..', import.meta.url))
const GATE = join(REPO, 'scripts', 'check-layering.mjs')

/**
 * The real `packages/docs/layers.md`, with its allowlist table emptied.
 *
 * The gate IS that file's tables - the ceilings, the path patterns, the edges
 * - so a fixture run has to read the real ones or it tests a rulebook nothing
 * ships. Only the allowlist is replaced, and only because its eleven rows name
 * eleven real repository paths: in a fixture tree none of them exist, so every
 * row would fail its own audit ("allowlisted for X but violates nothing
 * today") and bury the finding each case is actually about. An empty allowlist
 * is also what makes the `ui.css` case below mean anything - see it.
 */
const LAYERS_MD_HEAD = (() => {
  const real = readFileSync(join(REPO, 'packages', 'docs', 'layers.md'), 'utf8')
  const at = real.indexOf('<!-- allowlist-rows:')
  if (at < 0) throw new Error('packages/docs/layers.md has no <!-- allowlist-rows: N --> marker')
  return real.slice(0, at)
})()

/**
 * The fixture rulebook, with an allowlist a case may fill in. Most cases want
 * it empty; the ones that do not are the allowlist's own cases - the row that
 * tried to silence "I could not read this file", and the ordinary row beside
 * it that must go on working.
 */
const fixtureLayersMd = (rows: string[]): string =>
  `${LAYERS_MD_HEAD}<!-- allowlist-rows: ${rows.length} -->
<!-- table:allowlist -->
| path | rule | why | retire-by |
|---|---|---|---|
${rows.map((row) => `${row}\n`).join('')}`

const roots: string[] = []
afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

interface Result {
  exit: number
  failures: string[]
  /** Every `warn ` line, without its prefix - a declared ceiling overrun and an
   * allowlisted violation both land here, and neither one fails a run. */
  warnings: string[]
  /** Every `info ` line, without its prefix. The ceiling rule's count lives
   * here for a file inside its ceiling, so a case can assert the NUMBER and
   * not only the verdict - which is the whole of what the counting cases at
   * the bottom of this file are about. */
  infos: string[]
}

const prefixed = (text: string, tag: string): string[] =>
  text
    .split('\n')
    .filter((line) => line.startsWith(`${tag}  `))
    .map((line) => line.slice(tag.length + 2))

/** Builds the fixture tree under `<root>/packages/`, then runs the gate that
 * ships against it. Keys are paths relative to `packages/`. */
function runGate(files: Record<string, string>, allowlist: string[] = []): Result {
  const root = mkdtempSync(join(tmpdir(), 'bm-ucode-gate-'))
  roots.push(root)
  const write = (path: string, body: string): void => {
    const full = join(root, 'packages', path)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, body)
  }
  write('docs/layers.md', fixtureLayersMd(allowlist))
  for (const [path, body] of Object.entries(files)) write(path, body)
  try {
    const out = execFileSync(process.execPath, [GATE, '--root', root], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    })
    return { exit: 0, failures: [], warnings: prefixed(out, 'warn'), infos: prefixed(out, 'info') }
  } catch (error) {
    const run = error as { status: number; stdout: string; stderr: string }
    const text = `${run.stdout}${run.stderr}`
    return {
      exit: run.status,
      failures: text.split('\n').filter((line) => line.startsWith('FAIL  ')),
      warnings: prefixed(text, 'warn'),
      infos: prefixed(text, 'info')
    }
  }
}

/** Repeats a statement the gate has no rule about, for the ceiling cases. */
const lines = (count: number): string =>
  Array.from({ length: count }, (_, i) => `export const v${i} = ${i};`).join('\n')

/**
 * The same statements separated by a LONE CR - the terminator ucode counts as
 * a line break and `split('\n')` does not. Spelt by code point so no editor,
 * formatter or git filter along the way can normalise the one byte the case is
 * about. Twin of `crLines` in `openwrt-layer-gate.test.ts`.
 */
const CR = String.fromCharCode(13)
const crLines = (count: number): string =>
  Array.from({ length: count }, (_, i) => `export const v${i} = ${i};`).join(CR)

interface Case {
  name: string
  files: Record<string, string>
  /** One fragment per expected failure. Absent means the gate must pass this tree. */
  fails?: string[]
  /** Rows written into the fixture's `table:allowlist`, verbatim. */
  allowlist?: string[]
}

const MODEL = 'bm-t/files/usr/share/ucode/bm/thing/model'
const CTL = 'bm-t/files/usr/share/ucode/bm/thing/ctl'
const VIEW = 'bm-t/files/usr/share/ucode/bm/thing/view'
const API = 'bm-t/files/usr/share/ucode/bm/api'
const LIB = 'bm-t/files/usr/share/ucode/bm/lib'
const SHARED_MODEL = 'bm-t/files/usr/share/ucode/bm/model'
/** The LuCI half of the view layer: browser JavaScript, not ucode. Its ceiling
 * is the one this gate still counts the old way, every line, because there is
 * no JavaScript lexer here to tell a comment from a string in it. */
const VIEW_JS = 'luci-app-bm/htdocs/luci-static/resources/view/bm'

/** What a shipped file that uses a pattern has to start with: without it the
 * `pattern` rule refuses the shape a case is really about. */
const PATTERN_IMPORT =
  "import { matchText as match, replaceText as replace, splitText as split } from 'bm.lib.pattern';\n"
const UNCORRECTED = (name: string): string => `hands a pattern to the built-in ${name}, which reads it line by line`

const EVASIONS: Case[] = [
  // --------------------------------------------- a C module outside api/
  //
  // All five shapes ucode's own parser accepts (`compiler.c:3712-3782`). A
  // per-line regex only ever saw the first two, which is what let a
  // multi-line `{ ... }` import of a C module walk past this rule in the tree's
  // own house style.
  {
    name: 'a C-module import in a model file: import * as x',
    files: { [`${MODEL}/plan.uc`]: "import * as uci from 'uci';\nexport const go = () => uci.cursor();\n" },
    fails: [`${MODEL}/plan.uc: 1: imports 'uci', a C module, outside api/`]
  },
  {
    name: 'a C-module import in a model file: a { ... } list',
    files: { [`${MODEL}/plan.uc`]: "import { cursor } from 'uci';\nexport const go = () => cursor();\n" },
    fails: [`${MODEL}/plan.uc: 1: imports 'uci', a C module, outside api/`]
  },
  {
    name: 'a C-module import in a model file: a { ... } list spanning lines',
    files: {
      [`${MODEL}/plan.uc`]:
        'import {\n\tcursor,\n\terror\n} from ' + "'uci';\nexport const go = () => cursor() ?? error();\n"
    },
    fails: [`${MODEL}/plan.uc: 1: imports 'uci', a C module, outside api/`]
  },
  {
    name: 'a C-module import in a model file: a bare default binding',
    files: { [`${MODEL}/plan.uc`]: "import uci from 'uci';\nexport const go = () => uci.cursor();\n" },
    fails: [`${MODEL}/plan.uc: 1: imports 'uci', a C module, outside api/`]
  },
  {
    name: 'a C-module import in a model file: a default and a { ... } list together',
    files: {
      [`${MODEL}/plan.uc`]: "import uci, { cursor } from 'uci';\nexport const go = () => cursor() ?? uci;\n"
    },
    fails: [`${MODEL}/plan.uc: 1: imports 'uci', a C module, outside api/`]
  },
  {
    name: 'a C-module import in a model file: no binding at all',
    files: { [`${MODEL}/plan.uc`]: "import 'uci';\nexport const go = () => 1;\n" },
    fails: [`${MODEL}/plan.uc: 1: imports 'uci', a C module, outside api/`]
  },

  // ------------------------------------------------------ an edge the table refuses
  {
    name: 'api may not import model',
    files: {
      [`${API}/uci.uc`]: "import { plan } from 'bm.model.plan';\nexport const go = () => plan();\n",
      [`${SHARED_MODEL}/plan.uc`]: 'export function plan() { return 1; }\n'
    },
    fails: [
      `${API}/uci.uc: 1: imports 'bm.model.plan' (model) - api -> model is not in layers.md's edge table`
    ]
  },

  // ---------------------------------------------------------------- require(
  {
    name: 'require( in a ctl file is refused',
    files: { [`${CTL}/bind.uc`]: "export function go() {\n\treturn require('ubus');\n}\n" },
    fails: [`${CTL}/bind.uc: 2: require is refused outside bm/api/fast.uc`]
  },
  {
    name: 'require( in a probe is refused too - the ban is repo-wide, not layer-scoped',
    files: { 'ci/probes/reach.uc': "let r = require('ubus');\nprint(r, \"\\n\");\n" },
    fails: ['ci/probes/reach.uc: 1: require is refused outside bm/api/fast.uc']
  },

  // ----------------------------------------------------------- system(/popen(
  {
    name: 'system( outside api/ is refused',
    files: { [`${CTL}/bind.uc`]: "export function go() {\n\treturn system(['/bin/echo', 'hi']);\n}\n" },
    fails: [`${CTL}/bind.uc: 2: uses system outside api/`]
  },
  {
    name: 'popen( outside api/ is refused',
    files: { [`${VIEW}/cli.uc`]: "export function go() {\n\treturn popen('id');\n}\n" },
    fails: [`${VIEW}/cli.uc: 2: uses popen outside api/`]
  },

  // ------------------------------------------------------------------- D28
  //
  // The rule used to test `\b(?:let|const)\s+system\b` over the whole file and,
  // on a hit, skip the file entirely - the argument being that ucode does not
  // hoist, so a declaration extinguishes the name for the rest of the scope.
  // The argument is about a SCOPE; the code applied it to a FILE. One decoy
  // declaration inside a function that is never called turned the ban off for
  // every other line, at any depth, in any direction, and a top-level
  // `system([...])` past it really spawned /bin/echo.
  {
    name: 'a `let system` in one function does not silence a call in another (D28)',
    files: {
      [`${CTL}/bind.uc`]:
        'export function decoy() {\n' +
        '\tlet system = null;\n' +
        '}\n' +
        'export function real() {\n' +
        "\treturn system(['/bin/echo', 'bm-d28']);\n" +
        '}\n'
    },
    fails: [
      `${CTL}/bind.uc: 2: uses system outside api/`,
      `${CTL}/bind.uc: 5: uses system outside api/`
    ]
  },

  // ------------------------------------------------------------------- D29
  //
  // `const NOT_QUOTE = /[^']+/;` carries ONE unpaired apostrophe. A scanner
  // that treats every `'` as a string delimiter swallows the source from there
  // to the next quote character anywhere below, and the string-blanking pass
  // then blanks whatever sat between them - the call on line 3 included. That
  // was proven: the file read "all clean" while the call really ran.
  {
    name: 'an unpaired apostrophe inside a regex does not blank the call below it (D29)',
    files: {
      [`${CTL}/bind.uc`]:
        "const NOT_QUOTE = /[^']+/;\n" +
        'export function real() {\n' +
        "\treturn system(['/bin/echo', 'bm-d29']) ?? NOT_QUOTE;\n" +
        '}\n'
    },
    fails: [`${CTL}/bind.uc: 3: uses system outside api/`]
  },

  // ------------------------------------------------------------------- D26
  //
  // 1,200 ucode statements joined by U+000D are TWO lines to anything
  // splitting on `\n`, and a 48 KB `bind.uc` read as `2/700 loc (698
  // headroom)` while ucode loaded and ran every one of them. Both halves are
  // frozen: the terminator is refused outright, and the ceiling counts it.
  {
    name: 'lone-CR line endings are refused, and counted (D26)',
    files: { [`${MODEL}/plan.uc`]: crLines(600) },
    fails: [
      `${MODEL}/plan.uc: contains a lone CR (a U+000D with no LF after it)`,
      `${MODEL}/plan.uc: 600 code lines exceeds the model ceiling of 500 by 100`
    ]
  },

  // -------------------------------------------------- the template substitution
  //
  // The finding this file was written for. A backtick template was one opaque
  // string to the old masker, so everything inside `${ ... }` was blanked
  // before a rule could see it - and ucode executes exactly that. All three
  // banned names, in one file, so no repair can close one spelling and leave
  // the others.
  {
    name: 'require( inside a ${ } substitution is refused',
    files: {
      [`${CTL}/bind.uc`]: 'export function go() {\n' + '\treturn `mod ${ require("ubus") } up`;\n' + '}\n'
    },
    fails: [`${CTL}/bind.uc: 2: require is refused outside bm/api/fast.uc`]
  },
  {
    name: 'system( and popen( inside a ${ } substitution are refused',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go() {\n' +
        '\tlet a = `out ${ system(["/bin/echo", "bm-subst"]) } done`;\n' +
        '\tlet b = `who ${ popen("id") } done`;\n' +
        '\treturn [a, b];\n' +
        '}\n'
    },
    fails: [
      `${CTL}/bind.uc: 2: uses system outside api/`,
      `${CTL}/bind.uc: 3: uses popen outside api/`
    ]
  },
  {
    name: 'a template inside a substitution inside a template hides nothing either',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go() {\n' +
        '\treturn `a ${ `b ${ system(["/bin/echo", "bm-nested"]) } c` } d`;\n' +
        '}\n'
    },
    fails: [`${CTL}/bind.uc: 2: uses system outside api/`]
  },
  {
    name: 'a C-module import inside a substitution is still an import',
    files: {
      [`${MODEL}/plan.uc`]:
        "export const go = () => `x ${ (import('uci'), 1) } y`;\n" +
        "import * as uci from 'uci';\n" +
        'export const also = uci;\n'
    },
    fails: [`${MODEL}/plan.uc: 2: imports 'uci', a C module, outside api/`]
  },

  // ------------------------------------------------- regex versus division
  //
  // The other half of the same judgement. If a `/` in operand position were
  // read as opening a regex, the scan would swallow to the next `/` - which is
  // inside `'/bin/echo'` - and the call would vanish. ucode reads it as
  // division because an identifier has just produced a value
  // (`compiler.c:417-425`), and so does this gate.
  {
    name: 'a division must not start a regex and swallow the call after it',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go(a, b) {\n' +
        '\tlet ratio = a / b;\n' +
        "\treturn system(['/bin/echo', ratio]);\n" +
        '}\n'
    },
    fails: [`${CTL}/bind.uc: 3: uses system outside api/`]
  },
  // The same judgement, defeated by a VARIABLE NAME. `of`, `typeof`, `do`,
  // `void`, `new`, `instanceof`, `yield` and `await` are all reserved in
  // JavaScript and none of them is reserved in ucode (`reserved_words[]`,
  // `ucode-src/lexer.c`, has 28 entries and none of these is among them), so
  // each is a legal ucode variable. The lexer inherited a JavaScript keyword
  // list, treated `of` as "a value is still expected", read the first `/` as
  // opening a regex, and blanked everything to the second one - the call
  // between them included. Proven on the pinned build: this exact file printed
  // `bm-of-ran`, so /bin/echo really ran, while the gate said nothing. One
  // case per word, because closing this for `of` alone would leave seven.
  ...['of', 'typeof', 'do', 'void', 'new', 'instanceof', 'yield', 'await'].map(
    (word): Case => ({
      name: `a variable named "${word}" is an identifier in ucode, so the / after it is division`,
      files: {
        [`${CTL}/bind.uc`]:
          'export function go(a) {\n' +
          `\tlet ${word} = 4;\n` +
          `\tlet x = ${word} / 2;\n` +
          "\tsystem(['/bin/echo', a]);\n" +
          `\tlet y = ${word} / 2;\n` +
          '\treturn x + y;\n' +
          '}\n'
      },
      fails: [`${CTL}/bind.uc: 4: uses system outside api/`]
    })
  ),
  {
    // The same word on ONE line, which is the spelling that defeated the gate
    // as it shipped: its regex scan gave up at a line end and fell back to
    // division, so the multi-line spellings above were caught by accident
    // rather than by rule. Written on one line the accident does not apply and
    // the run printed "all clean" - checked against the pre-repair script.
    name: 'the same variable name on one line, where no line end saves the scan',
    files: {
      [`${CTL}/bind.uc`]:
        'export function run(a) { let of = 4; let x = of / 2; ' +
        "system(['/bin/echo', a]); let y = of / 2; return x + y; }\n"
    },
    fails: [`${CTL}/bind.uc: 1: uses system outside api/`]
  },

  // ---------------------------------------------------------- the ceilings
  {
    name: 'a model file one line over its ceiling is refused',
    files: { [`${MODEL}/plan.uc`]: lines(501) },
    fails: [`${MODEL}/plan.uc: 501 code lines exceeds the model ceiling of 500 by 1`]
  },
  {
    name: 'a view file gets the ceiling its BASENAME earns, not its directory',
    files: { [`${VIEW}/cli_print.uc`]: lines(401) },
    fails: [`${VIEW}/cli_print.uc: 401 code lines exceeds the view ceiling of 400 by 1`]
  },

  // ------------------------------------------------------- the naming rule
  {
    name: 'a basename outside [a-z0-9_] under usr/share/ucode is refused',
    files: { [`${LIB}/Bad-Name.uc`]: 'export const v = 1;\n' },
    fails: [`${LIB}/Bad-Name.uc: basename "Bad-Name.uc" is not [a-z0-9_]+ under usr/share/ucode`]
  },

  // --------------------------------------------------- the path catch-all
  //
  // `ctrl` is one letter off `ctl`. It matches no layer pattern and no named
  // legacy shape, so before the catch-all every rule for it was silently
  // skipped and the run printed "all clean".
  {
    name: 'a directory one letter off a layer name is refused by name',
    files: {
      'bm-t/files/usr/share/ucode/bm/thing/ctrl/bind.uc':
        "import * as uci from 'uci';\nexport const go = () => system(['/bin/echo']);\n"
    },
    fails: [
      "bm-t/files/usr/share/ucode/bm/thing/ctrl/bind.uc: no layer in layers.md's path table classifies this file"
    ]
  },

  // ------------------------------------------------------- CSS colour rule
  //
  // With no allowlist row the rule applies in full - which is the point: the
  // single `ui.css` row in the repository excuses a COUNT (41 today), and a
  // 42nd literal colour is refused even there. Here there is no row at all.
  {
    name: 'a hex literal in a non-allowlisted ui.css is refused',
    files: {
      'luci-app-bm/htdocs/luci-static/resources/bm/ui.css': '.bm-pill {\n\tcolor: #123456;\n}\n'
    },
    fails: [
      'luci-app-bm/htdocs/luci-static/resources/bm/ui.css: 2: literal colour #123456 - a shipped stylesheet carries theme variables only'
    ]
  },

  // ------------------------------------------------ the file that will not lex
  //
  // A scanner that cannot lex a file must fail loud. Reporting a buffer it
  // knows is wrong as "clean" is the one outcome worse than an error.
  {
    name: 'an unterminated template is refused rather than half-read',
    files: { [`${CTL}/bind.uc`]: 'export const go = `never closed\n' },
    fails: [`${CTL}/bind.uc: 1: a template literal is never closed`]
  },
  {
    name: 'an unterminated ${ } substitution is refused rather than half-read',
    files: { [`${CTL}/bind.uc`]: 'export const go = `open ${ 1 + 1\n' },
    fails: [`${CTL}/bind.uc: 1: a \${ } template substitution is never closed`]
  },
  {
    name: 'an unterminated regex literal is refused rather than half-read',
    files: { [`${CTL}/bind.uc`]: 'export const re = /never closed\n' },
    fails: [`${CTL}/bind.uc: 1: a regex literal is never closed`]
  },
  {
    name: 'an unterminated block comment is refused rather than half-read',
    files: { [`${CTL}/bind.uc`]: 'export const v = 1;\n/* never closed\n' },
    fails: [`${CTL}/bind.uc: 2: a /* block comment is never closed`]
  },
  {
    name: 'an unterminated string is refused rather than half-read',
    files: { [`${CTL}/bind.uc`]: "export const v = 'never closed\n" },
    fails: [`${CTL}/bind.uc: 1: a single-quoted string is never closed`]
  },

  // ------------------------------------------------ R1: the eight `)` sites
  //
  // The sixth defeat of this gate, and the one that made the whole lexer worth
  // rewriting. The gate treated EVERY `)` as "a value was just produced", so a
  // `/` after `if (a)` read as division. ucode sets `no_regexp` at only two of
  // its ten `TK_RPAREN` sites - `compile_paren` (`compiler.c:1659`) and
  // `compile_call` (`:1707`) - and `if`/`while`/`for`/`for`-in set NOTHING, so
  // that `/` really opens a REGEX. Walking into the regex body as if it were
  // code found a `/*` there, opened a block comment, and blanked every byte to
  // the next `*/` - the live `system(["/bin/echo", ...])` on the next line
  // included. All four printed their marker under the pinned ucode binary
  // while the gate said "all clean".
  //
  // Each site is frozen twice. The `-trap` case is the weapon as it was found:
  // the `/[/*]/` spelling, which the lexer now refuses outright, because one
  // wrong call on that single `/` is silent in BOTH directions. The `-blank`
  // case is the same site with no `/*` in it at all, and it is the one that
  // measures the regex-or-division call itself: the regex BODY carries a
  // `system(` ucode never runs and a live `system(` follows it, so a gate that
  // reads the `/` as division reports TWO lines and a gate that reads it as a
  // regex reports ONE. Delete the `/*` refusal and the `-blank` cases still
  // hold the fix; delete the fix and they fail on the count.
  ...([
    ['if', 'let a = 1;\nif (a) TRAP;', 2],
    ['while', 'let a = 0;\nwhile (a) TRAP;', 2],
    ['for', 'for (let i = 0; i < 0; i++) TRAP;', 1],
    ['for-in', 'for (let k in []) TRAP;', 1],
    // A stack, not a flag: `if (fx(0))` closes a CALL paren - which does set
    // the flag - before it closes the header paren, which does not.
    ['if over a call', 'function fx(v) { return v; }\nif (fx(0)) TRAP;', 2],
    ['if over a paren', 'let a = 0;\nif ((a)) TRAP;', 2],
    // R2. A `{` after `case X:`/`default:` opens a BLOCK, so its `}` sets
    // nothing and the `/` after it opens a regex. The gate read the brace as
    // an object literal, whose `}` DOES set the flag - the same swallow,
    // reached from the other side. Both printed their marker.
    ['case', 'let a = 1;\nswitch (a) {\ncase 1: { let q = 1; }\nTRAP;\n\tbreak;\n}', 4],
    ['default', 'let a = 1;\nswitch (a) {\ndefault: { let q = 1; }\nTRAP;\n\tbreak;\n}', 4]
  ] as [string, string, number][]).map(([site, body, line]) => ({
    name: `a /* inside a regex body after ${site} is refused, not walked into`,
    files: {
      [`${CTL}/bind.uc`]:
        `${body.replace(/TRAP/g, '/[/*]/')}\nsystem(["/bin/echo", "bm-ran"]);\nlet zz = 1; /* end */\n`
    },
    fails: [
      `${CTL}/bind.uc: ${line}: a regex literal whose body contains /* or */`
    ]
  })),
  //
  // Since the polarity flip these cases carry TWO findings, and the second one
  // is the flip itself. The bait `system(` inside the regex body is a hit in
  // the RAW bytes like any other, and the only thing that would make it inert
  // is the very regex-or-division call this gate has been wrong about six
  // times - so it is `unaccounted`, by name and by byte, rather than dropped.
  // The live call after it is still `shell`. A gate that read the `/` as a
  // division instead would print two `shell` lines and no `unaccounted` one,
  // so the pair still tells the two readings apart, and now neither reading is
  // silent.
  ...([
    ['if', 'let a = 1;\nif (a) BLANK;', 2, 3],
    ['while', 'let a = 0;\nwhile (a) BLANK;', 2, 3],
    ['for', 'for (let i = 0; i < 0; i++) BLANK;', 1, 2],
    ['for-in', 'for (let k in []) BLANK;', 1, 2],
    ['if over a call', 'function fx(v) { return v; }\nif (fx(0)) BLANK;', 2, 3],
    ['if over a paren', 'let a = 0;\nif ((a)) BLANK;', 2, 3],
    ['case', 'let a = 1;\nswitch (a) {\ncase 1: { let q = 1; }\nBLANK;\n\tbreak;\n}', 4, 7],
    ['default', 'let a = 1;\nswitch (a) {\ndefault: { let q = 1; }\nBLANK;\n\tbreak;\n}', 4, 7]
  ] as [string, string, number, number][]).map(([site, body, bait, line]) => ({
    name: `a / after ${site} opens a REGEX, so the system( inside it is not a call and the one after it is`,
    files: {
      [`${CTL}/bind.uc`]:
        `${body.replace(/BLANK/g, '/system([" ]) inside/')}\nsystem(["/bin/echo", "bm-ran"]);\n`
    },
    fails: [
      `${CTL}/bind.uc: ${bait}: 'system' at byte`,
      `${CTL}/bind.uc: ${line}: uses system outside api/`
    ]
  })),

  // ----------------------------------------------------- alt-block syntax
  //
  // ucode's alternative block syntax - `if (a): ... endif`, and the same for
  // `while`/`for`/`function` - was the SEVENTH way past this gate, and it is
  // the one that settled the argument about polarity. The lexer had no case
  // for the `:` after a statement header, so the `{ }` that follows read as an
  // OBJECT literal; an object literal's `}` sets `no_regexp` where a block's
  // sets nothing; the next `/` therefore read as a division; and the `/*` two
  // bytes into what ucode treats as a regex body opened a block comment that
  // blanked every byte to the next `*\/` - a live `system(["/bin/echo", ...])`
  // among them. All eight files below printed their marker under the pinned
  // ucode binary while the gate printed "all clean".
  //
  // Not one of them is closed by a rule that knows what `endif` is. They are
  // closed because the `system` is now found in the raw bytes first and the
  // lexer is then asked to justify dropping it - and it cannot, because the
  // comment it wants to blame opens inside the regex that same `/` would have
  // opened under the other reading. The last of the eight makes the point
  // without a `/*` at all: one apostrophe, D29's amplifier, reached through
  // the same wrong brace.
  ...([
    ['a colon-form if', 'let a = 1;\nif (a):\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\nendif\n', 5],
    ['a colon-form elif', 'let a = 0;\nif (a):\nprint("no\\n");\nelif (1):\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\nendif\n', 7],
    ['the brace after endif', 'let a = 1;\nif (a):\nprint("x\\n");\nendif\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\n', 7],
    ['the brace after endwhile', 'let a = 0;\nwhile (a):\nprint("no\\n");\nendwhile\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\n', 7],
    ['the brace after endfor', 'for (let i = 0; i < 0; i++):\nprint("no\\n");\nendfor\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\n', 6],
    ['the brace after endfunction', 'function fz(a):\nreturn a;\nendfunction\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\n', 6],
    ['the shortest form of it', 'if (1):\n{ }\nTRAP;\nCALL;\nlet zz = 1; /* end */\nendif\n', 4]
  ] as [string, string, number][]).map(([site, body, line]) => ({
    name: `alt-block syntax: ${site} does not turn a live system( into a comment`,
    files: {
      [`${CTL}/bind.uc`]: body
        .replace(/TRAP/g, '/x' + String.fromCharCode(92) + '/*y/')
        .replace(/CALL/g, 'system(["/bin/echo", "bm-ran"])')
    },
    fails: [`${CTL}/bind.uc: ${line}: 'system' at byte`]
  })),
  {
    // The same wrong brace with ONE apostrophe instead of a `/*` - D29 reborn
    // through alt-block syntax, and the proof that the fix could not live in a
    // refusal aimed at `/*`.
    name: 'alt-block syntax: an apostrophe amplifier does not turn a live system( into a string',
    files: {
      [`${CTL}/bind.uc`]:
        'if (1):\n' +
        '{ }\n' +
        "/x'y/;\n" +
        'system(["/bin/echo", "bm-ran"]);\n' +
        "let zz = 1; // don't touch\n" +
        'endif\n'
    },
    fails: [`${CTL}/bind.uc: 4: 'system' at byte`]
  },

  // -------------------------------------------- the allowlist's own off-switch
  //
  // `unparseable` and `unaccounted` both mean "this gate could not read this
  // file". An allowlist row is a statement about a violation somebody has
  // agreed to carry until a named task; a row against either of those words is
  // not that at all - it turns off the require, C-module, edge, feature,
  // shell, global and runs-unseen rules for that file in one cell, and it
  // looks exactly like the eleven ordinary rows above it while doing so.
  // Proven before the fix: a `ctl` file holding `if (a) /[/*]/;` and a live
  // `system(["/bin/echo", "bm-allow-RAN"])` was refused as `unparseable`, and
  // one well-formed row - real path, real `max=`, real retire-by - turned that
  // FAIL into a `warn` and the whole run into `ok`.
  {
    name: 'an allowlist row cannot silence "I could not read this file"',
    files: {
      [`${CTL}/bind.uc`]:
        'let a = 1;\n' +
        'if (a) /[/*]/;\n' +
        'system(["/bin/echo", "bm-allow-RAN"]);\n' +
        'let zz = 1; /* end */\n'
    },
    allowlist: [
      `| \`packages/${CTL}/bind.uc\` | unparseable (max=1) | a contributor who did not want the refusal | T76 |`
    ],
    fails: ['names rule "unparseable" - that verdict means this gate could not read the file']
  },
  {
    name: 'an allowlist row cannot silence "I could not account for this name" either',
    files: {
      [`${CTL}/bind.uc`]: 'let a = 1;\nif (a) /system inside/;\n'
    },
    allowlist: [
      `| \`packages/${CTL}/bind.uc\` | unaccounted (max=1) | the same trick, one word along | T76 |`
    ],
    fails: ['names rule "unaccounted" - that verdict means this gate could not read the file']
  },

  // ------------------------------------------- the roads the rules never named
  //
  // Three shapes that reach the same shell the layer rules exist to keep out of
  // `ctl` and `view`, without touching the lexer at all - the rules simply had
  // no word for them. All three printed their marker under the pinned build in
  // a file this gate called clean:
  //
  //   global.system(["/bin/echo", "..."])         bm-globaldot-RAN
  //   global["sys" + "tem"](["/bin/echo", ...])   bm-globalidx-RAN
  //   loadstring('system([...])')()               bm-loadstring-RAN
  //
  // `global` is refused as a NAME, not per property, because the property need
  // never appear in the file: `global["sys" + "tem"]` is built at runtime and
  // `global['system']` hides inside a string this gate blanks on purpose.
  {
    name: 'global.system(...) in a ctl file is refused',
    files: { [`${CTL}/bind.uc`]: 'global.system(["/bin/echo", "bm-ran"]);\n' },
    fails: [`${CTL}/bind.uc: 1: uses global outside api/`]
  },
  {
    name: 'global["sys" + "tem"](...) - the property name never appears',
    files: { [`${CTL}/bind.uc`]: 'global["sys" + "tem"](["/bin/echo", "bm-ran"]);\n' },
    fails: [`${CTL}/bind.uc: 1: uses global outside api/`]
  },
  {
    name: "global['system'](...) - the property name is inside a blanked string",
    files: { [`${CTL}/bind.uc`]: "global['system']([\"/bin/echo\", \"bm-ran\"]);\n" },
    fails: [`${CTL}/bind.uc: 1: uses global outside api/`]
  },
  {
    name: 'global aliased to a local, then used through the alias',
    files: { [`${CTL}/bind.uc`]: 'let g = global;\ng.system(["/bin/echo", "bm-ran"]);\n' },
    fails: [`${CTL}/bind.uc: 1: uses global outside api/`]
  },
  {
    // The same road reaches past the require( ban, not only the shell ban.
    name: 'global.require reaches the module loader the require( rule bans',
    files: { [`${CTL}/bind.uc`]: 'let r = global.require;\nexport const go = () => r("ubus");\n' },
    fails: [`${CTL}/bind.uc: 1: uses global outside api/`]
  },
  {
    name: 'loadstring(...)() runs a string no rule in this gate can read',
    files: { [`${CTL}/bind.uc`]: 'loadstring(\'system(["/bin/echo", "bm-ran"]);\')();\n' },
    fails: [`${CTL}/bind.uc: 1: uses loadstring outside api/`]
  },
  {
    name: 'loadstring held in a local and called on the next line',
    files: {
      [`${CTL}/bind.uc`]:
        'let f = loadstring(\'system(["/bin/echo", "bm-ran"]);\');\nexport const go = () => f();\n'
    },
    fails: [`${CTL}/bind.uc: 1: uses loadstring outside api/`]
  },
  {
    // The same family, found on the last round of M0: `include(path)` executes
    // another file straight into the current scope, and the path need not be
    // under packages/ at all. Proven on the pinned build - a ctl file's
    // `include("<tmp>/inc.uc")` printed `bm-include-RAN` from a
    // `system(["/bin/echo", ...])` this gate never walked. `loadfile` stays
    // allowed in exactly one file (the next shape, O20).
    name: 'include(path) runs a file this gate never walks',
    files: { [`${CTL}/bind.uc`]: 'include("/tmp/payload.uc");\n' },
    fails: [`${CTL}/bind.uc: 1: uses include outside api/`]
  },
  {
    // O20 (T43): `loadfile` compiles a file by a path this gate cannot see
    // ahead of time, so it is allowed only in the one file
    // packages/docs/layers.md#table:loadfile names (`api/bm_tree.uc`) and
    // refused everywhere else - a ctl file included. Until T43 this exact
    // shape sat in LEGITIMATE as "the sanctioned by-path mechanism".
    name: 'loadfile outside the one file table:loadfile names',
    files: {
      [`${CTL}/bind.uc`]:
        "export const go = (dir, name) => loadfile(dir + '/' + name, { raw_mode: true });\n"
    },
    fails: [
      `${CTL}/bind.uc: 1: uses loadfile outside the one file packages/docs/layers.md#table:loadfile names for it`
    ]
  },

  // ------------------------------------------------------ the CANNOT DECIDE set
  //
  // Three shapes this lexer refuses because it cannot answer them without
  // being a parser, and because BOTH wrong answers are silent: read a regex as
  // division and a `/*` in its body blanks source to the next `*/`; read a
  // division as a regex and everything to the next `/` is blanked instead.
  // Neither prints anything, so neither can be the default.
  {
    name: 'an unparenthesised ternary in a case label is refused, not guessed at',
    files: {
      [`${CTL}/bind.uc`]:
        'let a = 1;\nswitch (a) {\ncase a ? 1 : 2: { let q = 1; }\n}\n'
    },
    fails: [`${CTL}/bind.uc: 3: a case label containing an unparenthesised ?: ternary`]
  },
  {
    name: 'a file that ends with a ( still open is refused, not part-lexed',
    files: { [`${CTL}/bind.uc`]: 'export const go = () => fx(1, 2\n' },
    fails: [`${CTL}/bind.uc: 1: 1 ( still open at end of file`]
  },
  {
    name: 'a } that closes no { is refused',
    files: { [`${CTL}/bind.uc`]: 'export const v = 1;\n}\n' },
    fails: [`${CTL}/bind.uc: 2: a } that closes no {`]
  },
  // ---------------------------------- a pattern the two ucode builds read apart
  //
  // Every one of these compiles on both builds and answers alike on them for a
  // text of one line, so no other check here or in the probes can see it.
  {
    name: 'a pattern handed to each of the three built-ins with no import',
    files: {
      [`${CTL}/bind.uc`]:
        'const WORD = /^[a-z]+$/;\n' +
        'export function go(s) {\n' +
        '\tif (!match(s, WORD)) return null;\n' +
        "\treturn split(replace(s, /-/g, ''), WORD);\n" +
        '}\n'
    },
    fails: [UNCORRECTED('match'), UNCORRECTED('replace'), UNCORRECTED('split')]
  },
  {
    // ucode binds the name while it compiles the function, so `early` keeps
    // the built-in for good. Seen on the build the package feed serves.
    name: 'an import that stands below the function using it',
    files: {
      [`${LIB}/early.uc`]:
        'export function early(s) { return match(s, /^a$/); };\n' +
        PATTERN_IMPORT +
        'export function late(s) { return match(s, /^a$/); };\n'
    },
    fails: [`${LIB}/early.uc: 1: ${UNCORRECTED('match')}`]
  },
  {
    name: 'an import of another of the three under this name',
    files: {
      [`${CTL}/bind.uc`]:
        "import { replaceText as match } from 'bm.lib.pattern';\nexport const go = (s) => match(s, /^a$/);\n"
    },
    fails: [UNCORRECTED('match')]
  },
  {
    name: 'an import that is only a comment',
    files: { [`${CTL}/bind.uc`]: `// ${PATTERN_IMPORT}export const go = (s) => match(s, /^a$/);\n` },
    fails: [UNCORRECTED('match')]
  },
  {
    name: 'the built-in under another name, and called past a comment or a ?.',
    files: {
      [`${CTL}/bind.uc`]:
        'const m = match;\n' +
        'export const go = (s) => m(s, /^a$/) || match /* here */ (s, /^b$/) || match?.(s, /^c$/);\n'
    },
    fails: [UNCORRECTED('match'), UNCORRECTED('match'), UNCORRECTED('match')]
  }
]

/**
 * The shapes someone has a reason to write. Every one of these has to keep
 * passing, and the last of them is the whole repository.
 */
const LEGITIMATE: Case[] = [
  // ------------------------------- what the polarity flip must NOT have cost
  //
  // The flip trades silent misses for noise, so the noise is what these six
  // measure. Every one of them is a shape somebody has a reason to write, and
  // every one of them passes through the machinery the flip added - a division
  // beside a comment, a banned word in a container, an import-shaped sentence
  // that is not an import, alt-block syntax, and an ordinary allowlist row.
  {
    // Alt-block syntax itself is legal ucode and this gate has no rule against
    // it. Eight weaponised alt-block files are refused above, and not one of
    // them is refused for being alt-block: they are refused because a banned
    // name sits behind a regex-or-division call. Take the name away and the
    // same syntax - a colon-form `if`, an `endif`, and a division after it -
    // passes.
    name: 'alt-block syntax with nothing hidden behind it passes',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go(a) {\n' +
        '\tlet n = 0;\n' +
        '\tif (a):\n' +
        '\tn = 1;\n' +
        '\tendif\n' +
        '\treturn n / 2;\n' +
        '}\n'
    }
  },
  {
    // This one the flip REPAIRED. `staticImports` used to read a buffer with
    // comments blanked but `'`/`"` string bodies kept, because it reads a
    // specifier out of a quoted string - so an import-shaped SENTENCE inside a
    // string read as a real import, and this exact file was refused for
    // "imports 'uci', a C module, outside api/" when it imports nothing at
    // all. Scanning the raw bytes and then asking the lexer to account for the
    // hit gets it right for the first time: the whole match sits inside one
    // untainted string body, so it is dropped.
    name: 'an import-shaped sentence inside a string is not an import',
    files: {
      [`${CTL}/bind.uc`]:
        'export const doc = "import * as uci from ' + String.fromCharCode(39) +
        'uci' + String.fromCharCode(39) + ' is what api/ does";\n' +
        'export function go() { return doc; }\n'
    }
  },
  {
    // The same sentence in a comment, which is where this tree really writes
    // it - `packages/docs/layers.md` and half the doc comments in `bm/api/`
    // quote an import to explain the rule about imports.
    name: 'an import-shaped sentence inside a comment is not an import',
    files: {
      [`${CTL}/bind.uc`]:
        '/* api/ writes `import * as uci from "uci"`; this file may not. */\n' +
        '// neither may it write import * as fs from "fs" here\n' +
        'export function go() { return 1; }\n'
    }
  },
  {
    // The template-text run has to be ONE span. Marked byte by byte, a name in
    // template text would straddle two adjacent spans, and `accountFor()`
    // refuses a hit that straddles two containers - so a shape this tree
    // writes today would have started failing for a reason that has nothing to
    // do with it. The substitution beside the words is still code, and still
    // has no banned name in it.
    name: 'banned words in a template TEXT are one container, not one per byte',
    files: {
      [`${CTL}/bind.uc`]:
        'export const go = (n) => `system and global are words here ${n} and popen too`;\n'
    }
  },
  {
    // A division and a comment carrying banned words, in the order real code
    // writes them: the comment above the code. The comment opens BEFORE the
    // division, so no alternative regex could ever have covered it, and the
    // words in it are dropped exactly as they always were.
    name: 'a comment carrying banned words above a division still passes',
    files: {
      [`${CTL}/bind.uc`]:
        '// system, global and require are only words in this comment\n' +
        'export const half = (a) => a / 2;\n'
    }
  },
  {
    // A regex body is doubtful only when a banned name is inside it. The
    // ordinary case - a regex after a statement header, carrying no banned
    // name at all - is dropped with no verdict to give, and this is the
    // control for the eight `unaccounted` cases above.
    name: 'a regex after a statement header with no banned name in it passes',
    files: {
      [`${CTL}/bind.uc`]:
        PATTERN_IMPORT +
        'export function go(s) {\n' +
        '\tif (s)\n' +
        '\t\treturn match(s, /[a-z0-9_]+/);\n' +
        '\treturn null;\n' +
        '}\n'
    }
  },
  {
    // And the allowlist still works. Part 2b took `unparseable` and
    // `unaccounted` out of its reach; it took nothing else. An ordinary row
    // against an ordinary rule - real path, `max=` matching the tree, a real
    // retire-by - still turns the FAIL into a warn, which is what the eleven
    // rows in `packages/docs/layers.md` rely on.
    name: 'an ordinary allowlist row still excuses an ordinary violation',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go(cmd) {\n' +
        '\treturn system(cmd);\n' +
        '}\n'
    },
    allowlist: [
      `| \`packages/${CTL}/bind.uc\` | shell (max=1) | the runner this file injects, until the runtime split | T51 |`
    ]
  },
  {
    // The regex the D29 attack is built from, plus the two characters that
    // used to end a token early: a brace and a slash inside the class.
    name: 'a regex containing a quote, a brace and a slash is one token',
    files: {
      [`${CTL}/bind.uc`]:
        PATTERN_IMPORT +
        "const ODD = /['\"{}\\/]+/;\n" +
        'export function go(s) {\n' +
        "\treturn replace(s, ODD, '');\n" +
        '}\n'
    }
  },
  {
    // The control for the division case above: the division is still a
    // division, and the code either side of it is still read.
    name: 'a division beside legal code still passes',
    files: {
      [`${MODEL}/plan.uc`]:
        'export function halve(a) {\n' +
        '\tlet n = a / 2;\n' +
        '\treturn n / 2;\n' +
        '}\n'
    }
  },
  {
    // The other side of the keyword-list finding: the words ucode really does
    // reserve still open a regex after them, and a regex holding a quote and a
    // brace still lexes as one token. Read as division instead, that `"` would
    // open a string that never closes and the file would be refused.
    name: 'the words ucode really reserves still open a regex after them',
    files: {
      [`${MODEL}/plan.uc`]:
        'export function pick(s, k) {\n' +
        '\tif (k in s)\n' +
        '\t\treturn /a["\'{]b/;\n' +
        '\tswitch (k) {\n' +
        '\tcase 1:\n' +
        '\t\treturn /c["\'}]d/;\n' +
        '\t}\n' +
        '\treturn null;\n' +
        '}\n'
    }
  },
  {
    // ...and `true`/`false`/`null`/`this` are the four reserved words that ARE
    // values, so a `/` after one of them is division - `compiler.c:417-425`
    // sets no_regexp for a literal prefix rule like any other. Each written
    // bare, with nothing between the word and the slash to settle it; all
    // three compile on the pinned build, to 0.
    name: 'the four reserved words that are values divide like any identifier',
    files: {
      [`${MODEL}/plan.uc`]:
        'export const a = true / 2;\n' +
        'export const b = false / 2;\n' +
        'export const c = null / 2;\n'
    }
  },
  {
    // `//` and `/*` win over a regex open (`lexer.c:771-776`), so `x = //y/ 2`
    // is a comment - proven on the pinned build, where the value was 4.
    name: 'a // that could have opened a regex is still a comment',
    files: {
      [`${MODEL}/plan.uc`]: 'export const four = //x/ 2;\n' + '\t4;\n'
    }
  },
  {
    name: 'a comment inside a string, and a string inside a comment, are each one thing',
    files: {
      [`${MODEL}/plan.uc`]:
        'export const url = "https://example.invalid/a";\n' +
        'export const doc = "/* not a comment */";\n' +
        "// let s = 'an unpaired apostrophe in a comment\n" +
        'export const n = 1;\n'
    }
  },
  {
    // The reason `codeNoStrings` exists at all: this repository writes about
    // itself, and the banned words appear in help text and doc comments.
    name: 'require, system and popen quoted in a comment or a string are not calls',
    files: {
      [`${VIEW}/cli.uc`]:
        "// system(['/bin/echo']) and popen('id') and require('ubus') are refused here\n" +
        'export const help = "call system([...]) through bm.api.shell, never require(...)";\n' +
        "export const more = 'popen(...) too';\n"
    }
  },
  {
    // ...and the same words inside a template's literal TEXT, which is not
    // code either - only what a `${ }` holds is.
    name: 'the same words in a template TEXT are not calls, while the substitution beside them is code',
    files: {
      [`${VIEW}/cli.uc`]:
        'export function usage(name) {\n' +
        '\treturn `run: system(...) is refused; use ${ name } instead`;\n' +
        '}\n'
    }
  },
  {
    // A block's `}` leaves ucode expecting a value, so a `/` DIRECTLY after it
    // - no `=` in between to settle it - opens a regex; an OBJECT literal's
    // `}` sets `no_regexp` (`compiler.c:2220`) and the same `/` is division.
    // Both halves proven on the pinned build: `function f() { hits++; return
    // 1; }` followed on the next line by a bare `/a["'{]b/;` compiles with
    // `hits == 0` (so nothing was divided), while `let d = { n: 8 } / 2;`
    // compiles to NaN. Read as division instead, the `"` inside that regex
    // opens a string that never closes and the whole file is refused as
    // unparseable - which is what the gate did before this lexer.
    name: 'a regex opening right after a block brace is a regex, not a division',
    files: {
      [`${MODEL}/plan.uc`]:
        'export function one() { return 1; }\n' +
        '/a["\'{]b/;\n' +
        'export const two = one() / 2;\n' +
        'export const three = { n: 8 } / 2;\n'
    }
  },
  {
    // api is the one layer allowed a C module, and the one layer allowed a
    // shell. Both, in the same file, must pass.
    name: 'api may import a C module and call system(',
    files: {
      [`${API}/uci.uc`]:
        "import * as uci from 'uci';\n" +
        'export function reload() {\n' +
        "\treturn system(['/etc/init.d/network', 'reload']) ?? uci.cursor();\n" +
        '}\n'
    }
  },
  {
    // The edges the table allows, in the tree's own house style.
    name: 'ctl reading through api and deciding through model is the shape the design asks for',
    files: {
      [`${API}/uci.uc`]: "import * as uci from 'uci';\nexport const cursor = () => uci.cursor();\n",
      [`${SHARED_MODEL}/plan.uc`]: 'export function plan(rows) { return length(rows); }\n',
      [`${CTL}/bind.uc`]:
        "import { cursor } from 'bm.api.uci';\n" +
        "import { plan } from 'bm.model.plan';\n" +
        'export function go() {\n' +
        '\treturn plan(cursor());\n' +
        '}\n'
    }
  },
  {
    // A fake declaring its own stand-in is a declaration, not a call - the one
    // carve-out the shell rule has, and it is spelled `function popen(`.
    name: "a fake's own function popen(...) is a declaration, not a call",
    files: {
      'ci/fakes/io.uc': 'export function popen(command) {\n' + '\treturn command;\n' + '}\n'
    }
  },

  // ------------------------- the other side of every case in the R1/R2 block
  //
  // The fastest way to lose this gate is to make it refuse a file someone had
  // every right to write, and the R1 fix moves the regex-or-division call at
  // eight sites at once. Each of these is the shape the corresponding evasion
  // above could break, and each was run under the pinned ucode binary and
  // really does what its name says.
  {
    name: 'a regex after an if( ) is still a regex',
    files: {
      [`${CTL}/bind.uc`]:
        PATTERN_IMPORT +
        'export function go(s) {\n' +
        '\tif (length(s))\n' +
        '\t\treturn match(s, /^bm-[a-z]+$/) ? 1 : 0;\n' +
        '\treturn 0;\n' +
        '}\n'
    }
  },
  {
    name: 'a regex after while( ), for( ; ; ) and for( in ) is still a regex',
    files: {
      [`${CTL}/bind.uc`]:
        PATTERN_IMPORT +
        'export function go(rows) {\n' +
        '\tlet n = 0;\n' +
        '\twhile (n < 1) n += match("a", /a/) ? 1 : 1;\n' +
        '\tfor (let i = 0; i < 1; i++) n += match("b", /b/) ? 1 : 0;\n' +
        '\tfor (let k in rows) n += match(k, /c/) ? 1 : 0;\n' +
        '\treturn n;\n' +
        '}\n'
    }
  },
  {
    // The other half of R1: `compile_call` (`compiler.c:1707`) and
    // `compile_paren` (`:1659`) DO set the flag, so these four `/` really are
    // divisions and reading them as regexes would blank live code to the next
    // `/`. `fv() / 2` is 4 on the pinned build, and so is `(a + b) / 2`.
    name: 'a division after a call, a paren, a subscript and an object literal is still a division',
    files: {
      [`${CTL}/bind.uc`]:
        'function fv() { return 8; }\n' +
        'export function go(a, b) {\n' +
        '\tlet q = fv() / 2;\n' +
        '\tq += (a + b) / 2;\n' +
        '\tq += [8][0] / 2;\n' +
        '\tq += { n: 8 }.n / 2;\n' +
        '\treturn q;\n' +
        '}\n'
    }
  },
  {
    // `no_keyword` (`compiler.c:449`) lets a reserved word be a property name,
    // and `compile_dot` (`:2000`) sets the flag after it - so `o.in / 2` is 4,
    // proven. Reading `in` as the keyword made this gate refuse the whole file
    // as "a regex literal is never closed": a loud verdict, and the wrong one.
    name: 'a reserved word as a property name, then a division',
    files: {
      [`${CTL}/bind.uc`]:
        "export function go(o) {\n\tlet p = { 'in': 8, 'default': 4 };\n\treturn p.in / 2 + p.default / 2 + o;\n}\n"
    }
  },
  {
    // A block's `}` sets nothing, an object literal's `}` sets the flag - and
    // the switch's own brace, and the brace of every case body, are blocks.
    name: 'a real switch statement, with a block per case and a default',
    files: {
      [`${CTL}/bind.uc`]:
        PATTERN_IMPORT +
        'export function go(a) {\n' +
        '\tswitch (a) {\n' +
        '\tcase 1: { return "one"; }\n' +
        '\tcase 2: { return match("x", /x/) ? "two" : "no"; }\n' +
        '\tdefault: { return "other"; }\n' +
        '\t}\n' +
        '}\n'
    }
  },
  {
    // A `case` label whose colon is NOT the first one at its depth. Both are
    // legal ucode (proven), and both are what the depth check in the lexer is
    // for - an object key colon and a parenthesised ternary colon sit deeper.
    name: 'a case label carrying an object literal and a parenthesised ternary',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go(a, b) {\n' +
        '\tswitch (a) {\n' +
        '\tcase { n: 1 }.n: { return "obj"; }\n' +
        '\tcase (b ? 2 : 3): { return "ternary"; }\n' +
        '\t}\n' +
        '\treturn "none";\n' +
        '}\n'
    }
  },
  {
    // `global` is refused as a bare NAME. A property called `global`, an object
    // key called `global` and the word inside a string are none of those -
    // `bm/wanbind/service.uc` writes `out.global` and `dhcp.global` today, and
    // this file's own rule text says `global.system` more than once.
    name: 'global as a property, as an object key and inside a string is not the global scope',
    files: {
      [`${CTL}/bind.uc`]:
        'export function go(dhcp) {\n' +
        "\tlet out = { global: '', note: 'global.system(x) is what this rule refuses' };\n" +
        '\tout.global = dhcp.global;\n' +
        '\treturn out.global;\n' +
        '}\n'
    }
  },
  {
    // `catch`'s parameter is optional (`try { } catch { }` is legal, proven),
    // so `catch` has to open a block from the keyword as well as from a `)`.
    name: 'a catch with no parameter still opens a block',
    files: {
      [`${CTL}/bind.uc`]:
        PATTERN_IMPORT +
        'export function go() {\n' +
        '\ttry {\n' +
        '\t\tdie("x");\n' +
        '\t} catch {\n' +
        '\t\treturn match("a", /a/) ? 1 : 0;\n' +
        '\t}\n' +
        '}\n'
    }
  },
  {
    // `export default` is the other place the word `default` appears, and it
    // is not a case label - the lexer only reads one directly inside a switch
    // block, which is the only place ucode allows one.
    name: 'default as an object key and after export is not a case label',
    files: {
      [`${CTL}/bind.uc`]:
        'const table = { default: { n: 8 }, other: 1 };\n' +
        'export const go = () => table.default.n / 2;\n' +
        'export default table;\n'
    }
  },
  {
    // A string is no pattern, so these two calls answer alike on both builds.
    name: 'replace and split given a string to look for need no import',
    files: {
      [`${CTL}/bind.uc`]:
        "export const go = (s) => split(replace(s, \"it's\", ','), '\\n', 2);\n"
    }
  },
  {
    // `ctl/seats.uc` exports a `replace` and `ctl/instance_findings.uc` has a
    // `split` that is an array.
    name: 'a function and a variable of the same name are not the built-in',
    files: {
      [`${CTL}/seats.uc`]:
        'export function replace(rows, order) { return rows[order]; };\n' +
        'export function go(rows) {\n' +
        '\tlet split = [];\n' +
        '\tpush(split, { match: rows.match });\n' +
        "\treturn length(split) ? join(', ', split) : rows.match(1);\n" +
        '}\n'
    }
  },
  {
    name: 'a probe is not on a router and may ask the built-in itself',
    files: { 'ci/probes/lib-one.uc': 'print(match("a\\nb", /^a$/));\n' }
  }
]

describe('the router-side ucode gate refuses every evasion it has been shown', () => {
  it.each(EVASIONS)('$name', (evasion) => {
    const expected = evasion.fails ?? []
    const result = runGate(evasion.files, evasion.allowlist)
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
    const result = runGate(shape.files, shape.allowlist)
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
  })

  it('the repository itself passes, every real file in it', () => {
    const out = execFileSync(process.execPath, [GATE], { encoding: 'utf8', cwd: REPO })
    expect(out).toContain('ok    ')
    expect(out).not.toContain('FAIL  ')
  })

  it('the inline ucode the pattern rule cannot see tests for a line break before each pattern', () => {
    // It runs before the agent is installed, so `bm.lib.pattern` is not there
    // to import, and an archive name with a break in it would pass on the
    // feed's build. This reads the text; it does not run it. What is left once
    // the guarded calls are taken out may hold no pattern.
    const rest = BUNDLE_VALIDATE_UCODE.replace(/index\((\w+), '\\n'\) >= 0 \|\| !match\(\1, \/.*?\/\)/g, '')
    expect(rest.match(/.*(?:\b(?:match|regexp)\s*\(|[,=(]\s*\/).*/g)).toBeNull()
  })
})

/**
 * What a ceiling COUNTS (`packages/docs/layers.md#anchor:counting-lines`).
 *
 * The ceiling used to be `wc -l`, and this design requires a `file:line`
 * citation for every claim a header makes - so the ceiling was charging each
 * file for obeying the design. `bm/api/shell.uc` read as exactly full at
 * 300/300 while 215 of those lines were the argument for the other 85, and
 * three waves of M1 split `api/shell`, `api/fs`, `api/uci` and `api/apk` into
 * eighteen files to fit a number that was measuring their own comments. These
 * three cases are the new unit, from both sides: a comment is free, code is
 * not, and a line that is both is code.
 *
 * They assert the NUMBER, not just the verdict. A counter that is wrong by a
 * constant still refuses the right files at the wrong sizes, which is a bug
 * that only a number catches.
 */
describe('a ceiling counts lines that carry code', () => {
  /** `count` lines of pure comment, each one a different sentence so no case
   * can pass by deduplicating them. */
  const commentLines = (count: number): string =>
    Array.from({ length: count }, (_, i) => `// a sentence of prose, number ${i}, carrying no code at all`).join('\n')

  it('400 lines of pure comment cost a file nothing', () => {
    const result = runGate({
      [`${API}/thing.uc`]: `${commentLines(400)}\nexport const a = 1;\nexport const b = 2;\nexport const c = 3;\n`
    })
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
    expect(result.infos).toContain(`packages/${API}/thing.uc: 3/300 code lines (297 headroom), 403 physical`)
  })

  it('400 lines of real code warn against the same ceiling, with the count in the message', () => {
    // The same three statements, the same file, the same ceiling - only the
    // 400 lines above them change from prose to code. Declared as one group in
    // the header, so this is the WARN road rather than the refusal: over the
    // ceiling with a rationale a human wrote is a pass.
    const result = runGate({
      [`${API}/thing.uc`]:
        '// CEILING OVERRUN, ONE GROUP: one cursor and every read that shares its open transaction, which is worse to follow split across four files than kept here\n' +
        `${lines(400)}\nexport const a = 1;\nexport const b = 2;\nexport const c = 3;\n`
    })
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
    expect(result.warnings.join('\n')).toContain(
      `${API}/thing.uc: 403 code lines exceeds the api ceiling of 300 by 103, declared one group in the file's header: "one cursor and every read that shares its open transaction, which is worse to follow split across four files than kept here"`
    )
  })

  it('code with a trailing comment after it is one code line, not zero', () => {
    // Four lines of code that each end in a comment, four lines that are only
    // a comment, and four that are blank. The answer is four: the comment on a
    // code line is free, and the code under it is not cancelled by it.
    const result = runGate({
      [`${MODEL}/plan.uc`]:
        'export const a = 1; // the trailing comment this case is about\n' +
        'export const b = 2; /* a block comment, closed on the same line */\n' +
        '// a whole line of prose, and nothing else on it\n' +
        '\n' +
        'export const c = 3; // another trailing comment\n' +
        '/* a block comment\n' +
        '   that runs across three lines\n' +
        '   and ends here */\n' +
        '\t\n' +
        'export const d = 4; // and the last one\n' +
        '\n' +
        '// the file ends in prose\n'
    })
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
    expect(result.infos).toContain(`packages/${MODEL}/plan.uc: 4/500 code lines (496 headroom), 12 physical`)
  })
})

/**
 * The two rules the counter leans on hardest, and the one place its two
 * models of "a line" can disagree.
 *
 * The block above asserts what a comment costs. These three assert the other
 * side of the same coin - what is NOT a comment - and they assert the NUMBER,
 * because each of them is correct today and would be a silent UNDERCOUNT if it
 * flipped. An undercount makes no sound: the file simply measures smaller than
 * it is and the gate says `ok`.
 */
describe('what the ceiling counts when the lexer is not sure', () => {
  it('every continuation line of a multi-line template is a line that carries code', () => {
    // ucode carries those bytes at runtime - a 400-line template really is 400
    // lines of payload - so a counter that discounted a string body the way it
    // discounts a comment would hide any amount of shipped text.
    const body = Array.from({ length: 400 }, (_, i) => `line ${i}`).join('\n')
    const result = runGate({
      [`${API}/thing.uc`]: `export const t = \`${body}\`;\nexport const b = 2;\n`
    })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain(`${API}/thing.uc: 401 code lines exceeds the api ceiling of 300 by 101`)
  })

  it('a comment the lexer cannot prove is a comment counts as code, all 400 lines of it', () => {
    // D01's shape: a `/` after the non-reserved word `of` is a division to
    // ucode and could be a regex to a reader, so `taint()` puts a doubt on
    // every container that opens inside the regex that `/` would have started
    // - the 400-line block comment below included. Under doubt the lines
    // count. The opposite polarity is the one that matters: a `/*` this lexer
    // got wrong, discounted, would hide 400 lines of real code behind it.
    const prose = Array.from({ length: 400 }, (_, i) => `prose ${i}`).join('\n')
    const result = runGate({
      [`${API}/thing.uc`]: `export const a = of /400;\n/*\n${prose}\n*/\nexport const b = 2;\n`
    })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain(`${API}/thing.uc: 404 code lines exceeds the api ceiling of 300 by 104`)
  })

  it('a line comment stops cancelling lines at the first break the counter knows, not the first LF', () => {
    // The counter ends a line at LF, CR, U+2028 and U+2029; ucode ends a `//`
    // comment at LF or EOF and nothing else (`ucode-src/lexer.c:189`). Masking
    // the whole span left those three characters an unbounded gap between the
    // two models - `// c` then U+2028 then 400 statements measured 0/300 - and
    // U+2028 is refused by no other rule here the way a lone CR is. Nothing
    // executable escaped (ucode calls those bytes comment too), but a counter
    // whose two halves disagree about a line is the shape seven of this gate's
    // eight recorded evasions had. It errs high now, which is this gate's
    // polarity everywhere else.
    const LS = String.fromCharCode(0x2028)
    const statements = Array.from({ length: 400 }, (_, i) => `export const v${i} = ${i};`).join(LS)
    const result = runGate({ [`${API}/thing.uc`]: `// c${LS}${statements}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain(`${API}/thing.uc: 400 code lines exceeds the api ceiling of 300 by 100`)
  })

  it('a file inside its ceiling still says how big it is to read', () => {
    // Comments are free now, which is the whole of the change - and past this
    // line the only thing standing between the tree and a file nobody can hold
    // in one head is a person reading it. "299/300" alone told that person
    // nothing about the 3,199 lines they were about to open.
    const prose = Array.from({ length: 2900 }, (_, i) => `// prose ${i}`).join('\n')
    const result = runGate({ [`${API}/thing.uc`]: `${prose}\n${lines(299)}\n` })
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
    expect(result.infos).toContain(`packages/${API}/thing.uc: 299/300 code lines (1 headroom), 3199 physical`)
  })
})

/**
 * The overrun declaration, from both sides.
 *
 * The design owner's rule has two halves and the gate has to hold both: a
 * sound grouping outranks a number, AND a rationale is not a licence. The
 * failure mode of the first half is a switch a contributor trips by accident;
 * the failure mode of the second is a file that grows without limit because
 * somebody wrote a sentence once. Every case below is one of those two.
 *
 * The marker used to be a bare substring match anywhere on a comment line,
 * which broke it in both directions at once - the first three cases are that,
 * frozen.
 */
describe('a ceiling overrun is declared, not switched on', () => {
  const MARK = 'CEILING OVERRUN, ONE GROUP:'
  /** A rationale that would be accepted: 60+ characters, 8+ words, prose. */
  const REASON = 'one cursor and every read that shares its open transaction, which is worse to follow split across four files'

  it("this gate's own advice, pasted into a header, is not a declaration", () => {
    // One paste from a refusal to a pass, and the placeholder came back as the
    // rationale: `declared one group in the file's header: "<why this is one
    // group>"`. The marker has to be the first thing on its comment line.
    const advice = `// TODO: write that down in one line of the file's header: "${MARK} <why this is one group>" (at least 60 characters in 8 words, above the first line of code)`
    const result = runGate({ [`${API}/thing.uc`]: `${advice}\n${lines(400)}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain('is not the first thing on its comment line')
  })

  it('a header that quotes the rule while the file is under its ceiling declares nothing and is refused nothing', () => {
    // The same missing anchor, pointed the other way: a `.uc` header that
    // merely DOCUMENTS the overrun rule - the house style of this repository,
    // and how `layers.md` itself writes it - was refused outright, and told to
    // delete a declaration its author never wrote.
    //
    // The sentence deliberately carries no `<placeholder>`: the anchor has to
    // be the only thing standing between this line and a declaration, or the
    // case would go on passing with the anchor deleted and prove nothing.
    const prose = `// unless the header carries "${MARK}" followed by a sentence long enough to say what the one group actually is, which this file does not need`
    const result = runGate({ [`${API}/thing.uc`]: `${prose}\n${lines(10)}\n` })
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
  })

  it("a declaration still carrying the template's placeholder is not a declaration", () => {
    // Anchored this time, so only the reason is left to judge - and the length
    // test alone accepted the template verbatim: `<why this is one group>" (at
    // least 60 characters in 8 words, above the first line of code)` is 88
    // characters in 16 words.
    const pasted = `// ${MARK} <why this is one group>" (at least 60 characters in 8 words, above the first line of code)`
    const result = runGate({ [`${API}/thing.uc`]: `${pasted}\n${lines(400)}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain("is this gate's own advice, not a sentence about this file")
  })

  it('a rationale a person wrote passes the file, over the ceiling and all', () => {
    // The road the other cases are the walls of. Without this one they would
    // all still pass with the rule turned off entirely.
    const result = runGate({ [`${API}/thing.uc`]: `// ${MARK} ${REASON}\n${lines(400)}\n` })
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
    expect(result.warnings.join('\n')).toContain(
      `${API}/thing.uc: 400 code lines exceeds the api ceiling of 300 by 100, declared one group in the file's header: "${REASON}"`
    )
  })

  it('past twice its ceiling a file is refused whatever its header declares', () => {
    // The second half of the design owner's sentence, and the half no
    // rationale answers to: "a file must still not become simply too big to
    // hold in one head".
    const result = runGate({ [`${API}/thing.uc`]: `// ${MARK} ${REASON}\n${lines(700)}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain(
      `${API}/thing.uc: 700 code lines is past the hard cap of 600 for the api ceiling of 300 (twice it)`
    )
  })

  it('a declaration on a file inside its ceiling is refused as a switch waiting to be tripped', () => {
    // Dropped into a header template it would sit there unread until the file
    // grew past its ceiling and warned instead of refusing.
    const result = runGate({ [`${API}/thing.uc`]: `// ${MARK} ${REASON}\n${lines(10)}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain(
      `${API}/thing.uc: carries a "${MARK}" declaration but is 10 code lines against a ceiling of 300`
    )
  })

  it('a declaration below the first line of code is a note, not a header', () => {
    const result = runGate({ [`${API}/thing.uc`]: `${lines(400)}\n// ${MARK} ${REASON}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain("below the file's first line of code")
  })

  it('a marker inside a string is not a declaration', () => {
    const result = runGate({ [`${API}/thing.uc`]: `export const s = "${MARK} ${REASON}";\n${lines(400)}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain('the lexer puts it inside the body of a double-quoted string')
  })

  it('a LuCI view is not told to write a declaration this gate cannot read', () => {
    // `overrunDeclaration` runs on the ucode lexer's span table and there is no
    // JavaScript lexer here to build one, so `declared` stays empty on the
    // view-js branch - yet all three views over their ceiling today were being
    // told to write the line, and writing it changed nothing and printed no
    // rejection either, because none was computed.
    const result = runGate({ [`${VIEW_JS}/thing.js`]: `// ${MARK} ${REASON}\n${lines(700)}\n` })
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain('The header declaration is ucode-only')
    expect(result.failures.join('\n')).not.toContain("write that down in one line of the file's header")
  })
})

/**
 * What a `ceiling` row in `table:allowlist` does and does not buy.
 *
 * A row is a debt with a retire-by task; a declaration is the opposite claim,
 * that there is nothing to retire. The two never touch - and every case below
 * is a place where they touched anyway, or where the row bought more than it
 * said.
 */
describe('a ceiling allowlist row is a debt, not an off-switch', () => {
  const MARK = 'CEILING OVERRUN, ONE GROUP:'
  const REASON = 'one cursor and every read that shares its open transaction, which is worse to follow split across four files'
  const row = (rule: string): string => `| packages/${API}/thing.uc | ${rule} | a debt somebody wrote down | T66 |`

  it('a ceiling row does not license the file to grow past the size it pins', () => {
    // `max=` counts REPORTS, and a ceiling makes exactly one per file however
    // large it is - so `max=1` pinned nothing about the size, and 5,000 code
    // lines against a ceiling of 300 exited 0 with `allowed 1/1`. The same
    // shape as the `ui.css` hex row that `max=` itself was introduced to close,
    // one rule along.
    const result = runGate({ [`${API}/thing.uc`]: `${lines(5000)}\n` }, [row('ceiling (max=1, at=400)')])
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain(
      "the allowlist row for 'ceiling' carries this file at 400, and it now measures 5000"
    )
  })

  it('a ceiling row with no at= is refused before the tree is read', () => {
    const result = runGate({ [`${API}/thing.uc`]: `${lines(400)}\n` }, [row('ceiling (max=1)')])
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).toContain('(ceiling) has no at= in its rule cell')
  })

  it('a declared overrun is not told in the same run that it violates nothing', () => {
    // The declared road never calls `report()`, so the row goes unused while
    // the file is genuinely over - and the audit printed "violates nothing
    // today - delete the row" two lines under a warn saying the same file
    // exceeds its ceiling by 100.
    const result = runGate({ [`${API}/thing.uc`]: `// ${MARK} ${REASON}\n${lines(400)}\n` }, [row('ceiling (max=1, at=400)')])
    expect({ exit: result.exit, failures: result.failures }).toEqual({ exit: 0, failures: [] })
    expect(result.warnings.join('\n')).toContain('and declares one group in its header')
  })

  it('a ceiling row on a file this gate could not read is not called stale', () => {
    // The run is already refusing the file as `unparseable`; what the audit
    // knows about its size is nothing at all. "Violates nothing today - delete
    // the row" is advice to erase a real debt on the strength of a file nobody
    // could open.
    const code = Array.from({ length: 400 }, (_, i) => `print("l${i}");`).join('\n')
    const result = runGate({ [`${API}/broken.uc`]: `${code}\n/* never closed\n` }, [
      `| packages/${API}/broken.uc | ceiling (max=1, at=400) | a debt somebody wrote down | T66 |`
    ])
    expect(result.exit).toBe(1)
    expect(result.failures.join('\n')).not.toContain('violates nothing today')
    expect(result.warnings.join('\n')).toContain('could not read the file, so it could not check the ceiling - the row stands')
  })
})
