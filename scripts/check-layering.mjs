/**
 * §1.2 of `packages/docs/architecture.md`, enforced. Every rule this script knows
 * is data it reads out of `packages/docs/layers.md` - the layer ceilings, the
 * path patterns that classify a `.uc` file into a layer, the edges one layer
 * may `import` across, and the allowlist of files that fail a rule today with
 * the task that is expected to clear them. Changing a ceiling or opening an
 * edge is an edit to that file, not to this one.
 *
 * The failure this script exists to catch already shipped once:
 * `scripts/check-packages.mjs:1217-1308` ties an `import` of a C module to a
 * Makefile `DEPENDS` line, but nothing before this script said that a *view* file
 * reading `uci` directly, or a controller calling `system(` itself, compiles
 * clean and runs clean too - "no view reads uci" was a sentence in a design
 * document, not a build that could refuse it. A file that is not classified
 * into any layer yet - which today is nearly every `.uc` file in the tree,
 * because the layer directories this script polices do not exist until M1 -
 * is not checked against any of these rules except the two that hold
 * regardless of layer: the module-basename rule and the `require(` ban. That
 * is what lets a controller mid-port keep an adapter shim in the old,
 * unclassified file open while the new one is built (`W-CTL`,
 * `packages/docs/architecture.md` §11.0) - a rule that fired on the shim too
 * would make the port impossible to land in a green diff. A file under the
 * ucode tree that classifies as neither a known layer nor that legacy shape
 * is refused outright (`table:paths`, "the catch-all" below) - a script that
 * only refuses what it recognises is a script a typo'd directory name walks
 * straight past.
 */
import { existsSync, lstatSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/**
 * `--root <dir>` points the whole gate at another tree that has a `packages/`
 * in it, `packages/docs/layers.md` included. `npm run layering` passes
 * nothing and checks the repo; the flag exists so
 * `tests/unit/openwrt-ucode-gate.test.ts` can run THIS file - not a copy of
 * it, and not a copy of its lexer - against a fixture tree holding one
 * evasion, which is the only way a frozen evasion tests the gate that
 * actually ships. Spelled the same way `scripts/check-size.mjs:196-197`
 * spells it, for the same reason. A run with the flag says so in its last
 * line, so a fixture's `ok` can never be mistaken for the repo's.
 */
const rootFlag = process.argv.indexOf('--root')
const ROOT = rootFlag === -1 ? REPO : resolve(process.argv[rootFlag + 1] ?? '')
const PACKAGES = join(ROOT, 'packages')
const LAYERS_MD = join(PACKAGES, 'docs', 'layers.md')

const rel = (file) => relative(ROOT, file).split(sep).join('/')
const fwd = (path) => path.split(sep).join('/')

// A mistyped --root would otherwise die inside readdirSync (or, for a missing
// layers.md, inside readFileSync) with a stack trace; the whole point of this
// gate is to say what is wrong in a sentence.
try {
  if (!statSync(PACKAGES).isDirectory()) throw new Error()
} catch {
  console.error(`FAIL  there is no packages/ under ${fwd(ROOT)} - nothing to check`)
  process.exit(1)
}
if (!existsSync(LAYERS_MD)) {
  console.error(`FAIL  there is no packages/docs/layers.md under ${fwd(ROOT)} - this gate is the rules in that file, and has none without it`)
  process.exit(1)
}

/**
 * Every line terminator the language has, and a CR that is not the first half
 * of a CRLF - both lifted verbatim from `scripts/check-size.mjs:312-314`,
 * where they close rule 10. That rule exists because the attack it names
 * already shipped once on the app side: 5,000 statements separated by lone
 * CRs are ONE line to anything that splits on `\n`, so a 127 KB file walked
 * straight past a 600-line ceiling. The router-side gate written after it
 * counted with `content.split('\n')` and could be defeated the same way - a
 * 48 KB `bind.uc` of 1,200 statements read as `2/700 loc (698 headroom)`
 * while ucode loaded and ran every one of them. Counting is fixed here, and
 * the CR is refused outright below, because `packages/` is hashed
 * byte-for-byte on the way to a router exactly as `openwrt/` is.
 */
const LINE_TERMINATOR = /\r\n|[\n\r\u2028\u2029]/
const LONE_CR = /\r(?!\n)/
const WHITESPACE = /\s/
/** The same four characters as `LINE_TERMINATOR`, one at a time, for the
 * counter below - which walks bytes rather than splitting, and has to ask the
 * question twice (where does a line end, and where does a comment stop
 * cancelling one). Both askings read this, so they cannot drift apart. */
const isTerminator = (c) => c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029'
const countLines = (source) => {
  const pieces = source.split(LINE_TERMINATOR)
  // A file ending in a terminator has an empty last piece; that is not a line.
  return pieces.length - (pieces[pieces.length - 1] === '' ? 1 : 0)
}

/**
 * The two comment kinds `lexUcode` marks, named once so the counter below and
 * the lexer can never drift apart on what a comment is. Every OTHER kind the
 * lexer marks - a string body, a template's literal text, a regex body - is
 * bytes ucode carries at runtime, so a line holding them carries code.
 */
const KIND_LINE_COMMENT = 'a // line comment'
const KIND_BLOCK_COMMENT = 'a /* */ block comment'

/**
 * A span this lexer is SURE is a comment. A comment span that carries a
 * `doubt` from `taint()` is one the lexer believes is a comment but cannot
 * prove is one, and the counter must never discount a line on a container it
 * cannot vouch for: under doubt the line counts as code. That is the same
 * polarity every rule in this file runs on (a lexer mistake has to be loud,
 * never silent), pointed at a number instead of at a name - a doubtful
 * comment that really holds code makes the file measure BIGGER and hit its
 * ceiling, rather than hiding three hundred lines of code behind a `/*` the
 * lexer got wrong.
 */
const isCertainComment = (span) =>
  !span.doubt && (span.kind === KIND_LINE_COMMENT || span.kind === KIND_BLOCK_COMMENT)

/**
 * The ceiling's unit: lines that carry CODE, comments and blank lines not
 * counted. `packages/docs/layers.md#anchor:counting-lines` is the rule; this
 * is the measurement.
 *
 * Why it is not `wc -l` any more. This design requires a `file:line` citation
 * for every claim a header makes - that is what makes the router code
 * reviewable without a router in front of you - and a ceiling that counted
 * every `\n` charged the file for obeying that requirement. `bm/api/shell.uc`
 * is 300 lines of which 85 are code, and three waves of M1 split `api/shell`,
 * `api/fs`, `api/uci` and `api/apk` into eighteen files to fit a number that
 * was measuring their own citation headers. The ceilings did not move; what
 * they count did.
 *
 * The rules, one line at a time:
 *   - a line whose only content is a comment does not count, and neither does
 *     the opening line of a block comment when nothing but the comment is on
 *     it, nor any line inside that block;
 *   - a blank or whitespace-only line does not count;
 *   - a line carrying any byte the lexer does NOT place inside a comment it is
 *     sure of DOES count - which includes a line that is only the continuation
 *     of a multi-line string or template (ucode carries those bytes at
 *     runtime), the quote characters around a string body, and a line of code
 *     with a trailing comment after it, which counts once and not zero.
 *
 * It asks the gate's own lexer, the one every other rule here runs on. There
 * is deliberately no second scanner: seven of this gate's eight recorded
 * evasions were a second reader of the same bytes disagreeing with the first,
 * and a counter that lexed comments its own way would be the eighth.
 */
function countCodeLines(source, spans) {
  const commented = new Uint8Array(source.length)
  for (const span of spans) {
    if (!isCertainComment(span)) continue
    // Where a `//` comment stops cancelling LINES, which is not where the
    // lexer ends its span. ucode breaks a line comment on `\n` or EOF and
    // nothing else (`ucode-src/lexer.c:189`), and this gate's lexer is held to
    // exactly that - but the loop below also ends a line at CR, U+2028 and
    // U+2029, and masking the whole span leaves those three bytes an unbounded
    // gap between the two models to hide in: `// x` + U+2028 + four hundred
    // statements is ONE comment to ucode and four hundred and one lines to
    // this loop, and every one of them would cost the file nothing. Nothing
    // executable is lost that way - ucode agrees those bytes are comment - but
    // "the counter's line model and its comment model disagree by an unbounded
    // amount" is the shape seven of this gate's eight recorded evasions had,
    // and U+2028 is refused by no other rule here the way a lone CR is.
    //
    // So the mask stops at the first terminator THIS function knows. Those
    // bytes then count as CODE, which is the direction every judgement in this
    // file errs in (`isCertainComment`), and the lexer is not touched: every
    // other rule still reads the span ucode would.
    let to = span.to
    if (span.kind === KIND_LINE_COMMENT) {
      for (let i = span.from; i < span.to; i++) {
        if (isTerminator(source[i])) {
          to = i
          break
        }
      }
    }
    for (let i = span.from; i < to; i++) commented[i] = 1
  }
  let count = 0
  let carries = false
  for (let i = 0; i < source.length; i++) {
    const c = source[i]
    // Every terminator `LINE_TERMINATOR` knows, counted the same way: a lone
    // CR ends a line here exactly as it does for ucode, which is what D26 was
    // about - 1,200 statements joined by U+000D must not read as two lines.
    // `isTerminator` is the one answer the mask above reads too, so the two
    // halves of this function can never be taught different line breaks.
    if (isTerminator(c)) {
      if (c === '\r' && source[i + 1] === '\n') i++
      if (carries) count++
      carries = false
      continue
    }
    if (!carries && !commented[i] && !WHITESPACE.test(c)) carries = true
  }
  // A last line with no terminator of its own is still a line.
  if (carries) count++
  return count
}

const failures = []
const allowed = []
const info = []

/** Everything under packages/, files only. A symlink - directory or file,
 * broken or not - is never followed: `lstatSync` (not `statSync`) tells the
 * two apart without touching the link's target, so a directory junction
 * cannot launder a violating file into a path this script never walks, a
 * broken link cannot crash the run with a raw `EACCES`/`ENOENT` stack, and a
 * symlink loop cannot recurse forever. Every symlink found is reported by its
 * own path - see the "symlink" rule below - rather than silently skipped,
 * because a file the gate cannot see is not a file the gate can vouch for. */
function walk(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = lstatSync(full)
    if (st.isSymbolicLink()) {
      report(
        rel(full),
        'symlink',
        'symlink under packages/ - the gate classifies a file by its path, so a link could put it in a layer it does not live in; delete the link or replace it with the real file'
      )
      continue
    }
    if (st.isDirectory()) out.push(...walk(full))
    else out.push(full)
  }
  return out
}

// ------------------------------------------------------------ layers.md data
//
// Every table is anchored by an HTML comment (`<!-- table:name -->`) so the
// prose around it can explain why without this parser having to read prose:
// it reads the rows between the anchor and the next line that is not part of
// a pipe table, and nothing else in the file.

const layersMdText = readFileSync(LAYERS_MD, 'utf8')

function parseTable(name) {
  const anchor = `<!-- table:${name} -->`
  const at = layersMdText.indexOf(anchor)
  if (at < 0) {
    console.error(`FAIL  packages/docs/layers.md: no ${anchor}`)
    process.exit(1)
  }
  const lines = layersMdText.slice(at + anchor.length).split('\n')
  const rows = []
  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed.startsWith('|')) {
      if (rows.length) break
      continue
    }
    const body = trimmed.replace(/^\|/, '').replace(/\|$/, '')
    rows.push(body.split('|').map((cell) => cell.trim()))
  }
  const [header, separator, ...data] = rows
  if (!header || !separator || !separator.every((cell) => /^:?-+:?$/.test(cell))) {
    console.error(`FAIL  packages/docs/layers.md: ${anchor} is not a well-formed table`)
    process.exit(1)
  }
  return data
}

/** `` `x` `` -> `x`. Pattern and path cells are wrapped in backticks for a
 * human reader; nothing downstream of this needs them. */
const unback = (cell) => cell.replace(/`/g, '').trim()

const REAL_LAYERS = ['lib', 'api', 'model', 'ctl', 'view', 'runtime']
const FEATURE_LAYERS = ['model', 'ctl', 'view', 'runtime']

/** Every layer word this script is prepared to act on. `legacy` is
 * pre-refactor code the edge/ceiling/C-module/shell rules deliberately skip
 * (see the path-classification note below); `view-js` (the one LuCI view
 * left, §1.1's LuCI-JS row) and the router UI's three words - `ui-ts` for
 * its own TypeScript, `ui-copied` for the component set copied once from the
 * desktop app, `ui-gen` for what `gen-contract.mjs` writes into it (T75,
 * design §6b) - are ceiling-only layers with no ucode shape at all. A word in
 * `table:paths` or `table:edges` that is not in this set is data
 * `check-layering.mjs` cannot interpret - refused below rather than silently
 * dropped, because a layer nothing enforces is a layer nothing protects. */
const KNOWN_LAYERS = new Set([...REAL_LAYERS, 'fakes', 'probes', 'stubs', 'legacy', 'view-js', 'ui-ts', 'ui-copied', 'ui-gen'])

/** The exact ceiling cell used for a basename-driven layer (`view` today).
 * Anything in a ceiling column that is not a positive integer, `none`, or
 * this literal string is a typo, not a value - see the validation below. */
const VIEW_CEILING_MARKER = 'see "View ceiling by basename"'

const layersRows = parseTable('layers')
const layersDefined = new Set(layersRows.map(([layer]) => layer))

// ---------------------------------------------------- validate: table:layers
//
// A layer word this script does not know turns every rule for the files that
// carry it off, silently: `ceilingFor` returns null and the ceiling loop
// skips them, and the edge/C-module/shell loop's own `REAL_LAYERS.includes`
// guard skips them too - see the finding this closes: renaming `ctl` to
// `controller` in one table cell raised the "clean" file count while
// checking nothing. So the two tables' vocabularies are asserted equal to
// what this script knows, both directions, before a single file is read.
for (const known of KNOWN_LAYERS) {
  if (!layersDefined.has(known)) {
    console.error(`FAIL  packages/docs/layers.md: table:layers has no row for "${known}" - check-layering.mjs expects one`)
    process.exit(1)
  }
}
for (const layer of layersDefined) {
  if (!KNOWN_LAYERS.has(layer)) {
    console.error(`FAIL  packages/docs/layers.md: table:layers names "${layer}", which check-layering.mjs does not recognise - every rule for a file classified into it would silently be skipped`)
    process.exit(1)
  }
}

/** layer -> numeric ceiling, or null for `view`/`view-js`'s basename table
 * and the layers with no ceiling at all (`probes`, `stubs`, `legacy`). A
 * ceiling cell has to be one of exactly three shapes - see the FAIL below -
 * so a cell that is neither a number nor `none` nor the view marker can no
 * longer read as "no ceiling" by accident. */
const layerCeiling = new Map()
for (const [layer, , ceiling] of layersRows) {
  if (ceiling === 'none') {
    layerCeiling.set(layer, null)
    continue
  }
  if (ceiling === VIEW_CEILING_MARKER) {
    layerCeiling.set(layer, null)
    continue
  }
  const n = Number(ceiling)
  if (!Number.isInteger(n) || n <= 0) {
    console.error(
      `FAIL  packages/docs/layers.md: table:layers ceiling for "${layer}" is "${ceiling}" - must be a positive integer, "none", or ${JSON.stringify(VIEW_CEILING_MARKER)}`
    )
    process.exit(1)
  }
  layerCeiling.set(layer, n)
}

/** Ordered basename patterns for the view layer, first match wins. */
const viewCeilings = parseTable('view-ceilings').map(([pattern, ceiling]) => ({
  pattern: unback(pattern),
  ceiling: Number(ceiling)
}))

/** Ordered path patterns; first match classifies the file. */
const pathRules = parseTable('paths').map(([pattern, layer]) => ({
  pattern: unback(pattern),
  layer
}))
for (const { pattern, layer } of pathRules) {
  if (!KNOWN_LAYERS.has(layer)) {
    console.error(`FAIL  packages/docs/layers.md: table:paths pattern "${pattern}" names unknown layer "${layer}"`)
    process.exit(1)
  }
}

// ---------------------------------------------------- validate: table:edges
//
// `from`/`to` name a known layer and `allowed` is exactly `yes` or `no` -
// today's code treated anything that was not literally `yes` as a silent
// refusal, which happens to be safe for a typo (a typo'd `Yes` only tightens
// the edge table) but is not a property to keep by accident.
const edgesRows = parseTable('edges')
for (const [from, to, yesNo] of edgesRows) {
  if (!KNOWN_LAYERS.has(from) || !KNOWN_LAYERS.has(to)) {
    console.error(`FAIL  packages/docs/layers.md: table:edges row "${from} -> ${to}" names an unknown layer`)
    process.exit(1)
  }
  if (yesNo !== 'yes' && yesNo !== 'no') {
    console.error(`FAIL  packages/docs/layers.md: table:edges row "${from} -> ${to}" has allowed="${yesNo}" - must be "yes" or "no"`)
    process.exit(1)
  }
}

/** `${from}>${to}` -> true. Absent means refused - see layers.md's own note
 * under "Edges" for the pairs this leaves out on purpose. */
const edgesAllowed = new Set(edgesRows.filter(([, , yesNo]) => yesNo === 'yes').map(([from, to]) => `${from}>${to}`))

/** `${path}::${rule}` -> { path, rule, reason, retireBy }. `rule` is read as
 * a prefix - "ceiling (fakes, 450)" and "ceiling" both mean the ceiling rule
 * - so the free-text detail after it stays free text. Keyed on path *and*
 * rule, not path alone: a file can genuinely need two independent exemptions
 * at once - `pppoed.uc`/`wanbindd.uc` both import a C module directly *and*
 * call `system(` directly, two different rules failing on the same file for
 * two different reasons - and a one-row-per-path table could only ever
 * excuse one of them. */
/**
 * The rule words an allowlist row may never name. Both mean the same thing -
 * this gate could not read that file - and neither is a violation an exemption
 * can be written against: there is nothing to excuse, only a rule set that
 * stopped applying. A row for either would switch off the require, C-module,
 * edge, feature, shell, global and runs-unseen rules for that file in one
 * cell, which is what an exemption must never be able to do, so the row is
 * refused here as data and the verdict is refused again in `report()`.
 */
const NEVER_ALLOWLISTED = new Set(['unparseable', 'unaccounted'])

const allowlist = new Map()
for (const [path, rule, why, retireBy] of parseTable('allowlist')) {
  const ruleCell = unback(rule)
  const ruleWord = ruleCell.split(/[\s(]/)[0]
  const p = unback(path)
  if (NEVER_ALLOWLISTED.has(ruleWord)) {
    console.error(
      `FAIL  packages/docs/layers.md: allowlist row "${p}" names rule "${ruleWord}" - that verdict means this gate could not read the file, and no exemption may cover it: one such row turns off every rule that reads the file (require, c-module, edge, feature, shell, global, runs-unseen) at once. Fix the file so it lexes, or change the gate and say why in ${'packages/docs/architecture.md'}`
    )
    process.exit(1)
  }
  const cap = ruleCell.match(/\bmax=(\d+)\b/)
  if (!cap) {
    console.error(
      `FAIL  packages/docs/layers.md: allowlist row "${p}" (${ruleWord}) has no max= in its rule cell - every row states how many violations it excuses, e.g. "${ruleWord} (max=1)"`
    )
    process.exit(1)
  }
  // `max=` counts REPORTS, and a ceiling produces exactly one per file however
  // large the file is - so on a `ceiling` row `max=1` pinned nothing about the
  // size, and an allowlisted file could grow without limit and go on warning
  // `1/1`. Measured: 5,000 code lines against the api ceiling of 300, one
  // `ceiling (max=1)` row, exit 0 - the same shape as the `ui.css` hex row that
  // `max=` itself was introduced to close, one rule along. `at=` is the size
  // half of the same idea: the row freezes the debt at the number it was
  // written for, and the file may not pass it. It is required on a `ceiling`
  // row for the reason `max=` is required on every row - a row with no number
  // in it is an off-switch, and prose in the `why` cell ("2173 lines today")
  // is a number nothing enforces.
  let at = null
  if (ruleWord === 'ceiling') {
    const pin = ruleCell.match(/\bat=(\d+)\b/)
    if (!pin) {
      console.error(
        `FAIL  packages/docs/layers.md: allowlist row "${p}" (ceiling) has no at= in its rule cell - a ceiling row excuses a SIZE, and max= only counts reports (a ceiling makes one per file, whatever it measures), so without at= the row lets the file grow without limit. Write the size it is being excused at, e.g. "ceiling (max=1, at=2173)"`
      )
      process.exit(1)
    }
    at = Number(pin[1])
  }
  allowlist.set(`${p}::${ruleWord}`, { path: p, rule: ruleWord, why, retireBy, max: Number(cap[1]), at })
}

/** The allowlist's own row count, pinned on the page next to the table.
 * layers.md says in prose that this list does not grow after T05 lands;
 * without a number to edit, that sentence enforces nothing and a row can be
 * appended in the same breath as the violation it excuses. */
const ALLOWLIST_ROWS_MARKER = /<!-- allowlist-rows:\s*(\d+)\s*-->/
const rowsDeclared = layersMdText.match(ALLOWLIST_ROWS_MARKER)
if (!rowsDeclared) {
  console.error('FAIL  packages/docs/layers.md: no <!-- allowlist-rows: N --> marker beside table:allowlist - the row count is pinned so adding a row is a deliberate edit to the number as well')
  process.exit(1)
}
if (Number(rowsDeclared[1]) !== allowlist.size) {
  console.error(
    `FAIL  packages/docs/layers.md: <!-- allowlist-rows: ${rowsDeclared[1]} --> but table:allowlist has ${allowlist.size} row(s) - if a row really belongs there, change the number too and say why in the row`
  )
  process.exit(1)
}

/**
 * Reserved retirement identifiers for bounded compatibility exemptions.
 * The range is closed; a new arbitrary identifier cannot exempt a file.
 * A retire-by cell was previously only pattern-matched against
 * `/^T\d+$/`, so `T99` - a task that exists nowhere - excused a planted
 * `import * as uci from 'uci'` in a model file and the run ended "all clean".
 * A gate that can be turned off by inventing a number is a gate with a
 * password anyone can guess. This invariant is self-contained; it does not
 * depend on an external project plan. The allowlist currently has zero rows.
 */
const LAST_TASK = 88
const isTaskId = (cell) => {
  const m = /^T(\d+)$/.exec(cell || '')
  if (!m) return false
  const n = Number(m[1])
  return n >= 1 && n <= LAST_TASK
}

// -------------------------------------------------------- glob -> RegExp
//
// `*` matches one path segment (no `/`); `**/` matches zero or more whole
// segments; a bare trailing `**` matches anything. Patterns are matched
// against the repo-relative path with forward slashes, always anchored.
function globToRegExp(pattern) {
  let re = ''
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]
    if (c === '*' && pattern[i + 1] === '*') {
      if (pattern[i + 2] === '/') {
        re += '(?:.*/)?'
        i += 2
      } else {
        re += '.*'
        i += 1
      }
    } else if (c === '*') {
      re += '[^/]*'
    } else if ('.+^${}()|[]\\'.includes(c)) {
      re += '\\' + c
    } else {
      re += c
    }
  }
  return new RegExp(`^${re}$`)
}

const pathRuleRegExps = pathRules.map((rule) => ({ ...rule, re: globToRegExp(rule.pattern) }))
const viewCeilingRegExps = viewCeilings.map((rule) => ({ ...rule, re: globToRegExp(rule.pattern) }))

/** `bm/wanbind/ctl/bind.uc` (layer `ctl`) -> `wanbind`. Shared layers, `bm/model/`
 * included, carry no feature - matched against the module-tree path, which is
 * why this needs its own regex rather than reusing a path-rule pattern: a
 * feature is a *capture*, not a yes/no classification. */
function featureOf(relPath, layer) {
  if (!FEATURE_LAYERS.includes(layer)) return null
  const m = relPath.match(/\/usr\/share\/ucode\/bm\/([^/]+)\/(?:model|ctl|view|runtime)\//)
  return m ? m[1] : null
}

/** { layer, feature } for a classified file, or null - "not yet in a layer",
 * per layers.md's own note under "Layers". */
function classify(relPath) {
  for (const rule of pathRuleRegExps) {
    if (rule.re.test(relPath)) return { layer: rule.layer, feature: featureOf(relPath, rule.layer) }
  }
  return null
}

/** view only: ceiling by basename prefix, first match wins; an unmatched
 * basename falls back to the tighter (400) ceiling - layers.md's own note
 * under "View ceiling by basename" says why. */
function viewCeilingFor(basename) {
  for (const rule of viewCeilingRegExps) {
    if (rule.re.test(basename)) return rule.ceiling
  }
  return 400
}

function ceilingFor(relPath, layer) {
  if (layer === 'view') {
    const basename = relPath.slice(relPath.lastIndexOf('/') + 1)
    return viewCeilingFor(basename)
  }
  return layerCeiling.get(layer) ?? null
}

// ------------------------------------------------------------- file inventory

const allFiles = walk(PACKAGES)
const allUc = allFiles.filter((file) => file.endsWith('.uc'))

/** §1.1's third view ceiling (LuCI JS - since T75 the one `open.js` view the
 * thin luci-app-bm keeps) has no ucode shape to run the
 * import/edge/C-module/shell machinery over, so only the ceiling rule below
 * applies to it - scoped to the one directory the design names, not every
 * `.js` file under packages/. */
const allLuciJs = allFiles.filter((file) => file.endsWith('.js') && /\/htdocs\//.test(rel(file)))

/** Every stylesheet the LuCI package ships. Scoped to `htdocs/` the same way
 * `allLuciJs` is, and by extension rather than by the one basename `ui.css`:
 * a second stylesheet beside it is loaded by luci.mk just as readily
 * (`luci-src/luci.mk:219-228` installs `htdocs/` wholesale), and a rule that
 * only knows one filename is a rule a `theme.css` walks past. */
const allLuciCss = allFiles.filter((file) => file.endsWith('.css') && /\/htdocs\//.test(rel(file)))

/** The router UI's own sources (`packages/bm-ui/src/`, T75, design §6b): browser
 * TypeScript with no ucode shape, so like LuCI JS only the ceiling rule and the
 * colour rule below read them. Its tests are not in it - `*.test.ts(x)` and
 * `src/test/` are test code, the way `packages/ci/probes/` is, and carry no
 * ceiling; they are also not handed to the ucode-reading loops the way a
 * `probes` file would be. */
const UI_SRC = 'packages/bm-ui/src/'
const isUiTest = (relPath) => /\.test\.tsx?$/.test(relPath) || relPath.startsWith(`${UI_SRC}test/`)
const allUiTs = allFiles.filter((file) => /\.tsx?$/.test(file) && rel(file).startsWith(UI_SRC) && !isUiTest(rel(file)))

/** The router UI's stylesheets, where the colour rule applies - all but
 * `src/styles/tokens.css`, the one file a colour may be written in
 * (`packages/bm-ui/design-tokens.json`, `scripts/check-ui.mjs` check 6). */
const UI_TOKENS = `${UI_SRC}styles/tokens.css`
const allUiCss = allFiles.filter((file) => file.endsWith('.css') && rel(file).startsWith(UI_SRC) && rel(file) !== UI_TOKENS)

const classified = new Map() // relPath -> { layer, feature }
for (const file of [...allUc, ...allLuciJs, ...allUiTs]) {
  const relPath = rel(file)
  const c = classify(relPath)
  if (c) classified.set(relPath, c)
}

/** `.../usr/share/ucode/...` or `.../usr/share/rpcd/ucode/...` - the naming
 * rule's own scope (§1.2 [P2]), regardless of whether the file is classified:
 * this is where ucode resolves a *dotted module name*, so this is where a
 * hyphen or a dot in a basename makes a module unreachable. The catch-all
 * below is deliberately no longer scoped to it - see there. */
const isUnderUcodeTree = (relPath) => /\/usr\/share\/(?:rpcd\/)?ucode\//.test(relPath)

// ---------------------------------------------------- rule: the catch-all
//
// A `.uc` file that `classify()` could not place into any layer - not a real
// layer, not one of `legacy`'s named pre-refactor shapes - is refused by name
// rather than silently treated as exempt. `bm/<feature>/ctrl/x.uc` (one
// letter off `ctl`), a per-feature `bm/<feature>/api/x.uc` (no such layer
// exists), and an rpcd file nested a directory deeper than `table:paths`
// allows are exactly the shapes this exists to catch: each one used to print
// "all clean" because nothing recognised the path at all.
//
// This used to be scoped to `isUnderUcodeTree`, and the gap that left was
// real: `packages/*/files/usr/share/bm/*.uc` that is not a `*d.uc` matched no
// path rule and lived under no ucode tree, so it was reached by no ceiling,
// no edge, no C-module rule and no shell rule - only the require ban. Five
// shipped files already sat there (`bmctl.uc`, `bmwan.uc` at 2,177 lines,
// `bmpppoe.uc` and the two `migrations/*.uc`), and a planted `bm-helper.uc`
// importing `uci` and calling `system(`/`popen(` produced no finding at all.
// The scope is now every `.uc` under `packages/`; those five are named
// `legacy` on the page (`table:paths`), which is a decision a reader can
// argue with instead of a gap in a regex.
for (const file of [...allUc, ...allUiTs]) {
  const relPath = rel(file)
  if (classified.has(relPath)) continue
  report(relPath, 'unclassified', 'no layer in layers.md\'s path table classifies this file - not a real layer, and not one of the named legacy shapes')
}

// ------------------------------------------------------ rule: line endings
//
// Every file under `packages/`, not only the ones a later rule reads. Two
// reasons, and neither is tidiness. The router tree is hashed byte-for-byte
// on the way to a device (`scripts/pin-packages.mjs`, `check-pin.mjs`), so a
// CRLF that crept in through an editor is a different file. And a lone CR is
// how the ceiling rule below was defeated: 1,200 ucode statements joined by
// U+000D are two lines to anything splitting on `\n`, and `bind.uc` read as
// `2/700 loc (698 headroom)` at 48 KB while ucode loaded every statement.
// `countLines` above no longer miscounts them; this refuses them outright,
// the same way `check-size.mjs:703-714` does for `openwrt/`.
for (const file of allFiles) {
  const relPath = rel(file)
  const bytes = readFileSync(file)
  if (bytes.includes(0)) continue // not text; nothing here can read it anyway
  const source = bytes.toString('utf8')
  if (source.includes('\r\n')) {
    report(relPath, 'line-endings', 'contains CRLF; packages/ is hashed byte-for-byte on the way to a router and must stay LF')
  }
  if (LONE_CR.test(source)) {
    report(
      relPath,
      'line-endings',
      'contains a lone CR (a U+000D with no LF after it); packages/ must stay LF - and a file that separates statements with CR alone reads as one line to anything splitting on LF, which is how it can carry any number of statements past its layer ceiling'
    )
  }
}

// ------------------------------------------------------------- source scanning
//
// ONE lexer, walked once, that answers for every byte of a `.uc` file whether
// ucode would EXECUTE it. Everything below - the require ban, the C-module
// rule, the shell ban, the import walk - runs on that answer, and every one of
// them is only ever as good as it.
//
// WHICH WAY ROUND IT RUNS IS THE WHOLE DESIGN, and it is the opposite of what
// it was. The rules used to read a buffer with everything the lexer believed
// was not code blanked out, and look for their banned names in the remainder.
// Under that polarity a lexer mistake DELETES a real call: the run prints "all
// clean" and no one is told anything. Seven rounds of adversarial review found
// seven different ways to make that mistake happen on purpose - a whole-file
// shadow skip, an unpaired apostrophe in a regex, lone CR line endings, a
// template substitution, a JavaScript reserved-word list, a mis-reconstructed
// `no_regexp` flag, and alt-block syntax - and each repair taught the gate one
// more spelling while the next round wrote the eighth.
//
// So the rules now scan the RAW BYTES for every banned name FIRST, and each
// hit must then be justified by the lexer before it may be dropped. Three
// verdicts, `accountFor()` below:
//
//   CODE     ucode would execute these bytes - the rule fires with the message
//            it has always had.
//   INERT    the lexer places the hit inside a string, a comment, a template's
//            literal text or a regex body, can say which and where that
//            container opened and closed, and nothing about that container
//            depends on a judgement the lexer might have got wrong. Dropped.
//   UNKNOWN  the lexer cannot account for it. REFUSED, under its own rule word
//            `unaccounted`, naming the byte offset and what the lexer was in
//            the middle of when it got there.
//
// The direction of the failure is the point. A wrong lexer now produces a loud
// false positive that somebody fixes, instead of a silent miss that nobody
// sees. It is the D20/D21 decision (the app side handed its files to a real
// parser) reached without a ucode parser to hand them to, and it is the only
// change found in seven rounds that would have caught all seven spellings
// without knowing a single one of them in advance.
//
// It replaces two hand-rolled passes (`stripNonCode` blanked comments and
// walked quotes; `blankStringBodies` walked the quotes a second time to blank
// their contents) that were defeated four separate times in one milestone:
//
//   D26  lone-CR line endings made a 48 KB file read as two lines, so every
//        per-line ceiling and every per-line scan saw almost nothing.
//   D28  a `let system = ...` anywhere in a file turned the shell ban off for
//        the WHOLE file, at any depth, in any direction.
//   D29  ONE unpaired apostrophe inside a regex literal (`/[^']+/`) made the
//        quote walk read the source from there to the next quote anywhere
//        below as a string, and the second pass blanked it - a live
//        `system(['/bin/echo', ...])` two functions later included.
//   this a backtick template was one opaque string, so `require(`, `system(`
//        and `popen(` inside a `${ ... }` substitution were blanked before any
//        rule saw them - and ucode really runs that substitution. Proven on
//        the pinned build: a `system(["/bin/echo", "bm-subst-ran"])` inside a
//        template nested inside another template's substitution printed
//        `bm-subst-ran`, while the gate said "all clean".
//
// The pattern in all four is the same: a pass that guesses at structure it
// does not track. The app-side gate closed this class by handing the file to
// the TypeScript compiler and reading its tree (`packages/docs/architecture.md`
// D20/D21). There is no ucode parser to borrow - the only implementation is
// the C binary and it emits no syntax tree - so the router side closes it the
// other way available: by lexing the states ucode's own lexer has, all of
// them, in one pass, with each rule read out of `ucode-src/lexer.c` and
// `ucode-src/compiler.c` rather than assumed from JavaScript.
//
// The states, and where each one comes from:
//
//   code                 the default.
//   line comment         `//` to end of line (`lexer.c:177-206`). Checked
//                        BEFORE the regex/division decision, exactly as
//                        `lexer.c:771-776` checks it, so `x = //y/ 2` is a
//                        comment and not an empty regex - proven.
//   block comment        `/* */`, never nested; unterminated is a lex error.
//   single/double string  `'` or `"`, `\` escapes the next byte. ucode does
//                        NOT end a string at a newline (`parse_string` has no
//                        newline case) - a multi-line `'one\ntwo'` is one
//                        7-character string, proven - so neither does this.
//   template             a backtick. Its literal text is not code.
//   template substitution `${ ... }` inside a template is CODE again
//                        (`lexer.c:366-377` + `UC_LEX_PLACEHOLDER_START`), it
//                        NESTS (`lexer.c:1077-1092` counts braces per
//                        placeholder, and `UC_LEX_PLACEHOLDER_END` resumes the
//                        template), and a template inside a substitution
//                        inside a template is therefore ordinary ucode.
//   regex literal        `/ ... /` with `g`/`i`/`s` flags and no others
//                        (`parse_regexp`, `lexer.c:490-510`); `\` escapes;
//                        `[ ... ]` is a bracket expression inside which a `/`
//                        is literal, a leading `]` is literal, and POSIX
//                        `[: :]`/`[. .]`/`[= =]` classes nest
//                        (`lexer.c:381-437`). Like a string it spans newlines
//                        - proven - so this does not stop at one either.
//
// The hard part, and the one every hand-rolled lexer gets wrong, is telling a
// regex literal from a division. ucode decides it with a single lexer flag,
// `no_regexp` (`ucode-src/include/ucode/lexer.h:150`, read at `lexer.c:778`), which resets after every
// token that is not a comment (`lexer.c:1178-1181`) and which the COMPILER
// SETS again, at ten named sites and nowhere else. Those ten are the whole
// rule, and this lexer encodes the sites - not a heuristic over the previous
// token, which is how the sixth defeat of this gate happened:
//
//   `compiler.c:424`   the prefix rule of an expression, unless that rule is
//                      `compile_paren`, `compile_unary` or `compile_array`.
//                      Covers a number, a string, a template, a regex, an
//                      identifier, `true`/`false`/`null`/`this`, `delete`,
//                      and the `{` of an OBJECT LITERAL. The flag is set
//                      before `parse_advance`, so it governs the token AFTER
//                      the prefix token.
//   `:1542/1554/1577`  inside `compile_paren`, for the label tokens and the
//                      `)` of a possible arrow-function parameter list.
//   `:1659`            the `)` of a parenthesised expression.
//   `:1707`            the `)` of a CALL.
//   `:2000`            `compile_dot` - a `.` property access.
//   `:2030`            the `]` of a subscript.
//   `:2109`            the `]` of an array literal.
//   `:2220`            the `}` of an OBJECT LITERAL.
//
// Everything else in the language leaves the flag false, and false is where a
// `/` opens a regex. Two consequences are worth spelling out, because the
// gate got both wrong and a live `system(` walked past it in each:
//
//   R1  A `)` is NOT "a value was just produced". Only `compile_paren` and
//       `compile_call` set the flag; the other eight `TK_RPAREN` sites -
//       `if` (`:2359`), `elif` (`:2383`), `while` (`:2468`), `for`-in
//       (`:2530`), `for(;;)` (`:2685`), `switch` (`:2793`), `catch` (`:3002`)
//       and a function's parameter list (`:1939`) - are consumed with
//       `parse_consume` and set NOTHING. So `if (a) /x/` really lexes the `/`
//       as a REGEX. The gate read it as division, walked into the regex body,
//       found a `/*` there, opened a block comment and blanked every byte to
//       the next `*/` - a `system(["/bin/echo", ...])` two lines down
//       included. Proven on the pinned build for `if`, `while`, `for(;;)` and
//       `for`-in. This is why each `(` is pushed on a stack with the kind its
//       `)` will have; a flag keyed on "the last `(` followed `if`" is not
//       enough, because `if (fx(0)) /x/` closes a CALL paren first.
//   R2  A `{` after `case X:` or `default:` opens a BLOCK. The gate had no
//       case for a statement colon, read the brace as an object literal, and
//       so its `}` set the flag when ucode sets nothing - the same swallow,
//       reached the other way. Proven for both `case` and `default`.
//
// Where the flag cannot be decided without parsing - and there are such
// places, because this is a lexer and not a parser - the rule is to REFUSE
// the file, not to pick. Both wrong answers are SILENT: read a regex as
// division and a `/*` in its body blanks arbitrary source (R1 above); read a
// division as a regex and everything to the next `/` is blanked instead.
// Neither prints anything. A gate that stops on a file it cannot read is a
// gate somebody fixes; a gate that guesses is a gate nobody knows to fix. The
// three refusals that exist for this reason are marked "CANNOT DECIDE" below.
//
// Two things this lexer does NOT do, on purpose. It does not rewrite a single
// byte of the file - it only ever describes it, so no rule can be handed a
// buffer a name has already been deleted from. And it does not half-answer:
// reaching end of file with a comment, a string, a template, a substitution or
// a regex still open - or with a `(`, `[` or `{` still open - means the file
// could not be lexed, and it is REFUSED by name (`unparseable`) rather than
// described in part. A scanner that cannot lex a file must fail loud -
// reporting a file it knows it misread as "clean" is the one outcome worse
// than an error. `unparseable` and `unaccounted` are for that reason the two
// verdicts no allowlist row may cover; see `report()`.

/**
 * Every word ucode reserves - `reserved_words[]`, `ucode-src/lexer.c`, all 28,
 * copied in that order. Anything NOT in this set is an identifier, and an
 * identifier has just produced a value, so a `/` after it is division.
 *
 * This list is read out of the C source rather than remembered from
 * JavaScript, and the difference is a hole this gate really had. The list it
 * inherited was a JavaScript one - it carried `typeof`, `of`, `do`, `void`,
 * `new`, `instanceof`, `yield` and `await`, and ucode reserves NONE of those.
 * Each is a legal ucode variable name, so each turned an ordinary division
 * into a regex opening that swallowed source to the next `/`. Proven on the
 * pinned build: a file whose `go()` declares `let of = 4`, divides by it
 * twice and calls `system(["/bin/echo", a])` between the two divisions really
 * printed its argument, while the gate read the call as regex body and said
 * nothing at all. The same file with only ONE division was refused as
 * unparseable instead - loud, but still the wrong verdict.
 */
const RESERVED_WORDS = new Set([
  'endfunction', 'continue', 'endwhile', 'function', 'default', 'delete',
  'return', 'endfor', 'switch', 'import', 'export', 'endif', 'while', 'break',
  'catch', 'const', 'false', 'true', 'elif', 'else', 'this', 'null', 'case',
  'try', 'for', 'let', 'if', 'in'
])

/** The reserved words whose prefix rule sets `no_regexp` (`compiler.c:424`),
 * so a `/` after one of them is DIVISION, exactly as after any identifier.
 * `true`/`false`/`null`/`this` compile through `compile_constant`, and
 * `delete` through `compile_delete` - none of the three excluded rules - so
 * all five are in. Proven for `delete` on the pinned build: `delete /a/` is
 * "Expecting expression" at the `/` (a division token), not "Unterminated
 * string" (a regex). Every other reserved word leaves ucode still expecting a
 * value, which is where a `/` opens a regex (`return /x/`, `case /x/:`,
 * `x in /y/`). */
const RESERVED_NO_REGEXP = new Set(['true', 'false', 'null', 'this', 'delete'])

/** True when ucode would still be expecting a value after `word`, so a `/`
 * next opens a regex. */
const wordExpectsValue = (word) => RESERVED_WORDS.has(word) && !RESERVED_NO_REGEXP.has(word)

/** Words after which a `{` opens a BLOCK, not an object literal. Every other
 * "a value is expected here" position (`=`, `(`, `[`, `,`, a ternary or
 * object-key `:`, `return`, an operator) opens an object. These are the
 * reserved words where ucode expects a STATEMENT and no `(` intervenes -
 * `catch` is here as well as in `HEADER_KEYWORDS` because its parameter is
 * optional (`try { } catch { }` is legal, proven on the pinned build), while
 * `while`/`if`/`for`/`switch` always reach their block through a `)`, which is
 * handled beside them below, as are `;`, `}`, `=>`, a `case`/`default` colon
 * and start-of-file. */
const BLOCK_KEYWORDS = new Set(['else', 'elif', 'try', 'catch'])

/** The reserved words whose `(` opens a STATEMENT HEADER - one of the eight
 * `TK_RPAREN` sites `compiler.c` consumes without setting `no_regexp` (R1 in
 * the note above). A function's parameter list is the ninth shape and is
 * tracked separately, because the `(` may be one identifier away from the
 * `function` keyword. Everything else is `compile_call` or `compile_paren`,
 * both of which DO set the flag. */
const HEADER_KEYWORDS = new Set(['if', 'elif', 'while', 'for', 'switch', 'catch'])

/** ucode's identifier charset, and only ucode's: `isalpha(ch) || ch == '_'` to
 * start, `isalnum(ch) || ch == '_'` to continue (`parse_label`,
 * `ucode-src/lexer.c:535-563`, reached from `:903`). No `$` - a `$` outside a
 * template is `Unexpected character` to ucode, not the identifier character
 * JavaScript makes it, and this lexer has now been wrong four times by
 * assuming JavaScript. */
const IDENT_START = /[A-Za-z_]/
const IDENT_PART = /[A-Za-z0-9_]/

/**
 * ucode's own regex-literal scan (`parse_string(lex, '/')`, `lexer.c:349-462`),
 * from the opening `/` at `at`. Returns the index of the closing `/`, or -1
 * when the file ends first. `\` escapes the next byte; `[ ... ]` is a bracket
 * expression, inside which `/` is literal, a leading `^` and then a leading
 * `]` are literal, and a POSIX `[: :]` / `[. .]` / `[= =]` class nests; a
 * newline ends nothing.
 */
function scanRegexp(source, at) {
  const n = source.length
  let i = at + 1
  while (i < n) {
    const c = source[i]
    if (c === '\\') { i += 2; continue }
    if (c === '/') return i
    if (c !== '[') { i++; continue }
    i++
    if (source[i] === '^') i++
    if (source[i] === ']') i++ // a leading `]` is literal, not the close
    while (i < n && source[i] !== ']') {
      if (source[i] === '\\') { i += 2; continue }
      const posix = source[i] === '[' && ':.='.includes(source[i + 1])
      if (!posix) { i++; continue }
      const kind = source[i + 1]
      i += 2
      while (i < n && !(source[i] === kind && source[i + 1] === ']')) {
        if (source[i] === '\\') { i += 2; continue }
        i++
      }
      if (i >= n) return -1
      i += 2
    }
    if (i >= n) return -1
    i++ // past the closing `]`
  }
  return -1
}

/**
 * The lexer. `{ spans, divisions }` on success, `{ error }` when the file
 * cannot be lexed.
 *
 * THE POLARITY. This lexer used to hand back the source with everything it
 * believed was not code blanked to spaces, and every rule below then looked
 * for a banned name in what was left. That is the wrong way round, and seven
 * rounds of adversarial review proved it seven times: a lexer mistake DELETES
 * a real call, and a deleted call is a SILENT miss - the run says "all clean"
 * and nobody learns anything. Each round hardened the previous spelling; the
 * next round wrote a new one.
 *
 * So nothing is blanked any more. This function only ever REPORTS: here are
 * the byte ranges I believe are inert, here is the container each one belongs
 * to and where it opened, and here is every `/` I resolved as a division
 * together with the regex literal that same `/` would have opened had I
 * resolved it the other way. Every rule below scans the RAW BYTES for its
 * banned names first and then asks `accountFor()` to justify each hit. A hit
 * the lexer cannot justify is a FAILURE (`unaccounted`), not a pass. A lexer
 * that is wrong now produces a loud false positive somebody fixes instead of
 * a silent miss nobody sees - the same accounting rule as the app's parser,
 * applied here without a ucode
 * parser to move to.
 *
 * `spans` is every inert byte range, non-overlapping and in source order:
 * a `//` or `/* *\/` comment (the whole comment), a `'`/`"` string BODY, the
 * literal TEXT of a template, and a regex literal's BODY. The contents of a
 * `${ ... }` substitution are not in it, because they are code - ucode really
 * runs them. Each span records `openAt`, the byte its container opened at,
 * which is what `taint()` below needs.
 *
 * `divisions` is one entry per `/` read as a division whose alternative regex
 * would have closed: `{ at, alt }`, the `/` and the closing `/` that regex
 * would have had. That is the whole doubt this lexer carries, and `taint()`
 * turns it into the `unaccounted` verdict.
 */
function lexUcode(source) {
  const n = source.length
  /** Every inert byte range, in the order the lexer met them. */
  const spans = []
  /** Every `/` read as a division, with the regex it would otherwise open. */
  const divisions = []
  const mark = (kind, openAt, from, to) => {
    if (to > from) spans.push({ kind, openAt, from, to: Math.min(to, n), regex: false })
  }

  const fail = (at, what) => ({
    error: `${lineOf(source, at)}: ${what} - the file cannot be lexed, so nothing below can account for a single byte of it`
  })

  /** One entry per open `{`: `block`, `object`, `switch` (a block that may
   * carry `case`/`default` labels) or `subst`, so its `}` knows what follows
   * and so a `case` label is only recognised where one can legally appear. */
  const braces = []
  /**
   * One entry per open `(`, holding the kind its `)` will have - the whole of
   * R1. `value` is `compile_call` (`ucode-src/compiler.c:1707`) or `compile_paren` (`:1659`) and
   * SETS `no_regexp`; `header` is one of the eight sites that set nothing;
   * `switch` is the `switch (...)` header, which additionally tells the next
   * `{` that it opens a switch block. A stack rather than a flag because
   * `if (fx(0)) /x/` closes a call paren before the header paren, and the
   * `/` belongs to the header.
   */
  const parens = []
  /** Depth of open `[`, so an unmatched `]` is refused rather than guessed. */
  let brackets = 0
  /** Open templates and substitutions, innermost last. At end of file the
   * innermost one is what the message names: an unclosed `${` leaves its
   * template unclosed too, and pointing at the outer backtick would send a
   * reader past the `${` that is the nearer cause. */
  const open = []
  /** ucode's `lex->no_regexp`: true when a `/` here is division. */
  let noRegexp = false
  /** The previous significant token, for the object-or-block and header-paren
   * decisions. A word is stored as itself; every other token kind as an
   * angle-bracketed marker, which no identifier can collide with. An
   * identifier that follows a `.` is stored as `<prop>` and never as itself,
   * because `no_keyword` (`compiler.c:449`) lets a reserved word be a
   * property name - `o.if(x)` is a call, not a statement header. */
  let prev = null
  /** Set by `function`, carried across the function's optional name, cleared
   * by anything else: the `(` it is still true at is a parameter list. */
  let pendingFnParams = false
  /** Set by the `)` of a `switch (...)` header, cleared by anything else: the
   * `{` it is still true at is the switch's block. */
  let expectSwitchBlock = false
  /** Set by a `case`/`default` directly inside a switch block, with the
   * bracket depths it was seen at, so the `:` that ends the label is told
   * apart from an object-key or ternary `:` nested inside it. */
  let pendingCase = null
  let mode = 'code'
  /** Where the current run of template text began; see the template branch. */
  let textFrom = 0
  let i = 0

  const opensBlock = () =>
    prev === null || prev === ')' || prev === ';' || prev === '}' ||
    prev === '{' || prev === '<case-colon>' || prev === '=>' ||
    BLOCK_KEYWORDS.has(prev)

  while (i < n) {
    if (mode === 'template') {
      const c = source[i]
      // A template's literal text is ONE span, not one per byte: a hit that
      // straddled two adjacent spans would read as "two containers" and be
      // refused, and a word in template text is exactly that shape.
      const endText = () => mark('the literal text of a template', open[open.length - 1].at, textFrom, i)
      if (c === '\\') { i += 2; continue }
      if (c === '`') {
        endText()
        open.pop()
        mode = 'code'
        noRegexp = true // a template literal has just produced a value
        prev = '<string>'
        i++
        continue
      }
      if (c === '$' && source[i + 1] === '{') {
        // `lexer.c:366-377`: only `${` opens a placeholder; a lone `$` is text.
        endText()
        braces.push('subst')
        open.push({ what: 'a ${ } template substitution', at: i })
        mode = 'code'
        noRegexp = false // the substitution starts where a value is expected
        prev = '<operator>' // ... so a `{` right after it is an object literal
        i += 2
        continue
      }
      i++
      continue
    }

    const c = source[i]

    // Comments first, before the regex/division decision, exactly as
    // `lexer.c:771-776` orders it - and they leave `no_regexp` and `prev`
    // alone, because `lexer.c:1178` resets those on every token that is not
    // a comment.
    if (c === '/' && source[i + 1] === '/') {
      let j = i
      while (j < n && source[j] !== '\n') j++
      mark('a // line comment', i, i, j)
      i = j
      continue
    }
    if (c === '/' && source[i + 1] === '*') {
      // From the opener's own `*`, not past it. `case '/'` LOOKS AHEAD at the
      // second character without consuming it (`ucode-src/lexer.c:772`), so the
      // first `next_char` inside `parse_comment` reads that `*` and the
      // `check_char` beside it closes the comment on the very next byte:
      // ucode reads `/*/` as a closed, empty comment. Scanning from `i + 2`
      // skipped that `*`, read the same three bytes as an unterminated comment,
      // and blanked everything after them - the eighth way this gate was walked
      // past, and the last one M0 found.
      let j = i + 1
      while (j < n && !(source[j] === '*' && source[j + 1] === '/')) j++
      if (j >= n) return fail(i, 'a /* block comment is never closed')
      mark('a /* */ block comment', i, i, j + 2)
      i = j + 2
      continue
    }
    // Everything from here down is a real token, and both of these describe
    // only the token immediately in front of one - so they are read into
    // locals and cleared here, below the comment branches, which means
    // `function /* c */ f(a)` and `switch (a) /* c */ {` still read right.
    const wasFnParams = pendingFnParams
    const wasSwitchBlock = expectSwitchBlock
    if (!/\s/.test(c)) {
      pendingFnParams = false
      expectSwitchBlock = false
    }

    if (c === '/') {
      if (noRegexp) {
        // The doubt, recorded rather than resolved. If this `/` really is a
        // division then everything after it is code and no rule loses a byte.
        // If it is a REGEX - and six of the seven ways this gate has been
        // walked past were exactly that disagreement - then the bytes up to
        // the closing `/` are a regex body, and any string or comment that
        // this lexer opens inside them does not exist at all. `taint()` below
        // turns that into a refusal for every banned name such a container
        // would otherwise have swallowed. An alternative that never closes is
        // no alternative: ucode's own lexer would reject the file, so the
        // division reading is the only one there is and nothing is recorded.
        const alt = scanRegexp(source, i)
        if (alt >= 0) divisions.push({ at: i, alt })
        i += source[i + 1] === '=' ? 2 : 1 // `/` or `/=`
        noRegexp = false
        prev = '<operator>'
        continue
      }
      const closed = scanRegexp(source, i)
      if (closed < 0) return fail(i, 'a regex literal is never closed')
      // CANNOT DECIDE (1 of 3). A `/*` or `*/` inside a regex BODY is the one
      // shape that turns a disagreement about this single `/` into a silent
      // miss instead of a loud one: read the `/` as division instead of a
      // regex and the `/*` two bytes later opens a block comment that blanks
      // every byte to the next `*/`, which is exactly how seven weaponised
      // files hid a live `system(` from this gate. Nothing needs to be written
      // this way - `/\/\*/` escapes to the same regex and is not matched here,
      // because the `\` sits between the two characters - so the file is
      // refused rather than lexed on a judgement that has been wrong six
      // times. Zero files in the tree write it.
      const body = source.slice(i + 1, closed)
      if (body.includes('/*') || body.includes('*/')) {
        return fail(
          i,
          'a regex literal whose body contains /* or */ - one wrong regex-or-division call here blanks source to the next */ and says nothing, so this gate refuses the spelling; escape it (/\\/\\*/) and the same regex is accepted'
        )
      }
      // Always recorded, even for an empty body: `regex: true` is what marks
      // the whole span doubtful, and a zero-length span still has to exist for
      // the taint pass to see the `/` it came from.
      spans.push({ kind: 'the body of a regex literal', openAt: i, from: i + 1, to: closed, regex: true })
      i = closed + 1
      while (i < n && (source[i] === 'g' || source[i] === 'i' || source[i] === 's')) i++
      noRegexp = true
      prev = '<regexp>'
      continue
    }

    if (c === "'" || c === '"') {
      let j = i + 1
      while (j < n && source[j] !== c) {
        if (source[j] === '\\') { j += 2; continue }
        j++
      }
      if (j >= n) {
        return fail(i, `a ${c === '"' ? 'double' : 'single'}-quoted string is never closed`)
      }
      mark(`the body of a ${c === '"' ? 'double' : 'single'}-quoted string`, i, i + 1, j)
      i = j + 1
      noRegexp = true
      prev = '<string>'
      continue
    }

    if (c === '`') {
      open.push({ what: 'a template literal', at: i })
      mode = 'template'
      textFrom = i + 1
      i++
      continue
    }

    if (c === '{') {
      const block = opensBlock()
      braces.push(block ? (wasSwitchBlock ? 'switch' : 'block') : 'object')
      // `compiler.c:424`: `compile_object` is a prefix rule that is not paren,
      // unary or array, so the token AFTER an object literal's `{` is lexed
      // with no_regexp set - proven on the pinned build, where `{ /a/: 1 }` is
      // "Expecting label" at the `/` (a division token) and not "Unterminated
      // string" (a regex). A block's `{` is a statement and sets nothing.
      noRegexp = !block
      prev = '{'
      i++
      continue
    }
    if (c === '}') {
      const kind = braces.pop()
      if (kind === 'subst') {
        open.pop()
        mode = 'template'
        textFrom = i + 1
        i++
        continue
      }
      if (kind === undefined) return fail(i, 'a } that closes no {')
      // `compiler.c:2220` sets no_regexp after an object literal's `}` and
      // nothing sets it after a block's - proven on the pinned build. A
      // `switch` brace is a block.
      noRegexp = kind === 'object'
      prev = '}'
      i++
      continue
    }

    if (c === '(') {
      // R1. The kind is decided HERE, at the `(`, and remembered, because by
      // the time the `)` arrives the keyword that decided it is long gone -
      // and because `if (fx(0))` closes a call paren before the header paren,
      // so a flag would answer for the wrong one.
      const header = HEADER_KEYWORDS.has(prev) || wasFnParams
      parens.push(prev === 'switch' ? 'switch' : header ? 'header' : 'value')
      noRegexp = false
      prev = '('
      i++
      continue
    }
    if (c === ')') {
      const kind = parens.pop()
      if (kind === undefined) return fail(i, 'a ) that closes no (')
      // `compile_paren` (`ucode-src/compiler.c:1659`) and `compile_call` (`:1707`) set no_regexp;
      // the eight statement-header sites consume TK_RPAREN and set nothing,
      // so after one of those a `/` opens a REGEX.
      noRegexp = kind === 'value'
      if (kind === 'switch') expectSwitchBlock = true
      prev = ')'
      i++
      continue
    }
    if (c === '[') { brackets++; noRegexp = false; prev = '['; i++; continue }
    if (c === ']') {
      if (brackets === 0) return fail(i, 'a ] that closes no [')
      brackets--
      // `ucode-src/compiler.c:2030` (subscript) and `:2109` (array literal) both set no_regexp.
      noRegexp = true
      prev = ']'
      i++
      continue
    }
    if (c === ';') { noRegexp = false; prev = ';'; pendingCase = null; i++; continue }

    // A `.` or `?.` marks the next identifier as a PROPERTY name, which is
    // what `no_keyword` (`compiler.c:449`) lets be a reserved word, and after
    // which `compile_dot` (`:2000`) sets no_regexp. `o.in / 2` really is 4 on
    // the pinned build; reading `in` as the keyword made this gate refuse that
    // file outright as "a regex literal is never closed".
    if (c === '?' && source[i + 1] === '.') { noRegexp = false; prev = '.'; i += 2; continue }
    if (c === '.' && !(source[i + 1] >= '0' && source[i + 1] <= '9')) {
      noRegexp = false
      prev = '.'
      i++
      continue
    }

    if (IDENT_START.test(c)) {
      let j = i + 1
      while (j < n && IDENT_PART.test(source[j])) j++
      const word = source.slice(i, j)
      if (prev === '.') {
        noRegexp = true
        prev = '<prop>'
      } else {
        noRegexp = !wordExpectsValue(word)
        prev = word
        // `function` may be one identifier away from its parameter list.
        if (word === 'function') pendingFnParams = true
        else if (wasFnParams) pendingFnParams = true // the function's name
        // R2. A `case`/`default` label only exists directly inside a switch
        // block; anywhere else - `export default`, a `{ default: 1 }` key -
        // the same word is not a label and its `:` is not a statement colon.
        else if (
          (word === 'case' || word === 'default') &&
          braces[braces.length - 1] === 'switch'
        ) {
          pendingCase = { braces: braces.length, parens: parens.length, brackets, qmark: false, at: i }
        }
      }
      i = j
      continue
    }
    if (c >= '0' && c <= '9') {
      let j = i + 1
      while (j < n && /[0-9A-Za-z_.]/.test(source[j])) j++ // 0x1f, 1e9, 1.5
      noRegexp = true
      prev = '<number>'
      i = j
      continue
    }

    if (c === '=' && source[i + 1] === '>') { noRegexp = false; prev = '=>'; i += 2; continue }

    // R2's colon. A `case`/`default` label ends at a `:` at the depth the
    // label started at - an object-key or ternary colon nested inside the
    // label expression sits deeper and is skipped, so `case { n: 1 }.n:` and
    // `case (a ? 1 : 2):` both read right (both legal, both proven).
    // Only a `?` at the label's OWN depth makes the colon ambiguous:
    // `case (b ? 2 : 3):` puts both the `?` and its `:` inside a paren, where
    // the depth check below already skips them, and that shape is legal ucode
    // someone may well write.
    if (
      c === '?' &&
      pendingCase &&
      braces.length === pendingCase.braces &&
      parens.length === pendingCase.parens &&
      brackets === pendingCase.brackets
    ) {
      pendingCase.qmark = true
    }
    if (
      c === ':' &&
      pendingCase &&
      braces.length === pendingCase.braces &&
      parens.length === pendingCase.parens &&
      brackets === pendingCase.brackets
    ) {
      // CANNOT DECIDE (2 of 3). An UNPARENTHESISED ternary in a case label
      // puts two colons at the same depth and nothing short of parsing says
      // which one ends the label - and picking wrong mis-reads the next `{` as
      // an object literal, whose `}` then sets no_regexp when ucode sets
      // nothing, which is R2 all over again and silent. `case a ? 1 : 2:` is
      // legal ucode (proven), so it is refused by name and the fix is one pair
      // of parentheses.
      if (pendingCase.qmark) {
        return fail(
          pendingCase.at,
          'a case label containing an unparenthesised ?: ternary - two colons at one depth, and this gate cannot tell which ends the label without parsing; wrap the ternary in parentheses (`case (a ? 1 : 2):`)'
        )
      }
      pendingCase = null
      noRegexp = false
      prev = '<case-colon>'
      i++
      continue
    }

    // Whitespace changes nothing; every other operator leaves ucode expecting
    // a value, which is where a `/` opens a regex.
    if (!/\s/.test(c)) {
      noRegexp = false
      prev = '<operator>'
    }
    i++
  }

  if (open.length) {
    const innermost = open[open.length - 1]
    return fail(innermost.at, `${innermost.what} is never closed`)
  }
  // CANNOT DECIDE (3 of 3). A file that ends with a `(`, `[` or `{` still open
  // is one this lexer has been walking with the wrong idea of what a `)` or a
  // `}` closes - which is what decides regex-or-division and therefore which
  // bytes got blanked. ucode would not compile it either, but "ucode rejects
  // it" is not this gate's job to assume: the buffer is wrong, so it is
  // refused rather than handed to the rules.
  if (parens.length) return fail(n - 1, `${parens.length} ( still open at end of file`)
  if (brackets) return fail(n - 1, `${brackets} [ still open at end of file`)
  if (braces.length) return fail(n - 1, `${braces.length} { still open at end of file`)
  return { spans: taint(spans, divisions), divisions }
}

/**
 * The doubt, written onto the spans that carry it. A span with a `doubt` is
 * one this lexer believes is inert but cannot PROVE is, and `accountFor()`
 * refuses every banned name inside such a span rather than drop it.
 *
 * Two sources, and between them they are every way a wrong regex-or-division
 * call can hide a live call - which is six of the seven evasions this gate
 * has been shown, none of which this rule had to know about in advance:
 *
 *   the regex body itself   Read that `/` as a division instead and these
 *                           bytes are ordinary code. That is how the
 *                           reserved-word list was defeated: `of` is a legal
 *                           ucode variable, reading it as a keyword turned
 *                           `a / of` into a regex opening, and the
 *                           `system([...])` before the next `/` vanished into
 *                           the "body".
 *   a container opening
 *   inside a division's
 *   alternative regex       Read that `/` as a regex instead and the `/*` or
 *                           the `'` this lexer took for the start of a comment
 *                           or a string is just a byte in the regex body, and
 *                           the comment or string it opened never existed.
 *                           That is R1, R2 and the alt-block miss: one `}`
 *                           read as an object literal's rather than a block's
 *                           sets `no_regexp`, the next `/` reads as division,
 *                           the `/*` two bytes later opens a comment, and
 *                           every byte to the next `*\/` - a live
 *                           `system(["/bin/echo", ...])` among them - is
 *                           blanked without a word.
 *
 * The bound is honest and worth stating: this covers ONE wrong call at a time.
 * Two disagreements that only hide a name in combination are not modelled, and
 * a file that needs that argument made about it is a file to read by hand.
 */
function taint(spans, divisions) {
  for (const span of spans) {
    if (span.regex) {
      span.doubt = `the / at byte ${span.openAt} was read as opening a regex literal; read it as a division instead - which is the call this lexer has been wrong about before - and these bytes are code`
      continue
    }
    // `(at, alt]` and not `(at, alt)`: the closing `/` of the alternative
    // regex is a byte a container can open ON. `a / b // c/ d` is the shape -
    // the `//` this lexer calls a comment sits exactly where the alternative
    // regex would have ended, and under that reading there is no comment at
    // all.
    const d = divisions.find((x) => span.openAt > x.at && span.openAt <= x.alt)
    if (d) {
      span.doubt = `it opens at byte ${span.openAt}, inside the regex literal the / at byte ${d.at} would have opened had that / been read as a regex rather than a division; under that reading this container does not exist`
    }
  }
  return spans
}

/** One read, one lex, per file - every rule below scans the same raw bytes and
 * asks the same span table to account for what it finds. Returns null after
 * reporting when the file cannot be lexed at all: with no span table there is
 * nothing to account for a hit WITH, and `unparseable` is one of the two
 * verdicts no allowlist row may cover, so by the time this returns null the
 * run has already failed. */
const sourceCache = new Map()
function readSource(file) {
  const relPath = rel(file)
  if (sourceCache.has(relPath)) return sourceCache.get(relPath)
  const source = readFileSync(file, 'utf8')
  const lex = lexUcode(source)
  let value = null
  if (lex.error) {
    report(relPath, 'unparseable', lex.error)
  } else {
    value = { source, spans: lex.spans }
  }
  sourceCache.set(relPath, value)
  return value
}

/** The span covering byte `at`, or undefined when that byte is CODE. Spans are
 * non-overlapping and in source order, so this is a binary search. */
function spanAt(spans, at) {
  let lo = 0
  let hi = spans.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (at < spans[mid].from) hi = mid - 1
    else if (at >= spans[mid].to) lo = mid + 1
    else return spans[mid]
  }
  return undefined
}

/**
 * The three verdicts, for the bytes `[from, to)` of `read.source`. This is the
 * whole polarity flip in one function: a rule has already found its banned name
 * in the raw file, and the only question left is whether the lexer can PROVE
 * the name is inert. It has to name the container and be sure of it; anything
 * less is `unknown`, which is refused.
 *
 * `code` if any byte of the hit is outside every inert span - the rule fires.
 * `unknown` if the hit straddles two containers (a name cannot do that, so one
 * of the two is not really there), or if the single container it sits in
 * carries a `doubt` from `taint()`. `inert` only when one untainted container
 * holds the whole of it.
 */
function accountFor(read, from, to) {
  const first = spanAt(read.spans, from)
  const last = spanAt(read.spans, to - 1)
  if (!first || !last) return { verdict: 'code' }
  if (first !== last) {
    return {
      verdict: 'unknown',
      why: `the lexer puts its first byte inside ${first.kind} (opened at byte ${first.openAt}) and its last inside ${last.kind} (opened at byte ${last.openAt}); a name cannot straddle two containers, so at least one of them is not where the lexer thinks`
    }
  }
  if (first.doubt) {
    return { verdict: 'unknown', why: `the lexer puts it inside ${first.kind}, but ${first.doubt}` }
  }
  return { verdict: 'inert' }
}

/** The `unaccounted` sentence: what was found, where in the file by BYTE (a
 * line number is a summary, and the reader needs to be able to seek), and what
 * the lexer was in the middle of when it got there. */
function unaccountedFor(read, rule, what, from, account) {
  return `${lineOf(read.source, from)}: ${what} at byte ${from} cannot be accounted for - ${account.why}. This file could not be read, so the '${rule}' rule cannot be applied to it; the name is refused rather than dropped, because dropping it is the one mistake that makes no sound`
}

/**
 * Scan the RAW bytes of one file for `pattern`, and put every hit through the
 * three verdicts. `describe` builds the message a CODE hit is reported with -
 * the same message that rule has always printed. `skip` gets the last word on
 * a CODE hit, for the one carve-out that is about surrounding syntax rather
 * than about the name (`function popen(`).
 *
 * `pattern` must be global; `matchAll` clones it, so a shared regex constant
 * carries no `lastIndex` between files.
 */
function scanRaw(read, relPath, rule, pattern, describe, skip) {
  for (const m of read.source.matchAll(pattern)) {
    const from = m.index
    const account = accountFor(read, from, from + m[0].length)
    if (account.verdict === 'inert') continue
    if (account.verdict === 'unknown') {
      report(relPath, 'unaccounted', unaccountedFor(read, rule, `'${m[0]}'`, from, account))
      continue
    }
    if (skip && skip(read.source, from, m)) continue
    report(relPath, rule, describe(m, lineOf(read.source, from)))
  }
}

const C_MODULES = new Set([
  'debug', 'digest', 'fs', 'io', 'log', 'math', 'nl80211', 'resolv',
  'rtnl', 'socket', 'struct', 'ubus', 'uci', 'uloop', 'zlib'
])

/** Every static `import`, in any of the four shapes ucode's own parser
 * accepts (`ucode-src/compiler.c:3712-3782`): `* as x`, a `{ ... }` list
 * (possibly spanning lines - `bm/agent/ctl/update.uc:170-190` writes a
 * nineteen-name list one name per line),
 * a bare default identifier, `default, { ... }` together, and the bare
 * `import 'mod';` with no binding at all. Matched over the *whole* stripped
 * source rather than line by line - a per-line regex only ever saw the first
 * two of these five shapes, which is exactly what let a multi-line `{ ... }`
 * import of a C module walk past the edge and C-module rules below with the
 * same import this tree already writes in its own house style.
 *
 * Matched over the RAW source, not over a masked copy - see the polarity note
 * at the head of this section. An import-shaped run of text inside a comment or
 * a string is found here too and then dropped by `accountFor()`, which is the
 * point: a masking mistake can no longer make a real import disappear before
 * the C-module, edge and feature rules ever see it. It can only turn one into
 * an `unaccounted` refusal somebody reads. */
function staticImports(source) {
  const out = []
  const withFrom =
    /\bimport\s+(?:[A-Za-z_$][\w$]*\s*(?:,\s*(?:\*\s+as\s+[A-Za-z_$][\w$]*|\{[\s\S]*?\}))?|\*\s+as\s+[A-Za-z_$][\w$]*|\{[\s\S]*?\})\s+from\s+(['"])([^'"]+)\1/g
  for (const m of source.matchAll(withFrom)) {
    out.push({ specifier: m[2], from: m.index, to: m.index + m[0].length })
  }
  const bare = /\bimport\s+(['"])([^'"]+)\1\s*;/g
  for (const m of source.matchAll(bare)) {
    out.push({ specifier: m[2], from: m.index, to: m.index + m[0].length })
  }
  return out.sort((a, b) => a.from - b.from)
}

/** 1-indexed line number of a character offset into `code`. */
function lineOf(code, index) {
  let line = 1
  for (let i = 0; i < index; i++) if (code[i] === '\n') line++
  return line
}

const FAKES_DIR = join(PACKAGES, 'ci', 'fakes')
const STUBS_DIR = join(PACKAGES, 'ci', 'stubs')
const moduleTreeBases = readdirSync(PACKAGES)
  .map((name) => join(PACKAGES, name, 'files', 'usr', 'share', 'ucode'))
  .filter((dir) => existsSync(dir))

/** Resolve one `import ... from '<specifier>'` the way ucode's module loader
 * would on the router (dots -> slashes) or the way `check-ucode.sh`'s `-L`
 * list would in a probe run (fakes before stubs, flat names) - returns the
 * target's classification, `{ cModule: true }`, or `null` for "resolves to
 * something this script does not classify" (a C module the search path
 * cannot reach, or a legacy file with no layer yet). */
function resolveImport(sourceLayer, specifier) {
  if (['fakes', 'probes', 'stubs'].includes(sourceLayer) && !specifier.includes('.')) {
    if (existsSync(join(FAKES_DIR, `${specifier}.uc`))) {
      return classify(rel(join(FAKES_DIR, `${specifier}.uc`)))
    }
    if (existsSync(join(STUBS_DIR, `${specifier}.uc`))) {
      return classify(rel(join(STUBS_DIR, `${specifier}.uc`)))
    }
  }
  if (C_MODULES.has(specifier)) return { cModule: true }
  const suffix = specifier.split('.').join(sep) + '.uc'
  for (const base of moduleTreeBases) {
    const candidate = join(base, suffix)
    if (existsSync(candidate)) return classify(rel(candidate))
  }
  return null
}

// ------------------------------------------------------------------- rule: report or allow
//
// One place every violation passes through, so the allowlist is checked once
// rather than at every call site. `rule` is matched against the allowlist
// entry's own rule word - a file allowlisted for `ceiling` is not thereby
// exempt from `hex`. Every entry `report()` actually excuses is recorded in
// `usedAllowlist`, which the allowlist audit at the bottom of this file reads
// back - an entry nothing ever excuses is exactly as wrong as a violation
// with no entry at all.
const usedAllowlist = new Map() // key -> how many violations it has excused
function report(relPath, rule, message, size) {
  const key = `${relPath}::${rule}`
  // The one refusal no exemption may cover, checked here and not only where
  // the row is parsed: `unparseable` and `unaccounted` both mean "this gate
  // could not read this file", and a row that silences them does not excuse a
  // known violation - it turns off every rule that reads the file at once,
  // seven of them, while the row itself looks exactly like the eleven ordinary
  // ones above it. Proven: a `ctl` file holding `if (a) /[/*]/;` and a live
  // `system(["/bin/echo", ...])` was refused as `unparseable`, and one
  // well-formed allowlist row - correct `max=`, real path, real retire-by -
  // turned that FAIL into a `warn` and the run into `ok`.
  const entry = NEVER_ALLOWLISTED.has(rule) ? undefined : allowlist.get(key)
  if (!entry) {
    failures.push(`${relPath}: ${message}`)
    return
  }
  const soFar = (usedAllowlist.get(key) ?? 0) + 1
  usedAllowlist.set(key, soFar)
  // A row without a number is an off-switch: one cell excusing every present
  // and future violation of that rule in that file. The single `ui.css` hex
  // row excused a 28th hex literal appended for the purpose, and its own
  // prose ("27 hex colour literals on 19 lines today") was a number nothing
  // enforced. So the count is the exemption: past it, the row stops applying.
  if (soFar > entry.max) {
    failures.push(
      `${relPath}: ${message} - the allowlist row for '${rule}' excuses ${entry.max}, and this is number ${soFar}; fix it, or raise max= and say in the row why the file grew`
    )
    return
  }
  // The size half of the same exemption, for the one rule that has a size.
  // `max=` says how many times this row answers; `at=` says how big the file
  // was when somebody agreed to carry it. Past that it is a different debt
  // from the one that was written down, and the row stops applying exactly the
  // way it does past `max=`.
  if (entry.at != null && size != null && size > entry.at) {
    failures.push(
      `${relPath}: ${message} - the allowlist row for '${rule}' carries this file at ${entry.at}, and it now measures ${size}; a row freezes a debt at the size it was written for, it does not license growth. Split it, or raise at= and say in the row why the file grew`
    )
    return
  }
  allowed.push(`${relPath}: ${message} - allowed ${soFar}/${entry.max}, retire by ${entry.retireBy} (${entry.why})`)
}

// ---------------------------------------------------------- rule: basenames
//
// [a-z0-9_]+ under usr/share/ucode (rpcd-hosted ucode included), classified
// or not - §1.2 [P2]. No violation exists in the tree today (verified by
// running this script), so this rule needs no allowlist entry and none is
// read for it. Deliberately scoped to `usr/share/ucode` only: `packages/ci/
// {fakes,probes,stubs}` are reached by bare module name off `check-ucode.sh`'s
// `-L` list, never by the dotted-import expansion this rule protects against,
// and today's tree already relies on a hyphen there (`agent-facts.uc`,
// `wanbind-service.uc`, sixteen more, eighteen hyphenated basenames total
// under `packages/ci/{fakes,probes,stubs}` today) - widening this rule to that
// directory would refuse files the design names by that exact name.
for (const file of allUc) {
  const relPath = rel(file)
  if (!isUnderUcodeTree(relPath)) continue
  const basename = relPath.slice(relPath.lastIndexOf('/') + 1, -'.uc'.length)
  if (!/^[a-z0-9_]+$/.test(basename)) {
    report(relPath, 'naming', `basename "${basename}.uc" is not [a-z0-9_]+ under usr/share/ucode`)
  }
}

// ------------------------------------------------------------- rule: require(
//
// Everywhere under packages/, packages/ci/** included, except bm/api/fast.uc
// - which does not exist in this tree yet, so today every require( anywhere
// is refused. loadfile(path, {raw_mode:true}) is the by-path mechanism and is
// never matched by this pattern.
//
// Flags the bare name `require`, not only `require(`: ucode functions are
// values, so `let r = require; r('ubus')` reaches the same module loader a
// direct call would (proven against the pinned build - the alias resolves
// and fails only with "No module named 'ubus'"), and `{ load: require }`
// hands the same value out through a property. A name read off a property
// (`x.require`) is untouched, and so is the word inside a string literal -
// this file's own header quotes `require(` more than once - which is why the
// scan below runs over the string-blanked variant of the stripped source,
// not the string-preserving one `staticImports` needs.
const FAST_UC_RE = /^packages\/[^/]+\/files\/usr\/share\/ucode\/bm\/api\/fast\.uc$/
const REQUIRE_RE = /(?<!\.)\brequire\b(?!\s*:)/g

// There is deliberately no "this file shadows the name, so skip it" escape
// here any more, and the reason is worth keeping. The rule used to test
// `\b(?:let|const)\s+require\b` over the whole file text and, on a hit, skip
// the file entirely - the argument being that ucode does not hoist, so a
// declaration extinguishes the name for the rest of the scope. The argument
// is about a *scope*; the code applied it to a *file*. ucode's `let` is
// block-scoped, so one decoy declaration inside a function that is never
// called turned the require ban - and the `system`/`popen` ban below - off
// for every other line of the file, at any depth, in any direction. Both
// were proven: a file calling `require('critic_a_target')` on line 2 and
// declaring `let require = null` on line 6 loaded the real module and the
// gate said nothing; a top-level `system([...])` really spawned /bin/echo
// past a `let system` in an uncalled helper. A file that genuinely injects
// its own runner (`bm/wanbind/prepare.uc`'s `raiseDhcpLimits` was the one,
// until T63 moved that write behind `bm.api.dnsmasq.raiseLimits`) is
// exempted the way every other exemption in this gate is - a row in `table:allowlist` with a
// retire-by task id - not by a switch any contributor can trip by accident.
for (const file of allUc) {
  const relPath = rel(file)
  if (FAST_UC_RE.test(relPath)) continue
  const read = readSource(file)
  if (!read) continue
  scanRaw(read, relPath, 'require', REQUIRE_RE, (m, line) =>
    `${line}: require is refused outside bm/api/fast.uc - as a call, an alias, or a value`)
}

// ------------------------------------------------ rule: one WAN-table allocator
//
// T56's requirement, in the gate's own words: a WAN routing-table allocator is
// a scan of the table band that skips the numbers already spoken for and
// returns the first one left, and only `bm/model/tables.uc` may hold one.
//
// There were three. `bm.model.tables.freeTable` was the model's; `wanbind/
// prepare.uc` had a second before T56 and said so in its own comment ("this is the
// other allocator in this package"); 2.5.0's `wanbind/service.uc` held a third,
// inside `allocateWanTable`, with an extra `candidate < 1` guard the other two
// did not have. Two conventions for allocating a WAN's table is the state that
// puts two WANs in one table, and then one binding's traffic leaves by
// another's port while every row on every surface reads bound - which is the
// exact failure `WAN_TABLE_BASE_DEFAULT` was made one constant to prevent.
//
// What is matched is the SHAPE, not a name: a `for (let <x> = ...)` bounded by
// `WAN_TABLE_SPAN` whose body then indexes a `taken`/`claimed` set. A copy
// under any other name is still a copy. `ctl/bind.bandOnPool` walks the same
// band and is deliberately NOT matched - it asks whether every number in the
// band is inside a pool's window and returns on the first one that is not, so
// it holds no set of taken numbers and allocates nothing.
const TABLES_UC_RE = /^packages\/[^/]+\/files\/usr\/share\/ucode\/bm\/model\/tables\.uc$/
const ALLOCATOR_RE =
  /for\s*\(\s*let\s+[A-Za-z_$][\w$]*\s*=[^;]*;[^;]*\bWAN_TABLE_SPAN\b[\s\S]{0,600}?\b(?:taken|claimed)\s*\[/g

for (const file of allUc) {
  const relPath = rel(file)
  if (TABLES_UC_RE.test(relPath)) continue
  const read = readSource(file)
  if (!read) continue
  scanRaw(read, relPath, 'allocator', ALLOCATOR_RE, (m, line) =>
    `${line}: a second WAN routing-table allocator - a scan of the WAN table band that skips what is taken. There is one, bm/model/tables.uc freeTable, and every caller hands it the taken set`)
}

// --------------------------------- rule: no sort comparator where a key sorts
//
// T57's requirement, in the gate's own words: in the files that order rules
// for a person to read, `sort()` takes ONE argument.
//
// `sort(array)` with no second argument compares numerically when both sides
// are numbers and by `strcmp` otherwise (`default_cmp`,
// `ucode-src/lib.c:1413-1437`), so a zero-padded key orders by priority and
// then by selector deterministically. `sort(array, cb)` hands a closure to a C
// sort whose stability contract these files cannot read, and pays a ucode call
// per comparison on a page that can carry twenty thousand rows.
//
// Two places had already written this rule down in their own comments and
// nothing held them to it: `bm/api/rtnl_rules.uc:591-601` ("the rule §4.9 sets
// for every sort in these four files") and `bm/agent/model/rtnl_text.uc:244-
// 262`. The zone below is those files and T57's three, which is the rule as it
// was already stated rather than a new one.
//
// WHAT IS MATCHED is the call, and the argument list is then balanced rather
// than guessed at: a `sort(` whose parentheses close with no comma at depth one
// is the one-argument form and passes. A comma inside a string argument would
// read as a second argument and fail - loudly, which is this gate's polarity,
// and no file in the zone has one.
const KEY_SORTED_RE =
  /\/bm\/(?:[^/]+\/model\/monitor_[^/]*\.uc|api\/rtnl[^/]*\.uc|[^/]+\/model\/rtnl_[^/]*\.uc)$/
const SORT_CALL_RE = /\bsort\s*\(/g

/** Whether the `sort(` found at `from` hands over exactly one argument. */
function sortTakesOneArgument(source, from) {
  let depth = 0
  for (let i = source.indexOf('(', from); i >= 0 && i < source.length; i++) {
    const ch = source[i]
    if (ch === '(' || ch === '[' || ch === '{') depth++
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth--
      if (depth === 0) return true
    } else if (ch === ',' && depth === 1) return false
  }
  return true
}

for (const file of allUc) {
  const relPath = rel(file)
  if (!KEY_SORTED_RE.test(relPath)) continue
  const read = readSource(file)
  if (!read) continue
  scanRaw(read, relPath, 'comparator', SORT_CALL_RE, (m, line) =>
    `${line}: sort() with a comparator. These files order by a precomputed key and call sort() with one argument - see bm/api/rtnl_rules.uc sortKey and bm/wanbind/model/monitor_report.uc sortKey`,
    (source, from) => sortTakesOneArgument(source, from))
}

// --------------------------------------------------- rule: ceilings, per file
//
// A ceiling is now a count of CODE lines (`countCodeLines` above,
// `packages/docs/layers.md#anchor:counting-lines`), and going over one is not
// automatically wrong. The rule the design owner set, in one sentence: a file
// may exceed its ceiling only where that is architecturally right - where the
// code genuinely belongs to ONE group and is easier to find, read and
// maintain in one place than split apart purely to make each piece shorter -
// and a file must still not become simply too big to hold in one head.
//
// No script can judge "one group". A person can, and this rule's whole job is
// to make them say it out loud, in the file, where the next reader meets it:
//
//   at or under the ceiling   nothing to say; the info line and no more.
//   over it, declared        WARN naming the file, the count, the ceiling and
//                            the reason the author wrote. The run passes.
//   over it, undeclared      REFUSED, with both roads named - split it, or
//                            write down why it is one group.
//   over twice the ceiling   REFUSED whatever the header says. A rationale
//                            buys coherence, not unbounded size, and "too
//                            large to hold in one head" is the thing the
//                            ceiling was for.
//
// The declaration is NOT the allowlist and does not touch it. An allowlist row
// is a debt with a retire-by task; a declaration is a claim that there is
// nothing to retire. The hard cap still goes through `report()`, so a file the
// allowlist already carries past twice its ceiling (`view/bm/wanbind.js`,
// 2173 against 600, retire-by T79) stays exactly as owed as it was - the cap
// refuses a rationale, not a debt somebody already wrote down.
const OVERRUN_MARK = 'CEILING OVERRUN, ONE GROUP:'
const OVERRUN_MIN_CHARS = 60
const OVERRUN_MIN_WORDS = 8

/**
 * The form of the declaration, written once so the advice a refusal prints and
 * the guard that reads a header can never drift into describing different
 * strings. Both roads out of that drift were live: the advice below was
 * accepted verbatim AS a declaration when it was pasted into a header, and a
 * header that merely quoted the advice to explain the rule was refused as one.
 */
const OVERRUN_TEMPLATE = `"${OVERRUN_MARK} <why this is one group>" (at least ${OVERRUN_MIN_CHARS} characters in ${OVERRUN_MIN_WORDS} words, above the first line of code)`

/**
 * Everything a comment may put between the start of its line and the marker:
 * indentation, the opener (`//`, `/*`, `/**`) or a jsdoc continuation `*`, and
 * more indentation. Nothing else.
 *
 * This is the anchor, and without it the marker was a bare substring match
 * anywhere on a comment line - which broke the rule in BOTH directions at
 * once. Pasting this gate's own advice into a header ("... write that down in
 * one line of the file's header: "CEILING OVERRUN, ONE GROUP: <why this is one
 * group>" ...") granted the overrun with the PLACEHOLDER quoted back as the
 * rationale, one paste from a refusal to a pass; and a header sentence that
 * only quoted the marker to explain the rule - the house style of this
 * repository, and how `layers.md` itself writes it - was refused outright as a
 * declaration claiming nothing. A declaration is the first thing on its line
 * or it is prose about declarations.
 */
const OVERRUN_LINE_HEAD = /^[ \t]*(?:\/\/+|\/\*+|\*)?[ \t]*$/

/** The byte a line starts at, and the byte it ends at, both by the same
 * `isTerminator` the counter uses - so "one line of the file's header" means
 * the same thing to the rule that reads the declaration as it does to the rule
 * that measures the file, on CR and U+2028 as well as on LF. */
const lineStartBefore = (source, at) => {
  for (let i = at - 1; i >= 0; i--) if (isTerminator(source[i])) return i + 1
  return 0
}
const lineEndAfter = (source, at) => {
  for (let i = at; i < source.length; i++) if (isTerminator(source[i])) return i
  return source.length
}

/** The first byte of the file ucode would execute: the first non-whitespace
 * byte the lexer does not place inside any inert span. A header is everything
 * above it. */
function firstCodeByte(read) {
  for (let i = 0; i < read.source.length; i++) {
    if (WHITESPACE.test(read.source[i])) continue
    if (spanAt(read.spans, i)) continue
    return i
  }
  return read.source.length
}

/**
 * The grouping rationale, read out of the file's own header.
 *
 * Six things have to be true, and each one is there to stop the declaration
 * degenerating into a switch a contributor can trip by accident or satisfy
 * with a word:
 *   1. the marker sits inside a comment this lexer is SURE of - not in code,
 *      not in a string, not in a comment `taint()` has doubts about;
 *   2. the marker OPENS its own comment line (`OVERRUN_LINE_HEAD`), so prose
 *      about this rule is not an instance of it - the two were the same thing
 *      while this was a bare `indexOf`, and it broke both ways at once;
 *   3. that comment opens above the first line of code, so the claim is a
 *      header a reader meets before the file rather than a note buried at
 *      line 700;
 *   4. the rest of that ONE line is prose - at least 60 characters in at
 *      least 8 words - so "yes" and "one group" are not declarations;
 *   5. that prose is not the template: a `<placeholder>` still standing, or
 *      the advice copied verbatim, is refused by name;
 *   6. it is written by hand. Nothing generates this string.
 *
 * Returns `{ reason }` when a declaration is accepted, `{ rejected }` when the
 * marker is in the file but is not one, `{}` when it is absent. A rejection is
 * carried into the refusal message rather than swallowed: "I wrote the line
 * and the gate ignored it" is the one confusion this rule can cause.
 */
function overrunDeclaration(read) {
  let firstRejection = null
  let at = read.source.indexOf(OVERRUN_MARK)
  while (at !== -1) {
    const end = at + OVERRUN_MARK.length
    const span = spanAt(read.spans, at)
    const last = spanAt(read.spans, end - 1)
    const reject = (why) => {
      if (!firstRejection) firstRejection = { rejected: why }
    }
    if (!span || span !== last || !isCertainComment(span)) {
      // Three different things share this branch, and the message used to
      // print only `span.kind` for all three - so the commonest of them read
      // as a contradiction ("not inside a comment this gate can vouch for -
      // the lexer puts it inside a // line comment") and named nothing the
      // author could change. Said separately, the way `accountFor` says it.
      const why = !span
        ? 'the lexer reads those bytes as code'
        : span !== last
          ? `the lexer puts the marker's first byte inside ${span.kind} and its last inside ${last ? last.kind : 'code'}, so the marker straddles two containers and is inside neither`
          : span.doubt
            ? `the lexer puts it inside ${span.kind}, but ${span.doubt}`
            : `the lexer puts it inside ${span.kind}`
      reject(
        `the marker at byte ${at} is not inside a comment this gate can vouch for - ${why}; a declaration written in code, in a string, or in a comment the lexer cannot prove is one is not a declaration`
      )
    } else if (!OVERRUN_LINE_HEAD.test(read.source.slice(lineStartBefore(read.source, at), at))) {
      // The anchor. See `OVERRUN_LINE_HEAD`: a marker further along its line is
      // prose ABOUT the rule, not an instance of it, and the two were
      // indistinguishable while this was a bare `indexOf`.
      reject(
        `the marker at byte ${at} is not the first thing on its comment line - it sits after "${read.source.slice(lineStartBefore(read.source, at), at).trim()}". A declaration opens its own line (after "//", "/*" or a jsdoc "*" and nothing else); a marker further along a sentence is prose about this rule, which is why quoting the rule in a header does not declare anything`
      )
    } else if (span.openAt > firstCodeByte(read)) {
      reject(
        `the comment holding the marker at byte ${at} opens at byte ${span.openAt}, below the file's first line of code (byte ${firstCodeByte(read)}) - the declaration belongs in the file's header, where a reader meets the claim before the code it is about`
      )
    } else {
      const lineEnd = lineEndAfter(read.source, end)
      const reason = read.source
        .slice(end, lineEnd)
        .replace(/\*\/\s*$/, '')
        .trim()
      const words = reason.split(/\s+/).filter(Boolean)
      // The template's own words, in either of the two shapes a paste leaves
      // behind: the `<...>` placeholder still standing where the sentence
      // should be, or the rest of the advice line copied along with it. The
      // length test alone accepted both - `<why this is one group>" (at least
      // 60 characters in 8 words, above the first line of code)` is 88
      // characters in 16 words - so the file that got the refusal could turn
      // it into a pass by pasting the refusal.
      const placeholder = reason.match(/<[^<>]*>/)
      if (reason.length < OVERRUN_MIN_CHARS || words.length < OVERRUN_MIN_WORDS) {
        reject(
          `the reason after the marker at byte ${at} is ${reason.length} character(s) in ${words.length} word(s) ("${reason}") - a declaration carries a sentence saying what the one group IS, at least ${OVERRUN_MIN_CHARS} characters in at least ${OVERRUN_MIN_WORDS} words on that one line; a word is a switch, and a switch is what this is not`
        )
      } else if (placeholder || OVERRUN_TEMPLATE.includes(reason)) {
        reject(
          `the reason after the marker at byte ${at} is this gate's own advice, not a sentence about this file: it ${placeholder ? `still carries the placeholder "${placeholder[0]}"` : 'is a piece of the template verbatim'} (${OVERRUN_TEMPLATE}). Say what the one group in THIS file is; the sentence is the thing a reviewer argues with, and there is nothing to argue with in the form of one`
        )
      } else {
        return { reason }
      }
    }
    at = read.source.indexOf(OVERRUN_MARK, at + 1)
  }
  return firstRejection ?? {}
}

/** How to earn an overrun, said the same way in every message that needs it. */
const overrunAdvice = (declared) =>
  `split it along a seam it already has, or - if the code genuinely belongs to one group and is easier to find, read and maintain in one file than in pieces - write that down in one line of the file's header: ${OVERRUN_TEMPLATE}${declared.rejected ? `. A "${OVERRUN_MARK}" marker IS in this file and was not accepted: ${declared.rejected}` : ''}`

/**
 * The same sentence for `view-js`, which cannot take the declaration road at
 * all - and used to be sent down it anyway.
 *
 * `overrunDeclaration` runs on the span table this gate's ucode lexer builds,
 * and there is no JavaScript lexer here to build one for a `.js` file (see the
 * `else` branch of the ceiling loop for why growing half of one would be worse
 * than not having it). So a header declaration in a LuCI view is never read:
 * the three views over their ceiling today were each told to write a line that
 * changes nothing, with no rejection printed either, because none was
 * computed. A road that does not exist is not advice.
 */
const overrunAdviceJs =
  'split it along a seam it already has, or carry it in `table:allowlist` with a retire-by task. The header declaration is ucode-only: reading one means knowing which bytes of the file are a comment, and this gate has no JavaScript lexer - pointing its ucode one at a `.js` file would either refuse a perfectly good browser file or hand back a span table that is quietly wrong (`layers.md#anchor:counting-lines`)'

/** What this run measured, per file with a ceiling, for the allowlist audit at
 * the bottom to read back: a `ceiling` row that excuses nothing BECAUSE the
 * unit changed is a different thing from a row nobody ever needed. */
const measuredCeilings = new Map()

for (const [relPath, { layer }] of classified) {
  const ceiling = ceilingFor(relPath, layer)
  if (ceiling == null) continue // probes, stubs, legacy: no ceiling
  const isUcode = relPath.endsWith('.uc')
  let loc
  let declared = {}
  if (isUcode) {
    // The same read, the same lex and the same span table every other rule
    // uses. A file that cannot be lexed has already been refused as
    // `unparseable` by `readSource`, and there is no honest count to print
    // about it: a number derived from a span table the gate does not believe
    // would be the one thing this file never does.
    const read = readSource(join(ROOT, relPath))
    if (!read) {
      // Not measured - but SAID so, rather than left out of `measuredCeilings`
      // entirely. A file that is genuinely over its ceiling and carries a row
      // for it used to fall out of the loop here and reach the allowlist audit
      // as an unmeasured path, where the audit told a contributor to "delete
      // the row" because the file "violates nothing today". The row was a real
      // debt; the run simply could not read the file to see it. Erasing a debt
      // on the strength of a file this gate could not open is the one thing
      // the audit must never do.
      measuredCeilings.set(relPath, { loc: null, ceiling, unit: 'code lines', physical: null })
      continue
    }
    loc = countCodeLines(read.source, read.spans)
    declared = overrunDeclaration(read)
  } else {
    // `view-js` and the router UI's `ui-ts`/`ui-gen`. This gate's lexer reads ucode - its regex-or-division rule is
    // built out of `ucode-src/lexer.c` and `compiler.c`, its reserved-word
    // list is ucode's 28, and it has no idea what a `class` body, an
    // optional-chaining `?.`, a JSX fragment or a private class field is. Pointed
    // at JavaScript it would either refuse a perfectly good browser file as
    // `unparseable` - a verdict no allowlist row may cover - or, worse, hand
    // back a span table that is quietly wrong, and a wrong span table here is
    // a wrong NUMBER, which makes no sound at all. So browser code keeps the count
    // it has always had: every line, comments included. That is stated on the
    // page (`layers.md#anchor:counting-lines`) rather than left for a reader
    // to infer from a number, and a JS-shaped comment rule would need a
    // JavaScript lexer this repository does not have and must not grow a
    // half-version of beside this one.
    loc = countLines(readFileSync(join(ROOT, relPath), 'utf8'))
  }
  const unit = isUcode ? 'code lines' : 'lines'
  const over = loc - ceiling
  const cap = ceiling * 2
  const physical = countLines(readFileSync(join(ROOT, relPath), 'utf8'))
  measuredCeilings.set(relPath, { loc, ceiling, unit, physical, declared: declared.reason ?? null })

  if (over <= 0) {
    // Both numbers, always. Comments are free now, which is the whole of the
    // change - but "too large to hold in one head" was the thing the ceiling
    // was for, and past this line the only backstop left against it is a
    // person reading the file. A file that measures 299 of 300 in 3,199
    // physical lines said only "299/300" before, which tells that person
    // nothing at all about what they are about to open.
    info.push(
      `${relPath}: ${loc}/${ceiling} ${unit} (${-over} headroom)${isUcode ? `, ${physical} physical` : ' - physical lines, comments counted: this gate has no JavaScript lexer'}`
    )
    // A declaration on a file that is not over its ceiling is the pre-armed
    // switch this rule exists not to be: dropped into a header template it
    // would sit there, unread and unreadable, until the file grew past its
    // ceiling and warned instead of refusing. Same reasoning, and the same
    // sentence, as the allowlist audit's "allowlisted for X but violates
    // nothing today - delete the row".
    if (declared.reason) {
      report(
        relPath,
        'ceiling',
        `carries a "${OVERRUN_MARK}" declaration but is ${loc} ${unit} against a ceiling of ${ceiling} - it is not over anything, so the declaration claims nothing and cannot be reviewed; delete the line (a declaration written before it is needed is a switch waiting to be tripped)`
      )
    }
    continue
  }

  if (loc > cap) {
    report(
      relPath,
      'ceiling',
      `${loc} ${unit} is past the hard cap of ${cap} for the ${layer} ceiling of ${ceiling} (twice it) - a grouping rationale buys coherence, not unbounded size, so no header declaration excuses this: ${relPath.slice(relPath.lastIndexOf('/') + 1)} has to be split${declared.reason ? ` (it declares "${declared.reason}", which the cap does not answer to)` : ''}`,
      loc
    )
    continue
  }

  if (declared.reason) {
    allowed.push(
      `${relPath}: ${loc} ${unit} exceeds the ${layer} ceiling of ${ceiling} by ${over}, declared one group in the file's header: "${declared.reason}"`
    )
    continue
  }

  report(
    relPath,
    'ceiling',
    `${loc} ${unit} exceeds the ${layer} ceiling of ${ceiling} by ${over}${isUcode ? ' (comments and blank lines are not counted, so these are lines of real code)' : ''} - ${isUcode ? overrunAdvice(declared) : overrunAdviceJs}`,
    loc
  )
}

// ---------------------------------------------- rule: a probe's own double
//
// TWICE IS A PATTERN. `packages/ci/fakes/shell.uc` modelled a `capture(argv,
// ms)` seam that `api/shell` had stopped calling, and nobody noticed for three
// days because every shell probe had quietly built a runner of its own (F01).
// `packages/ci/fakes/uci.uc` defined a cursor with no `load()` at all, against
// which `api/uci`'s every write path refuses silently, and nobody noticed
// because `probes/api/uci.uc` had built a cursor of its own (D47, F02). Both
// times the shared fake rotted underneath a probe that had replaced it, and
// both times the replacement is the thing that hid it: a probe with its own
// double is a probe that cannot report the shared one is wrong.
//
// So this rule refuses a probe that installs a double of a module
// `packages/ci/fakes/` already provides, unless the probe says why - in one
// line of its header, the way a ceiling overrun is declared
// (`packages/docs/layers.md#anchor:own-double`).
//
// WHAT IT SEES. One shape: a value that lands on an `attach()` seam. That is
// how every api file in this tree takes its dependencies
// (`api/uci_cursor.attach`, `api/fs.attach`, `api/loop.attach`, ...), and it is
// the only place a probe can put a double where the code under test will use
// it. Two argument forms are read - `attach({ name: value })`, where `name` is
// checked against the basenames in `packages/ci/fakes/` (and the receiver does
// not matter, so a bare `attach(` imported by name is read too), and
// `X.attach(value)`, where the seam is the name of the api module `X` was
// imported as (`bm.api.shell` -> `shell`) - which needs the receiver, so a
// one-argument `attach(value)` with no `X.` in front of it is not read at all.
// A value is NOT a double when it is
// `null` (a seam being cleared), when it is a bare identifier bound by
// `import * as <id> from '<that fake>'` (the shared fake itself), or when it is
// an object literal whose every property value is a plain literal - `{ nope: 1 }`
// is a probe asking `attach` to refuse something, not a stand-in for a module.
// Everything else on a seam - an object literal with a function in it, an
// identifier that is not the fake, a call, a member expression - is a double.
//
// WHAT IT CANNOT SEE, and this list is the rule's own honest limit:
//   - a double that never goes through `attach(` - handed straight to the
//     function under test, or installed some other way - is invisible to it;
//   - a seam whose key is not the basename of a file in `packages/ci/fakes/`
//     is outside it by design. `attach({bus: ...})` in `probes/api/uci.uc` and
//     `probes/api/netifd.uc` is one: `bus` is a three-function seam, not the
//     `ubus` module, and there is no `fakes/bus.uc` for it to have rotted;
//   - it reads syntax, not values. An identifier holding the shared fake by
//     another name reads as a double, and an object literal built entirely out
//     of the shared fake's own functions reads as a double too - which is
//     intended (a cut-down module IS a double) but means "double" here is "not
//     the shared fake's own binding", not "an object that behaves differently";
//   - IT CANNOT SEE WHETHER A DECLARED DOUBLE IS STILL RIGHT. A double whose
//     shared fake has moved on underneath it is exactly the incident this rule
//     is named after, and the declaration is a person's claim about one, not a
//     check of one. What the rule buys is that the claim exists and is in the
//     header where the next reader meets it;
//   - THE TEMPORARY-SWAP CARVE-OUT IS POSITIONAL, NOT SEMANTIC, and it is the
//     one exemption this rule grants, so it is spelt out here rather than left
//     in the loop. A double is passed over undeclared only when the seam is
//     handed the shared fake, or emptied with `null`, at a byte offset AFTER
//     the last double - "put it back and the swap was temporary". It shipped
//     asking only whether the file drove the shared fake ANYWHERE, which every
//     probe that drives one does, so a single ordinary attach near the top
//     exempted every double below it: `probes/api-logread.uc:110` attached the
//     shared recorder, swapped its own `hung()` in at `:440` and
//     ended at `:458`, and the rule called that temporary. The frozen cases
//     for both halves are `fake-uci.json[15]` (delete the declaration, and the
//     double must come back as a failure) and `[16]` (a double after the
//     shared fake with nothing after it);
//   - it cannot see a REFUSED attach. A half-module handed over so `attach`
//     can turn it down never reaches the seam, and reads here as a double
//     that was left there - `probes/api/rtnl.uc:48-52` is the case, and it
//     carries a declaration saying so rather than a return value this rule
//     could read;
//   - it does not guess what `attach({})` means. See the comment on the
//     empty-object branch below: two api modules in this tree give it two
//     different meanings, both asserted, and a lexer cannot tell them apart;
//   - THE OBJECT BRANCH DOES NOT READ THE RECEIVER. `doubles`, `lastDouble`
//     and `lastPutBack` are keyed by seam NAME for the whole file, and the
//     `attach({ ... })` form never asks whose `attach` it was - so
//     `a.attach({fs: myDouble})` and a later `b.attach({fs: fakeFs})` are one
//     seam here, the second is read as putting the first one back, and the
//     temporary-swap carve-out waves the double through. The single-argument
//     branch below DOES read it (`X.attach(value)`, through `apiBindings`);
//     this is the half that cannot;
//   - A KEY THIS LEXER CANNOT SPELL IS A KEY IT DOES NOT COUNT. `pairOf`
//     names the seam from the text before the first colon at depth zero, with
//     one layer of quotes stripped, so anything else that ucode accepts as an
//     object key hides the double behind it: a computed name
//     `{ ['fs']: myDouble }` reads as the key `['fs']`, which is in no
//     `sharedFakes`, and a spread `{ ...{ fs: myDouble } }` has no colon at
//     depth zero at all, so `pairOf` returns null and the part is skipped.
//     Both compile - `ucode-src/compiler.c:2138-2166` parses the spread and
//     the computed name - and neither appears in this tree today.
//
// The last two are EVASIONS, not regressions: this rule is a tripwire for an
// honest author, not a fence against one working around it, and it still
// catches everything it was written to catch. They are written down because a
// limit nobody has written down reads as a guarantee (O62).

const DOUBLE_MARK_HEAD = 'OWN DOUBLE, NOT THE SHARED FAKE'
const DOUBLE_MARK_RE = /OWN DOUBLE, NOT THE SHARED FAKE \(([A-Za-z0-9_]+)\):/g
const DOUBLE_MIN_CHARS = 60
const DOUBLE_MIN_WORDS = 8
const DOUBLE_TEMPLATE = `"${DOUBLE_MARK_HEAD} (<module>): <why this probe needs one of its own>" (at least ${DOUBLE_MIN_CHARS} characters in ${DOUBLE_MIN_WORDS} words, above the first line of code)`

/** The modules `packages/ci/fakes/` provides, by the name a probe imports them
 * under - which is the basename, because `check-ucode.sh` puts that directory
 * on the `-L` search path ahead of everything else.
 *
 * A TREE WITH NO `packages/ci/fakes/` IS A TREE, NOT A CRASH, AND IT SAYS SO.
 * `--root` is pointed at fixture trees that carry a handful of files and no
 * `ci/` at all - `tests/unit/openwrt-ucode-gate.test.ts:112-121` builds one per
 * case - and an unguarded `readdirSync` here died on every one of them: exit 1
 * with a Node stack trace and not a single `FAIL` line, which is the shape the
 * guard at `:53-62` exists to keep out of this gate. With no shared fakes the
 * own-double rule below has nothing to compare a probe's double against, so it
 * is off - and a rule that is off announces it rather than reading as a rule
 * that found nothing, because those two look identical in a green run. */
const sharedFakes = new Set(
  existsSync(FAKES_DIR)
    ? readdirSync(FAKES_DIR)
        .filter((name) => name.endsWith('.uc'))
        .map((name) => name.slice(0, -'.uc'.length))
    : []
)

if (!sharedFakes.size) {
  info.push(
    `${fwd(FAKES_DIR)}: no shared fake modules here, so the own-double rule examined nothing - a probe building its own double of a shared fake cannot be seen in this run`
  )
}

// Both spellings: `X.attach(` and a bare `attach(` a probe imported by name.
// The lookbehind keeps `reattach(` and `myattach(` out of it.
const ATTACH_RE = /(?<![\w$])attach\s*\(/g
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/
const PLAIN_LITERAL = /^(?:-?[0-9]|'|"|true$|false$|null$)/

/** The next byte of CODE at or after `at`, skipping whitespace and every inert
 * span whole. -1 past the end. */
function nextCode(read, at) {
  let i = at
  while (i < read.source.length) {
    const span = spanAt(read.spans, i)
    if (span) {
      i = span.to
      continue
    }
    if (WHITESPACE.test(read.source[i])) {
      i++
      continue
    }
    return i
  }
  return -1
}

/** `[from, to)` with every comment taken out and the rest left alone, trimmed.
 * Strings stay: a value that IS a string is a value. */
function codeText(read, from, to) {
  let out = ''
  let i = from
  while (i < to) {
    const span = spanAt(read.spans, i)
    if (span && isCertainComment(span)) {
      i = Math.min(span.to, to)
      continue
    }
    out += read.source[i]
    i++
  }
  return out.trim()
}

/** The top-level pieces of the `{ ... }` opening at `open`, and where it
 * closes. Spans are stepped over whole, so a `,` inside a string or a comment
 * separates nothing. null when it does not close, or closes on the wrong
 * bracket - in which case this rule says nothing about the file rather than
 * guessing. */
function braceParts(read, open, closer) {
  const src = read.source
  const parts = []
  let start = open + 1
  let depth = 0
  let i = start
  while (i < src.length) {
    const span = spanAt(read.spans, i)
    if (span) {
      i = span.to
      continue
    }
    const c = src[i]
    if (c === '{' || c === '(' || c === '[') {
      depth++
      i++
      continue
    }
    if (c === '}' || c === ')' || c === ']') {
      if (depth === 0) {
        if (c !== (closer || '}')) return null
        if (src.slice(start, i).trim()) parts.push([start, i])
        return { parts, end: i }
      }
      depth--
      i++
      continue
    }
    if (c === ',' && depth === 0) {
      if (src.slice(start, i).trim()) parts.push([start, i])
      start = i + 1
      i++
      continue
    }
    i++
  }
  return null
}

/** One `key: value` piece, split on its FIRST top-level colon - which is the
 * separator; a `?:` inside the value comes after it. */
function pairOf(read, from, to) {
  const src = read.source
  let depth = 0
  let i = from
  while (i < to) {
    const span = spanAt(read.spans, i)
    if (span) {
      i = Math.min(span.to, to)
      continue
    }
    const c = src[i]
    if (c === '{' || c === '(' || c === '[') depth++
    else if (c === '}' || c === ')' || c === ']') depth--
    else if (c === ':' && depth === 0) {
      return { key: codeText(read, from, i).replace(/^['"]|['"]$/g, ''), from: i + 1, to }
    }
    i++
  }
  return null
}

/** Whether an object literal has anything in it that could be a method: a
 * property whose value is not a plain literal. `{ nope: 1 }` has none, and is
 * a probe checking that `attach` refuses a shape - not a stand-in for a
 * module. */
function couldBeAModule(read, open) {
  const body = braceParts(read, open)
  if (!body) return true
  for (const [from, to] of body.parts) {
    const pair = pairOf(read, from, to)
    if (!pair) return true
    const value = codeText(read, pair.from, pair.to)
    if (!PLAIN_LITERAL.test(value)) return true
  }
  return false
}

/**
 * What lands on a seam: `{ shared: true }` for the shared fake itself,
 * `{ text }` for a double, and null for neither (a seam being cleared with
 * `null`, or a shape like `{ nope: 1 }` that is a probe asking `attach` to
 * refuse something rather than a stand-in for a module).
 */
function seamValue(read, from, to, bindings, seam) {
  const text = codeText(read, from, to)
  if (!text || text === 'null') return null
  if (text.startsWith('{')) {
    const open = nextCode(read, from)
    return couldBeAModule(read, open) ? { text } : null
  }
  if (IDENTIFIER.test(text) && bindings.get(text) === seam) return { shared: true }
  return { text }
}

/**
 * The declarations in one file's header, and the ones that are not.
 *
 * The same six conditions as the ceiling overrun (`overrunDeclaration` above,
 * and `layers.md#anchor:own-double` restates them for this marker): a comment
 * the lexer is sure of, the marker opening its own comment line, above the
 * first line of code, a sentence of at least 60 characters in 8 words after
 * it, not the template, and - checked by the caller, because only it knows -
 * naming a module this file actually doubles.
 */
function doubleDeclarations(read) {
  const found = new Map()
  const rejected = []
  for (const m of read.source.matchAll(DOUBLE_MARK_RE)) {
    const at = m.index
    const end = at + m[0].length
    const span = spanAt(read.spans, at)
    const last = spanAt(read.spans, end - 1)
    const say = (why) => rejected.push(why)
    if (!span || span !== last || !isCertainComment(span)) {
      say(`the marker at byte ${at} is not inside a comment this gate can vouch for; a declaration written in code, in a string, or in a comment the lexer cannot prove is one is not a declaration`)
      continue
    }
    if (!OVERRUN_LINE_HEAD.test(read.source.slice(lineStartBefore(read.source, at), at))) {
      say(`the marker at byte ${at} is not the first thing on its comment line - it sits after "${read.source.slice(lineStartBefore(read.source, at), at).trim()}". A declaration opens its own line (after "//", "/*" or a jsdoc "*" and nothing else); a marker further along a sentence is prose about this rule, not an instance of it`)
      continue
    }
    if (span.openAt > firstCodeByte(read)) {
      say(`the comment holding the marker at byte ${at} opens below the file's first line of code (byte ${firstCodeByte(read)}) - the declaration belongs in the header, where a reader meets the claim before the code it is about`)
      continue
    }
    const reason = read.source.slice(end, lineEndAfter(read.source, end)).replace(/\*\/\s*$/, '').trim()
    const words = reason.split(/\s+/).filter(Boolean)
    const placeholder = reason.match(/<[^<>]*>/)
    if (reason.length < DOUBLE_MIN_CHARS || words.length < DOUBLE_MIN_WORDS) {
      say(`the reason after the marker at byte ${at} is ${reason.length} character(s) in ${words.length} word(s) ("${reason}") - a declaration carries a sentence saying what this file's double does that the shared fake must not, at least ${DOUBLE_MIN_CHARS} characters in ${DOUBLE_MIN_WORDS} words on that one line`)
      continue
    }
    if (placeholder || DOUBLE_TEMPLATE.includes(reason)) {
      say(`the reason after the marker at byte ${at} is this gate's own advice, not a sentence about this file (${DOUBLE_TEMPLATE}) - say what THIS double is for; the sentence is the thing a reviewer argues with`)
      continue
    }
    found.set(m[1], reason)
  }
  return { found, rejected }
}

for (const [relPath, { layer }] of classified) {
  if (layer !== 'probes' || !relPath.endsWith('.uc')) continue
  const read = readSource(join(ROOT, relPath))
  if (!read) continue

  // What this file imported, and under what name. A fake binding is what a
  // seam is allowed to be handed; an api binding is how `X.attach(value)` -
  // the one-argument form - says which seam it is.
  const fakeBindings = new Map()
  const apiBindings = new Map()
  for (const m of read.source.matchAll(/\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+(['"])([^'"]+)\2/g)) {
    if (accountFor(read, m.index, m.index + m[0].length).verdict !== 'code') continue
    if (sharedFakes.has(m[3])) fakeBindings.set(m[1], m[3])
    const api = /^bm\.api\.([a-z0-9_]+)$/.exec(m[3])
    if (api) apiBindings.set(m[1], api[1])
  }

  const doubles = new Map() // seam -> [ "line N: <text>" ]
  // These carry the byte OFFSET of the last attach of their kind, not just the
  // fact of one: the carve-out below is about which came last, and a Set cannot
  // answer that. See "a swap is only temporary if it is undone".
  const lastDouble = new Map() // seam -> offset of the last attach of a double
  const lastPutBack = new Map() // seam -> offset of the last attach that is NOT a double
  const putBack = (seam, at) => {
    if (!(lastPutBack.get(seam) > at)) lastPutBack.set(seam, at)
  }
  const note = (seam, at, text) => {
    if (!doubles.has(seam)) doubles.set(seam, [])
    doubles.get(seam).push(`line ${lineOf(read.source, at)}: ${text.length > 90 ? text.slice(0, 90) + '...' : text}`)
    lastDouble.set(seam, at)
  }

  for (const m of read.source.matchAll(ATTACH_RE)) {
    const account = accountFor(read, m.index, m.index + m[0].length)
    if (account.verdict === 'inert') continue
    if (account.verdict === 'unknown') {
      report(relPath, 'unaccounted', unaccountedFor(read, 'own-double', `'${m[0]}'`, m.index, account))
      continue
    }
    const open = nextCode(read, m.index + m[0].length)
    if (open === -1) continue
    if (read.source[open] === '{') {
      const body = braceParts(read, open)
      if (!body) continue
      // `attach({})` NAMES NO SEAM, AND THIS GATE DOES NOT GUESS WHAT IT MEANS.
      // It was briefly read here as "hands every seam back at once", because
      // `probes/api/dnsmasq.uc:437` uses it exactly that way ("the accelerator
      // comes off again"). The tree carries the counter-example one directory
      // away: `probes/api/uci.uc:107` asserts `uci.attach({})` CHANGES NOTHING
      // - and the frozen case at `fake-uci.json[11]` went green under the
      // guess, which is how it was found. Two api modules, two meanings, no
      // way for a lexer to tell them apart: a probe that clears a seam says so
      // by naming it (`{ seam: null }`), or writes the declaration.
      for (const [from, to] of body.parts) {
        const pair = pairOf(read, from, to)
        if (!pair || !sharedFakes.has(pair.key)) continue
        const value = seamValue(read, pair.from, pair.to, fakeBindings, pair.key)
        // The shared fake back on the seam, or the seam emptied with `null`.
        // NOT every `seamValue` null: it also answers null for a shape like
        // `{ nope: 1 }`, which is a probe asking `attach` to REFUSE something -
        // and a refused attach leaves on the seam whatever was there before,
        // which may well be the double this loop is counting.
        if ((value && value.shared) || codeText(read, pair.from, pair.to) === 'null') putBack(pair.key, from)
        if (value && value.text) note(pair.key, from, `${pair.key}: ${value.text}`)
      }
      continue
    }
    // `X.attach(value)`: the seam is the api module X stands for.
    const before = /([A-Za-z_$][\w$]*)\s*\.\s*$/.exec(read.source.slice(0, m.index))
    const seam = before ? apiBindings.get(before[1]) : null
    if (!seam || !sharedFakes.has(seam)) continue
    const args = braceParts(read, m.index + m[0].length - 1, ')')
    if (!args) continue
    const value = seamValue(read, open, args.end, fakeBindings, seam)
    if ((value && value.shared) || codeText(read, open, args.end) === 'null') putBack(seam, open)
    if (value && value.text) note(seam, open, value.text)
  }

  const declared = doubleDeclarations(read)
  const advice = (seam) =>
    `drive the shared fake instead (arm what it will not do by itself - every fake in packages/ci/fakes/ has knobs for that), or - if this probe genuinely needs a ${seam} that misbehaves in a way the shared one never should - write that down in one line of the file's header: "${DOUBLE_MARK_HEAD} (${seam}): <why this probe needs one of its own>"${declared.rejected.length ? `. A "${DOUBLE_MARK_HEAD}" marker IS in this file and was not accepted: ${declared.rejected[0]}` : ''}`

  for (const [seam, where] of doubles) {
    // A SWAP IS ONLY TEMPORARY IF IT IS UNDONE, AND "UNDONE" MEANS AFTERWARDS.
    // This carve-out used to ask only whether the file attaches the shared fake
    // anywhere at all, which every probe that drives one does - so one ordinary
    // `shell.attach(recorder)` near the top exempted every double below it for
    // the rest of the file. `probes/api-logread.uc:110` is the case that proves the
    // difference: it attaches the shared recorder there, swaps its own
    // `hung()` in at `:440`, and ends at `:458` without ever swapping back. That
    // is a replacement wearing a swap's clothes, and the old test called it
    // temporary. So the shared fake has to come back AFTER the last double for
    // the seam to be a swap; a file that hands the seam to a double and stops
    // is declaring by its own last line that the double is what runs.
    const restoredAt = lastPutBack.get(seam)
    if (restoredAt !== undefined && restoredAt > lastDouble.get(seam)) {
      if (!declared.found.has(seam)) continue
    }
    if (declared.found.has(seam)) {
      allowed.push(`${relPath}: installs a ${seam} of its own on an attach() seam (${where.join('; ')}), declared in the file's header: "${declared.found.get(seam)}"`)
      continue
    }
    report(
      relPath,
      'own-double',
      `installs a ${seam} of its own on an attach() seam (${where.join('; ')}) while packages/ci/fakes/${seam}.uc is the shared one - which is how a shared fake rots unnoticed underneath a probe (F01, F02): ${advice(seam)}`
    )
  }

  for (const [seam, reason] of declared.found) {
    // A declaration over a double this file DOES install stands even when the
    // carve-out above would have let it pass unsaid: saying it out loud is
    // never the error, and a swap a probe thought worth declaring is one the
    // next reader will want to see.
    if (doubles.has(seam)) continue
    report(
      relPath,
      'own-double',
      `carries a "${DOUBLE_MARK_HEAD} (${seam})" declaration ("${reason}") but attaches no ${seam} of its own - the declaration claims nothing and cannot be reviewed; delete the line, or name the module this file really does double (a declaration written before it is needed is a switch waiting to be tripped)`
    )
  }

  // A marker that is not a declaration is refused whatever else the file does,
  // and that is deliberate: "I wrote the line and the gate ignored it" is the
  // one confusion this rule can cause, and a rejection nobody is told about is
  // how a probe ends up believing it has declared something it has not.
  for (const why of declared.rejected) {
    report(relPath, 'own-double', `carries a "${DOUBLE_MARK_HEAD}" marker in its header that is not a declaration: ${why}`)
  }
}

// ------------------------------------------ rules: edges, C modules, system(/popen(
//
// `legacy` and `view-js` are deliberately absent from this allow-list: a
// legacy file is pre-refactor code no edge/C-module/shell rule has ever
// applied to (§1.2's rules are about the six real layers), and a LuCI JS
// file has no ucode `import` to walk at all - both fall through the guard
// below exactly the way an unclassified file always has.
const SHELL_RE = /(?<!\.)\b(system|popen)\b(?!\s*:)/g

/**
 * The two roads to the same shell that the rules above never named, and that
 * a `.uc` file in `ctl` or `view` can walk today with no import at all. Both
 * were proven on the pinned build, in a file this gate called clean:
 *
 *   `global.system(["/bin/echo", "..."])`        printed its argument
 *   `global["sys" + "tem"](["/bin/echo", ...])`  printed its argument
 *   `loadstring('system([...])')()`              printed its argument
 *
 * `global` is the whole global scope as an object (`type(global) == "object"`,
 * proven), so every ban in this file - `require`, `system`, `popen`, and any
 * name a future rule adds - is one property access away from being irrelevant.
 * A rule per property is a losing game, because the property name need never
 * appear: `global["sys" + "tem"]` is built at runtime and `global['system']`
 * hides in a string this gate deliberately blanks. So the NAME is what is
 * refused, exactly as `require` and `system` are, and for the same reason:
 * `let g = global; g.system(...)` reaches the same place and is caught too.
 *
 * `loadstring` and `include` both run code this gate never gets to read.
 * `loadstring` compiles a STRING - invisible to every rule here by
 * construction, because there is no buffer to scan - and calling what it
 * returns runs it. `include(path)` executes another file straight into the
 * current scope, and its path need not be under `packages/` at all: proven on
 * the pinned build, where a ctl file's `include("/tmp/payload.uc")` printed
 * `bm-include-RAN` from a `system(["/bin/echo", ...])` this gate never saw.
 * Zero files in the tree use either name.
 *
 * Two neighbours are deliberately NOT in this list, and the reasons are the
 * point rather than an oversight:
 *
 *   `loadfile`  compiles a FILE, and a file under `packages/` is one this gate
 *               walks and rules on - which is why the `require(` rule above
 *               already names it the sanctioned by-path mechanism
 *               (`bm/api/bm_tree.uc:457` loads its migrations that way
 *               today). O20 WAS the open item this note used to name: a
 *               `loadfile` of a path OUTSIDE `packages/` carries no such
 *               guarantee, and the design owner's first instinct - a rule
 *               shaped like a path pattern - could not be made to hold (O91
 *               found it cannot even be faked). The rule below closes it a
 *               cheaper way: not by the SHAPE of the path `loadfile` is
 *               handed, but by NAMING THE ONE FILE allowed to call it at
 *               all, the same one-name allowlist `bm.api.bm_tree.uc` already
 *               gets from `packages/docs/layers.md#table:loadfile`. Every
 *               other file's `loadfile` - of a path inside `packages/` or
 *               out of it, it makes no difference any more - is refused by
 *               name, so the outside-`packages/` risk this paragraph used to
 *               shrug at is closed as a side effect of closing the inside
 *               one.
 *   `render`    executes only `<% %>` template blocks, and under the
 *               invocation this tree actually uses (`-R`, raw mode, see
 *               `scripts/check-ucode.sh`) it executed NOTHING: a `render()` of
 *               a file holding `<% system([...]) %>` returned that text as a
 *               string and ran no command, proven. Whether another invocation
 *               changes that is a question this round did not settle, and
 *               `render` is a domain noun in this tree already
 *               (`bm/wanbind/model/forwardings.uc:307` writes `render:` and
 *               `one.render`), so banning the bare word on a maybe would cost
 *               a real file for an unproven road. Open item.
 *
 * All three are matched the way `require` is: not after a `.` (so `out.global`
 * and `dhcp.global`, which `bm/wanbind/service.uc` writes today, are
 * untouched), not before a `:` (so `{ global: '' }` as an object key is
 * untouched), and over the string-blanked buffer (so this file's own prose,
 * and the word inside a quoted string, are untouched).
 */
const GLOBAL_RE = /(?<!\.)\bglobal\b(?!\s*:)/g
const RUNS_UNSEEN_RE = /(?<!\.)\b(loadstring|include)\b(?!\s*:)/g
const RUNS_UNSEEN_WHY = {
  loadstring:
    'it compiles a string no rule here can read, and calling what it returns runs it',
  include: 'it executes another file, by a path that need not be under packages/ at all'
}
for (const [relPath, { layer, feature }] of classified) {
  if (!REAL_LAYERS.includes(layer) && layer !== 'fakes' && layer !== 'probes' && layer !== 'stubs') continue

  const read = readSource(join(ROOT, relPath))
  if (!read) continue

  for (const found of staticImports(read.source)) {
    const account = accountFor(read, found.from, found.to)
    if (account.verdict === 'inert') continue
    if (account.verdict === 'unknown') {
      report(
        relPath,
        'unaccounted',
        unaccountedFor(read, 'c-module/edge/feature', `an import of '${found.specifier}'`, found.from, account)
      )
      continue
    }
    const specifier = found.specifier
    const line = lineOf(read.source, found.from)
    const target = resolveImport(layer, specifier)

    if (target && target.cModule) {
      if (REAL_LAYERS.includes(layer) && layer !== 'api') {
        report(relPath, 'c-module', `${line}: imports '${specifier}', a C module, outside api/`)
      }
      continue
    }
    // Unresolved, or resolves to a legacy file. `legacy` is a real classify()
    // result now (the catch-all above needs it to be), but it still carries
    // none of the edge table's guarantees - a runtime entry point importing
    // its own package's not-yet-ported `bm.agent`/`bm.wanbind.service` is
    // exactly today's shipping shape, not a new edge to police.
    if (!target || target.layer === 'legacy') continue

    if (!edgesAllowed.has(`${layer}>${target.layer}`)) {
      report(relPath, 'edge', `${line}: imports '${specifier}' (${target.layer}) - ${layer} -> ${target.layer} is not in layers.md's edge table`)
      continue
    }
    if (feature && target.feature && feature !== target.feature) {
      report(relPath, 'feature', `${line}: imports '${specifier}', feature ${target.feature}, from feature ${feature} - cross-feature import`)
    }
  }

  if (REAL_LAYERS.includes(layer) && layer !== 'api') {
    // Same widening as the require( rule above, and the same reason: `system`
    // and `popen` are values in ucode, so `let sh = system; sh([...])` or
    // `{ run: system }` reaches the real shell exactly as a direct call
    // would (proven against the pinned build). Scanned over the
    // string-blanked variant so a fake's own doc comment quoting `system(`
    // in a string does not misread as a call. A file that injects its own
    // runner carries an allowlist row; there is no whole-file shadow skip -
    // see the note above the require( rule for what that skip really did.
    scanRaw(
      read,
      relPath,
      'shell',
      SHELL_RE,
      (m, line) => `${line}: uses ${m[1]} outside api/ - as a call, an alias, or a value`,
      // A fake's own `function popen(...)` declaration is not a call and not
      // an alias. Scoped to the hit's own line exactly as it was when this
      // read a per-line buffer, so a `function` on the line above does not
      // start excusing things it never excused.
      (source, from) => {
        const lineStart = source.lastIndexOf('\n', from - 1) + 1
        return /\bfunction\s+$/.test(source.slice(lineStart, from))
      }
    )

    // The same scope, the same buffer and the same "as a call, an alias, or a
    // value" widening as the shell rule above - see the note over GLOBAL_RE
    // for why the name and not the property is what is refused.
    scanRaw(read, relPath, 'global', GLOBAL_RE, (m, line) =>
      `${line}: uses global outside api/ - the global scope is an object, so global.system([...]), global["sys" + "tem"](...) and global.require(...) all reach past every ban in this gate; import what you need by name`)

    scanRaw(read, relPath, 'runs-unseen', RUNS_UNSEEN_RE, (m, line) =>
      `${line}: uses ${m[1]} outside api/ - ${RUNS_UNSEEN_WHY[m[1]]}; loadfile(path) is the by-path mechanism this gate allows, because a file under packages/ is one it walks`)
  }
}

// --------------------------------------------------------- rule: loadfile (O20)
//
// A ONE-FILE ALLOWLIST, NOT A PATH-SHAPE RULE - O20's own recommendation,
// closed here. `loadfile` was named but deliberately not banned by the
// runs-unseen note above: unlike `loadstring`/`include`, a `loadfile` of a
// path under `packages/` is one this gate can still walk and rule on, which
// is what let `require(` above already point at it as "the sanctioned
// by-path mechanism". What the note left open is everything else that name
// can do - a `loadfile` of a path OUTSIDE `packages/`, or one built from user
// input, or one guessed at by a future contributor copying a working
// pattern - and O91 found that a rule shaped like a PATH cannot even be
// faked convincingly, let alone enforced statically (a `loadfile` argument
// is a runtime string; this gate reads source, not stack frames). So the
// rule is not "does this path look safe" but "is this FILE one of the
// vanishingly few this ever needs to be true for" - `own-double`'s own
// shape, applied to a builtin instead of a fake.
//
// SCOPED TO EVERY CLASSIFIED FILE, `api` INCLUDED - the one deliberate
// difference from the `shell`/`global`/`runs-unseen` rules above, which all
// exempt `api` because `system(`/`popen(`/a raw C-module import are `api`'s
// whole reason to exist. `loadfile` has no such home: nothing about being
// the api layer make compiling an arbitrary file at run time any safer, and
// the one file this rule allows (`bm.api.bm_tree.uc`) is itself in `api`,
// named because it needs to be, not because its layer earns it the door.
// `legacy`, `probes`, `fakes` and `stubs` are scoped in for the same reason:
// a `loadfile` planted in a probe or a fake reaches the same interpreter a
// planted one in real code would, and `classified` already carries all four
// (`table:paths`'s own catch-all rows put every one of them there).
//
// THE ALLOWED SET COMES FROM `packages/docs/layers.md#table:loadfile`
// (`table:loadfile`, columns `path | why`), which WP-B3 writes as a new
// section right before `## Allowlist` - not this script's file to edit. The
// table may not exist yet on a run that lands before WP-B3's: rather than
// FAIL the whole gate over a table another work package is still writing,
// this rule falls back to the one row O20 itself named at T43, and says so
// as an `info` line so the fallback is never silent. Once the table exists,
// ITS rows are read and this literal is never consulted again - the same
// "read the page, not a copy of it" discipline `table:allowlist`,
// `table:edges` and every other table in this file already follow.
const LOADFILE_RE = /(?<!\.)\bloadfile\b(?!\s*:)/g
const LOADFILE_TABLE_ANCHOR = '<!-- table:loadfile -->'
const LOADFILE_FALLBACK = ['packages/bm-agent/files/usr/share/ucode/bm/api/bm_tree.uc']
const loadfileTableRows = layersMdText.includes(LOADFILE_TABLE_ANCHOR) ? parseTable('loadfile') : null
if (!loadfileTableRows) {
  info.push(
    `packages/docs/layers.md: no ${LOADFILE_TABLE_ANCHOR} yet - the loadfile rule (O20) is falling back to the one file this task named for it (${LOADFILE_FALLBACK.join(', ')}); packages/docs/layers.md#table:loadfile is WP-B3's to write`
  )
}
const LOADFILE_ALLOWED = new Set((loadfileTableRows ?? LOADFILE_FALLBACK.map((p) => [p])).map(([path]) => unback(path)))

for (const [relPath] of classified) {
  if (!relPath.endsWith('.uc')) continue
  if (LOADFILE_ALLOWED.has(relPath)) continue

  const read = readSource(join(ROOT, relPath))
  if (!read) continue

  scanRaw(read, relPath, 'loadfile', LOADFILE_RE, (m, line) =>
    `${line}: uses loadfile outside the one file packages/docs/layers.md#table:loadfile names for it (today: ${[...LOADFILE_ALLOWED].join(', ')}) - a loadfile of a path this gate cannot see ahead of time is exactly the risk O20 found, and a one-file allowlist closes it without a path-shape rule to get wrong: move the call into that file, or add a row there and say why`)
}

// ------------------------------------- rule: a pattern goes through bm.lib.pattern
//
// The two ucode builds a 25.12 router can carry read the same regex literal
// differently on a text with a line break in it: `/^[a-z]+$/` means the whole
// text on one and any one line of it on the other. `bm/lib/pattern.uc` says how
// and puts it right, and a file gets that by importing `matchText as match` and
// its two siblings above the first use. A file that forgets is a check that
// lets `good\nbad` through on one of the two engines, compiles on both, and
// passes every probe whose texts are one line long - so it is refused here.
//
// Only what ships is read: `packages/ci/` is not on a router.
//
// WHAT IS MATCHED is one of the three names standing where the built-in would
// be reached: called, or handed on as a value (`let m = match;`). A `function
// replace(` is a declaration, a `split` that is a local array is neither. Two
// calls need no import: `replace` and `split` given a string literal to look
// for, because a string is not a pattern. Any other second argument is refused
// - a constant, a parameter - since this gate reads text and cannot see what
// it holds.
//
// The import has to stand ABOVE the use. ucode binds a name while it compiles
// the function that mentions it, so a function written above the import goes on
// calling the built-in and says nothing (seen on the feed's build).
//
// WHAT IT CANNOT SEE: a name handed on in any other way (`apply(match, text)`,
// `[ match ]`, `f || match`, `() => match`), which no file here does; a pattern
// given to `fs.lsdir`, which takes one too and is given none here; a ucode
// script without the `.uc` ending; and ucode written inside another language.
// `openwrt/main/agent/bundle-archive.ts` is that last kind: it runs before the
// agent is installed, so it cannot import this and tests for the break itself.
const PATTERN_UC = 'packages/bm-agent/files/usr/share/ucode/bm/lib/pattern.uc'
const PATTERN_TAKERS = new Map([['match', 'matchText'], ['replace', 'replaceText'], ['split', 'splitText']])
// The gap allows a comment between the name and its parenthesis. The name alone
// is not matched: all three are words this tree's prose is full of.
const PATTERN_TAKER_RE = new RegExp(
  String.raw`(?<![.\w$])(match|replace|split)(?=(?:\s|/\*[\s\S]*?\*/|//[^\n]*\n)*(?:\?\.\s*)?\()` +
    String.raw`|(?<=(?:[=:?]|\breturn)\s*)\b(match|replace|split)(?=\s*[;,:)}\]])`,
  'g'
)
const STRING_LITERAL = /^(?:'(?:[^'\\]|\\[\s\S])*'|"(?:[^"\\]|\\[\s\S])*")$/

/** Whether a hit is a call that cannot be handed a pattern, or no call at all. */
function takesNoPattern(read, name, from) {
  if (/\bfunction\s+$/.test(read.source.slice(0, from))) return true
  if (name === 'match') return false
  let open = nextCode(read, from + name.length)
  if (read.source.startsWith('?.', open)) open = nextCode(read, open + 2)
  if (read.source[open] !== '(') return false
  const args = braceParts(read, open, ')')
  return args != null && (args.parts.length < 2 || STRING_LITERAL.test(codeText(read, ...args.parts[1])))
}

for (const [relPath] of classified) {
  if (!relPath.endsWith('.uc') || relPath.startsWith('packages/ci/') || relPath === PATTERN_UC) continue
  const read = readSource(join(ROOT, relPath))
  if (!read) continue

  // The built-in's name -> the byte its replacement is imported by.
  const imported = new Map()
  for (const one of staticImports(read.source)) {
    if (one.specifier !== 'bm.lib.pattern' || accountFor(read, one.from, one.to).verdict !== 'code') continue
    for (const m of read.source.slice(one.from, one.to).matchAll(/([\w$]+)\s+as\s+([\w$]+)/g)) {
      if (PATTERN_TAKERS.get(m[2]) === m[1]) imported.set(m[2], one.to)
    }
  }

  scanRaw(
    read,
    relPath,
    'pattern',
    PATTERN_TAKER_RE,
    (m, line) =>
      `${line}: hands a pattern to the built-in ${m[0]}, which reads it line by line on one of the two ucode builds a router can carry - ` +
      `import { ${PATTERN_TAKERS.get(m[0])} as ${m[0]} } from 'bm.lib.pattern' above it`,
    (source, from, m) => imported.get(m[0]) <= from || takesNoPattern(read, m[0], from)
  )
}

// ------------------------------------------- rule: one api file, one primitive
//
// At the api layer everything is independent and talks to OpenWrt directly;
// coordinating two of them belongs to the layers above
// (`packages/docs/layers.md#anchor:api-independence`). This is the machine half
// of that sentence.
//
// WHAT IT ALLOWS, and why the two shapes it allows are not coordination.
//   - THE SAME PRIMITIVE, SPLIT. `api/fs` with `fs_temp` and `fs_write`,
//     `api/uci` with its seven, `api/rtnl` with its three, `api/apk` with its
//     three: one door cut into several files by the line ceiling (D43, D50,
//     D59), not several doors. Matched on the basename prefix before the first
//     `_`, which is exactly how those splits were named.
//   - A SUBSTRATE DOOR. Reading a file through `api/fs`, running an argv
//     through `api/shell`, calling an object through `api/ubus`, reading an
//     option through `api/uci`, arming a timer through `api/loop`, asking
//     `api/fast` whether there is an accelerator for the read this file is
//     already doing. Using the one door to a primitive IS touching OpenWrt; it
//     is not asking another api to decide something.
//
// WHAT IT REFUSES: an api file that drives a SECOND OpenWrt subsystem after
// acting on its own - writing `/etc/config/dhcp` and then restarting a service,
// committing a zone and then reloading a daemon. Those sequences carry a policy
// (what order, whether to roll back, how long to wait) and a policy is a
// decision, which is `ctl`'s. The api file says what remains instead
// (`restartRequired`, a `reason` that names it) and the controller does it.
//
// WHAT IT CANNOT SEE, and the list is the rule's own limit:
//   - it reads IMPORTS, not calls. An api file that imported nothing and
//     reached a second subsystem some other way is invisible to it - though
//     `system(`/`popen(` are already refused outside `api/` and the C-module
//     rule covers the rest of the doors;
//   - it cannot tell a substrate door used as substrate from one used to
//     coordinate. `api/uci` is on the door list, so an api file that wrote its
//     own config and then wrote SOMEBODY ELSE'S through the same door passes
//     here. That is a real hole and it is why the anchor above is prose a
//     reviewer reads, not only a list this gate checks;
//   - it says nothing about sequencing INSIDE one file. `api/guard` reads a
//     policy, arms over a bus, runs a callback and confirms - four steps, one
//     door each, all on the allowed list. The rule below does not catch it and
//     `packages/docs/layers.md#anchor:api-independence` is what does.

const API_DOORS = new Set([
  'fs', 'fs_temp', 'fs_write',
  'shell', 'shell_argv', 'shell_capture',
  'ubus', 'loop', 'fast',
  'uci', 'uci_cursor', 'uci_state', 'uci_events', 'uci_edit', 'uci_commit', 'uci_restore', 'uci_render'
])

const API_IMPORT_RE = /from\s+'bm\.api\.([a-z0-9_]+)'/g

/** The primitive a file belongs to: the basename up to the first `_`. */
const primitiveOf = (base) => base.split('_')[0]

for (const [relPath, { layer }] of classified) {
  if (layer !== 'api' || !relPath.endsWith('.uc')) continue
  const read = readSource(join(ROOT, relPath))
  if (!read) continue
  const base = relPath.slice(relPath.lastIndexOf('/') + 1, -'.uc'.length)
  for (const m of read.source.matchAll(API_IMPORT_RE)) {
    const account = accountFor(read, m.index, m.index + m[0].length)
    if (account.verdict === 'inert') continue
    if (account.verdict === 'unknown') {
      report(relPath, 'unaccounted', unaccountedFor(read, 'api-independence', `'${m[0]}'`, m.index, account))
      continue
    }
    const dep = m[1]
    if (API_DOORS.has(dep)) continue
    if (primitiveOf(dep) === primitiveOf(base)) continue
    report(
      relPath,
      'api-independence',
      `line ${lineOf(read.source, m.index)}: imports bm.api.${dep}, which is neither a split of its own primitive nor a substrate door - ` +
        'an api file may not drive a second OpenWrt subsystem, because the sequence carries a policy and a policy belongs to ctl ' +
        '(`packages/docs/layers.md#anchor:api-independence`). Answer what remains instead - `restartRequired`, or a reason that names it - and let the controller do it'
    )
  }
}

// ------------------------------------------------------- rule: CSS colours
//
// No literal colour value in a shipped stylesheet - a LuCI view inherits the
// active theme's variables and a hard-coded colour is unreadable in half of
// them, and the router UI (T75) names every colour once, in
// `packages/bm-ui/src/styles/tokens.css`, from `packages/bm-ui/design-tokens.json`
// (its components and pages are held to it by the TSX half of this rule, below). CSS has no `//` comment, only `/* */`, so a plain `/* */` strip is
// enough to keep a hex-shaped word in a comment or a `url()` from reading as
// a value.
//
// Two widenings over the rule as first written, both of which were walked
// past on this tree: it matched the basename `ui.css` only, so a `theme.css`
// beside it was invisible; and it matched the hex spelling only, so the same
// hard-coded colour written `rgb(18 52 86)`, `hsl(210 60% 40%)` or
// `rebeccapurple` passed while #123456 did not. `transparent`,
// `currentColor` and `inherit` are not colours a theme can disagree with and
// are not matched.
const CSS_NAMED_COLOURS = new Set([
  'aliceblue', 'antiquewhite', 'aqua', 'aquamarine', 'azure', 'beige', 'bisque', 'black',
  'blanchedalmond', 'blue', 'blueviolet', 'brown', 'burlywood', 'cadetblue', 'chartreuse',
  'chocolate', 'coral', 'cornflowerblue', 'cornsilk', 'crimson', 'cyan', 'darkblue', 'darkcyan',
  'darkgoldenrod', 'darkgray', 'darkgreen', 'darkgrey', 'darkkhaki', 'darkmagenta',
  'darkolivegreen', 'darkorange', 'darkorchid', 'darkred', 'darksalmon', 'darkseagreen',
  'darkslateblue', 'darkslategray', 'darkslategrey', 'darkturquoise', 'darkviolet', 'deeppink',
  'deepskyblue', 'dimgray', 'dimgrey', 'dodgerblue', 'firebrick', 'floralwhite', 'forestgreen',
  'fuchsia', 'gainsboro', 'ghostwhite', 'gold', 'goldenrod', 'gray', 'green', 'greenyellow',
  'grey', 'honeydew', 'hotpink', 'indianred', 'indigo', 'ivory', 'khaki', 'lavender',
  'lavenderblush', 'lawngreen', 'lemonchiffon', 'lightblue', 'lightcoral', 'lightcyan',
  'lightgoldenrodyellow', 'lightgray', 'lightgreen', 'lightgrey', 'lightpink', 'lightsalmon',
  'lightseagreen', 'lightskyblue', 'lightslategray', 'lightslategrey', 'lightsteelblue',
  'lightyellow', 'lime', 'limegreen', 'linen', 'magenta', 'maroon', 'mediumaquamarine',
  'mediumblue', 'mediumorchid', 'mediumpurple', 'mediumseagreen', 'mediumslateblue',
  'mediumspringgreen', 'mediumturquoise', 'mediumvioletred', 'midnightblue', 'mintcream',
  'mistyrose', 'moccasin', 'navajowhite', 'navy', 'oldlace', 'olive', 'olivedrab', 'orange',
  'orangered', 'orchid', 'palegoldenrod', 'palegreen', 'paleturquoise', 'palevioletred',
  'papayawhip', 'peachpuff', 'peru', 'pink', 'plum', 'powderblue', 'purple', 'rebeccapurple',
  'red', 'rosybrown', 'royalblue', 'saddlebrown', 'salmon', 'sandybrown', 'seagreen', 'seashell',
  'sienna', 'silver', 'skyblue', 'slateblue', 'slategray', 'slategrey', 'snow', 'springgreen',
  'steelblue', 'tan', 'teal', 'thistle', 'tomato', 'turquoise', 'violet', 'wheat', 'white',
  'whitesmoke', 'yellow', 'yellowgreen'
])
const CSS_FUNCTIONAL_COLOUR = /\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\s*\(/gi
const CSS_HEX_COLOUR = /#[0-9a-fA-F]{3,8}\b/g
const CSS_WORD = /[A-Za-z][A-Za-z0-9-]*/g
for (const file of [...allLuciCss, ...allUiCss]) {
  const relPath = rel(file)
  const stripped = readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
  stripped.split('\n').forEach((line, index) => {
    const say = (what) => report(relPath, 'colour', `${index + 1}: literal colour ${what} - a shipped stylesheet carries theme variables only`)
    for (const m of line.matchAll(CSS_HEX_COLOUR)) say(m[0])
    for (const m of line.matchAll(CSS_FUNCTIONAL_COLOUR)) say(`${m[0].trim()}...)`)
    // Named colours only on the value side of a `prop: value` declaration - a
    // selector may perfectly well be called `.bm-pill--red`, and refusing a
    // class name would be a rule about vocabulary rather than about colour.
    for (const decl of line.matchAll(/:([^;{}]*)/g)) {
      for (const m of decl[1].matchAll(CSS_WORD)) {
        if (CSS_NAMED_COLOURS.has(m[0].toLowerCase())) say(`"${m[0]}"`)
      }
    }
  })
}

// ------------------------------------------------- rule: router UI colours (T75)
//
// The router UI's own TypeScript (`packages/bm-ui/src/**/*.{ts,tsx}`, tests
// aside) may not name a colour either. Every colour it shows is a token in
// `packages/bm-ui/src/styles/tokens.css`, reached through the utilities
// Tailwind builds from it (`bg-primary`, `text-muted-foreground`), so no page
// can drift from `packages/bm-ui/design-tokens.json` or read well in one theme
// only. Read off the TypeScript AST rather than the text - string literals,
// template pieces and JSX text - so a comment or an identifier never counts,
// and four shapes are refused: a hex value (a Tailwind arbitrary value such as
// `bg-[#fff]` included), a functional colour, a named colour as the value of a
// style-like property, and a class from Tailwind's own palette (`bg-red-500`,
// `text-white`), which is a colour chosen here instead of in design-tokens.json.
// `src/components/ui/**`, the component set copied once from the desktop app,
// is held to it too: its `ui-copied` layer only lifts the ceiling, and the
// task that copies it (T76) owns what it copies.
import ts from 'typescript'

const TAILWIND_PALETTE =
  /\b(?:bg|text|border(?:-[trblxy])?|ring(?:-offset)?|outline|fill|stroke|from|via|to|decoration|divide|placeholder|accent|caret|(?:inset-)?shadow)-(?:(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-(?:50|[1-9]00|950)|black|white)\b/g
const STYLE_COLOUR_KEY = /color|background|fill|stroke|border|outline|shadow/i

for (const file of allUiTs) {
  const relPath = rel(file)
  const text = readFileSync(file, 'utf8')
  const source = ts.createSourceFile(relPath, text, ts.ScriptTarget.Latest, true, relPath.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const say = (node, what) =>
    report(
      relPath,
      'colour',
      `${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}: literal colour ${what} - the router UI names colours in ${UI_TOKENS} only (packages/bm-ui/design-tokens.json); use the token's utility instead`
    )
  const visit = (node) => {
    const literal =
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node) ||
      ts.isJsxText(node)
    if (literal) {
      const value = node.text
      for (const m of value.matchAll(CSS_HEX_COLOUR)) say(node, m[0])
      for (const m of value.matchAll(CSS_FUNCTIONAL_COLOUR)) say(node, `${m[0].trim()}...)`)
      for (const m of value.matchAll(TAILWIND_PALETTE)) say(node, `from Tailwind's palette, ${m[0]}`)
      const parent = node.parent
      if (parent && ts.isPropertyAssignment(parent) && parent.initializer === node) {
        const key = ts.isIdentifier(parent.name) || ts.isStringLiteral(parent.name) ? parent.name.text : ''
        if (STYLE_COLOUR_KEY.test(key) && CSS_NAMED_COLOURS.has(value.trim().toLowerCase())) say(node, `"${value.trim()}"`)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
}

// ---------------------------------------------------------- rule: allowlist audit
//
// The allowlist is data too, so it gets the same treatment as `table:layers`
// and `table:paths` above: every path has to exist, every entry has to
// actually excuse a violation `report()` saw (an entry that excuses nothing
// is exactly the "one row appended, one FAIL turned into a warn" hole this
// closes), and every retire-by has to be a task id - §11.0's "an allowlist
// names every current file with a retire-by task id" is not met by a cell
// that reads as prose to a human and matches nothing to this regex.
for (const [key, entry] of allowlist) {
  if (!existsSync(join(ROOT, entry.path))) {
    failures.push(`packages/docs/layers.md: allowlist path "${entry.path}" does not exist`)
    continue
  }
  if (!isTaskId(entry.retireBy)) {
    failures.push(
      `packages/docs/layers.md: allowlist entry "${entry.path}" (${entry.rule}) has retire-by "${entry.retireBy}", which is not a reserved retirement id (T01-T${LAST_TASK})`
    )
  }
  const used = usedAllowlist.get(key) ?? 0
  if (used === 0) {
    // One exception, and it is about who gets to make a decision rather than
    // about what is true. Changing the ceiling's unit from "every `\n`" to
    // "lines that carry code" put `packages/ci/fakes/ubus.uc` (816 physical
    // lines, 424 of code) back under its 450 ceiling on its own, without
    // anybody splitting anything - so its row now excuses nothing and this
    // audit would refuse the run until the row was deleted. Deleting it is a
    // decision: the allowlist is the record of what is owed and to whom, and
    // emptying a line of it as a side effect of a counting change is exactly
    // the kind of quiet write this table exists to prevent. So a `ceiling` row
    // whose file this run measured at or under its ceiling is reported and
    // kept, for the design owner to retire deliberately. Every other unused
    // row still fails: an unused row is otherwise indistinguishable from a
    // violation somebody fixed and forgot to write down.
    const seen = measuredCeilings.get(entry.path)
    // Two more ways a `ceiling` row can go unused without being wrong, both of
    // which reached the sentence below and had it say something untrue.
    //
    // The file could not be READ. The run is already failing on it
    // (`unparseable`), and what this audit knows about its size is nothing at
    // all - so "violates nothing today - delete the row" is advice to erase a
    // debt on the strength of a file nobody could open.
    if (entry.rule === 'ceiling' && seen && seen.loc == null) {
      allowed.push(
        `${entry.path}: allowlisted for 'ceiling' (retire by ${entry.retireBy}) and this run could not read the file, so it could not check the ceiling - the row stands. Fix the refusal above first; nothing here says whether the row is still owed`
      )
      continue
    }
    // The file is over its ceiling and DECLARES one group. The declared road
    // never calls `report()` - a declaration is the claim that there is
    // nothing to retire, which is the opposite of what a row records - so the
    // row goes unused while the file is genuinely over. The run used to print
    // "violates nothing today" two lines under a warn saying the same file
    // exceeds its ceiling by 100.
    if (entry.rule === 'ceiling' && seen && seen.declared) {
      allowed.push(
        `${entry.path}: allowlisted for 'ceiling' (retire by ${entry.retireBy}) but excuses nothing now - the file is over its ceiling (${seen.loc}/${seen.ceiling} ${seen.unit}) and declares one group in its header ("${seen.declared}"), which is the claim that there is nothing to retire. A row and a declaration are opposite statements about the same file: retire the row, or delete the declaration - deliberately, either way`
      )
      continue
    }
    if (entry.rule === 'ceiling' && seen && seen.loc <= seen.ceiling) {
      allowed.push(
        `${entry.path}: allowlisted for 'ceiling' (retire by ${entry.retireBy}) but excuses nothing now - it measures ${seen.loc}/${seen.ceiling} ${seen.unit} under the code-line rule, where it was ${seen.physical} physical lines when the row was written. The row is kept rather than dropped here: emptying the allowlist is the design owner's decision, not a side effect of changing what a line is`
      )
      continue
    }
    failures.push(`${entry.path}: allowlisted for '${entry.rule}' but violates nothing today - delete the row`)
  } else if (used < entry.max) {
    // The count is a fact about the tree, not a budget to spend. A row that
    // says 27 while the file carries 26 is a row with one free slot in it.
    failures.push(
      `packages/docs/layers.md: allowlist row "${entry.path}" (${entry.rule}) says max=${entry.max} but the tree has ${used} - lower the number to ${used}`
    )
  }
}

// -------------------------------------------------------------------- report

for (const line of info) console.log(`info  ${line}`)
if (allowed.length) console.log('')
for (const line of allowed) console.log(`warn  ${line}`)

// A run pointed somewhere else says so on every outcome, so no line below can
// be read as a verdict on the repo when it is a verdict on a fixture.
const where = ROOT === REPO ? '' : ` [--root ${fwd(ROOT)}]`

if (failures.length) {
  console.log('')
  for (const line of failures) console.error(`FAIL  ${line}`)
  console.error(`\n${failures.length} layering problem(s) in packages/.${where}`)
  process.exit(1)
}

console.log(
  `\nok    ${classified.size} classified file(s), ${allUc.length} .uc file(s) + ${allLuciJs.length} LuCI JS file(s) + ${allUiTs.length} router UI TS file(s) total: layering, ceilings, naming, require(, one WAN-table allocator and no sort comparator where a key sorts all clean${where}`
)
