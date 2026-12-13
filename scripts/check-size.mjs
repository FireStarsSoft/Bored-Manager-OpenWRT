/**
 * Structural rules for the main half, checked in CI.
 *
 * 1. No file over `FAIL_LINES`, counted by every line terminator the language
 *    has (`countLines`), not by LF alone. The module was one 3,500-line file
 *    and two 1,700-line ones; every bug fix in them started with a hunt. The
 *    point of the split is that it stays split, and nothing enforces that
 *    except a number that fails a build. Every `agent/contract/*.gen.ts` file
 *    (T03 generates these) additionally answers to `CONTRACT_GEN_FAIL_LINES`,
 *    a second ceiling with its own allowlist that stays empty forever - a
 *    generated contract file has no legitimate reason to outgrow it, so
 *    nothing added to `OVERSIZE_ALLOWED` below can excuse one.
 * 2. Every cross-folder import targets a folder's barrel, never a file
 *    inside it. That is what lets a folder be rearranged without touching a
 *    single call site - which is exactly how the split was performed. A
 *    folder is the whole directory path up to the file, not just its first
 *    segment: `agent/contract/` is one folder two levels deep, and a sibling
 *    import inside it, or an outside import of its own `index.ts`, is a
 *    barrel entrance exactly like any one-level folder's.
 * 3. A folder may only import a folder ranked at or below it in the app-side
 *    layer map (`openwrt/README.md#Code map`): runtime > domains > probe >
 *    shared. That prose rule is the one `openwrt/README.md#Code map` says
 *    is "not machine-checked" - this is what makes it one. Every loose
 *    top-level `*.ts` file ranks `shared`: `openwrt/README.md#Code map` files it
 *    in the very parenthetical that lists `agent/`, `uci/`, `store/` and
 *    `config/` ("...and the loose `*.ts` files, which may import each
 *    other)") - it is not outside the map, just filed at the bottom of it
 *    same as those four folders, and checked the same way in both
 *    directions: as the importer (a loose file reaching into a `domains/` or
 *    `runtime/` folder fails, exactly as `agent/` would) and as the import
 *    target (nothing above `shared` is forbidden from importing one, because
 *    `shared` is the floor - the comparison still runs rather than being
 *    skipped, so a future reshuffle of `LAYERS` cannot silently stop meaning
 *    that).
 * 3a. Equal rank is not a free pass inside `domains`. `openwrt/README.md#Code map`
 *    says `pppoe/` "contains no mention of `wanbind/` and vice versa,
 *    and neither knows `service/` exists", and the same section says `scan/` and
 *    `capacity/` are one-way - "nothing imports either back". Rank alone
 *    cannot say that: six domain folders share one rank, so the ranking
 *    passes `pppoe/ -> wanbind/` and `wanbind/ -> scan/` in both directions.
 *    `siblingsIsolated` on the `domains` layer is what actually checks it:
 *    inside that layer no folder may import another, and `runtime/container.ts`
 *    stays the one place where two domains meet (`openwrt/README.md#Code map`).
 *    The `shared` layer is deliberately NOT isolated - the same
 *    README section grants `agent/`, `uci/`, `store/`, `config/` and the loose
 *    files leave to import each other. Rule 3c does not reach this rule: a
 *    type-only import of a sibling domain is still the mention the README says
 *    is not there, and `tsc` erasing the edge does not un-couple the two
 *    folders for anyone reading, moving or testing one of them.
 * 3b. Two named exceptions carry a real upward edge each loose file cannot do
 *    its job without, spelled out in `LOOSE_FILE_UPWARD_EXCEPTIONS` rather
 *    than left as a silent skip: `openwrt/main/index.ts` is the composition
 *    root and wires up `./runtime`; `openwrt/main/requirements.ts` is the one
 *    place every method's capability gate is named
 *    (`openwrt/README.md#What each control needs`) and states each gate by
 *    calling `./probe`'s own capability checks (`hasPoolDaemon`, `featureApi`,
 *    ...) rather than re-describing them - restating that logic in
 *    requirements.ts's own words instead is the very duplication the same
 *    section ("A requirement is worded in exactly one place") says the file exists to prevent. The carve-out admits the two
 *    spellings that do nothing but BIND the target to a local name - `import
 *    ... from` and `import x = require('...')` - and nothing else, deliberately:
 *    `export ... from './runtime'` in index.ts would republish the whole
 *    runtime barrel through a `shared`-rank module, and every shared-rank file
 *    may import a loose file - so one legal hop would hand `runtime/` to
 *    `agent/`, `uci/`, `store/` and `config/` alike, converting a two-file
 *    exception into a module-wide channel. `export import rt =
 *    require('./runtime')` republishes exactly the same way and is classified
 *    as an `export` edge for exactly that reason (it spent a round classified
 *    as an `import`, which let the one republishing spelling the carve-out
 *    could not see straight through it). A dynamic `import()` is refused
 *    because the exception is for the composition root's static wiring, not a
 *    general licence; a bare `require('./runtime')` call is refused because
 *    its value can be exported straight out of the expression it sits in
 *    (`export const rt = require('./runtime')`), leaving this gate no
 *    statement to refuse. Both files use a plain `import { ... } from` today
 *    and neither needs more, so the tighter rule costs nothing and closes all
 *    four.
 * 3c. A whole-statement `import type .. from` (or `export type .. from`) is
 *    exempt from rules 3 and 3b - and from those two only, never from the
 *    barrel rule, the sibling rule 3a or anything the gate refuses outright:
 *    `agent/` reaching up to `import type { AgentCapability }
 *    from '../probe'` (`client.ts`, `tune.ts`, `types.ts`, `wanbind-api.ts`)
 *    is a shape reused across a rank boundary, not a runtime edge - `tsc`
 *    erases the statement, so there is nothing left at runtime for "upward"
 *    to mean. The exemption is a property of THE STATEMENT, never of the
 *    specifier: `scanImports` returns one record per import/export statement
 *    carrying that statement's own `typeOnly` flag, and each record is judged
 *    alone. Keying it on the specifier string instead - a `Set` of "modules
 *    this file type-imports" - meant one `import type ... from '../probe'`
 *    anywhere in a file made every runtime `import ... from '../probe'` in
 *    the same file invisible, which is exactly how four real files became
 *    open channels from `agent/` up to `probe/`. A statement with an inline
 *    modifier (`import { type A, b } from`) is NOT type-only: it still imports
 *    the module at runtime. Neither is `import { type A } from` - under
 *    `verbatimModuleSyntax` tsc keeps that statement's side effect - so only
 *    the whole-statement form counts. That distinction is no longer a regex's
 *    opinion: it is `importClause.isTypeOnly` on the parsed node, false for
 *    both inline forms and true only for the real one, so a MIXED statement
 *    reads as exactly what it is instead of being approximated.
 * 3d. EVERY spelling that makes the compiler resolve a module is an edge, and
 *    rules 2, 3, 3a and 3b are applied to all of them alike: `import ... from`,
 *    `export ... from`, `import x = require('...')`, `export import x =
 *    require('...')`, `import('...')`, a type-position `import('...')` - and a
 *    plain `require('...')` call, which is the one that had no branch at all.
 *    `require` is a global here (`tsconfig.json` types `node`), so a call to it
 *    needs no declaration; esbuild resolves it through the same scope guard as
 *    an `import` and inlines the target, and `vendor/module-compiler.ts`'s
 *    post-check looks for a dynamic `import(` only, which `require(` does not
 *    match. So `const rt = require('../runtime')` used to walk past the layer
 *    rule, the sibling rule and the barrel rule at once, and the bundle it
 *    produced shipped. A call whose callee is the identifier `require` - after
 *    `bareCallee` peels off the wrappers the compiler erases, because
 *    `(require)(...)`, `(require as any)(...)`, `require!(...)` and
 *    `(<any>require)(...)` all bundle the target too - is an edge of kind
 *    `require`; a member call (`require.resolve(...)`, `foo.require(...)`) or
 *    a call through an alias is not that identifier, and esbuild pulls nothing
 *    in for any of them, so neither does this.
 *
 * What the gate refuses rather than guesses at, because a check that silently
 * skips what it cannot read is worse than no check:
 *
 * 4. An UNRANKED folder is a failure, not a skip. `LAYERS` used to be a closed
 *    list read only when a lookup happened to hit, so a brand-new folder under
 *    `openwrt/main/` was skipped in BOTH directions - it could import
 *    `runtime/` and be imported by `agent/` while this script still printed
 *    "every import at or below its own rank". `assertLayerMapCovers` now
 *    demands the map and the disk agree exactly: every top-level directory
 *    must be ranked, and every folder named in `LAYERS` must exist.
 * 5. Every file the shipped compiler can resolve is walked.
 *    `vendor/module-compiler.ts:23-24` resolves `.ts`, `.tsx`, `.js`, `.mjs`, `.jsx` (and
 *    `.json` as data); this used to walk `.ts` only, so a `.tsx`, `.js` or
 *    `.mjs` file under `main/` was compiled and shipped without ever being
 *    line-counted or layer-checked. `SOURCE_EXTENSIONS` mirrors that resolver
 *    list and every one of them gets the full ruleset. The alternative - "walk
 *    .ts and assert nothing else exists" - was rejected because it forbids a
 *    file the compiler is perfectly happy to build; this way the rules simply
 *    follow the compiler. Any OTHER file under `main/` is still refused by
 *    name: `main/` is source the app compiles whole, and a file this gate
 *    cannot classify is a file it cannot vouch for.
 * 6. A dynamic `import()` - or a `require()` - whose specifier is not a plain
 *    string literal - a template literal, a concatenation, a variable - is
 *    refused. It cannot be resolved statically, so both the barrel rule and
 *    the layer rule are blind to it; refusing is the only honest answer. Same
 *    for a file that does not PARSE, and for a node carrying a module
 *    specifier `scanImports` has no branch for: see its own comment for why
 *    the parser replaced three rounds of regexes, and why the old "sweep the
 *    raw text for specifiers the patterns missed" cross-check is gone rather
 *    than kept.
 * 7. Path case is compared against the real casing on disk. Windows and macOS
 *    both resolve `../Runtime` to `runtime/`, so a case-variant folder name
 *    used to sail past every folder lookup here while building fine. Targets
 *    are matched against sets built from `readdirSync`, and a case-insensitive
 *    near-miss fails by name. So does a relative import that resolves to
 *    nothing at all.
 * 8. A folder and a file may not share a name (`probe/` and `probe.ts`). The
 *    compiler resolves the file, this gate would read the folder, and the
 *    barrel rule falls open in the gap - see the comment on `dirTargets`.
 * 9. A `/// <reference path="..." />` is refused. `tsc` honours it - the file
 *    it names joins the program - so it is a real compile-time edge, but it
 *    names a FILE PATH rather than a module specifier, so the barrel rule and
 *    the layer map have nothing to read it with. It is also not a node:
 *    `ts.forEachChild` never sees one, it lives on `tree.referencedFiles`, so
 *    the completeness branch at the bottom of `scanImports` cannot catch it
 *    either. `main/` is 113 TypeScript files that name their dependencies with
 *    import statements; refusing the one spelling this gate cannot rank costs
 *    nothing and is honest.
 * 10. `openwrt/` is hashed byte for byte on the way to the router, so it must
 *    be LF throughout - and BOTH spellings of a stray CR are named, because
 *    the second one is not a tidiness rule. A file whose statements are
 *    separated by a lone CR is one "line" to anything that splits on LF: 5,000
 *    statements and 127 KB counted as ONE line and passed the 600-line
 *    ceiling with room to spare, while `tsc`, `esbuild` and every editor
 *    read it as 5,000 lines. `countLines` therefore splits on every terminator
 *    the language has (rule 1) and a lone CR fails on its own account.
 *
 * The allowlists below must be empty when this merges. They exist so a step
 * can be landed with one known exception named out loud rather than silently
 * - except `CONTRACT_GEN_OVERSIZE_ALLOWED`, which is not a landing strip:
 * it stays empty, full stop.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/**
 * `--root <dir>` points the whole gate at another tree that has an
 * `openwrt/main/` in it. `npm run size` passes nothing and checks the repo;
 * the flag exists so `tests/unit/openwrt-layer-gate.test.ts` can run THIS
 * file - not a copy of it - against a fixture tree holding one attack, which
 * is the only way the frozen attacks test the gate that actually ships. A run
 * with the flag says so in its last line, so a fixture's `ok` can never be
 * mistaken for the repo's.
 */
const rootFlag = process.argv.indexOf('--root')
const ROOT = rootFlag === -1 ? REPO : resolve(process.argv[rootFlag + 1] ?? '')
const MAIN = join(ROOT, 'openwrt', 'main')

const WARN_LINES = 400
const FAIL_LINES = 600
const CONTRACT_GEN_FAIL_LINES = 600
/** Files answering to CONTRACT_GEN_FAIL_LINES: under this folder, and `.gen.ts`. */
const CONTRACT_GEN_DIR = 'openwrt/main/agent/contract/'

/**
 * Every extension the module compiler resolves, including JSON data. JSON
 * must parse strictly, obey the byte/line rules and receive the same incoming
 * barrel/layer checks; it contains no executable import edges of its own.
 */
const SOURCE_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.json']

/** Paths (repo-relative, forward slashes) allowed past FAIL_LINES. Keep empty. */
const OVERSIZE_ALLOWED = []
/** Deep imports allowed past the barrel rule. Keep empty. */
const DEEP_IMPORT_ALLOWED = []
/** Contract-gen files allowed past CONTRACT_GEN_FAIL_LINES. Never add to this. */
const CONTRACT_GEN_OVERSIZE_ALLOWED = []

/**
 * The folder-to-layer map behind rule 3, as data (`openwrt/README.md:2241-
 * 2247`). Order is rank: index 0 outranks index 1, and so on. A file's own
 * folder and an import's target folder are both classified by the first
 * path segment under `openwrt/main/` - `agent/contract/` ranks with `agent/`
 * (`shared`), same as every other file two levels under it would.
 *
 * `siblingsIsolated` is rule 3a: within that layer, one folder may not import
 * another at all. It is on for `domains` because the README says those folders
 * do not know each other, and off for `shared` because the README says those
 * ones may. The map must cover every top-level folder on disk exactly - see
 * `assertLayerMapCovers`.
 */
const LAYERS = [
  { name: 'runtime', folders: ['runtime'], siblingsIsolated: false },
  {
    name: 'domains',
    folders: ['service', 'pppoe', 'wanbind', 'scan', 'capacity', 'setup'],
    siblingsIsolated: true
  },
  { name: 'probe', folders: ['probe'], siblingsIsolated: false },
  { name: 'shared', folders: ['agent', 'uci', 'store', 'config'], siblingsIsolated: false }
]
const LAYER_RANK = {}
for (let rank = 0; rank < LAYERS.length; rank++) {
  for (const folder of LAYERS[rank].folders) LAYER_RANK[folder] = rank
}
const SHARED_RANK = LAYERS.findIndex((layer) => layer.name === 'shared')

/**
 * The two loose files allowed one real upward edge each, named here so the
 * exception reads as a decision instead of a gap (rule 3b, above). Every
 * other loose top-level source file ranks `shared` with no exception, and the
 * exemption covers a static `import ... from` only - never `export ... from`,
 * never `import()`.
 */
const LOOSE_FILE_UPWARD_EXCEPTIONS = [
  // The module entry point wires the object graph together; nothing else in
  // openwrt/main/ has a reason to import runtime/ at all.
  { path: 'openwrt/main/index.ts', targetFolder: 'runtime' },
  // The one place every method's capability gate is named states each gate
  // by calling probe/'s own checks (`openwrt/README.md#What each control needs`)
  // - restating that logic here instead is the duplication the same section
  // says requirements.ts exists to prevent.
  { path: 'openwrt/main/requirements.ts', targetFolder: 'probe' }
]

/**
 * How a refused upward edge from one of those two files is described (rule
 * 3b). Keyed on the edge kind, because the carve-out turns on the SPELLING:
 * `import` - the only kind that reaches an exempt target legally - never gets
 * here. A kind with no entry still produces a sentence rather than
 * "undefined", so adding an edge kind to `scanImports` cannot quietly wreck
 * this message.
 */
const UPWARD_VERB = {
  export: 're-exports',
  dynamic: 'dynamically imports',
  require: 'requires'
}
const UPWARD_WHY = {
  export:
    'it republishes the target through a shared-rank module, and every shared-rank file may import a loose one - so one legal hop hands that folder to agent/, uci/, store/ and config/ alike',
  dynamic:
    "it defers the edge past every static check, and the carve-out is for the composition root's static wiring, not a general licence",
  require:
    'its value can be exported straight out of the expression it sits in (`export const rt = require(...)`), leaving no statement here for this gate to refuse'
}

// The separator `path.*` hands back on Windows, spelled by code point so this
// file never has to contain a lone backslash. It used to have a second job -
// tracking escapes while a hand-written masker walked strings and regex
// literals - and the parser took that one away.
const BACKSLASH = String.fromCharCode(92)
const fwd = (path) => path.split(BACKSLASH).join('/')
const rel = (file) => fwd(relative(ROOT, file))
/** `main`-relative, forward slashes, with `main/` itself spelled `.`. */
const mainRel = (file) => fwd(relative(MAIN, file)) || '.'
const extensionOf = (name) => {
  const dot = name.lastIndexOf('.')
  return dot <= 0 ? '' : name.slice(dot)
}

/**
 * Every line terminator the language has, which is exactly the set
 * TypeScript's own line map counts: LF, CR, CRLF, U+2028 and U+2029 - and not
 * U+0085, which `isLineBreak` deliberately excludes. Counting on LF alone
 * (rule 10) let a 5,000-statement file separated by lone CRs read as one line.
 * Anything this splits on is a line here, so a line number in a failure below
 * cannot drift from the line numbers `tsc` reports in the failures below.
 */
const LINE_TERMINATOR = /\r\n|[\n\r\u2028\u2029]/
/** A CR that is not the first half of a CRLF - the lone-CR half of rule 10. */
const LONE_CR = /\r(?!\n)/
const countLines = (source) => {
  const pieces = source.split(LINE_TERMINATOR)
  // A file ending in a terminator has an empty last piece; that is not a line.
  return pieces.length - (pieces[pieces.length - 1] === '' ? 1 : 0)
}

const failures = []
const warnings = []

/**
 * Everything under `main/`, in one pass: the source files to check, the
 * directories that count as barrel entrances, and any file whose extension
 * this gate has no rule for (rule 5).
 */
function walk(dir, found = { sources: [], dirs: [], foreign: [] }) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) {
      found.dirs.push(full)
      walk(full, found)
    } else if (SOURCE_EXTENSIONS.includes(extensionOf(entry.name))) {
      found.sources.push(full)
    } else {
      found.foreign.push(full)
    }
  }
  return found
}

/**
 * How to name a specifier that is not a plain string literal. `ts.SyntaxKind`
 * reverse-maps to whichever alias the enum declared last - a template literal
 * comes back as "FirstTemplateToken" - and a person reading a failed build
 * should not have to know that.
 */
const SPECIFIER_KINDS = new Map([
  [ts.SyntaxKind.NoSubstitutionTemplateLiteral, 'a template literal'],
  [ts.SyntaxKind.TemplateExpression, 'a template literal'],
  [ts.SyntaxKind.Identifier, 'a variable'],
  [ts.SyntaxKind.PropertyAccessExpression, 'a property'],
  [ts.SyntaxKind.ElementAccessExpression, 'a property'],
  [ts.SyntaxKind.BinaryExpression, 'a concatenation'],
  [ts.SyntaxKind.CallExpression, 'a call'],
  [ts.SyntaxKind.ConditionalExpression, 'a conditional'],
  [ts.SyntaxKind.AsExpression, 'a cast'],
  [ts.SyntaxKind.SatisfiesExpression, 'a cast'],
  [ts.SyntaxKind.TypeAssertionExpression, 'a cast'],
  [ts.SyntaxKind.NonNullExpression, 'a non-null assertion'],
  [ts.SyntaxKind.ParenthesizedExpression, 'a parenthesised expression']
])
const specifierKind = (node) =>
  SPECIFIER_KINDS.get(node.kind) ?? `a ${ts.SyntaxKind[node.kind]} node`

/**
 * Wrappers that leave nothing behind them once the compiler is done - `(x)`,
 * `x as T`, `x satisfies T`, `<T>x`, `x!` - listed by kind rather than by
 * `ts.isAsExpression`-style helper so a renamed helper cannot quietly shrink
 * the set. `bareCallee` peels them off a call's callee before it is compared
 * to `require`, because `(require)('../runtime')`, `(require as any)(...)`,
 * `require!(...)` and `(<any>require)(...)` are all the same call to esbuild -
 * every one of them was checked, and every one bundles the target - and a
 * check that only recognises the naked identifier is a check with four
 * spellings of the same hole in it. Every wrapper here carries `expression`.
 */
const ERASED_WRAPPERS = new Set([
  ts.SyntaxKind.ParenthesizedExpression,
  ts.SyntaxKind.AsExpression,
  ts.SyntaxKind.SatisfiesExpression,
  ts.SyntaxKind.TypeAssertionExpression,
  ts.SyntaxKind.NonNullExpression
])
const bareCallee = (expression) => {
  let node = expression
  while (ERASED_WRAPPERS.has(node.kind) && node.expression !== undefined) node = node.expression
  return node
}

/**
 * `ScriptKind` per extension, so the parser reads each file the way the
 * compiler will: generics in a `.tsx` file parse differently from a `.ts`
 * one, and getting that wrong would report a parse error on a good file.
 * `.mjs` is JavaScript to the parser; the extension only tells Node how to
 * load it.
 */
const SCRIPT_KINDS = {
  '.ts': ts.ScriptKind.TS,
  '.tsx': ts.ScriptKind.TSX,
  '.js': ts.ScriptKind.JS,
  '.jsx': ts.ScriptKind.JSX,
  '.mjs': ts.ScriptKind.JS
}

/**
 * One record per module edge in a file: `{ spec, typeOnly, kind }`, where
 * `kind` is `import` (`import ... from`, a bare side-effect `import '...'`, or
 * `import x = require('...')`), `export` (`export ... from`) or `dynamic`
 * (`import(...)` in an expression). `problems` holds every edge the gate can
 * see but cannot read, and each one fails the build (rules 5-6).
 *
 * This reads the compiler's own syntax tree - `ts.createSourceFile` plus
 * `ts.forEachChild` - and every fact it needs is a node property:
 *
 *   ImportDeclaration       `moduleSpecifier`, and `importClause.isTypeOnly`
 *                           for the whole-statement `import type` form
 *   ExportDeclaration       `moduleSpecifier` (absent on a local
 *                           `export { x }`), `isTypeOnly`
 *   ImportEqualsDeclaration `moduleReference.expression` - the `require()`
 *                           form, which no `from`-shaped pattern can see
 *   CallExpression whose `expression.kind` is `ImportKeyword` - the dynamic
 *                           form; its argument either IS a StringLiteral node
 *                           or the gate refuses it (rule 6)
 *   ImportTypeNode          `import('x').T` in a type position - `tsc` erases
 *                           it whole, so it is a type-only edge, not a
 *                           dynamic one
 *
 * The three rounds of attacks that preceded this all had one shape: the
 * scanner was regexes over a hand-written mask of strings, comments, template
 * literals and regex literals, and each attack was a new way to confuse that
 * mask - the last one could make a `/` that is really a division blank a real
 * `import` statement, hiding it from every rule at once. A comment, a string,
 * a template and a regex literal are simply not nodes, so that entire class is
 * gone rather than patched. What replaces the old "sweep the text for
 * specifiers this scanner missed" cross-check is stricter and does not need
 * the text at all: a file with ANY parse error is refused outright (the tree
 * after error recovery is a guess, and a guess cannot enumerate imports), the
 * walk is `ts.forEachChild`, which is the compiler's own exhaustive child
 * visitor, and any node carrying a `moduleSpecifier` that this function did
 * not classify is refused by name. A raw lexical sweep is deliberately NOT
 * kept alongside: a scanner cannot tell a division from a regex literal
 * without a parser, so it would re-introduce the very ambiguity the parser
 * removes.
 */
function scanImports(path, source) {
  const statements = []
  const problems = []
  if (extensionOf(path) === '.json') {
    try {
      JSON.parse(source)
    } catch {
      problems.push('does not parse as strict JSON data')
    }
    return { statements, problems }
  }
  const kind = SCRIPT_KINDS[extensionOf(path)]
  const tree = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, kind)

  const diagnostics = tree.parseDiagnostics
  if (!Array.isArray(diagnostics)) {
    problems.push(
      `TypeScript ${ts.version} did not report a parse-diagnostic list for this file, so this gate cannot tell a clean parse from a recovered one - it will not enumerate imports out of a tree it cannot vouch for`
    )
    return { statements, problems }
  }
  if (diagnostics.length) {
    const first = diagnostics[0]
    const line = tree.getLineAndCharacterOfPosition(first.start ?? 0).line + 1
    const more = diagnostics.length > 1 ? `, and ${diagnostics.length - 1} more` : ''
    problems.push(
      `does not parse: ${ts.flattenDiagnosticMessageText(first.messageText, ' ')} (line ${line}${more}) - after a parse error the tree is whatever error recovery guessed at, and an import statement can be missing from it; fix the syntax`
    )
    return { statements, problems }
  }

  // Rule 9. A `/// <reference path="..." />` is not a node - it never reaches
  // `visit` and the completeness branch there cannot see it - so it is read
  // off the source file itself and refused by name.
  for (const reference of tree.referencedFiles ?? []) {
    const line = tree.getLineAndCharacterOfPosition(reference.pos).line + 1
    problems.push(
      `the /// <reference path="${reference.fileName}" /> on line ${line} is an edge tsc honours - the file it names joins the program - but it spells a file path rather than a module specifier, so neither the barrel rule nor the layer map can rank it; name the module with an import statement instead`
    )
  }

  const lineOf = (node) => tree.getLineAndCharacterOfPosition(node.getStart(tree)).line + 1
  const record = (node, specifier, typeOnly, edge, how) => {
    if (!ts.isStringLiteral(specifier)) {
      problems.push(
        `the module specifier on line ${lineOf(node)} is ${specifierKind(specifier)}, not a plain string literal, so neither the barrel rule nor the layer map can read it; name the module with one literal`
      )
      return
    }
    statements.push({ spec: specifier.text, typeOnly, kind: edge, how })
  }

  const visit = (node) => {
    if (ts.isImportDeclaration(node)) {
      // No `importClause` at all is the bare side-effect form, `import 'x'`.
      // `isTypeOnly` on the clause is the whole-statement `import type` and
      // nothing else: `import { type A, b }` and even `import { type A }`
      // leave it false, which is right - under `verbatimModuleSyntax` tsc
      // keeps that statement and its side effect (rule 3c).
      record(
        node,
        node.moduleSpecifier,
        Boolean(node.importClause?.isTypeOnly),
        'import',
        'import ... from'
      )
    } else if (ts.isExportDeclaration(node)) {
      // `export { x }` with no specifier re-exports nothing; there is no edge.
      if (node.moduleSpecifier) {
        record(node, node.moduleSpecifier, Boolean(node.isTypeOnly), 'export', 'export ... from')
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      // `import x = require('./y')`. `import x = A.B` aliases something
      // already imported and is not an edge of its own.
      //
      // The `export` modifier decides the kind, and it decides everything:
      // `import rt = require('./runtime')` only binds a local name, so rule 3b
      // may read it exactly as it reads a plain `import ... from`, but `export
      // import rt = require('./runtime')` REPUBLISHES the target through this
      // file - a consumer of index.ts reads `rt` straight out of the bundle,
      // which is the whole thing rule 3b exists to stop. Classifying both as
      // `import` made this the one republishing spelling the carve-out let
      // through while refusing every other.
      if (ts.isExternalModuleReference(node.moduleReference)) {
        const republishes = (node.modifiers ?? []).some(
          (modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword
        )
        record(
          node,
          node.moduleReference.expression,
          Boolean(node.isTypeOnly),
          republishes ? 'export' : 'import',
          republishes ? "export import x = require('...')" : "import x = require('...')"
        )
      }
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const argument = node.arguments[0]
      if (argument === undefined) {
        problems.push(
          `the dynamic import on line ${lineOf(node)} names no module at all, so this gate cannot resolve it`
        )
      } else if (!ts.isStringLiteral(argument)) {
        // A template literal, a concatenation, a variable, a cast: it cannot
        // be resolved here, so it is refused rather than skipped (rule 6). A
        // template with no substitutions is refused with the rest - it is a
        // different node, and "sometimes a template is fine" is not a rule a
        // reader can apply.
        problems.push(
          `dynamic import(${source
            .slice(argument.getStart(tree), argument.end)
            .trim()
            .slice(0, 60)}) on line ${lineOf(node)} - the specifier is ${specifierKind(argument)}, not a plain string literal, so neither the barrel rule nor the layer map can read it; import the barrel statically, or name the module with one literal`
        )
      } else {
        record(node, argument, false, 'dynamic', 'import()')
      }
    } else if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(bareCallee(node.expression)) &&
      bareCallee(node.expression).text === 'require'
    ) {
      // Rule 3d. `require` is a global here and esbuild inlines what it names,
      // so this is a module edge in every sense that matters - it just carries
      // no `from`, which is why no branch above and no pattern before them
      // could see it. The callee is read through `bareCallee`, so every
      // erased wrapper that hides the identifier without changing the call -
      // `(require)(...)`, `(require as any)(...)`, `require satisfies T`,
      // `require!(...)`, `(<any>require)(...)` - is the same edge here as it is
      // to esbuild.
      // Only that identifier counts: `require.resolve(...)`, `foo.require(...)`
      // and an alias bound to `require` first are property accesses or other
      // names, and none of them pulls a module into the bundle (checked).
      const argument = node.arguments[0]
      if (argument === undefined) {
        problems.push(
          `the require() call on line ${lineOf(node)} names no module at all, so this gate cannot resolve it`
        )
      } else if (!ts.isStringLiteral(argument)) {
        // Refused exactly as an unreadable dynamic import is (rule 6): an
        // edge whose specifier cannot be read is an edge that cannot be
        // ranked, and skipping one is how this whole spelling got through.
        problems.push(
          `require(${source
            .slice(argument.getStart(tree), argument.end)
            .trim()
            .slice(0, 60)}) on line ${lineOf(node)} - the specifier is ${specifierKind(argument)}, not a plain string literal, so neither the barrel rule nor the layer map can read it; import the barrel statically, or name the module with one literal`
        )
      } else {
        record(node, argument, false, 'require', 'require()')
      }
    } else if (ts.isImportTypeNode(node)) {
      // `let x: import('./probe').Thing`. tsc erases the whole annotation, so
      // this is a type-only edge under rule 3c - and it is still a mention, so
      // rule 3a and the barrel rule apply to it like any other.
      const argument = node.argument
      if (ts.isLiteralTypeNode(argument) && ts.isStringLiteral(argument.literal)) {
        record(node, argument.literal, true, 'import', "import('...') in a type position")
      } else {
        problems.push(
          `the type-position import on line ${lineOf(node)} does not name one plain string literal, so this gate cannot resolve it`
        )
      }
    } else if (node.moduleSpecifier !== undefined) {
      // Completeness: a node kind carries a module specifier and none of the
      // branches above claimed it - a hole in this function, or syntax newer
      // than it is. Say so rather than drop the edge on the floor.
      problems.push(
        `line ${lineOf(node)} is a ${
          ts.SyntaxKind[node.kind]
        } carrying a module specifier, which this gate has no rule for - teach scanImports about it rather than leaving the import unchecked`
      )
    }
    ts.forEachChild(node, visit)
  }
  ts.forEachChild(tree, visit)
  return { statements, problems }
}

/**
 * Rule 4. The layer map and the disk have to agree exactly, in both
 * directions, or the ranking below is quietly checking a subset of the module.
 */
function assertLayerMapCovers(dirs) {
  const top = dirs.map((dir) => mainRel(dir)).filter((dir) => !dir.includes('/')).sort()
  for (const folder of top) {
    if (LAYER_RANK[folder] === undefined) {
      failures.push(
        `openwrt/main/${folder}/ is not in the layer map - rank it in LAYERS (runtime > domains > probe > shared, openwrt/README.md:2241-2247) and say so in openwrt/README.md, or this gate cannot tell which imports it may make or receive`
      )
    }
  }
  for (const layer of LAYERS) {
    for (const folder of layer.folders) {
      if (!top.includes(folder)) {
        failures.push(
          `LAYERS ranks "${folder}" as ${layer.name}/ but openwrt/main/${folder}/ does not exist - drop it from the map or restore the folder`
        )
      }
    }
  }
}

// A mistyped --root would otherwise die inside readdirSync with a stack
// trace; the whole point of this gate is to say what is wrong in a sentence.
try {
  if (!statSync(MAIN).isDirectory()) throw new Error()
} catch {
  console.error(`FAIL  there is no openwrt/main/ under ${fwd(ROOT)} - nothing to check`)
  process.exit(1)
}

const found = walk(MAIN)
const files = found.sources.sort()

for (const foreign of found.foreign.sort()) {
  failures.push(
    `${rel(foreign)}: openwrt/main/ holds module source only, and this gate has no rule for a ${
      extensionOf(foreign) || 'extensionless'
    } file - move it out of main/, or give it a rule and add its extension to SOURCE_EXTENSIONS`
  )
}
assertLayerMapCovers(found.dirs)

/**
 * What a relative specifier is allowed to resolve to, built from the real
 * casing `readdirSync` reports (rule 7): `dirs` are barrel entrances, `modules`
 * are importable files spelled the way a specifier spells them (extension
 * optional). `byLower` turns a case-variant near-miss into a named failure
 * instead of a lookup that quietly finds nothing.
 *
 * Rule 8: a folder and a module may not share a name.
 * `vendor/module-compiler.ts:35-42` resolves the FILE first (`FILE_EXTENSIONS` before
 * `INDEX_EXTENSIONS`), so with both `probe.ts` and `probe/` on disk the
 * compiler builds `probe.ts` while this gate used to read `../probe` as a
 * barrel entrance - and a deep import into the file that "is" a folder here
 * passed the barrel rule for free. Both halves are closed: the ambiguity is a
 * failure by itself, and the lookup below resolves file-before-folder in the
 * compiler's own order so a tree that somehow keeps one is still ranked the
 * way it will actually be built.
 */
const dirTargets = new Set(['.', ...found.dirs.map((dir) => mainRel(dir))])
const moduleTargets = new Set()
for (const file of files) {
  const path = mainRel(file)
  moduleTargets.add(path)
  moduleTargets.add(path.slice(0, path.length - extensionOf(path).length))
}
for (const target of dirTargets) {
  if (target !== '.' && moduleTargets.has(target)) {
    failures.push(
      `openwrt/main/${target}/ and a file of the same name both exist - "${target}" is ambiguous: vendor/module-compiler.ts:35-42 resolves the file first while a barrel entrance here reads the folder, so a deep import into that file would pass the barrel rule; rename one of them`
    )
  }
}
const byLower = new Map()
for (const target of [...dirTargets, ...moduleTargets]) {
  if (!byLower.has(target.toLowerCase())) byLower.set(target.toLowerCase(), target)
}

for (const file of files) {
  const path = rel(file)
  const source = readFileSync(file, 'utf8')

  if (source.includes('\r\n')) {
    failures.push(`${path}: contains CRLF; openwrt/ is hashed byte-for-byte and must stay LF`)
  }
  // Rule 10's second half, and it is not a tidiness rule: a file whose
  // statements are separated by lone CRs is ONE line to anything that splits
  // on LF, which is how 5,000 statements and 127 KB once passed the ceiling
  // above while tsc, esbuild and every editor read them as 5,000 lines.
  if (LONE_CR.test(source)) {
    failures.push(
      `${path}: contains a lone CR (a U+000D with no LF after it); openwrt/ is hashed byte-for-byte and must stay LF - and a file that separates statements with CR alone reads as one line to anything splitting on LF, which is how it can carry any number of statements past the ${FAIL_LINES}-line ceiling`
    )
  }

  const lines = countLines(source)
  if (path.startsWith(CONTRACT_GEN_DIR) && path.endsWith('.gen.ts')) {
    if (lines > CONTRACT_GEN_FAIL_LINES && !CONTRACT_GEN_OVERSIZE_ALLOWED.includes(path)) {
      failures.push(
        `${path}: ${lines} lines, over the ${CONTRACT_GEN_FAIL_LINES}-line ceiling for a generated contract file - split the contract, not this file`
      )
    } else if (lines > WARN_LINES) {
      warnings.push(`${path}: ${lines} lines`)
    }
  } else if (lines > FAIL_LINES && !OVERSIZE_ALLOWED.includes(path)) {
    failures.push(`${path}: ${lines} lines, over the ${FAIL_LINES}-line limit - split it by behaviour`)
  } else if (lines > WARN_LINES) {
    warnings.push(`${path}: ${lines} lines`)
  }

  // The folder that owns this file, '.' for one directly under main/. A
  // loose top-level file has no folder but still ranks 'shared' (rule 3).
  const own = dirname(mainRel(file))
  const ownFolder = own === '.' ? null : own.split('/')[0]
  const ownRank = ownFolder === null ? SHARED_RANK : LAYER_RANK[ownFolder]

  const { statements, problems } = scanImports(file, source)
  for (const problem of problems) failures.push(`${path}: ${problem}`)

  for (const { spec, typeOnly, kind, how } of statements) {
    if (!spec.startsWith('.')) continue
    const target = mainRel(resolve(dirname(file), spec))

    if (target.startsWith('..')) {
      failures.push(
        `${path}: imports "${spec}", which resolves outside openwrt/main/ - nothing under main/ may reach past its own root`
      )
      continue
    }

    // File before folder, the order `vendor/module-compiler.ts:35-42` resolves
    // in (rule 8). The two sets cannot overlap without the ambiguity failure
    // above having fired, but the order still has to be the compiler's.
    const isModule = moduleTargets.has(target)
    const isDir = !isModule && dirTargets.has(target)
    if (!isDir && !isModule) {
      // Either a case-variant of something real - which Windows and macOS both
      // resolve, so it builds and ships while every folder lookup here misses
      // it (rule 7) - or a path that resolves to nothing at all.
      const real = byLower.get(target.toLowerCase())
      failures.push(
        real
          ? `${path}: imports "${spec}", but on disk that is "${real}" - the case does not match, which only builds because Windows and macOS ignore it; spell it exactly`
          : `${path}: imports "${spec}", which resolves to nothing under openwrt/main/ - this gate will not rank an import it cannot find`
      )
      continue
    }

    if (isDir) {
      // A folder importing another folder by its own path - the barrel
      // entrance - at any nesting depth. Only the layer direction is
      // checked; the barrel rule itself has nothing to say about it.
      const targetFolder = target.split('/')[0]
      const targetRank = LAYER_RANK[targetFolder]
      if (targetRank === undefined) {
        // assertLayerMapCovers already named the folder; refuse the edge too
        // rather than let an unranked target mean "fine".
        failures.push(
          `${path}: imports "${spec}", and ${targetFolder}/ has no rank in the layer map - an unranked folder is not a free pass; rank it in LAYERS`
        )
        continue
      }
      // Rule 3a, and for a type-only statement as much as any other: what
      // `openwrt/README.md#Code map` claims is that these folders contain no
      // MENTION of each other, and `import type { PppoePlan } from '../pppoe'`
      // is a mention. `tsc` erases the edge, not the coupling - the two
      // folders still cannot be read, moved or reasoned about apart. Rule 3c
      // exempts a type-only statement from the RANK rules below and from
      // nothing else.
      if (
        ownFolder !== null &&
        targetRank === ownRank &&
        targetFolder !== ownFolder &&
        LAYERS[ownRank].siblingsIsolated
      ) {
        failures.push(
          `${path}: imports "${spec}" - ${ownFolder}/ and ${targetFolder}/ are both ${LAYERS[ownRank].name}/ and do not know each other (openwrt/README.md:2249-2263); where two domains genuinely need each other they meet through the dependency object in runtime/container.ts`
        )
        continue
      }
      if (typeOnly) continue
      // The loose-file carve-out admits the two spellings that only BIND the
      // target - `import ... from` and `import x = require('...')`, both kind
      // `import` (rule 3b). Re-exporting it in any spelling, lazily importing
      // it, or calling `require` on it would each hand the target to
      // everything that imports this file.
      const exempt = LOOSE_FILE_UPWARD_EXCEPTIONS.some(
        (x) => x.path === path && x.targetFolder === targetFolder && kind === 'import'
      )
      const named = LOOSE_FILE_UPWARD_EXCEPTIONS.some(
        (x) => x.path === path && x.targetFolder === targetFolder
      )
      if (!exempt && named) {
        failures.push(
          `${path}: ${UPWARD_VERB[kind] ?? 'reaches'} "${spec}" - ${path}'s upward edge to ${
            targetFolder
          }/ is allowed as a statement that only binds it (\`import ... from\`, or \`import x = require('...')\`), and \`${how}\` is not one: ${
            UPWARD_WHY[kind] ?? 'the carve-out names those two spellings and this is not either of them'
          }`
        )
        continue
      }
      if (!exempt && ownRank !== undefined && targetRank < ownRank) {
        failures.push(
          `${path}: imports "${spec}" (${LAYERS[targetRank].name}/) from ${LAYERS[ownRank].name}/ - that runs the wrong way across the layer map (runtime > domains > probe > shared, openwrt/README.md:2241-2247)`
        )
        continue
      }
      continue
    }

    // `target` names a file. A top-level loose file is the only kind with no
    // folder to reach into: it ranks 'shared' under rule 3 and is checked like
    // any other cross-rank edge, not waved through. 'shared' is the floor of
    // the layer map so this can only ever fire if LAYERS is reordered, but it
    // runs the real comparison rather than skip so that stays true.
    const targetDir = dirname(target)
    if (targetDir === '.') {
      if (!typeOnly && ownRank !== undefined && SHARED_RANK < ownRank) {
        failures.push(
          `${path}: imports "${spec}" (${LAYERS[SHARED_RANK].name}/, a loose top-level file) from ${LAYERS[ownRank].name}/ - that runs the wrong way across the layer map (runtime > domains > probe > shared, openwrt/README.md:2241-2247)`
        )
      }
      continue
    }
    if (targetDir === own) continue
    if (DEEP_IMPORT_ALLOWED.includes(`${path} -> ${spec}`)) continue
    failures.push(
      `${path}: imports "${spec}", reaching inside ${targetDir}/ - import "${
        spec.split('/').slice(0, -1).join('/')
      }" and re-export it from that folder's index.ts instead`
    )
  }
}

// A run pointed somewhere else says so on every outcome, so no line below can
// be read as a verdict on the repo when it is a verdict on a fixture.
const where = ROOT === REPO ? '' : ` [--root ${fwd(ROOT)}]`

for (const line of warnings) console.log(`warn  ${line} (over ${WARN_LINES})`)
if (failures.length) {
  for (const line of failures) console.error(`FAIL  ${line}`)
  console.error(`\n${failures.length} structural problem(s) in openwrt/main/.${where}`)
  process.exit(1)
}
console.log(
  `ok    ${files.length} files in openwrt/main/ (${SOURCE_EXTENSIONS.join(
    ' '
  )}), parsed by TypeScript ${
    ts.version
  }, LF throughout, none over ${FAIL_LINES} lines counted by every line terminator, every top-level folder ranked, every specifier readable and spelled as it is on disk, every cross-folder import via a barrel, and every edge - import, export, import(), require() and import-equals alike - at or below its own rank with no import between two domains/ folders${where}`
)
