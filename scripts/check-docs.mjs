#!/usr/bin/env node
//
// check-docs.mjs - the citation gate. Reads `packages/docs/*.md`, every
// `//` and `/* ... */` comment of every `.uc` under `packages/` (including
// `packages/ci`) and every `.mjs` under `scripts/`, at the file's own line
// numbers, AND (third pass, O112) every string value inside
// `packages/contract/{bm.agent,bm.pppoe,bm.wanbind,enums}.json`, walked
// recursively - see "IN A CONTRACT FILE" below for why that pass exists and
// what it does differently. `--only <prefix>` (repeatable) restricts which
// code files the second pass looks at (the contract pass is four fixed files
// and ignores it); `--summary` prints refusal counts per rule and per file
// before the pass/fail verdict (after the notes and set-aside lines);
// `--docs-only` skips the code-comment pass AND the contract pass - both were
// unchecked before their own task landed, so one flag keeps meaning "just the
// prose". The comments were added at M6 (O40): the first scan refused about
// two thousand citations, T68 re-aimed or rewrote every one of them, and the
// scan became the default run the moment it was green - so the next
// line-number change that strands a comment is a red `npm run check`, not a
// hand sweep at the next milestone. (`--code` is still accepted and changes
// nothing.)
//
// WHAT THIS GATE CANNOT DO: it checks that a citation *resolves* - the file is
// there, the line is inside it, the anchor is defined - and it has no way to
// judge whether the line or the section it points at actually SUPPORTS the
// sentence citing it, so a green run means "every pointer lands somewhere",
// never "every claim is true".
//
// THIS WAS MEASURED, NOT ASSUMED (O33, closed here as a named limit rather
// than as work): a citation that is WRONG but still resolves was planted in
// three documents, and this gate, `check-layering.mjs`, `packages:check` and
// the whole teeth matrix all stayed green. No machine in this tree reads a
// cited line and asks whether it says what the sentence says, and none can:
// that is a reading, and the check for it is a person doing the reading.
// What stands in for it is a practice rather than a gate - every citation in
// the diff is opened and read at the refute step, which is how T30's second
// pass found and fixed 45 of them. Keeping the row open in the status table
// was keeping work nobody can do; the limit belongs here, where the next
// person to trust a green run meets it.
//
// WHAT IT DOES NOT LOOK AT, and how you can tell: every run prints a coverage
// line - how many citation-shaped spans it saw, how many of those it examined,
// and how many it decided were not citations at all. The ones it set aside are
// printed by name, so "clean" and "barely looked" are never the same output.
// A span is citation-shaped if it holds `:<digits>` or opens with `#`; it is a
// citation if the thing before the colon names a file (see "what names a file"
// below). `limit:500` in `every list verb is walked in limit:500 pages` is the
// shape without the substance: `limit` is no file, so the gate sets it aside
// and says so rather than counting it green or failing it.
//
// Nine refusals (five over prose, four added at M6 for O40/O15):
//
//   1. `file-missing`  - a cited path resolves to no file, and is not a
//                        registered lineage citation either (rule 5).
//   2. `line-past-eof` - a cited line or range runs past the end of that file.
//   3. `anchor-unknown`- `<doc>.md#<name>` names an anchor that document does not
//                        define (or defines more than once, which is worse: it
//                        would silently mean whichever the reader found first).
//   4. `md-by-line`    - a citation into another Markdown document written as a
//                        line number. This is the rule the other three exist to
//                        support. A line number into prose is a pointer that
//                        rots the moment either document is edited, silently and
//                        with nothing to notice: T09 wrote 683 citations, and a
//                        later edit to `packages/docs/layers.md` moved every one
//                        of the 30-odd pointers into it without touching a
//                        character of the documents doing the pointing. Code is
//                        different and keeps `file:line` - a reader of a claim
//                        about code needs the exact line to open, and rules 1
//                        and 2 make those checkable.
//   5. `bare-name`     - a bare filename, or a bare `:<N>` continuation, that
//                        the document itself has not pinned to exactly one
//                        path. See below; this is the rule that keeps the gate
//                        from checking a different file than the one the
//                        sentence names.
//   6. `cite-default-column` - a `<!-- cite-default: path -->` declaration that
//                        does not name the column it fills in for (O15).
//   7. `lineage-past-eof` - a citation into a file this refactor deleted (rule
//                        5 below), past the line count its registry entry
//                        records for the file as it last existed.
//   8. `deleted-file-exists` - a path `packages/ci/fixtures/deleted-files.json`
//                        registers as removed exists in the tree again; the
//                        registry entry is now wrong and must be fixed or
//                        removed, not silently trusted.
//   9. `registry-lines` - a registry entry leaves `lines` null with no
//                        `unbounded` sentence saying why no bound exists (rule 5).
//
// Citation forms understood, all of them inside backticks in the prose (or, by
// rule below, unbackticked in code comments too):
//
//   `path/to/file.uc:<line>`         one line
//   `path/to/file.uc:<line>-<line>`  a range
//   `path/to/file.uc:<line>,<line>`  two lines
//   `path/to/init.d/bm-agent:<line>` a file with no extension, named by full path
//   `:<line>-<line>`                 a continuation - the same file as the current
//                                    one (below)
//   `basename.uc:<line>`             a basename, resolved only against paths this
//                                    document has already named
//   `docs/<other>.md#table:edges`    an anchor, the only legal form into Markdown
//   `#<table:edges>`                 an anchor continuation - the same document as
//                                    the current one
//
// WHAT NAMES A FILE. Before checking a document (or code file) the gate reads
// it once and collects every backticked span that holds a `/` and resolves to
// a real file OR a registered lineage path (rule 5). A `name:120` whose `name`
// carries a known extension, or holds a `/`, or is the basename of one of those
// collected paths, is a citation; anything else with the shape of one is set
// aside and printed. That is why `.../init.d/bm-agent:<line>` and the `bm-agent:51`
// that follows it are both checked while `limit:500` is not, and why the
// decision depends only on what THIS document (or file) says - a file
// appearing elsewhere in the tree tomorrow cannot turn a word into a citation
// or a citation into a word.
//
// THE CURRENT FILE, which is what a continuation continues, is the last path
// the document NAMED before it, in reading order - a citation's path, or (in
// `packages/docs`, never in code - see below) a bare backticked path with a
// `/` in it, which a reader takes as a name just the same. A continuation uses
// that path verbatim and is never looked up again, so it cannot land on a
// different file that happens to share a basename: `parity.md:<line>` names
// `wanbind/events.ts:161-167` and its `:4-6` is checked against
// `openwrt/main/wanbind/events.ts`, not against the unrelated
// `openwrt/main/events.ts`. Inside a pipe table the current file is tracked per
// COLUMN - the method tables in `parity.md` are read down a column by eye, and
// `deviceRows` (`:159`) sits under `selectOptions` (`runtime/handlers.ts:158`)
// and means that same file - with a path on the citation's own line winning
// over the column, and `<!-- cite-default: path column=<header text> -->`
// standing in for a column that has named nothing. The `column=` half is load-
// bearing (O15): earlier this fell back for ANY column of ANY table after the
// declaration, which nothing in `parity.md` happened to exercise wrongly today
// but would the moment a different column opened with a bare continuation. The
// fallback is now read off the actual header cell of each table it serves -
// recomputed per table, forgotten (like `columnPath`) when a table ends - so a
// declaration written for the "method" column can never quietly answer for
// "where the call is" too. A document that leans on `cite-default` should say
// so in prose beside the declaration - a convention a reader cannot see is the
// same defect as a rotted line number.
//
// IN A CODE COMMENT (`--code`), the current file is scoped to ONE COMMENT
// BLOCK - a run of consecutive `//` lines, or one `/* */` block - not to the
// whole file, and a bare path mentioned in prose NEVER sets it (only an actual
// citation does). Measured and reproduced before this landed:
// `bm/api/fs.uc:53` names `packages/docs/layers.md` in
// plain descriptive prose, and the old (markdown) rule would have let that
// silently become "the current file", hijacking the unrelated :1801-1813
// etc. continuations two lines later onto a 1104-line document instead of
// `ucode-src/lib/fs.c`. The basename memory (`named`: basename -> the last full
// path this FILE spelled out for it) stays scoped to the whole file, same as a
// document - only the block-vs-document width of "current" differs.
//
// IN A CONTRACT FILE (O112) the third pass reads is not text but JSON:
// `packages/contract/{bm.agent,bm.pppoe,bm.wanbind,enums}.json`, walked
// recursively, every string value at any depth - `note`, `notes[]`,
// `emittedBy[]`, `renderedBy[]`, `labels.*.from` and `records.*.builtBy[]`
// today, and whatever key holds a string tomorrow, because the walk does not
// know field names, only that it is looking at a string. `README.md`'s
// example - `guard.uc:59-75` in a `note`, never sixty characters of path - is
// prose with no backticks around it, and until this pass existed that meant
// invisible: a `note` is rendered into `packages/docs/contract/*.md` as plain
// text, and this gate only ever looked for a backtick span. Measured 2026-09-16
// (the task that added this pass): four citations in `enums.json` pointed at
// deleted files or past EOF and nothing here had ever examined them - not this
// gate, not `check-contract.mjs`, nothing. A location in a failure or `aside`
// line from this pass is the JSON path of the string, not a line number
// (`methods.bindings.note`, `enums.poolAction.emittedBy[0]`) - a JSON file
// has no prose line for a reader to be pointed at the way a document does -
// with the file's own line number prepended when found cheaply (the string's
// own `JSON.stringify` form searched for in the raw text; unfound is rare
// enough on this file's one-key-per-line formatting to skip rather than work
// harder for).
//
// A citation inside a contract string needs no backticks either - the same
// kind of backtick-free citation a code comment already gets, above - but a
// contract string ALSO gets a bare `:NNN` CONTINUATION with no backticks,
// which neither a document nor a code comment does. `enums.json`'s own
// `poolMode.emittedBy` entry is written exactly this way: a full path and a
// line number, more sentence, then a second bare line number with nothing
// before it but a comma and a space - and the second one continues the file
// the first one named. That shape is real in this data (a `builtBy` or
// `emittedBy` list reads as a sentence, not as a table cell) and is the one
// piece of grammar this pass alone understands - deliberately narrow (a
// space, a `(` or a `,` immediately before the colon, a shaped-token
// lookahead after it, never a bare `:NNN` that merely follows some earlier
// `:NNN` in the SAME string) so that a reply shape spelled out in the same
// prose - a brace, an ok colon false, a removed colon zero - cannot be
// mistaken for a continuation of a citation three sentences earlier: nothing
// in "removed:0" has a space, a `(` or a `,` immediately before ITS colon, so
// the match never starts there. Unlike a document or a comment block, this
// continuation's "current file" is scoped to the ONE STRING - a `builtBy`
// entry and the `note` beside it are two separate sentences with no reason to
// share what file a bare `:NNN` in one of them would mean.
//
// THE BARE-NAME RULE HERE IS NARROWER than a document's. A bare basename
// resolves only against `citedFiles` (the map every contract object carries
// for exactly this - see `packages/contract/README.md` "citedFiles") or a
// full path the SAME JSON FILE has already spelled out earlier in document
// order, in either order tried - never against a sibling of whatever file a
// nearby citation happens to name, which a document's resolution would try.
// `enums.json` declares no `citedFiles` (nothing renders its citations into
// prose for a table to seed), so every bare basename it cites has to have
// been spelled out in full somewhere earlier in that same file - true of the
// data today, `wanbind.js`, `pppoe.js` and the rest are all named with a `/`
// in an `emittedBy` or `renderedBy` entry before any `note` or `labels.*.from`
// leans on the bare form. Otherwise the existing `bare-name` refusal fires,
// same rule, same message, because it is the same gap being closed either way.
//
// SET ASIDE, NOT FAILED: a version number, an IP, a time (`12:30`) - none of
// these carry the `.ext` a real citation's token needs, or the boundary
// character a bare continuation needs immediately before its colon, so the
// regexes this pass adds never see them as shaped at all; they do not even
// reach the coverage count as "examined and set aside" the way a document's
// `limit:500` does, because nothing about them says "this might be a file"
// before the resolver would have to say no. A citation into a reference
// clone - a line of vendored C source, checked the same as any other file -
// IS a citation (rule 4, below, applies here unchanged - a clone root missing
// from `.gitignore` still stops the whole run before either pass starts).
//
// A BARE BASENAME is resolved only against what the document (or file) has
// already put on the page: the last full path it spelled out for that basename
// (so `packages/bm-wanbind/files/usr/share/bm/bmwan.uc` spelled out first lets
// a later `bmwan.uc:35` resolve), the current file itself, a sibling in the current file's
// directory, the repo root, `openwrt/main/` (the convention `parity.md`
// declares in as many words), and - in a code comment only - `packages/ci/`,
// every `packages/*/files/usr/share/ucode/` and every one of those `bm/`
// subdirectories (rule 2), which is what resolves the `bm/api/x.uc`-style
// shorthand this codebase's own comments use. A contract string is narrower
// still (above) - no current-file sibling, no rule-2 extra bases, `citedFiles`
// or the page itself or nothing. There is deliberately NO index of
// the whole tree even with those extra bases: they are a fixed, small list of
// roots, not a search. If those rules leave nothing, or leave two different
// files, the gate refuses with `bare-name` and the document has to say which -
// one word of path, once.
//
// REFERENCE CLONES. `openwrt-src/`, `ucode-src/`, `luci-src/`, `netifd-src/`,
// `firewall4-src/`, `rpcd-src/` and `procd-src/` are vendored reference
// checkouts the router packages are written against - gitignored, and absent
// on CI (`.github/workflows/ci.yml` runs `npm run check` with none of them
// cloned). A citation whose path starts with one of these roots is checked
// exactly like any other when the directory happens to be present on this
// machine, and becomes an unchecked `note` - counted separately, never
// silently green - when it is not, the same treatment the two planning
// documents already got. Before doing anything else this gate reads
// `.gitignore` and refuses to run at all if any of the seven roots is missing
// from it: the whole point is that these directories are optional, and an
// optional directory that stopped being ignored would still exist on THIS
// machine while quietly vanishing from everyone else's, with nothing here to
// notice. This check runs on the plain docs-only default run too.
//
// DELETED FILES - LINEAGE CITATIONS (rule 5, O40). This refactor deleted real
// files by splitting them apart, and a comment written against the file that
// used to be there is not a typo - `packages/bm-agent/.../bm/agent/ctl/
// guard.uc:31` says outright that its header is `bm/guard.uc:1-24`, "carried
// over rather than summarised". `packages/ci/fixtures/deleted-files.json`
// registers every such path this tree's comments, documents or contract
// strings actually cite - the contract's own `note`s describe 2.5.0 as it
// stood before T43 split it apart, so `bm.agent.json` cites the pre-split
// `bm/guard.uc`, `bm/capacity.uc` and four more of theirs by name, and every
// one resolves here as a lineage citation, not a miss:
// `{ path, removedAt, lines, copies, movedTo }`, `lines` the LARGEST line
// count among the copies that survive (`git 8378ad0`, the 2.4.1-era commit;
// `archive 16af084`, the T43 tree; `archive t51-flat-pppoe`), since a citation
// may have been written against any of them. 2.5.0 was never committed, so
// where the file that ported one records a longer 2.5.0 copy the bound is that
// (`linesFrom` says where), and where nothing does `lines` is null and
// `unbounded` says why; a null `lines` with no `unbounded` sentence is refused
// (`registry-lines`) - an entry that checks nothing has to say so out loud.
// A citation that resolves - with the same bases as any other citation,
// including rule 2's extra ones - to a registered path is a LINEAGE CITATION:
// not `file-missing`, bounds-checked against `lines` when that is not null
// (refusal `lineage-past-eof`), counted on its own coverage line rather than
// folded into ordinary `file:line` citations. A registered path that exists in
// the tree again is refused (`deleted-file-exists`) - the registry entry is
// now a lie and has to be fixed or removed, not trusted. A missing target that
// is not registered stays plain `file-missing`, same as always.
//
// An anchor is defined by `<!-- table:NAME -->` or `<!-- anchor:NAME -->`
// anywhere in the target document, or by a heading whose text equals NAME once
// backticks and bold markers are stripped. A heading also answers to a prefix
// of its own text ending on a word boundary, so a heading prefix reaches
// that section without pasting the whole title -
// but only when exactly one heading matches, so the prefix can never be
// ambiguous.
//
// Project plans and progress logs are private and are not exempt citations.
// Public descriptions must resolve to this checkout or a named upstream
// reference. Missing public Markdown is a failure, including in CI.
//
// THE CODE-COMMENT LEXER is this file's own, not a call into
// `scripts/gen-api-docs.mjs`'s `lexUc`: that function tracks the same four
// modes (code/block/string/regex, the same regex-vs-divide heuristic) but only
// ever returns `/* */` BLOCK boundaries for jsdoc-export attachment - it never
// separates a `//` line comment at all, and returns no text for what it does
// find. `extractComments` below is modeled on the same mode machine (same
// known blind spot: a `${...}` inside a backtick template is not re-entered)
// but walks character-by-character to emit the actual TEXT of every `//` and
// `/* */` comment, per physical line, for both `.uc` and `.mjs` - ucode and
// JavaScript share the same comment/string/regex lexical shape closely enough
// that one lexer serves both; nothing here is TypeScript- or JSX-aware, which
// is fine because neither extension this flag reads is ever one.

import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs'
import { join, dirname, resolve as resolvePath, basename, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolvePath(dirname(fileURLToPath(import.meta.url)), '..')
const PLAN = resolvePath(ROOT, '..')
const DOCS_DIR = join(ROOT, 'packages', 'docs')

// Documents that live outside the checkout. Cited by bare filename or `../`.
const EXTERNAL = new Set()

// Extra roots a bare path is tried against, after the repo-relative one fails.
const APP_BASES = ['openwrt/main']

// Vendored reference checkouts (rule 4). Gitignored, absent on CI.
const REFERENCE_CLONES = ['openwrt-src', 'ucode-src', 'luci-src', 'netifd-src', 'firewall4-src', 'rpcd-src', 'procd-src']

const CODE_EXT = 'ts|tsx|mjs|cjs|js|uc|json|sh|c|h|mk|po|pot|css|html|yml|yaml|conf|init'
const MD_EXT = 'md|MD'
const HAS_EXT = new RegExp(`\\.(?:${CODE_EXT}|${MD_EXT})$`)
const IS_MD = new RegExp(`\\.(?:${MD_EXT})$`)

// One citation: a path-shaped token (or nothing, for a continuation) followed
// by `:lines`, or a path followed by `#<anchor>`. Matched inside a backticked
// span only, so prose that happens to contain a colon and a number is not a
// citation. The path token allows a file with no extension - the init scripts
// in `packages/*/files/etc/init.d/` are cited by line and have none - and
// `whatNamesAFile` below, not the regex, decides whether the token is a file.
const BACKTICKED = /`([^`\n]+)`/g
const PATHISH = '[A-Za-z0-9_./~+-]+'
const WITH_LINES = new RegExp(`^(${PATHISH}):(\\d+(?:\\s*[-,]\\s*\\d+)*)$`)
const CONTINUATION = /^:(\d+(?:\s*[-,]\s*\d+)*)$/
// A citation written without backticks. Deliberately narrower than
// `PATHISH`: the token must carry a file extension, so `12:30` and `§1.1`
// and `limit:500` cannot match, and only `:digits` / `#<anchor>` endings
// count. Anything looser turns prose into citations and the gate into noise.
const UNBACKTICKED = /(?:^|[\s(\[<"'])([A-Za-z0-9_.\/~+-]*\.[A-Za-z]{1,6}(?::\d+(?:\s*[-,]\s*\d+)*|#[A-Za-z0-9:._-]+))/g
const WITH_ANCHOR = new RegExp(`^(${PATHISH}\\.(?:${MD_EXT}))#(.+)$`)
const ANCHOR_CONTINUATION = /^#([A-Za-z0-9][^\n]*)$/
// A `:NNN` continuation with no backticks AND no `.ext` of its own - the
// shape only a contract string's prose uses (`config.uc:452 (fromSpec), :954
// (the gate)`; see the header's "IN A CONTRACT FILE"). The boundary character
// right before the colon is load-bearing: it is what keeps `{ ok:false,
// reason, removed:0, instance }`, a reply shape spelled out in the same
// prose, from reading as a continuation - `d:0` has no space, `(` or `,`
// immediately before its colon, so the match never starts there. Matched only
// when `spansOf` is called with `bareContinuation: true`; a document or a
// code comment never opts in, so this cannot turn a stray "12:30" anywhere
// else in the tree into a citation.
const BARE_CONTINUATION = /(?:^|[\s(,])(:\d+(?:\s*[-,]\s*\d+)*)(?=[\s).,;]|$)/g
const BARE_PATH = new RegExp(`^${PATHISH}$`)

// A span with the shape of a citation, whether or not it turns out to be one.
// Counted so the coverage line can say how much of that shape was examined.
function citationShaped(span) {
  if (span.includes('://')) return false
  return /:\s*\d/.test(span) || span.startsWith('#') || /\.(?:md|MD)#/.test(span)
}

// ------------------------------------------------------------ startup checks

// Rule 4: refuse to run at all if a reference-clone root has stopped being
// gitignored - see the header. Runs before anything else, docs-only or not.
function checkReferenceClonesIgnored() {
  let gi
  try {
    gi = readFileSync(join(ROOT, '.gitignore'), 'utf8')
  } catch {
    console.error('FAIL  .gitignore is missing - cannot confirm the reference-clone roots stay out of the tree')
    process.exit(1)
  }
  const lines = new Set(gi.split('\n').map((l) => l.trim()))
  const missing = REFERENCE_CLONES.filter((d) => !lines.has(d + '/'))
  if (missing.length) {
    console.error(`FAIL  .gitignore does not ignore: ${missing.map((d) => d + '/').join(', ')} - a reference-clone root must stay gitignored before this gate will treat citations into it as optional`)
    process.exit(1)
  }
}

const REGISTRY_REL = 'packages/ci/fixtures/deleted-files.json'
const REGISTRY_ABS = join(ROOT, REGISTRY_REL)
let REGISTRY = []
try {
  REGISTRY = JSON.parse(readFileSync(REGISTRY_ABS, 'utf8'))
} catch {
  REGISTRY = []
}
const REGISTRY_BY_PATH = new Map(REGISTRY.map((e) => [e.path, e]))

// Rule 5's other half: a registered path that exists again is a lie in the
// registry, not a citation problem - checked once, independent of citations.
function checkRegistryIntegrity() {
  if (!REGISTRY.length) return
  const rawLines = readFileSync(REGISTRY_ABS, 'utf8').split('\n')
  for (const entry of REGISTRY) {
    const idx = rawLines.findIndex((l) => l.includes(`"path": "${entry.path}"`))
    const at = idx === -1 ? 1 : idx + 1
    const why = typeof entry.unbounded === 'string' ? entry.unbounded.trim() : ''
    if (entry.lines == null && !why) {
      fail(REGISTRY_REL, at, 'registry-lines', `\`${entry.path}\`: records no line count and no "unbounded" sentence saying why none can be given - bound it by the largest surviving copy, or write down the evidence that none is long enough`)
    }
    if (!existsSync(join(ROOT, entry.path))) continue
    fail(REGISTRY_REL, at, 'deleted-file-exists', `\`${entry.path}\`: registered as removed at ${entry.removedAt || 'an unrecorded task'}, but it exists in the tree again - fix or remove this registry entry`)
  }
}

// ---------------------------------------------------------------- file lookup

function isFile(p) {
  try {
    return statSync(p).isFile()
  } catch {
    return false
  }
}

// Every place a target may live, in no particular order - the caller refuses
// when there is more than one, rather than preferring one and hoping. `named`
// is the document's (or file's) own reading-order memory: basename -> the
// last full path spelled out for it, which is how `bmwan.uc:35` reads once
// `packages/bm-wanbind/files/usr/share/bm/bmwan.uc` is on the page above it.
// `extraBases` (rule 2, code-comment mode only) adds `packages/ci/` and every
// package's ucode root and its `bm/` subdirectory; applied unconditionally,
// like `APP_BASES` always has been, not only when the target holds a `/`.
function candidatePaths(target, current, named, extraBases) {
  const out = []
  const add = (p) => {
    if (p && !out.includes(p)) out.push(p)
  }
  add(join(ROOT, target))
  for (const base of APP_BASES) add(join(ROOT, base, target))
  for (const base of extraBases || []) add(join(base, target))
  if (!target.includes('/')) {
    if (named) add(named.get(target))
    if (current) {
      if (basename(current) === target) add(current)
      add(join(dirname(current), target))
    }
  }
  return out
}

// Existing-file candidates only - what the old `pathCandidates` returned.
function existingCandidates(target, current, named, extraBases) {
  return candidatePaths(target, current, named, extraBases).filter(isFile)
}

function resolveTarget(target, current, named, extraBases) {
  if (target.startsWith('../')) {
    const p = join(PLAN, target.slice(3))
    return { path: p, external: EXTERNAL.has(basename(target)) }
  }
  if (EXTERNAL.has(target)) return { path: join(PLAN, target), external: true }
  const candidates = candidatePaths(target, current, named, extraBases)
  const existing = [...new Set(candidates.filter(isFile))]
  if (existing.length > 1) return { path: null, external: false, ambiguous: existing }
  if (existing.length === 1) return { path: existing[0], external: false }
  // No real file. Try the same candidates against the lineage registry
  // (rule 5) before giving up - a target like `bm/guard.uc` only matches a
  // registered path via one of the code-mode extra bases, never the plain
  // repo-root join, which is why this reuses the full candidate list rather
  // than re-deriving one guessed path.
  const regRel = [...new Set(candidates.map(show).filter((r) => REGISTRY_BY_PATH.has(r)))]
  if (regRel.length > 1) return { path: null, external: false, ambiguous: regRel.map((r) => join(ROOT, r)) }
  if (regRel.length === 1) return { path: join(ROOT, regRel[0]), external: false }
  // An explicitly named path into an absent, declared reference clone still
  // establishes citation context. A later basename must keep that exact path;
  // it must not become an unknown repo-root file merely because CI lacks the
  // optional checkout. Present clones still require real files and lines.
  const absent = [...new Set(candidates.filter((p) => {
    const clone = cloneRootOf(show(p))
    const declared = target.includes('/') || named?.get(target) === p || (current === p && basename(p) === target)
    return declared && clone && !existsSync(join(ROOT, clone))
  }))]
  if (absent.length > 1) return { path: null, external: false, ambiguous: absent }
  if (absent.length === 1) return { path: absent[0], external: false }
  return { path: join(ROOT, target), external: false, missing: true }
}

function resolvesToKnownPath(t, extraBases) {
  const r = resolveTarget(t, null, null, extraBases)
  return !r.ambiguous && !r.missing
}

const lineCache = new Map()
function linesOf(p) {
  if (!lineCache.has(p)) {
    let v = null
    try {
      v = readFileSync(p, 'utf8').split('\n')
      // A file ending in a newline splits to a trailing empty string that is
      // not a line anybody can open - `wc -l` does not count it either.
      if (v.length > 1 && v[v.length - 1] === '') v.pop()
    } catch {
      v = null
    }
    lineCache.set(p, v)
  }
  return lineCache.get(p)
}

const show = (p) => relative(ROOT, p).split('\\').join('/')
const isExternalPath = (p) => EXTERNAL.has(basename(p))
const cloneRootOf = (relPath) => REFERENCE_CLONES.find((d) => relPath === d || relPath.startsWith(d + '/')) || null
// Whether a citation's target is somewhere this checkout cannot see. For a
// reference clone that is the clone's own ROOT being absent - a file missing
// inside a clone that IS here is a wrong path, and fails like any other.
const outsideCheckout = (p, clone) => (clone ? !existsSync(join(ROOT, clone)) : isExternalPath(p) && !existsSync(p))

// --------------------------------------------------------------------- anchors

function normaliseHeading(text) {
  return text.replace(/`/g, '').replace(/\*\*/g, '').replace(/\s+#+\s*$/, '').trim()
}

const anchorCache = new Map()
function anchorsOf(p) {
  if (anchorCache.has(p)) return anchorCache.get(p)
  const lines = linesOf(p)
  if (!lines) {
    anchorCache.set(p, null)
    return null
  }
  const explicit = new Map() // name -> count
  const headings = []
  const slugs = new Set()
  for (const line of lines) {
    const c = /<!--\s*(table|anchor):([^\s>]+?)\s*-->/.exec(line)
    if (c) {
      const name = `${c[1]}:${c[2]}`
      explicit.set(name, (explicit.get(name) || 0) + 1)
    }
    const h = /^(#{1,6})\s+(.*\S)\s*$/.exec(line)
    if (h) {
      const title = normaliseHeading(h[2])
      headings.push(title)
      const base = title.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-')
      let slug = base, suffix = 0
      while (slugs.has(slug)) slug = `${base}-${++suffix}`
      slugs.add(slug)
    }
  }
  const v = { explicit, headings, slugs }
  anchorCache.set(p, v)
  return v
}

// An anchor matches an explicit comment by exact name, or a heading by its full
// text, or a heading by a prefix that ends on a word boundary (so `4.1` reaches
// `4.1 api/shell.uc` and never `4.10 ...`). Returns the number of matches, so a
// name that would be ambiguous fails rather than picking one.
function anchorMatches(p, name) {
  const a = anchorsOf(p)
  if (!a) return null
  const wanted = normaliseHeading(name)
  if (a.explicit.has(wanted)) return a.explicit.get(wanted)
  if (a.slugs.has(wanted)) return 1
  let n = 0
  for (const h of a.headings) {
    if (h === wanted) n++
    else if (h.startsWith(wanted) && /[\s.,:;)\]]/.test(h.charAt(wanted.length))) n++
  }
  return n
}

// ----------------------------------------------------------------------- scan

const failures = []
const failureRecords = [] // { doc, docLine, rule, message } - feeds --summary
const notes = []
const setAside = []
let checkedLines = 0
let checkedAnchors = 0
let checkedLineage = 0
let lineageUnbounded = 0
let skippedExternal = 0
let shaped = 0
let examined = 0

function fail(doc, docLine, rule, message) {
  failures.push(`${doc}:${docLine}: [${rule}] ${message}`)
  failureRecords.push({ doc, docLine, rule, message })
}

function parseNums(spec) {
  return spec
    .split(/[-,]/)
    .map((s) => parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n))
}

// The two halves of a `file:line` check. `checkLinesAt` takes a path already
// decided and never looks it up again - that is the whole of what a
// continuation does, and the reason it cannot drift onto another file. When
// the path does not exist, it is tried against the lineage registry (rule 5)
// before being called plain `file-missing`.
function checkLinesAt(doc, docLine, raw, p, spec) {
  const rel = show(p)
  const clone = !isExternalPath(p) ? cloneRootOf(rel) : null
  if (outsideCheckout(p, clone)) {
    skippedExternal++
    notes.push(`${doc}:${docLine}: \`${raw}\` not checked - ${clone ? clone + '/' : basename(p)} lives outside this checkout`)
    return p
  }
  if (IS_MD.test(p) && !isExternalPath(p)) {
    fail(doc, docLine, 'md-by-line', `\`${raw}\`: continues a citation into ${basename(p)} - a Markdown document is cited by anchor, not by line`)
    return p
  }
  const lines = linesOf(p)
  if (!lines) {
    const entry = REGISTRY_BY_PATH.get(rel)
    if (entry) {
      checkedLineage++
      if (entry.lines == null) {
        lineageUnbounded++
      } else {
        const past = parseNums(spec).filter((n) => n < 1 || n > entry.lines)
        if (past.length) {
          fail(doc, docLine, 'lineage-past-eof', `\`${raw}\`: line ${past.join(', ')} is past the end of ${rel} as it last existed (${entry.lines} lines, removed at ${entry.removedAt || 'an unrecorded task'})`)
        }
      }
      return p
    }
    fail(doc, docLine, 'file-missing', `\`${raw}\`: no such file (${rel})`)
    return p
  }
  const past = parseNums(spec).filter((n) => n < 1 || n > lines.length)
  if (past.length) {
    fail(doc, docLine, 'line-past-eof', `\`${raw}\`: line ${past.join(', ')} is past the end of ${rel} (${lines.length} lines)`)
  }
  checkedLines++
  return p
}

function checkLines(doc, docLine, raw, targetText, spec, current, named, extraBases) {
  const r = resolveTarget(targetText, current, named, extraBases)
  if (r.ambiguous) {
    fail(
      doc,
      docLine,
      'bare-name',
      `\`${raw}\`: "${targetText}" could be ${r.ambiguous.map(show).join(' or ')} - name the one this sentence means`
    )
    return current
  }
  if (r.missing && !targetText.includes('/')) {
    fail(
      doc,
      docLine,
      'bare-name',
      `\`${raw}\`: this document has not named a path for "${targetText}" - write the path, not the bare filename`
    )
    return current
  }
  return checkLinesAt(doc, docLine, raw, r.path, spec)
}

function checkAnchorAt(doc, docLine, raw, p, name) {
  const rel = show(p)
  const clone = !isExternalPath(p) ? cloneRootOf(rel) : null
  if (outsideCheckout(p, clone)) {
    skippedExternal++
    notes.push(`${doc}:${docLine}: \`${raw}\` not checked - ${clone ? clone + '/' : basename(p)} lives outside this checkout`)
    return p
  }
  if (!IS_MD.test(p)) {
    fail(doc, docLine, 'anchor-unknown', `\`${raw}\`: continues a citation into ${rel}, which is not a Markdown document - an anchor names a section of one`)
    return p
  }
  if (!linesOf(p)) {
    fail(doc, docLine, 'file-missing', `\`${raw}\`: no such file (${rel})`)
    return p
  }
  const n = anchorMatches(p, name)
  if (n === 0) {
    fail(doc, docLine, 'anchor-unknown', `\`${raw}\`: ${rel} defines no anchor or heading "${name}"`)
  } else if (n > 1) {
    fail(doc, docLine, 'anchor-unknown', `\`${raw}\`: "${name}" matches ${n} anchors or headings in ${rel} - name one of them exactly`)
  } else {
    checkedAnchors++
  }
  return p
}

function checkAnchor(doc, docLine, raw, targetText, name, current, named, extraBases) {
  // A relative Markdown anchor is relative to the document containing it,
  // not to the last code citation or the former private planning directory.
  const relativePath = /^\.\.?\//.test(targetText) ? join(ROOT, dirname(doc), targetText) : null
  const r = relativePath
    ? { path: relativePath, external: EXTERNAL.has(basename(relativePath)), missing: !isFile(relativePath) }
    : resolveTarget(targetText, current, named, extraBases)
  if (r.ambiguous) {
    fail(doc, docLine, 'bare-name', `\`${raw}\`: "${targetText}" could be ${r.ambiguous.map(show).join(' or ')} - name the one this sentence means`)
    return current
  }
  if (r.missing && !cloneRootOf(show(r.path))) {
    fail(doc, docLine, 'file-missing', `\`${raw}\`: no such file (${show(r.path)})`)
    return current
  }
  return checkAnchorAt(doc, docLine, raw, r.path, name)
}

// Which column of a pipe table an offset falls in; null outside a table row.
function columnOf(line, offset) {
  if (!line.trimStart().startsWith('|')) return null
  let col = 0
  for (let i = 0; i < offset; i++) if (line.charAt(i) === '|') col++
  return col
}

// Backtick spans are paired per line. A span the author wrapped onto a second
// line leaves an odd number of backticks and shifts every pairing after it,
// which would hide the citations on that line from this gate entirely - so an
// odd line is scanned a second time from the backtick after the first, and the
// two sets of spans are merged in reading order.
function spansOf(line, opts) {
  const spans = []
  const covered = []
  const collect = (from) => {
    BACKTICKED.lastIndex = from
    let m
    while ((m = BACKTICKED.exec(line))) {
      spans.push({ index: m.index, text: m[1].trim(), bare: false })
      covered.push([m.index, m.index + m[0].length])
    }
  }
  collect(0)
  if ((line.match(/`/g) || []).length % 2 === 1) collect(line.indexOf('`') + 1)

  // A citation the author did not wrap in backticks is still a citation to a
  // reader, and rule 4 was opt-in by formatting until this existed: a planted
  // `packages/docs/layers.md line 999999` and a bare
  // `packages/bm-agent/.../bm/nosuch.uc:<line>` in plain prose produced no FAIL,
  // no `aside` line, and no movement in the coverage count - the gate could
  // not say it had looked, because it had not. These are matched only in the
  // narrow shape that cannot be anything else (a token carrying a file
  // extension, followed by `:digits` or `#<anchor>`) and are then put through
  // exactly the same rules as a backticked span.
  for (const m of line.matchAll(UNBACKTICKED)) {
    const at = m.index + m[0].length - m[1].length
    if (covered.some(([from, to]) => at >= from && at < to)) continue
    spans.push({ index: at, text: m[1], bare: true })
  }

  // A contract string's bare `:NNN` continuation (see `BARE_CONTINUATION`'s
  // own comment) - opt-in only, so a document or code comment's `spansOf`
  // call is unchanged.
  if (opts && opts.bareContinuation) {
    for (const m of line.matchAll(BARE_CONTINUATION)) {
      const at = m.index + m[0].indexOf(m[1])
      if (covered.some(([from, to]) => at >= from && at < to)) continue
      spans.push({ index: at, text: m[1], bare: true })
    }
  }

  spans.sort((a, b) => a.index - b.index)
  const seen = new Set()
  return spans.filter((s) => {
    const key = s.index + ':' + s.text
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

// Pass one over a document: every basename it puts on the page as part of a
// real path. `name:120` is a citation only if `name` carries a known extension,
// holds a `/`, or is in this set - so what counts as a citation is decided by
// the document, never by what happens to exist elsewhere in the tree.
function namedBasenames(lines) {
  const out = new Set(EXTERNAL)
  for (const line of lines) {
    for (const s of spansOf(line)) {
      let t = s.text
      const a = WITH_ANCHOR.exec(t)
      if (a) t = a[1]
      else {
        const l = WITH_LINES.exec(t)
        if (l) t = l[1]
      }
      if (!t.includes('/') || !BARE_PATH.test(t)) continue
      if (t.startsWith('../') || EXTERNAL.has(basename(t))) {
        out.add(basename(t))
        continue
      }
      if (existingCandidates(t, null, null).length) out.add(basename(t))
    }
  }
  return out
}

function checkDoc(rel) {
  const lines = readFileSync(join(ROOT, rel), 'utf8').split('\n')
  const basenames = namedBasenames(lines)
  const namesAFile = (t) => HAS_EXT.test(t) || t.includes('/') || basenames.has(t)
  const named = new Map()
  let lastPath = null
  let sameLinePath = null
  let citeDefaultPath = null
  let citeDefaultHeader = null
  let citeDefaultColumn = null
  // A declaration missing `column=` is refused (cite-default-column below),
  // but still applies to any column until it is fixed - the pre-O15 shape -
  // rather than going dark and turning every citation the old, unscoped
  // declaration was carrying into a fresh, unrelated-looking failure of its
  // own. One malformed declaration should read as one refusal.
  let citeDefaultUnscoped = false
  let inTable = false
  const columnPath = new Map()
  lines.forEach((line, i) => {
    const docLine = i + 1
    const decl = /<!--\s*cite-default:\s*(\S+)(?:\s+column=(.+?))?\s*-->/.exec(line)
    if (decl) {
      const p = join(ROOT, decl[1])
      if (!existsSync(p)) fail(rel, docLine, 'file-missing', `cite-default names ${decl[1]}, which is not a file`)
      citeDefaultPath = existsSync(p) ? p : null
      if (!decl[2]) {
        fail(rel, docLine, 'cite-default-column', `cite-default: ${decl[1]} does not name a column - write \`column=<header text>\` naming which column it fills in for`)
        citeDefaultHeader = null
        citeDefaultUnscoped = true
      } else {
        citeDefaultHeader = decl[2].trim().replace(/`/g, '')
        citeDefaultUnscoped = false
      }
      citeDefaultColumn = null
      return
    }
    const isTableRow = line.trimStart().startsWith('|')
    if (!isTableRow) {
      columnPath.clear()
      citeDefaultColumn = null
      inTable = false
    } else if (!inTable) {
      // The first row of a new table is its header. Read it once so
      // cite-default (O15), if declared, knows which column of THIS table it
      // answers for - the same header text can sit in a different column of
      // the next table, so this is recomputed per table, never carried over.
      inTable = true
      if (citeDefaultHeader) {
        const cells = line.split('|')
        const at = cells.findIndex((c) => c.replace(/`/g, '').trim() === citeDefaultHeader)
        citeDefaultColumn = at === -1 ? null : at
      }
    }
    sameLinePath = null
    for (const s of spansOf(line)) {
      const span = s.text
      const col = columnOf(line, s.index)
      const remember = (p) => {
        if (!p) return
        lastPath = p
        sameLinePath = p
        named.set(basename(p), p)
        if (col !== null) columnPath.set(col, p)
      }
      // What a bare `:<N>` or `#<name>` continues: a path on this very line
      // first, then the same column of an earlier row, then this column's
      // declared default (only in the column it was declared for - O15),
      // then the last path the document named at all.
      const current = () => sameLinePath || (col !== null ? columnPath.get(col) : null) || (col !== null && (citeDefaultUnscoped || col === citeDefaultColumn) ? citeDefaultPath : null) || lastPath
      const shape = citationShaped(span)
      if (shape) shaped++
      let g
      if ((g = WITH_ANCHOR.exec(span))) {
        examined++
        remember(checkAnchor(rel, docLine, span, g[1], g[2], current(), named))
        continue
      }
      if ((g = WITH_LINES.exec(span))) {
        if (!namesAFile(g[1])) {
          if (shape) setAside.push(`${rel}:${docLine}: \`${span}\` set aside - "${g[1]}" is no file this document names`)
          continue
        }
        examined++
        if (IS_MD.test(g[1]) && !EXTERNAL.has(basename(g[1]))) {
          fail(rel, docLine, 'md-by-line', `\`${span}\`: a citation into a Markdown document must name an anchor (\`${g[1]}#some-anchor\`), not a line number`)
          const r = resolveTarget(g[1], current(), named)
          remember(r.ambiguous || r.missing ? null : r.path)
          continue
        }
        remember(checkLines(rel, docLine, span, g[1], g[2], current(), named))
        continue
      }
      if ((g = CONTINUATION.exec(span))) {
        examined++
        const base = current()
        if (!base) {
          fail(rel, docLine, 'bare-name', `\`${span}\`: a bare line continuation with no file named before it`)
          continue
        }
        checkLinesAt(rel, docLine, span, base, g[1])
        continue
      }
      if ((g = ANCHOR_CONTINUATION.exec(span))) {
        examined++
        const base = current()
        if (!base) {
          fail(rel, docLine, 'bare-name', `\`${span}\`: a bare anchor continuation with no document named before it`)
          continue
        }
        checkAnchorAt(rel, docLine, span, base, g[1])
        continue
      }
      // Not a citation, but a path the document names all the same - a reader
      // takes `packages/docs/layers.md` in a table header as naming the file
      // the `#<table:edges>` under it belongs to, and so does this gate. Only a
      // full path counts; a bare `requirements.ts` in prose is a word.
      if (BARE_PATH.test(span) && span.includes('/')) {
        const r = resolveTarget(span, null, null)
        if (!r.ambiguous && !r.missing) remember(r.path)
        else if (shape) setAside.push(`${rel}:${docLine}: \`${span}\` set aside - names no file`)
        continue
      }
      if (shape) setAside.push(`${rel}:${docLine}: \`${span}\` set aside - not the shape of a file and a line`)
    }
  })
}

/** Every `.md` under `packages/docs`, at any depth.
 *
 * This used to be one `readdirSync` deep, and the three documents the
 * contract generator writes - `packages/docs/contract/{bm-agent,bm-pppoe,
 * bm-wanbind}.md` - were never opened. The run said `ok 5 document(s)` while
 * the directory held eight, and a document with three broken citations
 * dropped into `contract/` produced no output at all. T09's requirement is
 * every citation in `packages/docs`; a gate that reads the top level only
 * cannot make that claim. */
function mdUnder(dir) {
  const out = []
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...mdUnder(full))
    else if (entry.name.endsWith('.md')) out.push(relative(ROOT, full).split('\\').join('/'))
  }
  return out
}

function filesUnder(dir, suffix) {
  const out = []
  const walk = (d) => {
    let entries
    try {
      entries = readdirSync(d, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(d, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.name.endsWith(suffix)) out.push(relative(ROOT, full).split('\\').join('/'))
    }
  }
  walk(dir)
  return out
}

// ------------------------------------------------------------ code comments

/** After one of these a `/` opens a regex; after anything else it divides. */
function regexCanStartAfter(last) {
  return last === '' || '([{,;=:!&|?+-*%~^<>'.includes(last)
}

/** Walks `text` once, character by character, tracking the same four modes
 * `gen-api-docs.mjs`'s `lexUc` tracks (code/block/string/regex - see the
 * header for why that function itself is not reused), and emits the TEXT of
 * every `//` and `/* *\/` comment, one entry per physical line, in source
 * order: `{ line, text, kind }` (`kind` is `'line'` or `'block'`). Blank
 * outside a comment produces nothing; a comment with nothing in it produces
 * an entry with empty text (harmless - it holds no spans). */
function extractComments(text) {
  const raw = []
  let mode = 'code'
  let quote = ''
  let inClass = false
  let escaped = false
  let last = ''
  let line = 1
  let blockLines = []
  let blockId = 0
  const n = text.length

  for (let i = 0; i < n; i++) {
    const c = text[i]
    const next = i + 1 < n ? text[i + 1] : ''

    if (mode === 'string') {
      if (escaped) escaped = false
      else if (c === '\\') escaped = true
      else if (c === quote) {
        mode = 'code'
        last = quote
      }
      if (c === '\n') line++
      continue
    }
    if (mode === 'regex') {
      if (escaped) escaped = false
      else if (c === '\\') escaped = true
      else if (c === '[') inClass = true
      else if (c === ']') inClass = false
      else if (c === '/' && !inClass) {
        mode = 'code'
        last = '/'
      }
      if (c === '\n') line++
      continue
    }
    if (mode === 'block') {
      if (c === '*' && next === '/') {
        for (const bl of blockLines) raw.push({ line: bl.line, text: bl.text, kind: 'block', blk: blockId })
        blockLines = []
        mode = 'code'
        last = ''
        i++
        continue
      }
      if (c === '\n') {
        line++
        continue
      }
      if (!blockLines.length || blockLines[blockLines.length - 1].line !== line) blockLines.push({ line, text: '' })
      blockLines[blockLines.length - 1].text += c
      continue
    }

    // mode === 'code'
    if (c === '\n') {
      line++
      last = ''
      continue
    }
    if (c === '/' && next === '*') {
      blockId++
      blockLines = []
      mode = 'block'
      i++
      continue
    }
    if (c === '/' && next === '/') {
      let j = i + 2
      let t = ''
      while (j < n && text[j] !== '\n') {
        t += text[j]
        j++
      }
      raw.push({ line, text: t, kind: 'line' })
      i = j - 1
      continue
    }
    if (c === '/') {
      if (regexCanStartAfter(last)) {
        mode = 'regex'
        inClass = false
      } else {
        last = '/'
      }
      continue
    }
    if (c === "'" || c === '"' || c === '`') {
      mode = 'string'
      quote = c
      continue
    }
    if (!/\s/.test(c)) last = c
  }
  return raw
}

/** Groups `extractComments`' output into the "one comment block" a
 * continuation's current-file is scoped to (see the header): a `/* *\/`
 * block is always its own block regardless of how many lines it spans;
 * consecutive `//` lines (line numbers with no gap between them) share one
 * block; anything else - a gap, or a switch between the two kinds - starts a
 * new one. Mutates and returns `raw`, adding a `scope` string to each entry. */
function assignScopes(raw) {
  let counter = 0
  let prevLine = null
  let prevWasLine = false
  let curLineScope = null
  for (const r of raw) {
    if (r.kind === 'block') {
      r.scope = 'b' + r.blk
      prevWasLine = false
    } else {
      if (prevWasLine && prevLine !== null && r.line === prevLine + 1) {
        r.scope = curLineScope
      } else {
        counter++
        curLineScope = 'l' + counter
        r.scope = curLineScope
      }
      prevWasLine = true
    }
    prevLine = r.line
  }
  return raw
}

function namedBasenamesCode(raw, extraBases) {
  const out = new Set(EXTERNAL)
  for (const { text: lineText } of raw) {
    for (const s of spansOf(lineText)) {
      let t = s.text
      const a = WITH_ANCHOR.exec(t)
      if (a) t = a[1]
      else {
        const l = WITH_LINES.exec(t)
        if (l) t = l[1]
      }
      if (!t.includes('/') || !BARE_PATH.test(t)) continue
      if (t.startsWith('../') || EXTERNAL.has(basename(t))) {
        out.add(basename(t))
        continue
      }
      if (resolvesToKnownPath(t, extraBases)) out.add(basename(t))
    }
  }
  return out
}

/** Every package directory that has a ucode tree, computed once from the
 * filesystem rather than hardcoded - `packages/luci-app-bm` has none. */
function packagesWithUcodeRoot() {
  const dir = join(ROOT, 'packages')
  const out = []
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (!entry.isDirectory()) continue
    const ucodeRoot = join(dir, entry.name, 'files', 'usr', 'share', 'ucode')
    if (existsSync(ucodeRoot)) out.push(ucodeRoot)
  }
  return out
}

/** Rule 2's extra resolution bases: `packages/ci/`, then every package's
 * ucode root and its `bm/` subdirectory. Never an index of the whole tree -
 * a fixed, short list, computed once and reused for every code file. */
function codeExtraBases() {
  const bases = [join(ROOT, 'packages', 'ci')]
  for (const ucodeRoot of packagesWithUcodeRoot()) {
    bases.push(ucodeRoot)
    bases.push(join(ucodeRoot, 'bm'))
  }
  return bases
}

function checkCodeFile(rel, extraBases) {
  let text
  try {
    text = readFileSync(join(ROOT, rel), 'utf8')
  } catch {
    return
  }
  const raw = assignScopes(extractComments(text))
  const basenames = namedBasenamesCode(raw, extraBases)
  const namesAFile = (t) => HAS_EXT.test(t) || t.includes('/') || basenames.has(t)
  const named = new Map() // whole-file scope
  let lastPath = null // block scope - reset whenever `scope` changes
  let sameLinePath = null
  let curScope = null
  for (const { line: docLine, text: lineText, scope } of raw) {
    if (scope !== curScope) {
      lastPath = null
      curScope = scope
    }
    sameLinePath = null
    for (const s of spansOf(lineText)) {
      const span = s.text
      // Unlike a document, a bare full path mentioned in prose NEVER sets the
      // current file here - only an actual citation does (see the header's
      // `fs.uc:53` example). `setsCurrent` is false for that one call site.
      const remember = (p, setsCurrent) => {
        if (!p) return
        named.set(basename(p), p)
        if (setsCurrent) {
          lastPath = p
          sameLinePath = p
        }
      }
      const current = () => sameLinePath || lastPath
      const shape = citationShaped(span)
      if (shape) shaped++
      let g
      if ((g = WITH_ANCHOR.exec(span))) {
        examined++
        remember(checkAnchor(rel, docLine, span, g[1], g[2], current(), named, extraBases), true)
        continue
      }
      if ((g = WITH_LINES.exec(span))) {
        if (!namesAFile(g[1])) {
          if (shape) setAside.push(`${rel}:${docLine}: \`${span}\` set aside - "${g[1]}" is no file this file names`)
          continue
        }
        examined++
        if (IS_MD.test(g[1]) && !EXTERNAL.has(basename(g[1]))) {
          fail(rel, docLine, 'md-by-line', `\`${span}\`: a citation into a Markdown document must name an anchor (\`${g[1]}#some-anchor\`), not a line number`)
          const r = resolveTarget(g[1], current(), named, extraBases)
          remember(r.ambiguous || r.missing ? null : r.path, true)
          continue
        }
        remember(checkLines(rel, docLine, span, g[1], g[2], current(), named, extraBases), true)
        continue
      }
      if ((g = CONTINUATION.exec(span))) {
        examined++
        const base = current()
        if (!base) {
          fail(rel, docLine, 'bare-name', `\`${span}\`: a bare line continuation with no file named before it in this comment`)
          continue
        }
        checkLinesAt(rel, docLine, span, base, g[1])
        continue
      }
      if ((g = ANCHOR_CONTINUATION.exec(span))) {
        examined++
        const base = current()
        if (!base) {
          fail(rel, docLine, 'bare-name', `\`${span}\`: a bare anchor continuation with no document named before it`)
          continue
        }
        checkAnchorAt(rel, docLine, span, base, g[1])
        continue
      }
      if (BARE_PATH.test(span) && span.includes('/')) {
        const r = resolveTarget(span, null, null, extraBases)
        if (!r.ambiguous && !r.missing) remember(r.path, false)
        else if (shape) setAside.push(`${rel}:${docLine}: \`${span}\` set aside - names no file`)
        continue
      }
      if (shape) setAside.push(`${rel}:${docLine}: \`${span}\` set aside - not the shape of a file and a line`)
    }
  }
}

// ------------------------------------------------- contract JSON strings (O112)

// The files this pass reads - see the header's "IN A CONTRACT FILE": every
// `packages/contract/*.json` but `gen.json`, which is switches, not prose. Read
// off the directory rather than listed by name: T74 added `bm.status.json`, and
// a hand list of four would have left its notes checked by nobody - the gap
// O112 was opened to close.
const CONTRACT_FILES = readdirSync(join(ROOT, 'packages', 'contract'))
  .filter((name) => name.endsWith('.json') && name !== 'gen.json')
  .sort()
  .map((name) => `packages/contract/${name}`)

let contractStrings = 0
let contractCitations = 0

/** One string value from a contract file: `raw` is the file's own text
 * (already split into lines), searched for the string's `JSON.stringify`
 * form to find its line cheaply - this file is one-key-per-line (README.md
 * "Files"), so every string sits whole on one physical line and a plain
 * substring search finds it; a string this cheap search cannot find (should
 * not happen on that formatting) reports its JSON path with no line rather
 * than guessing one. `named` is the WHOLE-FILE bare-basename memory - seeded
 * from `citedFiles` before any string is walked, and grown here exactly like
 * a document grows it, so a full path spelled out in one method's `note`
 * resolves a bare basename used in a later one. `lastPath`, in contrast, is
 * scoped to THIS string alone (the header explains why) and never touches
 * `named`'s caller-visible state beyond what `remember` writes to it.
 * Returns the number of citations found, for the `ok` line's totals. */
function checkContractString(rel, jsonPath, rawLines, text, named) {
  let citations = 0
  let lineFound
  let lineKnown = false
  const loc = () => {
    if (!lineKnown) {
      lineKnown = true
      const idx = rawLines.findIndex((l) => l.includes(JSON.stringify(text)))
      lineFound = idx === -1 ? null : idx + 1
    }
    return lineFound ? `${lineFound} ${jsonPath}` : jsonPath
  }

  let lastPath = null // this string only - see the function comment
  const remember = (p) => {
    if (!p) return
    lastPath = p
    named.set(basename(p), p)
  }
  const current = () => lastPath

  for (const s of spansOf(text, { bareContinuation: true })) {
    const span = s.text
    const shape = citationShaped(span)
    if (shape) shaped++
    let g
    if ((g = WITH_ANCHOR.exec(span))) {
      examined++
      citations++
      remember(checkAnchor(rel, loc(), span, g[1], g[2], null, named))
      continue
    }
    if ((g = WITH_LINES.exec(span))) {
      // No document-wide pre-scan here (unlike `namedBasenames`): a bare
      // target with an extension is always worth attempting, and `named`
      // (citedFiles, or a full path already on this page) is what decides
      // whether it resolves - the same "already named" rule a document uses,
      // just sourced from a narrower list (the header's "THE BARE-NAME RULE
      // HERE IS NARROWER").
      if (!HAS_EXT.test(g[1]) && !g[1].includes('/') && !named.has(g[1])) {
        if (shape) setAside.push(`${rel}:${loc()}: \`${span}\` set aside - "${g[1]}" is no file this file names`)
        continue
      }
      examined++
      citations++
      if (IS_MD.test(g[1]) && !EXTERNAL.has(basename(g[1]))) {
        fail(rel, loc(), 'md-by-line', `\`${span}\`: a citation into a Markdown document must name an anchor (\`${g[1]}#some-anchor\`), not a line number`)
        const r = resolveTarget(g[1], null, named)
        remember(r.ambiguous || r.missing ? null : r.path)
        continue
      }
      // `current` is deliberately `null`, not `current()`: a bare target here
      // resolves only against `named` (citedFiles or a page-earlier full
      // path), never against a sibling of whatever file this string last
      // cited - the header's "narrower" rule.
      remember(checkLines(rel, loc(), span, g[1], g[2], null, named))
      continue
    }
    if ((g = CONTINUATION.exec(span))) {
      examined++
      citations++
      const base = current()
      if (!base) {
        fail(rel, loc(), 'bare-name', `\`${span}\`: a bare line continuation with no citation earlier in this string`)
        continue
      }
      checkLinesAt(rel, loc(), span, base, g[1])
      continue
    }
    if ((g = ANCHOR_CONTINUATION.exec(span))) {
      examined++
      citations++
      const base = current()
      if (!base) {
        fail(rel, loc(), 'bare-name', `\`${span}\`: a bare anchor continuation with no document named before it in this string`)
        continue
      }
      checkAnchorAt(rel, loc(), span, base, g[1])
      continue
    }
    // A bare full path mentioned in running prose sets `current`, same as a
    // document (contract `note`s are prose, not code) - see `checkDoc`'s own
    // version of this branch.
    if (BARE_PATH.test(span) && span.includes('/')) {
      const r = resolveTarget(span, null, named)
      if (!r.ambiguous && !r.missing) remember(r.path)
      else if (shape) setAside.push(`${rel}:${loc()}: \`${span}\` set aside - names no file`)
      continue
    }
    if (shape) setAside.push(`${rel}:${loc()}: \`${span}\` set aside - not the shape of a file and a line`)
  }
  return citations
}

/** Walks one contract file's parsed JSON recursively, in the object's own
 * key order (document order - `JSON.parse` preserves it for the non-numeric
 * string keys every one of these files uses), calling `checkContractString`
 * on every string value at any depth. `named` starts seeded from
 * `citedFiles` (absent entirely on `enums.json`, empty on `bm.wanbind.json`
 * today - both handled the same as "nothing seeded") and is grown by every
 * citation the walk resolves, so a bare basename works from the first string
 * that names it in full onward, never before. */
function checkContractFile(rel) {
  const abs = join(ROOT, rel)
  let raw
  let obj
  try {
    raw = readFileSync(abs, 'utf8')
    obj = JSON.parse(raw)
  } catch (e) {
    fail(rel, '(file)', 'file-missing', `could not read or parse this contract file: ${e.message}`)
    return
  }
  const rawLines = raw.split('\n')
  const named = new Map()
  if (obj.citedFiles && typeof obj.citedFiles === 'object') {
    for (const [base, p] of Object.entries(obj.citedFiles)) named.set(base, join(ROOT, p))
  }
  const walk = (v, jsonPath) => {
    if (typeof v === 'string') {
      contractStrings++
      contractCitations += checkContractString(rel, jsonPath, rawLines, v, named)
    } else if (Array.isArray(v)) {
      v.forEach((x, i) => walk(x, `${jsonPath}[${i}]`))
    } else if (v && typeof v === 'object') {
      for (const k of Object.keys(v)) walk(v[k], jsonPath ? `${jsonPath}.${k}` : k)
    }
  }
  walk(obj, '')
}

// ------------------------------------------------------------------- flags

const args = process.argv.slice(2)
// Code comments are read by default since M6 (T68) repaired every citation the
// scan found; `--docs-only` is the old, narrower run, and `--code` is accepted
// and changes nothing, so a script or a note that still passes it keeps working.
const useCode = !args.includes('--docs-only')
const useSummary = args.includes('--summary')
const onlyPrefixes = []
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--only' && args[i + 1]) onlyPrefixes.push(args[++i])
}

// ------------------------------------------------------------------- run

checkReferenceClonesIgnored()
checkRegistryIntegrity()

const docs = mdUnder(DOCS_DIR)

if (!docs.length) {
  console.error('FAIL  packages/docs: no .md files to check')
  process.exit(1)
}

for (const d of docs) checkDoc(d)

let codeFiles = []
if (useCode) {
  const extraBases = codeExtraBases()
  let ucFiles = filesUnder(join(ROOT, 'packages'), '.uc')
  let mjsFiles = filesUnder(join(ROOT, 'scripts'), '.mjs')
  if (onlyPrefixes.length) {
    const keep = (r) => onlyPrefixes.some((p) => r === p || r.startsWith(p))
    ucFiles = ucFiles.filter(keep)
    mjsFiles = mjsFiles.filter(keep)
  }
  codeFiles = [...ucFiles, ...mjsFiles]
  // A code file's own directory is a base for its own comments, so a file
  // that cites itself or a sibling by bare name (line 601 of `restore.uc`, inside
  // `agent/ctl/restore.uc`) means that file, not a deleted namesake that one
  // of the package-wide bases happens to reach in the lineage registry.
  for (const f of codeFiles) checkCodeFile(f, [dirname(join(ROOT, f)), ...extraBases])
}

// The contract pass shares `--docs-only`'s off-switch with the code pass -
// both were unchecked before their own task, so one flag keeps meaning "just
// the prose" (header). It ignores `--only`: four fixed files, not a tree walk.
if (useCode) {
  for (const f of CONTRACT_FILES) checkContractFile(f)
}

for (const n of notes) console.log(`note  ${n}`)
for (const s of setAside) console.log(`aside ${s}`)

if (useSummary) {
  const byRule = new Map()
  const byFile = new Map()
  for (const r of failureRecords) {
    byRule.set(r.rule, (byRule.get(r.rule) || 0) + 1)
    byFile.set(r.doc, (byFile.get(r.doc) || 0) + 1)
  }
  console.log('\nsummary by rule:')
  for (const [rule, cnt] of [...byRule].sort((a, b) => b[1] - a[1])) console.log(`  ${cnt}\t${rule}`)
  console.log('\nsummary by file:')
  for (const [file, cnt] of [...byFile].sort((a, b) => b[1] - a[1])) console.log(`  ${cnt}\t${file}`)
}

if (failures.length) {
  for (const f of failures) console.error(`FAIL  ${f}`)
  console.error(`\nFAIL  ${failures.length} citation problem(s) in ${docs.length} document(s)${useCode ? ` and ${codeFiles.length} code file(s) and ${CONTRACT_FILES.length} contract file(s)` : ''}`)
  console.error('      (this gate checks that a citation resolves, never that the line supports the claim)')
  process.exit(1)
}

console.log(`ok    ${docs.length} document(s)${useCode ? ` + ${codeFiles.length} code file(s)` : ''}${useCode ? ` + ${contractStrings} contract string(s), ${contractCitations} citation(s)` : ''}`)
console.log(`      coverage: ${examined} of ${shaped} citation-shaped span(s) examined, ${shaped - examined} set aside as not citations` + (setAside.length ? ' (listed above)' : ''))
console.log(
  `      resolved: ${checkedLines} file:line and ${checkedAnchors} anchor(s)` +
    (checkedLineage ? `, ${checkedLineage} lineage citation(s) into removed files (${lineageUnbounded} with no recorded line count)` : '') +
    (skippedExternal ? `, ${skippedExternal} unchecked (planning documents or reference clones outside this checkout)` : '')
)
console.log('      not checked: whether a resolved line supports the sentence citing it - that is a reader\'s job')
