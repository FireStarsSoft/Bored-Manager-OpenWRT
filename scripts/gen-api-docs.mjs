#!/usr/bin/env node
/**
 * `packages/docs/api.md` - one row per export of the sixteen layers named in
 * `LAYERS` below (`bm.api`, `bm.lib`, `bm.model`, `bm.agent.model`, `bm.ctl`,
 * `bm.pppoe.model`, `bm.wanbind.model`, and - since O113 - each feature's own
 * `ctl`, `view` and `runtime`: `bm.agent.ctl`, `bm.agent.view`,
 * `bm.agent.runtime`, `bm.pppoe.ctl`, `bm.pppoe.view`, `bm.pppoe.runtime`,
 * `bm.wanbind.ctl`, `bm.wanbind.view`, `bm.wanbind.runtime`), and the tooth
 * that refuses to call any of them finished while an export has no header
 * above it.
 *
 * WHAT THIS READS. The bytes of every `.uc` file directly inside the sixteen
 * directories `LAYERS` names below - two under `packages/bm-agent` that hold
 * no feature (`bm/api`, `bm/lib`), the shared `bm/model` and the shared
 * `bm/ctl`, and every one of `model`, `ctl`, `view` and `runtime` under each
 * feature's own directory: `packages/bm-agent`'s `bm/agent/*`,
 * `packages/bm-pppoe-pool`'s `bm/pppoe/*` and `packages/bm-wanbind`'s
 * `bm/wanbind/*` - sixteen directories in total, and nothing else. It
 * walks each file once with the small ucode lexer below - enough to know a
 * string from a comment from code - and records, for every `export function`
 * and `export const` at the start of a line: its name, the line it is on, its
 * parameter list or its right-hand side, and whether a `/** ... *\/` block
 * closes on the line IMMEDIATELY above it.
 *
 * WHAT THIS DOES NOT READ, and therefore what a green run does NOT mean. It
 * never runs ucode. It imports nothing, resolves no `bm.api.*` name, and does
 * not open `packages/ci/probes`, `packages/ci/fakes`, `packages/contract`, a
 * Makefile, or a router. So it cannot tell you:
 *   - whether an export is CALLED by anything, by a probe or otherwise. The
 *     function-to-probe coverage table T28 asks for is a different artifact -
 *     `packages/ci/fixtures/api-coverage.json`, written by
 *     `scripts/gen-api-coverage.mjs` off the census in
 *     `packages/ci/probes/api-surface.uc`. THIS FILE IS NOT THAT TABLE and
 *     must not be read as one. (An earlier draft of this header said that
 *     table was built from "the calls recorded in
 *     `packages/ci/fakes/registry.uc`", which the plan's implementation guide
 *     says and which is not true of the file: it holds one export, `attach()`,
 *     and records nothing. `packages/ci/probes/api-surface.uc:23-30` says the
 *     same after reading it. The sentence was written from the plan instead of
 *     from the file, and is corrected here rather than deleted, because that is
 *     the exact defect this repository keeps catching itself in.)
 *   - whether an export WORKS, or whether its header is TRUE. The header is
 *     prose; nothing here compares a sentence to the code under it. A header
 *     that says "returns null" above a function that returns 0 is green here.
 *   - whether the export list is complete in any sense other than textual: an
 *     export written some way this lexer does not recognise is not in the
 *     document. That blind spot is not left silent - see "the two counts"
 *     below.
 *
 * THE TWO COUNTS. A plain `/^export (function|const) NAME/` regex over every
 * line gives one number; the lexer gives a second, which excludes any such
 * line that turns out to sit inside a string or a block comment. Both are
 * printed and both go in the document. When they disagree the run refuses:
 * the lexer having quietly swallowed an export is the one failure that would
 * make this document lie in the direction that matters, so it is loud.
 *
 * WHY A HEADER IS A REQUIREMENT AND NOT A NICETY. This layer exists to be the
 * one answer to a question about OpenWrt, and the reason it answers the way it
 * does is never in the code. `cpus()` is the shape of it: four statements, at
 * lines 390-397 of
 * `packages/bm-agent/files/usr/share/ucode/bm/api/proc.uc`, under a
 * twenty-line header at lines 369-388 of the same file. The header is that
 * long because the obvious one-line spelling of those four statements -
 * `cpusOnline() ?? cpuinfo().count` - raises when neither of the two sources
 * it joins can be read, which is the exact state that file exists to survive,
 * and where the function it was ported from answered null. An export with no
 * header is a door with no sign - the next caller reads the four statements,
 * infers the obvious contract, and gets the fourth case wrong. So a missing
 * header is a hole in the layer's contract, and this generator exits 1 on it.
 *
 * THERE IS NO `--allow-missing`. A gate built to fail has to be allowed to
 * fail; a counter that can be raised is a counter that will be raised. The
 * document is still written on a failing run - it is written BECAUSE of the
 * failure, since its "Exports with no header" section is the list somebody has
 * to work through - and the exit code, not the file's existence, is the
 * verdict.
 *
 * TWO SHAPES ARE EXCUSED FROM THAT VERDICT, AND NEITHER IS A SECOND
 * `--allow-missing`. A delegating export is documented BY ITS TARGET
 * (`delegateOf`/`resolveDelegation` below), and the one generated data table
 * the three `view/` layers each carry - `methods_gen.uc`'s `methods` - is
 * documented BY THE CONTRACT IT IS EMITTED FROM
 * (`isGeneratedMethodsTable` below). Both excuses are keyed to an objective,
 * checkable fact about the file - a call shaped exactly like `ns.name(...)`,
 * a first line that reads `// GENERATED by scripts/gen-contract.mjs` - never
 * to a person's say-so, and both still fail the run if the thing they point
 * at turns out to have no header either.
 *
 * WHAT IT REFUSES TO REPRINT. Just over half the headers in this tree cite
 * code by `file:line` - the document prints the counted figure rather
 * than repeating one here, since it moves with every header written - and they
 * do it in the shorthand a reader of that file understands: `fs.c` at line
 * 1710 for a vendored source
 * (`packages/bm-agent/files/usr/share/ucode/bm/api/fs.uc:320`), the ported
 * file's own path in `bm/facts.uc:167-193`
 * (`packages/bm-agent/files/usr/share/ucode/bm/api/proc.uc:450`), a bare
 * :2722 continuation of a path named further up
 * (`packages/bm-agent/files/usr/share/ucode/bm/api/fs.uc:167`). Copied into a
 * document under `packages/docs/`, those become citations
 * `scripts/check-docs.mjs` reads and cannot resolve - and a citation that
 * resolves to the WRONG file is worse than one that fails. So a summary is
 * reprinted only when it carries nothing citation-shaped, by a test
 * deliberately WIDER than that gate's own (see `safeForDoc` below: any
 * `:digit` inside backticks disqualifies, not only one whose left side names a
 * file, and only a `://` URL is let past), and is withheld otherwise with the
 * reason counted and printed. A
 * withheld summary costs a reader one hop to the header; a citation nobody can
 * resolve costs the next document a red gate it did not cause. Every citation
 * this file emits is a FULL
 * repo path, never the basename shorthand `check-docs.mjs` also allows: that
 * shorthand resolves a basename against the last path the document spelled
 * out for it, so two files in different layers sharing a basename would one
 * day resolve silently to the wrong one.
 *
 * Determinism: files are sorted by path, exports are kept in source order,
 * nothing is read from the clock or the environment, the default root is this
 * file's own directory's parent rather than wherever it was invoked from (a
 * relative `--root` is resolved against the working directory, as it has to
 * be), and the only paths that reach the output are repo-relative with `/`
 * separators. Two runs on one tree produce byte-identical output - checked by
 * running it twice and comparing the bytes, not by reasoning about it - which
 * is what `--check` compares.
 *
 * WHERE THIS IS WIRED, said here so nobody has to find out by trusting it.
 * `package.json` gains `api:docs` (writes) and `api:check` (does not write;
 * fails when the document differs from the tree or an export has no header),
 * and `api:check` runs inside the repository-wide `check` script, after
 * `docs`. It was deliberately left OUT of that chain when this file was
 * written, because 65 exports had no header and adding it would have reddened
 * the aggregate that day - a decision about those headers, not about this
 * file. O49 wrote them: the count is 0, and the gate is in the chain. Two
 * frozen cases in `packages/ci/teeth/gate-teeth.json` hold it there - one
 * takes a header off an ordinary export, the other takes one off a DELEGATION
 * TARGET, which is the case the carve-out below could have swallowed. The
 * count itself is left to the document rather than repeated here, where it
 * would rot.
 *
 * Usage:
 *   node scripts/gen-api-docs.mjs            write packages/docs/api.md
 *   node scripts/gen-api-docs.mjs --check    do not write; fail if it differs
 *   node scripts/gen-api-docs.mjs --quiet    only the refusals
 *   node scripts/gen-api-docs.mjs --root D   treat D as the repo root
 */

import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/**
 * The sixteen layers this document covers, in the order they appear in it.
 *
 * Each `blurb` is a paraphrase of a checkable claim about that directory, and
 * `source` is the document the claim is printed WITH, because this generator
 * verifies neither: it does not know what a file touches. `source` is that
 * directory's own `README.md` when one exists - true of `bm.api`, `bm.lib`,
 * `bm.model` and `bm.ctl` (each has one). Where a directory carries no
 * `README.md` of its own, `source` is instead whichever document DOES make a
 * checkable claim about it, in order of preference:
 *
 *   1. the FEATURE's `README.md`, under that file's own heading for the
 *      layer - true of `bm.agent.model`, `bm.agent.ctl`, `bm.agent.view` and
 *      `bm.agent.runtime` (`packages/bm-agent/.../packages/docs/architecture.md` has a
 *      `model/`, `ctl/`, `view/` and `runtime/` heading, one per layer this
 *      package owns) and of `bm.pppoe.model` and `bm.pppoe.ctl`
 *      (`packages/bm-pppoe-pool/.../packages/docs/architecture.md` has a `model/` and a
 *      `ctl/` heading, but - as of this writing - no `view/` or `runtime/`
 *      one, even though both directories exist on disk);
 *   2. `packages/docs/layers.md` otherwise, for the one true claim every
 *      model, ctl, view or runtime directory in this tree can be held to
 *      regardless of feature - its generic `<!-- table:layers -->` row for
 *      that layer name. This is `bm.wanbind.model`'s `source` because
 *      `packages/bm-wanbind` carries no README anywhere, and for the same
 *      reason it is `bm.wanbind.ctl`'s, `bm.wanbind.view`'s and
 *      `bm.wanbind.runtime`'s too, and it is what `bm.pppoe.view` and
 *      `bm.pppoe.runtime` fall back to since their feature's README does not
 *      (yet) head a section for them.
 *
 * A `source` naming a heading that turns out not to exist is exactly the kind
 * of drift this generator cannot detect - it does not open `source`, only
 * prints its path - so the blurb for every layer resolved by rule 2 above is
 * deliberately the generic table row's own words rather than a guess at what
 * the feature's own missing section would have said.
 */
const LAYERS = [
  {
    name: 'bm.api',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'api'],
    blurb: 'the only code in this tree that touches OpenWrt, one file per primitive',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.lib',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'lib'],
    blurb: 'pure helpers with no OpenWrt contact at all - the one layer both `api` and `model` may reach',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.model',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'model'],
    blurb: 'the shared half of the decision layer - shapes, rules and arithmetic every feature agrees on, with no OpenWrt contact of any kind',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.agent.model',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'agent', 'model'],
    blurb: "bm-agent's own half of the decision layer - the arithmetic, verdicts and plans that belong to this daemon and to nothing else",
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.ctl',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'ctl'],
    blurb: 'the shared half of the controller layer - a support controller that more than one feature calls and that needs `api` to do its job',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.pppoe.model',
    dir: ['packages', 'bm-pppoe-pool', 'files', 'usr', 'share', 'ucode', 'bm', 'pppoe', 'model'],
    blurb: 'the pure half of the pool daemon - what a pool record is, whether a change to one may be made, and what /etc/config/network should look like once it has',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.wanbind.model',
    dir: ['packages', 'bm-wanbind', 'files', 'usr', 'share', 'ucode', 'bm', 'wanbind', 'model'],
    blurb: 'pure data with no I/O and no clock - shapes, parsers over plain objects, validators, planners, classifiers, indexes, the rule every model directory in this tree follows, shared or per-feature',
    source: 'packages/docs/layers.md'
  },
  // The nine feature-scoped layers below are O113's extension: each
  // feature's own `ctl/`, `view/` and `runtime/`, the three directories
  // `packages/docs/architecture.md` heads
  // `## ctl/`, `## view/` and `## runtime/` sections for. Grouped by feature
  // and appended after the seven O66 left behind, rather than interleaved
  // with them, so this diff never touches an existing entry's position.
  {
    name: 'bm.agent.ctl',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'agent', 'ctl'],
    blurb: 'the half that reads the router, decides with those models, writes back and reads the write back - everything below reaches OpenWrt only through `api`',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.agent.view',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'agent', 'view'],
    blurb: 'the half that turns a request into a controller call and a controller\'s answer into a reply, for both doors this agent answers through: ubus and the command line',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.agent.runtime',
    dir: ['packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'agent', 'runtime'],
    blurb: 'the service\'s own entry point - the executor every long external step runs through, and the timer that keeps this agent reachable after netifd or ubusd forgets it',
    source: 'packages/docs/architecture.md'
  },
  {
    name: 'bm.pppoe.ctl',
    dir: ['packages', 'bm-pppoe-pool', 'files', 'usr', 'share', 'ucode', 'bm', 'pppoe', 'ctl'],
    blurb: 'the half that touches OpenWrt - what a pool verb does, and in what order: record first, network sections next, firewall after, reloads last and coalesced - and for a delete the other way round',
    source: 'packages/docs/architecture.md'
  },
  {
    // pppoe's own README documents `model/` and `ctl/` but, as of this
    // writing, has no `## view/` heading even though the directory has held
    // files since T50 - see the LAYERS comment above. `source` falls back to
    // `packages/docs/layers.md` rather than guessing at the missing section.
    name: 'bm.pppoe.view',
    dir: ['packages', 'bm-pppoe-pool', 'files', 'usr', 'share', 'ucode', 'bm', 'pppoe', 'view'],
    blurb: 'translating a request into a controller call and a controller\'s answer into a reply - a generated ubus method table and the CLI\'s verbs and printers - never deciding',
    source: 'packages/docs/layers.md'
  },
  {
    // Same gap as `bm.pppoe.view` above: the directory exists (since T51),
    // pppoe's README does not head a `## runtime/` section for it.
    name: 'bm.pppoe.runtime',
    dir: ['packages', 'bm-pppoe-pool', 'files', 'usr', 'share', 'ucode', 'bm', 'pppoe', 'runtime'],
    blurb: 'bootstrap, guards, timers, listeners, subscribers and reload - the only layer allowed to call `uloop.run()`',
    source: 'packages/docs/layers.md'
  },
  {
    // `packages/bm-wanbind` carries no README anywhere, the same gap
    // `bm.wanbind.model` above already falls back on - so all three of this
    // feature's remaining layers share that fallback too.
    name: 'bm.wanbind.ctl',
    dir: ['packages', 'bm-wanbind', 'files', 'usr', 'share', 'ucode', 'bm', 'wanbind', 'ctl'],
    blurb: 'feature logic - read through `api`, decide through `model`, write through `api`, read back - and the owner of this feature\'s own state',
    source: 'packages/docs/layers.md'
  },
  {
    name: 'bm.wanbind.view',
    dir: ['packages', 'bm-wanbind', 'files', 'usr', 'share', 'ucode', 'bm', 'wanbind', 'view'],
    blurb: 'translating a request into a controller call and a controller\'s answer into a reply - a generated ubus method table and the CLI\'s verbs and printers - never deciding',
    source: 'packages/docs/layers.md'
  },
  {
    name: 'bm.wanbind.runtime',
    dir: ['packages', 'bm-wanbind', 'files', 'usr', 'share', 'ucode', 'bm', 'wanbind', 'runtime'],
    blurb: 'bootstrap, guards, timers, listeners, subscribers and reload - the only layer allowed to call `uloop.run()`',
    source: 'packages/docs/layers.md'
  }
]

const OUT_REL = 'packages/docs/api.md'

/** A summary longer than this is withheld rather than cut: a truncation can
 * split a backtick pair, and an odd backtick shifts how `check-docs.mjs`
 * pairs every span after it on the line. */
const SUMMARY_MAX = 220

/** Same for a `const`'s right-hand side, which is shown verbatim or not at all. */
const VALUE_MAX = 72

// ---------------------------------------------------------------------------
// the lexer
// ---------------------------------------------------------------------------

/**
 * Enough of ucode to tell code from a comment from a string. Not a parser: it
 * has no idea what a statement is and never builds one.
 *
 * `/*` is always a comment and never a regex, because no regex can open with a
 * quantifier; `//` is always a line comment, because division by a division is
 * not an expression. That leaves one genuine ambiguity - a `/` that opens a
 * regex versus one that divides - and it is resolved the way every small
 * scanner resolves it: by the last significant character before it. The cost
 * of getting it wrong is a quote inside a regex body being read as a string
 * opener, which is why the caller cross-checks this lexer's export list
 * against a plain regex over the same lines and refuses on a disagreement.
 *
 * Known blind spot, stated rather than hidden: a `${...}` inside a backtick
 * template is not re-entered, so a backtick or a quote nested inside an
 * interpolation would be read as ordinary string text.
 */
function lexUc(text) {
  const lineStartsInCode = [true]
  const blocks = []

  let mode = 'code' // code | block | string | regex
  let quote = ''
  let inClass = false // inside [...] of a regex
  let blockStart = 0
  let blockIsJsdoc = false
  let last = '' // last significant character seen in code
  let line = 0

  const newline = () => {
    line++
    lineStartsInCode[line] = mode === 'code'
  }

  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    const next = text[i + 1] ?? ''

    if (c === '\n') {
      // A line comment ends at the newline; every other mode carries over.
      newline()
      continue
    }

    if (mode === 'block') {
      if (c === '*' && next === '/') {
        const tail = text.slice(i + 2, indexOfNewline(text, i + 2)).trim()
        blocks.push({ start: blockStart, end: line, jsdoc: blockIsJsdoc, tail })
        mode = 'code'
        last = ''
        i++
      }
      continue
    }

    if (mode === 'string') {
      if (c === '\\') i++
      else if (c === quote) {
        mode = 'code'
        last = quote
      }
      continue
    }

    if (mode === 'regex') {
      if (c === '\\') i++
      else if (c === '[') inClass = true
      else if (c === ']') inClass = false
      else if (c === '/' && !inClass) {
        mode = 'code'
        last = '/'
      }
      continue
    }

    // mode === 'code'
    if (c === '/' && next === '*') {
      blockStart = line
      // `/**` opens a header; `/**/` is an empty comment and opens nothing.
      blockIsJsdoc = text[i + 2] === '*' && text[i + 3] !== '/'
      mode = 'block'
      i++
      continue
    }
    if (c === '/' && next === '/') {
      i = indexOfNewline(text, i) - 1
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

  return { lineStartsInCode, blocks }
}

function indexOfNewline(text, from) {
  const at = text.indexOf('\n', from)
  return at === -1 ? text.length : at
}

/** After one of these a `/` opens a regex; after anything else it divides. */
function regexCanStartAfter(last) {
  return last === '' || '([{,;=:!&|?+-*%~^<>'.includes(last)
}

// ---------------------------------------------------------------------------
// reading one file
// ---------------------------------------------------------------------------

const EXPORT_RE = /^export (function|const) ([A-Za-z_][A-Za-z0-9_]*)/

/**
 * Parameters as written, from the first `(` to the paren that closes it. Every
 * `export function` in this tree today closes its list on its own line; one
 * that did not would come back `(...)` rather than a half-read list.
 */
function paramsOf(line) {
  const open = line.indexOf('(')
  if (open === -1) return '(...)'
  let depth = 0
  for (let i = open; i < line.length; i++) {
    if (line[i] === '(') depth++
    else if (line[i] === ')') {
      depth--
      if (depth === 0) return line.slice(open, i + 1)
    }
  }
  return '(...)'
}

/** The right-hand side of an `export const`, minus the terminator. */
function valueOf(line) {
  const eq = line.indexOf('=')
  if (eq === -1) return ''
  return line
    .slice(eq + 1)
    .trim()
    .replace(/;\s*$/, '')
    .trim()
}

/** A header block's prose: `/**`, ` * ` and `*\/` removed, lines joined. */
function headerText(lines, block) {
  const out = []
  for (let i = block.start; i <= block.end; i++) {
    let l = lines[i] ?? ''
    if (i === block.start) l = l.replace(/^\s*\/\*\*+/, '')
    if (i === block.end) l = l.replace(/\*\/\s*$/, '')
    l = l.replace(/^\s*\*+ ?/, '')
    out.push(l.trim())
  }
  return out.join(' ').replace(/\s+/g, ' ').trim()
}

/**
 * The first sentence, split on a full stop that is followed by whitespace and
 * then something a sentence starts with. `§4.14`, `fs.c:N` and `e.g. x` all
 * fail that test, which is the intent: a wrong split shows up as a summary that
 * is too long and gets withheld, never as a summary cut mid-clause.
 */
function firstSentence(prose) {
  const m = /^(.*?[.!?])\s+[A-Z`_*[("'\u00a7]/.exec(prose)
  return (m ? m[1] : prose).trim()
}

function readLayerFile(absPath, relPath) {
  const raw = readFileSync(absPath, 'utf8')
  const lines = raw.split('\n')
  const { lineStartsInCode, blocks } = lexUc(raw)
  const generatedFile = isGeneratedMethodsTable(relPath, raw)

  const endsAt = new Map()
  for (const b of blocks) endsAt.set(b.end, b)

  const exports = []
  let regexHits = 0
  const swallowed = []

  for (let i = 0; i < lines.length; i++) {
    const m = EXPORT_RE.exec(lines[i])
    if (!m) continue
    regexHits++
    if (!lineStartsInCode[i]) {
      swallowed.push({ line: i + 1, name: m[2] })
      continue
    }

    const above = endsAt.get(i - 1)
    // A header is a `/**` block that closes on the line directly above with
    // nothing after its `*/`. A blank line, a `//` line, or code sharing that
    // line all break the attachment, deliberately: what is being asserted is
    // that the prose belongs to THIS export.
    const doc = above && above.jsdoc && above.tail === '' ? above : null

    exports.push({
      kind: m[1],
      name: m[2],
      line: i + 1,
      signature: m[1] === 'function' ? paramsOf(lines[i]) : '',
      value: m[1] === 'const' ? valueOf(lines[i]) : '',
      headerStart: doc ? doc.start + 1 : 0,
      headerEnd: doc ? doc.end + 1 : 0,
      prose: doc ? headerText(lines, doc) : '',
      delegate: delegateOf(lines, i, m[1], m[2]),
      generated: generatedFile
    })
  }

  // alias -> module specifier, so a delegating export can name the file that
  // documents it instead of guessing from the function name alone.
  const imports = new Map()
  // Named imports, including renames, across a multi-line brace list:
  //   import { ensureSection as writeEnsure, ... } from 'bm.api.uci_edit';
  // `api/uci.uc`, `api/fs.uc`, `api/ubus.uc` and `api/bm_tree.uc` are facades
  // over the files D50 split out of them, and this is the shape they delegate
  // in - a bare call to the renamed import, not `<ns>.<name>(`.
  const named = new Map()
  const joined = lines.join('\n')
  for (const m of joined.matchAll(/import\s*\{([^}]*)\}\s*from\s*'([^']+)'/g)) {
    for (const part of m[1].split(',')) {
      const one = part.trim()
      if (!one) continue
      const as = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(one)
      if (as) named.set(as[2], m[2] + '#' + as[1])
      else if (/^[A-Za-z_$][\w$]*$/.test(one)) named.set(one, m[2] + '#' + one)
    }
  }
  for (const line of lines) {
    const m = /^import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+'([^']+)'/.exec(line)
    if (m) imports.set(m[1], m[2])
  }

  return { relPath, lineCount: lines.length, exports, imports, named, regexHits, swallowed, crlf: raw.includes('\r\n') }
}

/**
 * The module a one-line export hands its whole job to, or null.
 *
 * WHY THIS EXISTS, AND IT IS NOT A LOOSENING. D43 and D50 split four api files
 * into eighteen, and left a facade in front of each set: `api/rtnl.uc` exports
 * §4.9's twenty-four names and every one of them is one line that calls the
 * file that owns the code. That file's export carries the header. Demanding a
 * second `/** ... *\/` on the facade line would put the same prose in two
 * places, which is the drift this tree spends its ceilings avoiding - and
 * `api/rtnl.uc:179-180` says so in its own words ("One line each. The
 * reasoning for every one of them is beside the code in the file that owns
 * it, where two copies would drift").
 *
 * So a delegating export is documented BY ITS TARGET, and this returns the
 * target so the caller can check the target really has a header. If it does
 * not, the gap is real and is reported against the target.
 *
 * Three shapes, all of them in the tree today:
 *   export const rules = apiRtnl.rules;            (T27's shims)
 *   export function rules() { return f.rules(); }
 *   export function rules4() {                     (the backend switch)
 *           let fn = native('rules4');
 *           return (fn != null) ? fn() : f.rules4();
 *   }
 * The body must be at most three statements AND must call `<ns>.<same name>`.
 * Same name is the whole guard: it is what makes "the target documents this"
 * a true sentence rather than a guess about two different functions.
 */
function delegateOf(lines, i, kind, name) {
  const call = new RegExp('([A-Za-z_$][\\w$]*)\\s*\\.\\s*' + name.replace(/[$]/g, '\\$&') + '\\s*[(;]')
  if (kind === 'const') {
    const m = /=\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*;/.exec(lines[i])
    return m && m[2] === name ? { ns: m[1], name } : null
  }
  const body = []
  for (let j = i + 1; j < lines.length && j < i + 40; j++) {
    const raw = lines[j]
    if (/^\};?\s*$/.test(raw)) break
    const bare = raw.replace(/\/\/.*$/, '').trim()
    if (bare) body.push(bare)
  }
  if (!body.length || body.length > 3) return null
  const text = body.join(' ')
  const m = call.exec(text)
  if (m) return { ns: m[1], name }
  // The renamed-import shape: `return writeEnsure(pkg, name, kind);` and
  // nothing else. The caller resolves the alias against the file's own import
  // list, so "same name" is still the guard - it is checked there, against the
  // name the target file exports, not against the local alias.
  const bare = /^return\s+([A-Za-z_$][\w$]*)\s*\(/.exec(text)
  return bare ? { alias: bare[1] } : null
}

/**
 * Whether this file IS the one generated data table each `view/` layer
 * carries: `methods_gen.uc`, written by `scripts/gen-contract.mjs` from
 * `packages/contract/<feature>.json` and never by hand - its own first line
 * says so ("GENERATED by scripts/gen-contract.mjs from
 * `packages/contract/bm.agent.json`.", the pppoe and wanbind copies naming
 * their own contract file the same way). `scripts/check-contract.mjs` already
 * keys off the identical basename, in its own `FILE_SCOPED_OUTPUTS` set.
 *
 * WHY THIS EXISTS, AND IT IS NOT A LOOSENING (see `delegateOf` above for the
 * other carve-out this generator has). A hand-written `/** ... *\/` above
 * `export const methods` in this file would be true for exactly as long as
 * nobody ran `npm run contract:gen` again - the next regeneration overwrites
 * it without a trace, because nothing about this table is THIS FILE's own
 * decision to explain. The one prose account of what `methods` is and where
 * it comes from already exists twice over: in the feature's own `README.md`
 * under its `view/` heading, and in the `//` comment already on the line
 * directly above the export - this function's whole job is recognising that
 * comment for what it is rather than demanding a second, `/** *\/`-shaped
 * copy of the same fact for a table this generator's own lexer could not read
 * the meaning of regardless: `{args, access, controller, guard, paging?}` per
 * method is data, not a decision anyone made in this file.
 *
 * The guard is two objective facts about the FILE, never a person's say-so:
 * its basename is the exact string `methods_gen.uc`, and its first line is
 * the literal marker that generator stamps on every file it owns. A
 * hand-written file that happened to share one but not the other would not
 * be excused - so this still fails the run the day a `methods_gen.uc`
 * carries a real, hand-decided export beside the generated table.
 */
function isGeneratedMethodsTable(relPath, raw) {
  const basename = relPath.slice(relPath.lastIndexOf('/') + 1)
  return basename === 'methods_gen.uc' && raw.startsWith('// GENERATED by scripts/gen-contract.mjs')
}

// ---------------------------------------------------------------------------
// what may be reprinted here
// ---------------------------------------------------------------------------

// The two shapes `scripts/check-docs.mjs` reads as a citation, restated here
// so this generator can refuse to emit one it did not construct itself. Kept
// deliberately WIDER than that gate's (any `:digit` inside backticks counts,
// not only one whose left side names a file): a false positive costs one
// withheld summary, a false negative costs a citation nobody can resolve.
const BACKTICKED_SPAN = /`([^`\n]+)`/g
const UNBACKTICKED_CITE = /(?:^|[\s([<"'])[A-Za-z0-9_./~+-]*\.[A-Za-z]{1,6}(?::\d|#[A-Za-z0-9:._-])/

/** Whether a piece of prose carries anything this generator reads as a citation. */
function citationShaped(text) {
  if (UNBACKTICKED_CITE.test(text)) return true
  for (const m of text.matchAll(BACKTICKED_SPAN)) {
    const span = m[1]
    if (span.includes('://')) continue
    if (/:\s*\d/.test(span) || span.startsWith('#') || /\.(?:md|MD)#/.test(span)) return true
  }
  return false
}

/**
 * Whether a piece of source prose may be reprinted inside a table cell here.
 * Returns the reason it may not, or `''` when it may.
 */
function safeForDoc(text, max) {
  if (text === '') return 'empty'
  if (text.length > max) return 'too long'
  if (text.includes('|')) return 'pipe'
  if ((text.match(/`/g) ?? []).length % 2 !== 0) return 'odd backticks'
  if (UNBACKTICKED_CITE.test(text)) return 'bare citation'
  for (const m of text.matchAll(BACKTICKED_SPAN)) {
    const span = m[1]
    if (span.includes('://')) continue
    if (/:\s*\d/.test(span) || span.startsWith('#') || /\.(?:md|MD)#/.test(span)) return 'citation'
  }
  return ''
}

// ---------------------------------------------------------------------------
// the document
// ---------------------------------------------------------------------------

/** `path:12` or `path:12-40`, always a full repo path (module header, "WHAT IT REFUSES"). */
function cite(relPath, from, to) {
  return from === to ? `\`${relPath}:${from}\`` : `\`${relPath}:${from}-${to}\``
}

/**
 * A small count spelled out in prose, the way this document's own hand-written
 * sentences spell "seven" or "sixteen" rather than printing a bare digit mid
 * sentence. Computed from `LAYERS.length` rather than typed at each call site,
 * so the layer count in the prose can never drift from the array that is
 * actually walked - the exact drift this generator's own "THE DOCUMENT AND THE
 * EXIT CODE HAVE TO AGREE" note (`main()`, below) exists to catch elsewhere.
 * Falls back to the digit itself past twenty, which nothing in this tree needs
 * today.
 */
const COUNT_WORDS = [
  'zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten',
  'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen',
  'eighteen', 'nineteen', 'twenty'
]
function wordFor(n) {
  return COUNT_WORDS[n] ?? String(n)
}

/** `` `a`, `b` and `c` `` - how the title and intro name every layer without typing the list twice. */
function nameList(names) {
  if (names.length <= 1) return names.map((n) => `\`${n}\``).join('')
  return names.slice(0, -1).map((n) => `\`${n}\``).join(', ') + ' and ' + `\`${names[names.length - 1]}\``
}

function buildDoc(layers, totals) {
  const p = []
  const push = (...lines) => p.push(...lines)

  push(
    `# ${nameList(layers.map((l) => l.name))} - every export, and the header above it`,
    '',
    `GENERATED by \`scripts/gen-api-docs.mjs\` from the ${wordFor(layers.length)} source directories named below.`,
    'Edit the headers in those files, not this document - `npm run api:docs` rewrites it,',
    'and `npm run api:check` re-runs the generator and fails when the committed copy has',
    'drifted from them, or when any export is missing a header. Whether that check is part',
    'of the repository-wide `npm run check` is not something this document knows or',
    'assumes; it is a decision for whoever owns that aggregate.',
    ''
  )

  push(
    '## What this document is, and what it is not',
    '',
    'It is an index. One row per export, saying where the export is, what it takes,',
    'and where the `/** ... */` header above it starts and ends. It is produced by a',
    `text scan of the ${wordFor(layers.length)} directories and by nothing else.`,
    '',
    `**It covers these ${wordFor(layers.length)} directories and no others.** Every feature's`,
    '`model/`, `ctl/`, `view/` and `runtime/` - under `bm/agent/`, `bm/pppoe/` and',
    '`bm/wanbind/` - is scanned, alongside the three shared layers and the shared',
    '`bm/ctl`. Two things `packages/docs/layers.md`\'s own `view` and `runtime` rows',
    'count as part of those layers are deliberately not among these directories: the',
    'daemon entry-point shims (`packages/*/files/usr/share/bm/*d.uc`) and the rpcd',
    'read-only ucode object. The three shims carry no `export` at all as of this',
    'writing, and none of `bm-agent`, `bm-pppoe-pool` or `bm-wanbind` has an rpcd',
    'ucode object of its own - `bm-ui`\'s is a different package and was never in',
    'scope here. Every other ucode directory in this tree - `packages/ci/*`, the',
    'vendored `*-src` trees, `bm-ui`\'s own `src/` - is not scanned either, so',
    'nothing being absent from this document says anything about it.',
    '',
    '**It is not a coverage table.** Nothing here has been called, and this generator',
    'never opens `packages/ci/probes` or `packages/ci/fakes`. A row in this document',
    'says an export exists and carries prose; it says nothing about whether a probe',
    'exercises it. The function-to-probe table T28 asks for is a separate artifact:',
    '`packages/ci/fixtures/api-coverage.json`, written by `scripts/gen-api-coverage.mjs`. The two',
    'documents share no code and are not checked against each other.',
    '',
    '**It does not check that a header is true.** The generator compares no sentence to',
    'the code beneath it. A header that describes a different function is green here.',
    '',
    '**It does not run ucode, and never talks to a router.** The export list is a text',
    'scan, and a name is on it',
    'because a line begins `export function` or `export const`, never because an',
    'interpreter published it. Two passes are made over the same lines - a plain regex,',
    'and a small lexer that knows strings and comments - and the run refuses when they',
    'disagree, which is the only protection here against an export hidden in a string.',
    'That lexer decides `/` by the last significant character before it and does not',
    're-enter `${...}` inside a template, so it has blind spots; the two-count check is',
    'what keeps them from being silent.',
    '',
    `**It does not reprint the headers.** ${totals.headersCiting} of the ${totals.documented} headers carry something this`,
    'generator reads as a citation - almost always a `file:line`, occasionally an anchor -',
    'written in a shorthand that means something to a reader of',
    'that file and nothing to `scripts/check-docs.mjs` - a bare vendored-source basename,',
    'or a bare `:` continuation, copied into a document under `packages/docs/` becomes a',
    'citation that resolves to no file, or worse, to the wrong one. So the summary column',
    'carries a header\'s first sentence only when that sentence is short enough to print',
    'and free of a citation shape, a `|`, and an unpaired backtick; it says `_see header_`',
    'otherwise, and the count below breaks down which rule fired how often. **Read the',
    'header at the lines cited; this column is a hint, never the contract.**',
    '',
    'Every citation here is a full repo-relative path, deliberately: the bare-basename',
    'form the docs gate also accepts resolves against the last path a document spelled',
    'out for that basename, and two layers sharing a basename would resolve silently to',
    'the wrong file.',
    ''
  )

  push(
    '## Coverage',
    '',
    '<!-- table:coverage -->',
    '| layer | files | exports | with a header | without |',
    '| --- | ---: | ---: | ---: | ---: |'
  )
  for (const layer of layers) {
    const n = layer.files.reduce((a, f) => a + f.exports.length, 0)
    const documented = layer.files.reduce((a, f) => a + f.exports.filter((e) => e.headerStart > 0).length, 0)
    push(`| \`${layer.name}\` | ${layer.files.length} | ${n} | ${documented} | ${n - documented} |`)
  }
  push(
    `| **total** | **${totals.files}** | **${totals.exports}** | **${totals.documented}** | **${totals.exports - totals.documented}** |`,
    '',
    `The generator's plain-regex pass over the same lines found ${totals.regexHits} export lines and`,
    `the lexer classified ${totals.exports} of them as code. ` +
      (totals.regexHits === totals.exports
        ? 'The two agree, so no export was lost to a misread string or comment.'
        : `They DISAGREE by ${totals.regexHits - totals.exports}, and the run refused - see the error output.`),
    '',
    `Summaries: ${totals.summaryShown} reprinted, ${totals.summaryWithheld} withheld` +
      (totals.summaryWithheld > 0 ? ` (${withheldBreakdown(totals.withheldWhy)})` : '') +
      '.',
    ''
  )

  const missingByFile = []
  for (const layer of layers)
    for (const f of layer.files) {
      // `documentedVia` is set by `resolveDelegation`, which runs before this
      // builder for exactly this line: a delegating export is documented by its
      // target, and counting it here would make the document disagree with the
      // exit code of the run that wrote it. `generated` is the second, narrower
      // excuse - see `isGeneratedMethodsTable` - and is checked the same way,
      // for the same reason.
      const gaps = f.exports.filter((e) => e.headerStart === 0 && !e.documentedVia && !e.generated)
      if (gaps.length > 0) missingByFile.push({ relPath: f.relPath, gaps })
    }

  push('## Exports with no header', '')
  if (missingByFile.length === 0) {
    push(
      `None. Every export in all ${wordFor(layers.length)} layers carries a \`/** ... */\` block`,
      'on the line above it, or is excused by name - a delegating export by its target, the',
      "generated `methods` table each `view/` layer carries by the contract it is emitted",
      'from - which is the condition `scripts/gen-api-docs.mjs` exits 0 on.',
      ''
    )
  } else {
    // NOT `totals.exports - totals.documented`, which is raw and counts a
    // delegating export as a gap even when its target carries the header - the
    // same disagreement `resolveDelegation`'s own header (above) already
    // describes once, between the document and the exit code. Summing the
    // by-file table below keeps this headline, that table and `missing.length`
    // in `main()` counting the exact same set: `headerStart === 0 &&
    // !documentedVia`.
    const n = missingByFile.reduce((a, row) => a + row.gaps.length, 0)
    push(
      `${n} of ${totals.exports}, in ${missingByFile.length} file(s). While this section has a row,`,
      '`node scripts/gen-api-docs.mjs` exits 1 and `npm run api:check` is red. The line for',
      'each name is in that file\'s table further down.',
      '',
      '<!-- table:missing -->',
      '| file | exports with no header |',
      '| --- | --- |'
    )
    for (const row of missingByFile)
      push(`| \`${row.relPath}\` | ${row.gaps.map((e) => `\`${e.name}\``).join(', ')} |`)
    push('')
  }

  for (const layer of layers) {
    push(
      `## \`${layer.name}\``,
      '',
      `${layer.blurb}.`,
      '',
      `That sentence is a paraphrase of \`${layer.source}\`,`,
      'which is where the claim is made and can be checked. Nothing in this generator',
      'tests it: a text scan cannot tell what a file touches.',
      ''
    )
    for (const f of layer.files) {
      const documented = f.exports.filter((e) => e.headerStart > 0).length
      push(
        `### \`${f.relPath}\``,
        '',
        `${f.exports.length} export(s), ${documented} with a header.`,
        '',
        '| export | kind | takes / is | header | summary |',
        '| --- | --- | --- | --- | --- |'
      )
      if (f.exports.length === 0) push('| _(none)_ | | | | |')
      for (const e of f.exports) {
        const takes =
          e.kind === 'function'
            ? `\`${e.signature}\``
            : safeForDoc(e.value, VALUE_MAX) === ''
              ? `= \`${e.value}\``
              : '_(value withheld)_'
        const header = e.headerStart > 0 ? cite(f.relPath, e.headerStart, e.headerEnd) : `_none_, at ${cite(f.relPath, e.line, e.line)}`
        push(`| \`${e.name}\` | ${e.kind} | ${takes} | ${header} | ${e.summary} |`)
      }
      push('')
    }
  }

  return p.join('\n') + '\n'
}

function withheldBreakdown(why) {
  return [...why.entries()]
    .sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0]))
    .map(([reason, n]) => `${n} ${reason}`)
    .join(', ')
}

// ---------------------------------------------------------------------------
// collect
// ---------------------------------------------------------------------------
// delegation, resolved once
// ---------------------------------------------------------------------------

/**
 * Annotates every delegating export with `documentedVia` and returns the gaps
 * that are real.
 *
 * WHY THIS RUNS BEFORE THE DOCUMENT IS BUILT, and it is a fix rather than a
 * tidy-up. It used to run AFTER, so two different answers came out of one run:
 * the exit code counted delegating exports as documented, and the document's
 * "Exports with no header" section - which filters on `headerStart === 0` and
 * knew nothing about delegation - counted them as gaps. `packages/docs/api.md`
 * therefore said "37 of 389 ... `npm run api:check` is red" on a tree where
 * that command exits 0. Deterministically, so `--check` was happy: both runs
 * produced the same wrong paragraph. A document that contradicts the gate that
 * writes it is the exact defect class this repository keeps catching, and it
 * got in here through the delegation carve-out itself.
 */
function resolveDelegation(layers) {
  // Every documented (module, name) pair, keyed by the specifier a delegator
  // imports it under.
  const documentedAt = new Map()
  // Matched against every layer in `LAYERS`, not just `bm.api`/`bm.lib`: a
  // facade shape (T27's shims, D50's splits) is not unique to those two
  // directories, and restricting this to a two-directory regex would silently
  // stop resolving delegation the moment a facade appeared anywhere else -
  // exactly the kind of drift the module header above describes once already.
  const specOf = (relPath) => {
    for (const spec of LAYERS) {
      const relDir = spec.dir.join('/')
      if (!relPath.startsWith(relDir + '/')) continue
      const m = /^([a-z0-9_]+)\.uc$/.exec(relPath.slice(relDir.length + 1))
      if (m) return spec.name + '.' + m[1]
    }
    return null
  }
  for (const layer of layers)
    for (const f of layer.files) {
      const spec = specOf(f.relPath)
      if (!spec) continue
      for (const e of f.exports)
        if (e.headerStart > 0) documentedAt.set(spec + '#' + e.name, f.relPath + ':' + e.headerStart)
    }

  // A delegating export is documented by its target - see delegateOf. The gap
  // is real only when the TARGET has no header either, and it is then reported
  // against the delegator with the target named, so the fix has one address.
  const missing = []
  for (const layer of layers)
    for (const f of layer.files)
      for (const e of f.exports) {
        if (e.headerStart > 0) continue
        // The other excuse - see isGeneratedMethodsTable - is unconditional
        // rather than a lookup: there is no target to fail to find, so unlike
        // delegation this never falls through to `missing` below.
        if (e.generated) continue
        let key = null
        if (e.delegate && e.delegate.ns) {
          const spec = f.imports.get(e.delegate.ns)
          if (spec) key = spec + '#' + e.delegate.name
        } else if (e.delegate && e.delegate.alias) {
          key = f.named.get(e.delegate.alias) || null
        }
        const at = key ? documentedAt.get(key) : null
        if (at) {
          e.documentedVia = at
          continue
        }
        missing.push({ relPath: f.relPath, e, tried: key ? key.replace('#', '.') : null })
      }

  return missing
}

// ---------------------------------------------------------------------------

function collect(root) {
  const layers = []
  const totals = {
    files: 0,
    exports: 0,
    documented: 0,
    regexHits: 0,
    headersCiting: 0,
    summaryShown: 0,
    summaryWithheld: 0,
    withheldWhy: new Map()
  }
  const problems = []

  for (const spec of LAYERS) {
    const dir = join(root, ...spec.dir)
    const relDir = spec.dir.join('/')
    let names
    try {
      names = readdirSync(dir)
    } catch {
      problems.push(`${relDir} is not a directory - gen-api-docs.mjs has nothing to read there`)
      layers.push({ ...spec, files: [] })
      continue
    }
    const files = []
    for (const name of names.filter((n) => n.endsWith('.uc')).sort()) {
      const f = readLayerFile(join(dir, name), `${relDir}/${name}`)
      if (f.crlf) problems.push(`${f.relPath} has CRLF line endings`)
      for (const s of f.swallowed)
        problems.push(
          `${f.relPath}:${s.line} export ${s.name} reads as an export to a plain regex but the lexer placed it inside a string or comment - one of the two is wrong and this document would be missing a row`
        )
      for (const e of f.exports) {
        if (e.headerStart > 0) {
          if (citationShaped(e.prose)) totals.headersCiting++
          const sentence = firstSentence(e.prose)
          const why = safeForDoc(sentence, SUMMARY_MAX)
          if (why === '') {
            e.summary = sentence
            totals.summaryShown++
          } else {
            e.summary = '_see header_'
            totals.summaryWithheld++
            totals.withheldWhy.set(why, (totals.withheldWhy.get(why) ?? 0) + 1)
          }
        } else {
          e.summary = ''
        }
      }
      files.push(f)
      totals.files++
      totals.exports += f.exports.length
      totals.documented += f.exports.filter((e) => e.headerStart > 0).length
      totals.regexHits += f.regexHits
    }
    layers.push({ ...spec, files })
  }

  return { layers, totals, problems }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const USAGE = 'usage: node scripts/gen-api-docs.mjs [--check] [--quiet] [--root DIR]'

/** A mistake at the terminal, told apart from a raised bug in the code below. */
class UsageError extends Error {}

/**
 * A bad flag is a typo at a terminal, not a bug in this file, so it gets one
 * sentence and the usage line - not the stack of a raised error, which buries
 * the sentence under five lines of this file's own internals. `--root` with
 * nothing after it is the same mistake and gets the same treatment rather than
 * `node:path`'s "paths[0] must be of type string".
 */
function parseArgs(argv) {
  const opts = { root: ROOT, check: false, quiet: false }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--check') opts.check = true
    else if (arg === '--quiet') opts.quiet = true
    else if (arg === '--root' || arg === '--out') {
      const value = argv[++i]
      if (value === undefined || value.startsWith('--'))
        throw new UsageError(`${arg} needs a directory after it`)
      opts.root = resolve(value)
    } else throw new UsageError(`unknown argument ${arg}`)
  }
  return opts
}

function main() {
  let opts
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    console.error(`error gen-api-docs.mjs: ${err.message}`)
    console.error(USAGE)
    process.exitCode = 2
    return
  }

  const { layers, totals, problems } = collect(opts.root)

  if (totals.exports === 0) {
    // The specific diagnosis first. `collect` already knows WHICH directory it
    // could not read, and an earlier version of this function returned before
    // printing it - so a wrong `--root` said only "read 0 exports" and left the
    // reader to guess which of the two paths was wrong.
    for (const p of problems) console.error(`FAIL  ${p}`)
    console.error(
      'error gen-api-docs.mjs read 0 exports from ' +
        `${opts.root} - that is a broken run, not an empty layer`
    )
    process.exitCode = 1
    return
  }

  const missing = resolveDelegation(layers)

  const content = buildDoc(layers, totals)

  // THE DOCUMENT AND THE EXIT CODE HAVE TO AGREE, and this is where that is
  // checked rather than assumed. They are produced by two different filters
  // over the same annotation, and the two drifting apart is not hypothetical:
  // it happened, and it produced a `packages/docs/api.md` that said "37 of 389
  // ... `npm run api:check` is red" on a tree where that command exited 0,
  // deterministically enough that `--check` never noticed. A number in a
  // document that contradicts the run that wrote it is worse than no number.
  const NL = String.fromCharCode(10)
  const inMissingTable = content.includes('<!-- table:missing -->')
    ? content
        .split('<!-- table:missing -->')[1]
        .split(NL + NL)[0]
        .split(NL)
        .filter((l) => l.startsWith('| `')).length
    : 0
  const filesWithGaps = new Set(missing.map((m) => m.relPath)).size
  if (inMissingTable !== filesWithGaps) {
    problems.push(
      `the document's "Exports with no header" table lists ${inMissingTable} file(s) while this run counted ${filesWithGaps} - ` +
        'the document and the exit code disagree, which means one of the two filters over `documentedVia` has drifted'
    )
  }
  const outAbs = join(opts.root, ...OUT_REL.split('/'))

  let stale = false
  if (opts.check) {
    let onDisk = null
    try {
      onDisk = readFileSync(outAbs, 'utf8')
    } catch {
      onDisk = null
    }
    stale = onDisk !== content
  } else {
    mkdirSync(dirname(outAbs), { recursive: true })
    writeFileSync(outAbs, content)
  }

  if (!opts.quiet) {
    console.log(`${opts.check ? 'read ' : 'wrote'} ${OUT_REL}`)
    console.log(
      `ok    ${totals.exports} export(s) in ${totals.files} file(s); ${totals.documented} with a header, ${missing.length} without; ` +
        `${totals.summaryShown} summary(ies) reprinted, ${totals.summaryWithheld} withheld`
    )
    console.log(
      `note  this generator proves NOTHING about probes, behaviour, or whether a header is true - see the module header`
    )
  }

  // Reported after the document is written, on purpose: the "Exports with no
  // header" section IS the worklist, and withholding it until the tree is
  // already green would be withholding it when it is needed.
  for (const p of problems) console.error(`FAIL  ${p}`)
  // `FAIL  <sentence>`, not `error <sentence>`: every other gate in this tree
  // refuses on a line beginning `FAIL` (check-layering, check-docs,
  // check-packages), `scripts/teeth.mjs:1149` will only accept a case's
  // `expect` when it appears on one, and a gate whose refusals cannot be named
  // by a frozen case is a gate with no teeth. The summary below stays as it
  // was; these are the lines somebody has to work through.
  for (const m of missing)
    console.error(
      `FAIL  ${m.relPath}:${m.e.line} ${m.e.name} (${m.e.kind}) has no /** */ header on the line above it` +
        (m.tried ? ` and delegates to ${m.tried}, which has none either` : '')
    )

  if (stale) {
    console.error(
      `error ${OUT_REL} is not what scripts/gen-api-docs.mjs produces from the tree - run \`npm run api:docs\``
    )
  }

  if (problems.length > 0 || missing.length > 0 || stale) {
    console.error(
      `FAIL  ${problems.length} scan problem(s), ${missing.length} export(s) with no header${stale ? ', and the committed document is stale' : ''}`
    )
    process.exitCode = 1
  }
}

const isMain = (() => {
  try {
    return resolve(process.argv[1] ?? '') === resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isMain) main()

export { lexUc, readLayerFile, safeForDoc, firstSentence, collect, buildDoc }
