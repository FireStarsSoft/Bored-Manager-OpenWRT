#!/usr/bin/env node
//
// check-teeth.mjs - the static gate on `packages/ci/teeth/*.json`.
//
// `scripts/teeth.mjs` proves a case has teeth by RUNNING it: green, plant,
// red at the named assertion, restore. That costs a WSL round trip per run and
// it needs the lock nobody else may hold, so it is not something a reviewer
// reaches for while writing a case. This gate is the half that can be decided
// by reading: every field is there, `find` names exactly one place, and - the
// reason it exists - `expect` NAMES A WHOLE ASSERTION rather than a fragment
// of one.
//
// It refuses two kinds of case, and the difference matters when you are the
// one being refused:
//
//   * a case `teeth.mjs` could NEVER certify - an `expect` its baseline regex
//     cannot match, a `find` that is not in the file, a field it would not
//     read. Fixing these costs nothing; they were never going to work.
//
//   * a case `teeth.mjs` WOULD certify while naming its assertion
//     ambiguously - an `expect` that stops half way through a label at a `:`,
//     or one naming a label two call sites print. The runner is happy and the
//     report is not trustworthy, which is worse than a refusal. Each of those
//     messages says so, so nobody reads them as "the runner would reject
//     this".
//
// WHY THE `expect` RULE NEEDS A GATE (open item O41)
//
//   `teeth.mjs`'s `namesExpectGreenUcode` builds
//
//       /ok\s+<expect>\s*(?:=|:)/
//
//   and requires it to match the UNMUTATED run's output. A probe prints
//   `  ok    <label> = <json>` (`check`/`says`) or `  ok    <label>: resolved`
//   (`resolves`) - see packages/ci/fakes/probe.uc - so that regex says
//   `expect` has to start where the label starts. An `expect` copied out of
//   the MIDDLE of a label matches nothing and the case can never be certified.
//   Three cases in one round were written that way. None of them was caught
//   until somebody re-anchored them by hand, because the only automatic check
//   in the neighbourhood counted `find` anchors, and an anchor count cannot
//   see this class at all.
//
// WHAT THIS GATE CANNOT SEE - read this before trusting a green run
//
//   1. It does not run a single probe. It reads the probe's SOURCE for the
//      labels the probe could print. A label sitting in a branch that never
//      executes, or behind an `if` nothing satisfies, is a label this gate
//      counts and `teeth.mjs` would not find in any output. So green here
//      means "`expect` names a whole assertion that is WRITTEN", never "that
//      assertion runs" and never "the case has teeth". Only `teeth.mjs`
//      decides the second thing, and only by running.
//
//   2. It reads a label only when the label is written down: a literal, a
//      chain of them joined by `+`, or one of those with a loop variable whose
//      every value is spelt out in a `for (let x in [ … ])` right there. A
//      label built any other way (a `sprintf`, a real value, a `?:`) is one
//      this gate cannot know. Every run prints how many such sites it saw, and
//      an `expect` it cannot find in a probe that has one is reported UNPROVEN
//      rather than failed.
//
//   3. It reads ONE file per probe and does not follow its imports, and it
//      recognises an assertion printer as `check`/`says`/`resolves` or a
//      `function name(label, …)` that forwards its own first parameter to one
//      of those. A label reaching a printer any other way - through an
//      imported helper, through `const f = (label) => check(label, …)` - is a
//      label this gate does not see. It does not turn that into a FAIL on its
//      own: an `expect` it cannot place, whose text IS in the probe as a
//      string, is reported UNPROVEN. Only an `expect` whose text is nowhere in
//      the probe at all is failed.
//
//   4. For a case whose probe is a gate script and whose `file` is something
//      else, the gate's FAIL line quotes the planted text at run time -
//      nothing static can predict it, and `teeth.mjs` does not try either
//      (it certifies those on the run alone). Every run counts them; the
//      one sub-case that IS decidable is checked - `file` === `probe`, where
//      teeth.mjs demands `expect` appear in the gate's own source.
//
//   5. On the vitest side it decides one thing exactly - two `it()`s carrying
//      the same title, which `teeth.mjs` refuses - and one thing loosely: a
//      full name `<suite …> <title>`, which it accepts whenever the suite
//      words are describe titles from that file, without working out which
//      `describe` actually encloses the test. It does not model
//      `namesVitestAssertion`'s allowance for a title the reporter truncated
//      with a `…`, so an `expect` that is longer than the title it names is
//      failed here and would have been certified there.
//
//   6. It says nothing about whether the mutation in `replace` actually
//      breaks the thing `expect` asserts on. That is the whole of what
//      running proves and none of it is visible from here.
//
// THE STATE OF THIS GATE'S OWN TEETH
//
//   `packages/ci/teeth/gate-teeth.json` carries a case for each refusal
//   above. When they were written, each was checked by REPLAYING what
//   `runOnceGate` does - green, plant, exit 1 with a FAIL line carrying the
//   case's `expect`, restore - against a copy of the tree, because
//   `scripts/teeth.mjs` needs a lock this file's author did not hold. Fourteen
//   of fourteen answered, and the tree was green again after each. That is a
//   simulation of the runner's rule and not the runner: until
//   `npm run teeth:gates` has reported on them, "this gate has teeth" is a
//   reading, not a result.
//
// Usage:
//
//   node scripts/check-teeth.mjs                  every packages/ci/teeth/*.json
//   node scripts/check-teeth.mjs a.json b.json    only those case files
//   node scripts/check-teeth.mjs --teeth <dir>    case files from <dir> instead
//                                                 (`file`/`probe` still resolve
//                                                  against the repository root)
//   node scripts/check-teeth.mjs --root <dir>     resolve everything under <dir>
//   node scripts/check-teeth.mjs --verbose        list the undecidable ones too
//
// Exit 0 when every case passes every decidable check, 1 otherwise.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const DEFAULT_ROOT = resolve(HERE, '..')

/** Forward slashes everywhere, so a path prints the same on both platforms
 * and compares equal to the forward-slash paths the case files carry. */
function fwd(p) {
  return String(p).split('\\').join('/')
}

// ---------------------------------------------------------------------------
// the case schema - deliberately a restatement of teeth.mjs, not an import
// ---------------------------------------------------------------------------
//
// `scripts/teeth.mjs` exports `loadCasesFromFile`, and importing it would keep
// the two in lockstep for free. It is not imported, for one reason that
// matters more: it THROWS on the first bad case, so a file with four problems
// reports one and hides three, and a reviewer fixes them one round trip at a
// time. This gate reads every case and reports every problem in one run, so it
// carries its own copy of the schema. The copy is small and the fields have
// not moved since teeth.mjs was written; `REQUIRED_STRING_FIELDS` below is the
// same list, in the same order, as the one in `teeth.mjs`.

const REQUIRED_STRING_FIELDS = ['label', 'file', 'find', 'replace', 'probe', 'expect']
/** Empty is legal for exactly one of them: deleting a guard clause is the most
 * ordinary planted bug there is. (teeth.mjs, validateCase.) */
const MAY_BE_EMPTY = new Set(['replace'])
/** Fields teeth.mjs reads beyond the required six. Anything else in a case
 * object is a typo that would be silently ignored by the runner. */
const OPTIONAL_FIELDS = new Set(['timeoutMs', 'vitestConfig'])
/** teeth.mjs: `"timeoutMs" must be an integer >= MIN_TIMEOUT_MS`. */
const MIN_TIMEOUT_MS = 1000

/** teeth.mjs's `probeKind`: `.uc` -> check-ucode.sh, `scripts/*.mjs` -> that
 * gate, anything else -> vitest. */
function probeKind(probe) {
  const rel = fwd(probe)
  if (rel.endsWith('.uc')) return 'ucode'
  if (/^scripts\/[^/]+\.mjs$/.test(rel)) return 'gate'
  return 'vitest'
}

// ---------------------------------------------------------------------------
// a ucode lexer, only as much of one as finding a call's first argument needs
// ---------------------------------------------------------------------------

const IDENT_START = /[A-Za-z_$]/
const IDENT_PART = /[A-Za-z0-9_$]/

/** After these, a `/` opens a regex literal rather than dividing. Everything
 * that can END an expression (an identifier that is not a keyword, a number, a
 * string, `)`, `]`) means division. */
const REGEX_AFTER_KEYWORD = new Set([
  'return', 'typeof', 'delete', 'in', 'of', 'case', 'do', 'else', 'yield', 'void', 'new', 'if', 'while'
])

function regexCanStart(prev) {
  if (!prev) return true
  if (prev.type === 'ident') return REGEX_AFTER_KEYWORD.has(prev.value)
  if (prev.type === 'number' || prev.type === 'string' || prev.type === 'regex') return false
  if (prev.type === 'punct') return prev.value !== ')' && prev.value !== ']'
  return true
}

/** `\n` and friends, so a label written with an escape compares equal to the
 * label the probe prints. An escape this does not know keeps its own
 * character and drops the backslash, which is what ucode does too. */
const SIMPLE_ESCAPES = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', v: '\v', '0': '\0', '\\': '\\', "'": "'", '"': '"' }

function decodeEscape(src, at) {
  const d = src[at + 1]
  if (d === undefined) return ['\\', at + 1]
  if (d === '\n') return ['', at + 2] // a line continuation contributes nothing
  if (d === 'x') {
    const hex = src.slice(at + 2, at + 4)
    if (/^[0-9a-fA-F]{2}$/.test(hex)) return [String.fromCharCode(parseInt(hex, 16)), at + 4]
  }
  if (d === 'u') {
    const hex = src.slice(at + 2, at + 6)
    if (/^[0-9a-fA-F]{4}$/.test(hex)) return [String.fromCharCode(parseInt(hex, 16)), at + 6]
  }
  if (Object.hasOwn(SIMPLE_ESCAPES, d)) return [SIMPLE_ESCAPES[d], at + 2]
  return [d, at + 2]
}

/**
 * Tokens, with comments and regex literals removed and string VALUES decoded.
 *
 * Regex literals have to be recognised even though nothing here wants one: a
 * probe is full of `match(text, /wanted .../)`, and a lexer that read those
 * slashes as division would take the rest of the file's quotes for string
 * openers and lose every label after the first regex.
 */
function lexUcode(source) {
  const tokens = []
  const n = source.length
  let i = 0
  let line = 1
  let prev = null
  const push = (tok) => {
    tokens.push(tok)
    prev = tok
  }
  while (i < n) {
    const c = source[i]
    if (c === '\n') {
      line++
      i++
      continue
    }
    if (c === ' ' || c === '\t' || c === '\r') {
      i++
      continue
    }
    if (c === '/' && source[i + 1] === '/') {
      while (i < n && source[i] !== '\n') i++
      continue
    }
    if (c === '/' && source[i + 1] === '*') {
      i += 2
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') line++
        i++
      }
      i += 2
      continue
    }
    if (c === "'" || c === '"') {
      const startLine = line
      let j = i + 1
      let value = ''
      let closed = false
      while (j < n) {
        const d = source[j]
        if (d === '\\') {
          const [ch, next] = decodeEscape(source, j)
          for (let k = j; k < next; k++) if (source[k] === '\n') line++
          value += ch
          j = next
          continue
        }
        if (d === c) {
          closed = true
          j++
          break
        }
        if (d === '\n') line++
        value += d
        j++
      }
      push({ type: 'string', value, line: startLine, closed })
      i = j
      continue
    }
    if (c === '/' && regexCanStart(prev)) {
      let j = i + 1
      let inClass = false
      let terminated = false
      while (j < n) {
        const d = source[j]
        if (d === '\\') {
          j += 2
          continue
        }
        if (d === '\n') break
        if (d === '[') inClass = true
        else if (d === ']') inClass = false
        else if (d === '/' && !inClass) {
          j++
          terminated = true
          break
        }
        j++
      }
      if (terminated) {
        while (j < n && /[a-zA-Z]/.test(source[j])) j++
        push({ type: 'regex', value: source.slice(i, j), line })
        i = j
        continue
      }
      // Not a regex after all - fall through and treat it as punctuation.
    }
    if (IDENT_START.test(c)) {
      let j = i + 1
      while (j < n && IDENT_PART.test(source[j])) j++
      push({ type: 'ident', value: source.slice(i, j), line })
      i = j
      continue
    }
    if (/[0-9]/.test(c)) {
      let j = i
      while (j < n && /[0-9a-fA-FxXoObB._]/.test(source[j])) j++
      push({ type: 'number', value: source.slice(i, j), line })
      i = j
      continue
    }
    push({ type: 'punct', value: c, line })
    i++
  }
  return tokens
}

const OPENERS = new Set(['(', '[', '{'])
const CLOSERS = new Set([')', ']', '}'])

/**
 * The tokens of the first argument of the call whose `(` sits at `open`, and
 * the index of the `,` or `)` that ended it.
 */
function firstArgumentTokens(tokens, open) {
  const parts = []
  let depth = 0
  for (let k = open + 1; k < tokens.length; k++) {
    const t = tokens[k]
    if (t.type === 'punct') {
      if (OPENERS.has(t.value)) {
        depth++
        parts.push(t)
        continue
      }
      if (CLOSERS.has(t.value)) {
        if (depth === 0) return { parts, end: k }
        depth--
        parts.push(t)
        continue
      }
      if (t.value === ',' && depth === 0) return { parts, end: k }
    }
    parts.push(t)
  }
  return { parts, end: tokens.length }
}

/**
 * `for (let NAME in [ 'a', 'b', … ])` - the loop variables whose every value is
 * written down in the file.
 *
 * A probe asserts inside one of these more often than it looks:
 *
 *     for (let bad in [ 'extra', 'extra_src', … ])
 *         check('ensureZone refuses ' + bad + ', which fw4 warns …', …);
 *
 * The label is built, so it is not a literal, but every label that loop can
 * print IS written in the source - and a case naming one of them is a case
 * this gate can decide instead of shrugging at. ucode iterates an array's
 * VALUES with `in`, which is what makes the substitution the right one.
 *
 * A name bound by two different loops keeps the union: over-reading a value
 * can only turn a FAIL into a pass here, never a pass into a FAIL.
 */
function loopConstants(tokens) {
  const out = new Map()
  for (let k = 0; k + 5 < tokens.length; k++) {
    if (!(tokens[k].type === 'ident' && tokens[k].value === 'for')) continue
    if (!(tokens[k + 1].type === 'punct' && tokens[k + 1].value === '(')) continue
    if (!(tokens[k + 2].type === 'ident' && (tokens[k + 2].value === 'let' || tokens[k + 2].value === 'const'))) continue
    const name = tokens[k + 3]
    if (!name || name.type !== 'ident') continue
    if (!(tokens[k + 4].type === 'ident' && tokens[k + 4].value === 'in')) continue
    if (!(tokens[k + 5].type === 'punct' && tokens[k + 5].value === '[')) continue
    const values = []
    let j = k + 6
    let wantValue = true
    let clean = true
    for (; j < tokens.length; j++) {
      const t = tokens[j]
      if (t.type === 'punct' && t.value === ']') break
      if (wantValue) {
        if (t.type !== 'string' || t.closed !== true) {
          clean = false
          break
        }
        values.push(t.value)
        wantValue = false
        continue
      }
      if (!(t.type === 'punct' && t.value === ',')) {
        clean = false
        break
      }
      wantValue = true
    }
    if (!clean || values.length === 0) continue
    const seen = out.get(name.value) ?? []
    out.set(name.value, [...new Set([...seen, ...values])])
  }
  return out
}

/** Never build more than this many labels out of one call site's loop
 * variables. A cross product is the one place a reader-only gate could spend
 * real time, and past a handful of values the answer stops being useful. */
const MAX_EXPANSION = 256

/**
 * Every string a call's first argument could be: `null` when that is not
 * knowable from the source.
 *
 * A literal, one or more joined by `+`, and - where `loopVars` says every
 * value is written down - a loop variable in the middle of such a chain.
 * Anything else (a `sprintf`, a real value, a `?:`) is not readable from here
 * and answers `null`, which is what the caller counts as a dynamic site.
 *
 * `fromLoop` says a loop variable was substituted. The caller does not count
 * those towards "two call sites print this label": the substitution takes the
 * UNION of every loop that binds the name, so it can invent a pair of labels
 * one loop alone would never produce, and a duplicate invented that way would
 * be a FAIL nobody could act on.
 */
function literalValues(parts, loopVars) {
  if (parts.length === 0 || parts.length % 2 === 0) return null
  let out = ['']
  let fromLoop = false
  for (let k = 0; k < parts.length; k++) {
    if (k % 2 === 1) {
      if (!(parts[k].type === 'punct' && parts[k].value === '+')) return null
      continue
    }
    const t = parts[k]
    let pieces
    if (t.type === 'string' && t.closed === true) pieces = [t.value]
    else if (t.type === 'ident' && loopVars.has(t.value)) {
      pieces = loopVars.get(t.value)
      fromLoop = true
    } else return null
    if (out.length * pieces.length > MAX_EXPANSION) return null
    const next = []
    for (const head of out) for (const piece of pieces) next.push(head + piece)
    out = next
  }
  return { values: out, fromLoop }
}

/** The index of the `}` closing the block that opens at `open`. */
function matchingBrace(tokens, open) {
  let depth = 0
  for (let k = open; k < tokens.length; k++) {
    const t = tokens[k]
    if (t.type !== 'punct') continue
    if (t.value === '{') depth++
    else if (t.value === '}') {
      depth--
      if (depth === 0) return k
    }
  }
  return tokens.length - 1
}

/** `function name(first, …) { … }` - the declarations a wrapper could be. */
function functionDeclarations(tokens) {
  const out = []
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k]
    if (!(t.type === 'ident' && t.value === 'function')) continue
    const name = tokens[k + 1]
    const open = tokens[k + 2]
    const firstParam = tokens[k + 3]
    if (!name || name.type !== 'ident') continue
    if (!open || open.type !== 'punct' || open.value !== '(') continue
    if (!firstParam || firstParam.type !== 'ident') continue
    let close = k + 3
    let depth = 1
    while (close < tokens.length && depth > 0) {
      close++
      const c = tokens[close]
      if (c && c.type === 'punct' && c.value === '(') depth++
      else if (c && c.type === 'punct' && c.value === ')') depth--
    }
    let brace = close + 1
    while (brace < tokens.length && !(tokens[brace].type === 'punct' && tokens[brace].value === '{')) brace++
    if (brace >= tokens.length) continue
    out.push({ name: name.value, param: firstParam.value, from: brace, to: matchingBrace(tokens, brace), line: t.line })
  }
  return out
}

/** The three assertion printers in packages/ci/fakes/probe.uc. Every `ok`
 * line a probe can put in front of teeth.mjs comes from one of them. */
const BASE_ASSERTIONS = ['check', 'says', 'resolves']

/**
 * The set of names that print an assertion in this file: the three from
 * `probe.uc`, plus any local function that FORWARDS its own first parameter as
 * the label - `function same(what, ucodeAnswer, nativeAnswer)` in
 * packages/ci/probes/api/rtnl_parity.uc is one (it ends in
 * `check(what, 'identical', 'identical')`), and without this every one of its
 * call sites would look like a label nobody asserts on.
 *
 * Only the `function name(…)` shape is recognised. A printer bound any other
 * way is item 3 in this file's header.
 */
function assertionNames(tokens) {
  const names = new Set(BASE_ASSERTIONS)
  const wrappers = []
  const decls = functionDeclarations(tokens)
  let grew = true
  while (grew) {
    grew = false
    for (const d of decls) {
      if (names.has(d.name)) continue
      for (let k = d.from; k <= d.to; k++) {
        const t = tokens[k]
        if (t.type !== 'ident' || !names.has(t.value)) continue
        const open = tokens[k + 1]
        if (!open || open.type !== 'punct' || open.value !== '(') continue
        const { parts } = firstArgumentTokens(tokens, k + 1)
        if (parts.length === 1 && parts[0].type === 'ident' && parts[0].value === d.param) {
          names.add(d.name)
          wrappers.push(d.name)
          grew = true
          break
        }
      }
    }
  }
  return { names, wrappers }
}

/**
 * Every assertion label a `.uc` probe could print, read from its source.
 *
 * `labels` maps a label to `{ line, sites, fromLoop }`: the first line it was
 * seen on, how many call sites spell it out in full, and whether any of them
 * needed a loop variable substituted. `dynamic` is how many assertion call
 * sites had a label this cannot read at all.
 */
function scanUcodeLabels(source) {
  const tokens = lexUcode(source)
  const { names, wrappers } = assertionNames(tokens)
  const loopVars = loopConstants(tokens)
  const labels = new Map()
  let dynamic = 0
  let expanded = 0
  const dynamicLines = []
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k]
    if (t.type !== 'ident' || !names.has(t.value)) continue
    const open = tokens[k + 1]
    if (!open || open.type !== 'punct' || open.value !== '(') continue
    // The declaration of a wrapper is not a call to it.
    const before = tokens[k - 1]
    if (before && before.type === 'ident' && before.value === 'function') continue
    const { parts } = firstArgumentTokens(tokens, k + 1)
    // A wrapper's own body forwards its parameter; that is not a call site
    // with a label, it is the forwarding this scan already accounted for.
    if (parts.length === 1 && parts[0].type === 'ident') continue
    const read = literalValues(parts, loopVars)
    if (read === null) {
      dynamic++
      if (dynamicLines.length < 8) dynamicLines.push(`${t.value}() at line ${t.line}`)
      continue
    }
    if (read.values.length > 1) expanded++
    for (const value of read.values) {
      const seen = labels.get(value)
      if (!seen) {
        labels.set(value, { line: t.line, sites: read.fromLoop ? 0 : 1, fromLoop: read.fromLoop })
        continue
      }
      if (read.fromLoop) seen.fromLoop = true
      else seen.sites++
    }
  }
  return { labels, dynamic, dynamicLines, wrappers, expanded }
}

// ---------------------------------------------------------------------------
// teeth.mjs's own question, asked of a label instead of an output line
// ---------------------------------------------------------------------------

function escapeForRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/** Verbatim from `namesExpectGreenUcode` in scripts/teeth.mjs - the regex the
 * unmutated run has to satisfy before a case is allowed to have teeth. */
function teethExpectRegExp(expect) {
  return new RegExp(`ok\\s+${escapeForRegExp(expect)}\\s*(?:=|:)`)
}

/** The two lines packages/ci/fakes/probe.uc can print for a passing label:
 * `check`/`says` print `= <json>`, `resolves` prints `: resolved`. Which one a
 * given label uses does not change the answer - teeth.mjs's regex accepts
 * either - so both are offered and the label is judged on the pair. */
function passingLinesFor(label) {
  return [`  ok    ${label} = "x"`, `  ok    ${label}: resolved`]
}

/**
 * How `expect` stands against the labels one probe can print.
 *
 *   exact       - it IS a label. The only shape a case should have.
 *   fragment    - teeth.mjs's regex would still match, because the label
 *                 carries a `:` or `=` right where `expect` stops. Legal to
 *                 the runner, but it names half an assertion, and the half it
 *                 names moves the moment somebody edits the rest.
 *   inside      - it sits in the middle or at the end of a label. This is
 *                 O41's shape: teeth.mjs can never certify it.
 *   none        - no label contains it at all.
 */
function judgeExpect(expect, labels) {
  if (labels.has(expect)) return { verdict: 'exact' }
  const rx = teethExpectRegExp(expect)
  const fragments = []
  const inside = []
  for (const label of labels.keys()) {
    if (passingLinesFor(label).some((line) => rx.test(line))) fragments.push(label)
    else if (label.includes(expect)) inside.push(label)
  }
  if (fragments.length > 0) return { verdict: 'fragment', labels: fragments }
  if (inside.length > 0) return { verdict: 'inside', labels: inside }
  return { verdict: 'none' }
}

// ---------------------------------------------------------------------------
// the vitest and gate probes, as far as reading can take them
// ---------------------------------------------------------------------------

/**
 * What a vitest file's assertions could be called.
 *
 * `teeth.mjs` (`namesVitestAssertion`) matches by EQUALITY against a test's
 * own title or its full name `<suite …> <title>`, never by substring, and the
 * baseline run refuses the case unless exactly one assertion answers to it. So
 * two things have to come out of the source: how many `it()`s carry each
 * title, and which full names the file could produce.
 *
 * `titles` counts `it`/`test` titles. `suites` is every `describe` title -
 * NOT offered as an assertion name, because no assertion in vitest's report
 * answers to a suite title alone; they are only the words a full name may be
 * built from. `rows` is the titles of a table-driven `it.each` (see below).
 *
 * Nesting is deliberately not modelled - see `resolvesAsFullName`.
 */
function scanVitestTitles(source) {
  const titles = new Map()
  const suites = new Set()
  const rows = new Set()
  let dynamic = 0
  const rx = /\b(describe|it|test)(?:\.(?:each|only|skip|todo|concurrent|sequential|fails|runIf|skipIf)(?:\([\s\S]*?\))?)*\s*\(\s*(['"])((?:\\.|(?!\2)[^\\])*)\2/g
  let m
  while ((m = rx.exec(source)) !== null) {
    const kind = m[1]
    const value = m[3].replace(/\\(['"\\])/g, '$1')
    // `it.each(X)('$name', …)` is a placeholder vitest fills per row. A `$`
    // in front of a letter, `_` or `#` is the only spelling that names one;
    // a title that just contains a dollar sign is a title, not a template.
    if (/\$[A-Za-z_#]/.test(value)) {
      dynamic++
      continue
    }
    if (kind === 'describe') {
      suites.add(value)
      continue
    }
    titles.set(value, (titles.get(value) ?? 0) + 1)
  }
  // This repository writes `it.each` rows as object literals with a `name:`
  // field in the same file, so the text of a table-driven title IS readable -
  // just not which table, which suite, or how many rows share it. They are
  // offered as titles the file can produce and never counted for uniqueness.
  const rowNames = /(^|[\s{,])name\s*:\s*(['"])((?:\\.|(?!\2)[^\\])*)\2/g
  let r
  while ((r = rowNames.exec(source)) !== null) {
    rows.add(r[3].replace(/\\(['"\\])/g, '$1'))
  }
  return { titles, suites, rows, dynamic }
}

/**
 * Could `expect` be the full name of a test in this file - `<suite …> <title>`
 * for any nesting of describes?
 *
 * Which `describe` encloses which `it` is not read. `expect` is accepted when
 * it ends in a title the file defines and the words in front of it are suite
 * titles the file defines. That is looser than the truth - a full name pairing
 * a suite with a test it does not contain would pass here - and loose in the
 * safe direction: modelling the nesting badly would FAIL a correctly named
 * case, which is the one outcome a gate in `npm run check` must not have.
 */
function resolvesAsFullName(expect, scan) {
  // Memoised: without it, suite titles that are prefixes of one another turn
  // this into an exponential walk over a long full name.
  const decided = new Map()
  const consumesSuites = (head) => {
    if (head === '') return true
    if (decided.has(head)) return decided.get(head)
    decided.set(head, false)
    let answer = false
    for (const suite of scan.suites) {
      if (head === suite || (head.startsWith(`${suite} `) && consumesSuites(head.slice(suite.length + 1)))) {
        answer = true
        break
      }
    }
    decided.set(head, answer)
    return answer
  }
  for (const title of [...scan.titles.keys(), ...scan.rows]) {
    if (!expect.endsWith(` ${title}`)) continue
    if (consumesSuites(expect.slice(0, expect.length - title.length - 1))) return true
  }
  return false
}

// ---------------------------------------------------------------------------
// reading the case files
// ---------------------------------------------------------------------------

function discoverCaseFiles(teethDir) {
  if (!existsSync(teethDir)) return []
  return readdirSync(teethDir)
    .filter((name) => name.endsWith('.json'))
    .sort()
    .map((name) => join(teethDir, name))
}

/** Every case in a file, or the reason the file could not be read. Never
 * throws - a broken file is one failure, not the end of the run. */
function readCaseFile(path) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (e) {
    return { error: `cannot be read: ${e.message}` }
  }
  let raw
  try {
    raw = JSON.parse(text)
  } catch (e) {
    return { error: `is not valid JSON: ${e.message}` }
  }
  if (raw === null || typeof raw !== 'object') return { error: 'is not a case object or an array of them' }
  const list = Array.isArray(raw) ? raw : [raw]
  // A case file emptied out is a gate that lost its teeth without saying so.
  if (list.length === 0) return { error: 'holds no cases - an empty case file reads as "nothing to check here" in every report that counts it' }
  return { cases: list }
}

// ---------------------------------------------------------------------------
// the checks
// ---------------------------------------------------------------------------

/** Occurrences of `needle` in `hay`, counted the way teeth.mjs plants: a
 * literal, non-overlapping search over the file's exact bytes. */
function countOccurrences(hay, needle) {
  if (needle === '') return 0
  let count = 0
  let at = 0
  for (;;) {
    const found = hay.indexOf(needle, at)
    if (found === -1) return count
    count++
    at = found + needle.length
  }
}

class Report {
  constructor() {
    this.failures = []
    this.unproven = []
    /** Undecidable for a reason that is a property of the CASE KIND rather
     * than of the case - every gate case planted into a file its gate reads
     * is one. They are counted in every run and listed only under
     * `--verbose`, because forty identical sentences drown the four that
     * name something a reader could act on. */
    this.expected = []
  }

  fail(where, message) {
    this.failures.push(`${where}: ${message}`)
  }

  unprove(where, message) {
    this.unproven.push(`${where}: ${message}`)
  }

  expect(where, message) {
    this.expected.push(`${where}: ${message}`)
  }
}

/** A file's text, read once per run however many cases point at it. */
function makeReader(root) {
  const cache = new Map()
  return (relPath) => {
    if (cache.has(relPath)) return cache.get(relPath)
    const abs = join(root, relPath)
    let value
    try {
      value = statSync(abs).isFile() ? readFileSync(abs, 'utf8') : null
    } catch {
      value = null
    }
    cache.set(relPath, value)
    return value
  }
}

function makeLabelScanner(read) {
  const cache = new Map()
  return (relPath) => {
    if (cache.has(relPath)) return cache.get(relPath)
    const source = read(relPath)
    const value = source === null ? null : scanUcodeLabels(source)
    cache.set(relPath, value)
    return value
  }
}

function makeTitleScanner(read) {
  const cache = new Map()
  return (relPath) => {
    if (cache.has(relPath)) return cache.get(relPath)
    const source = read(relPath)
    const value = source === null ? null : scanVitestTitles(source)
    cache.set(relPath, value)
    return value
  }
}

function checkStructure(kase, where, report, read) {
  let ok = true
  for (const field of REQUIRED_STRING_FIELDS) {
    if (typeof kase[field] !== 'string') {
      report.fail(where, `"${field}" must be a string (teeth.mjs refuses to load this file at all)`)
      ok = false
    } else if (kase[field].length === 0 && !MAY_BE_EMPTY.has(field)) {
      report.fail(where, `"${field}" must not be empty - an empty "expect" makes any failure anywhere read as the named one, and an empty "file"/"probe" is a path to the repository root`)
      ok = false
    }
  }
  for (const key of Object.keys(kase)) {
    if (REQUIRED_STRING_FIELDS.includes(key) || OPTIONAL_FIELDS.has(key)) continue
    report.fail(where, `unknown field "${key}" - teeth.mjs reads ${[...REQUIRED_STRING_FIELDS, ...OPTIONAL_FIELDS].map((f) => `"${f}"`).join(', ')} and would ignore this one silently`)
    ok = false
  }
  if (kase.timeoutMs !== undefined && (!Number.isInteger(kase.timeoutMs) || kase.timeoutMs < MIN_TIMEOUT_MS)) {
    report.fail(where, `"timeoutMs" must be an integer >= ${MIN_TIMEOUT_MS}`)
    ok = false
  }
  if (!ok) return false

  const file = fwd(kase.file)
  const probe = fwd(kase.probe)

  if (kase.replace === kase.find) {
    report.fail(where, '"replace" is identical to "find" - the plant changes nothing, so the probe cannot go red and the case can only ever report NO TEETH')
    ok = false
  }

  const fileText = read(file)
  if (fileText === null) {
    report.fail(where, `"file" ${file} does not exist`)
    ok = false
  } else {
    const hits = countOccurrences(fileText, kase.find)
    if (hits === 0) {
      report.fail(where, `"find" appears 0 times in ${file} - teeth.mjs has nothing to plant into. Check tabs versus spaces and the exact line: this file is indented with ${/^\t/m.test(fileText) ? 'TABs' : 'spaces'}`)
      ok = false
    } else if (hits > 1) {
      report.fail(where, `"find" appears ${hits} times in ${file} - the plant would land on whichever the reader assumes. Extend it until exactly one place matches`)
      ok = false
    }
  }

  if (read(probe) === null) {
    report.fail(where, `"probe" ${probe} does not exist`)
    ok = false
  }
  return ok
}

function checkExpect(kase, where, report, read, labelsOf, titlesOf, stats) {
  const probe = fwd(kase.probe)
  const file = fwd(kase.file)
  const kind = probeKind(probe)
  stats.kinds[kind] = (stats.kinds[kind] || 0) + 1

  if (kind === 'ucode') {
    const scan = labelsOf(probe)
    if (!scan) return // the missing probe was already reported
    const judged = judgeExpect(kase.expect, scan.labels)
    if (judged.verdict === 'exact') {
      const site = scan.labels.get(kase.expect)
      if (site.sites > 1) {
        report.fail(where, `"expect" names a label ${probe} prints from ${site.sites} different call sites (the first is line ${site.line}). teeth.mjs would certify this case on either of them - its check is a regex over the output, not a count - so the report would say "red at ${JSON.stringify(kase.expect)}" without saying which one. Give the two assertions different labels`)
        return
      }
      stats.expectExact++
      if (file === probe) {
        stats.selfPlanted++
        // Planting into the probe is legitimate - packages/ci/teeth/agent-tune.json
        // does it to prove a probe's own expected value is load bearing. The
        // shape that is NOT legitimate is the forgery teeth.mjs's header
        // describes: a plant that PRINTS the sentence the case will be judged
        // by, so the tool reports "red at the named assertion" about a line
        // the mutation wrote. Those two are separable without running: a
        // `replace` that both calls a printer and carries the expect text has
        // no innocent reading.
        if (/\b(?:print|printf|warn)\s*\(/.test(kase.replace) && kase.replace.includes(kase.expect)) {
          report.fail(where, `this case plants into its own probe (${probe}) and the planted text both calls a printer and contains "${kase.expect}" - the mutated run's "red at the named assertion" would be a line the mutation authored, not an assertion that reddened`)
        }
      }
      return
    }
    const shown = (judged.labels ?? []).slice(0, 3).map((l) => `\n          ${JSON.stringify(l)}`).join('')
    if (judged.verdict === 'fragment') {
      report.fail(where, `"expect" is not a whole assertion label. It stops inside one, and only survives teeth.mjs because the label carries a ":" or "=" exactly there. Copy the whole label instead:${shown}`)
      return
    }
    if (judged.verdict === 'inside') {
      report.fail(where, `"expect" is a fragment from the MIDDLE of an assertion label - teeth.mjs's baseline looks for /ok\\s+<expect>\\s*(?:=|:)/ and can never match it, so this case can never be certified (open item O41). Copy the whole label:${shown}`)
      return
    }
    // none
    if (scan.dynamic > 0) {
      stats.unprovenDynamic++
      report.unprove(where, `no literal assertion label in ${probe} matches "${kase.expect}", but that probe builds ${scan.dynamic} label(s) at run time (${scan.dynamicLines.join('; ')}), so this gate cannot say the label does not exist`)
      return
    }
    // The text is in the probe but not where this gate can see a label. That
    // is the shape of a printer it does not recognise - an imported helper, an
    // arrow function - and not the shape of a typo, so it is not failed.
    if ((read(probe) ?? '').includes(kase.expect)) {
      stats.unprovenReach++
      report.unprove(where, `"${kase.expect}" appears in ${probe}, but not as the label of any assertion this gate can recognise (${[...BASE_ASSERTIONS, ...scan.wrappers].join('/')}). If it reaches one through a helper this gate does not follow, teeth.mjs will still certify the case - see item 3 in the header of scripts/check-teeth.mjs`)
      return
    }
    report.fail(where, `"expect" names no assertion in ${probe}. That probe has ${scan.labels.size} literal label(s) and every one of them is readable from its source, so a label teeth.mjs's baseline could match is not among them - and the text does not occur anywhere in the file. Check the spelling against the probe`)
    return
  }

  if (kind === 'gate') {
    if (file === probe) {
      const source = read(probe)
      if (source === null) return
      if (source.includes(kase.expect)) {
        stats.expectExact++
        return
      }
      report.fail(where, `this case plants into the gate itself, so teeth.mjs demands "expect" be a sentence the UNMUTATED gate can already print - and it appears nowhere in ${probe}. As written, only the plant could produce it`)
      return
    }
    stats.unprovenGate++
    const source = read(probe)
    const seen = source !== null && source.includes(kase.expect)
    report.expect(where, `a gate probe planted into ${file}: its FAIL line quotes the planted text at run time, so nothing static can decide "expect"${seen ? ' (it does appear verbatim in the gate source, which is a hint and not a proof)' : ' (it does not appear verbatim in the gate source, which is normal when the gate quotes what it read)'}`)
    return
  }

  // vitest
  const scan = titlesOf(probe)
  if (!scan) return
  const named = scan.titles.get(kase.expect) ?? 0
  if (named > 1) {
    report.fail(where, `"expect" is the title of ${named} tests in ${probe}. teeth.mjs's baseline counts the assertions its "expect" answers to and refuses the case unless exactly one does, so this one reports NO TEETH however good the plant is. Make the two titles say different things`)
    return
  }
  if (named === 1) {
    stats.expectExact++
    return
  }
  if (resolvesAsFullName(kase.expect, scan)) {
    stats.expectExact++
    stats.vitestFullName++
    return
  }
  if (scan.rows.has(kase.expect)) {
    stats.expectExact++
    stats.vitestRowName++
    return
  }
  if (scan.dynamic > 0) {
    stats.unprovenDynamic++
    report.unprove(where, `no static test title in ${probe} equals "${kase.expect}", but that file has ${scan.dynamic} table-driven title(s) whose text is only known per row at run time`)
    return
  }
  report.fail(where, `"expect" equals no test title in ${probe}, and is not a "<suite …> <title>" full name this file could build. teeth.mjs matches a vitest assertion by EQUALITY against one of those two, never by substring - the only latitude it allows is an "expect" longer than a title the reporter truncated with a "…", which this gate does not model`)
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function parseArgv(argv) {
  const opts = { root: DEFAULT_ROOT, teeth: null, files: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--root') {
      opts.root = resolve(argv[++i] ?? '')
      continue
    }
    if (a === '--teeth') {
      opts.teeth = resolve(argv[++i] ?? '')
      continue
    }
    if (a === '--verbose' || a === '-v') {
      opts.verbose = true
      continue
    }
    if (a === '--help' || a === '-h') {
      opts.help = true
      continue
    }
    if (a.startsWith('-')) {
      opts.bad = a
      continue
    }
    opts.files.push(a)
  }
  if (!opts.teeth) opts.teeth = join(opts.root, 'packages', 'ci', 'teeth')
  return opts
}

function usage() {
  console.log([
    'check-teeth.mjs - reads packages/ci/teeth/*.json and refuses a case teeth.mjs could never',
    'certify, or would certify while naming its assertion ambiguously.',
    '',
    '  node scripts/check-teeth.mjs                 every case file',
    '  node scripts/check-teeth.mjs a.json b.json   only those files',
    '  node scripts/check-teeth.mjs --teeth <dir>   case files from <dir>',
    '  node scripts/check-teeth.mjs --root <dir>    resolve "file"/"probe" under <dir>',
    '  node scripts/check-teeth.mjs --verbose       list the cases it could not decide, one by one',
    '',
    'It does not run a probe. The header of this file lists what it cannot see; every run prints',
    'the same list with this tree\'s counts filled in.'
  ].join('\n'))
}

function main() {
  const opts = parseArgv(process.argv.slice(2))
  if (opts.help) {
    usage()
    return 0
  }
  if (opts.bad) {
    console.error(`FAIL  unknown option ${opts.bad}`)
    usage()
    return 1
  }

  const root = opts.root
  const files = opts.files.length > 0
    ? opts.files.map((f) => (isAbsolute(f) ? f : resolve(process.cwd(), f)))
    : discoverCaseFiles(opts.teeth)

  if (files.length === 0) {
    console.error(`FAIL  no case files under ${fwd(opts.teeth)} and none named on the command line - this gate has nothing to check, which is not the same as everything being right`)
    return 1
  }

  const read = makeReader(root)
  const labelsOf = makeLabelScanner(read)
  const titlesOf = makeTitleScanner(read)
  const report = new Report()
  const stats = {
    cases: 0,
    kinds: {},
    expectExact: 0,
    unprovenDynamic: 0,
    unprovenGate: 0,
    unprovenReach: 0,
    vitestFullName: 0,
    vitestRowName: 0,
    selfPlanted: 0,
    probes: new Set(),
    labelsSeen: 0,
    dynamicSites: 0,
    expandedSites: 0
  }
  const labels = new Map() // case label -> where it was first seen

  for (const path of files) {
    const rel = fwd(relative(root, path)) || fwd(path)
    const loaded = readCaseFile(path)
    if (loaded.error) {
      report.fail(rel, loaded.error)
      continue
    }
    loaded.cases.forEach((kase, index) => {
      const where = `${rel}[${index}]`
      stats.cases++
      if (!kase || typeof kase !== 'object' || Array.isArray(kase)) {
        report.fail(where, 'is not an object')
        return
      }
      if (typeof kase.label === 'string' && kase.label.length > 0) {
        const seen = labels.get(kase.label)
        if (seen) report.fail(where, `"label" repeats the one at ${seen} - a report naming this case would name two`)
        else labels.set(kase.label, where)
      }
      if (!checkStructure(kase, where, report, read)) return
      stats.probes.add(fwd(kase.probe))
      checkExpect(kase, where, report, read, labelsOf, titlesOf, stats)
    })
  }

  for (const probe of stats.probes) {
    if (probeKind(probe) !== 'ucode') continue
    const scan = labelsOf(probe)
    if (!scan) continue
    stats.labelsSeen += scan.labels.size
    stats.dynamicSites += scan.dynamic
    stats.expandedSites += scan.expanded
  }

  // --- what was looked at, always, whether or not anything failed ---------
  const kindLine = Object.entries(stats.kinds).sort().map(([k, v]) => `${v} ${k}`).join(', ')
  console.log(`ok    read ${stats.cases} case(s) from ${files.length} file(s): ${kindLine || 'none'}`)
  console.log(`ok    ${stats.expectExact} case(s) name an assertion this gate could read and match exactly`)
  console.log(`ok    ${stats.probes.size} distinct probe(s); ${stats.labelsSeen} assertion label(s) read out of the .uc ones (${stats.expandedSites} site(s) expanded from a written-out loop)`)

  console.log('')
  console.log('WHAT THIS RUN DID NOT SEE:')
  console.log('  - no probe was run. A label that is written but never reached is a label this gate counts and teeth.mjs would not find.')
  console.log('  - only each probe\'s own source was read. An assertion printed through an import, or bound to a name this gate does not read as a printer, is invisible to it.')
  console.log(`  - ${stats.dynamicSites} assertion label(s) across those probes are built at run time and cannot be read from source.`)
  console.log(`  - ${stats.unprovenGate} gate case(s) plant into a file the gate READS, so their FAIL line is written at run time${report.expected.length > 0 && !opts.verbose ? ' (--verbose lists them)' : ''}.`)
  console.log(`  - ${stats.unprovenDynamic + stats.unprovenReach} case(s) could not be decided and are listed below as UNPROVEN.`)
  console.log(`  - ${stats.selfPlanted} case(s) plant into their own probe; only the forgery shape (a plant that prints the expect text) is refused there, not the general risk.`)
  console.log(`  - ${stats.vitestFullName} vitest case(s) were matched as a "<suite …> <title>" full name without checking which describe encloses the test, and ${stats.vitestRowName} as the title of a table row.`)
  console.log('  - nothing here says the mutation in "replace" breaks what "expect" asserts on. Only a run says that.')

  if (report.unproven.length > 0) {
    console.log('')
    for (const line of report.unproven) console.log(`UNPROVEN  ${line}`)
  }
  if (opts.verbose && report.expected.length > 0) {
    console.log('')
    for (const line of report.expected) console.log(`UNDECIDABLE  ${line}`)
  }

  if (report.failures.length > 0) {
    console.log('')
    for (const line of report.failures) console.error(`FAIL  ${line}`)
    console.error(`\nFAIL  ${report.failures.length} problem(s) in ${stats.cases} teeth case(s)`)
    return 1
  }

  console.log('')
  console.log(`ok    ${stats.cases} teeth case(s) pass every check that can be made without running one`)
  return 0
}

process.exitCode = main()
