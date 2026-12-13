#!/usr/bin/env node
/**
 * Generate the API reference table from the interpreter's export census and
 * a conservative scan of probe imports, calls and simple facade delegation.
 *
 * The scan does not measure runtime entry, assertions, branches or hardware.
 * "covered" means a call/reference matched the scanner; an unmatched export
 * may still be exercised through local helpers or transforming wrappers.
 * Constants count references only. Name-only and facade-only matches remain
 * separately identified. Use behavioural probes and mutation evidence to
 * assess what the tests establish; neither table side settles that question.
 *
 * Normal mode writes the table and exits 1 when the scan leaves unmatched
 * exports or the interpreter census disagrees with the source. --check writes
 * nothing and rejects a stale table or census; unmatched exports are printed
 * as notes. --provisional permits an explicitly weaker source-only census
 * when the runtime fixture is absent. Missing/malformed census input exits 2.
 */
import { readFileSync, writeFileSync, readdirSync, existsSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const rel = (file) => relative(ROOT, file).split('\\').join('/')

const API_DIR = join(ROOT, 'packages/bm-agent/files/usr/share/ucode/bm/api')
const LIB_DIR = join(ROOT, 'packages/bm-agent/files/usr/share/ucode/bm/lib')
const PROBE_DIR = join(ROOT, 'packages/ci/probes')
const FIXTURE = join(ROOT, 'packages/ci/fixtures/api-surface.json')
const OUT = join(ROOT, 'packages/ci/fixtures/api-coverage.json')
const PROBE_SOURCE = join(PROBE_DIR, 'api-surface.uc')

/** The census probe itself calls nothing; counting it would flatter the table. */
const NOT_A_CALLER = new Set(['packages/ci/probes/api-surface.uc'])

/**
 * Probes that prove a NAME and nothing else.
 *
 * `packages/ci/probes/name-resolution.uc` exists because ucode resolves an
 * identifier when it compiles the function mentioning it, so a call to
 * something declared further down a file compiles clean and raises the first
 * time it runs. Its `resolves()` helper calls a function and counts only a
 * reference error as a failure - any other exception is reported as "resolved
 * (stopped later)" and passes. That is exactly the right test for the thing it
 * tests, and it is not a test of behaviour.
 *
 * T28 asks every api export to be called by a probe that asserts on fake state,
 * and this file is being extended under T28 to reach the whole surface. If it
 * reached it with dotted calls, this table would climb towards 100% while most
 * of those exports had never been asserted on - which is why an export whose
 * ONLY caller is one of these is counted, listed separately, and said out loud.
 *
 * MEASURED, on 2026-09-09, rather than feared: it reaches the surface in two
 * halves. 133 exports are called by name, dotted, and this scan sees every one
 * of them; 27 of those are reached by nothing else. The rest of the surface it
 * touches through a `keys()` walk over the module objects, and a walk is
 * invisible to a scanner that looks for `<binding>.<name>(` - so those exports
 * appear in the work list below as unreached, which understates that file and
 * is the safer of the two errors. 133, and its 93/40 split across `bm/api` and
 * `bm/lib`, are the numbers that file states in its own header; this script
 * arrived at them independently, from the sources, which is the only reason to
 * trust either.
 */
const NAME_ONLY = new Set(['packages/ci/probes/name-resolution.uc'])

const provisional = process.argv.includes('--provisional')

/**
 * Read and compare; write nothing. See the EXIT CODES block above for what it
 * returns, and the header of `scripts/check-api-coverage.mjs` for why a gate
 * that writes while it checks is not safe for the teeth runner to execute.
 */
const checkOnly = process.argv.includes('--check')

// ---------------------------------------------------------------- the tree

/** Every `.uc` under `dir`, at any depth, sorted. */
function ucFiles(dir) {
  const out = []
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...ucFiles(full))
    else if (entry.name.endsWith('.uc')) out.push(full)
  }
  return out
}

/** `bm.api.uci_state` for `.../bm/api/uci_state.uc`. */
function moduleNameOf(file, dir, prefix) {
  return prefix + '.' + relative(dir, file).replace(/\.uc$/, '').split(/[\\/]/).join('.')
}

// A missing directory is a checkout this script cannot describe, and the
// difference between saying so and letting `readdirSync` raise is the
// difference between a sentence and a stack trace. Nothing below this point
// runs without all three.
for (const [what, dir] of [['the api modules', API_DIR], ['the lib modules', LIB_DIR], ['the probes', PROBE_DIR]]) {
  if (!existsSync(dir)) {
    console.error(`FAIL  ${what} are not where this script looks: ${rel(dir)} does not exist.`)
    console.error('      This script only ever reads; it does not create that directory. Either it')
    console.error('      moved and this path needs editing, or this is not a complete checkout.')
    process.exit(2)
  }
}

const onDisk = new Map() // module name -> source path
for (const file of ucFiles(API_DIR)) onDisk.set(moduleNameOf(file, API_DIR, 'bm.api'), file)
for (const file of ucFiles(LIB_DIR)) onDisk.set(moduleNameOf(file, LIB_DIR, 'bm.lib'), file)

/**
 * The export lines a grep can see. Used two ways and never as the answer: as
 * the surface when `--provisional` is passed, and as a cross-check against the
 * fixture otherwise - a fixture that disagrees with the sources is a stale
 * fixture, and a stale fixture is exactly the failure this whole file exists to
 * make impossible.
 */
function staticExports(file) {
  const out = new Map()
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const fn = /^export function ([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(line)
    if (fn) { out.set(fn[1], 'function'); continue }
    const value = /^export (?:const|let) ([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line)
    if (value) out.set(value[1], 'constant')
  }
  return out
}

// ------------------------------------------------------------- the surface

/**
 * `{ source, modules: Map<module, Map<name, type>> }`.
 *
 * `source` is one of `runtime` or `provisional` and is printed in the document
 * itself, because "where did this list come from" is the first thing a reader
 * of a coverage table has to be able to answer.
 */
function loadSurface() {
  if (existsSync(FIXTURE)) {
    // The fixture is machine-written, which is not the same as trustworthy: it
    // is one line of JSON that `scripts/check-ucode.sh` copied off a probe's
    // stdout, and a probe that died mid-print leaves a truncated line behind.
    // Every complaint here names the file and the one command that rewrites it,
    // because a stack trace out of `JSON.parse` names neither.
    const bad = (why) => {
      console.error(`FAIL  ${rel(FIXTURE)} ${why}`)
      console.error(`      That file is written by ${rel(PROBE_SOURCE)} when the probes run, one`)
      console.error('      line of JSON off its stdout. Rewrite it with:')
      console.error('          sh scripts/check-ucode.sh          (or: npm run packages:ucode)')
      console.error('      or delete it and pass --provisional to build a weaker table from the')
      console.error('      export lines in the sources.')
      process.exit(2)
    }

    let raw
    try {
      raw = JSON.parse(readFileSync(FIXTURE, 'utf8'))
    } catch (error) {
      bad(`does not parse as JSON: ${error.message}`)
    }

    const isPlain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
    if (!isPlain(raw)) bad('holds JSON that is not an object')
    if (!isPlain(raw.modules)) bad('has no `modules` object in it - this is not an api-surface fixture')

    const modules = new Map()
    for (const name of Object.keys(raw.modules).sort()) {
      const listed = raw.modules[name]
      if (!isPlain(listed)) bad(`lists \`${name}\` as something other than an object of name -> type`)
      const one = new Map()
      for (const key of Object.keys(listed).sort()) {
        if (typeof listed[key] !== 'string') bad(`gives \`${name}\` export \`${key}\` a type that is not a string`)
        one.set(key, listed[key])
      }
      modules.set(name, one)
    }
    if (!modules.size) {
      console.error(`FAIL  ${rel(FIXTURE)} holds no modules - ${rel(PROBE_SOURCE)} printed an empty census`)
      process.exit(2)
    }
    return { source: 'runtime', modules, mtime: statSync(FIXTURE).mtime.toISOString().slice(0, 10) }
  }

  if (!provisional) {
    console.error(`FAIL  ${rel(FIXTURE)} is not there, so there is no true export list to build a table on.`)
    console.error(`      That fixture is written by ${rel(PROBE_SOURCE)} when the probes run:`)
    console.error('          sh scripts/check-ucode.sh          (or: npm run packages:ucode)')
    console.error('      Then run this script again. To write a table from the export LINES in the')
    console.error('      sources instead - a weaker list, stamped PROVISIONAL in the document -')
    console.error('      pass --provisional.')
    process.exit(2)
  }

  const modules = new Map()
  for (const [name, file] of [...onDisk].sort()) modules.set(name, staticExports(file))
  return { source: 'provisional', modules, mtime: null }
}

// ------------------------------------------------------- reading the probes

/**
 * Blank out what is not code, keeping every byte offset and line break so the
 * result can be scanned with plain regexes.
 *
 * Comments and regex literals always go. String bodies go when `strings` is
 * true - which is the pass the CALL scan uses, and the reason a comment reading
 * "rtnl.linkList() answers the whole table" does not make `linkList` covered.
 * The import scan uses the other pass, because it needs the module name that
 * lives inside the quotes.
 */
function blank(source, { strings }) {
  const out = source.split('')
  const n = source.length
  const wipe = (from, to) => {
    for (let k = from; k < to && k < n; k++) if (out[k] !== '\n') out[k] = ' '
  }

  let i = 0
  let prev = ''

  while (i < n) {
    const ch = source[i]

    if (ch === '\n') { prev = ''; i++; continue }

    if (ch === '/' && source[i + 1] === '/') {
      let j = i
      while (j < n && source[j] !== '\n') j++
      wipe(i, j)
      i = j
      continue
    }

    if (ch === '/' && source[i + 1] === '*') {
      let j = i + 2
      while (j < n && !(source[j] === '*' && source[j + 1] === '/')) j++
      j = Math.min(n, j + 2)
      wipe(i, j)
      i = j
      continue
    }

    if (ch === "'" || ch === '"') {
      const quote = ch
      let j = i + 1
      while (j < n && source[j] !== quote) {
        if (source[j] === '\\') j++
        j++
      }
      j = Math.min(n, j + 1)
      if (strings) wipe(i + 1, j - 1)
      prev = 'str'
      i = j
      continue
    }

    // A `/` after a value is division; after an operator, `(` or `,` it opens a
    // regex. The same rule `scripts/check-packages.mjs` uses, for the same
    // reason: a pattern can hold anything, call-shaped text included.
    if (ch === '/') {
      if (/[\w)\]]/.test(prev) || prev === 'str') { prev = '/'; i++; continue }
      let j = i + 1
      let closed = false
      let inClass = false
      for (; j < n && source[j] !== '\n'; j++) {
        if (source[j] === '\\') { j++; continue }
        if (source[j] === '[') inClass = true
        else if (source[j] === ']') inClass = false
        else if (source[j] === '/' && !inClass) { closed = true; break }
      }
      if (closed) { wipe(i, j + 1); prev = ')'; i = j + 1; continue }
    }

    if (!/\s/.test(ch)) prev = ch
    i++
  }

  return out.join('')
}

/** Blank every `import ... ;` statement, so an imported name is not its own use. */
function blankImports(source) {
  return source.replace(/\bimport\b[\s\S]*?;/g, (match) => match.replace(/[^\n]/g, ' '))
}

const NS_IMPORT = /\bimport\s*\*\s*as\s+([A-Za-z_][A-Za-z0-9_]*)\s+from\s*'([^']+)'/g
const NAMED_IMPORT = /\bimport\s*\{([^}]*)\}\s*from\s*'([^']+)'/g

/** What one ucode file imports, and what it calls through those bindings. */
function scanSource(file) {
  const source = readFileSync(file, 'utf8')
  const forImports = blank(source, { strings: false })
  const forCalls = blankImports(blank(source, { strings: true }))
  // Comments and strings NOT blanked, and imports left alone too: an import
  // statement cannot hold a `<binding>.<name>(` span, so there is nothing to
  // remove, and blanking on the raw text would let the word "import" inside a
  // comment swallow real code up to the next semicolon.
  const inProse = source

  const namespaces = new Map() // binding -> module
  const named = new Map() // local name -> {module, exported}

  for (const hit of forImports.matchAll(NS_IMPORT)) namespaces.set(hit[1], hit[2])
  for (const hit of forImports.matchAll(NAMED_IMPORT)) {
    for (const piece of hit[1].split(',')) {
      const spec = /^\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*$/.exec(piece)
      if (spec) named.set(spec[2] ?? spec[1], { module: hit[2], exported: spec[1] })
    }
  }

  const declared = new Set()
  for (const hit of forCalls.matchAll(/\b(?:function|let|const)\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
    declared.add(hit[1])
  }

  const calls = [] // {module, name, how}
  const refs = []
  const prose = [] // call-shaped, but inside a comment or a string

  for (const [binding, module] of namespaces) {
    const call = new RegExp(`\\b${binding}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*\\(`, 'g')
    const ref = new RegExp(`\\b${binding}\\.([A-Za-z_][A-Za-z0-9_]*)`, 'g')
    for (const hit of forCalls.matchAll(call)) calls.push({ module, name: hit[1], how: 'binding' })
    for (const hit of forCalls.matchAll(ref)) refs.push({ module, name: hit[1] })
    for (const hit of inProse.matchAll(call)) prose.push({ module, name: hit[1] })
  }

  const shadowed = []
  for (const [local, what] of named) {
    if (declared.has(local)) shadowed.push({ local, module: what.module, exported: what.exported })
    const call = new RegExp(`\\b${local}\\s*\\(`, 'g')
    const ref = new RegExp(`\\b${local}\\b`, 'g')
    if (call.test(forCalls)) calls.push({ module: what.module, name: what.exported, how: 'named import' })
    if (ref.test(forCalls)) refs.push({ module: what.module, name: what.exported })
  }

  return { file, namespaces, named, calls, refs, prose, shadowed }
}

const probes = ucFiles(PROBE_DIR)
  .map((file) => ({ path: rel(file), file }))
  .filter((one) => !NOT_A_CALLER.has(one.path))
  .map((one) => ({ ...one, ...scanSource(one.file) }))

/**
 * The same scan over the shipped tree, which answers a different question and
 * is never mixed into coverage numbers. Imported call/reference matches help
 * locate consumers of an export the probe scan missed. They do not determine
 * whether a test exists: local calls and unrecognised wrappers are invisible
 * here too. Treat the list as navigation for a behavioural test review.
 *
 * BOTH SHIPPED TREES, not just the module one. The `.uc` under
 * `files/usr/share/ucode/` are the library; the entry points - `agentd.uc`,
 * `bmctl.uc`, the two daemons, the two CLIs and the migrations - live under
 * `files/usr/share/bm/`, and the first version of this script did not look
 * there at all. It was added because "no shipped file calls it through this
 * module either" is the one sentence in the work list a reader acts on, and a
 * whole directory of shipped ucode outside the scan is a way for that sentence
 * to be false.
 *
 * WHAT IT ACTUALLY CHANGED, MEASURED RATHER THAN ASSUMED: nothing, on the day
 * it was added. Those eight files import `bm.agent`, `bm.tune`, `bm.migrate`
 * and their neighbours - not one of them imports a `bm.api.*` or `bm.lib.*`
 * module directly - so every note in the work list read the same before and
 * after. That is a fact about today, which is why the count below is computed
 * and printed on every run instead of written down here: the day an entry point
 * imports the api layer directly, the document says so without anyone editing
 * a comment.
 */
const SHIPPED_ROOTS = ['bm-agent', 'bm-pppoe-pool', 'bm-wanbind']
  .flatMap((one) =>
    ['files/usr/share/ucode', 'files/usr/share/bm'].map((sub) => join(ROOT, 'packages', one, sub))
  )
  .filter((dir) => existsSync(dir))

const shipped = SHIPPED_ROOTS.flatMap((dir) => ucFiles(dir)).map((file) => scanSource(file))

/**
 * How many of those files name a `bm.api.*` or `bm.lib.*` module at all.
 *
 * Printed because the size of the scan is not the reach of the scan: a file
 * count is a bigger number than the truth when most of those files go nowhere
 * near the api layer, and a reader who takes the first for the second
 * over-trusts every "no shipped file calls it" note in the work list. Both
 * numbers are computed on every run, so neither can rot here.
 */
const shippedTouching = shipped.filter((one) =>
  [...one.namespaces.values(), ...[...one.named.values()].map((what) => what.module)].some((module) =>
    /^bm\.(?:api|lib)\./.test(module)
  )
).length

// ------------------------------------------------------------- the verdict

const surface = loadSurface()

const key = (module, name) => `${module}\u0000${name}`
const callers = new Map() // module\0name -> Set<probe path>
const referrers = new Map()
const proseOnly = new Map()
const howNamed = new Map() // module\0name -> Set<'binding'|'named import'>

const add = (map, k, value) => {
  if (!map.has(k)) map.set(k, new Set())
  map.get(k).add(value)
}

// --------------------------------------------------------- facade delegation
//
// O48: the census could not see a call made through a facade, so a probe that
// only ever called `bm.api.fs.chmod` left `bm.api.fs_write.chmod` on the work
// list looking untested, when it was exercised on every run. `delegateOf`
// below is `scripts/gen-api-docs.mjs`'s function of the same name
// (`gen-api-docs.mjs:484-507`), copied rather than imported - the two scripts
// share no module, and a resolver here recognising a DIFFERENT set of shapes
// than the one D69 already taught `packages/docs/api.md` would leave two
// documents about the same tree quietly disagreeing about which exports are
// facades. Three shapes, both guarded the same way there and here:
//
//   export const rules = apiRtnl.rules;
//   export function rules() { return f.rules(); }
//   export function rules4() { let fn = native('rules4'); return (fn != null) ? fn() : f.rules4(); }
//
// - a body of at most three statements that either calls `<ns>.<the same
// name>(` or, for the renamed-import shape, `return`s a bare call to a local
// alias the caller then resolves against THIS file's own import list. Same
// name is the whole guard: it is what makes "the probe's call reaches this
// target too" a fact read off the code rather than a guess about two
// functions that merely look alike.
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
  // nothing else. Resolved against the file's own import list by the caller,
  // below - "same name" is enforced there, against the name the TARGET file
  // exports (read off the import statement itself), not against the local
  // alias a facade renames it to precisely so it can define its own export of
  // the un-renamed name.
  const bare = /^return\s+([A-Za-z_$][\w$]*)\s*\(/.exec(text)
  return bare ? { alias: bare[1] } : null
}

/**
 * One file's own import aliases, read the same shape `scanSource` reads a
 * probe's - a namespace alias -> module specifier, a named (possibly renamed)
 * import -> {module, exported}. Kept separate from `scanSource` because that
 * function also runs the CALL scan this one has no use for, and because the
 * two answer different questions: a probe's imports say what a probe COULD
 * call, a module's say what one of ITS OWN delegating exports could be
 * forwarding to.
 */
function importAliasesOf(source) {
  const forImports = blank(source, { strings: false })
  const namespaces = new Map()
  const named = new Map()
  for (const hit of forImports.matchAll(NS_IMPORT)) namespaces.set(hit[1], hit[2])
  for (const hit of forImports.matchAll(NAMED_IMPORT)) {
    for (const piece of hit[1].split(',')) {
      const spec = /^\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*$/.exec(piece)
      if (spec) named.set(spec[2] ?? spec[1], { module: hit[2], exported: spec[1] })
    }
  }
  return { namespaces, named }
}

/**
 * One hop of facade delegation for every export on disk: `module\0name ->
 * {module, name}`, present only where `delegateOf` found one of its three
 * shapes AND the name it names resolved against an actual import - a shape
 * match on its own proves nothing. `bm.api.fs.procSelfStatus`'s body is
 * `return readText('/proc/self/status', null);`, which LOOKS exactly like the
 * renamed-import shape; `readText` is that same file's own function, not an
 * import, so `named.get('readText')` answers nothing and this map holds no
 * entry for it - a shape delegateOf recognises is a candidate, not a verdict.
 */
const delegatesTo = new Map()

for (const [module, file] of onDisk) {
  const raw = readFileSync(file, 'utf8')
  const lines = raw.split('\n')
  const { namespaces, named } = importAliasesOf(raw)

  for (let i = 0; i < lines.length; i++) {
    const fn = /^export function ([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(lines[i])
    const cn = fn ? null : /^export (?:const|let) ([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(lines[i])
    if (!fn && !cn) continue

    const name = fn ? fn[1] : cn[1]
    const delegate = delegateOf(lines, i, fn ? 'function' : 'const', name)
    if (!delegate) continue

    if (delegate.ns) {
      const target = namespaces.get(delegate.ns)
      if (target) delegatesTo.set(key(module, name), { module: target, name: delegate.name })
    } else if (delegate.alias) {
      const target = named.get(delegate.alias)
      if (target) delegatesTo.set(key(module, name), { module: target.module, name: target.exported })
    }
  }
}

/**
 * Every export a call on `(module, name)` reaches by walking `delegatesTo` -
 * a facade onto a facade included, which this tree actually has:
 * `bm.api.firewall_forwardings#commit` calls `bm.api.firewall#commit`, which
 * calls `bm.api.uci#commit`, which calls `bm.api.uci_commit#commit`, the last
 * a real implementation with nothing further to resolve. MEASURED, on
 * 2026-09-13: three hops is the deepest chain on disk today. The cap below is
 * set well past that measured depth, as a safety net for a chain this tree
 * does not have yet rather than a number today's tree needs, and the
 * cycle guard is what actually stops a future circular re-export from
 * spinning forever - the cap alone could not, since a short cycle repeats
 * long before eight hops.
 */
const MAX_FACADE_DEPTH = 8

function facadeChain(module, name) {
  const chain = []
  const seen = new Set([key(module, name)])
  let cur = delegatesTo.get(key(module, name))

  while (cur && chain.length < MAX_FACADE_DEPTH) {
    const k = key(cur.module, cur.name)
    if (seen.has(k)) break
    seen.add(k)
    chain.push(cur)
    cur = delegatesTo.get(k)
  }

  return chain
}

for (const probe of probes) {
  for (const one of probe.calls) {
    add(callers, key(one.module, one.name), probe.path)
    add(howNamed, key(one.module, one.name), one.how)

    // A call on a facade is a call on everything it forwards to as well -
    // credited under its own `how`, `facade`, because the probe named the
    // door and not the name behind it (limitation 4 in the document below).
    // Calls only: a bare REFERENCE to a facade's function property invokes
    // nothing, so it is not propagated the same way (see the `refs` loop).
    for (const target of facadeChain(one.module, one.name)) {
      add(callers, key(target.module, target.name), probe.path)
      add(howNamed, key(target.module, target.name), 'facade')
    }
  }
  for (const one of probe.refs) add(referrers, key(one.module, one.name), probe.path)
  for (const one of probe.prose) add(proseOnly, key(one.module, one.name), probe.path)
}

const importers = new Map() // module -> Set<probe path>
for (const probe of probes) {
  for (const module of probe.namespaces.values()) add(importers, module, probe.path)
  for (const what of probe.named.values()) add(importers, what.module, probe.path)
}

/**
 * `bm.api.apk` for a shipped `.../usr/share/ucode/bm/api/apk.uc`; the
 * repository path otherwise, which is what the entry points under
 * `files/usr/share/bm/` get - they are not modules and have no dotted name, and
 * inventing one for them would put a string in the document that resolves to
 * nothing.
 */
function shippedModuleName(file) {
  const path = rel(file)
  const cut = path.indexOf('/files/usr/share/ucode/')
  if (cut < 0) return path
  return path.slice(cut + '/files/usr/share/ucode/'.length).replace(/\.uc$/, '').split('/').join('.')
}

const shippedCallers = new Map() // module\0name -> Set<caller module name>
const shippedRefs = new Map() // the same for a name only mentioned, which is all a constant can be
for (const one of shipped) {
  for (const call of one.calls) add(shippedCallers, key(call.module, call.name), shippedModuleName(one.file))
  for (const ref of one.refs) add(shippedRefs, key(ref.module, ref.name), shippedModuleName(one.file))
}

/**
 * `bm.api.rtnl` imports `bm.api.rtnl_rules` and publishes some of its names
 * again. Where that re-export is one of `delegateOf`'s three shapes,
 * `facadeChain` above already proves it and the name is covered outright -
 * this map is what is left for the softer case: an import edge plus a
 * matching name that LOOKS like the same relationship (`whyNotReached`
 * below's "probably reached through") but was never confirmed by the shape
 * guard, so it can only ever be a hint on the work list, never a proof, and
 * every name `facadeChain` already settled never reaches this heuristic at
 * all.
 */
const importsOf = new Map() // module -> Set<module it imports>
for (const [module, file] of onDisk) {
  const text = blank(readFileSync(file, 'utf8'), { strings: false })
  const seen = new Set()
  for (const hit of text.matchAll(/\bfrom\s*'(bm\.(?:api|lib)\.[A-Za-z0-9_.]+)'/g)) seen.add(hit[1])
  importsOf.set(module, seen)
}

/** Modules the fixture and the tree disagree about - a stale fixture, in a word. */
const missingFromSurface = [...onDisk.keys()].filter((name) => !surface.modules.has(name)).sort()
const missingFromTree = [...surface.modules.keys()].filter((name) => !onDisk.has(name)).sort()

/** Names the fixture and the export lines disagree about. */
const nameDrift = []
if (surface.source === 'runtime') {
  for (const [module, file] of [...onDisk].sort()) {
    const listed = surface.modules.get(module)
    if (!listed) continue
    const grepped = staticExports(file)
    for (const name of [...grepped.keys()].sort()) {
      if (!listed.has(name)) nameDrift.push({ module, name, where: 'in the sources, not in the fixture' })
    }
    for (const name of [...listed.keys()].sort()) {
      if (!grepped.has(name)) {
        nameDrift.push({ module, name, where: 'in the fixture, not on an export line' })
        continue
      }
      // A namespace import that handed back wrappers instead of values would
      // make every export read as one type, and the whole callable/constant
      // split below would then be measuring the wrapper. Two views, compared.
      const isFn = listed.get(name) === 'function'
      const looksFn = grepped.get(name) === 'function'
      if (isFn !== looksFn) {
        nameDrift.push({
          module,
          name,
          where: `\`${grepped.get(name)}\` on its export line but \`${listed.get(name)}\` at run time`
        })
      }
    }
  }
}

const rows = []
for (const [module, exportsOf] of surface.modules) {
  for (const [name, kind] of exportsOf) {
    const k = key(module, name)
    const callable = kind === 'function'
    const by = [...(callers.get(k) ?? [])].sort()
    const seen = [...(referrers.get(k) ?? [])].sort()
    const hows = howNamed.get(k) ?? new Set()
    rows.push({
      module,
      name,
      kind,
      callable,
      covered: callable ? by.length > 0 : seen.length > 0,
      probes: callable ? by : seen,
      how: [...hows].sort().join(', '),
      proseOnly: !by.length && !seen.length && (proseOnly.get(k)?.size ?? 0) > 0,
      nameOnly: (callable ? by : seen).length > 0 && (callable ? by : seen).every((one) => NAME_ONLY.has(one)),
      // Covered only because a facade this scan can prove forwards to it was
      // called - never by a direct call of its own. `hows` holds every `how`
      // ANY call recorded, so "every one of them is 'facade'" is "no direct
      // call ever reached this name" (constants can never earn this: only a
      // CALL propagates through `facadeChain`, never a bare reference).
      facadeOnly: callable && hows.size > 0 && [...hows].every((h) => h === 'facade')
    })
  }
}

const coveredNames = new Set(rows.filter((one) => one.covered).map((one) => key(one.module, one.name)))

/** One sentence about why a name is not reached, built only from things that were read. */
function whyNotReached(row) {
  const said = []

  const fronts = [...surface.modules.keys()].filter(
    (other) =>
      other !== row.module &&
      (importsOf.get(other)?.has(row.module) ?? false) &&
      surface.modules.get(other).has(row.name) &&
      coveredNames.has(key(other, row.name))
  )
  const verb = row.callable ? 'call' : 'mention'

  if (fronts.length) {
    said.push(`probably reached through ${fronts.map((one) => `\`${one}\``).join(', ')}, which imports this module and whose own \`${row.name}\` a probe does ${verb}`)
  }

  const from = row.callable ? shippedCallers : shippedRefs
  const inTree = [...(from.get(key(row.module, row.name)) ?? [])].sort()
  if (inTree.length) said.push(`shipped ${row.callable ? 'callers' : 'readers'}: ${inTree.map((one) => `\`${one}\``).join(', ')}`)
  else said.push(`no imported ${verb} detected in shipped files; local and dynamic uses are outside this scan`)

  return said.join('; ')
}

const callables = rows.filter((one) => one.callable)
const constants = rows.filter((one) => !one.callable)
const uncalled = callables.filter((one) => !one.covered)
const unreferenced = constants.filter((one) => !one.covered)
const proseFlattered = rows.filter((one) => one.proseOnly)
const nameOnly = rows.filter((one) => one.nameOnly)
const facadeOnly = rows.filter((one) => one.facadeOnly)
const shadowed = probes.flatMap((one) => one.shadowed.map((s) => ({ ...s, probe: one.path })))

// ---------------------------------------------------------------- the page

const byModule = new Map()
for (const row of rows) {
  if (!byModule.has(row.module)) byModule.set(row.module, [])
  byModule.get(row.module).push(row)
}

const groupByModule = (list) => {
  const out = new Map()
  for (const row of list) {
    if (!out.has(row.module)) out.set(row.module, [])
    out.get(row.module).push(row.name)
  }
  return out
}

const groupRows = (list) => {
  const out = new Map()
  for (const row of list) {
    if (!out.has(row.module)) out.set(row.module, [])
    out.get(row.module).push(row)
  }
  return out
}

const page = JSON.stringify({
  schema: 1, source: surface.source, modules: surface.modules.size,
  limitations: [
    'Calls are found by a source scan, not assertion coverage or runtime instrumentation.',
    'Name-resolution-only and facade-only coverage are marked separately and do not prove behaviour.',
    'Constants count references, not assertions; shadowed imports are reported.',
    'Variable/dynamic dispatch and unrecognised wrappers are not followed.',
    'No detected call or reference means unknown to this scan, not proof that an export is unused or untested.',
    'The export list comes from the interpreter fixture, or explicitly provisional source scanning.',
    'No claim about hardware parity, throughput, CPU or memory follows from these rows.'
  ],
  discrepancies: { missingFromSurface, missingFromTree, nameDrift }, shadowed,
  rows: rows.map(row => ({ ...row, ...(!row.covered ? { reason: whyNotReached(row) } : {}) }))
}, null, '\t') + '\n'

// THE ONE PLACE THIS SCRIPT TOUCHES THE DISK, and `--check` is the mode that
// does not. A stale document is an ADDITIONAL refusal rather than a
// replacement for the coverage verdict below: the two answer different
// questions - "is the committed table what this tree would generate" and "is
// every export reached by a probe" - and collapsing them would let a clean
// coverage run hide a stale table, or a stale table hide the work list.
let stale = false

if (checkOnly) {
  const onDisk = existsSync(OUT) ? readFileSync(OUT, 'utf8') : null

  if (onDisk === null) {
    console.error(`FAIL  ${rel(OUT)} is not on disk - run npm run api:coverage to write it`)
    stale = true
  }
  else if (onDisk !== page) {
    console.error(`FAIL  ${rel(OUT)} is stale - it is not what this tree would generate; run npm run api:coverage`)
    stale = true
  }
}
else {
  writeFileSync(OUT, page)
}

// ------------------------------------------------------------- the console

console.log(`ok    ${checkOnly ? 'checked' : 'wrote'} ${rel(OUT)} (${rows.length} rows) from the ${surface.source} export list`)
console.log(`      ${surface.modules.size} modules, ${rows.length} exports: ${callables.length} callable, ${constants.length} constant`)
console.log(`      ${probes.length} probe file(s) scanned`)

if (surface.source === 'provisional') {
  console.log('warn  the export list is a grep, not the interpreter - run npm run packages:ucode, then rerun')
}

if (nameOnly.length) {
  console.log(`warn  ${nameOnly.length} export(s) are reached only by packages/ci/probes/name-resolution.uc,`)
  console.log('      which proves the name resolves and asserts nothing else. They count as covered')
  console.log('      above and are listed in their own section of the document.')
}

if (facadeOnly.length) {
  console.log(`warn  ${facadeOnly.length} export(s) are reached only through a facade - the probe named the`)
  console.log('      door, never this export. They count as covered above and are listed in their own')
  console.log('      section of the document.')
}

// Table freshness and scan completeness are distinct checks. Keep unmatched
// exports visible in both modes without treating a static scan as execution.
const refuse = (line) => (checkOnly ? console.log(`note  ${line}`) : console.error(`FAIL  ${line}`))

// THE DISAGREEMENTS ARE NOT ON THE WORK LIST AND `--check` NOW REDS ON THEM
// (O77, closed at T38). The three lists below say the census and the tree are
// not describing the same set of files; the two lists further down say the
// probes do not reach everything the census found. Only the second pair is
// the scan work list, and only the second pair is red for as long as it has
// anything on it - which was the whole argument for `--check` printing rather
// than refusing, O48 or no O48. That argument was applied to all five, and
// the cost was measured:
// T36 added `bm/lib/size.uc` and did not add it to the census, so for the
// length of a task every percentage in the table was a fraction over a
// surface missing a module, the document said in its own words "this section
// is empty in a healthy checkout" directly above three entries, and
// `npm run check` stayed green through all of it. A note nobody has to act on
// is a note nobody reads.
//
// Two counters, so the two verdicts stay apart: `bad` is the work list,
// `disagree` is this. A teeth case can be planted against this mode because
// the tree is green on `disagree` today - the property the work list could
// never offer.
const disagreed = (line) => console.error(`FAIL  ${line}`)

let bad = 0
let disagree = 0

for (const name of missingFromSurface) {
  disagreed(`${name} is in the tree but not in the census - add an import to ${rel(PROBE_SOURCE)}`)
  disagree++
}
for (const name of missingFromTree) {
  disagreed(`${name} is in the fixture but not on disk - the fixture is stale`)
  disagree++
}
for (const one of nameDrift) {
  disagreed(`${one.module}.${one.name} is ${one.where.split('`').join('')}`)
  disagree++
}

if (uncalled.length) {
  refuse(`${uncalled.length} callable export(s) with no call detected by the source scan:`)
  for (const [module, names] of groupByModule(uncalled)) {
    (checkOnly ? console.log : console.error)(`      ${module} (${names.length}): ${names.join(', ')}`)
  }
  bad += uncalled.length
}

if (unreferenced.length) {
  refuse(`${unreferenced.length} constant export(s) with no reference detected by the source scan:`)
  for (const [module, names] of groupByModule(unreferenced)) {
    (checkOnly ? console.log : console.error)(`      ${module} (${names.length}): ${names.join(', ')}`)
  }
  bad += unreferenced.length
}

if (bad && checkOnly) {
  console.log(`      ${bad} item(s) on the scan work list - listed above.`)
  console.log('      That verdict belongs to npm run api:coverage, not to this mode.')
}

if (disagree) {
  console.error(`\n${disagree} disagreement(s) between the census and the tree. Every number above is a` +
    ` fraction over the wrong surface until they are gone - this is not the scan work list.`)
  process.exit(1)
}

if (bad && !checkOnly) {
  console.error(`\n${bad} item(s) on the scan work list. The table was still written; it is the work list.`)
  process.exit(1)
}

if (stale) {
  console.error(`\nThe committed document is not what this tree would generate. Run npm run api:coverage.`)
  process.exit(1)
}

// Only when there is nothing on the work list. In write mode this line is
// unreachable while `bad` is non-zero because the block above exits; in check
// mode that block does not exit, so without this guard the run would end by
// claiming full coverage directly under a list of 79 exports it does not have.
if (!bad) {
  console.log('ok    every export has a detected probe call/reference; this is not behavioural coverage')
}
else {
  console.log(`ok    ${rel(OUT)} is current - the coverage work list above is a separate question`)
}
