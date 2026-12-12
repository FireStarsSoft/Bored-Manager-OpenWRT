#!/usr/bin/env node
/**
 * check-ui.mjs - `npm run ui:check`, the router UI's gate (design §6b, §8,
 * D441). Six checks, each independent of the others so one failure does not
 * hide the next:
 *
 *  1. The committed bundle IS the build. `packages/bm-ui/files/www/bm/` is
 *     committed so the SDK build needs no Node; this rebuilds the sources with
 *     `vite.ui.config.ts` into a temporary directory and compares the two
 *     trees both ways, byte for byte - a file the build makes that the tree
 *     lacks, one the tree has that the build does not make, and one that
 *     differs are each named.
 *  2. The size budget (D435). uhttpd serves no gzip, so a byte built is a byte
 *     sent: every file under `files/www/bm/` together at most 1.6 MB, and the
 *     entry script `index.html` loads at most 600 KB. The first load - the
 *     page and everything it pulls before it can draw - is printed as a
 *     measured number every run (O117).
 *  3. No external URL in a built asset. A router's LAN may have no route out,
 *     so a font or a script from anywhere else is a page that does not load.
 *     Every `http(s)://` in the bundle is listed; the few that no browser ever
 *     fetches (an XML namespace name, a licence banner, a line in a minified
 *     error message) are allowed by prefix, each with the reason it is safe.
 *  4. The Content-Security-Policy `<meta>` in the built `index.html` - uhttpd
 *     sends no headers of its own, so the page carries its policy: scripts
 *     from `'self'` only, no `'unsafe-inline'` or `'unsafe-eval'` for them,
 *     `object-src 'none'`, and no inline `<script>` body to need either.
 *  5. The catalogue (D438). The set of sentences the sources mark with
 *     `t('...')`/`N_('...')` (`packages/ci/ui/i18n-keys.mjs`, off the
 *     TypeScript AST) equals `src/i18n/vi.json`'s keys, both ways, and the
 *     file is in the one form `npm run ui:i18n` writes. A key with no
 *     Vietnamese yet is a warning, listed, until T81 makes it a failure.
 *  6. `src/styles/tokens.css` carries exactly the colour tokens of
 *     `packages/bm-ui/design-tokens.json` - light under `:root`, dark under
 *     `.dark` - and no colour design-tokens.json does not name. T76 wrote it; a
 *     missing `tokens.css` is a failure, not a skip.
 *
 * `--no-build` skips check 1 for a quick run while editing; `npm run check`
 * never passes it.
 */

import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

import { catalogueKeys } from '../packages/ci/ui/i18n-keys.mjs'
import { serialise, VI_JSON } from './ui-i18n.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BUNDLE = join(ROOT, 'packages', 'bm-ui', 'files', 'www', 'bm')
const TOKENS = join(ROOT, 'packages', 'bm-ui', 'src', 'styles', 'tokens.css')
const MASTER = join(ROOT, 'packages', 'bm-ui', 'design-tokens.json')

export const TOTAL_BUDGET = Math.floor(1.6 * 1024 * 1024)
export const ENTRY_BUDGET = 600 * 1024
// A build-time transfer ceiling, not a claim about latency on a router.
export const FIRST_LOAD_BUDGET = 1024 * 1024

export function budgetProblems({ total, entry, first }) {
  const problems = []
  if (total > TOTAL_BUDGET) problems.push('total')
  if (entry > ENTRY_BUDGET) problems.push('entry')
  if (first > FIRST_LOAD_BUDGET) problems.push('first load')
  return problems
}

/**
 * An untranslated key is a failure (T81): every sentence the pages mark has its Vietnamese, and a new one
 * arrives with it - `npm run ui:i18n` adds the key empty, and this refuses the empty value until it is filled.
 */
const UNTRANSLATED_FAILS = true

/**
 * The only external URLs a built asset may carry: strings no browser ever
 * fetches. Matched by prefix; anything else is a failure naming the file. A
 * task whose new library brings another adds its entry here, with the reason.
 */
export const HARMLESS_URLS = [
  { prefix: 'http://www.w3.org/', why: 'an XML namespace name (SVG, XLink, XHTML, MathML) - an identifier the DOM compares, never fetched' },
  { prefix: 'https://react.dev/errors/', why: "React's minified error message names the page that explains it; the text is shown, nothing is loaded" },
  // T77: the Overview is the first page that draws a chart in a production
  // build, and Recharts 3 carries Redux Toolkit and Immer inside it. Their
  // minified errors name a page the same way React's do.
  { prefix: 'https://redux.js.org/Errors?code=', why: "Redux's minified error message (inside Recharts) names the page that explains it; the text is shown, nothing is loaded" },
  { prefix: 'https://redux-toolkit.js.org/Errors?code=', why: "Redux Toolkit's minified error message (inside Recharts) names the page that explains it; the text is shown, nothing is loaded" },
  { prefix: 'https://bit.ly/3cXEKWf', why: "Immer's minified error message (inside Recharts) names the page that explains it; the text is shown, nothing is loaded" }
]

const rel = (file) => relative(ROOT, file).split(sep).join('/')
const failures = []
const warnings = []
const say = (line) => console.log(line)

function walk(dir) {
  const out = []
  if (!existsSync(dir)) return out
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) out.push(...walk(full))
    else out.push(full)
  }
  return out
}

const TEXT = /\.(?:html|js|mjs|css|json|svg|txt|map)$/

// ---------------------------------------------------------------------------
// 1. the committed bundle is the build
// ---------------------------------------------------------------------------

async function checkReproducible() {
  const { build } = await import('vite')
  const out = mkdtempSync(join(tmpdir(), 'bm-ui-build-'))
  try {
    await build({
      configFile: join(ROOT, 'vite.ui.config.ts'),
      logLevel: 'error',
      build: { outDir: out, emptyOutDir: true }
    })
    const built = new Map(walk(out).map((file) => [relative(out, file).split(sep).join('/'), file]))
    const committed = new Map(walk(BUNDLE).map((file) => [relative(BUNDLE, file).split(sep).join('/'), file]))
    let differ = 0
    for (const [name, file] of built) {
      const mine = committed.get(name)
      if (!mine) {
        failures.push(`packages/bm-ui/files/www/bm/${name}: the build makes this file and the tree does not have it - run npm run ui:build and commit the output`)
        differ++
      } else if (!readFileSync(file).equals(readFileSync(mine))) {
        failures.push(`packages/bm-ui/files/www/bm/${name}: differs from what the sources build to - run npm run ui:build; a hand edit here is lost at the next build`)
        differ++
      }
    }
    for (const name of committed.keys()) {
      if (!built.has(name)) {
        failures.push(`packages/bm-ui/files/www/bm/${name}: the build does not make this file - a leftover from an older build, delete it (npm run ui:build empties the directory)`)
        differ++
      }
    }
    say(`${differ ? 'FAIL' : 'ok  '}  check 1: ${built.size} built file(s) against ${committed.size} committed - ${differ ? `${differ} differ` : 'byte-identical'}`)
  } finally {
    rmSync(out, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------
// 2. the size budget
// ---------------------------------------------------------------------------

/** The files `index.html` pulls before the page can draw: its module script, preloads and stylesheets. */
function firstLoad(html) {
  const refs = []
  for (const tag of html.match(/<(?:script|link)\b[^>]*>/g) ?? []) {
    const src = /\b(?:src|href)="([^"]+)"/.exec(tag)?.[1]
    if (!src) continue
    const isEntry = /^<script\b/.test(tag) && /\btype="module"/.test(tag)
    const isPreload = /\brel="modulepreload"/.test(tag)
    const isStyle = /\brel="stylesheet"/.test(tag)
    if (isEntry || isPreload || isStyle) refs.push({ src, isEntry })
  }
  return refs
}

function bundlePath(src) {
  // Vite writes absolute URLs under base '/bm/'.
  const path = src.replace(/^\/bm\//, '').replace(/^\.\//, '')
  return join(BUNDLE, ...path.split('/'))
}

function kb(bytes) {
  return `${(bytes / 1024).toFixed(1)} KB`
}

function checkBudget() {
  const files = walk(BUNDLE)
  const index = join(BUNDLE, 'index.html')
  if (!files.length || !existsSync(index)) {
    failures.push('packages/bm-ui/files/www/bm/index.html: missing - run npm run ui:build')
    return
  }
  const total = files.reduce((sum, file) => sum + statSync(file).size, 0)
  if (total > TOTAL_BUDGET) {
    failures.push(`packages/bm-ui/files/www/bm/: ${kb(total)} in ${files.length} file(s), over the ${kb(TOTAL_BUDGET)} budget (design §6b) - move something into a lazy chunk or drop it`)
  }
  const html = readFileSync(index, 'utf8')
  const refs = firstLoad(html)
  const entry = refs.find((ref) => ref.isEntry)
  let entryBytes = 0
  if (!entry) {
    failures.push('packages/bm-ui/files/www/bm/index.html: no <script type="module"> - the page has no entry')
  } else {
    const file = bundlePath(entry.src)
    if (!existsSync(file)) failures.push(`packages/bm-ui/files/www/bm/index.html: its entry ${entry.src} is not in the bundle`)
    else entryBytes = statSync(file).size
    if (entryBytes > ENTRY_BUDGET) {
      failures.push(`${rel(file)}: the entry chunk is ${kb(entryBytes)}, over the ${kb(ENTRY_BUDGET)} budget - load pages and Recharts lazily (design §6b)`)
    }
  }
  let first = statSync(index).size
  for (const ref of new Map(refs.map(ref => [ref.src, ref])).values()) {
    const file = bundlePath(ref.src)
    if (existsSync(file)) first += statSync(file).size
    else failures.push(`packages/bm-ui/files/www/bm/index.html: initial asset ${ref.src} is missing`)
  }
  if (first > FIRST_LOAD_BUDGET) failures.push(`first load ${kb(first)} exceeds ${kb(FIRST_LOAD_BUDGET)} uncompressed; move optional code into lazy chunks`)
  say(
    `${budgetProblems({ total, entry: entryBytes, first }).length ? 'FAIL' : 'ok  '}  check 2: bundle ${kb(total)} of ${kb(TOTAL_BUDGET)} in ${files.length} file(s); entry ${kb(entryBytes)} of ${kb(ENTRY_BUDGET)}; first load ${kb(first)} of ${kb(FIRST_LOAD_BUDGET)} uncompressed`
  )
}

// ---------------------------------------------------------------------------
// 3. no external URL
// ---------------------------------------------------------------------------

function checkExternalUrls() {
  const seen = new Map()
  let bad = 0
  for (const file of walk(BUNDLE)) {
    if (!TEXT.test(file)) continue
    const text = readFileSync(file, 'utf8')
    for (const match of text.matchAll(/\bhttps?:\/\/[^\s"'`)<>\\]+/g)) {
      const url = match[0]
      const allowed = HARMLESS_URLS.find((one) => url.startsWith(one.prefix))
      if (allowed) {
        seen.set(allowed.prefix, (seen.get(allowed.prefix) ?? 0) + 1)
        continue
      }
      bad++
      failures.push(`${rel(file)}: carries ${url} - a router's LAN may have no route out, so nothing in the bundle may point outside it (design §6b); bundle the resource or drop it`)
    }
  }
  const allowedNote = [...seen].map(([prefix, n]) => `${prefix} x${n}`).join(', ')
  say(`${bad ? 'FAIL' : 'ok  '}  check 3: ${bad} external URL(s)${allowedNote ? `; allowed, never fetched: ${allowedNote}` : ''}`)
}

// ---------------------------------------------------------------------------
// 4. the Content-Security-Policy meta
// ---------------------------------------------------------------------------

export function policyProblems(html) {
  const problems = []
  const meta = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"\s*\/?>/i.exec(html)
  if (!meta) return ['has no <meta http-equiv="Content-Security-Policy"> - uhttpd sends no headers, so the page must carry its own policy']
  const policy = meta[1].replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&')
  const directives = new Map()
  for (const part of policy.split(';')) {
    const [name, ...values] = part.trim().split(/\s+/)
    if (name) directives.set(name.toLowerCase(), values)
  }
  if ((directives.get('default-src') ?? []).join(' ') !== "'self'") problems.push("its policy's default-src is not 'self' alone")
  const scripts = directives.get('script-src') ?? directives.get('default-src') ?? []
  if (scripts.join(' ') !== "'self'") problems.push(`its policy lets scripts come from ${scripts.join(' ') || 'anywhere'} - 'self' alone, no 'unsafe-inline', no 'unsafe-eval'`)
  if ((directives.get('object-src') ?? []).join(' ') !== "'none'") problems.push("its policy does not set object-src 'none'")
  for (const tag of html.match(/<script\b[^>]*>[\s\S]*?<\/script>/g) ?? []) {
    if (!/\bsrc="/.test(tag) && tag.replace(/<script\b[^>]*>|<\/script>/g, '').trim()) problems.push("carries an inline <script> body, which its own policy refuses")
  }
  return problems
}

function checkPolicy() {
  const index = join(BUNDLE, 'index.html')
  if (!existsSync(index)) {
    failures.push('packages/bm-ui/files/www/bm/index.html: missing - run npm run ui:build')
    return
  }
  const problems = policyProblems(readFileSync(index, 'utf8'))
  for (const problem of problems) failures.push(`packages/bm-ui/files/www/bm/index.html: ${problem}`)
  say(`${problems.length ? 'FAIL' : 'ok  '}  check 4: the built page carries its Content-Security-Policy${problems.length ? ` (${problems.length} problem(s))` : ''}`)
}

// ---------------------------------------------------------------------------
// 5. the catalogue
// ---------------------------------------------------------------------------

function checkCatalogue() {
  const { keys, problems } = catalogueKeys({ root: ROOT })
  for (const problem of problems) failures.push(problem)
  if (!existsSync(VI_JSON)) {
    failures.push(`${rel(VI_JSON)}: missing - run npm run ui:i18n`)
    return
  }
  const text = readFileSync(VI_JSON, 'utf8')
  let catalogue
  try {
    catalogue = JSON.parse(text)
  } catch (error) {
    failures.push(`${rel(VI_JSON)}: is not valid JSON (${error.message})`)
    return
  }
  let bad = problems.length
  for (const [key, where] of keys) {
    if (!(key in catalogue)) {
      bad++
      failures.push(`${where[0]}: marks ${JSON.stringify(key)}, which ${rel(VI_JSON)} has no key for - run npm run ui:i18n`)
    }
  }
  for (const key of Object.keys(catalogue)) {
    if (!keys.has(key)) {
      bad++
      failures.push(`${rel(VI_JSON)}: has ${JSON.stringify(key)}, which no source marks any more - run npm run ui:i18n to drop it`)
    }
    if (typeof catalogue[key] !== 'string') {
      bad++
      failures.push(`${rel(VI_JSON)}: ${JSON.stringify(key)} maps to ${JSON.stringify(catalogue[key])}, not a sentence`)
    }
  }
  if (text !== serialise(catalogue) || JSON.stringify(Object.keys(catalogue)) !== JSON.stringify(Object.keys(catalogue).sort())) {
    bad++
    failures.push(`${rel(VI_JSON)}: is not in the form npm run ui:i18n writes (sorted keys, tab-indented, one trailing newline) - run it`)
  }
  const untranslated = Object.keys(catalogue).filter((key) => catalogue[key] === '')
  if (untranslated.length) {
    const line = `${rel(VI_JSON)}: ${untranslated.length} sentence(s) have no Vietnamese yet and show in English: ${untranslated.map((k) => JSON.stringify(k)).join(', ')}`
    if (UNTRANSLATED_FAILS) {
      bad++
      failures.push(line)
    } else warnings.push(line)
  }
  say(`${bad ? 'FAIL' : 'ok  '}  check 5: ${keys.size} marked sentence(s), ${Object.keys(catalogue).length} catalogue key(s), ${untranslated.length} untranslated`)
}

// ---------------------------------------------------------------------------
// 6. tokens.css = design-tokens.json
// ---------------------------------------------------------------------------

/** Read and validate the light/dark token pairs from the schema-1 JSON map. */
export function masterTokens(source) {
  const data = JSON.parse(source)
  if (data.schema !== 1 || !data.tokens || Array.isArray(data.tokens) || Object.keys(data.tokens).length === 0) throw new Error('Invalid or empty design token manifest')
  const tokens = new Map()
  for (const [name, pair] of Object.entries(data.tokens)) {
    if (!/^--[a-z0-9-]+$/.test(name) || !pair || typeof pair.light !== 'string' || !pair.light || typeof pair.dark !== 'string' || !pair.dark) throw new Error(`Invalid design token ${name}`)
    tokens.set(name, { light: pair.light.toLowerCase(), dark: pair.dark.toLowerCase() })
  }
  return tokens
}

/** The custom properties declared directly inside the first `selector { ... }` block. */
export function declaredIn(css, selector) {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const block = new RegExp(`(?:^|[\\s}])${escaped}\\s*\\{([^}]*)\\}`).exec(css)?.[1]
  const out = new Map()
  if (!block) return out
  for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) out.set(match[1], match[2].trim().toLowerCase())
  return out
}

function checkTokens() {
  if (!existsSync(TOKENS)) {
    failures.push(`${rel(TOKENS)}: missing - every colour the router UI shows is a token in it, held to ${rel(MASTER)}`)
    say(`FAIL  check 6: ${rel(TOKENS)} is missing`)
    return
  }
  const master = masterTokens(readFileSync(MASTER, 'utf8'))
  const css = readFileSync(TOKENS, 'utf8')
  const light = declaredIn(css, ':root')
  const dark = declaredIn(css, '.dark')
  let bad = 0
  for (const [name, want] of master) {
    if (light.get(name) !== want.light) {
      bad++
      failures.push(`${rel(TOKENS)}: :root ${name} is ${light.get(name) ?? 'missing'}, design-tokens.json says ${want.light}`)
    }
    if (dark.get(name) !== want.dark) {
      bad++
      failures.push(`${rel(TOKENS)}: .dark ${name} is ${dark.get(name) ?? 'missing'}, design-tokens.json says ${want.dark}`)
    }
  }
  for (const [where, set] of [
    [':root', light],
    ['.dark', dark]
  ]) {
    for (const [name, value] of set) {
      if (/#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|oklch|oklab|lab|lch|hwb)\(/.test(value) && !master.has(name)) {
        bad++
        failures.push(`${rel(TOKENS)}: ${where} ${name} is a colour design-tokens.json does not name - add it to design-tokens.json first`)
      }
    }
  }
  say(`${bad ? 'FAIL' : 'ok  '}  check 6: ${master.size} design-tokens.json token(s) against ${rel(TOKENS)}`)
}

// ---------------------------------------------------------------------------

async function main() {
  const noBuild = process.argv.includes('--no-build')
  if (noBuild) say('skip  check 1: --no-build')
  else {
    try {
      await checkReproducible()
    } catch (error) {
      failures.push(`vite.ui.config.ts: the build failed - ${error.message}`)
    }
  }
  checkBudget()
  checkExternalUrls()
  checkPolicy()
  checkCatalogue()
  checkTokens()

  for (const warning of warnings) console.warn(`warn  ${warning}`)
  if (failures.length) {
    for (const failure of failures) console.error(`FAIL  ${failure}`)
    console.error(`\n${failures.length} problem(s)`)
    process.exit(1)
  }
  console.log('\nok    router UI: bundle, budget, URLs, policy, catalogue and tokens all hold')
}

const isMain = (() => {
  try {
    return resolve(process.argv[1] ?? '') === resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isMain) await main()
