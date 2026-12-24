/**
 * The router packages say one version, in three places, and every file a
 * Makefile promises to install exists.
 *
 * `packages/version.json` is the source of truth. `PKG_VERSION` in each
 * Makefile is what apk records and what a release manifest quotes; `RELEASE` in
 * `bm/version.uc` is what the router answers when the module asks. A router
 * reporting one number while the release claims another is only ever discovered
 * at the worst possible moment - during an update, by a user - so the three are
 * held together here, the same way `release.yml` holds a tag to
 * `openwrt/module.json`.
 *
 * The install-list check is the other half. A Makefile that copies a file which
 * is not in the tree fails at build time with a path and nothing else; failing
 * here names the Makefile line instead, before an SDK is even fetched.
 *
 * Nothing in this script parses ucode. That is `packages.yml`, which builds a
 * host ucode and precompiles every `.uc` file against the stubs in
 * `packages/ci/stubs/` - a check this one deliberately does not try to imitate.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PACKAGES = join(ROOT, 'packages')

const rel = (file) => relative(ROOT, file).split('\\').join('/')

const failures = []

if (!existsSync(PACKAGES)) {
  console.log('ok    no packages/ tree in this checkout, nothing to check')
  process.exit(0)
}

const version = JSON.parse(readFileSync(join(PACKAGES, 'version.json'), 'utf8'))
const RELEASE = version.release
if (!/^\d+\.\d+\.\d+$/.test(RELEASE ?? '')) {
  console.error(`FAIL  packages/version.json: "${RELEASE}" is not a three-part version`)
  process.exit(1)
}
if (!Number.isInteger(version.apiVersion) || version.apiVersion < 1) {
  failures.push('packages/version.json: apiVersion must be a positive integer')
}

/** Every folder under packages/ that has a Makefile is a package. */
const names = readdirSync(PACKAGES)
  .filter((entry) => statSync(join(PACKAGES, entry)).isDirectory())
  .filter((entry) => existsSync(join(PACKAGES, entry, 'Makefile')))
  .sort()

if (!names.length) failures.push('packages/: no package folder has a Makefile')

/**
 * A Makefile line whose first non-blank character is `#` is prose, not a
 * recipe - and this tree's install blocks carry more comment than command
 * (`packages/bm-agent/Makefile`'s own `/install` rule is half explanatory
 * comment). A comment that names a `./files/...` path for a human reader -
 * "see ./files/usr/share/bm/contract/..." - must not read as an install spec
 * to either scanner below, in either direction: it would let the reverse gate
 * wave through a file nothing installs, and it would let the forward gate
 * demand a file exist that no recipe line actually copies. Blanking the line
 * (not deleting it) keeps every other match's offset, and therefore line
 * number, unchanged.
 */
function stripMakefileComments(text) {
  return text
    .split('\n')
    .map((line) => (/^\s*#/.test(line) ? '' : line))
    .join('\n')
}

/**
 * The recipe lines that actually run, and nothing else: the body of a
 * `define Package/<name>/install ... endef` and of the `define Build/* ...
 * endef` rules, with every other line blanked so offsets and therefore line
 * numbers stay put.
 *
 * The comment rule above was the right idea applied to half the hazard. A
 * `define Package/<name>/description ... endef` block carries no `#` on any
 * line and is still prose - and the reverse install gate reads its operands
 * as install specs. That was proven: with an uninstalled `ctl/bind.uc` in the
 * tree the gate said `no "./files/..." operand ... installs it`, and adding
 * one sentence to the description block - "./files/usr/share/ucode/bm/wanbind/
 * ctl/bind.uc holds the controller." - turned the run green while apk still
 * copied nothing. `postinst`/`prerm`/`postrm` are excluded for the same
 * reason from the other direction: they run on the router, where `./files`
 * does not exist, so a path named in one installs nothing either.
 *
 * `$(wildcard ...)` inside one of these blocks is still read - see
 * `wildcardGuardedSpecs` - but only from inside one now.
 */
function installRecipeText(makefile) {
  const lines = stripMakefileComments(makefile).split('\n')
  const out = new Array(lines.length).fill('')
  let inRecipe = false
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const define = /^define\s+(\S+)/.exec(line)
    if (define) {
      inRecipe = /^Package\/[^/]+\/install$/.test(define[1]) || /^Build\//.test(define[1])
      continue
    }
    if (/^endef\b/.test(line)) {
      inRecipe = false
      continue
    }
    if (inRecipe) out[i] = line
  }
  return out.join('\n')
}

/**
 * The files a Makefile's install rules copy, as repo-relative paths.
 *
 * Only `./files/...` operands are read: `$(1)/...` is the destination inside
 * the staging root and does not exist here. A `*` is expanded by the shell at
 * build time, so a pattern is checked by asking whether it matches anything
 * rather than whether that literal path exists.
 *
 * A pattern the Makefile itself guards with `$(wildcard ...)` is exempt. That
 * is how a directory which is currently empty but has to exist on the router -
 * the migration chain at schema 1 - is installed without make expanding a glob
 * that matches nothing into a literal argument.
 */
function installedSources(makefile, dir) {
  const code = installRecipeText(makefile)
  const guarded = new Set(
    [...code.matchAll(/\$\(wildcard\s+(\.\/files\/[^\s)]+)\)/g)].map((match) => match[1])
  )
  const out = []
  for (const match of code.matchAll(/\.\/files\/[^\s)$\\]+/g)) {
    const spec = match[0]
    if (guarded.has(spec)) continue
    out.push({ spec, path: join(dir, spec.slice(2)) })
  }
  return out
}

function matchesSomething(pattern) {
  const star = pattern.indexOf('*')
  if (star < 0) return existsSync(pattern)
  // Everything up to the last separator *before* the star. dirname() of that
  // prefix drops one level too many whenever the star is the whole basename,
  // which is what every one of these patterns actually looks like.
  const dir = pattern.slice(0, Math.max(pattern.lastIndexOf('/', star), pattern.lastIndexOf(sep, star)))
  if (!existsSync(dir)) return false
  const suffix = pattern.slice(pattern.lastIndexOf('*') + 1)
  return readdirSync(dir).some((entry) => entry.endsWith(suffix))
}

for (const name of names) {
  const dir = join(PACKAGES, name)
  const makefilePath = join(dir, 'Makefile')
  const makefile = readFileSync(makefilePath, 'utf8')

  const declared = makefile.match(/^PKG_VERSION:=(.+)$/m)?.[1]?.trim()
  if (declared !== RELEASE) {
    failures.push(
      `${rel(makefilePath)}: PKG_VERSION is ${declared ?? 'missing'}, but packages/version.json says ${RELEASE}`
    )
  }

  const pkgName = makefile.match(/^PKG_NAME:=(.+)$/m)?.[1]?.trim()
  if (pkgName !== name) {
    failures.push(
      `${rel(makefilePath)}: PKG_NAME is ${pkgName ?? 'missing'}, but the folder is called ${name} - the SDK builds by folder`
    )
  }

  // PKGARCH:=all is what makes one .apk per package rather than one per
  // target. Everything here is ucode or plain JavaScript, so anything else is a
  // mistake. A LuCI app says it as LUCI_PKGARCH, which is the same statement in
  // luci.mk's vocabulary - it is what luci.mk puts into PKGARCH.
  const compiled = name === 'bm-native'
  if (compiled) {
    const code = stripMakefileComments(makefile)
    if (/^\s*(?:LUCI_)?PKGARCH\s*[:?+]?=/m.test(code)) {
      failures.push(`${rel(makefilePath)}: native must inherit the SDK target architecture`)
    }
    if (!code.includes('$(TARGET_CC)') || !code.includes('-fPIC -shared') ||
        !code.includes('$(PKG_BUILD_DIR)/bmfast.so $(1)/usr/lib/ucode/bmfast.so') ||
        !/DEPENDS:=.*\+libucode\b/.test(code)) {
      failures.push(`${rel(makefilePath)}: native must compile a target shared object, depend on libucode and install bmfast.so`)
    }
  } else if (!/^\s*(?:LUCI_)?PKGARCH:=all\s*$/m.test(makefile)) {
    failures.push(
      `${rel(makefilePath)}: no PKGARCH:=all - nothing here is compiled, so one archive has to serve every target`
    )
  }

  // Taking back what it put on the router is the package's job, not the
  // module's: `apk del` at a router shell has to leave the same router behind
  // as pressing Uninstall in the app.
  // The native package owns only a shared object; apk unlinks it. Running
  // processes keep their mapping until normal restart, then use ucode.
  if (!compiled && !makefile.includes(`define Package/${name}/prerm`)) {
    failures.push(
      `${rel(makefilePath)}: no prerm - a package that cannot remove what it installed leaves the router half-configured with nothing to explain it`
    )
  }

  for (const { spec, path } of installedSources(makefile, dir)) {
    if (!matchesSomething(path)) {
      failures.push(`${rel(makefilePath)}: installs "${spec}", which matches no file in the tree`)
    }
  }
}

/**
 * The reverse of the check above: every file under a package's `files/`
 * copies onto a router *somehow*, or it should not be in the tree at all.
 *
 * The forward check two loops up asks "does this Makefile line match a real
 * file" - it says nothing about a file nobody's Makefile line matches, which
 * is the quieter way to ship a dead file: it builds, it packages, `apk`
 * copies it nowhere, and a developer who added it believing an existing glob
 * would pick it up only finds out when the router does not have it. T05
 * writes this the same way the forward check reads: from the Makefile's own
 * `./files/...` operands, `$(wildcard)`-guarded ones included this time -
 * `installedSources()` above deliberately drops those from its own `out`,
 * because the forward check's job is "does this spec match something" and a
 * spec allowed to match nothing there still has to cover every file it does
 * match here.
 *
 * README.md and .gitkeep describe sources or retain empty directories.
 * They are not router artifacts and need no install recipe.
 */
const REVERSE_INSTALL_EXEMPT = new Set(['README.md', '.gitkeep'])

/** The `./files/...` operands a `$(wildcard ...)` guards, as raw strings -
 * the same regex `installedSources()` uses to compute the set it *excludes*,
 * recomputed here because the reverse gate needs the opposite: a spec this
 * guards still covers the files it matches, it is just not required to match
 * anything (an empty `migrations/` on a schema-1 router, say). */
function wildcardGuardedSpecs(makefile) {
  return [...installRecipeText(makefile).matchAll(/\$\(wildcard\s+(\.\/files\/[^\s)]+)\)/g)].map(
    (match) => match[1]
  )
}

/** True when the literal file at `filePath` is one `spec` (a `./files/...`
 * operand, at most one `*` and always in the final path segment - every
 * install line in this tree is that shape) would copy onto the router.
 *
 * One more shape since T75: a DIRECTORY copy, `$(CP) ./files/www/bm/.
 * $(1)/www/bm/` - bm-ui's built pages, whose asset names change with every
 * build, so no per-file line could name them. An operand ending `/.` or `/`
 * covers every file under that directory, at any depth, which is exactly what
 * `cp -R dir/. dest/` copies. */
function specCoversFile(spec, dir, filePath) {
  if (spec.endsWith('/.') || spec.endsWith('/')) {
    const specDir = join(dir, spec.slice(2).replace(/\/\.?$/, ''))
    return filePath.startsWith(specDir + sep)
  }
  const specPath = join(dir, spec.slice(2))
  if (!spec.includes('*')) return specPath === filePath
  const specDir = dirname(specPath)
  if (specDir !== dirname(filePath)) return false
  const escaped = spec
    .slice(spec.lastIndexOf('/') + 1)
    .split('*')
    .map((piece) => piece.replace(/[.+^${}()|[\]\\]/g, '\\$&'))
    .join('[^/\\\\]*')
  return new RegExp(`^${escaped}$`).test(filePath.slice(filePath.lastIndexOf(sep) + 1))
}

/** `include .../luci.mk` installs `root/` and `htdocs/` wholesale
 * (`luci-src/luci.mk:219-228`) - neither directory needs a `./files/...`
 * spec of its own. That rule has no `files/` branch at all, so a `files/`
 * tree in a package that includes it is dead the moment it is added: no
 * line in any Makefile this build system understands could ever copy it. */
const includesLuciMk = (makefile) => /include\s+\S*luci\.mk\s*$/m.test(makefile)

for (const name of names) {
  const dir = join(PACKAGES, name)
  const makefilePath = join(dir, 'Makefile')
  const makefile = readFileSync(makefilePath, 'utf8')
  const luciMk = includesLuciMk(makefile)

  if (luciMk) {
    // luci.mk's own install rule never reads `./files/...` - a files/ tree
    // here would build, package, and ship nowhere.
    const filesDir = join(dir, 'files')
    if (existsSync(filesDir)) {
      for (const file of walk(filesDir)) {
        if (REVERSE_INSTALL_EXEMPT.has(file.slice(file.lastIndexOf(sep) + 1))) continue
        failures.push(
          `${rel(file)}: sits under files/ in a luci.mk package - luci.mk installs root/ and htdocs/ only (luci-src/luci.mk:219-228), so no Makefile line here could ever copy it to a router`
        )
      }
    }
    continue
  }

  // The reverse of luci.mk's own case: a package with no luci.mk has no rule
  // that ships root/ wholesale, so a root/ tree here is just as dead as a
  // files/ tree would be in a luci.mk package - nothing in this tree's
  // Makefiles has ever written a `./root/...` install operand.
  const rootDir = join(dir, 'root')
  if (existsSync(rootDir)) {
    for (const file of walk(rootDir)) {
      if (REVERSE_INSTALL_EXEMPT.has(file.slice(file.lastIndexOf(sep) + 1))) continue
      failures.push(
        `${rel(file)}: sits under root/ in a package with no luci.mk - only a luci.mk package installs root/ wholesale, so no Makefile line here could ever copy it to a router`
      )
    }
  }

  const filesDir = join(dir, 'files')
  if (!existsSync(filesDir)) continue

  const specs = [
    ...installedSources(makefile, dir).map(({ spec }) => spec),
    ...wildcardGuardedSpecs(makefile)
  ]

  for (const file of walk(filesDir)) {
    if (REVERSE_INSTALL_EXEMPT.has(file.slice(file.lastIndexOf(sep) + 1))) continue
    if (!specs.some((spec) => specCoversFile(spec, dir, file))) {
      failures.push(
        `${rel(file)}: no "./files/..." operand in ${rel(makefilePath)} installs it - apk would never copy it to a router`
      )
    }
  }
}

/** The one place the router reads its own version back out. */
const versionUc = join(PACKAGES, 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'version.uc')
if (!existsSync(versionUc)) {
  failures.push('packages/bm-agent/.../bm/version.uc is missing')
} else {
  const source = readFileSync(versionUc, 'utf8')
  const declared = source.match(/export const RELEASE = '([^']+)'/)?.[1]
  if (declared !== RELEASE) {
    failures.push(
      `${rel(versionUc)}: RELEASE is ${declared ?? 'missing'}, but packages/version.json says ${RELEASE}`
    )
  }
  const api = source.match(/export const API_VERSION = (\d+)/)?.[1]
  if (Number(api) !== version.apiVersion) {
    failures.push(
      `${rel(versionUc)}: API_VERSION is ${api ?? 'missing'}, but packages/version.json says ${version.apiVersion}`
    )
  }
  // The number a downgrade is refused on, and the number the migration chain
  // counts up to. A manifest that quotes one value while the router refuses on
  // another is an update that stops half way with nothing to explain it.
  const schema = source.match(/export const CONFIG_SCHEMA = (\d+)/)?.[1]
  if (Number(schema) !== version.configSchema) {
    failures.push(
      `${rel(versionUc)}: CONFIG_SCHEMA is ${schema ?? 'missing'}, but packages/version.json says ${version.configSchema}`
    )
  }
}

/**
 * Every other place a version is written down agrees with it too.
 *
 * A package that carries its own `RELEASE`, and the feature descriptor it drops
 * into `/usr/share/bm/features/` for the agent to read, are both quoted back to
 * the module. Three numbers that can disagree is three chances for a router to
 * report one version while the release manifest claims another, which is the
 * sort of thing only ever discovered during an update, by a user.
 */
for (const name of names) {
  for (const file of walk(join(PACKAGES, name)).filter((one) => one.endsWith('.uc'))) {
    const declared = readFileSync(file, 'utf8').match(/export const RELEASE = '([^']*)'/)?.[1]
    if (declared !== undefined && declared !== RELEASE) {
      failures.push(`${rel(file)}: RELEASE is '${declared}', but packages/version.json says ${RELEASE}`)
    }
  }

  // `files/` for a plain package, `root/` for a LuCI one - luci.mk copies the
  // second onto the router. Both are checked, because a descriptor skipped for
  // living under the other name is a version nobody compares.
  const features = ['files', 'root']
    .map((prefix) => join(PACKAGES, name, prefix, 'usr', 'share', 'bm', 'features'))
    .find((dir) => existsSync(dir))
  if (!features) continue
  for (const entry of readdirSync(features).filter((one) => one.endsWith('.json'))) {
    const file = join(features, entry)
    let descriptor
    try {
      descriptor = JSON.parse(readFileSync(file, 'utf8'))
    } catch {
      failures.push(`${rel(file)}: is not valid JSON, so the agent would skip it silently`)
      continue
    }
    if (descriptor.name !== name) {
      failures.push(`${rel(file)}: names "${descriptor.name}", but it ships in ${name}`)
    }
    if (descriptor.version !== RELEASE) {
      failures.push(
        `${rel(file)}: version is ${JSON.stringify(descriptor.version)}, but packages/version.json says ${RELEASE}`
      )
    }
    if (!Array.isArray(descriptor.provides) || !descriptor.provides.length) {
      failures.push(`${rel(file)}: declares no capability, so installing it would tell the module nothing`)
    }
  }
}

/**
 * A package that imports another package's ucode has to depend on it.
 *
 * `bm.state` resolving to a file in bm-agent is not the same as bm-agent being
 * on the router. apk would happily install a package whose modules are not
 * there, and the failure is a service that will not start with a compile error
 * in syslog.
 */
const providerOf = new Map()
for (const name of names) {
  const base = join(PACKAGES, name, 'files', 'usr', 'share', 'ucode')
  if (!existsSync(base)) continue
  for (const file of walk(base)) {
    if (file.endsWith('.uc')) providerOf.set(relative(base, file).split(sep).join('/'), name)
  }
}
for (const name of names) {
  const makefile = readFileSync(join(PACKAGES, name, 'Makefile'), 'utf8')
  const depends = new Set([...makefile.matchAll(/\+([a-z0-9-]+)/g)].map((match) => match[1]))

  for (const file of walk(join(PACKAGES, name)).filter((one) => one.endsWith('.uc'))) {
    for (const match of readFileSync(file, 'utf8').matchAll(/from\s+['"]([^'"]+)['"]/g)) {
      const owner = providerOf.get(`${match[1].split('.').join('/')}.uc`)
      if (owner && owner !== name && !depends.has(owner)) {
        failures.push(
          `${rel(file)}: imports '${match[1]}' from ${owner}, but ${name}'s Makefile does not DEPEND on +${owner}`
        )
      }
    }
  }
}

/**
 * Every migration moves exactly one schema step, and the chain from 1 to the
 * current schema has no hole in it. The agent checks this too, on the router,
 * at the worst possible moment; checking it here means a release that cannot
 * bring a router forward never gets built.
 */
const migrations = join(PACKAGES, 'bm-agent', 'files', 'usr', 'share', 'bm', 'migrations')
const steps = new Map()
if (existsSync(migrations)) {
  for (const file of readdirSync(migrations).filter((entry) => entry.endsWith('.uc'))) {
    const source = readFileSync(join(migrations, file), 'utf8')
    const from = Number(source.match(/\bfrom:\s*(\d+)/)?.[1])
    const to = Number(source.match(/\bto:\s*(\d+)/)?.[1])
    if (!Number.isInteger(from) || to !== from + 1) {
      failures.push(
        `packages/.../migrations/${file}: does not declare { from: n, to: n + 1 } - a step that jumps cannot be resumed after a power cut`
      )
      continue
    }
    if (steps.has(from)) {
      failures.push(`packages/.../migrations/${file}: a second migration also starts at schema ${from}`)
    }
    steps.set(from, file)
  }
}
for (let at = 1; at < version.configSchema; at++) {
  if (!steps.has(at)) {
    failures.push(
      `packages/.../migrations/: nothing moves schema ${at} to ${at + 1}, so a router at ${at} could never reach ${version.configSchema}`
    )
  }
}

/** Everything here ends up on a router, where CRLF is a syntax error waiting. */
function walk(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) out.push(...walk(full))
    else out.push(full)
  }
  return out
}
for (const file of walk(PACKAGES)) {
  if (readFileSync(file, 'utf8').includes('\r\n')) {
    failures.push(`${rel(file)}: contains CRLF - a router shell reads that as part of the line`)
  }
}

/**
 * The JavaScript that is not ucode.
 *
 * ucode reads like JavaScript, which is exactly the problem: the things it does
 * not have are things fingers type without thinking, and every one of them is a
 * syntax error or a silent null on the router rather than here. `120_000` cost
 * an afternoon - ucode's lexer ends a number at the first non-digit, so that is
 * `120` followed by a label, and the whole module fails to compile.
 *
 * This is a word search over CODE, not a parser; `packages.yml` precompiles
 * every file with a real ucode and is the authority. What this buys is the
 * answer arriving on the machine the code was typed on, with the line in it,
 * instead of in a CI log twenty minutes later.
 *
 * "Over CODE" is the half that took five false refusals to learn (O67). The
 * search used to run over the line with only its `//` comment removed, so
 * `'x86_64'` (an OpenWrt architecture), `'/sys/class/net'` (a real path) and an
 * English assertion label carrying the word `finally` - all of them DATA, none
 * of them ucode - reddened files that compile and run, and each one left a
 * workaround in the tree that lies about the router to keep this gate quiet.
 * `codeOnly()` below blanks string literals along with the comment. The
 * digit-separator rule asks the second half of the same question: it fires only
 * when the word it matched inside BEGINS with a digit, because an integer never
 * begins with a letter or an underscore - `120_000` is the trap, `UNSTAMPED_0_3`
 * is a name.
 *
 * Each entry is checked against the pinned ucode: the keyword list in
 * `lexer.c` (no `throw`, `new`, `class`, `typeof`, `finally`, `var`, `do`) and
 * the standard library in `lib.c` (`length(x)` and `push(a, v)` are functions,
 * not methods, and there is no `JSON`, `Math`, `Object`, `Array` or `Date`).
 */
const NOT_UCODE = [
  [/(^|[^A-Za-z0-9_])[0-9][A-Za-z0-9_]*_[0-9]/, 'digit separators - ucode ends a number at the first non-digit, so 120_000 is 120 followed by a label'],
  [/<%/, 'template mode - every .uc in this tree is raw code (`check-ucode.sh` runs -R and the router starts agentd the same way), so `<%` is compiled as code, not read as a template opener'],
  [/\bthrow\b/, '`throw` - ucode raises with die()'],
  [/\bnew\s+[A-Z]/, '`new` - ucode has no constructors'],
  [/\bclass\b/, '`class` - ucode has no classes'],
  [/\btypeof\b/, '`typeof` - ucode asks type()'],
  [/\binstanceof\b/, '`instanceof` - ucode has no prototype chain to ask about'],
  [/(^|[^.\w])var\s+\w/, '`var` - ucode declares with let and const'],
  [/\bfinally\b/, '`finally` - ucode try/catch has no finally clause'],
  [/\basync\b|\bawait\b/, 'async/await - ucode is synchronous'],
  [/\bundefined\b/, '`undefined` - ucode has only null, and in strict mode this reads an undeclared global'],
  [/\bdo\s*\{/, '`do { } while` - ucode has while and for only'],
  [/\.length\b/, '.length - ucode asks length(x); the property reads null'],
  [/\.(push|pop|shift|unshift|map|filter|forEach|join|slice|splice|sort|indexOf|includes)\s*\(/, 'an array method - ucode has these as functions, e.g. push(arr, value)'],
  [/\b(JSON|Math|Object|Array|Number|String|Date|Promise)\s*\./, 'a JavaScript global object - ucode has none of them']
]
/**
 * `export function f() { ... }` is closed with `};`, never `}`.
 *
 * A plain `function f() {}` declaration needs no terminator; an `export` is a
 * statement and does. Leaving the semicolon off is a syntax error reported
 * against whatever line happens to come next - "Unexpected token, expecting
 * ';'" pointing at a comment - so the message never names the real cause.
 *
 * Every ucode module in the OpenWrt tree closes them `};`. Not one closes them
 * `}`, which is how the rule was found in the first place.
 */
for (const file of walk(PACKAGES).filter((one) => one.endsWith('.uc'))) {
  const lines = readFileSync(file, 'utf8').split('\n')
  for (let index = 0; index < lines.length; index++) {
    if (!lines[index].startsWith('export function ')) continue
    let depth = 0
    let end = index
    for (; end < lines.length; end++) {
      depth += (lines[end].match(/\{/g) ?? []).length - (lines[end].match(/\}/g) ?? []).length
      if (depth === 0 && end > index) break
    }
    if (lines[end] === '}') {
      failures.push(
        `${rel(file)}:${end + 1}: an exported function is closed with "}" - ucode needs "};", and without it the next statement is a syntax error`
      )
    }
    index = end
  }
}

/**
 * One line with its comment and its string literals blanked, so the word
 * search above reads code and not prose or data.
 *
 * One left-to-right pass, because the two jobs are one job: a `//` inside a
 * string does not open a comment (`'http://openwrt.org'`), and a quote inside a
 * comment does not open a string (`// it's fine`). Whichever comes first wins,
 * which is what the lexer does. Doing them as two regexes in sequence - the
 * shape this replaced - gets both cases wrong.
 *
 * The three quote characters are the three `ucode-src/lexer.c:860-865` opens a string
 * with - `'`, `"` and a backtick, the last of them a template literal
 * (all three falling through to one `parse_string`). A backslash
 * inside one escapes whatever follows it, the terminator included.
 *
 * WHAT IT CANNOT SEE - both are false NEGATIVES, a real error hidden rather
 * than a good file refused, which is the direction this gate can afford:
 *   - `${...}` inside a template literal is code, and this blanks it with the
 *     rest of the string. No file under `packages/` has a template literal
 *     today; every backtick in the tree is inside prose or inside a `'` string.
 *   - a block comment opened AND closed inside one line. A continuation line is
 *     blanked by the leading-asterisk strip below; the one-line form is not,
 *     and never was.
 */
function codeOnly(line) {
  let out = ''
  let quote = null
  for (let index = 0; index < line.length; index++) {
    const ch = line[index]
    if (quote) {
      if (ch === '\\') index++
      else if (ch === quote) { quote = null; out += ch }
      continue
    }
    if (ch === '\'' || ch === '"' || ch === '`') { quote = ch; out += ch; continue }
    if (ch === '/' && line[index + 1] === '/') break
    out += ch
  }
  return out
}

for (const file of walk(PACKAGES)) {
  if (!file.endsWith('.uc')) continue
  const lines = readFileSync(file, 'utf8').split('\n')
  lines.forEach((line, index) => {
    // Comments are prose about the router and say `new` and `do` all the time,
    // and a string literal is data the router reads, not code it runs.
    const code = codeOnly(line.replace(/^\s*\*.*$/, ''))
    for (const [pattern, why] of NOT_UCODE) {
      if (pattern.test(code)) failures.push(`${rel(file)}:${index + 1}: ${why}`)
    }
  })
}

/**
 * A regex literal has to be one POSIX regcomp will take, and one musl will
 * read the same way glibc does.
 *
 * ucode does not implement regular expressions. It hands the pattern to
 * regcomp with REG_EXTENDED and keeps the compiled result, so what is legal in
 * a ucode regex is exactly what is legal in POSIX ERE - which has no `\x`
 * escape and no `\d`, `\w`, `\s` or `\b`.
 *
 * Two different failures, and both were found by running the code:
 *
 * `\x` is refused by regcomp outright. That happens when the constant is built,
 * which is when the module is *loaded*, so `const UNSAFE = /[\x00-\x1f\x7f]/`
 * is a clean compile and a package that dies on the router with "Invalid
 * regular expression" before one line of it has run. It took the whole of
 * bm-pppoe-pool with it, and every module that imported it.
 *
 * `\d`, `\w`, `\s` and `\b` are worse, because they work. They are GNU
 * extensions: glibc accepts them, so a check on a developer machine or an
 * Ubuntu runner passes - and musl, which is what OpenWrt builds against, reads
 * `\w` as a literal `w`. The pattern compiles on the router and quietly matches
 * something else.
 *
 * `[[:cntrl:]]`, `[0-9]`, `[[:alpha:]]` and `[[:space:]]` are the spellings
 * that mean the same thing everywhere.
 */
const REGEX_ESCAPES = /\\([dDwWsSbBxX])/

/** Every regex literal in a ucode source, with the line it is on. */
function regexLiterals(source) {
  const found = []
  let line = 1
  let prev = ''

  for (let i = 0; i < source.length; i++) {
    const ch = source[i]

    if (ch === '\n') { line++; prev = ''; continue }

    if (ch === '/' && source[i + 1] === '/') {
      while (i < source.length && source[i] !== '\n') i++
      i--
      continue
    }

    if (ch === '/' && source[i + 1] === '*') {
      i += 2
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') line++
        i++
      }
      i++
      continue
    }

    if (ch === "'" || ch === '"') {
      const quote = ch
      i++
      while (i < source.length && source[i] !== quote) {
        if (source[i] === '\\') i++
        if (source[i] === '\n') line++
        i++
      }
      prev = 'str'
      continue
    }

    if (ch === '/') {
      // A `/` after a value is division; after an operator, a `(` or a `,` it
      // opens a regex. `prev` is the last significant character before it.
      if (/[\w)\]]/.test(prev) || prev === 'str') { prev = '/'; continue }

      let body = ''
      let j = i + 1
      let closed = false
      let inClass = false

      for (; j < source.length && source[j] !== '\n'; j++) {
        if (source[j] === '\\') { body += source[j] + source[j + 1]; j++; continue }
        if (source[j] === '[') inClass = true
        else if (source[j] === ']') inClass = false
        else if (source[j] === '/' && !inClass) { closed = true; break }
        body += source[j]
      }

      if (closed) {
        found.push({ line, body })
        i = j
        prev = ')'
        continue
      }
    }

    if (!/\s/.test(ch)) prev = ch
  }

  return found
}

for (const file of walk(PACKAGES).filter((one) => one.endsWith('.uc'))) {
  for (const one of regexLiterals(readFileSync(file, 'utf8'))) {
    // musl's RE_DUP_MAX is 255. A larger bound passes glibc-based host
    // probes but prevents the router from loading any importing module.
    const outsideClasses = one.body.replace(/\\.|\[(?:\[:[a-z]+:\]|\\.|[^\]])*\]/g, '')
    for (const bounds of outsideClasses.matchAll(/\{(\d+)(?:,(\d*))?\}/g)) {
      if (Number(bounds[1]) > 255 || Number(bounds[2]) > 255)
        failures.push(`${rel(file)}:${one.line}: regex repetition ${bounds[0]} exceeds musl RE_DUP_MAX=255; enforce longer limits outside the regex`)
    }
    const hit = one.body.match(REGEX_ESCAPES)
    if (!hit) continue

    const why = /[xX]/.test(hit[1])
      ? `regcomp refuses it, and refuses it when the module is loaded rather than when it is compiled - use a POSIX class such as [[:cntrl:]]`
      : `a GNU extension: glibc takes it and musl, which is what the router runs, reads it as a literal "${hit[1]}" - use a POSIX class such as [0-9] or [[:space:]]`

    failures.push(`${rel(file)}:${one.line}: /${one.body}/ uses \\${hit[1]} - ${why}`)
  }
}

/**
 * Nothing is used above the line that declares it.
 *
 * ucode does not hoist. It resolves a name when it *compiles* the function that
 * mentions it, so a function whose body calls something declared further down
 * the same file compiles cleanly and then dies the first time that line runs:
 *
 *   Reference error: access to undeclared variable poolPut
 *
 * Which is why `packages.yml` cannot catch it - it compiles every file and this
 * compiles. Three of these were live at once, one of them in the commit-confirm
 * Undo path, where the cost of finding out is a router that did not come back.
 *
 * Verified against the pinned ucode rather than assumed: a module with
 * `function a() { return b(); }` above `function b() {}` raises on the first
 * call to a(), and the same is true of `const`. Declaring first always works,
 * so the rule is simply "callee above caller" and it is checked lexically.
 *
 * Strings and comments are blanked first, and an occurrence that is an object
 * key (`waiting:`) or a property (`st.waiting`) is not a read of the variable.
 */
function blankNonCode(source) {
  const out = source.split('')
  const n = source.length
  let i = 0
  let prev = ''

  const wipe = (from, to) => {
    for (let k = from; k < to && k < n; k++) if (out[k] !== '\n') out[k] = ' '
  }

  while (i < n) {
    const c = source[i]
    const d = source[i + 1]

    if (c === '/' && d === '/') {
      let j = i
      while (j < n && source[j] !== '\n') j++
      wipe(i, j)
      i = j
      continue
    }
    if (c === '/' && d === '*') {
      let j = i + 2
      while (j < n && !(source[j] === '*' && source[j + 1] === '/')) j++
      wipe(i, Math.min(j + 2, n))
      i = j + 2
      continue
    }
    if (c === "'" || c === '"' || c === '`') {
      let j = i + 1
      while (j < n) {
        if (source[j] === '\\') {
          j += 2
          continue
        }
        if (source[j] === c) break
        j++
      }
      wipe(i, Math.min(j + 1, n))
      i = j + 1
      prev = 'x'
      continue
    }
    // A `/` only starts a regex where a value could start.
    if (c === '/' && !/[)\]}\w$]/.test(prev)) {
      let j = i + 1
      let closed = false
      while (j < n && source[j] !== '\n') {
        if (source[j] === '\\') {
          j += 2
          continue
        }
        if (source[j] === '/') {
          closed = true
          break
        }
        j++
      }
      if (closed) {
        wipe(i, j + 1)
        i = j + 1
        prev = 'x'
        continue
      }
    }

    if (!/\s/.test(c)) prev = c
    i++
  }

  return out.join('')
}

for (const file of walk(PACKAGES).filter((one) => one.endsWith('.uc'))) {
  const lines = blankNonCode(readFileSync(file, 'utf8')).split('\n')

  /** name -> the line it becomes usable on; 0 for an import. */
  const declaredAt = new Map()
  const functions = []

  lines.forEach((line, index) => {
    const declaration = line.match(/^(?:export\s+)?(?:function|const|let)\s+([A-Za-z_$][\w$]*)/)
    if (declaration) {
      if (!declaredAt.has(declaration[1])) declaredAt.set(declaration[1], index + 1)
      if (/^(?:export\s+)?function\s/.test(line)) {
        functions.push({ name: declaration[1], line: index + 1 })
      }
      return
    }
    const star = line.match(/^import\s+\*\s+as\s+([A-Za-z_$][\w$]*)/)
    if (star) declaredAt.set(star[1], 0)
    const named = line.match(/^import\s+\{(.+?)\}\s+from/)
    if (named) {
      for (const piece of named[1].split(',')) {
        const name = piece.trim().split(/\s+as\s+/).pop().trim()
        if (name) declaredAt.set(name, 0)
      }
    }
  })

  for (const fn of functions) {
    let depth = 0
    let opened = false
    let end = fn.line - 1
    for (; end < lines.length; end++) {
      if (lines[end].includes('{')) opened = true
      depth += (lines[end].match(/\{/g) ?? []).length - (lines[end].match(/\}/g) ?? []).length
      if (opened && depth === 0) break
    }

    const body = lines.slice(fn.line - 1, end + 1).join('\n')

    // Parameters and locals shadow a later top-level name, so they are not it.
    const bound = new Set()
    const signature = body.match(/^[^(]*\(([^)]*)\)/)
    if (signature) {
      for (const piece of signature[1].split(',')) {
        const name = piece.trim().split(/[=\s]/)[0]
        if (name) bound.add(name)
      }
    }
    for (const match of body.matchAll(/\b(?:let|const|for)\s*\(?\s*(?:let\s+)?([A-Za-z_$][\w$]*)/g)) {
      bound.add(match[1])
    }

    for (const [name, at] of declaredAt) {
      if (at <= fn.line || bound.has(name) || name === fn.name) continue

      const uses = new RegExp(`(^|[^.\\w$])${name}\\b(\\s*:)?`, 'g')
      let match
      while ((match = uses.exec(body)) !== null) {
        if (match[2]) continue // `name:` is an object key
        const offset = match.index + match[1].length
        const at1 = fn.line + body.slice(0, offset).split('\n').length - 1
        failures.push(
          `${rel(file)}:${at1}: ${fn.name}() uses "${name}", which is not declared until line ${at} - ucode does not hoist, so this raises the first time the line runs`
        )
        break
      }
    }
  }
}

/**
 * Nothing is used above the line that declares it - continued past module
 * scope, into every closure nested inside a function body.
 *
 * The rule above only ever looks at column 0, which is deliberate for module
 * scope - nothing at module scope is ever indented in this tree - but it
 * means two functions sharing one ENCLOSING function are invisible to it:
 * `declaredAt` above never sees `\tlet tick = null;`, and `functions` above
 * never sees `\ttick = function() { ... };`. ucode does not care that the
 * unhoisted name and its user are one level deeper; the failure is the same
 * one, at the same cost.
 *
 * `packages/bm-agent/.../runtime/rejoin.uc` shipped exactly this into 2.5.0:
 * inside `start()`, `tick()`'s body called `onRemove`, and `onRemove` was, at
 * the time, defined below `tick`'s own text - a clean compile, and "access to
 * undeclared variable onRemove" on every single tick thereafter, swallowed by
 * `bm.api.loop.rearming`'s own try/catch, so the timer re-armed itself
 * forever and never subscribed to anything. The fix - read that file's own
 * "DECLARED BARE, BEFORE ANY OF THE FOUR IS DEFINED" comment - declares
 * `tick`, `arm`, `onRemove` and `onLost` with one bare `let` above all four
 * bodies, so the order they are ASSIGNED in stops mattering; only that the
 * bare `let` line comes first. That shape has to stay green here.
 *
 * The rule is the same rule, applied once per enclosing function instead of
 * once for the whole module: within the block that encloses it, a
 * `function x` / `const x` / `let x` at line N makes `x` usable from line N
 * down - in that block, and in every block nested inside it - never before.
 * A name from an ENCLOSING function is already usable throughout everything
 * nested inside it, because by the time any closure that function hands out
 * is first CALLED, that function's own body - every line of it - has already
 * finished running; that is `rejoin.uc`'s own fixed shape, one function up.
 *
 * Every function is found the same way regardless of depth or indentation -
 * `function name(` or `name = function(`, `const`/`let` optional in front of
 * the second form - and given an ENCLOSING function by brace-balanced
 * containment: the tightest other function whose body spans its own start
 * line. A name is only ever checked against the siblings declared directly
 * in ITS OWN enclosing function; a name that came from further up was already
 * proven safe when THAT function's own pass ran, and a module-scope name is
 * the rule above's job, not this one's.
 *
 * A function's own body is not one thing, and two different checks run over
 * it for that reason. Everything the check above compares is a DEFERRED
 * closure - `fn.name = function() {...}` runs once, when fn is DEFINED, and
 * is not CALLED until later, so every name its body reads is resolved once,
 * against whatever fn's own enclosing scope had declared by fn's own start
 * line, regardless of where inside fn the read actually sits. fn's OWN
 * statements are the opposite: written directly in its body, not inside one
 * of fn's own nested functions, they are not deferred at all - they run in
 * the order they are written the moment fn ITSELF is called. A name fn
 * declares for its own use has to be checked against them the way the
 * module-scope rule above checks top-level code: line by line, not
 * function-by-function - `arm(); let arm = function() {};` fails on the very
 * first line, even though both live inside the one function `start()`, which
 * is the same "callee above caller" mistake as the cycle above, one scope
 * further out than either that check or the module rule reaches. Every
 * nested function's own span is blanked out of the enclosing function's text
 * before this second pass runs, so a name read inside one of fn's OWN nested
 * functions is judged once, by the check above, and is never read again here.
 *
 * WHAT IT CANNOT SEE:
 *   - a name declared for the first time inside an anonymous callback -
 *     `caller(..., function(answer) { let seen = ...; })` - which is never a
 *     function this rule can put a name to. Its body is still read by both
 *     checks above: it is part of whichever NAMED function's text contains
 *     it, so a sibling it reads that is declared later in that same function
 *     is still caught there, and so is a read of one of that function's own
 *     later declarations. But a name the callback itself introduces is
 *     folded into the nearest NAMED enclosing function's own declarations,
 *     one scope wider than ucode actually allows it - so a sibling, or that
 *     enclosing function's own later code, that should not be able to see
 *     it, and is not, is not flagged for that either.
 *   - a name declared inside an `if`/`for`/`while`/`switch` body rather than
 *     directly in a function's own body is not invisible - containment folds
 *     it into the nearest enclosing FUNCTION exactly like the callback case
 *     above, so it IS offered to that function's siblings and checked
 *     against its own later code, from that line on. What this rule cannot
 *     do is take availability back at the block's own closing brace: it
 *     models the forward-declare hazard it exists for, not real block scope,
 *     so it cannot catch a read of such a name from OUTSIDE the block it was
 *     actually written in, if ucode itself would refuse that read.
 *   - a function built across more than one statement, or handed a second
 *     closure later in the same scope - only a line matching `name =
 *     function(` (bare, or with a leading `const`/`let`) or `function
 *     name(` is read as that function's one true declaration.
 *   - shadowing means something different in each of the two checks, and
 *     only the first is `bound` below: a nested function's WHOLE body may
 *     still declare its own `let`/`const`/`for` of the same spelling as an
 *     outer sibling and be judged safe for it, unchanged from before. A
 *     function's OWN statements cannot use that same exclusion - a bare
 *     `let`/`const` match there would exclude every one of that function's
 *     own children from ever being checked, since that plain declaration IS
 *     the thing under test - so only a PARAMETER or a `for`-loop variable
 *     can shadow one of a function's own declarations for its own-body pass.
 *   - a name whose own declaring line also reads it - a self-referential
 *     `let x = x + 1;` - reads as already available rather than not yet: the
 *     comparison is a strict "before", so a declaration is never counted as
 *     a use that comes before itself.
 *   - blanking a nested function's span erases its WHOLE lines, so a
 *     statement of the enclosing function's own that happened to share a
 *     line with a child's opening or closing brace would be erased with it
 *     and never checked. True only if two statements ever share one line,
 *     which nothing in this tree does today.
 */
function findBodyEnd(lines, startIndex) {
  let depth = 0
  let opened = false
  let end = startIndex
  for (; end < lines.length; end++) {
    if (lines[end].includes('{')) opened = true
    depth += (lines[end].match(/\{/g) ?? []).length - (lines[end].match(/\}/g) ?? []).length
    if (opened && depth === 0) break
  }
  return end
}

const NAMED_FUNCTION = /^\s*(?:export\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/
const ASSIGNED_FUNCTION = /^\s*(?:export\s+)?(?:(?:const|let)\s+)?([A-Za-z_$][\w$]*)\s*=\s*function\s*\(/
const NESTED_DECLARATION = /^\s*(?:export\s+)?(?:function|const|let)\s+([A-Za-z_$][\w$]*)/

for (const file of walk(PACKAGES).filter((one) => one.endsWith('.uc'))) {
  const lines = blankNonCode(readFileSync(file, 'utf8')).split('\n')

  /** Every function in the file, however deep, in source order. */
  const allFunctions = []
  lines.forEach((line, index) => {
    const match = line.match(NAMED_FUNCTION) || line.match(ASSIGNED_FUNCTION)
    if (!match) return
    const endIndex = findBodyEnd(lines, index)
    allFunctions.push({ name: match[1], start: index + 1, end: endIndex + 1, startIndex: index, endIndex })
  })

  /** The tightest function OTHER than `self` whose body spans `line`. */
  const enclosing = (line, self) => {
    let best = null
    for (const fn of allFunctions) {
      if (fn === self) continue
      if (fn.start < line && line <= fn.end && (!best || fn.start > best.start)) best = fn
    }
    return best
  }

  for (const fn of allFunctions) fn.parent = enclosing(fn.start, fn)

  /** Every nested function's own siblings: name -> the line it is declared on. */
  const siblingsOf = new Map()
  lines.forEach((line, index) => {
    const declaration = line.match(NESTED_DECLARATION)
    if (!declaration) return
    const scope = enclosing(index + 1, null)
    if (!scope) return // module scope - the rule above already covers this
    if (!siblingsOf.has(scope)) siblingsOf.set(scope, new Map())
    if (!siblingsOf.get(scope).has(declaration[1])) siblingsOf.get(scope).set(declaration[1], index + 1)
  })

  for (const fn of allFunctions) {
    const body = lines.slice(fn.startIndex, fn.endIndex + 1).join('\n')

    // Parameters and locals shadow a same-spelled sibling, so they are not it.
    const bound = new Set()
    const signature = body.match(/^[^(]*\(([^)]*)\)/)
    if (signature) {
      for (const piece of signature[1].split(',')) {
        const name = piece.trim().split(/[=\s]/)[0]
        if (name) bound.add(name)
      }
    }
    for (const match of body.matchAll(/\b(?:let|const|for)\s*\(?\s*(?:let\s+)?([A-Za-z_$][\w$]*)/g)) {
      bound.add(match[1])
    }

    // fn is itself a deferred closure: everything in its body, at any depth,
    // answers to the ONE line fn was declared on - so a sibling from fn's own
    // enclosing function is checked once, against that one line.
    const siblings = fn.parent && siblingsOf.get(fn.parent)
    if (siblings) {
      for (const [name, at] of siblings) {
        if (at <= fn.start || bound.has(name) || name === fn.name) continue

        const uses = new RegExp(`(^|[^.\\w$])${name}\\b(\\s*:)?`, 'g')
        let match
        while ((match = uses.exec(body)) !== null) {
          if (match[2]) continue // `name:` is an object key
          const offset = match.index + match[1].length
          const at1 = fn.start + body.slice(0, offset).split('\n').length - 1
          failures.push(
            `${rel(file)}:${at1}: ${fn.name}() uses "${name}", which is not declared until line ${at} - ucode does not hoist, so this raises the first time the line runs`
          )
          break
        }
      }
    }

    // fn's OWN statements are not deferred - they run in the order they are
    // written the moment fn is called, so a name fn declares for ITSELF is
    // only checked against the exact line that reads it, not against fn's
    // start: `arm(); let arm = function() {};` fails on the first line even
    // though the whole thing is one function - the same "callee above
    // caller" mistake as the cycle above, one scope further out than either
    // that check or the module rule above reach: `start()`'s own body, not a
    // closure it hands out. Every nested function's own span is blanked
    // first, so its uses of a nested function it declares are already
    // covered above and must not be read twice here.
    const ownDecls = siblingsOf.get(fn)
    if (ownDecls) {
      const ownLines = lines.slice(fn.startIndex, fn.endIndex + 1)
      for (const child of allFunctions) {
        if (child.parent !== fn) continue
        for (let i = child.startIndex; i <= child.endIndex; i++) ownLines[i - fn.startIndex] = ''
      }
      const ownBody = ownLines.join('\n')

      // Only a parameter or a for-loop variable can shadow one of fn's own
      // declarations here - a bare `let`/`const` match cannot, because that
      // is what `ownDecls` already is, and excluding it would exclude every
      // single case this check exists to catch.
      const ownBound = new Set()
      const ownSignature = ownBody.match(/^[^(]*\(([^)]*)\)/)
      if (ownSignature) {
        for (const piece of ownSignature[1].split(',')) {
          const name = piece.trim().split(/[=\s]/)[0]
          if (name) ownBound.add(name)
        }
      }
      for (const match of ownBody.matchAll(/\bfor\s*\(\s*(?:let\s+)?([A-Za-z_$][\w$]*)/g)) {
        ownBound.add(match[1])
      }

      for (const [name, at] of ownDecls) {
        if (ownBound.has(name) || name === fn.name) continue

        const uses = new RegExp(`(^|[^.\\w$])${name}\\b(\\s*:)?`, 'g')
        let match
        while ((match = uses.exec(ownBody)) !== null) {
          if (match[2]) continue // `name:` is an object key
          const offset = match.index + match[1].length
          const at1 = fn.start + ownBody.slice(0, offset).split('\n').length - 1
          // Matches run left to right, so the first one found is the
          // earliest in the file - if IT is not early enough to be a
          // violation, none after it can be either.
          if (at1 < at) {
            failures.push(
              `${rel(file)}:${at1}: ${fn.name}() uses "${name}", which is not declared until line ${at} - ucode does not hoist, so this raises the first time the line runs`
            )
          }
          break
        }
      }
    }
  }
}

/**
 * Every name called as a function is one this file can actually reach.
 *
 * ucode resolves names at run time, so `flag('force')` in a file that has no
 * `flag` compiles clean and raises `Reference error: access to undeclared
 * variable flag` the first time that line runs - which for a CLI subcommand or
 * a catch handler is long after release. Two of those shipped in one release:
 * `flag(...)` in `bmpppoe set`, which broke the whole subcommand, and
 * `debug(...)` in a catch block of a file importing only `err` and `notice`,
 * which turned a degraded read into an aborted ubus handler. Both compiled.
 *
 * The allowed set is deliberately generous - every name bound anywhere in the
 * file, plus ucode's own globals - because a gate with false positives is a
 * gate somebody switches off, and the two real cases are names that appear
 * nowhere in their file at all.
 */
const UCODE_GLOBALS = new Set([
  // `keys(global)` on the pinned ucode.
  'ARGV', 'Infinity', 'NaN', 'REQUIRE_SEARCH_PATH', 'arrtoip', 'assert', 'b64dec', 'b64enc',
  'call', 'chr', 'clock', 'die', 'exists', 'exit', 'filter', 'gc', 'getenv', 'global',
  'gmtime', 'hex', 'hexdec', 'hexenc', 'include', 'index', 'int', 'iptoarr', 'join', 'json',
  'keys', 'lc', 'length', 'loadfile', 'loadstring', 'localtime', 'ltrim', 'map', 'match',
  'max', 'min', 'modules', 'ord', 'pop', 'print', 'printf', 'proto', 'push', 'regexp',
  'render', 'replace', 'require', 'reverse', 'rindex', 'rtrim', 'shift', 'signal', 'sleep',
  'slice', 'sort', 'sourcepath', 'splice', 'split', 'sprintf', 'substr', 'system', 'time',
  'timegm', 'timelocal', 'trace', 'trim', 'type', 'uc', 'uchr', 'uniq', 'unshift', 'values',
  'warn', 'wildcard',
  // Keywords a call-shaped pattern also matches.
  'if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'delete', 'in', 'typeof'
])

for (const file of walk(PACKAGES).filter((one) => one.endsWith('.uc'))) {
  const code = blankNonCode(readFileSync(file, 'utf8'))
  const known = new Set(UCODE_GLOBALS)

  const bind = (pattern, group) => {
    for (const found of code.matchAll(pattern)) known.add(found[group])
  }

  bind(/(?:^|[^.\w$])(?:function|let|const)\s+([A-Za-z_$][\w$]*)/g, 1)
  bind(/import\s+\*\s+as\s+([A-Za-z_$][\w$]*)/g, 1)
  bind(/([A-Za-z_$][\w$]*)\s*=\s*function/g, 1)
  bind(/([A-Za-z_$][\w$]*)\s*:\s*function/g, 1)
  bind(/\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>/g, 1)

  // `s` rather than `m`: an import list of twenty names is written over twenty
  // lines in this tree, and a pattern that stopped at the newline saw none of them.
  for (const found of code.matchAll(/import\s+\{([^}]*)\}\s+from/gs)) {
    for (const piece of found[1].split(',')) {
      const name = piece.trim().split(/\s+as\s+/).pop().trim()
      if (name) known.add(name)
    }
  }
  // Every parameter list, including the arrow functions with more than one.
  for (const found of code.matchAll(/\(([^()]*)\)\s*(?:=>|\{)/g)) {
    for (const piece of found[1].split(',')) {
      const name = piece.trim().split(/[=\s]/)[0]
      if (name) known.add(name)
    }
  }

  code.split('\n').forEach((line, index) => {
    // A lookbehind, not a leading class. A class CONSUMES the character before
    // the name, so the scan resumed on the call's own `(` and could not match a
    // name starting right there - which is `if (helper(...))`, the tree's most
    // common call shape. It hid 947 of 12645 call sites, `rangeCidrs` and
    // `readState` among them: dropping either import passed this gate clean.
    for (const found of line.matchAll(/(?<![.\w$'"`])([A-Za-z_$][\w$]*)\s*\(/g)) {
      const name = found[1]
      if (known.has(name)) continue
      failures.push(
        `${rel(file)}:${index + 1}: calls "${name}(", which this file neither declares nor imports - ucode resolves names at run time, so this raises only when the line runs`
      )
    }
  })
}

/**
 * Every `import` resolves, names something the other file exports, and - for
 * ucode's own modules - is paid for in the Makefile.
 *
 * ucode resolves imports while compiling, so the first two are what `packages.
 * yml` catches when it precompiles the tree. This repeats them because the
 * third one it cannot catch at all: CI compiles against the empty stubs in
 * `packages/ci/stubs/`, so `import { ... } from 'rtnl'` succeeds there whether
 * or not `+ucode-mod-rtnl` is in DEPENDS. On a router it is the difference
 * between a service and a line in syslog.
 *
 * The module name maps to a path the same way ucode does it: dots become
 * slashes against `/usr/share/ucode/`, so `bm.snapshot` is
 * `.../ucode/bm/snapshot.uc`.
 */
const UCODE_MODULES = new Set([
  // package/utils/ucode/Makefile on openwrt-25.12: one ucode-mod-* per entry.
  'debug', 'digest', 'fs', 'io', 'log', 'math', 'nl80211', 'resolv',
  'rtnl', 'socket', 'struct', 'ubus', 'uci', 'uloop', 'zlib'
])

/** What one .uc file exports, by name. `export default` is not used here. */
function exportsOf(text) {
  const out = new Set()
  for (const m of text.matchAll(/^\s*export\s+(?:const|let|function)\s+([A-Za-z_$][\w$]*)/gm)) {
    out.add(m[1])
  }
  return out
}

const ucodeDirs = names
  .map((name) => join(PACKAGES, name, 'files', 'usr', 'share', 'ucode'))
  .filter((dir) => existsSync(dir))

for (const name of names) {
  const dir = join(PACKAGES, name)
  const makefile = readFileSync(join(dir, 'Makefile'), 'utf8')
  // Only the DEPENDS assignment counts, not the whole file. Read over the
  // Makefile's full text this once matched a module named in a COMMENT, so
  // bm-agent's own paragraph explaining the rule satisfied the rule: the
  // +ucode-mod-digest entry could be deleted from DEPENDS and this gate still
  // printed ok. Found while re-proving T26's own 'proven by removing this
  // line' claim, which did not reproduce. A gate a comment can satisfy is a
  // gate that answers about the prose instead of about the build.
  //
  // Continuation lines belong to the assignment, so they are folded in; a
  // Makefile with no DEPENDS at all yields the empty set, which fails every
  // C-module import loudly rather than passing them all silently.
  const assignments = [...makefile.matchAll(/^[ \t]*DEPENDS[ \t]*[:+?]?=((?:[^\n\\]*\\\r?\n)*[^\n]*)/gm)]
    .map((match) => match[1])
    .join(' ')
  const depends = new Set(
    [...assignments.matchAll(/\+ucode-mod-([a-z0-9]+)/g)].map((match) => match[1])
  )

  for (const file of walk(dir).filter((one) => one.endsWith('.uc'))) {
    const text = readFileSync(file, 'utf8')
    for (const match of text.matchAll(/^\s*import\s+(.+?)\s+from\s+['"]([^'"]+)['"]/gm)) {
      const [, what, from] = match

      if (UCODE_MODULES.has(from)) {
        if (!depends.has(from)) {
          failures.push(
            `${rel(file)}: imports '${from}' but ${name}'s Makefile does not DEPEND on +ucode-mod-${from} - CI compiles against a stub and would not notice`
          )
        }
        continue
      }

      // Anything else has to be a file in this repo, found the way ucode finds
      // it: dots to slashes, under some package's /usr/share/ucode.
      const suffix = join(...from.split('.')) + '.uc'
      const target = ucodeDirs.map((base) => join(base, suffix)).find((one) => existsSync(one))
      if (!target) {
        failures.push(`${rel(file)}: imports '${from}', which is no module in packages/ and no ucode module`)
        continue
      }

      // `* as ns` takes everything; a brace list has to name real exports.
      if (/^\*\s+as\s/.test(what)) continue
      const available = exportsOf(readFileSync(target, 'utf8'))
      const braces = what.match(/^\{(.*)\}$/s)
      if (!braces) continue
      for (const piece of braces[1].split(',')) {
        const wanted = piece.trim().split(/\s+as\s+/)[0].trim()
        if (wanted && !available.has(wanted)) {
          failures.push(`${rel(file)}: imports { ${wanted} } from '${from}', which does not export it`)
        }
      }
    }
  }
}

/**
 * The LuCI app's files agree with each other.
 *
 * Since 2.7.0 luci-app-bm is one menu entry and one view that links to the
 * router UI at /bm/ (design §6b) - but a LuCI view is still loaded by a
 * browser, from a router, by somebody who may be there because nothing else
 * reached it, so the failures worth catching are the ones invisible until
 * then. A menu entry pointing at a view that does not exist is a blank page. A
 * `require` naming a class that is not there is a blank page. A menu entry
 * that depends on an ACL group no package ships is an entry nobody ever sees.
 * And an ACL missing a method a view calls is a page that draws and then
 * refuses one button, with "Permission denied" in a console nobody has open.
 *
 * Whether the ACL grants only methods a daemon actually publishes is
 * scripts/check-contract.mjs's tie now (T04, check 2b): it reads the
 * committed ACL directly and checks every grant's (object, method) against
 * packages/contract/*.json's `access` field, in both directions - and,
 * transitively through that file's check 2 (the same `export const methods
 * = {` tables this file used to read through a `PUBLISHED` map, tied to the
 * contract both ways), that reaches the daemon too. Strictly stronger than
 * the one-directional, daemon-source-only check that map's one caller used
 * to make here, not merely its replacement.
 */
const LUCI_APPS = names.filter((name) => name.startsWith('luci-'))

/** Every ACL group any package ships, and what each grants - a LuCI entry
 * may depend on a group another package ships (luci-app-bm's on bm-ui's). */
const ACL_GROUPS = new Map()
for (const name of names) {
  for (const prefix of ['files', 'root']) {
    const aclDir = join(PACKAGES, name, prefix, 'usr', 'share', 'rpcd', 'acl.d')
    if (!existsSync(aclDir)) continue
    for (const entry of readdirSync(aclDir).filter((one) => one.endsWith('.json'))) {
      let doc
      try {
        doc = JSON.parse(readFileSync(join(aclDir, entry), 'utf8'))
      } catch {
        failures.push(`${rel(join(aclDir, entry))}: is not valid JSON, so rpcd would skip every group in it`)
        continue
      }
      for (const [group, grants] of Object.entries(doc)) ACL_GROUPS.set(group, grants)
    }
  }
}

/** What luci-base ships, as `require` names. Only what these views use. */
const LUCI_BASE_CLASSES = new Set([
  'baseclass', 'dom', 'form', 'fs', 'network', 'poll', 'request',
  'rpc', 'ui', 'uci', 'validation', 'view'
])

for (const name of LUCI_APPS) {
  const dir = join(PACKAGES, name)
  const resources = join(dir, 'htdocs', 'luci-static', 'resources')

  // 1. Every file parses. A view is wrapped in a function by luci.js before it
  //    is evaluated, which is what makes its top-level `return` legal - so it
  //    is wrapped the same way here rather than parsed as a module.
  const scripts = existsSync(resources) ? walk(resources).filter((one) => one.endsWith('.js')) : []
  for (const file of scripts) {
    try {
      new Function('window', 'document', 'L', 'E', '_', readFileSync(file, 'utf8'))
    } catch (error) {
      failures.push(`${rel(file)}: does not parse - ${error.message}`)
    }
  }

  // 2. Every `require` resolves: a luci-base class, or a file in this package.
  const provided = new Set(
    scripts.map((file) =>
      relative(resources, file).split(sep).join('.').replace(/\.js$/, '')
    )
  )
  for (const file of scripts) {
    for (const match of readFileSync(file, 'utf8').matchAll(/^'require ([\w.]+)(?: as \w+)?';$/gm)) {
      const wanted = match[1]
      if (!LUCI_BASE_CLASSES.has(wanted) && !provided.has(wanted)) {
        failures.push(
          `${rel(file)}: requires '${wanted}', which is neither a luci-base class nor a file in ${name}`
        )
      }
    }
  }

  // 3. Every menu entry points at a view that exists, and every ACL group an
  //    entry depends on is shipped by some package - its own, or (since T75)
  //    bm-ui's, which is the group the pages luci-app-bm opens need.
  const menu = join(dir, 'root', 'usr', 'share', 'luci', 'menu.d', `${name}.json`)

  if (!existsSync(menu)) {
    failures.push(`${rel(dir)}: has no menu.d/${name}.json, so nothing would appear in LuCI`)
    continue
  }

  const entries = JSON.parse(readFileSync(menu, 'utf8'))
  const dependedOn = new Set()
  for (const [path, node] of Object.entries(entries)) {
    for (const group of node.depends?.acl ?? []) {
      dependedOn.add(group)
      if (!ACL_GROUPS.has(group)) {
        failures.push(`${rel(menu)}: "${path}" depends on the ACL group "${group}", which no package ships - LuCI would never show the entry`)
      }
    }
    if (node.action?.type !== 'view') continue
    const view = join(resources, 'view', ...node.action.path.split('/')) + '.js'
    if (!existsSync(view)) {
      failures.push(`${rel(menu)}: "${path}" points at view/${node.action.path}, which is not in the tree`)
    }
  }

  // 4. Every method a view calls is granted by a group its menu depends on
  //    (below, by the `declare(` scan). Whether an ACL grants only methods a
  //    daemon publishes is scripts/check-contract.mjs's tie (check 2b) - see
  //    the comment above.
  const granted = new Map()
  for (const group of dependedOn) {
    const grants = ACL_GROUPS.get(group) ?? {}
    for (const side of ['read', 'write']) {
      for (const [object, methods] of Object.entries(grants[side]?.ubus ?? {})) {
        if (!granted.has(object)) granted.set(object, new Set())
        for (const method of methods) granted.get(object).add(method)
      }
    }
  }

  // Two `declare(` styles read here, not one: the named constants the 2.5.0
  // client used (`declare(AGENT, 'stats')`), and a quoted object name written
  // straight into the call (`declare('bm.agent', 'info')`), which is how the
  // generated LuCI client spelled it at T74. The views that used either
  // retired at T75; the scan stays so a LuCI view that ever calls a method
  // again is held to the ACL it depends on.
  const DECLARE_CONST = { AGENT: 'bm.agent', WANBIND: 'bm.wanbind', PPPOE: 'bm.pppoe' }
  for (const file of scripts) {
    const source = readFileSync(file, 'utf8')
    for (const match of source.matchAll(/declare\(\s*(?:(AGENT|WANBIND|PPPOE)|'([\w.]+)')\s*,\s*'([\w]+)'/g)) {
      const object = match[1] ? DECLARE_CONST[match[1]] : match[2]
      const methodName = match[3]
      if (!granted.get(object)?.has(methodName)) {
        failures.push(
          `${rel(file)}: calls ${object} ${methodName}, which no ACL group ${name}'s menu depends on grants`
        )
      }
    }
  }
}

// Both checks below are appended here, after every other check in the file,
// so that no `scripts/check-packages.mjs:N` line citation elsewhere in the
// tree (`bm/version.uc:11`, `packages/docs/*`, several `.uc` comments) is
// shifted by adding them. `createHash` is imported
// here rather than at the top of the file for the same reason: an ES module
// import is hoisted regardless of where it sits in the file, so this is not
// a late import at runtime, only in the source text.
import { createHash } from 'node:crypto'

/**
 * A feature descriptor's apiVersion has to match its own contract, not merely
 * be present.
 *
 * Nothing ties the two today: `scripts/check-contract.mjs` ties each
 * contract's `apiVersion` to its own daemon's `export const API_VERSION`
 * constant and never reads a descriptor, and the descriptor loop above checks
 * only a descriptor's name, version and provides - never its apiVersion. That
 * gap is exactly how bm-wanbind's descriptor stayed at apiVersion 3 and
 * bm-pppoe-pool's at 5 while their contracts moved on to 4 and 6: nothing
 * anywhere would have refused either drift.
 *
 * luci-app-bm's descriptor (`ubus: ""`) publishes no ubus object, so it has
 * no `packages/contract/*.json` file to compare against and is skipped below
 * - there is nothing for its apiVersion to agree or disagree with.
 */
for (const name of names) {
  const features = ['files', 'root']
    .map((prefix) => join(PACKAGES, name, prefix, 'usr', 'share', 'bm', 'features'))
    .find((dir) => existsSync(dir))
  if (!features) continue
  for (const entry of readdirSync(features).filter((one) => one.endsWith('.json'))) {
    const file = join(features, entry)
    let descriptor
    try {
      descriptor = JSON.parse(readFileSync(file, 'utf8'))
    } catch {
      continue // the descriptor loop above already refuses invalid JSON
    }
    if (!descriptor.ubus) continue
    const contractFile = join(PACKAGES, 'contract', `${descriptor.ubus}.json`)
    if (!existsSync(contractFile)) {
      failures.push(
        `${rel(file)}: ubus is "${descriptor.ubus}", but ${rel(contractFile)} does not exist to check its apiVersion against`
      )
      continue
    }
    const contract = JSON.parse(readFileSync(contractFile, 'utf8'))
    if (contract.apiVersion !== descriptor.apiVersion) {
      failures.push(
        `${rel(file)}: apiVersion is ${JSON.stringify(descriptor.apiVersion)}, but ${rel(contractFile)} says apiVersion ${JSON.stringify(contract.apiVersion)}`
      )
    }
  }
}

/**
 * Every shipped conffile is byte-identical to 2.5.0 [N3].
 *
 * 2.6.0 must not edit a single byte of what ships under /etc/config: an
 * operator's own edits to a conffile survive an `apk` upgrade only when the
 * package's own copy has not moved out from under them, and R22 says a new
 * option ships as a code default, never by touching the shipped file itself.
 * There is no `pkg-v2.5.0` tag to diff against - 2.5.0 was never committed -
 * so `packages/contract/baseline/2.5.0-conffiles.json` is what "2.5.0" means
 * here. It was written only after proving, byte for byte against the T43
 * archive, that today's three conffiles already are 2.5.0's own bytes.
 */
const CONFFILES_BASELINE = join(PACKAGES, 'contract', 'baseline', '2.5.0-conffiles.json')
if (!existsSync(CONFFILES_BASELINE)) {
  failures.push(`${rel(CONFFILES_BASELINE)} is missing - nothing to compare shipped conffiles against`)
} else {
  const baseline = JSON.parse(readFileSync(CONFFILES_BASELINE, 'utf8'))
  const declaredNow = new Set()

  for (const name of names) {
    const dir = join(PACKAGES, name)
    const makefilePath = join(dir, 'Makefile')
    const makefile = readFileSync(makefilePath, 'utf8')
    const conffilesMatch = makefile.match(/^define\s+Package\/[^/\n]+\/conffiles\r?\n([\s\S]*?)^endef\b/m)
    if (!conffilesMatch) continue

    for (const confPath of conffilesMatch[1].split('\n').map((line) => line.trim()).filter(Boolean)) {
      declaredNow.add(confPath)
      const source = ['files', 'root']
        .map((prefix) => join(dir, prefix, ...confPath.split('/').filter(Boolean)))
        .find((candidate) => existsSync(candidate))
      if (!source) {
        failures.push(
          `${rel(makefilePath)}: conffiles declares "${confPath}", which matches no file under files/ or root/`
        )
        continue
      }
      const entry = baseline[confPath]
      if (!entry) {
        failures.push(
          `${confPath}: declared in ${rel(makefilePath)}'s conffiles, but ${rel(CONFFILES_BASELINE)} has no entry for it`
        )
        continue
      }
      const bytes = readFileSync(source)
      const sha256 = createHash('sha256').update(bytes).digest('hex')
      if (bytes.length !== entry.bytes || sha256 !== entry.sha256) {
        failures.push(
          `${rel(source)}: does not match the 2.5.0 baseline (${rel(CONFFILES_BASELINE)}) - a shipped conffile must stay byte-identical to 2.5.0 [N3] (now ${bytes.length} bytes, sha256 ${sha256}; baseline ${entry.bytes} bytes, sha256 ${entry.sha256})`
        )
      }
    }
  }

  for (const confPath of Object.keys(baseline)) {
    if (!declaredNow.has(confPath)) {
      failures.push(
        `${rel(CONFFILES_BASELINE)}: records "${confPath}", but no Makefile's conffiles block declares it any more`
      )
    }
  }
}

/**
 * The one LuCI view hosts bm-ui and reads only the current session and RPC
 * endpoint from LuCI. Router operations belong to the generated React client.
 * Extra views, I/O dependencies and daemon RPC calls in this host are refused.
 */
const THIN = join(PACKAGES, 'luci-app-bm')
if (existsSync(THIN)) {
  const thinMenu = join(THIN, 'root', 'usr', 'share', 'luci', 'menu.d', 'luci-app-bm.json')
  const thinEntries = existsSync(thinMenu) ? Object.entries(JSON.parse(readFileSync(thinMenu, 'utf8'))) : []
  if (thinEntries.length !== 1) {
    failures.push(`${rel(thinMenu)}: has ${thinEntries.length} menu entries - since 2.7.0 luci-app-bm is the one entry that opens view/bm/open, and the pages are bm-ui's (design §6b)`)
  } else if (thinEntries[0][1]?.action?.path !== 'bm/open') {
    failures.push(`${rel(thinMenu)}: its one entry opens view/${thinEntries[0][1]?.action?.path} - since 2.7.0 it opens view/bm/open, and the pages are bm-ui's (design §6b)`)
  }
  const thinResources = join(THIN, 'htdocs', 'luci-static', 'resources')
  const thinOpen = join(thinResources, 'view', 'bm', 'open.js')
  for (const file of existsSync(thinResources) ? walk(thinResources).filter((one) => one.endsWith('.js')) : []) {
    if (file !== thinOpen) {
      failures.push(`${rel(file)}: luci-app-bm ships one view since 2.7.0, view/bm/open.js - a second script is the retired LuCI face coming back (design §6b)`)
      continue
    }
    const source = readFileSync(file, 'utf8')
    const reaching = [...source.matchAll(/^'require ([\w.]+)(?: as \w+)?';$/gm)].map((match) => match[1]).filter((one) => !['view', 'rpc'].includes(one))
    if (reaching.length > 0) {
      failures.push(`${rel(file)}: requires ${reaching.map((one) => `'${one}'`).join(', ')} - the LuCI host only embeds bm-ui and lends its session; router operations belong to bm-ui`)
    }
    const calls = [...source.matchAll(/\brpc\.(\w+)\s*\(/g)].map(match => match[1])
    if (calls.some(method => !['getSessionID', 'getBaseURL'].includes(method))) failures.push(`${rel(file)}: the LuCI host may read the session and RPC path but cannot call daemon methods`)
  }
}

if (failures.length) {
  for (const line of failures) console.error(`FAIL  ${line}`)
  console.error(`\n${failures.length} problem(s) in packages/.`)
  process.exit(1)
}
console.log(
  `ok    ${names.length} router package(s) at ${RELEASE}, api ${version.apiVersion}: versions agree, every installed file present`
)
