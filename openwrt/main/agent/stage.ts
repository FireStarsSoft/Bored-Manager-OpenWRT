/**
 * Getting `.apk` files onto the router, and proving they are the right ones
 * before anything is installed.
 *
 * Everything here writes only into one directory made by `mktemp -d`, never a
 * path this module composed. A guessable name under /tmp can be pre-created as
 * a symlink by anything else on the router and turned into a write somewhere
 * else entirely (CWE-377); the fast sweep and the slow probe already use
 * `mktemp` for the same reason, and this writes far more interesting files than
 * either of them.
 *
 * The checksum comparison is the other half. A hash computed from the file that
 * was just fetched proves only that it arrived intact - so every hash here comes
 * from somewhere the download could not influence: the module's own pinned
 * table, or the manifest inside a bundle the user chose from their own machine.
 *
 * The router fetches nothing for either of those two. A bundle and a pinned
 * package (`download.ts`) both arrive on stdin of the connection this module
 * already has, as base64.
 */
import type { ModuleExecResult } from '@shared/modules'
import { shQuote, splitSections } from '@shared/shell'
import type { AgentDomainDeps, StagedPackage } from './types'
import { needsPackageTarget, packageMetadata, readPackageTarget, selectPackages } from './package-target'
import { BUNDLE_VALIDATE_UCODE } from './bundle-archive'
import bundlePolicy from './bundle-policy.json'

const STAGE_TIMEOUT_MS = 120_000

/**
 * A plain archive name and nothing else.
 *
 * These reach a command line, so a name with a slash in it would put a file
 * outside the staging directory and a name with a space would become two
 * arguments. Everything is quoted anyway; this is the check that means the
 * quoting is a second line of defence rather than the only one.
 */
export const SAFE_ARCHIVE = /^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$/

/** An absolute path to something that looks like a package, as typed by a user. */
export const SAFE_PATH = /^\/[^\0\n\r]{1,255}\.apk$/

/**
 * A staging directory this module made, by its name.
 *
 * One pattern, three readers, and that is the point of naming it: it guards an
 * `rm -rf` on a router, it is what `makeDir` accepts back from `mktemp`, and
 * from 3.6.0 it is what `bmctl stash` will take - the router refuses any other
 * shape by name (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/stash.uc:76`),
 * so three copies of it here would be three chances to disagree with the one
 * that matters.
 */
export const STAGE_DIR = /^\/tmp\/bm-stage\.[A-Za-z0-9]{6,}$/

/**
 * Turning the uploaded base64 back into an archive, on a router that may not
 * have a base64 command.
 *
 * `base64` looks like it must be there and is not: OpenWRT builds BusyBox with
 * `BUSYBOX_DEFAULT_BASE64` off, along with uuencode and uudecode, so a stock
 * 25.12 image has no base64 tool at all. Finding that out on the one install
 * path whose whole purpose is a router with no internet would be a poor way to
 * learn it.
 *
 * `ucode` is the fallback and is a better bet than it sounds. `b64dec` is one
 * of its built-ins - no module, no dependency - and firewall4 is written in
 * ucode and depends on it, so every default image has the interpreter. It is
 * also a hard dependency of `bm-agent` itself: a router without it cannot
 * complete this install whatever happens here, which is why the third branch
 * says so plainly instead of failing somewhere further along.
 *
 * Decoded from a file rather than a pipe so that the choice of decoder is not
 * also a choice about who reads stdin.
 *
 * Both names go into a quoted script inside a quoted command, so they are
 * literals written in this file and never a name that came from a manifest.
 */
function decode(from: string, to: string, what: string): string {
  const script =
    'import { readfile, writefile } from "fs"; ' +
    `let text = readfile("${from}"); ` +
    'let raw = (type(text) == "string") ? b64dec(text) : null; ' +
    `exit((type(raw) == "string" && writefile("${to}", raw) == length(raw)) ? 0 : 1);`

  return (
    `if command -v base64 >/dev/null 2>&1; then base64 -d ${from} > ${to}; ` +
    `elif [ -x /usr/bin/ucode ]; then /usr/bin/ucode -R -e '${script}'; ` +
    `else echo "this router has neither base64 nor ucode, so the ${what} cannot be decoded on it" >&2; exit 97; fi`
  )
}

export interface StageResult {
  ok: boolean
  dir: string
  files: StagedPackage[]
  error: string | null
  /** Lines worth showing in a check report, in order. */
  notes: string[]
}

function fail(error: string, dir = ''): StageResult {
  return { ok: false, dir, files: [], error, notes: [] }
}

function clean(text: string): string {
  return (text || '').replace(/\s+/g, ' ').trim().slice(0, 300)
}

async function run(
  deps: AgentDomainDeps,
  command: string,
  stdin?: string
): Promise<ModuleExecResult> {
  return deps.ctx.exec(command, stdin === undefined
    ? { timeoutMs: STAGE_TIMEOUT_MS }
    : { timeoutMs: STAGE_TIMEOUT_MS, stdin })
}

/**
 * Remove a directory this module made earlier.
 *
 * Guarded on the name rather than trusted: the only thing that should ever be
 * passed here is a path `mktemp` produced under /tmp, and anything else is a
 * bug that must not become an `rm -rf` on a router.
 */
export async function unstage(deps: AgentDomainDeps, dir: string): Promise<void> {
  if (!STAGE_DIR.test(dir)) return
  try {
    await deps.ctx.exec(`rm -rf ${shQuote(dir)}`, { timeoutMs: 15_000 })
  } catch {
    // Tidying. A router that would not delete a temporary directory has bigger
    // problems, and none of them are made worse by leaving it there.
  }
}

async function makeDir(deps: AgentDomainDeps): Promise<string | null> {
  const result = await run(deps, `umask 077; mktemp -d /tmp/bm-stage.XXXXXX 2>/dev/null`)
  const dir = (result.stdout || '').trim().split(/\r?\n/)[0] ?? ''
  return STAGE_DIR.test(dir) ? dir : null
}

/**
 * Hash every file in the directory, in one round trip, and match them against
 * what they were supposed to be.
 */
async function verify(
  deps: AgentDomainDeps,
  dir: string,
  expected: readonly StagedPackage[]
): Promise<{ ok: boolean; error: string | null }> {
  const names = expected.map((entry) => shQuote(`${dir}/${entry.file}`)).join(' ')
  const result = await run(deps, `cd ${shQuote(dir)} && sha256sum ${names} 2>&1`)

  if (result.code !== 0) {
    return { ok: false, error: `could not checksum the staged files: ${clean(result.stdout || result.stderr)}` }
  }

  const seen = new Map<string, string>()
  for (const line of (result.stdout || '').split(/\r?\n/)) {
    const match = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/)
    if (match) seen.set(match[2].replace(/^.*\//, ''), match[1])
  }

  for (const entry of expected) {
    const found = seen.get(entry.file)
    if (!found) return { ok: false, error: `${entry.file} is not in the staged files` }
    if (found !== entry.sha256) {
      return {
        ok: false,
        // Named as tampering rather than corruption, because that is the case
        // worth being alarmed about and the harmless one costs nothing to redo.
        error: `${entry.file} does not match the checksum it was published with - it was altered or truncated on the way here`
      }
    }
  }

  return { ok: true, error: null }
}

/** The one wording for a file the router would not take, and what to do then. */
export function notTaken(file: string, reason: string): Error {
  return new Error(
    `The router did not take ${file}: ${reason}. Check the connection and the free space in /tmp on the router, then try again.`
  )
}

/**
 * Put one downloaded package into the staging directory a job made.
 *
 * It gets its published name last, by a rename, and only when every byte is
 * there: until then it is `package.part`, which neither `apk add` nor
 * `bmctl stash` would take for an archive. The caller still hashes it.
 */
export async function sendPackage(
  deps: AgentDomainDeps,
  dir: string,
  file: string,
  bytes: Uint8Array
): Promise<void> {
  if (!STAGE_DIR.test(dir) || !SAFE_ARCHIVE.test(file)) {
    throw new Error(`${file} has no staging directory to go to; nothing was sent`)
  }
  // 76 columns, as `pack-bundle.mjs` wraps a bundle: one shape of input for
  // whichever decoder the router has.
  const text = Buffer.from(bytes).toString('base64').replace(/(.{76})/g, '$1\n').trimEnd()
  const result = await run(
    deps,
    `cd ${shQuote(dir)} && umask 077 && cat > package.b64` +
      ` && { ${decode('package.b64', 'package.part', 'package')} } && rm -f package.b64` +
      ` && { [ "$(wc -c < package.part)" -eq ${bytes.length} ] || { echo "only part of the file arrived" >&2; exit 98; }; }` +
      ` && mv package.part ${shQuote(file)}`,
    `${text}\n`
  )
  if (result.code === 0) return
  // 124 is how the app reports its own time limit, with or without words.
  throw notTaken(
    file,
    result.code === 124 ? 'it took too long' : clean(result.stderr || result.stdout) || 'it gave no reason'
  )
}

/**
 * Push a `.apkbundle` up the existing SSH connection, unpack it, and check
 * every file against the manifest that travelled inside it.
 *
 * The manifest is inside rather than beside on purpose: the router checks the
 * archives against the list they were shipped with, so a truncated upload is
 * caught here rather than by `apk` half way through an install.
 */
export async function stageBundle(
  deps: AgentDomainDeps,
  bundle: string
): Promise<StageResult> {
  // Check before trimming or uploading: pasted text and the file picker have
  // the same byte budget, including whitespace. Base64 is ASCII below.
  if (bundle.length > bundlePolicy.maxEncodedKiB * 1024) {
    return fail(`The bundle exceeds the ${bundlePolicy.maxEncodedKiB} KiB upload limit.`)
  }
  const text = bundle.trim()
  if (!text) return fail('No bundle was supplied.')
  if (!/^[A-Za-z0-9+/=\r\n\t ]+$/.test(bundle)) {
    return fail(
      'That does not look like a .apkbundle: the file should be base64 text. Pick the .apkbundle from a packages release, not a .apk.'
    )
  }

  const dir = await makeDir(deps)
  if (!dir) return fail('Could not make a temporary directory on the router.')

  // Written by stdin rather than as an argument: a bundle of packages is
  // base64 is far past any argument limit, and it keeps the payload out of
  // /proc/<pid>/cmdline, which is world-readable.
  const unpack = await run(
    deps,
    `cd ${shQuote(dir)} && umask 077 && cat > bundle.b64 && { ${decode('bundle.b64', 'bundle.tar', 'bundle')} } && rm -f bundle.b64` +
      ` && /usr/bin/ucode -R -e ${shQuote(BUNDLE_VALIDATE_UCODE)}` +
      ' && tar -xf bundle.tar && rm -f bundle.tar && cat bm-packages.json',
    `${text}\n`
  )

  if (unpack.code !== 0) {
    await unstage(deps, dir)
    return fail(`The bundle would not unpack on the router: ${clean(unpack.stderr || unpack.stdout)}`)
  }

  let manifest: { release?: unknown; packages?: unknown; manifestSchema?: unknown }
  try {
    manifest = JSON.parse((unpack.stdout || '').trim()) as typeof manifest
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new Error('not an object')
  } catch {
    await unstage(deps, dir)
    return fail('The bundle unpacked but carries no readable bm-packages.json.')
  }

  const listed = Array.isArray(manifest.packages) ? manifest.packages : []
  const schema = manifest.manifestSchema ?? 1
  if (schema !== 1 && schema !== 2) {
    await unstage(deps, dir)
    return fail('The bundle manifest schema is not supported.')
  }
  const files: StagedPackage[] = []
  const seenFiles = new Set<string>()
  const seenPackages = new Set<string>()

  for (const raw of listed) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      await unstage(deps, dir)
      return fail('The bundle contains an unreadable package entry.')
    }
    const entry = raw as Record<string, unknown>
    const file = typeof entry.file === 'string' ? entry.file : ''
    const sha256 = typeof entry.sha256 === 'string' ? entry.sha256 : ''

    if (!SAFE_ARCHIVE.test(file) || !/^[0-9a-f]{64}$/.test(sha256)) {
      await unstage(deps, dir)
      return fail('The bundle names a package this module will not touch - it is not a plain .apk with a sha256.')
    }

    let metadata: Pick<StagedPackage, 'arch' | 'default'>
    try {
      metadata = packageMetadata(entry, schema)
      const key = `${String(entry.name)}|${metadata.arch ?? ''}`
      if (seenFiles.has(file) || (schema === 2 && seenPackages.has(key))) throw new Error('The bundle repeats a package architecture or filename.')
      seenFiles.add(file)
      seenPackages.add(key)
    } catch (error) {
      await unstage(deps, dir)
      return fail(error instanceof Error ? error.message : 'Invalid package metadata.')
    }
    files.push({
      name: typeof entry.name === 'string' ? entry.name : file,
      file,
      sha256,
      size: typeof entry.size === 'number' ? entry.size : 0,
      ...metadata
    })
  }

  if (!files.length) {
    await unstage(deps, dir)
    return fail('The bundle lists no packages.')
  }

  const checked = await verify(deps, dir, files)
  if (!checked.ok) {
    await unstage(deps, dir)
    return fail(checked.error ?? 'The bundle did not verify.')
  }

  const selected = needsPackageTarget(files) ? selectPackages(files, await readPackageTarget(deps)) : files
  if (!selected.length) {
    await unstage(deps, dir)
    return fail('No package in the bundle matches the router architecture.')
  }
  // stash reads every APK in this directory. Remove unselected variants before
  // either install or stash, so rollback can only keep the actual install set.
  const kept = new Set(selected.map(entry => entry.file))
  const omitted = files.filter(entry => !kept.has(entry.file))
  if (omitted.length) {
    const removed = await run(deps, `rm -f ${omitted.map(entry => shQuote(`${dir}/${entry.file}`)).join(' ')}`)
    if (removed.code !== 0) {
      await unstage(deps, dir)
      return fail('Unselected architecture variants could not be removed from staging.')
    }
  }

  return {
    ok: true,
    dir,
    files: ordered(selected),
    error: null,
    notes: [
      `Unpacked and checksummed on the router; nothing has been installed yet.`,
      typeof manifest.release === 'string' && manifest.release
        ? `The bundle says it is release ${manifest.release}.`
        : 'The bundle does not name a release.'
    ]
  }
}

/**
 * A file the user has already put on the router themselves.
 *
 * Nothing is verified against anything here, and the report says so: the trust
 * root for this source is that the file is already on the router, which is a
 * decision somebody made before this module was involved. What is checked is
 * that it exists, that it is a file, and that its name cannot do anything
 * interesting on a command line.
 */
export async function stagePath(deps: AgentDomainDeps, path: string): Promise<StageResult> {
  const wanted = path.trim()

  if (!SAFE_PATH.test(wanted)) {
    return fail('That has to be an absolute path to a .apk file on the router, e.g. /tmp/bm-agent-1.2.0-r1.apk.')
  }

  const result = await run(
    deps,
    `echo '===STAT==='; [ -f ${shQuote(wanted)} ] && wc -c < ${shQuote(wanted)}; echo '===SUM==='; sha256sum ${shQuote(wanted)} 2>/dev/null`
  )

  const sections = splitSections(result.stdout || '')
  const size = Number((sections.get('STAT') ?? '').trim())

  if (!Number.isFinite(size) || size <= 0) {
    return fail(`There is no readable file at ${wanted} on this router.`)
  }

  const sum = (sections.get('SUM') ?? '').trim().match(/^([0-9a-f]{64})/)
  const file = wanted.replace(/^.*\//, '')

  return {
    ok: true,
    // The file stays where the user put it; nothing is copied, so there is
    // nothing to clean up afterwards either.
    dir: '',
    files: [
      {
        name: file.replace(/-\d[\d.]*-r\d+\.apk$/, '') || file,
        file: wanted,
        sha256: sum ? sum[1] : '',
        size
      }
    ],
    error: null,
    notes: [
      `${wanted}, ${Math.max(1, Math.round(size / 1024))} KB.`,
      sum
        ? `sha256 ${sum[1]}. Nothing here checks that against a published value - the file is trusted because it is already on your router.`
        : 'The router could not checksum it, so it will be installed unverified.'
    ]
  }
}

/**
 * `bm-agent` first.
 *
 * Every other package declares itself to the agent by dropping a descriptor in
 * a directory the agent reads, and depends on the ucode modules the agent
 * ships. Installing in any other order works - apk resolves the whole set in
 * one command - but a failure part way through then leaves the harder half to
 * explain.
 */
export function ordered(files: readonly StagedPackage[]): StagedPackage[] {
  return [...files].sort((a, b) => {
    if (a.name === b.name) return 0
    if (a.name === 'bm-agent') return -1
    if (b.name === 'bm-agent') return 1
    return a.name < b.name ? -1 : 1
  })
}

/**
 * Keep a rollback point on the router for the release just installed.
 *
 * The router does this for itself on the update it drives (`update_apply`
 * stashes what it fetched), and until 2.6.0 there was no way to do it for an
 * install the app drove: the module makes its own directory, puts the files
 * into it and runs its own `apk add`, so the router's `previous` never moved and a
 * later rollback reinstalled whatever it last held - by then a release two
 * updates old. `bmctl stash DIR` is the verb that closes it, and this is the
 * one place that calls it.
 *
 * A WARNING, NEVER A FAILURE. The packages are installed by the time this runs
 * and nothing here can change that; what is at risk is only the answer to "what
 * would a rollback put back". Stopping an install that worked because the
 * record of it could not be kept is the worse trade.
 *
 * The directory is checked on this side as well as on the router's, which
 * refuses any other shape by name: a name that got here wrong is a bug worth
 * reporting as one rather than as a router refusal.
 */
export async function keepRollbackPoint(
  deps: AgentDomainDeps,
  dir: string
): Promise<void | { warning: string }> {
  if (!STAGE_DIR.test(dir)) {
    return { warning: `no rollback point was kept: ${dir || 'nothing'} is not a staging directory` }
  }
  const kept = await deps.ctx.exec(`bmctl stash ${shQuote(dir)} --json`, { timeoutMs: 60_000 })
  if (kept.code !== 0) {
    const said = `${kept.stderr || ''} ${kept.stdout || ''}`.replace(/\s+/g, ' ').trim().slice(0, 200)
    return {
      warning:
        'the packages are installed, but the router kept no rollback point for them: ' +
        `${said || `exit ${kept.code}`}. \`bmctl rollback\` would put back whatever it held before this.`
    }
  }
  // A first app install saves current but cannot reconstruct the older APKs.
  // Exit zero proves the copy succeeded, not that previous exists.
  let answer: { ok?: boolean; previous?: boolean } | null = null
  try { answer = JSON.parse(kept.stdout) } catch { /* An unread reply is not a verified rollback point. */ }
  if (answer?.ok === true && answer.previous === true) return
  if (answer?.ok === true && answer.previous === false) {
    return { warning: 'The installed archives were saved for future updates, but this router has no previous package set. To return to an earlier release, install its verified bundle.' }
  }
  return { warning: 'The packages are installed, but the router did not confirm a previous package set. Check /etc/bm/packages/previous before relying on rollback.' }
}
