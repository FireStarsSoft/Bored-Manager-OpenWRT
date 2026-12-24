#!/usr/bin/env node
/**
 * "Proven red" as a tool, not a claim (design doc §11, T08).
 *
 * Every task from here on is required to show that a new assertion actually
 * catches the bug it is written for - not "I read the code and it looks
 * right", a planted wrong line, watched red at the exact assertion named for
 * it, three times, with the tree back to its original bytes afterwards. Doing
 * that by hand (edit, run, read, revert, repeat x3, per case, forever) is
 * exactly the kind of step a person stops doing carefully around round six.
 * This script is what does it instead.
 *
 * A case is `{ label, file, find, replace, probe, expect, timeoutMs? }`:
 *   - `find` must occur in `file` exactly once. Not "at least once" - a find
 *     string that also matches somewhere the case did not intend to touch
 *     would mutate that too, silently, and the case would still "pass" for
 *     the wrong reason. Refused before a single byte is written.
 *   - the file is mutated (`find` -> `replace`), the named `probe` is run
 *     `runs` times (>= 3, `--runs` or the second argument to runTeeth), and
 *     the file is restored. A `finally` covers a throw and a probe that hangs
 *     and gets killed; a signal handler covers a Ctrl-C that the runtime
 *     actually delivers. Neither covers this process being killed from
 *     outside, which on Windows is what `kill -TERM`, `kill -INT` and
 *     `kill -9` all are - TerminateProcess, no handler, no `finally`, no exit
 *     hook. So the recovery does not live in memory: see "the journal" below.
 *     And a restore that *fails* - the file went read-only, something else
 *     holds it, the path is a directory now - ends the whole run there, exit
 *     3, with the record kept: the alternative is running every later case
 *     against a file that still holds a known-wrong line and then printing a
 *     score for them, which is this tool's own failure mode wearing its own
 *     output format.
 *   - a run "has teeth" only if every one of the `runs` reds at the assertion
 *     named by `expect` - not merely fails, *that one*. Green even once means
 *     the mutation did not do anything the probe notices (NO TEETH). Red
 *     somewhere else - a different assertion, a crash before the probe gets
 *     that far, a build failure - means the case is not testing what its
 *     label says it is (a test that fails for the wrong reason proves
 *     nothing), and is refused exactly the same way.
 *
 * `probe` picks how the case is run: a path ending `.uc` goes through
 * `sh scripts/check-ucode.sh --probe <probe>` (T07's fast single-probe mode,
 * `packages/ci/README.md#probes/`); anything else is treated as a vitest file
 * and run through the local vitest with the JSON reporter, so a failure can be
 * matched to one named test rather than "vitest exited 1". Through vitest's
 * own `vitest.mjs`, not the `.bin` shim: on Windows that shim is a `.cmd`,
 * and `spawn` has refused those without `shell: true` since the
 * CVE-2024-27980 fix - it threw `spawn EINVAL` before any listener existed, so
 * every vitest case on Windows died as a stack trace attributed to the case.
 *
 * Which is a distinction worth stating plainly, because it is what most of
 * the exit codes are about. "This case proves nothing" (it ran, and went
 * green, or reddened somewhere other than the assertion it names) is a verdict
 * about the case: exit 1. "The probe never started, or was killed at the
 * timeout, or answered in something unparseable" is not a verdict at all -
 * nothing was measured - and is exit 5. A case refused before the tree was
 * touched is exit 2, a tree that cannot be vouched for is exit 3, and another
 * run holding the journal is exit 4. A run that could not execute a single
 * probe used to exit 1 and print "0/1 case(s) proved teeth", which reads
 * exactly like a review of an assertion that nothing ever ran.
 *
 * ucode itself only builds and runs inside WSL on this project's Windows
 * boxes - `rig/verify.sh:63` notes the opposite is also true, there is no
 * Node in WSL - so a `.uc` case run from Windows shells one further layer
 * out to `wsl.exe`; run from Linux (a real WSL install with Node on its own
 * PATH, or CI), `sh scripts/check-ucode.sh` is already the real thing and
 * runs directly. Vitest cases never need any of this, which is the whole of
 * what the tool table's "Git Bash: vitest cases only" row is describing.
 *
 * The journal. Before a single byte of a probe is written, the file's original
 * bytes are written to a record under `node_modules/.cache/bm-teeth/` and
 * fsync'd under a name the reader ignores and then renamed into place - a
 * write-ahead log, so the bytes needed to undo the mutation are on disk before
 * the mutation is, and whole before they are visible at all. (Written straight
 * to its final name, a kill inside that write leaves a truncated record, and a
 * truncated record blocks the next run naming no file at all - a kill that had
 * planted nothing still costing a human an investigation.) Every run reads
 * that directory at startup and
 * puts back anything it finds, before it looks at a case. That, not the
 * `finally`, is what makes "the tree is restored on every exit path" true:
 * a killed run leaves the planted bug on disk, and the next run is what
 * removes it. A planted bug left behind is not a cosmetic mess - the case's
 * `find` no longer matches (the case is refused from then on), and any *other*
 * probe over the same file is now running against a known-wrong line and may
 * pass for the wrong reason, which is the exact failure this whole tool exists
 * to catch.
 *
 * A record carries the path, the original bytes, and the sha256 of both the
 * original and the mutation it was about to write. Recovery is decided by
 * comparing what is on disk now against those two hashes:
 *   - it hashes to the original -> nothing was left behind (a clean run, or an
 *     already-completed recovery); the record is dropped.
 *   - it hashes to the mutation -> this is our planted bug and nothing else
 *     has touched the file since; the original bytes go back and the record is
 *     dropped.
 *   - it hashes to neither -> the file changed for some *other* reason after
 *     we mutated it (someone edited it, a tool rewrote it). Writing the
 *     original over that would destroy work that is not ours - a worse bug
 *     than the one this journal exists to fix - so nothing is written, the
 *     record is kept, and the run refuses to start (exit 3) naming the file
 *     and the record that still holds the original bytes.
 * The record is dropped only after the restore is read back and verified, so a
 * failed write can never lose the last copy of the original bytes.
 *
 * A record that cannot be *read* - truncated, not JSON, not a record at all,
 * or whose stored undo bytes do not match their own sha256 - refuses the run
 * the same way (exit 3), and this is the point the first version of the
 * journal got wrong: it logged "ignored" and carried on. An unreadable record
 * is a record whose file cannot be checked, so "was a bug left planted in it?"
 * has no answer, and the answer that costs something is the one that must be
 * assumed. Carrying on there is the exact shape of the failure this tool
 * exists to catch: a run that reports "1/1 case(s) proved teeth" over a tree
 * that still has a planted bug in it.
 *
 * Two runs at once. One journal cannot serve two runners: the second one's
 * recovery sees the first one's live record, cannot tell it from a killed
 * run's, and either restores the file under the first (which then goes green
 * and reports NO TEETH) or - if it looks in the window between the record
 * being written and the mutation being applied - drops the record as stale,
 * after which the first run's plant has nothing backing it and a kill leaves
 * it on disk forever. So a run takes `run.lock` beside the journal for as long
 * as it holds it, and a second run refuses to start (exit 4) naming the pid
 * that has it. A lock whose pid is gone is a killed run's leftover and is
 * taken over, which is what keeps a hard kill costing one message and not a
 * manual cleanup. The lock is published by writing it complete elsewhere and
 * `link()`ing it into place, never by creating it and then writing it: a lock
 * that exists but names nobody reads as a dead run's leftover and gets stolen,
 * and create-then-write puts every live holder through exactly that state (a
 * poller caught it there 2680 times in 4000 acquires). One journal, two live
 * runners, and the lock had bought nothing.
 *
 * The same rule applies inside one process: `runTeeth` refuses to start while
 * another `runTeeth` is in flight here, because the one `pending` slot the
 * restore reads is module-global and the second call would overwrite the
 * first's undo. The file lock cannot see that - it is already held by us.
 *
 * What the journal cannot survive is its own deletion: a record removed while
 * the run that owns it is still alive leaves that run's plant with nothing
 * backing it, and a kill after that leaves the planted bug on disk with nobody
 * left who knows it is there. The run lock closes the one automated way that
 * used to happen; the remaining way is a person (or an `npm ci`) emptying
 * `node_modules/.cache/bm-teeth/` under a live run, and there is no defence
 * against deleting the only copy of the undo. Recover before reinstalling.
 *
 * `node_modules/.cache/` is the journal's home because it is the one place
 * that is already ignored by git (`.gitignore:1`) *and* outside every gate's
 * walk - check-layering, check-packages and check-contract walk `packages/`,
 * check-size walks `openwrt/main` - so the journal can never be committed and
 * can never make a gate complain. The cost is the paragraph above: `npm ci`
 * deletes `node_modules` wholesale, pending record and all.
 *
 * Cases are read as `[{...}, ...]` (or a single `{...}`) from every
 * `packages/ci/teeth/*.json` file, or from the file(s) named on the command
 * line. `runTeeth`/`loadCasesFromFile` are exported for a later task (T10's
 * critics, for one) to drive programmatically instead of shelling out.
 *
 * Usage:
 *   node scripts/teeth.mjs                      every packages/ci/teeth/*.json
 *   node scripts/teeth.mjs packages/ci/teeth/x.json [y.json ...]
 *   node scripts/teeth.mjs --runs 5 --timeout 240000 --kinds ucode --shard 2/5 [file ...]
 */
import { spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync
} from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TEETH_DIR = join(ROOT, 'packages', 'ci', 'teeth')
const JOURNAL_DIR = join(ROOT, 'node_modules', '.cache', 'bm-teeth')
// Beside the records, and deliberately not named *.json: journalRecords() only
// looks at .json, so the lock can never be read as a record.
const LOCK_FILE = join(JOURNAL_DIR, 'run.lock')
/**
 * Every run this journal has ever let hold its lock: `{ runId, pid, startedAt }`,
 * newest last, capped.
 *
 * Journal recovery is a write primitive - it puts `originalBase64` back over
 * the file a record names, at the start of every run, without asking - and
 * until this ledger existed nothing tied a record to a run that ever
 * happened. A hand-written record naming any file inside the checkout was
 * obeyed: proven, with a record whose `originalBase64` was
 * "PWNED BY A HAND-WRITTEN JOURNAL RECORD" and whose target then held exactly
 * that, under the reassuring line "the original bytes are back". The escape
 * check stops `../`; it does not stop anything inside.
 *
 * So a record now carries the `runId` of the run that wrote it, and recovery
 * refuses one whose `runId` this journal never issued. This is hardening, not
 * a boundary: whoever can write `node_modules/.cache/bm-teeth/` can write
 * this ledger too. What it does buy is that every automatic restore is
 * traceable to a run that really ran, and that a record left by something
 * else - a stale copy, another checkout's cache synced in, a hand-written one
 * - stops the run instead of being obeyed.
 */
const RUNS_LEDGER = join(JOURNAL_DIR, 'runs.json')
const RUNS_LEDGER_KEEP = 50
let currentRunId = null

function readRunsLedger() {
  try {
    const rows = JSON.parse(readFileSync(RUNS_LEDGER, 'utf8'))
    return Array.isArray(rows) ? rows : []
  } catch {
    return []
  }
}

function recordRunInLedger(entry) {
  mkdirSync(JOURNAL_DIR, { recursive: true })
  const rows = readRunsLedger().filter((r) => r && typeof r.runId === 'string')
  rows.push(entry)
  writeFileSync(RUNS_LEDGER, JSON.stringify(rows.slice(-RUNS_LEDGER_KEEP), null, 1) + '\n')
}
// vitest's own entry point, not `node_modules/.bin/vitest{,.cmd}`. The .bin
// entry on Windows is a `.cmd` shim, and since the CVE-2024-27980 fix (Node
// 18.20.2 / 20.12.2 / 21.7.3 and everything after) `spawn()` refuses a .bat or
// .cmd without `shell: true` - it throws `spawn EINVAL`, *synchronously*, so
// even the `child.on('error')` path never runs. Every vitest case on Windows
// died that way. The package's own `vitest.mjs` is what the shim would have
// executed anyway, so running it under this same node needs no shim, no shell,
// and no quoting of a path that may contain spaces.
const VITEST_ENTRY = join(ROOT, 'node_modules', 'vitest', 'vitest.mjs')
const VITEST_SHIM = join(ROOT, 'node_modules', '.bin', process.platform === 'win32' ? 'vitest.cmd' : 'vitest')

const DEFAULT_RUNS = 3
// A cold `check-ucode.sh` builds ucode from source before it can run even one
// probe (a couple of minutes on a slow machine); a warm one answers in
// seconds - a single probe skips the compiles and loads a full run needs (`packages/ci/README.md#probes/`). The timeout has to cover the
// former without taking all day to notice the latter case genuinely hanging.
const DEFAULT_TIMEOUT_MS = 180_000
// Below this a timeout is a typo, not an intention: a cold check-ucode.sh
// cannot answer in under a second, so every case would "time out" and every
// run would report a harness error. Refused at the argument rather than
// obeyed - see parseArgs.
const MIN_TIMEOUT_MS = 1000
// 'close' waits for the child's stdio pipes to close, which a grandchild
// holding the inherited stdout keeps open forever (measured: 'exit' at 59ms,
// 'close' never). After 'exit' the pipes get this long to drain and then the
// run stops waiting - see spawnAsync.
const STDIO_DRAIN_MS = 2000

/** Thrown for a case refused before anything was touched (find not unique, bad shape). */
class TeethRefused extends Error {}

/**
 * Thrown when a mutation could not be taken back out: the file on disk is not
 * the original bytes and this process could not make it so. Nothing may run
 * after one of these - every later case would be measured against a tree with
 * a known-wrong line in it - so it is never folded into a case's verdict.
 */
class TeethTreeUnsafe extends Error {}

/** Thrown when the journal names a file that has since changed for another reason. */
class TeethJournalConflict extends Error {
  constructor(message, conflicts) {
    super(message)
    this.conflicts = conflicts
  }
}

/** Thrown when another teeth.mjs run already holds the journal. */
class TeethRunInProgress extends Error {}

const norm = (p) => p.split('\\').join('/')

/**
 * Every path this tool writes - the file a case mutates, the file a journal
 * record puts back - is named as a string by something on disk, and both
 * `resolve(ROOT, "../x")` and `resolve(ROOT, "C:/x")` land outside the
 * repository. Recovery runs automatically at the start of every run and writes
 * without asking, so an unchecked record turns it into an arbitrary-file
 * writer; a case file's `file` is the same hole one layer up. Returns the
 * absolute path, or null if it is not inside ROOT.
 */
function insideRoot(relOrAbs) {
  const abs = resolve(ROOT, relOrAbs)
  return abs === ROOT || abs.startsWith(ROOT + sep) ? abs : null
}

// ---------------------------------------------------------------------------
// the journal: the original bytes on disk, before the file is touched
// ---------------------------------------------------------------------------

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex')

/**
 * Written and fsync'd, not just handed to writeFileSync: the whole point of
 * the record is that it survives this process disappearing, and a buffered
 * write that never reached the platter would be no better than the in-memory
 * `pending` slot it exists to back up.
 */
function writeThrough(path, data) {
  const fd = openSync(path, 'w')
  try {
    writeSync(fd, data)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

let journalSeq = 0

/**
 * Records the undo for a mutation that has NOT been applied yet, and returns
 * the record's path. Caller must write the file only after this returns.
 */
function journalPlant({ absPath, original, mutated, label }) {
  mkdirSync(JOURNAL_DIR, { recursive: true })
  const name = `${Date.now().toString(36)}-${process.pid}-${journalSeq++}.json`
  const record = join(JOURNAL_DIR, name)
  const body = {
    teethJournal: 1,
    label,
    // Repo-relative is what recovery resolves against, so a journal survives
    // the checkout being moved or reached under a different drive mapping;
    // absPath is kept only so a human reading the record sees where it was.
    file: norm(relative(ROOT, absPath)),
    absPath: norm(absPath),
    writtenAt: new Date().toISOString(),
    pid: process.pid,
    // Which run wrote this - see RUNS_LEDGER. A record with no runId, or one
    // this journal never issued, is refused rather than obeyed.
    runId: currentRunId,
    originalSha256: sha256(original),
    mutatedSha256: sha256(mutated),
    originalBytes: original.length,
    originalBase64: original.toString('base64')
  }
  // Built complete under a name journalRecords() does not look at, then
  // renamed into place. Written straight to `record`, a kill landing inside
  // writeThrough leaves a truncated record - and an unreadable record is a
  // blocker (exit 3) that names no file at all ("the record does not say"),
  // so a kill that had not yet planted anything still cost a human a manual
  // investigation. rename is atomic: the record is either absent or whole.
  const staging = `${record}.writing`
  writeThrough(staging, `${JSON.stringify(body, null, '\t')}\n`)
  renameSync(staging, record)
  return record
}

function journalRecords() {
  if (!existsSync(JOURNAL_DIR)) return []
  return readdirSync(JOURNAL_DIR)
    // `runs.json` is the ledger, not an undo record: it lives in this
    // directory because it is the same cache and has the same lifetime.
    .filter((name) => name.endsWith('.json') && name !== 'runs.json')
    .sort()
    .map((name) => join(JOURNAL_DIR, name))
}

/**
 * Half-built records and lock candidates a killed run left behind. Both
 * writers unlink their own staging file on the way out, and the run that calls
 * this holds the lock, so anything still here is nobody's. If some other
 * caller runs recovery without the lock and sweeps a live writer's staging
 * file anyway, that writer's rename/link fails ENOENT - which refuses the case
 * before the tree is touched, never after.
 */
function sweepStaging() {
  if (!existsSync(JOURNAL_DIR)) return
  for (const name of readdirSync(JOURNAL_DIR)) {
    if (!name.endsWith('.writing') && !name.endsWith('.staging')) continue
    try {
      unlinkSync(join(JOURNAL_DIR, name))
    } catch {
      // still held open by whoever is writing it; it is ignored either way
    }
  }
}

function dropRecord(path) {
  try {
    unlinkSync(path)
  } catch {
    // already gone: another run recovered it, or the cache was cleaned
  }
}

// ---------------------------------------------------------------------------
// the run lock: one runner over one journal at a time
// ---------------------------------------------------------------------------

/**
 * EPERM means the pid exists and belongs to somebody else - still alive, and
 * still a reason not to touch its journal. Only ESRCH ("no such process") is
 * proof the holder is gone.
 */
function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    return e?.code === 'EPERM'
  }
}

let heldLock = false

/**
 * Takes the lock, or throws TeethRunInProgress naming who has it. A lock whose
 * holder is gone was left by a killed run and is taken over - the same
 * reasoning as the journal itself: a hard kill must cost a message, not a
 * manual cleanup.
 */
/**
 * Creates LOCK_FILE with `body` already in it, atomically, or returns false if
 * somebody else has it.
 *
 * `openSync(LOCK_FILE, 'wx')` followed by a write does NOT do that: between
 * the two syscalls the lock exists and is empty, and an arriving run reads an
 * empty lock as "names nobody, so a killed run left it" and takes it away from
 * a live holder. That window is not theoretical - polling it across 4000
 * acquire/release cycles caught the lock present-and-empty 2680 times. So the
 * body is written to a staging file first and `link()`ed into place: link
 * either creates the name or fails EEXIST, and never publishes a half-written
 * one.
 */
function publishLock(body, attempt) {
  const staging = join(JOURNAL_DIR, `run.lock.${process.pid}.${attempt}.staging`)
  try {
    writeThrough(staging, body)
    try {
      linkSync(staging, LOCK_FILE)
      return true
    } catch (e) {
      if (e?.code === 'EEXIST') return false
      // A filesystem with no hard links (some network and FUSE mounts). Fall
      // back to the old create-then-write, which is correct except for the
      // window above - better a narrow window than no lock at all.
      const fd = openSync(LOCK_FILE, 'wx') // throws EEXIST to the caller's catch
      try {
        writeSync(fd, body)
        fsyncSync(fd)
      } finally {
        closeSync(fd)
      }
      return true
    }
  } finally {
    try {
      unlinkSync(staging)
    } catch {
      // never created, or already swept
    }
  }
}

function acquireRunLock() {
  if (heldLock) return
  mkdirSync(JOURNAL_DIR, { recursive: true })
  const runId = randomBytes(16).toString('hex')
  const startedAt = new Date().toISOString()
  const body = `${JSON.stringify({ teethLock: 1, pid: process.pid, startedAt, runId })}\n`
  for (let attempt = 0; attempt < 3; attempt++) {
    let took
    try {
      took = publishLock(body, attempt)
    } catch (e) {
      if (e?.code !== 'EEXIST') throw e
      took = false
    }
    if (took) {
      heldLock = true
      currentRunId = runId
      recordRunInLedger({ runId, pid: process.pid, startedAt })
      return
    }
    let holder = null
    try {
      holder = JSON.parse(readFileSync(LOCK_FILE, 'utf8'))
    } catch {
      // A lock that names nobody: since publishLock() the only way to make one
      // is the no-hard-links fallback being killed between its create and its
      // write, so it is a dead run's leftover and is taken over below like any
      // other. It is no longer the state every live holder passes through.
    }
    const holderPid = typeof holder?.pid === 'number' ? holder.pid : null
    if (holderPid !== null && holderPid !== process.pid && pidAlive(holderPid)) {
      throw new TeethRunInProgress(
        [
          `teeth.mjs: refusing to start - another teeth.mjs run holds the journal (pid ${holderPid}, started ${holder?.startedAt ?? 'at an unknown time'}).`,
          '  Two runs over one tree mutate and restore the same files under each other: the second one',
          "  would put the first one's planted bug back and the first would report NO TEETH for it.",
          `  Wait for it, or - if that pid is not a teeth.mjs run - delete ${norm(relative(ROOT, LOCK_FILE))}.`
        ].join('\n')
      )
    }
    // Dead holder (or our own leftover): drop it and try once more.
    try {
      unlinkSync(LOCK_FILE)
    } catch {
      // somebody else got there first; the retry will find out
    }
  }
  throw new TeethRunInProgress(
    `teeth.mjs: refusing to start - could not take ${norm(relative(ROOT, LOCK_FILE))} after three attempts; another run is contending for it.`
  )
}

/** Only ever removes a lock this process is holding. */
function releaseRunLock() {
  if (!heldLock) return
  heldLock = false
  try {
    const holder = JSON.parse(readFileSync(LOCK_FILE, 'utf8'))
    if (holder?.pid !== process.pid) return // somebody took it over; not ours to remove
  } catch {
    return
  }
  try {
    unlinkSync(LOCK_FILE)
  } catch {
    // already gone
  }
}

/**
 * Reads every journal record and puts back anything a previous run left
 * planted. Safe to call more than once and safe to call when the journal is
 * empty. Returns `{ restored, alreadyClean, conflicts, unreadable }`; a
 * non-empty `conflicts` OR `unreadable` means the tree cannot be vouched for
 * and the caller must not proceed - `blockingRecords()` is that pair, and the
 * only thing callers should test.
 */
function recoverJournal({ log = console.log } = {}) {
  const outcome = { restored: [], alreadyClean: [], conflicts: [], unreadable: [] }
  sweepStaging()
  const knownRunIds = new Set(readRunsLedger().map((r) => r?.runId).filter((id) => typeof id === 'string'))

  for (const record of journalRecords()) {
    let body
    try {
      body = JSON.parse(readFileSync(record, 'utf8'))
    } catch (e) {
      outcome.unreadable.push({ record, file: '(the record does not say)', why: `it is not readable JSON (${e.message})` })
      continue
    }
    if (body?.teethJournal !== 1 || typeof body.file !== 'string' || typeof body.originalBase64 !== 'string') {
      outcome.unreadable.push({
        record,
        file: typeof body?.file === 'string' ? norm(body.file) : '(the record does not say)',
        why: 'it is not a teeth journal record'
      })
      continue
    }

    if (typeof body.runId !== 'string' || !knownRunIds.has(body.runId)) {
      outcome.unreadable.push({
        record,
        file: norm(body.file),
        why: body.runId
          ? `it names run ${body.runId}, which this journal never issued - it was not written by any teeth.mjs run over this checkout`
          : 'it names no run at all, so nothing ties it to a teeth.mjs run over this checkout'
      })
      continue
    }

    const original = Buffer.from(body.originalBase64, 'base64')
    if (sha256(original) !== body.originalSha256) {
      // The one copy of the undo bytes is itself damaged. Never write it - and
      // never carry on either: whether the file still holds a planted bug is
      // now a question with no answer.
      outcome.unreadable.push({
        record,
        file: norm(body.file),
        why: 'the undo bytes it stores do not match their own sha256, so they can never be written back'
      })
      continue
    }

    // Recovery writes without asking, at the start of every run. A record that
    // names "../something" or an absolute path would make it write there:
    // proven, by a hand-written record that had it overwrite a file outside
    // the checkout entirely. Nothing this tool ever plants is outside ROOT, so
    // a record that says otherwise is not one of ours and is never obeyed.
    const absPath = insideRoot(body.file)
    if (absPath === null) {
      outcome.unreadable.push({
        record,
        file: norm(body.file),
        why: 'it names a path outside the repository, which is not something this tool ever plants'
      })
      continue
    }
    if (!existsSync(absPath)) {
      outcome.conflicts.push({ record, file: norm(body.file), why: 'the file no longer exists' })
      continue
    }

    // Everything from here is filesystem work on somebody else's file, and any
    // of it can fail for a reason that has nothing to do with us: the record
    // names a directory, the file is read-only, another process holds it open.
    // A throw here used to reach the uncaughtException handler and exit 1 - the
    // same code a case with no teeth exits with, wearing a stack trace instead
    // of a refusal. It is a blocker like any other: we could not check the
    // file, so we cannot vouch for it.
    let currentSha
    try {
      currentSha = sha256(readFileSync(absPath))
    } catch (e) {
      outcome.unreadable.push({ record, file: norm(body.file), why: `it could not be read to check (${e.message})` })
      continue
    }
    if (currentSha === body.originalSha256) {
      dropRecord(record)
      outcome.alreadyClean.push({ record, file: norm(body.file) })
      continue
    }
    if (currentSha !== body.mutatedSha256) {
      outcome.conflicts.push({
        record,
        file: norm(body.file),
        why: `on disk it is neither the original (${body.originalSha256.slice(0, 12)}) nor the mutation we planted (${body.mutatedSha256.slice(0, 12)}) but ${currentSha.slice(0, 12)}`
      })
      continue
    }

    let readBack
    try {
      writeFileSync(absPath, original)
      readBack = sha256(readFileSync(absPath))
    } catch (e) {
      // Keep the record: it is still the only copy of the original bytes.
      outcome.conflicts.push({ record, file: norm(body.file), why: `the planted bug is still in it and the restore failed (${e.message})` })
      continue
    }
    if (readBack !== body.originalSha256) {
      outcome.conflicts.push({ record, file: norm(body.file), why: 'the restore did not read back as the original bytes' })
      continue
    }
    dropRecord(record)
    outcome.restored.push({ record, file: norm(body.file), label: body.label, writtenAt: body.writtenAt, runId: body.runId })
  }

  for (const r of outcome.restored) {
    log(`teeth.mjs: recovered ${r.file} - a run killed at ${r.writtenAt} left "${r.label}" planted in it; the original bytes are back. (from ${norm(relative(ROOT, r.record))}, run ${r.runId})`)
  }
  for (const r of outcome.alreadyClean) {
    log(`teeth.mjs: journal record for ${r.file} was stale (the file is already its original bytes); dropped it.`)
  }
  return outcome
}

/**
 * The records that must stop a run: a file that changed for some other reason,
 * and a record too damaged to say whether its file changed at all. Both mean
 * the same thing - nobody can vouch for the tree - so both are refused, and no
 * caller has to remember which bucket is which.
 */
function blockingRecords(outcome) {
  return [...outcome.conflicts, ...outcome.unreadable]
}

function describeConflicts(blockers) {
  return [
    `teeth.mjs: refusing to start - ${blockers.length} journal record(s) leave the tree unvouched for.`,
    ...blockers.map((c) => `  ${c.file}: ${c.why}`),
    '  Nothing was written: overwriting whatever is there now could destroy work that is not ours,',
    '  and running a case over a tree that may still hold a planted bug proves nothing.',
    '  Check each file named above against git, put it back to what you want it to be, and then',
    '  delete the record. A readable record still holds the original bytes (base64, with its sha256):',
    ...blockers.map((c) => `  ${norm(relative(ROOT, c.record))}`)
  ].join('\n')
}

// ---------------------------------------------------------------------------
// tree mutation, and putting it back
// ---------------------------------------------------------------------------

// At most one case is ever mutated at a time (cases run one after another,
// each restored before the next is applied), so one slot is enough - and
// simple enough that the SIGINT/uncaughtException handlers below can restore
// from it without needing to know which case, or how many runs in, they were
// interrupted during.
let pending = null // { absPath, original: Buffer, record } while a mutation is live
let activeChild = null // the currently running probe/vitest child, if any
let runInProcess = false // a runTeeth() call is in flight in this process

function countOccurrences(haystack, needle) {
  if (needle.length === 0) return 0
  return haystack.split(needle).length - 1
}

function applyCase(kase) {
  const absPath = insideRoot(kase.file)
  if (absPath === null) {
    throw new TeethRefused(
      `${kase.label}: "file" is ${norm(kase.file)}, which resolves outside the repository - refused before touching anything`
    )
  }
  const original = readFileSync(absPath) // a Buffer: restoring these exact bytes is the whole safety net
  const text = original.toString('utf8')
  const count = countOccurrences(text, kase.find)
  if (count !== 1) {
    throw new TeethRefused(
      `${kase.label}: "find" matches ${count} time(s) in ${norm(kase.file)}, not 1 - refused before touching the tree`
    )
  }
  // split/join, not String#replace(find, replace): "replace" is meant
  // literally, and String#replace treats "$&"/"$1"/... specially in its
  // second argument even when the first is a plain string, not a RegExp.
  const mutated = text.split(kase.find).join(kase.replace)

  // Write-ahead: the undo has to be on disk (and fsync'd) before the mutation
  // is, or a kill landing between the two leaves a planted bug nothing knows
  // how to remove. This ordering is the entire fix - see "the journal" above.
  const record = journalPlant({ absPath, original, mutated: Buffer.from(mutated, 'utf8'), label: kase.label })

  pending = { absPath, original, record }
  writeFileSync(absPath, mutated, 'utf8')
}

/**
 * Puts the one live mutation back, or throws TeethTreeUnsafe.
 *
 * Every failure branch here keeps the journal record: while the file on disk
 * is not the original bytes, that record is the only copy of the bytes that
 * put it right, and the next run is what uses them. And every failure branch
 * throws, because the alternative - what this used to do, let the write's
 * EISDIR/EPERM escape as a plain Error - was folded into the *case's* verdict
 * by runTeeth's catch and the run carried on to the next case. That is a run
 * measuring later cases against a file with a known-wrong line in it and then
 * printing "1/2 case(s) proved teeth", which is the exact failure this tool
 * exists to catch.
 */
function restorePending() {
  if (!pending) return
  const { absPath, original, record } = pending
  pending = null
  const where = norm(relative(ROOT, absPath))
  const recordRel = norm(relative(ROOT, record))
  const unsafe = (why) =>
    new TeethTreeUnsafe(
      [
        `teeth.mjs: stopping - the planted change in ${where} could not be taken back out (${why}).`,
        '  Nothing else was run: every case after this one would be measured against a file that still',
        '  holds a known-wrong line, and would prove nothing whether it passed or failed.',
        `  The original bytes are still in ${recordRel} (base64, with their sha256). Put the file back`,
        '  to what it should be - the next run will check it against that record and say so either way.'
      ].join('\n')
    )

  try {
    writeFileSync(absPath, original)
  } catch (e) {
    throw unsafe(e.message)
  }
  let readBack
  try {
    readBack = sha256(readFileSync(absPath))
  } catch (e) {
    throw unsafe(`it could not be read back to check (${e.message})`)
  }
  if (readBack !== sha256(original)) throw unsafe('it did not read back as the original bytes')
  // Only now: while the file might still be wrong, the record is the only
  // copy of the bytes that put it right.
  dropRecord(record)
}

/** Restore on a way out that cannot afford to throw again (a signal, a crash). */
function restorePendingQuietly() {
  try {
    restorePending()
  } catch (e) {
    console.error(e instanceof TeethTreeUnsafe ? e.message : `teeth.mjs: restore failed - ${e?.stack || e}`)
    return false
  }
  return true
}

function handleFatalSignal(signal) {
  if (activeChild) {
    try {
      activeChild.kill('SIGKILL')
    } catch {
      // already gone
    }
  }
  const restored = restorePendingQuietly()
  releaseRunLock()
  console.error(`teeth.mjs: ${signal} - stopped${restored ? '; the tree is back to its original bytes' : ''}.`)
  // 130 says "interrupted" either way; the tree being unsafe is exit 3's
  // meaning and it is printed above, because a signal's exit code is not the
  // place a caller learns that.
  process.exitCode = 130
  process.exit(130)
}
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => handleFatalSignal(sig))

process.on('uncaughtException', (err) => {
  const restored = restorePendingQuietly()
  releaseRunLock()
  console.error(`teeth.mjs: uncaught error - ${err?.stack || err}`)
  // An uncaught error over a tree that could not be put back is exit 3's
  // meaning, not exit 1's: "a case had no teeth" would be a lie about a run
  // that never finished measuring anything.
  const code = restored ? 1 : 3
  process.exitCode = code
  process.exit(code)
})

// ---------------------------------------------------------------------------
// running one probe once
// ---------------------------------------------------------------------------

/**
 * Spawned rather than spawned-sync on purpose: a synchronous spawn blocks the
 * one JS thread, and with it the event loop that would otherwise deliver a
 * Ctrl-C to the SIGINT handler above - so a hang during a *blocking* spawn
 * could only be ended by the outer terminal killing this whole process tree,
 * with the mutated file left exactly where the kill caught it. An async
 * spawn keeps the event loop free to run that handler the moment the signal
 * arrives, kill the child, and restore before exiting.
 */
function spawnAsync(cmd, args, { cwd, timeoutMs } = {}) {
  return new Promise((done) => {
    let out = ''
    let err = ''
    let timedOut = false
    let child

    // `spawn` can throw here rather than emit 'error': a .cmd/.bat without
    // `shell: true` throws EINVAL synchronously, and the 'error' listener
    // below is never reached. Unwrapped, that came out of runCase as a stack
    // trace attributed to the case, which is not what happened - nothing ran.
    try {
      child = spawn(cmd, args, { cwd })
    } catch (spawnError) {
      done({ status: null, out, err, timedOut, spawnError })
      return
    }
    activeChild = child

    let settled = false
    let drainTimer = null
    let timer = null
    const finish = (payload) => {
      if (settled) return
      settled = true
      if (timer) clearTimeout(timer)
      if (drainTimer) clearTimeout(drainTimer)
      activeChild = null
      // Our read ends, so a pipe a grandchild is still holding cannot keep
      // this process alive after the run is over.
      child.stdout?.destroy()
      child.stderr?.destroy()
      done(payload)
    }
    // 'close' is the good answer - it means the pipes are drained and `out`
    // is complete - but it waits for every holder of the child's stdio, and a
    // probe that leaves a grandchild behind (a background helper, a relay)
    // keeps them open after the child itself is gone. Measured: 'exit' at
    // 59ms, 'close' never, the timeout killing an already-dead process, and
    // the run waiting on that promise forever with the mutation still planted.
    // So 'exit' arms a short drain and then settles regardless.
    const settleAfterDrain = (status) => {
      if (settled || drainTimer) return
      drainTimer = setTimeout(() => finish({ status, out, err, timedOut, spawnError: null }), STDIO_DRAIN_MS)
    }

    // Falsy covers 0; !isFinite covers a NaN that got this far. Either way the
    // fallback is the default timeout, never "no timeout at all" - an
    // unbounded run is the one outcome this argument must not be able to buy.
    const effectiveTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS
    timer = setTimeout(() => {
      timedOut = true
      try {
        child.kill('SIGKILL')
      } catch {
        // already gone; the drain below still settles the promise
      }
      settleAfterDrain(null)
    }, effectiveTimeout)

    child.stdout?.on('data', (d) => {
      out += d
    })
    child.stderr?.on('data', (d) => {
      err += d
    })
    child.on('error', (spawnError) => finish({ status: null, out, err, timedOut, spawnError }))
    child.on('exit', (code) => settleAfterDrain(code))
    child.on('close', (code) => finish({ status: code, out, err, timedOut, spawnError: null }))
  })
}

function toWslPath(winPath) {
  const abs = resolve(winPath).replace(/\\/g, '/')
  const m = /^([A-Za-z]):\/(.*)$/.exec(abs)
  if (!m) throw new Error(`teeth.mjs: cannot turn ${winPath} into a WSL (/mnt/<drive>/...) path`)
  return `/mnt/${m[1].toLowerCase()}/${m[2]}`
}

function escapeForRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function excerpt(text, max = 2000) {
  const t = text.trim()
  return t.length > max ? `${t.slice(0, max)}\n      ... (${t.length - max} more bytes)` : t
}

/**
 * `check()`/`says()`/`resolves()` in packages/ci/fakes/probe.uc all print
 * their failure as `  WRONG <what>: ...` (and check-ucode.sh's --probe mode
 * indents that block by another 6 spaces when it reports FAIL) - so "the
 * named assertion reddened" is exactly "a line matching this appeared".
 */
function matchesExpectUcode(res, expect) {
  const text = `${res.out}\n${res.err}`
  return new RegExp(`WRONG\\s+${escapeForRegExp(expect)}\\s*:`).test(text)
}

/** The same assertion, passing: `  ok    <what> = <json>` from `check()` and
 * `  ok    <what>: resolved` from `resolves()` (`packages/ci/fakes/probe.uc:35` and `:56`, with a third
 * spelling at `:66` for a call that resolved and then stopped).
 * This is what the unmutated run has to print for a case's `expect` to be a
 * real assertion rather than a string. */
function namesExpectGreenUcode(res, expect) {
  const text = `${res.out}\n${res.err}`
  return new RegExp(`ok\\s+${escapeForRegExp(expect)}\\s*(?:=|:)`).test(text)
}

/** Did the probe print any assertion at all? A run with none did not get far
 * enough to measure anything - a build failure, a missing file, a module that
 * would not load - and saying "red, but not at <expect>" about it points the
 * reader at the assertion when the problem is the probe. */
function ranAnyAssertionUcode(res) {
  return /^\s*(?:ok\s{2,}|WRONG\s)/m.test(`${res.out}\n${res.err}`)
}

async function runOnceUcode(kase, timeoutMs, { showAssertions = false } = {}) {
  const probeRel = norm(kase.probe)
  let res
  if (process.platform === 'win32') {
    const wslRoot = toWslPath(ROOT)
    // UCODE_WORK is forwarded as source text for the *inner* bash to expand,
    // not resolved here - a caller (or another agent's own dev shell) sets it
    // to something like "$HOME/bm-ucode-x" precisely so $HOME means the WSL
    // user's home, not this Node process's Windows one.
    const engine = process.env.UCODE_ENGINE ? `UCODE_ENGINE="${process.env.UCODE_ENGINE}" ` : ''
    const workAssign = engine + (process.env.UCODE_WORK ? `UCODE_WORK="${process.env.UCODE_WORK}" ` : '')
    const show = showAssertions ? ' --show-assertions' : ''
    const inner = `cd '${wslRoot}' && ${workAssign}sh scripts/check-ucode.sh --probe '${probeRel}'${show}`
    const distribution = process.env.UCODE_WSL_DISTRO
    const selection = distribution ? ['--distribution', distribution] : []
    res = await spawnAsync('wsl.exe', [...selection, '--', 'bash', '-lc', inner], { timeoutMs })
  } else {
    const args = ['scripts/check-ucode.sh', '--probe', probeRel]
    if (showAssertions) args.push('--show-assertions')
    res = await spawnAsync('sh', args, { cwd: ROOT, timeoutMs })
  }

  if (res.spawnError) return { verdict: 'error', note: `could not start check-ucode.sh: ${res.spawnError.message}` }
  if (res.timedOut) return { verdict: 'error', note: `probe timed out after ${timeoutMs}ms and was killed` }
  if (res.status === 0) {
    return {
      verdict: 'green',
      note: 'check-ucode.sh --probe reported ok (bm-probe-ok)',
      namesExpect: namesExpectGreenUcode(res, kase.expect)
    }
  }
  if (matchesExpectUcode(res, kase.expect)) return { verdict: 'red-at-expected', note: `WRONG ${kase.expect}: ...` }
  if (!ranAnyAssertionUcode(res)) {
    return {
      verdict: 'error',
      note: `the probe printed no assertion at all - it did not run far enough to measure anything:\n      ${excerpt(res.out + res.err)}`
    }
  }
  return { verdict: 'red-elsewhere', note: `failed, but not at "${kase.expect}":\n      ${excerpt(res.out + res.err)}` }
}

function parseVitestJson(stdout) {
  const start = stdout.indexOf('{')
  if (start === -1) return null
  try {
    return JSON.parse(stdout.slice(start))
  } catch {
    return null
  }
}

async function runOnceVitest(kase, timeoutMs, { showAssertions = false } = {}) {
  // Each case already runs serially. Bound its worker count as well so a
  // long mutation run cannot compete with the lab for unbounded workers.
  const args = ['run', norm(kase.probe), '--reporter=json', '--maxWorkers', '1']
  if (kase.vitestConfig) args.push('--config', kase.vitestConfig)
  // Prefer the package entry over the .bin shim - see VITEST_ENTRY. The shim
  // is kept only for a layout that does not have one, and on Windows that
  // shim is the .cmd `spawn` refuses, so say so rather than spend three runs
  // discovering it.
  let res
  if (existsSync(VITEST_ENTRY)) {
    res = await spawnAsync(process.execPath, [VITEST_ENTRY, ...args], { cwd: ROOT, timeoutMs })
  } else if (process.platform === 'win32') {
    return {
      verdict: 'error',
      note: `vitest is not installed at ${norm(relative(ROOT, VITEST_ENTRY))}, and the ${norm(relative(ROOT, VITEST_SHIM))} shim cannot be spawned on Windows - run npm install`
    }
  } else {
    res = await spawnAsync(VITEST_SHIM, args, { cwd: ROOT, timeoutMs })
  }

  if (res.spawnError) return { verdict: 'error', note: `could not start vitest: ${res.spawnError.message}` }
  if (res.timedOut) return { verdict: 'error', note: `vitest timed out after ${timeoutMs}ms and was killed` }
  if (res.status === 0) {
    // The baseline run has one more question than "did it pass": does the
    // case's `expect` name an assertion that exists in this file, exactly
    // once? A name matching nothing cannot be proven red; a name matching two
    // `it()`s proves whichever the reader assumes - the same reasoning this
    // file's header gives for refusing a non-unique `find`.
    if (!showAssertions) return { verdict: 'green', note: 'vitest reported every test in the file passing' }
    const report = parseVitestJson(res.out)
    const all = []
    for (const suite of report?.testResults ?? []) for (const a of suite.assertionResults ?? []) all.push(a)
    const hits = all.filter((a) => namesVitestAssertion(a, kase.expect))
    if (hits.length === 1) return { verdict: 'green', note: 'vitest reported every test in the file passing', namesExpect: true }
    return {
      verdict: 'green',
      note: hits.length === 0
        ? `vitest passed, but no test in ${norm(kase.probe)} is named exactly "${kase.expect}"`
        : `vitest passed, but ${hits.length} tests in ${norm(kase.probe)} are named "${kase.expect}"`,
      namesExpect: false
    }
  }

  const report = parseVitestJson(res.out)
  if (!report) return { verdict: 'red-elsewhere', note: `vitest failed but printed no readable JSON report:\n      ${excerpt(res.out + res.err)}` }

  const assertions = []
  for (const suite of report.testResults ?? []) for (const a of suite.assertionResults ?? []) assertions.push(a)
  if (assertions.length === 0) {
    return {
      verdict: 'error',
      note: `vitest failed with no assertion in its report - the file did not run (a collection error, a missing import, a config problem):\n      ${excerpt(res.out + res.err)}`
    }
  }
  const failed = assertions.filter((a) => a.status === 'failed')
  const named = failed.filter((a) => namesVitestAssertion(a, kase.expect))

  if (named.length > 0) return { verdict: 'red-at-expected', note: `"${named[0].fullName || named[0].title}" failed` }
  return {
    verdict: 'red-elsewhere',
    note: `failed, but not at "${kase.expect}" - failing: ${failed.map((a) => a.fullName || a.title).join(', ') || '(no assertion parsed)'}`
  }
}

/**
 * An assertion `expect` names, by EQUALITY against the test's own title or
 * its full name - never by substring.
 *
 * Substring matching is how a vitest case could be certified "red at the
 * assertion it names" while a different assertion reddened. Planted proof:
 * a case naming `expect: "a file"` against
 * `tests/unit/openwrt-layer-gate.test.ts` was reported as teeth, and that
 * file carries four assertions whose names contain "a file" - so the case
 * proved one of them and claimed whichever the reader assumed. The ucode half
 * of this runner never had the hole (`matchesExpectUcode` anchors on
 * `WRONG <expect>:`), which is the worse part: the two halves of one tool
 * answered to different standards.
 *
 * The reasoning in this file's header for refusing a non-unique `find`
 * applies here unchanged, so `expect` is held to it too - see
 * `assertionsNamed` below.
 */
function namesVitestAssertion(a, expect) {
  for (const name of vitestAssertionNames(a)) {
    if (name === expect) return true
    // A table-driven title (`it.each(ATTACKS)('$name', …)`) arrives quoted
    // and, past about 35 characters, truncated with a U+2026: the reporter
    // prints `'a type-only import does not launder t…'`. A case may name the
    // whole assertion, so a truncated name matches the `expect` it is a
    // prefix of - and the run before the plant refuses the case outright if
    // that matches more than one assertion in the file.
    if (name.endsWith('…') && expect.startsWith(name.slice(0, -1))) return true
  }
  return false
}

/** Every spelling one assertion answers to: its title and full name, each
 * with the reporter's surrounding quotes stripped. */
function vitestAssertionNames(a) {
  const out = new Set()
  for (const raw of [a.title, a.fullName]) {
    if (typeof raw !== 'string' || raw === '') continue
    out.add(raw)
    const unquoted = /^'(.*)'$/s.exec(raw)
    if (unquoted) out.add(unquoted[1])
    // the full name is "<describe> <title>"; the title half may be quoted too
    const tail = /\s'([^']*)'$/s.exec(raw)
    if (tail) out.add(tail[1])
  }
  return out
}

/**
 * A gate script under `scripts/` - the third probe kind, and the one four of
 * this project's nine gates needed before they could have a teeth case at all.
 *
 * `check-contract.mjs`, `check-layering.mjs`, `check-docs.mjs` and
 * `check-packages.mjs` have no vitest file, and this runner used to dispatch
 * on "`.uc` or vitest" - so handing it a gate script produced
 * `red-elsewhere ... (no assertion parsed)` and the case scored zero. That is
 * not a property of those gates; it was a property of this tool. Their
 * assertion is a FAIL line, so that is what `expect` names: any substring of
 * the refusal the gate prints. Green before, refused after, at that line.
 */
async function runOnceGate(kase, timeoutMs, { showAssertions = false } = {}) {
  const res = await spawnAsync(process.execPath, [norm(kase.probe)], { cwd: ROOT, timeoutMs })
  if (res.spawnError) return { verdict: 'error', note: `could not start ${norm(kase.probe)}: ${res.spawnError.message}` }
  if (res.timedOut) return { verdict: 'error', note: `${norm(kase.probe)} timed out after ${timeoutMs}ms and was killed` }
  const text = `${res.out}\n${res.err}`
  if (res.status === 0) {
    if (!showAssertions) return { verdict: 'green', note: `${norm(kase.probe)} exited 0` }
    // A gate's assertion is a sentence it prints. When the case plants into
    // something the gate READS - a document, a Makefile, layers.md - the FAIL
    // line quotes the planted text, and that is the gate working: nothing is
    // forged, because the gate is the one doing the quoting. The forgery
    // shape is the other one: a case that mutates the gate ITSELF could make
    // it print any sentence at all, including the one the case names. So when
    // `file` is the probe, `expect` has to be a string the unmutated gate can
    // already print - it has to appear in its own source.
    // THE TEST IS "COULD THE PLANT HAVE AUTHORED THIS SENTENCE", NOT "IS THE
    // PLANT IN THE PROBE". It used to be the second, and that was too narrow:
    // a case whose `file` is a GENERATOR the gate runs - `gen-api-docs.mjs`
    // under `check-api-docs.mjs`, `gen-api-coverage.mjs` under
    // `check-api-coverage.mjs` - mutates code that produces the very output
    // `expect` is matched against, exactly like mutating the gate itself, and
    // both of those took the unconditional `namesExpect: true` road. Counted
    // when this was tightened: 60 gate cases, 2 of them planting into a script,
    // and both already name a sentence their own source carries, so nothing
    // legitimate was refused by the change. Data is the other class - a case
    // that plants into `layers.md`, a Makefile or a document is safe on the
    // unconditional road, because there the FAIL line quotes the planted text
    // and the GATE is the one doing the quoting.
    const planted = norm(kase.file)
    const authoredByPlant = planted === norm(kase.probe) || planted.startsWith('scripts/')
    if (!authoredByPlant) {
      return { verdict: 'green', note: `${norm(kase.probe)} exited 0`, namesExpect: true }
    }
    let source = ''
    try {
      source = readFileSync(join(ROOT, planted), 'utf8')
    } catch {
      // handled by namesExpect below
    }
    return {
      verdict: 'green',
      note: source.includes(kase.expect)
        ? `${norm(kase.probe)} exited 0`
        : `${norm(kase.probe)} exited 0, but this case plants into ${planted}, which is code this gate's output comes from, and "${kase.expect}" appears nowhere in its source - a sentence only the plant could produce`,
      namesExpect: source.includes(kase.expect)
    }
  }
  const lines = text.split('\n').filter((l) => l.startsWith('FAIL') && l.includes(kase.expect))
  if (lines.length > 0) return { verdict: 'red-at-expected', note: lines[0].trim() }
  if (!/^FAIL/m.test(text)) {
    return { verdict: 'error', note: `${norm(kase.probe)} exited ${res.status} without printing a FAIL line - it crashed rather than refusing:\n      ${excerpt(text)}` }
  }
  return { verdict: 'red-elsewhere', note: `failed, but no FAIL line contains "${kase.expect}":\n      ${excerpt(text)}` }
}

/** `.uc` -> check-ucode.sh; a script under `scripts/` -> that gate; anything
 * else -> vitest, which is what every existing case is. */
function probeKind(probe) {
  const rel = norm(probe)
  if (rel.endsWith('.uc')) return 'ucode'
  if (/^scripts\/[^/]+\.mjs$/.test(rel)) return 'gate'
  return 'vitest'
}

function runOnce(kase, timeoutMs, opts = {}) {
  const kind = probeKind(kase.probe)
  if (kind === 'ucode') return runOnceUcode(kase, timeoutMs, opts)
  if (kind === 'gate') return runOnceGate(kase, timeoutMs, opts)
  return runOnceVitest(kase, timeoutMs, opts)
}

// ---------------------------------------------------------------------------
// running one case (mutate, run N times, judge, restore)
// ---------------------------------------------------------------------------

/**
 * The run before the plant, and the half of "red then green" this tool never
 * did.
 *
 * Until this existed, a verdict rested entirely on text the planted change was
 * free to author, and `expect` was never once checked against the UNMUTATED
 * probe. Planted proof: a case whose `replace` broke one assertion and also
 * appended `print('  WRONG the fence refuses a forged table id: got 1, wanted
 * 0')` was reported as "red at \"the fence refuses a forged table id\" on
 * every one of 3 run(s)" - a string that exists nowhere in this repository,
 * with nothing in the report to tell it from a real tooth.
 *
 * So the probe runs once first and has to answer two things: it is GREEN, and
 * it NAMES `expect` as an assertion that passed. Then the mutation goes in
 * and the same name has to come back WRONG. A forged `expect` fails the first
 * half, and a mistyped one now says so ("names no passing assertion") instead
 * of coming back as a verdict about the case three runs later.
 *
 * `packages/ci/README.md` has advertised exactly this ("prove an assertion
 * red then green a few times over") since before the tool could do it.
 */
async function runBaseline(kase, timeoutMs) {
  const outcome = await runOnce(kase, timeoutMs, { showAssertions: true })
  if (outcome.verdict === 'error') {
    return { ok: false, kind: 'harness', detail: `before the plant: ${outcome.note}` }
  }
  if (outcome.verdict !== 'green') {
    return {
      ok: false,
      kind: 'harness',
      detail: `the probe is already red before this case plants anything, so nothing it does afterwards can be attributed to the plant: ${outcome.note}`
    }
  }
  if (outcome.namesExpect === false) {
    return {
      ok: false,
      kind: 'refused',
      detail: `${outcome.note} - an expect that names no assertion of the unmutated probe cannot be proven red, only printed`
    }
  }
  return { ok: true }
}

async function runCase(kase, runs, cliTimeoutMs) {
  const timeoutMs = kase.timeoutMs ?? cliTimeoutMs ?? DEFAULT_TIMEOUT_MS

  const baseline = await runBaseline(kase, timeoutMs)
  if (!baseline.ok) return { ok: false, kind: baseline.kind, detail: baseline.detail, outcomes: [] }

  applyCase(kase) // throws TeethRefused before writing anything if find is not unique

  const outcomes = []
  try {
    for (let i = 0; i < runs; i++) {
      const outcome = await runOnce(kase, timeoutMs)
      outcomes.push(outcome)
      if (outcome.verdict === 'error') break // the harness itself is broken - more runs would not add information
    }
  } finally {
    restorePending()
  }
  return judgeCase(kase, outcomes, runs)
}

/**
 * `kind` is what the exit code is made of, and the distinction it carries is
 * the point: "no-teeth" is a verdict *about the case* - it ran, and it did not
 * prove what it claims. "harness" is not a verdict at all - the probe never
 * started, or was killed, or answered in something unparseable, and no case
 * measured by it means anything. Reporting the second as the first is how a
 * run that could not execute a single probe still comes out reading like a
 * review of the assertions.
 */
function judgeCase(kase, outcomes, runs) {
  const harnessError = outcomes.find((o) => o.verdict === 'error')
  if (harnessError) return { ok: false, kind: 'harness', detail: harnessError.note, outcomes }

  const wentGreen = outcomes.find((o) => o.verdict === 'green')
  if (wentGreen) {
    return { ok: false, kind: 'no-teeth', detail: 'went green at least once - NO TEETH, this case proves nothing', outcomes }
  }

  const redElsewhere = outcomes.find((o) => o.verdict === 'red-elsewhere')
  if (redElsewhere) {
    return {
      ok: false,
      kind: 'no-teeth',
      detail: `red, but not at "${kase.expect}" - a failure for the wrong reason proves nothing. ${redElsewhere.note}`,
      outcomes
    }
  }

  if (outcomes.length < runs) {
    return { ok: false, kind: 'harness', detail: `only ${outcomes.length}/${runs} run(s) completed`, outcomes }
  }

  return { ok: true, kind: 'teeth', detail: `red at "${kase.expect}" on every one of ${runs} run(s)`, outcomes }
}

// ---------------------------------------------------------------------------
// case files
// ---------------------------------------------------------------------------

const REQUIRED_STRING_FIELDS = ['label', 'file', 'find', 'replace', 'probe', 'expect']

function validateCase(kase, sourceFile, index) {
  const where = `${norm(sourceFile)}[${index}]`
  if (!kase || typeof kase !== 'object' || Array.isArray(kase)) throw new Error(`${where}: not an object`)
  for (const field of REQUIRED_STRING_FIELDS) {
    if (typeof kase[field] !== 'string') throw new Error(`${where}: "${field}" must be a string`)
  }
  // Every one of them except "replace", which is empty for the most ordinary
  // planted bug there is: delete the assertion, delete the guard clause.
  //
  // "expect" is the dangerous one: the vitest side asks
  // `fullName.includes(expect)`, and every string includes "", so an empty
  // expect turns *any* failing assertion anywhere in the probe into "red at
  // the named assertion" and the case reports teeth it has not got. An empty
  // "file" or "probe" is a path to ROOT itself.
  for (const field of REQUIRED_STRING_FIELDS) {
    if (field === 'replace') continue
    if (kase[field].length === 0) throw new Error(`${where} (${kase.label || '(no label)'}): "${field}" must not be empty`)
  }
  if (kase.timeoutMs !== undefined) {
    if (!Number.isInteger(kase.timeoutMs) || kase.timeoutMs < MIN_TIMEOUT_MS) {
      throw new Error(`${where} (${kase.label}): "timeoutMs" must be an integer >= ${MIN_TIMEOUT_MS}`)
    }
  }
  return kase
}

function loadCasesFromFile(path) {
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (e) {
    // JSON.parse names a byte offset and no file; with several case files on
    // the command line that is not enough to find the one that is wrong.
    throw new Error(`${norm(path)}: ${e.message}`)
  }
  const list = Array.isArray(raw) ? raw : [raw]
  return list.map((kase, i) => validateCase(kase, path, i))
}

function discoverCaseFiles() {
  if (!existsSync(TEETH_DIR)) return []
  return readdirSync(TEETH_DIR)
    .filter((name) => name.endsWith('.json'))
    .sort()
    .map((name) => join(TEETH_DIR, name))
}

/**
 * The cases a run with `--kinds` and `--shard` is for. Shard I of N takes
 * every Nth case, so over I = 1..N each case is taken exactly once and the
 * counts differ by at most one. Sorted by probe first, because cases of one
 * probe cost about the same and a few probes take minutes a case: dealt out in
 * a row, each shard gets its share of them. Compared with `<`, not a locale,
 * because every machine has to arrive at the same order.
 */
function selectCases(cases, { kinds, shard } = {}) {
  const wanted = kinds ? cases.filter((kase) => kinds.has(probeKind(kase.probe))) : cases
  if (!shard) return wanted
  const mine = [...wanted]
    .sort((a, b) => (a.probe < b.probe ? -1 : a.probe > b.probe ? 1 : 0))
    .filter((_, i) => i % shard.count === shard.index - 1)
  // Exit 0 here would be a CI job that proved nothing and looks like one that did.
  if (mine.length === 0) {
    throw new Error(`--shard ${shard.index}/${shard.count} has nothing to run: there are only ${wanted.length} case(s) to share out`)
  }
  return mine
}

// ---------------------------------------------------------------------------
// driving a whole list of cases (the programmatic entry point)
// ---------------------------------------------------------------------------

/**
 * Runs every case in `cases`, in order, restoring after each one regardless
 * of outcome. Returns `{ ok, results }` - `results[i]` is `{ kase, ok, detail,
 * outcomes }`; `ok` is true only if every case had teeth.
 *
 * Takes the run lock and recovers the journal first (pass `recover: false` if
 * the caller already holds the lock and has handled any conflict itself, as
 * the CLI does). Throws TeethRunInProgress rather than sharing one journal
 * with another runner, and TeethJournalConflict rather than running a case
 * over a tree a previous run left in a state nobody can vouch for.
 */
async function runTeeth(cases, { runs = DEFAULT_RUNS, timeoutMs, onCaseDone, recover = true } = {}) {
  // The run lock is between processes; this is the same rule inside one. Two
  // overlapping runTeeth() calls in a single process share `pending` - one
  // module-global slot, because only one mutation is ever live - so the second
  // applyCase overwrites the first's undo and the first case is never
  // restored. `heldLock` makes the file lock a no-op for the second caller, so
  // it catches nothing here.
  if (runInProcess) {
    throw new TeethRunInProgress(
      'teeth.mjs: runTeeth() is already running in this process - cases mutate one shared tree and must not overlap; await the first call.'
    )
  }
  runInProcess = true
  try {
    if (recover) {
      acquireRunLock()
      const recovery = recoverJournal()
      const blockers = blockingRecords(recovery)
      if (blockers.length > 0) {
        releaseRunLock()
        throw new TeethJournalConflict(describeConflicts(blockers), blockers)
      }
    }
    const results = []
    try {
      for (const kase of cases) {
        let result
        try {
          result = await runCase(kase, runs, timeoutMs)
        } catch (e) {
          // A tree that could not be put back ends the run here and now: it is
          // not a verdict about this case, and every later case would be
          // measured against a file with a known-wrong line in it.
          if (e instanceof TeethTreeUnsafe) throw e
          restorePending() // applyCase's own refusal never sets `pending`, but nothing else may run unrestored either
          result =
            e instanceof TeethRefused
              ? { ok: false, kind: 'refused', detail: e.message, outcomes: [] }
              : { ok: false, kind: 'harness', detail: `${e?.stack || e}`, outcomes: [] }
        }
        const entry = { kase, ...result }
        results.push(entry)
        onCaseDone?.(entry)
      }
    } finally {
      if (recover) releaseRunLock()
    }
    return { ok: results.every((r) => r.ok), results }
  } finally {
    runInProcess = false
  }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = { files: [], runs: DEFAULT_RUNS, timeoutMs: undefined, help: false, kinds: null, shard: null }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--runs') {
      const n = Number(argv[++i])
      if (!Number.isInteger(n) || n < 3) {
        throw new Error('teeth.mjs: --runs must be an integer >= 3 (a case is proven by at least three reds)')
      }
      opts.runs = n
    } else if (arg === '--timeout') {
      // Unchecked, `--timeout 0` and `--timeout abc` both bought a run with no
      // timeout at all: 0 is falsy and Number('abc') is NaN, and the old guard
      // was `timeoutMs ? setTimeout(...) : null`. A typo in this argument is
      // not allowed to be the thing that lets a hung probe hang forever with a
      // bug planted in the tree.
      const n = Number(argv[++i])
      if (!Number.isInteger(n) || n < MIN_TIMEOUT_MS) {
        throw new Error(`teeth.mjs: --timeout must be an integer number of milliseconds >= ${MIN_TIMEOUT_MS}`)
      }
      opts.timeoutMs = n
    } else if (arg === '--kinds') {
      // Which probe kinds to run. `--kinds gate` is the set that needs
      // neither WSL nor a vitest boot, which is what lets `npm run check`
      // carry teeth at all: a gate nothing invokes is documentation.
      const list = String(argv[++i] ?? '').split(',').map((one) => one.trim()).filter(Boolean)
      const known = new Set(['ucode', 'vitest', 'gate'])
      for (const one of list) {
        if (!known.has(one)) throw new Error(`teeth.mjs: --kinds takes any of ucode,vitest,gate - not "${one}"`)
      }
      if (list.length === 0) throw new Error('teeth.mjs: --kinds needs at least one of ucode,vitest,gate')
      opts.kinds = new Set(list)
    } else if (arg === '--shard') {
      const [, index, count] = /^(\d+)\/(\d+)$/.exec(argv[++i] ?? '')?.map(Number) ?? []
      if (!(index >= 1 && index <= count)) {
        throw new Error('teeth.mjs: --shard must be I/N with 1 <= I <= N, for example 2/5')
      }
      opts.shard = { index, count }
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true
    } else if (arg.startsWith('--')) {
      throw new Error(`teeth.mjs: unknown argument ${arg}`)
    } else {
      opts.files.push(resolve(arg))
    }
  }
  return opts
}

function printUsage() {
  console.log(
    [
      'usage: node scripts/teeth.mjs [--runs N] [--timeout MS] [--kinds LIST] [--shard I/N] [case.json ...]',
      '',
      '  with no case.json arguments, every packages/ci/teeth/*.json is run.',
      '  --kinds ucode,vitest,gate: run only cases whose probe is of those kinds.',
      '      a .uc probe is "ucode" (needs WSL on Windows), a script under scripts/',
      '      is "gate", anything else is "vitest". --kinds gate is what npm run',
      '      check uses: no WSL, no vitest boot, a couple of seconds a case.',
      '  --shard I/N: run the Ith of N equal parts of the cases --kinds leaves (all of',
      '      them without it). The N parts together are every case, each once. A part',
      '      with no case in it is refused (exit 2).',
      '  --runs (default 3, minimum 3): how many times each case must red.',
      '  --timeout (ms, default 180000): killed and counted as a harness error past this.',
      '',
      '  every run first puts back anything a previously killed run left planted',
      '  (its journal is under node_modules/.cache/bm-teeth/).',
      '',
      '  exit 0  every case reddened at its own assertion on every run.',
      '  exit 1  a case ran and did not have teeth: it went green at least once, or it reddened',
      '          somewhere other than the assertion it names. A verdict about the case.',
      '  exit 2  the arguments or a case file are wrong, including a case refused before anything',
      '          was touched (its "find" is not unique, its "file" is outside the repository).',
      '  exit 3  the tree cannot be vouched for: a journal record names a file that has since',
      '          changed for another reason or is too damaged to say, or a planted change could',
      '          not be taken back out. Nothing was run over it, and nothing more will be.',
      '  exit 4  another teeth.mjs run holds the journal (node_modules/.cache/bm-teeth/run.lock).',
      '  exit 5  the harness could not run: the probe would not start, was killed at the timeout,',
      '          or answered in something unparseable. NOT a verdict about any case - nothing was',
      '          measured, so nothing was proved either way.',
      '',
      '  when cases disagree the worst answer wins, in that order: 3, then 5, then 2, then 1.'
    ].join('\n')
  )
}

const KIND_LABEL = { teeth: 'ok   ', 'no-teeth': 'FAIL ', refused: 'REFUSED', harness: 'ERROR' }

function printCaseReport(entry, runs) {
  console.log(`\n${entry.kase.label}`)
  console.log(`  file  ${norm(entry.kase.file)}`)
  console.log(`  probe ${norm(entry.kase.probe)}`)
  for (const [i, o] of entry.outcomes.entries()) {
    console.log(`  run ${i + 1}/${runs}  ${o.verdict.padEnd(15)} ${o.note}`)
  }
  // The kind, not just ok/FAIL: "this case proves nothing" and "nothing ran"
  // are different findings and a reader must not have to guess which one a
  // FAIL was.
  console.log(`${KIND_LABEL[entry.kind] ?? 'FAIL '} ${entry.kase.label} - ${entry.detail}`)
}

async function main() {
  let opts
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (e) {
    console.error(e.message)
    process.exitCode = 2
    return
  }
  if (opts.help) {
    printUsage()
    return
  }

  // Nothing below may share a journal with a second runner.
  try {
    acquireRunLock()
  } catch (e) {
    if (!(e instanceof TeethRunInProgress)) throw e
    console.error(e.message)
    process.exitCode = 4
    return
  }
  try {
    await runAll(opts)
  } finally {
    releaseRunLock()
  }
}

async function runAll(opts) {
  // Before anything else, including before a case file is even read: put back
  // whatever a killed run left planted.
  const recovery = recoverJournal()
  const blockers = blockingRecords(recovery)
  if (blockers.length > 0) {
    console.error(describeConflicts(blockers))
    process.exitCode = 3
    return
  }

  const files = opts.files.length > 0 ? opts.files : discoverCaseFiles()
  if (files.length === 0 && !opts.shard) {
    console.log('ok    no case files under packages/ci/teeth/ and none named on the command line')
    return
  }

  let all
  let cases
  try {
    all = files.flatMap(loadCasesFromFile)
    cases = selectCases(all, opts)
  } catch (e) {
    console.error(`teeth.mjs: ${e.message}`)
    process.exitCode = 2
    return
  }
  const skipped = all.length - cases.length
  if (skipped > 0) {
    const by = [
      opts.kinds && `--kinds ${[...opts.kinds].sort().join(',')}`,
      opts.shard && `--shard ${opts.shard.index}/${opts.shard.count}`
    ].filter(Boolean)
    console.log(
      `info  ${skipped} case(s) skipped by ${by.join(' ')} - they are still cases, and still have to be run somewhere`
    )
  }
  if (cases.length === 0) {
    console.log('ok    0 case(s) found')
    return
  }

  let results
  try {
    ;({ results } = await runTeeth(cases, {
      runs: opts.runs,
      timeoutMs: opts.timeoutMs,
      onCaseDone: (entry) => printCaseReport(entry, opts.runs),
      recover: false // done above, before the case files were read
    }))
  } catch (e) {
    if (!(e instanceof TeethTreeUnsafe)) throw e
    console.error(`\n${e.message}`)
    process.exitCode = 3
    return
  }

  const count = (kind) => results.filter((r) => r.kind === kind).length
  const passed = count('teeth')
  console.log(`\n${passed}/${results.length} case(s) proved teeth`)
  const broken = count('harness')
  const refused = count('refused')
  const toothless = count('no-teeth')
  if (broken > 0) console.log(`      ${broken} could not be run at all (the harness, not the case)`)
  if (refused > 0) console.log(`      ${refused} refused before the tree was touched`)
  if (toothless > 0) console.log(`      ${toothless} ran and proved nothing`)

  // Worst first. A harness error outranks a toothless case because it makes
  // every other verdict in the run less certain, not more.
  if (broken > 0) process.exitCode = 5
  else if (refused > 0) process.exitCode = 2
  else if (toothless > 0) process.exitCode = 1
  else process.exitCode = 0
}

const isMain = (() => {
  try {
    return resolve(process.argv[1] ?? '') === resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isMain) await main()

export {
  runTeeth,
  runCase,
  loadCasesFromFile,
  discoverCaseFiles,
  parseArgs,
  selectCases,
  recoverJournal,
  blockingRecords,
  acquireRunLock,
  releaseRunLock,
  TeethRefused,
  TeethJournalConflict,
  TeethRunInProgress,
  TeethTreeUnsafe
}
