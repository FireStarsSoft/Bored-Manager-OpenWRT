/**
 * The gate over `packages/contract/` - the ubus contract cannot go stale, and
 * the surface it states can never shrink silently (design.md §6a, T04).
 *
 * Twelve checks, each independent of the others so one failure does not hide
 * the next:
 *
 *  1. Every emitter `scripts/gen-contract.mjs` enables in `gen.json` is
 *     regenerated into a fresh temp directory and diffed against the tree,
 *     in both directions: a file the regeneration would write that the tree
 *     lacks or has differently fails, and so does a file already sitting in
 *     a directory an enabled emitter owns that this run did not produce -
 *     an orphan a dropped object or a changed emitter shape left behind.
 *     Which emitters actually ran, and which are skipped because `gen.json`
 *     says so, is printed either way, so a flag left off is never read back
 *     as "everything matched" - a flag off is not the same claim as ok.
 *     A generated file is edited by editing the contract, never by hand.
 *     The methods emitter is the one exception to "directory an emitter
 *     owns": since D174 it owns exactly one FILE per enabled object -
 *     `methods_gen.uc` - never the `view/` directory it sits in, which also
 *     holds hand-written CLI/ubus-binder files (§1.3); its own orphan rule is
 *     file-scoped and walks every object `gen.json.methods` does NOT enable,
 *     checked independently of whether the regeneration subprocess above
 *     even ran.
 *  2. Every method name in the three daemons' own `export const methods = {`
 *     tables is checked against the matching `packages/contract/*.json` file,
 *     in both directions - a method the daemon publishes and the contract
 *     does not know about is exactly as wrong as the reverse. For a
 *     methods-enabled object (`gen.json.methods`, D174) the "daemon's own
 *     table" is instead the generated `bm/<short>/view/methods_gen.uc`
 *     (§1.1) - the legacy `.uc` source becomes a re-export shim once that
 *     flag is on (§1.3) and stops carrying a literal method table at all -
 *     read independently of check 1's regeneration diff, and its arg TYPES
 *     are not re-derived from it (see the code: that file is generated FROM
 *     this same contract, so there is no second, independently maintained
 *     source left to cross-check types against; check 1's byte diff already
 *     covers that half). Each daemon's own `export const API_VERSION` is
 *     checked against that object's `apiVersion`, and every method's `since`
 *     against that same number (D9: a wrong `apiVersion` has shipped in this
 *     contract once already). A THIRD road, for `bm.status` (T74): it is
 *     published by rpcd itself, from a return-style script no daemon owns,
 *     not by any `export const methods = {` table - read by
 *     `publishedMethodsFromRpcdScript`'s own brace-matching over that
 *     script's object literal, names and arg types checked both ways
 *     exactly like the legacy road.
 *  2b. Every (object, method) the committed rpcd ACL grants, from either its
 *     "read" or "write" bucket, is a contract method whose `access` matches
 *     that bucket - and, the direction the check this replaces never made,
 *     every contract method whose `access` is `"read"` or `"write"` is
 *     granted from the matching bucket, `"none"` from neither. This is the
 *     tie `scripts/check-packages.mjs`'s old `PUBLISHED` map used to stand
 *     in for (an ACL-grants-only, one-directional check read off the daemon
 *     source with the same regex); that map and its one caller are removed
 *     from that file as part of this task, and the ACL itself is read here
 *     rather than dropped along with it - grant -> contract -> daemon-
 *     publishes is transitive through check 2 above, which is what makes
 *     this strictly stronger than the map it replaces, not merely its
 *     equivalent. T74: once `gen.json.acl` generates this ACL from the
 *     methods the router UI may call (`ui:true` since T75, which moved the
 *     file to `packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json`), the
 *     second direction narrows to match - a read/write method is granted,
 *     from its bucket, IF AND ONLY IF it is also `ui:true`; `ui:false` is
 *     granted from neither bucket. The pre-generation rule ("every read/write
 *     method, full stop") stays live behind `gen.json.acl === false`, so
 *     this check is still correct if the flag is ever turned back off.
 *  3. Every method's `controller` names a real export - skipped, and said
 *     out loud, for whichever objects `gen.json.methods` does not enable yet
 *     (D174: the flag is per-object from T42 on, not all-or-nothing; no
 *     controller exists for an object before the task that turns it on).
 *  4. Every top-level reply key `packages/contract/baseline/2.5.0-replies.
 *     json` recorded - unioned across every branch the probe reached, since
 *     a key one branch answers and another does not still counts as
 *     recorded - is still in that method's `reply` map: a key baseline saw
 *     and the contract no longer lists is a silent shrink of the 2.5.0
 *     surface, refused until `gen.json.cutover` (3.0.0). `handTranscribed`
 *     keys - a reading of the source rather than a recording (D2) - are
 *     still held to the same membership rule but named in their own summary
 *     line, and `baseline/2.5.0-cli.json`'s one weakly-recorded key (D5)
 *     gets the same separate mention. The anchor file itself has a floor -
 *     2.5.0's own object/method/key counts, a non-empty `keys` array on
 *     every entry, `handTranscribed ⊆ keys`, a `source` on every
 *     hand-transcribed entry - so gutting the anchor is refused exactly the
 *     way shrinking the contract below it is.
 *  4a. The frozen reply-key NAMES, `baseline/2.5.0-replies.frozen.json`,
 *     asserted into both the anchor and the contract. Check 4's own floor is
 *     a COUNT, and a count is what a rename preserves: renaming one 2.5.0
 *     reply key across the handler, the contract and a re-recorded anchor
 *     passed the whole of `npm run check` green while the LuCI view still
 *     read the old name. The frozen file is the fixed set of names, and the
 *     one file under `packages/contract/` no probe can write - see 4b.
 *  4b. Check 4 ties baseline to the contract - two files a person edits,
 *     neither ever produced by running a handler. `packages/ci/fixtures/
 *     replies-2.5.0.json` is: it is the fresh table `npm run packages:ucode`
 *     writes, under WSL, from an actual probe run, and it is never the
 *     committed anchor - the anchor stays something only a person changes.
 *     That sentence was false when it was first written here: the recording
 *     probe emitted `bm-fixture contract/baseline/2.5.0-replies` and
 *     `check-ucode.sh` turned any slashed fixture name into a path under
 *     `packages/`, so every WSL run rewrote the anchor and this check was
 *     permanently skipped for want of a file nothing wrote. The probe now
 *     emits `replies-2.5.0` and the fixture gate accepts nothing outside
 *     `packages/ci/fixtures/`, which is what makes both halves true.
 *     When that recording is in the tree, baseline ⊆ recording is checked
 *     too, which is the one direction that can catch a handler that quietly
 *     stopped answering something the anchor still remembers. When it is
 *     not there - a plain `node` run, or before anyone has run the probe -
 *     this says so out loud rather than passing silent for a run that never
 *     happened.
 *  4c. O85's own reply-recording fixture, `packages/ci/fixtures/
 *     replies-agent.json` - `packages/ci/probes/view/agent_ubus.uc` (T42)
 *     calling every `bm.agent` method through the real ubus table and
 *     recording each reply with `recordReply`, "a reply fixture so the gate
 *     goes red when the contract is forgotten." ONE direction only, scoped to
 *     `bm.agent`: every key this recording carries for a method is in that
 *     method's contract `reply` map. The other direction - baseline ⊆
 *     recording, 4b's own pattern - is deliberately NOT repeated here:
 *     `agent_ubus.uc` calls most legacy methods on a light, refusal-side
 *     road, so holding the 2.5.0 anchor to it would be a weaker, duplicate
 *     copy of what 4b already does against `replies-2.5.0.json` -
 *     `baseline_2_5_0.uc` has driven the NEW T42 view through the
 *     `bm/agent.uc` shim since T42 (§3.1), so 4b's baseline ⊆ recording
 *     already covers the new view for `bm.agent`, not only the pre-T42
 *     handler. Absent, this prints a `skip` line the same way 4b does. Since
 *     T74 the same one-directional membership rule also runs for
 *     `bm.pppoe`/`packages/ci/fixtures/replies-pppoe.json`,
 *     `bm.wanbind`/`replies-wanbind.json`, and `bm.status`/
 *     `replies-status.json` - `bm.status` did not exist in 2.5.0, has no
 *     anchor and no daemon method table, so this recording is the only
 *     reply-key protection it gets from anything in this file.
 *  5. The four 2.5.0 controls design.md §6b and Decisions.md name as
 *     surviving by name - `tune_get`/`tune_set`/`capacity`, pool
 *     `reconcile`, and wanbind `reconcile`/`verify`/`flush` - are `ui:true`
 *     from the task whose page draws them. Until then each is listed, with
 *     that task, in `NOT_DRAWN_YET` below: a listed control that is already
 *     `ui:true` is refused (its row has outlived its reason), and so is an
 *     unlisted one that is not - the list only shrinks, and T81 expects it
 *     empty.
 *  6. Decisions.md D1's two invariants: `access:"none"` implies `ui:false`,
 *     and `ui:true` implies `access` is `"read"` or `"write"` (an ACL
 *     bucket exists to grant it from). T75 renamed the field from `luci`.
 *  7. Every enum member's LABEL (not its wire token - see below) is a key
 *     of the router UI's catalogue, `packages/bm-ui/src/i18n/vi.json` (T75:
 *     the gettext catalogue retired with the LuCI views, D438) - the same
 *     sentences `vocab.gen.ts` marks for translation, so a label added to
 *     `enums.json` without its catalogue entry is named here, beside the
 *     contract that grew it, as well as by `scripts/check-ui.mjs`.
 *  8. The ACL's grants against what the router UI actually references, in
 *     both directions (T74; T75 made it static, design.md §6b, Decisions.md
 *     D7 - reachable through a helper counts, because a helper that names a
 *     client function IS a reference). `packages/ci/ui/usage.mjs` walks
 *     `packages/bm-ui/src/**` with the TypeScript compiler API - nothing is
 *     rendered - and hands back the union of every (object, method) whose
 *     generated client function (`src/api/client.gen.ts`) some source file
 *     references, plus each file's own reaches with the expression it went
 *     through. Check 1's regeneration diff already holds the ACL byte-equal
 *     to what `emitAcl` generates from `ui:true`, so C (the contract's own
 *     `ui:true` methods) IS what the ACL grants; comparing C against U
 *     (`usage.mjs`'s `union`) both ways is therefore a complete ACL <->
 *     usage tie without opening the ACL a second time here: a grant no page
 *     references (C \ U), and a reference no grant covers (U \ C, named by
 *     the file and the expression). Gated on the same `gen.json.acl` flag
 *     check 2b's rule reads; `usage.mjs`'s own `problems` - a reference no
 *     static reading can resolve, a computed `agent[name]` above all - is its
 *     own FAIL, distinct from either direction.
 *
 *  9. O06's `when` key states a condition; nothing about its SHAPE proves the
 *     daemon actually enforces it. `packages/ci/probes/contract/when.uc`
 *     (T42) makes one VIOLATING call per condition against the real (legacy)
 *     daemon tables and records `{args, reply}` keyed `"<object> <method>
 *     <arg>"`. When `packages/ci/fixtures/contract-when.json` carries that
 *     recording, this checks it both ways: every `when` entry in every
 *     contract has a recording whose `reply.ok === false` (the violation was
 *     actually refused), and every recording still names a `when` entry that
 *     exists (a condition deleted from the contract cannot leave a stale
 *     recording passing forever). Absent, this prints a `skip` line the same
 *     way 4b/4c do.
 *
 * Nothing here parses ucode and nothing here shells out to WSL: every input
 * is a JSON file already in the tree, plus the daemons' own `.uc` sources
 * read as text the same way `check-packages.mjs` already does, plus (checks
 * 4b, 4c and 9) a recording an earlier WSL run wrote, read here as plain
 * JSON. That is what lets this run under plain `node`, on the machine the
 * contract was edited on, the same day.
 */

import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

import { loadContractDir, methodsEnabledObjects, methodsUcRelPath } from './gen-contract.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CONTRACT_DIR = join(ROOT, 'packages', 'contract')

const rel = (file) => relative(ROOT, file).split(sep).join('/')
const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'))

const failures = []

// ---------------------------------------------------------------------------
// load + validate the contract itself (loadContractDir already runs
// gen-contract.mjs's own validateContract - required/requiredOneOf keys
// exist, `ui` is a boolean and no client name is derived twice, every
// arg/reply type is one this generator knows how to emit). A contract that
// fails that has nothing left worth
// checking below, so this is the one place this script exits outright
// rather than collecting a failure and continuing.
// ---------------------------------------------------------------------------

let objects, enums, gen
try {
  ;({ objects, enums, gen } = loadContractDir(CONTRACT_DIR))
} catch (error) {
  console.error(`FAIL  packages/contract/: ${error.message}`)
  process.exit(1)
}

const contractByObject = Object.fromEntries(objects.map((o) => [o.object, o]))

// ===========================================================================
// 1. regenerate every enabled output into a temp dir, diff against the tree
// ===========================================================================

/** The 1-indexed line two strings first disagree at, or null if they match. */
function firstDiffLine(a, b) {
  const linesA = a.split('\n')
  const linesB = b.split('\n')
  const n = Math.max(linesA.length, linesB.length)
  for (let i = 0; i < n; i++) {
    if (linesA[i] !== linesB[i]) return { line: i + 1, generated: linesA[i], tree: linesB[i] }
  }
  return null
}

function walk(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) out.push(...walk(full))
    else out.push(full)
  }
  return out
}

// The same six names `scripts/gen-contract.mjs`'s own `EMITTER_KEYS` holds -
// duplicated rather than imported, because that generator has no other
// reason to export a name list, and this is the only other place that needs
// to say "whichever of these six `gen.json` turns on" instead of reaching
// into `gen` field by field.
const EMITTER_KEYS = ['docs', 'ts', 'contractCopy', 'methods', 'acl', 'ui']

// D174: `gen.json.methods` may enable only SOME objects (T42 `bm.agent`, T50
// `bm.pppoe`, T64 `bm.wanbind` land in different tasks) - computed once, here,
// for both the enabled/skipped reporting below and the per-object orphan scan
// after the try block, so the two can never read the flag two different ways.
const methodsEnabledHere = methodsEnabledObjects(gen.methods, objects)

// Generated files that share their directory with hand-written ones, so the
// directory-scoped orphan rule below must not claim it (see the comment at
// its one use).
const FILE_SCOPED_OUTPUTS = new Set(['methods_gen.uc', 'client.gen.ts', 'vocab.gen.ts'])

const tmpRoot = mkdtempSync(join(tmpdir(), 'bm-contract-'))
try {
  // `--out` only redirects where the emitters write; `--contract-dir` is left
  // at its default, so this reads the real, current packages/contract/ - the
  // same one every other check below reads - and regenerates from it fresh,
  // enabled-emitter by enabled-emitter, exactly the set `gen.json` says lands
  // at this milestone (docs + ts today; contractCopy/methods/acl/ui join as
  // their own tasks flip them on, with no change needed here).
  execFileSync(
    process.execPath,
    [join(ROOT, 'scripts', 'gen-contract.mjs'), '--out', tmpRoot, '--quiet'],
    { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }
  )

  const generatedFiles = walk(tmpRoot)
  const generatedRelPaths = new Set()
  const ownedDirs = new Set()

  for (const file of generatedFiles) {
    const relPath = relative(tmpRoot, file).split(sep).join('/')
    generatedRelPaths.add(relPath)
    // `view/` is a feature's WHOLE view layer - the methods emitter's own
    // `methods_gen.uc` sits beside hand-written `cli.uc`/`cli_config.uc`/
    // `cli_print.uc`/`ubus.uc` there (§1.3), unlike `packages/docs/contract/`,
    // `openwrt/main/agent/contract/` or the contractCopy directory, which
    // their emitters own outright but for one named exception each rule below
    // carves out on its own (T70's hand-written `agent/contract/index.ts`
    // barrel, `HAND_WRITTEN_ALLOWED` below). Adding `view/` here made the
    // reverse scan below refuse every hand-written view file the moment
    // `gen.json.methods` first enabled an object (confirmed against the real
    // tree: `cli.uc`,
    // `cli_config.uc`, `cli_print.uc` and `ubus.uc` all reported as orphans
    // once bm.agent was enabled) - the methods emitter owns exactly one FILE
    // per enabled object, never the directory, so its own orphan rule is
    // file-scoped instead (just after this try block), and its directory is
    // excluded from the directory-scoped rule below.
    //
    // The ui emitter (T75) is the same shape: `client.gen.ts` sits in
    // `packages/bm-ui/src/api/` beside the hand-written transport
    // (`ubus.ts`, `session.ts`, `describe.ts`, `run.ts`) and
    // `vocab.gen.ts` in `src/i18n/` beside `t.ts` and `vi.json`, so both
    // are file-scoped here - a directory-scoped rule would tell us to delete
    // the transport. Their own orphan rule is the retired-file rule just below
    // the try block. The ACL directory, `files/usr/share/rpcd/acl.d/`, is NOT
    // given the same treatment: it holds only `emitAcl`'s own generated file,
    // nothing hand-written, so it stays directory-scoped.
    if (!FILE_SCOPED_OUTPUTS.has(basename(relPath))) {
      ownedDirs.add(dirname(relPath).split(sep).join('/'))
    }

    const treeFile = join(ROOT, relPath)
    const generated = readFileSync(file, 'utf8')

    if (!existsSync(treeFile)) {
      failures.push(
        `${relPath}: scripts/gen-contract.mjs would write this file from the contract, but it is not in the tree - run node scripts/gen-contract.mjs to add it`
      )
      continue
    }

    const tree = readFileSync(treeFile, 'utf8')
    if (generated !== tree) {
      const diff = firstDiffLine(generated, tree)
      failures.push(
        `${relPath}: does not match what scripts/gen-contract.mjs emits from packages/contract/ - first differs at line ${diff.line} ` +
          `(the contract would generate ${JSON.stringify(diff.generated ?? '')}, the tree has ${JSON.stringify(diff.tree ?? '')}) - ` +
          `edit the contract, not this file (packages/contract/README.md)`
      )
    }
  }

  // The other direction: a file already sitting in a directory an enabled
  // emitter owns OUTRIGHT that this run did NOT produce. The loop above only
  // ever looks generated -> tree, so an object dropped from the contract, or
  // an emitter whose output shape changed, leaves its old file behind
  // forever, green, unless something also looks tree -> generated.
  //
  // Scoped to the files SITTING IN an owned directory, not to everything
  // under it: `ownedDirs` is built from each produced file's immediate
  // parent (methods_gen.uc's own directory excluded, above), and `walk`
  // recurses. `packages/docs/contract/` is flat today, so nothing fired
  // there - but the first task to put a hand-written subdirectory under it
  // would have been told to delete a file no emitter ever claimed. `view/`
  // is NOT one of these directories - see the methods emitter's own
  // file-scoped rule below the try/catch instead.
  //
  // `openwrt/main/agent/contract/index.ts` is the one hand-written exception:
  // the barrel every caller outside this folder imports through (T70,
  // "agent/contract/ index.ts (the one import site)" - `scripts/check-size.mjs`'s
  // barrel rule is what makes reaching past it a build failure). It re-exports
  // the generated modules as namespaces, which nothing `gen-contract.mjs`
  // emits can do on its own - the generated files declare colliding names
  // (`Finding`, `InfoReply`, the inlined enum unions), so flattening them
  // into one generated barrel was not an option. One hand-written file beside
  // generated ones, the same shape as `methods_gen.uc` below but inverted.
  const HAND_WRITTEN_ALLOWED = new Set(['openwrt/main/agent/contract/index.ts'])
  for (const dir of ownedDirs) {
    const treeDir = join(ROOT, dir)
    if (!existsSync(treeDir)) continue
    for (const file of walk(treeDir)) {
      const relPath = relative(ROOT, file).split(sep).join('/')
      if (dirname(relPath).split(sep).join('/') !== dir) continue
      if (!generatedRelPaths.has(relPath) && !HAND_WRITTEN_ALLOWED.has(relPath)) {
        failures.push(
          `${relPath}: sits in ${dir}/, a directory this run's enabled emitters own, but scripts/gen-contract.mjs did not produce it from the current contract - an orphan left by a dropped object or a changed emitter, delete it`
        )
      }
    }
  }

  // `methods` is truthy in `gen[key]`'s plain read even for `gen.methods: []`
  // (an empty array is still truthy in JS) - `methodsEnabledHere.size > 0` is
  // what "this run enables the methods emitter for at least one object"
  // actually means, the same fix `scripts/gen-contract.mjs`'s own
  // `enabledSet` needed for the same reason.
  const enabledEmitters = EMITTER_KEYS.filter((key) => (key === 'methods' ? methodsEnabledHere.size > 0 : gen[key]))
  const skippedEmitters = EMITTER_KEYS.filter((key) => (key === 'methods' ? methodsEnabledHere.size === 0 : !gen[key]))
  console.log(
    `info  regenerated and diffed: ${enabledEmitters.length > 0 ? enabledEmitters.join(', ') : '(none)'} ` +
      `(${generatedFiles.length} file(s)); not checked because gen.json says so: ${skippedEmitters.length > 0 ? skippedEmitters.join(', ') : '(none)'}`
  )
  if (methodsEnabledHere.size > 0) {
    console.log(`info  gen.json.methods enables: ${[...methodsEnabledHere].sort().join(', ')}`)
  }
  if (enabledEmitters.length > 0 && generatedFiles.length === 0) {
    failures.push(
      `scripts/gen-contract.mjs --out <tmp>: gen.json enables ${enabledEmitters.join(', ')}, but this run produced 0 file(s) - nothing was regenerated for check 1 to diff`
    )
  }
} catch (error) {
  failures.push(
    `scripts/gen-contract.mjs --out <tmp>: ${error.message}${error.stderr ? ` - ${String(error.stderr).trim()}` : ''}`
  )
} finally {
  rmSync(tmpRoot, { recursive: true, force: true })
}

// The retired LuCI client's generated files (T75). `gen.json.luci` wrote
// `bm/api_gen.js` and `bm/vocab_gen.js` into `luci-app-bm`'s `htdocs/`
// (and, before T74's rename, the dotted `api.gen.js`/`vocab.gen.js`); T75
// replaced that emitter with `client.gen.ts`/`vocab.gen.ts` under
// `packages/bm-ui/src/`, and nothing regenerates the old four any more - one
// left behind would sit in the thin package looking current forever, since
// luci.mk installs `htdocs/` wholesale. Run unconditionally, like the
// methods emitter's rule below.
const RETIRED_LUCI_DIR = join('packages', 'luci-app-bm', 'htdocs', 'luci-static', 'resources', 'bm')
for (const oldName of ['api_gen.js', 'vocab_gen.js', 'api.gen.js', 'vocab.gen.js']) {
  const oldPath = join(ROOT, RETIRED_LUCI_DIR, oldName)
  if (existsSync(oldPath)) {
    failures.push(
      `${rel(oldPath)}: a file the retired LuCI client emitter wrote - scripts/gen-contract.mjs writes packages/bm-ui/src/api/client.gen.ts and src/i18n/vocab.gen.ts since T75, so nothing regenerates this one and luci.mk would still ship it; delete it`
    )
  }
}

// The methods emitter's own orphan rule, file-scoped rather than
// directory-scoped like the ones above: it owns exactly ONE file per enabled
// object - `methodsUcRelPath(obj)` - never the `view/` directory, which is a
// feature's whole view layer (hand-written `cli.uc`, `cli_config.uc`,
// `cli_print.uc`, `ubus.uc` alongside it, §1.3). Confirmed against the real
// tree: before `ownedDirs` excluded methods_gen.uc's directory (above), the
// generic directory-scoped scan reported all four of those hand-written
// files as orphans the moment `gen.json.methods` first enabled `bm.agent`.
//
// An orphan for this emitter is exactly two things: a `methods_gen.uc` for
// an object `gen.json.methods` does NOT enable (checked here - the loop
// above only ever visits a directory a file was PRODUCED in this run, so a
// not-enabled object's own view/ directory, which this run generates nothing
// into, is never looked at there); or a `methods_gen.uc` whose content the
// regeneration did not produce, for an ENABLED object - already checked by
// the generated -> tree diff earlier in the try block, which reads every
// file `emitMethodsUc` actually wrote this run, methods_gen.uc included.
// Nothing else in `view/` is this emitter's concern.
//
// Run unconditionally, after the try/catch/finally above, so a failure or a
// crash in the regeneration subprocess cannot suppress it (checks stay
// independent - module header).
for (const obj of objects) {
  if (methodsEnabledHere.has(obj.object)) continue
  const relPath = methodsUcRelPath(obj).split(sep).join('/')
  if (existsSync(join(ROOT, relPath))) {
    failures.push(
      `${relPath}: sits where scripts/gen-contract.mjs would write ${obj.object}'s methods table, but packages/contract/gen.json does not enable the methods emitter for ${obj.object} - an orphan left by narrowing or never widening the "methods" array, delete it`
    )
  }
}

// ===========================================================================
// 2. daemon method tables <-> contract, both directions; API_VERSION/since
// ===========================================================================
//
// The same `export const methods = {` block and the same
// `^\t(name):\s*method\(` regex `scripts/check-packages.mjs`'s old
// `publishedMethods()` used - moved here rather than duplicated, because a
// method table is read once now, not once loosely (ACL-grants-only, one
// direction) and once completely (this file, both directions). The same
// read also picks up each daemon's own `export const API_VERSION`, so a
// contract `apiVersion` (or a method's `since`) that drifts from what the
// daemon actually ships is caught the same run, not found by hand (D9).

const DAEMON_SOURCE = {
  'bm.agent': join('packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'agent.uc'),
  'bm.wanbind': join('packages', 'bm-wanbind', 'files', 'usr', 'share', 'ucode', 'bm', 'wanbind', 'service.uc'),
  'bm.pppoe': join('packages', 'bm-pppoe-pool', 'files', 'usr', 'share', 'ucode', 'bm', 'pppoe', 'service.uc')
}

// A THIRD ROAD, beside the legacy `export const methods = {` table above and
// the generated `methods_gen.uc` in `publishedMethodNamesFromMethodsGenUc`
// below: `bm.status` is published by rpcd ITSELF, not by any daemon, from a
// return-style script rpcd loads once at its own start and takes as the
// object's whole signature (rpcd-src/ucode.c:968-1030) - there is no
// `export const methods = {` table anywhere for it to be. Read by
// `publishedMethodsFromRpcdScript` below, over
// `packages/bm-ui/files/usr/share/rpcd/ucode/bm_status.uc`'s own header
// (moved there from `luci-app-bm` byte for byte at T75).
const RPCD_SCRIPT_SOURCE = {
  'bm.status': join('packages', 'bm-ui', 'files', 'usr', 'share', 'rpcd', 'ucode', 'bm_status.uc')
}

// None of the three defines `API_VERSION` in the file its method table is in
// any more. The agent imports it from `bm.version` (agent.uc:11 `import {
// API_VERSION, ... } from 'bm.version';`); the pool daemon has held it in
// `pppoe/ctl/sessions.uc` since T49 and bm-wanbind in `wanbind/ctl/info.uc`
// since T63, because the file that ANSWERS `info.apiVersion` is where the
// number belongs, and each `service.uc` re-exports it for its daemon's banner.
// The literal moves out of the method-table file rather than being written
// twice, and when T64 moves bm.wanbind's table into `view/` this map does not
// have to move again.
const VERSION_SOURCE = {
  'bm.agent': join('packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'version.uc'),
  'bm.wanbind': join('packages', 'bm-wanbind', 'files', 'usr', 'share', 'ucode', 'bm', 'wanbind', 'ctl', 'info.uc'),
  'bm.pppoe': join('packages', 'bm-pppoe-pool', 'files', 'usr', 'share', 'ucode', 'bm', 'pppoe', 'ctl', 'sessions.uc'),
  // `bm.status` has no daemon of its own (RPCD_SCRIPT_SOURCE above), so its
  // API_VERSION lives where the controller `bm_status.uc` imports from -
  // `bm.agent.ctl.status.uc`'s own `export const API_VERSION = 1;`.
  'bm.status': join('packages', 'bm-agent', 'files', 'usr', 'share', 'ucode', 'bm', 'agent', 'ctl', 'status.uc')
}

/**
 * Comments blanked, string and regex bodies blanked, structure kept - so a
 * brace inside a message ("{}"), an apostrophe inside a regex, or a `//` in
 * a URL cannot move the depth counter below. Line breaks survive, so an
 * offset still maps to the line it came from.
 */
function blankLiterals(source) {
  const out = source.split('')
  const n = source.length
  const wipe = (from, to) => {
    for (let k = from; k < to && k < n; k++) if (out[k] !== '\n') out[k] = ' '
  }
  const valueExpected = (i) => {
    let k = i - 1
    while (k >= 0 && /\s/.test(out[k])) k--
    if (k < 0) return true
    const c = out[k]
    if (c === ')' || c === ']' || c === '}') return false
    return !/[A-Za-z0-9_$]/.test(c)
  }
  let i = 0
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
    if (c === '/' && valueExpected(i)) {
      let j = i + 1
      let inClass = false
      let closed = -1
      while (j < n && source[j] !== '\n') {
        const e = source[j]
        if (e === '\\') { j += 2; continue }
        if (e === '[') inClass = true
        else if (e === ']') inClass = false
        else if (e === '/' && !inClass) { closed = j; break }
        j++
      }
      if (closed > 0) {
        wipe(i + 1, closed)
        i = closed + 1
        while (i < n && /[a-z]/.test(source[i])) i++
        continue
      }
      i++
      continue
    }
    if (c === "'" || c === '"' || c === '`') {
      let j = i + 1
      while (j < n && source[j] !== c) {
        if (source[j] === '\\') j++
        j++
      }
      wipe(i + 1, Math.min(j, n))
      i = j + 1
      continue
    }
    i++
  }
  return out.join('')
}

/**
 * `export const methods = { name: method(<template>, handler) }` in one
 * daemon's own source text: method name -> the template text as written.
 *
 * Read by brace-matching the object literal, and every entry at depth 1
 * counts whatever whitespace precedes it. The regex this replaces was
 * `/^\t([A-Za-z_][\w]*):\s*method\(/gm` - anchored on a literal TAB - so a
 * method entry indented with spaces was invisible to the whole contract
 * gate. Proven: `  secret_drain: method({}, () => stats()),` added to
 * bm.wanbind's table passed `contract:check` three times ("63 method(s)")
 * while the daemon really published it (a runtime probe counted 29 methods
 * instead of 28 and listed the name). Nothing in this tree enforces tab
 * indentation in `.uc` - no .editorconfig, no rule in check-layering.mjs -
 * so the gate's own reading of the table cannot depend on it.
 */
function publishedMethodsOf(source) {
  const marker = 'export const methods = {'
  const at = source.indexOf(marker)
  if (at < 0) return null
  const blanked = blankLiterals(source)
  const open = at + marker.length - 1

  // depth of every offset inside the literal, and where it closes
  const depth = new Int32Array(blanked.length)
  let d = 0
  let end = -1
  for (let i = open; i < blanked.length; i++) {
    const c = blanked[i]
    if (c === '{') d++
    depth[i] = d
    if (c === '}') {
      d--
      depth[i] = d
      if (d === 0) { end = i; break }
    }
  }
  if (end < 0) return null

  const out = new Map()
  const entry = /(^|[{,;\s])([A-Za-z_]\w*)\s*:\s*method\s*\(/g
  entry.lastIndex = open
  let m
  while ((m = entry.exec(blanked)) && m.index < end) {
    const nameAt = m.index + m[1].length
    if (depth[nameAt] !== 1) continue
    out.set(m[2], templateTextAt(source, blanked, m.index + m[0].length))
  }
  return out
}

/** The first argument of `method(` - the template - as it is written, from
 * the offset just past the opening paren. `null` when it is not a literal
 * object (`specArgs(...)`, D6), which the caller reports rather than
 * guesses at. */
function templateTextAt(source, blanked, from) {
  let i = from
  while (i < blanked.length && /\s/.test(blanked[i])) i++
  if (blanked[i] !== '{') return null
  let d = 0
  for (let j = i; j < blanked.length; j++) {
    if (blanked[j] === '{') d++
    else if (blanked[j] === '}') {
      d--
      if (d === 0) return source.slice(i, j + 1)
    }
  }
  return null
}

/** `{ id: '', scope: '', offset: 0 }` -> `{ id: 'string', scope: 'string',
 * offset: 'int' }`, the mapping packages/contract/README.md "`args`" states
 * and `ucode-src/lib/ubus.c:1742-1800` implements. `null` for a template
 * this cannot read literally. */
function templateArgTypes(templateText) {
  const inner = templateText.slice(1, -1).trim()
  if (inner === '') return {}
  const out = {}
  for (const part of splitTopLevel(inner)) {
    const m = /^([A-Za-z_]\w*)\s*:\s*([\s\S]+)$/.exec(part.trim())
    if (!m) return null
    const literal = m[2].trim()
    const type =
      /^(['"`]).*\1$/s.test(literal) ? 'string'
        : /^-?\d+$/.test(literal) ? 'int'
          : literal === 'true' || literal === 'false' ? 'bool'
            : /^\[\s*\]$/.test(literal) ? 'array'
              : /^\{[\s\S]*\}$/.test(literal) ? 'object'
                : null
    if (type === null) return null
    out[m[1]] = type
  }
  return out
}

/** Split on commas that are not inside a nested bracket or a string. */
function splitTopLevel(text) {
  const parts = []
  let depth = 0
  let quote = null
  let start = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = null
      continue
    }
    if (c === "'" || c === '"' || c === '`') { quote = c; continue }
    if (c === '{' || c === '[' || c === '(') depth++
    else if (c === '}' || c === ']' || c === ')') depth--
    else if (c === ',' && depth === 0) {
      parts.push(text.slice(start, i))
      start = i + 1
    }
  }
  const tail = text.slice(start).trim()
  if (tail) parts.push(tail)
  return parts
}

/**
 * §1.1's generated table, read the same brace-matching way `publishedMethodsOf`
 * reads a legacy `method(...)` table, but for methods_gen.uc's own shape:
 * `name: { args: {...}, access: '...', controller: '...', guard: '...' [,
 * paging: {...}] }` rather than `name: method(t, h)`. Once `gen.json.methods`
 * (D174) enables an object, ITS daemon-visible table IS this file, not the
 * legacy `.uc` source - `bm/agent.uc` becomes a re-export shim with no
 * literal method table of its own once WP-A5 lands (§1.1, §1.3). Returns the
 * top-level method NAMES only, not their `args` bodies: unlike the legacy
 * `method(template, handler)` road, this file is generated FROM the same
 * contract this check is comparing it against, so there is no second,
 * independently maintained source of argument TYPES left to cross-check -
 * check 1's byte-for-byte regeneration diff already covers that half.
 */
function publishedMethodNamesFromMethodsGenUc(source) {
  const marker = 'export const methods = {'
  const at = source.indexOf(marker)
  if (at < 0) return null
  const blanked = blankLiterals(source)
  const open = at + marker.length - 1

  const depth = new Int32Array(blanked.length)
  let d = 0
  let end = -1
  for (let i = open; i < blanked.length; i++) {
    const c = blanked[i]
    if (c === '{') d++
    depth[i] = d
    if (c === '}') {
      d--
      depth[i] = d
      if (d === 0) { end = i; break }
    }
  }
  if (end < 0) return null

  const out = new Set()
  const entry = /(^|[{,;\s])([A-Za-z_]\w*)\s*:\s*\{/g
  entry.lastIndex = open
  let m
  while ((m = entry.exec(blanked)) && m.index < end) {
    const nameAt = m.index + m[1].length
    if (depth[nameAt] !== 1) continue
    out.add(m[2])
  }
  return out
}

/**
 * The third road's own reader (see RPCD_SCRIPT_SOURCE above): a return-style
 * rpcd script whose whole body is `return { '<object>': { <method>: { args:
 * {...}, call: ... }, ... } };`. Read with the same brace-matching machinery
 * `publishedMethodsOf` uses for a legacy `export const methods = {` table -
 * find the quoted object-name key, walk ITS object literal, and take every
 * depth-1 key as a method name - then, for each method, its own `args:
 * {...}` literal (if any), through the same `templateArgTypes` the legacy
 * road feeds. A method with no `args` key at all (`info: { call: () =>
 * info() }`) takes zero arguments - reported as the empty template `{}`, not
 * skipped, so the both-directions arg check below still runs for it.
 * Returns method name -> that literal's text as written, or `null` when an
 * `args` key exists but is not a literal object (the same shape
 * `templateTextAt` reports for the legacy road, D6).
 */
function publishedMethodsFromRpcdScript(source, objectName) {
  // The marker is found on the ORIGINAL source, exactly the way
  // `publishedMethodsOf`'s own `export const methods = {` marker is (a plain
  // `indexOf`, not a regex over the blanked text) - `blankLiterals` blanks a
  // quoted key's own CONTENT, which is the object name itself here, so
  // searching the blanked text for it would find nothing (proven: the whole
  // point of blanking a string literal's body is that its text stops being
  // there to match against). Single- and double-quoted keys are both tried;
  // the one script this road reads today writes `'bm.status': {`.
  let marker = `'${objectName}': {`
  let at = source.indexOf(marker)
  if (at < 0) {
    marker = `"${objectName}": {`
    at = source.indexOf(marker)
  }
  if (at < 0) return null
  const blanked = blankLiterals(source)
  const open = at + marker.length - 1

  const depth = new Int32Array(blanked.length)
  let d = 0
  let end = -1
  for (let i = open; i < blanked.length; i++) {
    const c = blanked[i]
    if (c === '{') d++
    depth[i] = d
    if (c === '}') {
      d--
      depth[i] = d
      if (d === 0) { end = i; break }
    }
  }
  if (end < 0) return null

  const out = new Map()
  const entry = /(^|[{,;\s])([A-Za-z_]\w*)\s*:\s*\{/g
  entry.lastIndex = open
  let m
  while ((m = entry.exec(blanked)) && m.index < end) {
    const nameAt = m.index + m[1].length
    if (depth[nameAt] !== 1) continue

    // This method's own object literal - `{ args: {...}, call: ... }` -
    // brace-matched the same way, from its own opening `{`, so the `args`
    // search just below cannot wander into the NEXT method's body.
    const methodOpen = m.index + m[0].length - 1
    let md = 0
    let methodEnd = -1
    for (let i = methodOpen; i <= end; i++) {
      if (blanked[i] === '{') md++
      else if (blanked[i] === '}') {
        md--
        if (md === 0) { methodEnd = i; break }
      }
    }
    if (methodEnd < 0) { out.set(m[2], null); continue }

    const argsKey = /(^|[{,;\s])args\s*:\s*/g
    argsKey.lastIndex = methodOpen
    const am = argsKey.exec(blanked)
    if (!am || am.index >= methodEnd) {
      out.set(m[2], '{}') // no "args" key on this method - it takes none
      continue
    }
    out.set(m[2], templateTextAt(source, blanked, am.index + am[0].length))
  }
  return out
}

/** Methods whose `method(` template is not a literal object - `specArgs(...)`
 * (D6) - so the arg check below cannot read it. Named in the run rather than
 * passed over. */
const argTemplateSkips = []

/** Objects read from the generated `methods_gen.uc` (D174) rather than the
 * legacy daemon source - named in the run so the arg-type check's absence
 * for them reads as "not applicable here", not as a check that forgot them. */
const methodsGenArgSkips = []

for (const obj of objects) {
  const usesGeneratedTable = methodsEnabledHere.has(obj.object)
  let file
  let publishedNames

  if (usesGeneratedTable) {
    file = join(ROOT, methodsUcRelPath(obj))
    if (!existsSync(file)) {
      failures.push(
        `${rel(file)}: missing - packages/contract/gen.json enables the methods emitter for ${obj.object}, so this is the file check 2 reads its published method names from (run node scripts/gen-contract.mjs)`
      )
      continue
    }
    publishedNames = publishedMethodNamesFromMethodsGenUc(readFileSync(file, 'utf8'))
    if (!publishedNames) {
      failures.push(`${rel(file)}: has no "export const methods = {" table to read ${obj.object} from`)
      continue
    }
    methodsGenArgSkips.push(obj.object)
  } else if (RPCD_SCRIPT_SOURCE[obj.object]) {
    const src = RPCD_SCRIPT_SOURCE[obj.object]
    file = join(ROOT, src)
    if (!existsSync(file)) {
      failures.push(
        `${rel(file)}: missing - cannot read ${obj.object}'s rpcd-script method table or check its API_VERSION (rpcd-src/ucode.c:968-1030 takes its top-level "return { ... }" as the object's signature)`
      )
      continue
    }
    const source = readFileSync(file, 'utf8')
    const published = publishedMethodsFromRpcdScript(source, obj.object)
    if (!published) {
      failures.push(`${rel(file)}: has no "'${obj.object}': { ... }" top-level object literal to read its methods from`)
      continue
    }

    // ---- args: names AND types, against the rpcd script's own "args: {...}" literal ----
    //
    // The same rule the legacy road applies a few lines below, over a
    // different shape: a wrong blob type is refused by ubus before the
    // handler ever runs (ucode-src/lib/ubus.c:1489-1501), so the contract
    // may not lie about it here either.
    for (const [name, templateText] of published) {
      const method = obj.methods[name]
      if (!method) continue // the both-directions name check below reports it
      if (templateText === null) {
        argTemplateSkips.push(`${obj.object} ${name}`)
        continue
      }
      const declared = templateArgTypes(templateText)
      if (declared === null) {
        argTemplateSkips.push(`${obj.object} ${name}`)
        continue
      }
      delete declared.ubus_rpc_session // never in args - README.md "`args`"
      const contractArgs = method.args ?? {}
      for (const [key, type] of Object.entries(declared)) {
        if (!(key in contractArgs)) {
          failures.push(
            `packages/contract/${obj.object}.json: method ${name} has no arg "${key}", which ${rel(file)}'s own args literal declares as ${type}`
          )
        } else if (contractArgs[key] !== type) {
          failures.push(
            `packages/contract/${obj.object}.json: method ${name} arg "${key}" is "${contractArgs[key]}", but ${rel(file)}'s args literal writes it as ${type} - ubus refuses the whole call for a wrong blob type (ucode-src/lib/ubus.c:1489-1501)`
          )
        }
      }
      for (const key of Object.keys(contractArgs)) {
        if (!(key in declared)) {
          failures.push(
            `packages/contract/${obj.object}.json: method ${name} carries arg "${key}", which ${rel(file)}'s own args literal does not declare - a caller sending it has its whole call refused`
          )
        }
      }
    }

    publishedNames = new Set(published.keys())
  } else {
    const src = DAEMON_SOURCE[obj.object]
    if (!src) {
      failures.push(`packages/contract/${obj.object}.json: no daemon source is registered for it in DAEMON_SOURCE (scripts/check-contract.mjs)`)
      continue
    }
    file = join(ROOT, src)
    if (!existsSync(file)) {
      failures.push(`${rel(file)}: missing - cannot read ${obj.object}'s "export const methods = {" table or its API_VERSION`)
      continue
    }
    const source = readFileSync(file, 'utf8')
    const published = publishedMethodsOf(source)
    if (!published) {
      failures.push(`${rel(file)}: has no "export const methods = {" table to read ${obj.object} from`)
      continue
    }

    // ---- args: names AND types, against the template the daemon declares ----
    //
    // A contract may not lie about an argument's TYPE. ubus refuses the whole
    // call for a wrong blob type before the handler runs
    // (`ucode-src/lib/ubus.c:1489-1501`), so a contract saying `offset:
    // "string"` where the template writes `offset: 0` generates a TS
    // interface whose every caller is refused by the daemon - and, until this
    // existed, the whole of `npm run check` stayed green over it (planted and
    // confirmed: `bm.pppoe sessions` args `offset` int -> string, regenerated,
    // 669 tests passed). T02's requirement is "templates byte-identical to the
    // code"; names alone were half of it. Only for the legacy road: a
    // methods-enabled object's args come off `methods_gen.uc` itself, which
    // this same check reads as `publishedNames` above and has nothing
    // independent left to compare types against (see that function's comment).
    for (const [name, templateText] of published) {
      const method = obj.methods[name]
      if (!method) continue // the both-directions name check below reports it
      if (templateText === null) {
        argTemplateSkips.push(`${obj.object} ${name}`)
        continue
      }
      const declared = templateArgTypes(templateText)
      if (declared === null) {
        argTemplateSkips.push(`${obj.object} ${name}`)
        continue
      }
      delete declared.ubus_rpc_session // never in args - README.md "`args`"
      const contractArgs = method.args ?? {}
      for (const [key, type] of Object.entries(declared)) {
        if (!(key in contractArgs)) {
          failures.push(
            `packages/contract/${obj.object}.json: method ${name} has no arg "${key}", which ${rel(file)}'s own method( template declares as ${type}`
          )
        } else if (contractArgs[key] !== type) {
          failures.push(
            `packages/contract/${obj.object}.json: method ${name} arg "${key}" is "${contractArgs[key]}", but ${rel(file)}'s template writes it as ${type} - ubus refuses the whole call for a wrong blob type (ucode-src/lib/ubus.c:1489-1501)`
          )
        }
      }
      for (const key of Object.keys(contractArgs)) {
        if (!(key in declared)) {
          failures.push(
            `packages/contract/${obj.object}.json: method ${name} carries arg "${key}", which ${rel(file)}'s own method( template does not declare - a caller sending it has its whole call refused`
          )
        }
      }
    }

    publishedNames = new Set(published.keys())
  }

  const contractNames = new Set(Object.keys(obj.methods))

  for (const name of publishedNames) {
    if (!contractNames.has(name)) {
      failures.push(`${rel(file)}: publishes ${obj.object} ${name}, which packages/contract/${obj.object}.json does not carry`)
    }
  }
  for (const name of contractNames) {
    if (!publishedNames.has(name)) {
      failures.push(`packages/contract/${obj.object}.json: carries ${obj.object} ${name}, which ${rel(file)} does not publish`)
    }
  }

  const versionFile = join(ROOT, VERSION_SOURCE[obj.object])
  const versionSource = existsSync(versionFile) ? readFileSync(versionFile, 'utf8') : null
  const versionMatch = versionSource ? versionSource.match(/^export const API_VERSION = (\d+);/m) : null
  if (!versionMatch) {
    failures.push(`${rel(versionFile)}: missing, or has no "export const API_VERSION = N;" line, to check packages/contract/${obj.object}.json's apiVersion against`)
    continue
  }
  const daemonVersion = Number(versionMatch[1])
  if (obj.apiVersion !== daemonVersion) {
    failures.push(
      `packages/contract/${obj.object}.json: apiVersion is ${obj.apiVersion}, but ${rel(versionFile)} exports API_VERSION = ${daemonVersion} (D9 - a wrong apiVersion has shipped in this contract once already)`
    )
  }
  for (const [name, method] of Object.entries(obj.methods)) {
    if (method.since > daemonVersion) {
      failures.push(
        `packages/contract/${obj.object}.json: method ${name} has since:${method.since}, which is newer than ${rel(file)}'s own API_VERSION = ${daemonVersion}`
      )
    }
  }
}

if (argTemplateSkips.length) {
  console.log(
    `info  arg types not checked for ${argTemplateSkips.length} method(s) whose method( template is not a literal object ` +
      `(specArgs(...), D6): ${argTemplateSkips.join(', ')} - names are still checked both ways above`
  )
}
if (methodsGenArgSkips.length) {
  console.log(
    `info  arg types not independently checked for ${methodsGenArgSkips.join(', ')} (D174: gen.json.methods enables ${methodsGenArgSkips.length === 1 ? 'it' : 'them'}, so the published table read above is methods_gen.uc, generated from this same contract - names are still checked both ways above, and check 1's regeneration diff covers the types)`
  )
}

// ===========================================================================
// 2b. the ACL <-> contract tie the old PUBLISHED map stood in for
// ===========================================================================
//
// `scripts/check-packages.mjs`'s old `publishedMethods()` read this same ACL
// file and asserted one direction only, loosely: every method a bucket
// grants, some daemon's own regex-read source seems to publish. T04 removed
// it and, until now, left nothing that opened the ACL at all - check 2 above
// ties the daemon to the contract both ways, but a grant naming a method
// neither side has ever heard of went unchecked by anything in between.
//
// So: every (object, method) the committed ACL grants, from either bucket,
// is a contract method whose `access` matches the bucket it sits in - and,
// the direction the old check never made either, every contract method
// whose `access` is `"read"` or `"write"` is granted from that matching
// bucket, `"none"` from neither (this ACL is the only one `packages/`
// carries). Grant -> contract -> daemon-publishes is transitive through
// check 2, which is what makes this strictly stronger than the map it
// replaces, not merely a like-for-like swap.
//
// T74: once `gen.json.acl` generates this file from the methods the router
// UI may call (`ui:true` since T75), the second direction above is no longer
// "every read/write method, full stop" - a read/write method no page calls is
// `ui:false` and drops OUT of the generated ACL. The rule below reads the
// flag and applies whichever half applies (info line + code just below).
//
// Gated on nothing: unlike check 8 below, this direction needs only the
// two JSON-shaped files already read in above. Check 8 is the OTHER
// direction - the ACL against what a page actually references.

const ACL_PATH = join(ROOT, 'packages', 'bm-ui', 'files', 'usr', 'share', 'rpcd', 'acl.d', 'bm-ui.json')

if (!existsSync(ACL_PATH)) {
  failures.push(`${rel(ACL_PATH)}: missing - nothing grants a router UI session any of the daemons' methods`)
} else {
  const aclFile = readJson(ACL_PATH)

  // ---- the whole document's shape, before a single grant is read ----------
  //
  // Everything below reads `aclFile['bm-ui'].read.ubus` and
  // `.write.ubus`; the golden test in tests/unit/openwrt-contract-gen.test.ts
  // asserts those two plus `description` and `read.uci`. Four fields of a
  // shipped rpcd ACL, and nothing at all about the rest of it - so any other
  // key sailed through the whole of `npm run check`. Planted and confirmed:
  // a `"file": { "/bin/sh": ["exec"] }` grant added to the read side, and
  // then an entire second top-level group granting `bm.wanbind reload` and
  // `lease` (the two methods D1 marks access:"none"), `"uci": ["*"]` on the
  // write side and `/etc/config/*` on the read side - both green, 669 tests
  // passed. rpcd reads every key of this file, so this gate has to as well:
  // an unknown key is refused by name rather than passed over, until
  // `gen.json.acl` turns the file into a generated one and a whole-document
  // diff replaces this.
  const ACL_GROUP = 'bm-ui'
  const ACL_GROUP_KEYS = new Set(['description', 'read', 'write'])
  const ACL_SIDE_KEYS = new Set(['ubus', 'uci'])
  for (const key of Object.keys(aclFile)) {
    if (key !== ACL_GROUP) {
      failures.push(
        `${rel(ACL_PATH)}: has a top-level ACL group "${key}" - this package ships exactly one, "${ACL_GROUP}", and rpcd hands out every group in the file`
      )
    }
  }
  for (const [key, value] of Object.entries(aclFile[ACL_GROUP] ?? {})) {
    if (!ACL_GROUP_KEYS.has(key)) {
      failures.push(
        `${rel(ACL_PATH)}: "${ACL_GROUP}" carries "${key}", which is not one of ${[...ACL_GROUP_KEYS].map((k) => `"${k}"`).join(', ')} - nothing in this gate or its golden test would look at it`
      )
      continue
    }
    if (key === 'description') continue
    for (const sideKey of Object.keys(value ?? {})) {
      if (!ACL_SIDE_KEYS.has(sideKey)) {
        failures.push(
          `${rel(ACL_PATH)}: "${ACL_GROUP}"."${key}" grants "${sideKey}", which is not "ubus" or "uci" - an exec/file/network grant here is a door this contract never describes`
        )
      }
    }
  }

  const grants = aclFile[ACL_GROUP] ?? {}
  const aclBucket = new Map() // "object method" -> 'read' | 'write'

  for (const side of ['read', 'write']) {
    for (const [objName, methodNames] of Object.entries(grants[side]?.ubus ?? {})) {
      for (const methodName of methodNames) {
        const key = `${objName} ${methodName}`
        if (aclBucket.has(key)) {
          failures.push(`${rel(ACL_PATH)}: grants ${objName} ${methodName} in both "read" and "write" - a method sits in exactly one bucket`)
          continue
        }
        aclBucket.set(key, side)
      }
    }
  }

  for (const [key, side] of aclBucket) {
    const [objName, methodName] = key.split(' ')
    const method = contractByObject[objName]?.methods?.[methodName]
    if (!method) {
      failures.push(`${rel(ACL_PATH)}: grants ${objName} ${methodName} in its "${side}" bucket, which packages/contract/${objName}.json does not carry`)
      continue
    }
    if (method.access !== side) {
      failures.push(
        `${rel(ACL_PATH)}: grants ${objName} ${methodName} in its "${side}" bucket, but packages/contract/${objName}.json says access:"${method.access}"`
      )
    }
  }

  // From `gen.json.acl` on, the ACL file above is GENERATED (`emitAcl`,
  // scripts/gen-contract.mjs) from `ui:true` methods only - a read/write
  // method no page calls keeps access:"read"/"write" (a real ACL bucket still
  // exists to hold it, D1's own invariant, check 6 below) but is `ui:false`
  // and so drops OUT of the generated file. The rule this loop
  // enforces therefore changes with the flag: while `gen.json.acl` is false,
  // "every read/write method is granted, full stop" is still what a
  // hand-written ACL owes the contract (kept below so this gate stays
  // correct if the flag is ever turned back off, module header - "An emitter
  // nobody can run"); once it is true, a method is granted, from the bucket
  // its `access` names, IF AND ONLY IF it is `ui:true` - `ui:false` is
  // granted from NEITHER bucket, the same way `access:"none"` already is.
  console.log(
    gen.acl
      ? 'info  check 2b: gen.json.acl is true - a read/write method is granted iff ui:true (a method no page calls stays out of the generated ACL on purpose)'
      : 'info  check 2b: gen.json.acl is false - every read/write method must be granted regardless of ui (the pre-generation rule)'
  )

  for (const obj of objects) {
    for (const [name, method] of Object.entries(obj.methods)) {
      const grantedSide = aclBucket.get(`${obj.object} ${name}`)
      if (method.access === 'none') {
        if (grantedSide) {
          failures.push(
            `${rel(ACL_PATH)}: grants ${obj.object} ${name} in its "${grantedSide}" bucket, but packages/contract/${obj.object}.json says access:"none"`
          )
        }
        continue
      }
      if (!gen.acl) {
        if (grantedSide !== method.access) {
          failures.push(
            `${rel(ACL_PATH)}: does not grant ${obj.object} ${name} from its "${method.access}" bucket - packages/contract/${obj.object}.json says access:"${method.access}"`
          )
        }
        continue
      }
      if (method.ui === true) {
        if (grantedSide !== method.access) {
          failures.push(
            `${rel(ACL_PATH)}: does not grant ${obj.object} ${name} from its "${method.access}" bucket, but packages/contract/${obj.object}.json says ui:true - gen.json.acl generates the ACL from ui:true methods, so this one belongs in it`
          )
        }
      } else if (grantedSide) {
        failures.push(
          `${rel(ACL_PATH)}: grants ${obj.object} ${name} in its "${grantedSide}" bucket, but packages/contract/${obj.object}.json says ui:false - gen.json.acl generates the ACL from ui:true methods only, so this grant should not exist`
        )
      }
    }
  }
}

// ===========================================================================
// 3. controller exports - skipped, out loud, per object gen.json.methods
//    does not enable yet (D174: the flag is per-object from T42 on)
// ===========================================================================

/** What one .uc file exports, by name - the same shape check-packages.mjs's
 * exportsOf() reads (`export const|let|function <name>`). */
function exportsOf(text) {
  const out = new Set()
  for (const m of text.matchAll(/^\s*export\s+(?:const|let|function)\s+([A-Za-z_$][\w$]*)/gm)) out.add(m[1])
  return out
}

/** Every package's own ucode tree, searched the way ucode itself resolves a
 * dotted import: dots to slashes under some package's /usr/share/ucode. */
function ucodeDirs() {
  return readdirSync(join(ROOT, 'packages'))
    .map((name) => join(ROOT, 'packages', name, 'files', 'usr', 'share', 'ucode'))
    .filter((dir) => existsSync(dir))
}

const methodsSkippedHere = objects.map((o) => o.object).filter((name) => !methodsEnabledHere.has(name))

if (methodsEnabledHere.size === 0) {
  console.log(
    'skip  controller export check (gen.json.methods enables no object - no controller exists for an object before the task that turns it on, packages/contract/README.md "controller")'
  )
} else {
  if (methodsSkippedHere.length > 0) {
    console.log(
      `skip  controller export check for ${methodsSkippedHere.join(', ')} (gen.json.methods does not enable ${methodsSkippedHere.length === 1 ? 'it' : 'them'} yet)`
    )
  }
  const dirs = ucodeDirs()
  for (const obj of objects) {
    if (!methodsEnabledHere.has(obj.object)) continue
    for (const [name, method] of Object.entries(obj.methods)) {
      if (method.controller.startsWith('pending:')) {
        failures.push(
          `packages/contract/${obj.object}.json: method ${name} controller is still "${method.controller}" - gen.json.methods enables ${obj.object}, so a placeholder can no longer stand in for it (packages/contract/README.md "controller")`
        )
        continue
      }
      const parts = method.controller.split('.')
      const exportName = parts.pop()
      const suffix = join(...parts) + '.uc'
      const target = dirs.map((dir) => join(dir, suffix)).find((one) => existsSync(one))
      if (!target) {
        failures.push(`packages/contract/${obj.object}.json: method ${name} controller "${method.controller}" names no file in any package's ucode tree`)
        continue
      }
      if (!exportsOf(readFileSync(target, 'utf8')).has(exportName)) {
        failures.push(`packages/contract/${obj.object}.json: method ${name} controller "${method.controller}" - ${rel(target)} does not export ${exportName}`)
      }
    }
  }
}

// ===========================================================================
// 4. baseline reply keys must still be in the contract's reply map
// ===========================================================================
//
// README.md "The recorded baseline": "every key in the baseline appears in
// that method's reply map. The reverse is allowed - a reply key the probe
// never reached is exactly what handTranscribed and an unreachable branch
// look like." So this half is baseline ⊆ contract.reply, one way only,
// checked against the contract - the hand-written statement of what a
// method emits today. That protects the CONTRACT from shrinking below the
// 2.5.0 anchor; it says nothing about whether a handler still actually
// answers what the anchor recorded, because both sides of it are files a
// person edits, and neither is ever produced by running a handler. Check 4b
// below is the other half: baseline ⊆ a fresh probe recording, when one is
// in the tree - real evidence, not the anchor read back at itself.
//
// Only TOP-LEVEL reply keys are ever recorded here - a key nested inside a
// reply's own object value (`tune_get`'s `values.conntrack_max`, say) is
// not - and a method counts as having answered a key if ANY branch the
// probe reached answered it, not only the branch a given call took; the
// probe deliberately calls some methods more than once, on different
// branches, for exactly that union (packages/ci/probes/contract/
// baseline_2_5_0.uc, packages/ci/fakes/probe.uc's recordReply()). So what
// this - and check 4b - protect is "top-level reply keys, unioned over the
// branches the probe reached", not a full reply-shape check across every
// path a handler can take.
//
// The anchor file is not trusted blindly either: the counts below are
// 2.5.0's own (D2 - 63 methods, 391 keys, 11 of them handTranscribed), and
// a baseline that records fewer than that is refused the same way a
// contract that shrinks below it is - gutting the anchor is exactly as
// wrong as gutting what it protects.

let baseline
try {
  baseline = readJson(join(CONTRACT_DIR, 'baseline', '2.5.0-replies.json'))
} catch (error) {
  failures.push(
    `packages/contract/baseline/2.5.0-replies.json: the 2.5.0 reply anchor (README.md "The recorded baseline") - ${error.message}; it is written by npm run packages:ucode under WSL, not hand-created`
  )
  baseline = {}
}

const BASELINE_OBJECTS = ['bm.agent', 'bm.wanbind', 'bm.pppoe']
const BASELINE_MIN_METHODS = 63
const BASELINE_MIN_KEYS = 391

/**
 * The verbs 2.5.0 answered and this release deliberately does not (T84, D3).
 *
 * `gen.json.cutover` alone would have done it - and would have turned every
 * check below into "a method the contract does not carry is fine now", which
 * is a gate with no teeth left: a method deleted by a typo in the contract
 * would pass exactly as a retirement does. So a retirement is NAMED. The three
 * checks that hold the contract against the 2.5.0 anchor - the baseline
 * recording, the frozen key list, and the aggregate floors - answer `info` for
 * a name on this list and still fail for every other absence.
 *
 * The list is only read when `cutover` is set: before 3.0.0 nothing may leave
 * at all, so a name written here early has no effect and the check that would
 * have caught it still does.
 */
function retiredMethods(gen) {
  const raw = gen?.retired
  const out = new Map()
  if (raw === undefined) return out
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    failures.push('packages/contract/gen.json: retired must be an object of object-name -> method-name[]')
    return out
  }
  for (const [objName, names] of Object.entries(raw)) {
    if (!BASELINE_OBJECTS.includes(objName)) {
      failures.push(
        `packages/contract/gen.json: retired names ${JSON.stringify(objName)}, which is not one of the contract objects (${BASELINE_OBJECTS.join(', ')})`
      )
      continue
    }
    if (!Array.isArray(names) || names.some((name) => typeof name !== 'string' || name.length === 0)) {
      failures.push(`packages/contract/gen.json: retired.${objName} must be an array of method names`)
      continue
    }
    for (const name of names) {
      if (contractByObject[objName]?.methods?.[name]) {
        failures.push(
          `packages/contract/gen.json: retired names ${objName} ${name}, but packages/contract/${objName}.json still carries it - a retired verb is one the contract has dropped`
        )
        continue
      }
      if (!out.has(objName)) out.set(objName, new Set())
      out.get(objName).add(name)
    }
  }
  return out
}

const RETIRED = retiredMethods(gen)
const isRetired = (objName, methodName) => Boolean(gen.cutover && RETIRED.get(objName)?.has(methodName))
const retiredSaid = []

for (const objName of BASELINE_OBJECTS) {
  if (!baseline[objName]) {
    failures.push(`packages/contract/baseline/2.5.0-replies.json: missing ${objName} entirely - the 2.5.0 anchor covers all three objects`)
  }
}

let handTranscribedMethods = 0
let handTranscribedKeys = 0
let baselineMethodCount = 0
let baselineKeyCount = 0
const handTranscribedNames = []

for (const [objName, methods] of Object.entries(baseline)) {
  const obj = contractByObject[objName]
  if (!obj) {
    failures.push(`packages/contract/baseline/2.5.0-replies.json: records ${objName}, which is not one of the contract's three objects`)
    continue
  }
  for (const [methodName, entry] of Object.entries(methods)) {
    baselineMethodCount += 1
    const method = obj.methods[methodName]
    if (!method) {
      if (isRetired(objName, methodName)) {
        // The anchor file is a recording of 2.5.0 and never shrinks, so its
        // keys still count toward the floors below - what 2.5.0 answered is
        // not less true for this release having stopped answering it.
        baselineKeyCount += (entry.keys ?? []).length
        retiredSaid.push(`${objName} ${methodName}`)
        continue
      }
      failures.push(`packages/contract/baseline/2.5.0-replies.json: records ${objName} ${methodName}, which packages/contract/${objName}.json does not carry`)
      continue
    }
    const entryKeys = entry.keys ?? []
    baselineKeyCount += entryKeys.length
    // A duplicate inside one `keys` array pays for a deletion somewhere else
    // in the aggregate floor below, and the floor was the only thing holding
    // it. Planted and confirmed: removing "ceiling" from bm.agent capacity
    // and duplicating "at" in the same array passed contract:check three
    // times, leaving "ceiling" unprotected with no WSL run and no handler
    // change. A recording is a set of names; a repeat is not evidence.
    if (new Set(entryKeys).size !== entryKeys.length) {
      const seen = new Set()
      const dupes = entryKeys.filter((k) => (seen.has(k) ? true : (seen.add(k), false)))
      failures.push(
        `packages/contract/baseline/2.5.0-replies.json: ${objName} ${methodName} lists ${[...new Set(dupes)].map((k) => `"${k}"`).join(', ')} more than once in "keys" - a recorded reply is a set of names`
      )
    }
    if (entryKeys.length === 0) {
      failures.push(`packages/contract/baseline/2.5.0-replies.json: ${objName} ${methodName} has an empty (or missing) "keys" array - a recorded method answered with at least one key`)
    }

    const replyKeys = new Set(Object.keys(method.reply ?? {}))
    const handTranscribed = entry.handTranscribed ?? []
    const entryKeySet = new Set(entryKeys)
    if (handTranscribed.length > 0) {
      handTranscribedMethods += 1
      handTranscribedKeys += handTranscribed.length
      handTranscribedNames.push(`${objName} ${methodName}`)
      if (!entry.source) {
        failures.push(`packages/contract/baseline/2.5.0-replies.json: ${objName} ${methodName} has handTranscribed keys but no "source" naming where they were read (D2)`)
      }
      for (const key of handTranscribed) {
        if (!entryKeySet.has(key)) {
          failures.push(
            `packages/contract/baseline/2.5.0-replies.json: ${objName} ${methodName} lists "${key}" in handTranscribed but not in keys - D2 folds handTranscribed keys into keys, so a key here has to be there too`
          )
        }
      }
    }

    for (const key of entryKeys) {
      if (replyKeys.has(key)) continue
      if (gen.cutover) continue // 3.0.0: the 2.5.0 floor no longer applies
      // Worded from neither side, because either can be the wrong one: the
      // baseline is written by the probe, the contract by hand, and naming
      // only the contract sent a reader to an untouched file. (Proven: a
      // "ceiling" -> "ceilingX" rename in the BASELINE alone was reported
      // three times as a failure of packages/contract/bm.agent.json.)
      failures.push(
        `packages/contract/baseline/2.5.0-replies.json records reply key "${key}" for ${objName} ${methodName}, which packages/contract/${objName}.json does not list in its reply map - ` +
          `one of the two is wrong (the baseline is written by the probe, the contract by hand), and a reply surface may not shrink before gen.json.cutover is set ` +
          `(packages/contract/README.md "The recorded baseline")`
      )
    }
  }
}

if (baselineMethodCount < BASELINE_MIN_METHODS) {
  failures.push(
    `packages/contract/baseline/2.5.0-replies.json: records only ${baselineMethodCount} method(s) - the 2.5.0 anchor recorded at least ${BASELINE_MIN_METHODS} (D2); a baseline may grow, never shrink below what 2.5.0 actually answered`
  )
}
if (baselineKeyCount < BASELINE_MIN_KEYS) {
  failures.push(
    `packages/contract/baseline/2.5.0-replies.json: records only ${baselineKeyCount} reply key(s) in total - the 2.5.0 anchor recorded at least ${BASELINE_MIN_KEYS} (D2)`
  )
}

if (retiredSaid.length) {
  console.log(
    `info  retired at the cut-over (gen.json.retired, T84): ${retiredSaid.join(', ')} - the 2.5.0 anchor still records ${
      retiredSaid.length === 1 ? 'it' : 'them'
    } and its keys still count toward the floors; every OTHER method the anchor names must still be in the contract`
  )
}

console.log(
  `info  reply-key baseline: ${handTranscribedMethods} method(s) / ${handTranscribedKeys} key(s) are handTranscribed -` +
    `a reading of the source (D2, each entry's own "source"), not a recording; held to the same top-level, ` +
    `branch-unioned membership rule above (${handTranscribedNames.join(', ') || 'none'})`
)

// ===========================================================================
// 4a. the frozen 2.5.0 reply-key NAMES - the part no machine may rewrite
// ===========================================================================
//
// Check 4 above compares the anchor with the contract, and the anchor's own
// floor is a COUNT: 63 methods, 391 keys. A count is exactly what a RENAME
// preserves. Planted end to end and confirmed green:
// `bindingsMaintained` -> `bindingsKept` in bm.wanbind's handler
// (`bm/wanbind/ctl/info.uc:246`), the same rename in `packages/contract/bm.wanbind.json`,
// `node scripts/gen-contract.mjs`, and the anchor re-recorded the way the
// probe writes it - `391 -> 391`, contract:check green three times, the
// whole of `npm run check` exit 0, 669 tests passed. Meanwhile
// `overview.js` and `bmwan.uc` still read `bindingsMaintained` and would
// render undefined. The gate's stated purpose - "the surface can never
// shrink silently" - did not hold, because nothing anywhere froze the NAMES.
//
// This file does. `2.5.0-replies.frozen.json` is object -> method -> the
// sorted key names 2.5.0 answered, and it is the one file under
// `packages/contract/` that no probe may write: `scripts/check-ucode.sh`
// refuses a `bm-fixture` name outside `ci/fixtures/` outright, so the only
// way it changes is a person changing it, in a diff, with a reason. Frozen
// keys are asserted into BOTH moving files - the anchor and the contract -
// so a rename has to be an argued deletion from here first.

let frozen
try {
  frozen = readJson(join(CONTRACT_DIR, 'baseline', '2.5.0-replies.frozen.json'))
} catch (error) {
  failures.push(
    `packages/contract/baseline/2.5.0-replies.frozen.json: the frozen 2.5.0 reply-key names - ${error.message}; it is checked in and hand-maintained, never written by a probe`
  )
  frozen = {}
}

let frozenKeyCount = 0
for (const [objName, methods] of Object.entries(frozen)) {
  const obj = contractByObject[objName]
  for (const [methodName, names] of Object.entries(methods)) {
    if (!Array.isArray(names) || names.length === 0) {
      failures.push(`packages/contract/baseline/2.5.0-replies.frozen.json: ${objName} ${methodName} is not a non-empty array of key names`)
      continue
    }
    frozenKeyCount += names.length
    const recorded = new Set(baseline?.[objName]?.[methodName]?.keys ?? [])
    const replied = new Set(Object.keys(obj?.methods?.[methodName]?.reply ?? {}))
    // A retired verb (T84) still has to agree with the anchor about what 2.5.0
    // answered - the loop below checks the frozen names against the RECORDING,
    // which is a fact about 2.5.0 and stays true - and is excused only the
    // half that reads this release's own reply map.
    const gone = !obj?.methods?.[methodName]
    if (gone && !isRetired(objName, methodName)) {
      failures.push(
        `packages/contract/${objName}.json: does not carry method ${methodName}, which 2.5.0 answered - baseline/2.5.0-replies.frozen.json froze ${names.length} of its reply keys`
      )
      continue
    }
    for (const key of names) {
      if (!recorded.has(key)) {
        failures.push(
          `packages/contract/baseline/2.5.0-replies.json: ${objName} ${methodName} no longer records reply key "${key}", which baseline/2.5.0-replies.frozen.json freezes for 2.5.0 - if the handler really renamed it, that is a surface change and the frozen file is where it has to be argued`
        )
      }
      if (gone || gen.cutover) continue // 3.0.0: the 2.5.0 floor no longer applies
      if (!replied.has(key)) {
        failures.push(
          `packages/contract/${objName}.json: method ${methodName} does not list reply key "${key}", which baseline/2.5.0-replies.frozen.json freezes for 2.5.0`
        )
      }
    }
  }
}

const FROZEN_MIN_KEYS = 391
if (frozenKeyCount < FROZEN_MIN_KEYS) {
  failures.push(
    `packages/contract/baseline/2.5.0-replies.frozen.json: freezes only ${frozenKeyCount} reply key name(s) - 2.5.0 answered ${FROZEN_MIN_KEYS} (D2), and this file is the floor the other two are measured against`
  )
}
console.log(
  `info  frozen 2.5.0 reply keys: ${frozenKeyCount} name(s) held into both the anchor and the contract - the one file here no probe writes`
)

// ===========================================================================
// 4b. the same reply keys, against a fresh probe recording when one exists
// ===========================================================================
//
// Check 4 is baseline ⊆ contract.reply - two files a person edits, neither
// ever produced by running a handler. `packages/ci/fixtures/replies-2.5.0.
// json` is: it is the fresh table `npm run packages:ucode` writes, under
// WSL, from an actual probe run (packages/ci/probes/contract/
// baseline_2_5_0.uc, packages/ci/fakes/probe.uc's recordReply()) - and it is
// never written over the committed anchor, which stays something only a
// person changes - true since the recording probe stopped emitting
// `bm-fixture contract/baseline/2.5.0-replies` and `check-ucode.sh` stopped
// letting a fixture name reach any directory but `packages/ci/fixtures/`.
// Before that it was a sentence this file asserted twice and the shell script
// contradicted on every run. When that recording is in the tree, baseline ⊆ recording
// is checked too: a key the anchor remembers 2.5.0 answering that the last
// WSL run did not see come back is a live regression in the daemon, not a
// stale contract - the one thing check 4 alone can never see, because both
// its files are hand-edited. When the recording is not there - a plain
// `node` run, or before anyone has run the probe under WSL - this says so
// out loud instead of quietly answering for a run that never happened.

const recordingPath = join(ROOT, 'packages', 'ci', 'fixtures', 'replies-2.5.0.json')

if (!existsSync(recordingPath)) {
  console.log(
    'skip  daemon-side reply keys not checked against a fresh recording (no packages/ci/fixtures/replies-2.5.0.json in the tree - run npm run packages:ucode under WSL, which is what packages/ci/probes/contract/baseline_2_5_0.uc writes it from)'
  )
} else {
  let recording
  try {
    recording = readJson(recordingPath)
  } catch (error) {
    failures.push(`packages/ci/fixtures/replies-2.5.0.json: ${error.message}`)
    recording = {}
  }
  let recordedMethodCount = 0
  let recordedKeyCount = 0
  for (const [objName, methods] of Object.entries(baseline)) {
    const recordedMethods = recording[objName] ?? {}
    for (const [methodName, entry] of Object.entries(methods)) {
      const recordedKeys = new Set(recordedMethods[methodName]?.keys ?? [])
      recordedMethodCount += 1
      recordedKeyCount += recordedKeys.size
      for (const key of entry.keys ?? []) {
        if (recordedKeys.has(key)) continue
        failures.push(
          `packages/ci/fixtures/replies-2.5.0.json: the last probe run did not record ${objName} ${methodName} answering "${key}", which packages/contract/baseline/2.5.0-replies.json says 2.5.0 answered - ` +
            `re-run the probe (packages/ci/probes/contract/baseline_2_5_0.uc) and check whether the daemon stopped emitting it or the probe stopped reaching that branch`
        )
      }
    }
  }
  console.log(
    `info  daemon-side reply keys checked against packages/ci/fixtures/replies-2.5.0.json - the last probe run recorded ` +
      `${recordedKeyCount} key(s) over ${recordedMethodCount} method(s) of the anchor`
  )
}

// ===========================================================================
// 4c. O85's own reply-recording fixture - the router side of check 4,
//     scoped to bm.agent, once view/ubus.uc exists to drive it (T42)
// ===========================================================================
//
// O85 asks for "a reply fixture so the gate goes red when the contract is
// forgotten." `packages/ci/probes/view/agent_ubus.uc` (WP-A5) serves
// `bm.agent.view.ubus`'s table on the fake bus and calls every method
// through it, recording each reply with `packages/ci/fakes/probe.uc`'s
// `recordReply` - the same primitive `baseline_2_5_0.uc` uses - and writes
// `packages/ci/fixtures/replies-agent.json`.
//
// ONE direction: recording ⊆ contract.reply. Proven against a real WSL run
// (this recording, once it existed) - it found 11 real gaps, exactly O85's
// point. The OTHER direction - every key the 2.5.0 baseline remembers a
// bm.agent method answering must still come back in THIS recording - is
// deliberately NOT checked here, even though it is 4b's own shape one
// section up. `agent_ubus.uc` exists to prove the CONTRACT has not drifted
// ahead of what the router answers, and it reaches most legacy methods on a
// light, refusal-side road to do that cheaply - it does not re-exercise the
// full 2.5.0 success-branch surface the way `baseline_2_5_0.uc` does. Tried
// once: holding the anchor to this fixture produced 34 failures, every one
// of them a coverage gap in `agent_ubus.uc`'s own fixture calls, not a real
// regression in what the router answers. The real check for "does the 2.5.0
// surface still come back" already exists and already covers `bm.agent`'s
// NEW view: `baseline_2_5_0.uc` has called through the `bm/agent.uc` shim
// (§3.1 - the legacy re-export `bm.agent.view.ubus.table()` sits behind)
// since T42, so check 4b's baseline ⊆ `replies-2.5.0.json` already holds the
// new router to the 2.5.0 floor. A second, weaker copy of that direction
// here would only ever repeat what 4b already found, through a fixture built
// for a narrower purpose.
//
// Read defensively rather than assuming one exact shape: `recordReply(null)`
// itself hands back a FLAT map (`"bm.agent.<method>": [keys...]`), which is
// what a probe that emits it directly (as WP-A6's own probe sketch, section 7
// of the T42 spec, shows) would write; `baseline_2_5_0.uc` instead reshapes
// that flat map into the NESTED, `{keys:[...]}`-wrapped shape this file's
// other reply-key checks read (`replies-2.5.0.json`, the committed anchor).
// Both are accepted here so this check works whichever shape the probe that
// actually exists turns out to write - see this task's final report for the
// discrepancy between the two spec sections that made this ambiguous.
function normalizeRecording(raw, objectName) {
  const out = new Map()
  const prefix = objectName + '.'
  for (const [key, value] of Object.entries(raw ?? {})) {
    if (key === objectName && value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [methodName, entry] of Object.entries(value)) {
        const keys = Array.isArray(entry) ? entry : Array.isArray(entry?.keys) ? entry.keys : null
        if (keys) out.set(methodName, new Set(keys))
      }
      continue
    }
    if (key.startsWith(prefix) && Array.isArray(value)) {
      out.set(key.slice(prefix.length), new Set(value))
    }
  }
  return out
}

// ONE OBJECT UNTIL T52, THREE NOW (T74 adds bm.status). `bm.pppoe`'s windowed
// `sessions` road - `limit`, `filter`, `sort` - had no reply-key recording
// anywhere: check 4/4a/4b read `packages/contract/baseline/2.5.0-replies.json`,
// and `probes/contract/baseline_2_5_0.uc` calls `sessions` only twice, both
// times `{id, scope, offset: 0}`. So the paging road could rename `sessions`
// to `rows` or drop `blind`/`read`/`complete`/`auditing` and no gate would
// notice. `probes/view/pppoe_ubus.uc` drives every one of those roads and
// asserts their keys BY VALUE; since T52 it also writes what came back, and
// this loop reads it beside `bm.agent`'s. A row here is per-object rather
// than a second copy of the block: the check is identical and the only
// differences are the object name, the fixture path and the probe that
// writes it.
//
// `bm.status` has no `export const methods = {` table and no 2.5.0 anchor at
// all - it did not exist in 2.5.0, and check 2's rpcd-script road above
// checks its ARGUMENT shape against the contract, not its reply keys. This
// recording, `packages/ci/probes/view/status.uc` (T74), is therefore the
// ONLY reply-key protection `bm.status` gets from anything in this file.
const replyRecordings = [
  { object: 'bm.agent', file: 'replies-agent.json', probe: 'packages/ci/probes/view/agent_ubus.uc', row: 'O85' },
  { object: 'bm.pppoe', file: 'replies-pppoe.json', probe: 'packages/ci/probes/view/pppoe_ubus.uc', row: 'O104' },
  { object: 'bm.wanbind', file: 'replies-wanbind.json', probe: 'packages/ci/probes/view/wanbind_ubus.uc', row: 'T64' },
  { object: 'bm.status', file: 'replies-status.json', probe: 'packages/ci/probes/view/status.uc', row: 'T74' },
]

for (const recording of replyRecordings) {
  const recordingPath = join(ROOT, 'packages', 'ci', 'fixtures', recording.file)

  if (!existsSync(recordingPath)) {
    console.log(
      `skip  ${recording.object} reply-key recording not checked against the contract (no packages/ci/fixtures/${recording.file} in the tree - run npm run packages:ucode under WSL, which is what ${recording.probe} writes it from, ${recording.row})`
    )
    continue
  }

  let recordedRaw
  try {
    recordedRaw = readJson(recordingPath)
  } catch (error) {
    failures.push(`packages/ci/fixtures/${recording.file}: ${error.message}`)
    recordedRaw = {}
  }
  const recorded = normalizeRecording(recordedRaw, recording.object)
  const contractObj = contractByObject[recording.object]

  let recordedMethodCount2 = 0
  let recordedKeyCount2 = 0
  for (const [methodName, keySet] of recorded) {
    recordedMethodCount2 += 1
    recordedKeyCount2 += keySet.size
    const method = contractObj?.methods?.[methodName]
    if (!method) {
      failures.push(`packages/ci/fixtures/${recording.file}: records ${recording.object} ${methodName}, which packages/contract/${recording.object}.json does not carry`)
      continue
    }
    const replyKeys = new Set(Object.keys(method.reply ?? {}))
    for (const key of keySet) {
      if (replyKeys.has(key)) continue
      failures.push(
        `packages/ci/fixtures/${recording.file}: ${recording.object} ${methodName} answered "${key}" (${recording.row}'s reply-recording fixture), which packages/contract/${recording.object}.json does not list in its reply map for that method - the router's real reply has drifted ahead of the contract, or the recording is wrong`
      )
    }
  }

  // Baseline ⊆ recording is deliberately NOT checked here - see this section's
  // header comment. It is check 4b's job, against `replies-2.5.0.json`, which
  // `baseline_2_5_0.uc` records by driving each view through its 2.5.0 shim.

  console.log(
    `info  ${recording.object} reply-key recording (${recording.row}): ${recordedMethodCount2} method(s) / ${recordedKeyCount2} key(s) checked from packages/ci/fixtures/${recording.file} against the contract`
  )
}

// The CLI baseline has no per-object reply map to check membership against -
// bmctl's `--json` output is not a ubus reply - so it carries no
// `handTranscribed` array of its own (README.md "The recorded baseline":
// "nothing here is hand-listed, so it carries neither the {keys} wrapper nor
// handTranscribed"). D5 assigns this file's one weak key to T04 to report
// instead: `lastUpdate` is reproduced from bmctl.uc's own lines rather than
// reached through its real dispatch branch, because loadfile()'s isolation
// hands the loaded program a private set of module instances this probe has
// no handle on (probes/contract/baseline_2_5_0_cli.uc:52-72).
let cliBaseline
try {
  cliBaseline = readJson(join(CONTRACT_DIR, 'baseline', '2.5.0-cli.json'))
} catch (error) {
  failures.push(
    `packages/contract/baseline/2.5.0-cli.json: the 2.5.0 CLI anchor (README.md "The recorded baseline") - ${error.message}; it is written by npm run packages:ucode under WSL, not hand-created`
  )
  cliBaseline = {}
}
const CLI_HAND_TRANSCRIBED = { 'bmctl info --json': ['lastUpdate'] }

for (const command of ['bmctl version --json', 'bmctl info --json']) {
  if (!Array.isArray(cliBaseline[command])) {
    failures.push(`packages/contract/baseline/2.5.0-cli.json: missing "${command}"`)
  }
}
for (const [command, keys] of Object.entries(CLI_HAND_TRANSCRIBED)) {
  const present = Array.isArray(cliBaseline[command]) ? cliBaseline[command] : []
  const missing = keys.filter((key) => !present.includes(key))
  if (missing.length > 0) {
    failures.push(`packages/contract/baseline/2.5.0-cli.json: "${command}" no longer records ${missing.join(', ')} (D5)`)
    continue
  }
  console.log(
    `info  packages/contract/baseline/2.5.0-cli.json "${command}": ${keys.join(', ')} - reassembled from bmctl.uc's own lines (D5), not a reading of its real dispatch branch; reported separately, not gated against a recording`
  )
}

// ===========================================================================
// 5. the four 2.5.0 controls: ui:true from the task whose page draws them
// ===========================================================================
//
// Every 2.5.0 control survives by name (design.md §6b) - Scaling
// (`tune_get`/`tune_set`/`capacity`), the pool page's Refresh from netifd
// (`reconcile`) and the monitor's toolbar (`reconcile`/`verify`/`flush`).
// Until T75 this held each method at `luci:true` outright. T75 retired the
// LuCI views, and the router UI's pages arrive one task at a time: a method
// held at `ui:true` with no page referencing it is a grant nobody uses, which
// check 8 refuses. So each control is `ui:true`, or listed in NOT_DRAWN_YET
// with the task whose page draws it. A listed control that is already
// `ui:true` is refused - its row has outlived its reason - and so is an
// unlisted one that is not. The list only shrinks; T81 expects it empty.

const NAMED_CONTROLS = [
  ['bm.agent', 'tune_get'],
  ['bm.agent', 'tune_set'],
  ['bm.agent', 'capacity'],
  ['bm.pppoe', 'reconcile'],
  ['bm.wanbind', 'reconcile'],
  ['bm.wanbind', 'verify'],
  ['bm.wanbind', 'flush']
]

const NOT_DRAWN_YET = new Map([])

for (const [objName, methodName] of NAMED_CONTROLS) {
  const key = `${objName} ${methodName}`
  const method = contractByObject[objName]?.methods?.[methodName]
  if (!method) {
    failures.push(`packages/contract/${objName}.json: ${methodName} is one of the four named 2.5.0 controls (design.md §6b) and is missing entirely`)
    continue
  }
  const task = NOT_DRAWN_YET.get(key)
  if (method.ui === true && task) {
    failures.push(
      `scripts/check-contract.mjs: NOT_DRAWN_YET still lists ${key} (${task}), but packages/contract/${objName}.json says ui:true - its page draws it now, so delete the row`
    )
  } else if (method.ui !== true && !task) {
    failures.push(
      `packages/contract/${objName}.json: method ${methodName} is ui:${method.ui} - it is one of the four named 2.5.0 controls (Scaling, flow offload, Refresh from netifd, the rules toolbar) that design.md §6b says survive by name, and NOT_DRAWN_YET names no task that draws it`
    )
  }
}
for (const key of NOT_DRAWN_YET.keys()) {
  if (!NAMED_CONTROLS.some(([objName, methodName]) => `${objName} ${methodName}` === key)) {
    failures.push(`scripts/check-contract.mjs: NOT_DRAWN_YET lists ${key}, which is not one of the named 2.5.0 controls`)
  }
}
if (NOT_DRAWN_YET.size > 0) {
  console.log(
    `info  check 5: ${NOT_DRAWN_YET.size} named 2.5.0 control(s) not drawn yet - ${[...NOT_DRAWN_YET].map(([key, task]) => `${key} (${task})`).join(', ')}`
  )
}

// ===========================================================================
// 6. Decisions.md D1's two invariants
// ===========================================================================

for (const obj of objects) {
  for (const [name, method] of Object.entries(obj.methods)) {
    if (method.access === 'none' && method.ui !== false) {
      failures.push(
        `packages/contract/${obj.object}.json: method ${name} has access:"none" but ui:${method.ui} - Decisions.md D1: access:"none" implies ui:false`
      )
    }
    if (method.ui === true && method.access !== 'read' && method.access !== 'write') {
      failures.push(
        `packages/contract/${obj.object}.json: method ${name} is ui:true but access:"${method.access}" - Decisions.md D1: ui:true implies the method sits in an ACL bucket ("read" or "write")`
      )
    }
  }
}

// ===========================================================================
// 7. the catalogue tie - enum LABELS against the router UI's vi.json
// ===========================================================================
//
// `vocab.gen.ts` (check 1 holds it to enums.json) marks every label with
// `N_()`, and `scripts/check-ui.mjs` holds the set of marked sentences equal
// to `vi.json`'s keys. This is the same fact read from the contract's side: a
// label added to `enums.json` without its catalogue entry is named here, in
// the gate that runs beside the contract edit, with the step that adds it.
// Read from enums.json directly rather than by re-parsing the generated file.
//
// Only a member with a LABEL is checked. A member with none reads as its own
// wire token (`label()` in `vocab.gen.ts`) and is no catalogue key - and since
// T76 decided O07 (every member a page shows gets a label) there is none left.

const VI_JSON = join(ROOT, 'packages', 'bm-ui', 'src', 'i18n', 'vi.json')
let viKeys = null
if (!existsSync(VI_JSON)) {
  failures.push(`${rel(VI_JSON)}: missing - the router UI's catalogue, which every enum label has to be a key of`)
} else {
  try {
    viKeys = new Set(Object.keys(readJson(VI_JSON)))
  } catch (error) {
    failures.push(`${rel(VI_JSON)}: is not valid JSON (${error.message})`)
  }
}

let labelCount = 0
let tokenFallbackCount = 0

for (const [enumName, entry] of Object.entries(enums.enums ?? {})) {
  for (const member of entry.members) {
    const label = entry.labels?.[member]?.label
    if (!label) {
      tokenFallbackCount += 1
      continue
    }
    labelCount += 1
    if (viKeys && !viKeys.has(label)) {
      failures.push(
        `${rel(VI_JSON)}: has no key "${label}" - packages/contract/enums.json ${enumName}.${member}'s label, which vocab.gen.ts marks for the catalogue; run npm run ui:i18n to add it`
      )
    }
  }
}

console.log(
  `info  enums.json: ${labelCount} label(s) checked against ${rel(VI_JSON)}, ${tokenFallbackCount} token-fallback member(s) skipped (a member with no label reads as its wire token and is no catalogue key)`
)

// ===========================================================================
// 8. ACL <-> router UI usage, both directions
// ===========================================================================
//
// design.md §6b: check 8 holds C (the contract's `ui:true` set, which check 1
// proves is exactly what the generated ACL grants) equal to U (what the pages
// reference) both ways. Decisions.md D7: reachable through a helper counts -
// and with a static reading that holds by construction, because a helper that
// names a client function is itself a reference. `packages/ci/ui/usage.mjs`
// resolves every identifier in `packages/bm-ui/src/**` (tests excluded)
// through the TypeScript checker, so an alias, a destructured name or a
// function passed as a value all land on the generated declaration they came
// from. Nothing is rendered.
//
// This is a different tie from check 2b above: 2b reads the ACL against the
// CONTRACT; this is the ACL against what a PAGE actually references.

if (!gen.acl) {
  console.log(
    'skip  ACL <-> router UI usage check (gen.json.acl is false - the ACL is not generated from ui:true yet, design.md §6b, Decisions.md D7)'
  )
} else {
  let uiUsage = null
  try {
    ;({ uiUsage } = await import('../packages/ci/ui/usage.mjs'))
  } catch (error) {
    failures.push(
      `packages/ci/ui/usage.mjs: could not be imported (${error.message}) - check 8 (ACL <-> router UI usage) cannot run without it`
    )
  }

  if (uiUsage) {
    let usage = null
    try {
      usage = uiUsage({ root: ROOT })
    } catch (error) {
      failures.push(`packages/ci/ui/usage.mjs: uiUsage() threw - ${error.message}`)
    }

    if (usage) {
      const { union = [], files = {}, problems = [] } = usage

      // A problem is a reference no static reading can resolve - a computed
      // `agent[name]`, or a namespace handed over whole - and is a FAIL on
      // its own, not folded into either direction below: what the reader
      // could not resolve is not "unused" or "uncovered", it is unknown.
      for (const problem of problems) failures.push(problem)

      // C: every contract method that is ui:true - the set check 1 already
      // proves the generated ACL grants, byte for byte. U: `union`, the set
      // `usage.mjs` proves some source file references.
      const C = new Set()
      for (const obj of objects) {
        for (const [name, method] of Object.entries(obj.methods)) {
          if (method.ui === true) C.add(`${obj.object} ${name}`)
        }
      }
      const U = new Set(union)

      // C \ U: a grant no page references - the ACL hands out a door nothing
      // opens.
      for (const key of C) {
        if (U.has(key)) continue
        const [objName, methodName] = key.split(' ')
        failures.push(
          `packages/contract/${objName}.json: ${objName} ${methodName} is ui:true, so the generated ACL grants it, but no router UI source references its client function - set ui:false, or add the page that calls it`
        )
      }

      // U \ C: a source references a method the ACL does not grant - one
      // FAIL per (file, reach) pair, so each file and each expression gets
      // its own line naming how it got there.
      for (const [file, entry] of Object.entries(files)) {
        for (const reach of entry.reaches ?? []) {
          const key = `${reach.object} ${reach.method}`
          if (C.has(key)) continue
          const method = contractByObject[reach.object]?.methods?.[reach.method]
          if (!method) {
            failures.push(
              `${file}:${reach.line} references ${reach.object} ${reach.method} (${reach.via}), which packages/contract/${reach.object}.json does not carry at all`
            )
          } else {
            failures.push(
              `${file}:${reach.line} references ${reach.object} ${reach.method} (${reach.via}), but packages/contract/${reach.object}.json says ui:false - the generated ACL does not grant it, so rpcd refuses the call (-32002); set ui:true and regenerate`
            )
          }
        }
      }

      console.log(
        `info  check 8: ${Object.keys(files).length} source file(s) read, ${U.size} method(s) referenced, ${C.size} ui:true method(s) in the contract`
      )
    }
  }
}

// ===========================================================================
// 9. O06 - every `when` entry has a violating-call recording, and vice versa
// ===========================================================================
//
// `when` (packages/contract/README.md "`when`") states a condition; nothing
// about its SHAPE proves the daemon actually enforces it. That is what
// `packages/ci/probes/contract/when.uc` (T42) is for: one call per condition
// that VIOLATES it, against the real (legacy) daemon tables, with the
// answer it got back, recorded under `"<object> <method> <arg>"`. When that
// recording is in the tree, this checks it both ways: every `when` entry has
// a recording proving the violation was refused (`reply.ok === false`), and
// every recording still names a `when` entry that exists - the second
// direction is what stops a condition deleted from the contract from
// leaving a recording that would otherwise pass forever with nothing left
// to prove.

const whenRecordingPath = join(ROOT, 'packages', 'ci', 'fixtures', 'contract-when.json')

if (!existsSync(whenRecordingPath)) {
  console.log(
    'skip  O06 `when` recording not checked (no packages/ci/fixtures/contract-when.json in the tree - run npm run packages:ucode under WSL, which is what packages/ci/probes/contract/when.uc writes it from)'
  )
} else {
  let whenRecording
  try {
    whenRecording = readJson(whenRecordingPath)
  } catch (error) {
    failures.push(`packages/ci/fixtures/contract-when.json: ${error.message}`)
    whenRecording = {}
  }

  const whenEntries = new Set() // "object method arg"
  for (const obj of objects) {
    for (const [methodName, method] of Object.entries(obj.methods)) {
      for (const argName of Object.keys(method.when ?? {})) {
        whenEntries.add(`${obj.object} ${methodName} ${argName}`)
      }
    }
  }

  for (const key of whenEntries) {
    const entry = whenRecording[key]
    if (!entry) {
      failures.push(
        `packages/ci/fixtures/contract-when.json: has no recording for "${key}" - this "when" entry has no proof the daemon actually refuses the violating call (packages/ci/probes/contract/when.uc, O06)`
      )
      continue
    }
    if (!entry.reply || entry.reply.ok !== false) {
      failures.push(
        `packages/ci/fixtures/contract-when.json: "${key}" recorded reply.ok = ${JSON.stringify(entry.reply?.ok)}, not false - the violating call this "when" entry describes was not actually refused`
      )
    }
  }

  for (const key of Object.keys(whenRecording)) {
    if (!whenEntries.has(key)) {
      failures.push(
        `packages/ci/fixtures/contract-when.json: records "${key}", which names no "when" entry in any contract - a condition deleted from the contract left this recording behind, or the key is misspelled`
      )
    }
  }

  console.log(
    `info  O06 \`when\` recordings: ${whenEntries.size} entry(ies) across the contract checked against packages/ci/fixtures/contract-when.json`
  )
}

// ===========================================================================

if (failures.length > 0) {
  for (const line of failures) console.error(`FAIL  ${line}`)
  console.error(`\n${failures.length} problem(s) in the contract.`)
  process.exit(1)
}

const methodCount = objects.reduce((sum, obj) => sum + Object.keys(obj.methods).length, 0)
console.log(`ok    contract: ${objects.length} object(s), ${methodCount} method(s), against the tree and the 2.5.0 baseline`)
