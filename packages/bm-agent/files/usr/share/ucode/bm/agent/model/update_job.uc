// What an update JOB is: the shape of the `update.json` record that has to
// survive a daemon restart, the ordered step list an apply runs through, and
// the fold that turns a persisted record plus a live job into what
// `update_status` answers.
//
// This file is NOT `bm/agent/ctl/update.uc`. It fetches nothing, verifies no
// signature, runs no `apk`, and writes no byte to `/etc/bm/state/`. The
// controller does every read and every write; everything here is total,
// pure, and answers the same thing twice in a row for the same arguments -
// which is the property a probe needs to hold a record still and ask it
// questions. Nothing below imports `bm.api.*`, calls `time()`, or reaches a
// filesystem, a uci cursor, or a child process, and nothing here should ever
// grow one of those - the day this file needs the clock or a file handle is
// the day a decision that belongs in the controller crept back into the
// model.
//
// PORTED FROM `bm/update.uc`, WHICH BECOMES A SHIM IN THIS SAME TASK. Every
// `bm/update.uc:NN` citation below names a line in the 2.5.0 body as it reads
// today, before that file is thinned to a shim over the two new files this
// task writes (`agent/ctl/update.uc` and this one). No gate can check a
// citation inside a `.uc` file, so if a line number below has drifted, the
// source at that path is the one to trust, not this comment.
//
// THE ORDER THIS FILE ENCODES IS [N3] FROM `packages/docs/architecture.md` §5.2,
// AND THE ORDER IS THE WHOLE POINT OF `STEPS` EXISTING AS DATA RATHER THAN AS
// A COMMENT SOMEWHERE:
//
//   blockers -> fetch manifest + .sig -> usign verify -> download each .apk ->
//   sha256 each against the hash in the SIGNED manifest -> arm the guard ->
//   copy the verified archives into /etc/bm/packages/staged AND write
//   update.json{state:'installing', ...}  <-- BEFORE apk runs
//   -> apk add (in the loop.task child) ->
//   migrate (bmctl migrate, a new process) -> bmctl version --json read-back
//   -> promote staged -> current, rotating current -> previous ->
//   update.json{state:'done'}
//
// `stage` happens before `apk`, which is a DELIBERATE reversal of 2.5.0's
// order and worth being explicit about. `bm/update.uc:403` calls `stash()`
// (which is this project's word for "copy the set that just got installed
// somewhere `rollback` can find it") only AFTER `apk add` at `:394` has
// already returned 0. That ordering is safe there because 2.5.0 has no
// restart-mid-update to survive: the whole `apply()` runs in one process from
// check to migrate. T38 introduces the case 2.5.0 never had - the process
// running `apk add` can itself be replaced and restarted by that very `apk
// add` (§7, the 2.5.0 -> 2.6.0 hop) - so a durable record has to exist BEFORE
// the step that might not return control to the process that started it.
// Writing `update.json{installing}` after staging the archives but before
// `apk add` is what makes `runtime/daemon.uc` (T43) able to find, on the
// other side of that restart, both a record that says an install was under
// way and the exact files it was installing.
//
// THE DANGEROUS PART OF THIS FILE IS `readRecord()`, AND IT SAYS SO AGAIN
// AT ITS OWN DEFINITION. A router that has been running since before 2.6.0
// has an `update.json` shaped like 2.5.0's `writeState('update', {at, from,
// to, packages, migrated})` (`bm/update.uc:426-432`) - five keys, no `state`.
// The FIRST 2.6.0 daemon to read that file must recognise it as a COMPLETED
// update and not as an unfinished one, or it will spend up to ten minutes of
// every boot waiting for an `apk` process that will never appear before
// finishing an install that finished weeks ago. Getting this backwards is
// invisible in every test that only ever hands `readRecord` a record THIS
// file wrote, which is exactly why the fixture that matters is one this file
// never produces.
//
// THE REFUTE RULE, AS THIS FILE APPLIES IT: an unread fact is `null`, never
// `0`, `false`, or `[]` (§4's second convention; `bm.lib.errors.uc`'s header;
// `bm.agent.model.snapshot_meta`'s `numberOf`, whose digit-string handling is
// copied below almost unchanged). The one place this file departs from that
// on purpose is `starting()`'s `at` and `jobId()`'s `at` - both read the
// CONTROLLER'S OWN CLOCK, handed in as an argument rather than read off a
// document somebody may have hand-edited, so a caller that passes anything
// but an int has a bug this file makes visible with a `0` rather than one it
// quietly hides. `bm.agent.model.snapshot_meta.idFor` draws the same line for
// the same reason and its docstring is where this one borrows the wording.
//
// A MODEL THAT CALLED `time()` COULD NOT BE PINNED BY A PROBE WITH A LITERAL
// - every function below that needs "now" takes it as an argument instead,
// which is `jobId`'s whole reason for existing as a function a caller can
// call with `at: 12345` and get the same string back every time.

import { isRefusal } from 'bm.lib.errors';
import { matchText as match } from 'bm.lib.pattern';
import { intOr, objectOr, text } from 'bm.lib.uci_values';

/** A job that has staged its archives and started `apk add`, but has not yet
 * been confirmed done or failed. `bm/update.uc` never wrote this state -
 * 2.5.0 has no restart to survive - so no router will ever have one of these
 * on disk from before 2.6.0; see `readRecord()` for what that means for a
 * record that HAS no `state` at all. */
export const STATE_INSTALLING = 'installing';

/** A job whose post-apk steps all completed: migration ran, the router's own
 * `bmctl version --json` was read back, and the staged set was promoted to
 * current. This is what every pre-2.6.0 `update.json` means too, whether or
 * not it says so. */
export const STATE_DONE = 'done';

/** A job that stopped before reaching `done` - a downloaded archive that did
 * not hash-match, an `apk add` that exited non-zero, anything the controller
 * gave up on. `failed()` is the only producer; the reason it stopped is a
 * SLUG in `reason`, never a sentence (see `failed()`). */
export const STATE_FAILED = 'failed';

// THE ELEVEN NAMED STEPS OF [N3], IN THE ORDER THEY RUN. Each name is what
// `update_status` answers in `step` while a live job is on it, and each is a
// point a caller can plan around - `resume()` (in the sibling ctl file) only
// ever re-enters at `STEP_MIGRATE`, because everything before `STEP_APK` is
// either idempotent-by-re-download or already done by the time a record
// naming this job exists on disk (the record itself is written at the
// `STEP_STAGE` boundary, one step before `STEP_APK` runs).
/** Step 1 of 11 [N3]: the state before this job's own network calls begin; the manifest blockers this label names are actually evaluated later, once `check()`'s fetch has returned. */
export const STEP_BLOCKERS = 'blockers';
/** Step 2 of 11 [N3]: fetching the release manifest and its `.sig`. */
export const STEP_FETCH    = 'fetch';
/** Step 3 of 11 [N3]: `usign` verifying the fetched manifest. */
export const STEP_VERIFY   = 'verify';
/** Step 4 of 11 [N3]: downloading each `.apk` the manifest names. */
export const STEP_DOWNLOAD = 'download';
/** Step 5 of 11 [N3]: sha256-checking each download against the hash the
 * SIGNED manifest gives it. */
export const STEP_SHA256   = 'sha256';
/** Step 6 of 11 [N3]: arming the guard, before anything lands on disk. */
export const STEP_GUARD    = 'guard';
/** Step 7 of 11 [N3]: copying the verified archives into
 * `/etc/bm/packages/staged` and writing `update.json{state:'installing'}` -
 * the durable record on the other side of a restart that `runtime/daemon.uc`
 * needs before `STEP_APK` runs, since that step's own process may itself be
 * replaced mid-run. */
export const STEP_STAGE    = 'stage';
/** Step 8 of 11 [N3]: running `apk add` in the loop.task child - the step
 * `resume()` (the sibling ctl file) re-enters AFTER, at `STEP_MIGRATE`,
 * because everything up to here is either idempotent-by-re-download or
 * already durable on disk by the time a record naming this job exists. */
export const STEP_APK      = 'apk';
/** Step 9 of 11 [N3]: running `bmctl migrate` in a new process - the step
 * `resume()` (the sibling ctl file) re-enters this job AT, on restart. */
export const STEP_MIGRATE  = 'migrate';
/** Step 10 of 11 [N3]: reading back this router's own `bmctl version --json`
 * to confirm what the migrate step above actually left running. */
export const STEP_VERSION  = 'version';
/** Step 11 of 11 [N3]: promoting staged to current, rotating current to
 * previous, and writing `update.json{state:'done'}`. */
export const STEP_PROMOTE  = 'promote';

/**
 * The [N3] order, as data.
 *
 * PRIVATE, AND `STEPS` BELOW IS A COPY OF IT. This used to be the exported
 * array itself, with `stepKnown()` testing against that array - so one
 * `push(updateJob.STEPS, 'anything')`, from anywhere in the process, made
 * `stepKnown('anything')` true in every importer at once, and a `step` a
 * caller invented would then reach `update_status` as a step of this job. The
 * header's argument for the single array - "nothing here walks it and pushes
 * onto it" - was true about THIS FILE and says nothing about any other, which
 * is the exact reading that cost `snapshot_meta.PACKAGES` a repair at T37 and
 * `api/uci_text.PACKAGES` one before that. Found at T38 by the probe agent,
 * which pinned it as a fact and named it as reachable.
 */
const ORDER = [
	STEP_BLOCKERS, STEP_FETCH, STEP_VERIFY, STEP_DOWNLOAD, STEP_SHA256,
	STEP_GUARD, STEP_STAGE, STEP_APK, STEP_MIGRATE, STEP_VERSION, STEP_PROMOTE
];

/** The eleven names, as a COPY built once at load - for a caller that wants to
 * print the order or count it. Anything that ASKS a question about a name uses
 * `stepKnown()` below, which reads the private array; growing this copy
 * changes no answer. */
export const STEPS = [ ...ORDER ];

/** The same, freshly copied per call, for a caller that walks the list -
 * `api/uci_text.packages` and `snapshot_meta.packages` settled on this shape
 * for the same reason. A `const` copy can be pushed into exactly once and
 * poison every walk after it. */
export function steps() {
	return [ ...ORDER ];
};

/**
 * The steps a resumed daemon re-runs, in the same relative order.
 *
 * THE BRIEF LEFT THIS FILE TO DECIDE HOW A CALLER TELLS A POST-APK STEP FROM
 * ANY OTHER, AND THIS IS THE CHOICE: A SECOND ORDERED CONST, MIRRORING
 * `STEPS` ITSELF, PLUS `postApkStep()` BELOW FOR A CALLER THAT ONLY WANTS THE
 * YES/NO. A second list rather than, say, an index cutoff (`STEPS` from
 * index 8 on) because the cutoff is a fact about the CURRENT eleven steps
 * that a later reordering of `STEPS` could silently break, where a named
 * second list stays correct by inspection - and because `agent/ctl/update.uc`
 * needs the three names on their own anyway, to build the loop that runs
 * `migrate` then reads `version` then `promote`s, not an index into a table
 * it would otherwise have to slice.
 *
 * `STEP_APK` IS DELIBERATELY NOT IN THIS LIST. The resume path (T43's
 * `runtime/daemon.uc`, not this file) does not re-run `apk add` - it WAITS
 * for any `apk` process already running to finish (`proc.processRunning`,
 * re-checked every 2 s, bounded at 10 minutes - the 2.5.0 -> 2.6.0 hop
 * restarts this very daemon inside that call, §7) and only then runs the
 * three steps named here. A `STEPS` slice that included `apk` would invite a
 * resume implementation to call `apk add` a second time on a package set
 * that may already be installing.
 */
const POST_APK_ORDER = [ STEP_MIGRATE, STEP_VERSION, STEP_PROMOTE ];

/** The three names, as a copy - private array, same reasoning as `STEPS`. */
export const POST_APK_STEPS = [ ...POST_APK_ORDER ];

/** The three, freshly copied per call. */
export function postApkSteps() {
	return [ ...POST_APK_ORDER ];
};

/** Whether `name` is one of the eleven steps above. Reads the PRIVATE array,
 * so a `push` into the exported copy changes no answer. */
export function stepKnown(name) {
	return (type(name) == 'string' && (name in ORDER)) ? true : false;
};

/** Whether `name` is one of the three a resumed daemon re-runs. Private array
 * again, same reason. */
export function postApkStep(name) {
	return (type(name) == 'string' && (name in POST_APK_ORDER)) ? true : false;
};

/**
 * `extra`'s own keys, copied into a fresh `{}`.
 *
 * `bm/lib/errors.uc:27-36`'s `fill`, copied rather than imported - that one is
 * private to its file, and `lib -> lib` would not reach it even if it were
 * exported. The reason to have one here at all is the reason that file does:
 * `finished()` and `failed()` must hand back a record of their own, never the
 * caller's `extra` object with a few keys bolted on, because a caller that
 * kept its own reference to `extra` after handing it here must not watch the
 * record on disk change out from under it.
 */
function fill(extra) {
	let out = {};

	if (type(extra) != 'object')
		return out;

	for (let key in extra)
		out[key] = extra[key];

	return out;
}

/**
 * An int out of a value that may have taken the long way here, or `null`.
 *
 * `bm.agent.model.snapshot_meta`'s private `numberOf` (`snapshot_meta.uc`,
 * O72) unchanged in its digit handling - bounded at 18 digits, the widest
 * decimal that cannot overflow a signed 64-bit int - and DIFFERENT in its
 * fallback. That file's 0 is a deliberate, documented exception: a snapshot
 * whose `at` cannot be read sorts as the oldest and prunes first, and 0 is
 * the value that produces that sort. Nothing here sorts by `at`, so there is
 * no ordering that needs a 0, and the general rule from §4 stands
 * unmodified: a value nobody could read is `null`, not the smallest possible
 * epoch.
 *
 * A WHOLE-NUMBER DOUBLE IS FORGIVEN TOO (O90) - the same widening
 * `bm.agent.model.manifest.highestSchema` applies to `configSchema` at O71,
 * and the identical test: `type(value) == 'double' && int(value) == value`.
 * `update.json` IS JSON, and `json()` hands back a `double` for any number
 * written with a decimal point whether or not the value itself is whole, so
 * `{ "at": 1757500000.0 }` is exactly as ordinary a way for a clock reading
 * to arrive as the bare int `1757500000` - reading `type() == 'int'` alone
 * treated it as unreadable, the same gap O71 closed for `configSchema`. Two
 * models of the same task must not answer the same shape two ways, so this
 * borrows `highestSchema`'s test rather than writing a new one that could
 * drift from it.
 *
 * THE ONE TEST DOES ALL THE REFUSING TOO, WITHOUT A SEPARATE RANGE CHECK.
 * `int(value) == value` is false for a FRACTIONAL double (`int(1757500000.5)`
 * is `1757500000`, which is not `1757500000.5`); for a double outside the
 * int64 range (measured directly against this build's `ucode`: `int()` of
 * one answers `0`, which is not the huge value that went in); and for a NaN
 * or an Infinity (`int()` of either also answers `0` here, and `0` is never
 * equal to a NaN - a NaN fails every comparison, including with itself - or
 * to an Infinity). All four still answer `null`.
 */
function numberOr(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double' && int(value) == value)
		return int(value);

	if (type(value) == 'string' && match(value, /^[0-9]{1,18}$/))
		return int(value);

	return null;
}

/**
 * The six keys that say WHICH update a record is about, read off `entry`
 * defensively and handed back as a fresh object.
 *
 * `finished()` and `failed()` both close out a record `starting()` opened,
 * and the closing record has to keep naming the same update - `entry` is
 * whatever the controller is holding (typically `starting()`'s own answer,
 * still in the same process, or `readRecord()`'s answer read back off disk),
 * and either way this reads it the same untrusting way `readRecord()` reads
 * the document on disk: a type check per key, `null` for anything that is
 * not the type promised.
 *
 * `packages` is COPIED, not passed through. `entry` may be the very object
 * `starting()` returned a moment ago in this same process - a caller that
 * later sorts a list built from that array must not find itself sorting the
 * array a record on disk is still holding a reference to.
 *
 * `direction` (O86) IS NOT A TYPE CHECK LIKE THE OTHER FIVE - there is only
 * one string this file ever writes there on purpose, so the test is "is it
 * exactly that string", the same closed-set reasoning `starting()` applies to
 * the same field. A closing record must keep naming the same DIRECTION the
 * opening one did, for the identical reason it must keep naming the same
 * `job`: `finished()`/`failed()` fill `extra` in first and this identity
 * after, so a caller cannot flip an installing rollback into a finished
 * update by handing `extra: {direction: 'update'}` to either.
 */
function identityOf(entry) {
	let one = objectOr(entry);

	return {
		at: (type(one.at) == 'int') ? one.at : null,
		from: (type(one.from) == 'string') ? one.from : null,
		to: (type(one.to) == 'string') ? one.to : null,
		packages: (type(one.packages) == 'array') ? [ ...one.packages ] : null,
		job: (type(one.job) == 'string') ? one.job : null,
		direction: (one.direction === 'rollback') ? 'rollback' : 'update'
	};
}

/**
 * A stable id for the update from `from` (today's release) to `to` (the
 * manifest's), given the controller's own clock reading.
 *
 * TAKES `at` AS AN ARGUMENT RATHER THAN CALLING `time()`, and that is not a
 * style preference: a model that reads the clock itself cannot be pinned by
 * a probe holding a literal still, the same reasoning
 * `bm.agent.model.snapshot_meta.idFor` gives for taking `at` the same way.
 * `at` that is not an int answers `0` here rather than `null` - this is the
 * controller's own `time()` reading passed straight through, not a document
 * somebody may have edited, so a caller that hands this anything else has a
 * bug that an `update-0-...` id makes visible rather than one a `null` would
 * quietly swallow.
 *
 * `to` that is not a non-empty string becomes the literal word `unknown`
 * rather than an empty segment, so two jobs that both failed to name a
 * target release do not collide on the same id - `update-1757000000-` and
 * `update-1757000000-` are the same string, `update-1757000000-unknown` and
 * itself is at least honest about not knowing.
 */
export function jobId(at, to) {
	let when = intOr(at, 0);
	let target = text(to);

	return sprintf('update-%d-%s', when, length(target) ? target : 'unknown');
};

/**
 * The record for a job that has just staged its archives and is about to run
 * `apk add`. This is what the controller writes to `/etc/bm/state/update.json`
 * at the `STEP_STAGE` boundary in [N3], BEFORE the apk step - see this file's
 * header for why that ordering exists at all.
 *
 * `fields` is `{at, from, to, packages, direction}` - the controller's clock
 * reading and what `check()` already found. `at` uses the same "controller's
 * own clock, so 0 rather than null on misuse" reasoning as `jobId()`; `from`/
 * `to` that are not non-empty strings become `null`, because unlike `at`
 * these ARE facts a caller might simply not have yet (`check()` answers
 * `current: null` for nothing parseable in a few of its own error paths) and
 * `null` is this project's word for that, never an empty string standing in
 * for it.
 *
 * `direction` IS `'update'` UNLESS `fields.direction` IS EXACTLY THE STRING
 * `'rollback'` (O86). This is `bm/agent/ctl/update.uc`'s `rollback()` writing
 * the same durable record `apply()` writes, distinguished by this one field
 * so `resume()` can tell which post-apk steps to run after a restart - no
 * new file, one state machine for two directions, the recommendation this
 * closes out in full. Anything else `fields.direction` might hold - absent,
 * `null`, a typo, a future third direction this file has never heard of - is
 * treated as `'update'` rather than refused outright, because `starting()`'s
 * whole contract is "never raise on a caller's mistake, make the mistake
 * visible instead" (the same reasoning `jobId()`'s `at: 0` and `to: 'unknown'`
 * already give), and `'update'` is the direction every record before O86
 * always meant.
 */
export function starting(fields) {
	let one = objectOr(fields);
	let at = intOr(one.at, 0);
	let to = text(one.to);
	let from = text(one.from);

	return {
		state: STATE_INSTALLING,
		at: at,
		from: length(from) ? from : null,
		to: length(to) ? to : null,
		packages: (type(one.packages) == 'array') ? [ ...one.packages ] : null,
		job: jobId(at, to),
		direction: (one.direction === 'rollback') ? 'rollback' : 'update'
	};
};

/**
 * The record for a job whose post-apk steps all finished: migrated, read
 * back, promoted.
 *
 * `entry` is the `installing` record this job started as (`starting()`'s
 * answer, or `readRecord()`'s reading of it back off disk after a restart);
 * its `at`/`from`/`to`/`packages`/`job` survive into the closed record
 * unchanged; `extra` is whatever else the controller learned finishing the
 * job - `migrated` (bool, whether `bmctl migrate` exited 0), `verified` (bool
 * or `null` when the version read-back could not be read), `running` (the
 * release the router now answers, or `null`) are the keys `bm/update.uc:452-
 * 455` already carries, and nothing here refuses a fourth key a later task
 * wants to add.
 *
 * `extra`'s keys are filled in FIRST and the five identity keys plus `state`
 * are written AFTER, so an `extra` that happened to carry its own `state` or
 * `job` cannot overwrite the ones this record is actually about - the same
 * ordering `bm.lib.errors.ok()` uses and for the same reason.
 */
export function finished(entry, extra) {
	let out = fill(extra);
	let id = identityOf(entry);

	out.state = STATE_DONE;
	for (let key in id)
		out[key] = id[key];

	return out;
};

/**
 * The record for a job that stopped before `done`.
 *
 * TAKES A SLUG, NOT A SENTENCE. `slug` lands in `reason`; the sentence a
 * person reads belongs in `extra.detail`. This is the house pattern for
 * every 2.5.0 reply that used to carry English in `reason` - T37's
 * `guard.uc`'s `finish()` names it explicitly: "the restore controller
 * answers the other way round (slug in `reason`, sentence in `detail`)" - and
 * it is the controller's job, not this file's, to put the sentence back into
 * `reason` for a wire reply and add `slug` beside it, the way `guard.uc:430-
 * 433` does. A blank or non-string `slug` becomes `no-reason-given`, the same
 * literal `bm.lib.errors.refusal` writes for the same situation, so a caller
 * checking either place for "nobody said why" checks one string either way.
 *
 * `extra` is filled in first for the same reason `finished()` fills it
 * first - a `detail`, a failed `step` name, anything else the controller
 * learned on the way down - and the identity keys plus `state` and `reason`
 * are written after, so none of it can relabel which update this was or
 * quietly turn a failure into a success.
 */
export function failed(entry, slug, extra) {
	let out = fill(extra);
	let id = identityOf(entry);
	let said = (type(slug) == 'string') ? trim(slug) : '';

	out.state = STATE_FAILED;
	out.reason = length(said) ? said : 'no-reason-given';

	for (let key in id)
		out[key] = id[key];

	return out;
};

/**
 * Whether `entry` names an update that started but has not been confirmed
 * done or failed - the question `runtime/daemon.uc` (T43) asks at start.
 *
 * `entry` IS WHAT `readRecord()` ANSWERED, never the raw value out of
 * `bm.api.state.read()` - `readRecord()` is where "I could not read this" and
 * "there is nothing here" both already became `null`, and this function's
 * only job is to answer `false` for anything that is not, unambiguously, an
 * object whose `state` is exactly `STATE_INSTALLING`. Anything else -
 * `null`, a string, an object with no `state`, an object whose `state` is
 * `STATE_DONE` or `STATE_FAILED` or something this file has never heard of -
 * answers `false`, because "I could not tell" and "there is nothing to
 * finish" have to be the same answer here: a daemon that treated "I could not
 * tell" as "yes, resume" is the daemon the whole header of this file warns
 * against.
 */
export function pending(entry) {
	return (type(entry) == 'object' && entry.state === STATE_INSTALLING) ? true : false;
};

/**
 * A value read back from `/etc/bm/state/update.json`, turned into a record
 * this file's other functions can use - or `null` when nothing here can say
 * what it means.
 *
 * THIS IS THE FUNCTION THE WHOLE HEADER WARNS ABOUT, so the reasoning is
 * repeated here rather than only above. `value` may be:
 *
 *   - `null`, meaning no update has ever been written on this router (or
 *     `bm.api.state.read` found nothing usable) - answers `null`;
 *   - a REFUSAL (`bm.lib.errors.isRefusal`), meaning `bm.api.state.read`
 *     declined the read itself (a bad state name) - not a record of
 *     anything an update did, so `null`;
 *   - a document with a `state` key that is none of the three this file
 *     knows - possibly a future release's word for a state this build has no
 *     code for - refused rather than guessed at, so `null`;
 *   - a document with a `state` key that IS one of the three - read
 *     straight through;
 *   - a document with NO `state` key at all. THIS IS THE 2.5.0 SHAPE
 *     (`bm/update.uc:426-432`: `{at, from, to, packages, migrated}`, nothing
 *     else) and 2.5.0 only ever wrote it once `apk add` had already
 *     succeeded (`:394` returns 0 before `:426` runs) - there is no
 *     "installing" concept in 2.5.0 at all. So a state-less document is read
 *     as `STATE_DONE`, on ONE condition: it has to actually look like that
 *     shape, meaning `from` and `to` both have to be real strings. A `{}` or
 *     a document truncated to nothing recognisable is NOT evidence of a
 *     completed update just because it also lacks a `state` key - it is
 *     evidence of nothing, and answers `null` rather than a confident `done`
 *     for a fact this file cannot actually see.
 *
 * `at` is read through `numberOr()`, which forgives two shapes that are not
 * a plain int: a hand-edited `"at": "1757500000"` the way `snapshot_meta`'s
 * does, and a whole-number double like `1757500000.0` the way
 * `manifest.highestSchema` forgives `configSchema` at O71 (O90) - `json()`
 * itself produces the second shape for an entirely ordinary number written
 * with a decimal point, so neither is a hand-edit gone wrong, both are ways
 * a real clock reading arrives. Every other key is a plain `type()` check
 * with `null` for anything else, `packages` copied fresh for the reason
 * `identityOf()` copies it. `reason`/`detail` are carried through for a
 * `STATE_FAILED` record and are `null` on every other one, since nothing
 * but `failed()` ever writes them.
 *
 * `direction` (O86) READS `'update'` FOR EVERY DOCUMENT THAT DOES NOT SAY
 * `'rollback'` IN SO MANY WORDS - which is exactly every record this file
 * could ever read before O86, the 2.5.0 shim's five-key document included:
 * that document was written by an `update`, never a `rollback` (2.5.0's
 * `rollback()` kept no record at all, the whole reason O86 exists), so
 * reading it as `'update'` is not a guess, it is the one fact this shape has
 * always meant. Only `bm/agent/ctl/update.uc`'s `rollback()` ever writes the
 * other word, and only from this task on.
 */
export function readRecord(value) {
	if (type(value) != 'object' || isRefusal(value))
		return null;

	let state = null;

	if (!exists(value, 'state')) {
		// The 2.5.0 shim: only a document that actually carries the two facts
		// a completed update always carries is read as one. Anything else
		// with NO `state` key is unreadable, not "done by default".
		//
		// NON-EMPTY, not merely `type() == 'string'`. `{from:'', to:''}` is
		// exactly as uninformative as `{}` and used to pass this gate as a
		// confirmed `done`, against this file's own convention - `starting()`
		// two functions up treats an empty string as no fact - so a record
		// whose two version strings had been blanked read as a completed
		// update to a version nobody could name. Found at T38 by the probe
		// agent.
		if (type(value.from) != 'string' || !length(value.from) ||
		    type(value.to) != 'string' || !length(value.to))
			return null;

		state = STATE_DONE;
	}
	else if (type(value.state) != 'string') {
		// A `state` KEY OF THE WRONG TYPE IS CORRUPTION, NOT A 2.5.0 RECORD,
		// and the two used to be one road. `{state: 1, from:'a', to:'b'}` fell
		// through to the shim above and read as `done`, because the test was
		// "is `state` a string" rather than "is there a `state` at all" - so a
		// document mangled by a half-written JSON write reported a completed
		// update instead of saying it could not be read. The header's own
		// promise is that an unrecognised state is refused rather than guessed
		// at; this makes it true of a state that is not even a word. Found at
		// T38 by the probe agent.
		return null;
	}
	else if (value.state != STATE_INSTALLING && value.state != STATE_DONE &&
	         value.state != STATE_FAILED) {
		return null;
	}
	else {
		state = value.state;
	}

	return {
		state: state,
		at: numberOr(value.at),
		from: (type(value.from) == 'string') ? value.from : null,
		to: (type(value.to) == 'string') ? value.to : null,
		packages: (type(value.packages) == 'array') ? [ ...value.packages ] : null,
		migrated: (type(value.migrated) == 'bool') ? value.migrated : null,
		job: (type(value.job) == 'string') ? value.job : null,
		direction: (value.direction === 'rollback') ? 'rollback' : 'update',
		// ONLY ON A FAILED RECORD, which is what the paragraph above always
		// claimed and what the code did not do. Nothing but `failed()` writes
		// these two, so a `done` record carrying them has been hand-edited or
		// mangled - and `statusOf()` forwards them straight to the wire, where
		// a failure sentence on a successful update is read by a person as a
		// failed one. Dropped rather than carried, and the state they belong
		// to is the one test. Found at T38 by the probe agent.
		reason: (state == STATE_FAILED && type(value.reason) == 'string') ? value.reason : null,
		detail: (state == STATE_FAILED && type(value.detail) == 'string') ? value.detail : null
	};
};

/**
 * The `update_status` reply: the persisted record folded with a live job's
 * `{state, step}`, when one is running.
 *
 * `entry` is `readRecord()`'s answer (or `null` - no update has ever run on
 * this router). `live` is whatever the controller's in-process job table
 * says about a job running RIGHT NOW (or `null` - nothing is running), and it
 * wins over the persisted record's `state` when both exist: the persisted
 * `installing` record and a live job usually agree, but only the live job
 * knows which STEP it is on, because a step name is never written to disk -
 * writing one for every step would mean a write per step instead of the one
 * write at `STEP_STAGE`, and the whole reason [N3] writes the record early is
 * to survive a restart, not to checkpoint every step of one.
 *
 * Answers `{state, step, from, to, packages, at, job, migrated, reason,
 * detail, direction}` always, with `null` for whichever half (record, live
 * job, or both) had nothing to say - callers that only ever read
 * `state`/`step` are unaffected by the rest being `null`, and a caller that
 * wants "what did the last update do" (2.5.0's `last()`, `bm/update.uc:
 * 464-467`) finds every one of its five original keys still here under the
 * same names.
 *
 * `direction` (O86) COMES FROM THE PERSISTED RECORD ONLY, exactly like
 * `from`/`to`/`job` beside it - never from `live`, which carries no direction
 * of its own (a live job's `{state, step}` says WHERE a walk is, not which
 * walk it is; that fact lives in the one durable record every walk writes
 * before it can be interrupted). `readRecord()` already normalised it to
 * `'update'` or `'rollback'`, so this reads it straight through the way it
 * reads `job` straight through - `null` only when there is no record at all,
 * the one state a caller must not read as "an update", the fold this
 * function's own header already draws for every other identity key.
 */
export function statusOf(entry, live) {
	let one = (type(entry) == 'object') ? entry : null;
	let job = (type(live) == 'object') ? live : null;

	// THE LIVE HALF IS CHECKED AGAINST THIS FILE'S OWN TABLES, not merely
	// against `type() == 'string'`. `live` reaches here from the thing
	// running the job, and whatever that thing believes it is doing goes
	// straight onto the wire as `update_status`: a `step` no reader can look
	// up in `STEPS`, or a `state` outside the three, is a reply that says
	// something and means nothing. A name outside the tables reads as
	// "nothing to say" instead, which is the one honest answer for it - and
	// the fix for a NEW step is to add it to `ORDER`, where the rest of this
	// file can see it too. Found at T38 by the probe agent.
	let state = null;

	if (job && type(job.state) == 'string' &&
	    (job.state == STATE_INSTALLING || job.state == STATE_DONE || job.state == STATE_FAILED))
		state = job.state;
	else if (one && type(one.state) == 'string')
		state = one.state;

	return {
		state: state,
		step: (job && stepKnown(job.step)) ? job.step : null,
		from: one ? one.from : null,
		to: one ? one.to : null,
		// COPIED, like every other place in this file that hands `packages`
		// back. It was the one that did not: `readRecord`, `identityOf` and
		// `starting` all build a fresh array and this handed out the record's
		// own, so a caller that sorted or appended to its own reply reordered
		// the record every later read of the same object would answer from.
		// Found at T38 by the probe agent.
		packages: (one && type(one.packages) == 'array') ? [ ...one.packages ] : null,
		at: one ? one.at : null,
		job: one ? one.job : null,
		migrated: one ? one.migrated : null,
		reason: one ? one.reason : null,
		detail: one ? one.detail : null,
		direction: one ? one.direction : null
	};
};
