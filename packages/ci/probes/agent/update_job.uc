// `bm.agent.model.update_job` read as an attacker, not as the author who just
// wrote it - T38-CONTRACT.md's brief for this file in full.
//
// Every function here is pure and total: no filesystem, no clock, no api, so
// every case below is a literal in and a literal out, held still long enough
// to be wrong on purpose. The one function worth the most attention is
// `readRecord()`, because it is the function that decides whether a document
// found on disk means "an install is half-finished, resume it" - and the one
// fixture that matters is the one the model's own writers never produce: a
// router that has been running since before 2.6.0, whose `update.json` has
// five keys and no `state` at all. If that ever reads as pending, the first
// 2.6.0 daemon to boot spends up to ten minutes waiting for an `apk` process
// that will never appear, to finish an update that finished weeks ago.
//
// THE REFUTE RULE, AS THIS PROBE APPLIES IT: an unread fact is `null`, never
// `0`, `false`, or `[]` - and where that matters, the assertion below checks
// `type()` of the field, not just its value, because `check(..., x, null)`
// would pass for a `0` under a looser comparison and `check(..., type(x),
// 'null')` cannot lie the same way (`check()` in `packages/ci/fakes/probe.uc`
// is itself type-aware for exactly this reason).
//
// Records returned here are never asserted whole against an object literal -
// `check()`'s comparison is `!=`, which does not do deep equality on objects,
// so every assertion below reads one field at a time, the way
// `bm.agent.model.snapshot_meta`'s probe reads one field of one row at a
// time through `fieldAt()`. `recField`/`recType`/`recArr` below are that
// idea applied to `readRecord()`, which is the one function in this file
// that may answer `null` - every other function here always answers an
// object, so their fields are read directly.

import {
	STATE_INSTALLING, STATE_DONE, STATE_FAILED,
	STEP_BLOCKERS, STEP_FETCH, STEP_VERIFY, STEP_DOWNLOAD, STEP_SHA256,
	STEP_GUARD, STEP_STAGE, STEP_APK, STEP_MIGRATE, STEP_VERSION, STEP_PROMOTE,
	STEPS, POST_APK_STEPS, steps, postApkSteps,
	stepKnown, postApkStep, jobId, starting, finished, failed, pending,
	readRecord, statusOf
} from 'bm.agent.model.update_job';

import { check, says, report } from 'probe';

/**
 * A field off `readRecord()`'s answer, or a marker string naming what the
 * answer actually was - so a case that unexpectedly comes back `null` reds
 * ONE assertion instead of raising on `null.field` and ending the probe
 * where it stands (`packages/ci/probes/model/bands.uc:38-42`'s reasoning; `snapshot_meta.uc`'s
 * `fieldAt`). The marker can never collide with a real field value, because
 * no field this file writes looks like `(not a record: ...)`.
 */
function recField(rec, key) {
	return (type(rec) == 'object') ? rec[key] : sprintf('(not a record: %s)', type(rec));
}

/** The TYPE of a field off `readRecord()`'s answer - `'null'` for a record
 * that never had the key, and also for a record that was not read at all,
 * which is exactly the pair the refute rule says must never be told apart
 * by value alone. */
function recType(rec, key) {
	let val = (type(rec) == 'object') ? rec[key] : null;
	let kind = type(val);

	// `type(null)` IS null, NOT THE STRING "null" (`ucode-src/lib.c:
	// 1342-1343`), so a bare `type()` here compares null against the literal
	// 'null' and reds every assertion that means "this field is absent" -
	// which is most of the refute-rule assertions in this file. Named rather
	// than worked around at sixteen call sites, because a probe that cannot
	// SAY "null" cannot assert the rule that a fact nobody read is null.
	return (kind === null) ? 'null' : kind;
}

/** An array field off `readRecord()`'s answer, joined to a string, or a
 * marker naming the type that showed up instead of an array. */
function recArr(rec, key) {
	let val = (type(rec) == 'object') ? rec[key] : null;
	return (type(val) == 'array') ? join(',', val) : sprintf('(%s)', type(val));
}

// -------------------------------------------------------------- the states

check('an installing job is called installing, not a word invented for this probe', STATE_INSTALLING, 'installing');
check('a finished job is called done', STATE_DONE, 'done');
check('a stopped job is called failed', STATE_FAILED, 'failed');

// ------------------------------------------------------------- the steps

check('blockers is the first step, before anything is fetched', STEP_BLOCKERS, 'blockers');
check('fetch names the manifest and signature step', STEP_FETCH, 'fetch');
check('verify names the usign step', STEP_VERIFY, 'verify');
check('download names the per-package fetch', STEP_DOWNLOAD, 'download');
check('sha256 names the per-package hash check', STEP_SHA256, 'sha256');
check('guard names the step that arms the confirm window', STEP_GUARD, 'guard');
check('stage is where update.json is written, one step before apk runs', STEP_STAGE, 'stage');
check('apk is the one step a resumed daemon must never repeat', STEP_APK, 'apk');
check('migrate is the first of the three post-apk steps', STEP_MIGRATE, 'migrate');
check('version is the read-back that runs after migrate', STEP_VERSION, 'version');
check('promote is the last step, swapping staged for current', STEP_PROMOTE, 'promote');

check('eleven steps, no more and no fewer', length(STEPS), 11);
check('the steps read back in the [N3] order, not alphabetical or some other ordering of the file',
	join(',', STEPS),
	'blockers,fetch,verify,download,sha256,guard,stage,apk,migrate,version,promote');

check('three of the eleven are what a resumed daemon repeats', length(POST_APK_STEPS), 3);
check('migrate, then version, then promote - the order a resume loop is built on',
	join(',', POST_APK_STEPS), 'migrate,version,promote');
check('apk is deliberately absent from the resume list, or a resumed daemon would reinstall a package set already installing',
	('apk' in POST_APK_STEPS), false);

// ---------------------------------------------------------------- stepKnown()

check('stage is a real step', stepKnown('stage'), true);
check('so is the last one, promote', stepKnown('promote'), true);
check('so is the first one, blockers', stepKnown('blockers'), true);
check('a step name spelled in capitals is a different string, not the same step', stepKnown('STAGE'), false);
check('rollback is a word this file has never used for a step', stepKnown('rollback'), false);
check('an empty string names no step', stepKnown(''), false);
check('a null names no step, and asking about it does not raise', stepKnown(null), false);
check('a number is not a step name even if nobody meant it to be one', stepKnown(42), false);

// -------------------------------------------------------------- postApkStep()

check('migrate is one of the three a resumed daemon repeats', postApkStep('migrate'), true);
check('so is version', postApkStep('version'), true);
check('so is promote', postApkStep('promote'), true);
check('apk itself is not - the resume path waits for it, it does not run it a second time', postApkStep('apk'), false);
check('stage runs long before apk and is not a resume step either', postApkStep('stage'), false);
check('a null is not a resume step, and asking about it does not raise', postApkStep(null), false);

// -------------------------------------------------------------------- jobId()

check('a real clock reading and a real target make an ordinary id',
	jobId(1757500000, '2.6.0'), 'update-1757500000-2.6.0');
check('a clock argument that is not an int reads as 0 - the bug this file makes visible rather than hides',
	jobId('soon', '2.6.0'), 'update-0-2.6.0');
check('a missing clock argument reads the same way', jobId(null, '2.6.0'), 'update-0-2.6.0');
check('a target that is null becomes the word unknown, not an empty segment',
	jobId(1757500000, null), 'update-1757500000-unknown');
check('an empty target becomes unknown too', jobId(1757500000, ''), 'update-1757500000-unknown');
check('a target made only of spaces is trimmed down to unknown as well',
	jobId(1757500000, '   '), 'update-1757500000-unknown');
check('a target that is not a string at all reads as unknown, never as the number itself',
	jobId(1757500000, 42), 'update-1757500000-unknown');
check('a genuine clock reading of zero and a clock argument this file could not read produce the identical id - the caller bug jobId exists to surface, not a router that booted in 1970',
	jobId(0, '2.6.0'), 'update-0-2.6.0');

// -------------------------------------------------------------------- starting()

let staged = starting({ at: 1757500000, from: '2.5.0', to: '2.6.0', packages: [ 'bm-agent', 'bm-core' ] });

check('a staged job starts life installing, nothing else', staged.state, 'installing');
check('the clock reading is kept exactly', staged.at, 1757500000);
check('from names the release this router is leaving', staged.from, '2.5.0');
check('to names the release it is going to', staged.to, '2.6.0');
check('the package list travels through in order', join(',', staged.packages), 'bm-agent,bm-core');
check('the job id is built from the same at and to, not recomputed differently', staged.job, 'update-1757500000-2.6.0');

let bareStart = starting(null);

check('nothing to start from still answers an installing record, not a raise', bareStart.state, 'installing');
check('an unreadable clock is 0 here too - the controller is the only caller, so a bad argument is a caller bug', bareStart.at, 0);
check('an absent from is null, never an empty string standing in for it', bareStart.from, null);
check('an absent to is null for the same reason', bareStart.to, null);
check('the type confirms it - an empty string and a null must never read the same here', recType(bareStart, 'from'), 'null');
check('no packages read as null, not as an empty list', bareStart.packages, null);
check('the job id is still built, from the 0 and the unknown target', bareStart.job, 'update-0-unknown');

let blankNames = starting({ at: 100, from: '', to: '   ' });

check('an empty from reads null, exactly like an absent one', blankNames.from, null);
check('a to made only of spaces reads null too, once trimmed', blankNames.to, null);

let wrongPackages = starting({ at: 100, from: 'a', to: 'b', packages: { name: 'a' } });

check('a packages value that is an object rather than an array reads null, not silently accepted', wrongPackages.packages, null);

let ignoresState = starting({ at: 1, from: 'a', to: 'b', state: 'done' });

check('a caller cannot sneak a different state past starting() through fields.state - it is not one of the six keys this function reads',
	ignoresState.state, 'installing');

let arrayFields = starting([ 'a', 'b' ]);

check('fields that arrived as an array rather than an object read as nothing, not as a raise', arrayFields.job, 'update-0-unknown');

let ownPackages = [ 'bm-agent', 'bm-core' ];
let leakStart = starting({ at: 1, from: 'a', to: 'b', packages: ownPackages });

push(leakStart.packages, 'injected');

check('the array a caller handed in is not the one starting() gave back - pushing onto the record must never grow the array the caller is still holding',
	join(',', ownPackages), 'bm-agent,bm-core');
check('the record own copy is the one that grew', join(',', leakStart.packages), 'bm-agent,bm-core,injected');

// ----------------------------------------------------------- starting(): direction (O86)

check('a staged job with no direction given at all starts life as an update, the direction every job meant before O86',
	staged.direction, 'update');

let stagedRollback = starting({ at: 1757500000, from: '2.6.0', to: 'previous', packages: [ 'bm-agent' ], direction: 'rollback' });

check('a caller that names rollback gets a record that says so', stagedRollback.direction, 'rollback');
check('everything else about a rollback record is built the ordinary way', stagedRollback.state, 'installing');

let bogusDirection = starting({ at: 1, from: 'a', to: 'b', direction: 'sideways' });

check('a direction this file has never heard of reads as update rather than being refused outright - the mistake is made visible, not raised on',
	bogusDirection.direction, 'update');

check('a direction spelled in capitals is not the one word this file recognises, and falls back to update too',
	starting({ at: 1, from: 'a', to: 'b', direction: 'ROLLBACK' }).direction, 'update');
check('a null direction is the same as none given', starting({ at: 1, from: 'a', to: 'b', direction: null }).direction, 'update');
check('a numeric direction reads as update as well - the test is "is it exactly the string", not "is it truthy"',
	starting({ at: 1, from: 'a', to: 'b', direction: 1 }).direction, 'update');

// -------------------------------------------------------------------- finished()

let startedFin = starting({ at: 1757500000, from: '2.5.0', to: '2.6.0', packages: [ 'bm-agent', 'bm-core' ] });
let done1 = finished(startedFin, { migrated: true, verified: true, running: '2.6.0' });

check('a finished job is marked done', done1.state, 'done');
check('the clock the job started at survives into the done record unchanged', done1.at, 1757500000);
check('from survives too', done1.from, '2.5.0');
check('to survives too', done1.to, '2.6.0');
check('the job id names the same job it started as', done1.job, 'update-1757500000-2.6.0');
check('the package list survives', join(',', done1.packages), 'bm-agent,bm-core');
check('migrated is carried through from what the controller learned finishing the job', done1.migrated, true);
check('so is verified', done1.verified, true);
check('so is the release the router now answers, running', done1.running, '2.6.0');

let hijack = finished(startedFin, { state: 'failed', job: 'made-up-job', at: 999, from: 'nothing', to: 'nowhere', packages: [ 'fake' ] });

check('an extra that tries to claim a different state loses - identity keys are written after extra is filled in, never before',
	hijack.state, 'done');
check('an extra cannot rename which job this record closes out', hijack.job, 'update-1757500000-2.6.0');
check('nor can it move the clock reading', hijack.at, 1757500000);
check('nor can it rewrite which release this update was from', hijack.from, '2.5.0');
check('nor which release it was to', hijack.to, '2.6.0');
check('nor swap in a different package list', join(',', hijack.packages), 'bm-agent,bm-core');
check('a job started with no direction closes as update, the same identity fold every other key gets',
	done1.direction, 'update');

let startedRollbackFin = starting({ at: 1757500000, from: '2.6.0', to: 'previous', packages: [ 'bm-agent' ], direction: 'rollback' });
let doneRollback = finished(startedRollbackFin, { migrated: false, running: '2.5.0', verified: true });

check('O86: a rollback job closes as done the same way an update does', doneRollback.state, 'done');
check('O86: and its direction survives into the closed record', doneRollback.direction, 'rollback');

let directionHijack = finished(startedRollbackFin, { direction: 'update' });

check('O86: an extra cannot relabel a rollback as an update either - direction is written after extra is filled in, exactly like job/at/from/to/packages',
	directionHijack.direction, 'rollback');

let noEntry = finished(null, { migrated: true });

check('a caller that hands finished() nothing to close out still gets a record, not a raise', noEntry.state, 'done');
check('its identity is all null rather than guessed at', noEntry.job, null);
check('extra still comes through even with nothing to identify the job by', noEntry.migrated, true);

let extraNotObject = finished(startedFin, 'oops');

check('an extra that is not an object at all is dropped rather than raising', extraNotObject.state, 'done');
check('the identity keys are unaffected by a malformed extra', extraNotObject.job, 'update-1757500000-2.6.0');

let packagesForLeak = [ 'p1' ];
let startedForLeak = starting({ at: 1, from: 'a', to: 'b', packages: packagesForLeak });
let closedForLeak = finished(startedForLeak, {});

push(closedForLeak.packages, 'p2');

check('the still-open installing record is not touched by an edit to the closed record own copy of packages',
	join(',', startedForLeak.packages), 'p1');
check('the closed record own copy is the one that grew', join(',', closedForLeak.packages), 'p1,p2');

// ---------------------------------------------------------------------- failed()

let startedFail = starting({ at: 1757500000, from: '2.5.0', to: '2.6.0', packages: [ 'bm-agent' ] });
let fail1 = failed(startedFail, 'sha256-mismatch', {
	detail: 'bm-agent did not hash-match the signed manifest',
	step: 'sha256'
});

check('a failed job is marked failed, not done', fail1.state, 'failed');
check('the reason is the slug, not the sentence', fail1.reason, 'sha256-mismatch');
check('the sentence a person reads lives in detail, never in reason', fail1.detail,
	'bm-agent did not hash-match the signed manifest');
check('a caller-supplied extra key travels through untouched', fail1.step, 'sha256');
check('identity survives a failure the same way it survives a success', fail1.job, 'update-1757500000-2.6.0');
check('so does the package list', join(',', fail1.packages), 'bm-agent');

let blankSlug = failed(startedFail, '', {});
check('a blank slug becomes the same literal an empty refusal writes everywhere else in this project',
	blankSlug.reason, 'no-reason-given');

let noSlug = failed(startedFail, null, {});
check('a slug that is not a string at all becomes the same literal', noSlug.reason, 'no-reason-given');

let spaceSlug = failed(startedFail, '   ', {});
check('a slug made only of spaces is blank once trimmed', spaceSlug.reason, 'no-reason-given');

let paddedSlug = failed(startedFail, '  sha256-mismatch  ', {});
check('a slug with padding around it is trimmed, not kept verbatim', paddedSlug.reason, 'sha256-mismatch');

let reasonHijack = failed(startedFail, 'sha256-mismatch', { reason: 'a story the extra tried to tell' });
check('an extra that carries its own reason loses to the actual slug - reason is written after extra is filled in, not before',
	reasonHijack.reason, 'sha256-mismatch');

let stateHijack = failed(startedFail, 'sha256-mismatch', { state: 'done' });
check('an extra cannot turn a failure into a success either', stateHijack.state, 'failed');

let identityHijack = failed(startedFail, 'sha256-mismatch', {
	job: 'made-up-job', at: 1, from: 'x', to: 'y', packages: [ 'z' ]
});
check('identity keys beat an extra here too', identityHijack.job, 'update-1757500000-2.6.0');
check('and the package list is the real one, not the one the extra tried to supply',
	join(',', identityHijack.packages), 'bm-agent');
check('a failed update closes as direction:update', fail1.direction, 'update');

let startedRollbackFail = starting({ at: 1757500000, from: '2.6.0', to: 'previous', packages: [ 'bm-agent' ], direction: 'rollback' });
let failedRollback = failed(startedRollbackFail, 'apk-add-failed', { detail: 'apk add exited 1 during rollback' });

check('O86: a rollback that stops before done is marked failed, not done', failedRollback.state, 'failed');
check('O86: and it keeps naming itself a rollback even in failure', failedRollback.direction, 'rollback');
check('O86: an extra cannot relabel a failed rollback as an update either',
	failed(startedRollbackFail, 'x', { direction: 'update' }).direction, 'rollback');

// --------------------------------------------------------------------- pending()

check('nothing on disk is not a pending install', pending(null), false);
check('an empty object names no state and is not pending', pending({}), false);
check('a real installing record is pending', pending({ state: 'installing' }), true);
check('a done record is not pending', pending({ state: 'done' }), false);
check('a failed record is not pending', pending({ state: 'failed' }), false);
check('case matters - a differently-cased spelling of installing is not recognised', pending({ state: 'INSTALLING' }), false);
check('a bare string is not an object and is not pending', pending('installing'), false);
check('a number is not pending', pending(42), false);
check('an array is not an object either, and is not pending', pending([ 'installing' ]), false);
check('a bool is not pending', pending(true), false);
check('nothing read at all reads as nothing to finish, not as a guess', pending(readRecord(null)), false);

// THE HEADLINE CASE THE WHOLE FILE HEADER EXISTS FOR. A router running since
// before 2.6.0 has an update.json shaped like `{at, from, to, packages,
// migrated}` with no `state` key - 2.5.0 only ever wrote this once `apk add`
// had already succeeded. Getting this backwards means the first 2.6.0 daemon
// to boot waits up to ten minutes for an apk process that will never appear.
let legacyDone = readRecord({
	at: 1757000000, from: '2.5.0', to: '2.6.0',
	packages: [ 'bm-agent', 'bm-core', 'bm-pppoe-pool' ], migrated: true
});

check('a router running since before 2.6.0 has an update.json with no state key at all, and it must read as a completed update, not an unfinished one',
	recField(legacyDone, 'state'), 'done');
check('and it must never be pending - the first 2.6.0 daemon to boot must not wait for an apk process that will never appear, to finish an update that finished weeks ago',
	pending(legacyDone), false);
check('O86: and it reads as direction:update - 2.5.0 never rolled back this way, so the shape this file has always meant update is the one fact it can still be trusted for',
	recField(legacyDone, 'direction'), 'update');

// ------------------------------------------------------------------- readRecord()
// depth over breadth: this is the function the header calls the most
// dangerous in the file, and it is where a mutation is most likely to hide.

// -- structurally wrong input: none of these are a document at all --

check('null means nothing has ever been written here', readRecord(null), null);
check('a refusal from the state reader is not a record of anything an update did',
	readRecord({ ok: false, reason: 'bad-name' }), null);
check('an empty object carries no state and no from/to either - it is evidence of nothing, not evidence of a completed update',
	readRecord({}), null);
check('an array is not the document shape this file reads at all', readRecord([ 'installing' ]), null);
check('a bare string is not a record', readRecord('installing'), null);
check('a bare int is not a record', readRecord(42), null);
check('a bare bool is not a record', readRecord(true), null);

// -- the state key, when it is a string this file recognises or is not --

let liveInstalling = readRecord({
	state: 'installing', from: '2.6.0-candidate', to: '2.6.0',
	at: 1757500000, packages: [ 'bm-agent' ], job: 'update-1757500000-2.6.0'
});

check('a genuine 2.6.0 installing record reads as installing', recField(liveInstalling, 'state'), 'installing');
check('and it is pending', pending(liveInstalling), true);

check('a state this build has never heard of is refused, not guessed at',
	readRecord({ state: 'rolled-back', from: 'a', to: 'b' }), null);
check('a differently-cased spelling of installing is refused the same way, not folded to the spelling this file knows',
	readRecord({ state: 'INSTALLING', from: 'a', to: 'b' }), null);
check('an empty string is not a state this file recognises either',
	readRecord({ state: '', from: 'a', to: 'b' }), null);

// PINNED AS THE REPAIR, and it was pinned as a defect until the T38 verify
// read this probe. `readRecord()` tested `type(value.state) == 'string'` and
// treated anything else - an int, a bool, an object, an array - exactly the
// same as NO state key at all, which sent it down the 2.5.0 shim and read a
// corrupted record as a silently COMPLETED update. The two are not the same
// document: one is a router that predates 2.6.0, the other is a record that
// lost its state to a bug somewhere else. The test is now "is there a
// `state` key at all" (`exists`), and a key that is present and unreadable
// takes the refusal the header always promised it would.
check('a state key that is an int, not a string, is a record that lost its state - refused, never read as a completed update',
	readRecord({ state: 1, from: 'a', to: 'b' }), null);
check('the same for a bool state', readRecord({ state: true, from: 'a', to: 'b' }), null);
check('and for an object state', readRecord({ state: {}, from: 'a', to: 'b' }), null);
check('and for an array state', readRecord({ state: [], from: 'a', to: 'b' }), null);

check('an ok:true envelope is not a refusal - odd input, but it still reads by its own state key',
	recField(readRecord({ ok: true, state: 'installing' }), 'state'), 'installing');
check('a refusal answers null even when it happens to carry a state-shaped key of its own - the refusal check runs first',
	readRecord({ ok: false, reason: 'bad-name', state: 'installing' }), null);

// -- the 2.5.0 shim: from/to must be strings, but "must be strings" is not
// the same test as "must actually name something" --

check('from missing entirely is not the 2.5.0 shape - refused, not guessed at', readRecord({ to: '2.6.0' }), null);
check('to missing entirely is refused the same way', readRecord({ from: '2.5.0' }), null);
check('a from that arrived as a number rather than a string is not a string, and the record is refused',
	readRecord({ from: 250, to: '2.6.0' }), null);
check('a to that arrived as a number is refused the same way', readRecord({ from: '2.5.0', to: 260 }), null);

let bareLegacy = readRecord({ from: '2.5.0', to: '2.6.0' });

check('the plain two-key legacy shape is still read as done - migrated and packages are not required to recognise it',
	recField(bareLegacy, 'state'), 'done');
check('at is null when the legacy document never had one', recType(bareLegacy, 'at'), 'null');
check('packages is null when the legacy document never had any', recType(bareLegacy, 'packages'), 'null');
check('migrated is null when the legacy document never said', recType(bareLegacy, 'migrated'), 'null');

let installingBare = readRecord({ state: 'installing' });

check('an installing record needs no from/to to be believed - the shim check only runs when state is absent',
	recField(installingBare, 'state'), 'installing');
check('pending on it is still true, even with nothing else known', pending(installingBare), true);
check('from is null rather than the whole record being refused', recType(installingBare, 'from'), 'null');

// PINNED AS THE REPAIR, the second the T38 verify took off this probe. The
// shim used to check only that from/to were STRINGS, never that they named
// anything: `{}` correctly read null as "evidence of nothing", and
// `{from:'', to:''}` - exactly as uninformative - read as a confirmed done
// update to a version nobody could name, because an empty string satisfies
// `type(value.from) == 'string'`. `starting()` two functions up had already
// settled the convention (`length(from) ? from : null`); the shim now
// applies the same rule to the two keys it exists to test.
let bothEmpty = readRecord({ from: '', to: '' });

check('two empty strings are as uninformative as an empty object and are refused the same way',
	bothEmpty, null);

let oneEmpty = readRecord({ from: '2.5.0', to: '' });

check('one real release name and one empty string is still not the 2.5.0 shape',
	oneEmpty, null);
check('and the shape it IS is still read - two real names, nothing else needed',
	recField(readRecord({ from: '2.5.0', to: '2.6.0' }), 'state'), 'done');

// -- numberOr() through at: the digit-string forgiveness copied from
// snapshot_meta, and (O90) the whole-number-double forgiveness copied from
// manifest.highestSchema - and where each stops forgiving --

check('an at that already arrived as an int is kept exactly',
	recField(readRecord({ state: 'done', from: 'a', to: 'b', at: 1757500000 }), 'at'), 1757500000);
check('a hand-edited at that arrived as a digit string is still read as the number it names',
	recField(readRecord({ state: 'done', from: 'a', to: 'b', at: '1757500000' }), 'at'), 1757500000);
check('a digit string with a leading zero reads as the number it spells',
	recField(readRecord({ state: 'done', from: 'a', to: 'b', at: '007' }), 'at'), 7);
check('a digit string nineteen digits long is past the eighteen-digit bound and is not read as a number at all',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: '1234567890123456789' }), 'at'), 'null');
check('a negative number written as text is not a digit string and is not read',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: '-100' }), 'at'), 'null');
check('a decimal written as text is not a digit string either',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: '100.5' }), 'at'), 'null');
check('a bool where a clock reading belongs is not a number', recType(readRecord({ state: 'done', from: 'a', to: 'b', at: true }), 'at'), 'null');
check('a clock reading of exactly zero is kept as the real int it is, not nulled as if it were unread',
	recField(readRecord({ state: 'done', from: 'a', to: 'b', at: 0 }), 'at'), 0);

// O90: `json()` hands back a `double` for a number written with a decimal
// point whether or not the value itself is whole, and `{ "at": 1757500000.0 }`
// is exactly that - an ordinary clock reading, not a hand-edit. `numberOr`
// now forgives it the same way `manifest.highestSchema` forgives a whole
// `configSchema` written as `3.0` (O71), so the two models of one task
// answer this shape the same way.
check('a whole-number double is forgiven and read as the int it names, the same shape manifest.highestSchema forgives at O71',
	recField(readRecord({ state: 'done', from: 'a', to: 'b', at: 1757500000.0 }), 'at'), 1757500000);
check('the type confirms it came back as a real int, not left as a double',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: 1757500000.0 }), 'at'), 'int');
check('a whole-number double of exactly zero is kept as 0, not nulled as if it were unread',
	recField(readRecord({ state: 'done', from: 'a', to: 'b', at: 0.0 }), 'at'), 0);
check('a FRACTIONAL double still is not read as a number here - the widening forgives whole numbers, not any double',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: 100.5 }), 'at'), 'null');
check('a double outside the int64 range is not read either - it is not a whole number this build can represent as an int',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: 9223372036854775808.0 }), 'at'), 'null');
check('Infinity is not a whole number in range and is not read as one',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: Infinity }), 'at'), 'null');
check('NaN is not a whole number either, and asking about it does not raise',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', at: NaN }), 'at'), 'null');

// -- packages: array or nothing, and copied, never shared --

check('a real package list is copied through', recArr(readRecord({ state: 'done', from: 'a', to: 'b', packages: [ 'bm-agent', 'bm-core' ] }), 'packages'), 'bm-agent,bm-core');
check('packages that arrived as an object rather than an array read null, not silently accepted',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', packages: { name: 'bm-agent' } }), 'packages'), 'null');
check('packages that arrived as a string read null too',
	recType(readRecord({ state: 'done', from: 'a', to: 'b', packages: 'bm-agent' }), 'packages'), 'null');

let sourcePackages = [ 'bm-agent' ];
let readBack = readRecord({ state: 'installing', from: 'a', to: 'b', packages: sourcePackages });

push(readBack.packages, 'injected');

check('readRecord copies packages rather than handing back the array the caller passed in - the source array is untouched by an edit to the record',
	join(',', sourcePackages), 'bm-agent');

// -- migrated: a bool or nothing, never a bool-shaped value that is not one --

check('migrated true is read as the bool it is', recField(readRecord({ from: 'a', to: 'b', migrated: true }), 'migrated'), true);
check('migrated false is kept as false, not folded into null - the refute rule is about unread facts, not about falsy ones',
	recField(readRecord({ from: 'a', to: 'b', migrated: false }), 'migrated'), false);
check('the type confirms false was actually read as a bool, not as the absence of one',
	recType(readRecord({ from: 'a', to: 'b', migrated: false }), 'migrated'), 'bool');
check('a migrated written as the string true is not a bool and is not forgiven',
	recType(readRecord({ from: 'a', to: 'b', migrated: 'true' }), 'migrated'), 'null');
check('a migrated written as 1 is not a bool either', recType(readRecord({ from: 'a', to: 'b', migrated: 1 }), 'migrated'), 'null');

// -- job: a string or nothing --

check('a job id already on disk is carried through unchanged',
	recField(readRecord({ state: 'installing', job: 'update-1757500000-2.6.0' }), 'job'), 'update-1757500000-2.6.0');
check('a job that is not a string reads null, not coerced into one',
	recType(readRecord({ state: 'installing', job: 42 }), 'job'), 'null');

// -- direction (O86): update unless the document says rollback in so many words --

check('a 2.6.0 record with no direction key reads as update, same as the 2.5.0 shim',
	recField(readRecord({ state: 'installing', from: 'a', to: 'b' }), 'direction'), 'update');
check('a record that names rollback in so many words reads that way',
	recField(readRecord({ state: 'installing', from: 'a', to: 'previous', direction: 'rollback' }), 'direction'), 'rollback');
check('a direction this build has never heard of is not refused outright - it reads as update, the word every record before O86 always meant',
	recField(readRecord({ state: 'installing', from: 'a', to: 'b', direction: 'sideways' }), 'direction'), 'update');
check('a direction that is not a string at all reads as update too',
	recField(readRecord({ state: 'installing', from: 'a', to: 'b', direction: 7 }), 'direction'), 'update');
check('a failed rollback record keeps naming itself a rollback',
	recField(readRecord({ state: 'failed', from: 'a', to: 'previous', direction: 'rollback', reason: 'apk-add-failed' }), 'direction'), 'rollback');
check('and a done rollback record does too',
	recField(readRecord({ state: 'done', from: 'a', to: 'previous', direction: 'rollback' }), 'direction'), 'rollback');

// PINNED AS THE REPAIR. The header always said reason/detail are "null on
// every other one, since nothing but failed() ever writes them" - a claim
// about what THIS FILE'S OWN WRITERS do, which readRecord() did not enforce:
// it copied both off any record carrying them as strings, whatever its
// state, and `statusOf()` passed them to the wire. A hand-edited or stray
// `update.json{state:'done', reason:'...'}` therefore put a failure sentence
// on a record this file was about to call successful, where a person reads
// it as a failed update. The state is now the test.
let doneWithReason = readRecord({
	state: 'done', from: 'a', to: 'b',
	reason: 'apk exited non-zero', detail: 'the child process was killed'
});

check('a done record cannot carry a failure reason nobody asked it to have',
	recType(doneWithReason, 'reason'), 'null');
check('nor the sentence that goes with it', recType(doneWithReason, 'detail'), 'null');
check('and the record is still read - the two stray keys are dropped, not the whole document',
	recField(doneWithReason, 'state'), 'done');

let reallyFailed = readRecord({
	state: 'failed', from: 'a', to: 'b',
	reason: 'apk-add-failed', detail: 'apk add exited 1'
});

check('a FAILED record keeps its slug, which is the one state that writes one',
	recField(reallyFailed, 'reason'), 'apk-add-failed');
check('and its sentence', recField(reallyFailed, 'detail'), 'apk add exited 1');

// ------------------------------------------------------------------- statusOf()

let bothNull = statusOf(null, null);

check('nothing persisted and nothing running answers state null, not a guess', bothNull.state, null);
check('step is null too - a step is never written to disk', bothNull.step, null);
check('every other field is null when there is nothing to say', bothNull.from, null);
check('O86: direction is null too - with no record there is no direction to report, never a default of update',
	bothNull.direction, null);

let entryOnly = readRecord({
	state: 'done', from: '2.5.0', to: '2.6.0', at: 1757000000,
	job: 'update-1757000000-2.6.0', packages: [ 'bm-agent' ], migrated: true
});
let entryOnlyStatus = statusOf(entryOnly, null);

check('with nothing running, state comes from the persisted record', entryOnlyStatus.state, 'done');
check('step is null when nothing is live', entryOnlyStatus.step, null);
check('from comes from the persisted record', entryOnlyStatus.from, '2.5.0');
check('to as well', entryOnlyStatus.to, '2.6.0');
check('at as well', entryOnlyStatus.at, 1757000000);
check('job as well', entryOnlyStatus.job, 'update-1757000000-2.6.0');
check('migrated as well', entryOnlyStatus.migrated, true);
check('packages as well', join(',', entryOnlyStatus.packages), 'bm-agent');
check('O86: direction as well - update, since the record never named a different one',
	entryOnlyStatus.direction, 'update');

let liveOnly = statusOf(null, { state: 'installing', step: 'apk' });

check('with nothing persisted, state comes from the live job', liveOnly.state, 'installing');
check('and so does step', liveOnly.step, 'apk');
check('but every other field is null - a live job with no persisted record has no from/to/packages to report',
	liveOnly.from, null);
check('O86: direction is null here too - a live job carries {state, step} only, never a direction of its own',
	liveOnly.direction, null);

let entryRollback = readRecord({ state: 'installing', from: '2.6.0', to: 'previous', direction: 'rollback', job: 'update-1-previous' });
let rollbackStatus = statusOf(entryRollback, { state: 'installing', step: 'apk' });

check('O86: status() reports direction:rollback for a rollback record, live job and all',
	rollbackStatus.direction, 'rollback');
check('O86: even when the live job disagrees with the record on state, direction still comes from the record - only state/step ever come from live',
	statusOf(entryRollback, { state: 'failed', step: 'apk' }).direction, 'rollback');

let entry2 = readRecord({ state: 'installing', from: 'a', to: 'b', at: 1, job: 'j1', packages: [ 'p' ] });
let both = statusOf(entry2, { state: 'installing', step: 'apk' });

check('state still comes from the live job, not the persisted record, even when the two agree', both.state, 'installing');
check('step comes from the live job, the only place a step name ever exists', both.step, 'apk');
check('from/to/packages still come from the persisted record, never the live job', both.from, 'a');

let disagreeing = statusOf(entry2, { state: 'failed', step: 'apk' });

check('when the live job disagrees with the record on disk, the live job wins - it knows what just happened this instant, and the disk write has not caught up yet',
	disagreeing.state, 'failed');

check('a live value that is a string, not an object, is ignored - state falls back to the record',
	statusOf(entry2, 'installing').state, 'installing');
check('and step is null, because a string live job has no step field to read',
	statusOf(entry2, 'installing').step, null);
check('a live value that is a number is ignored the same way', statusOf(entry2, 42).state, 'installing');
check('a live value that is an array is ignored the same way', statusOf(entry2, [ 'installing' ]).state, 'installing');

// PINNED AS THE REPAIR. `statusOf()` checked only that a live job's `step`
// and `state` were STRINGS, never that either named anything this file
// defines - so a typo in the ctl layer's in-process job table reached the
// `update_status` wire reply unfiltered, at the one place `stepKnown()`
// exists to answer that question and was never asked. Both are checked
// against this file's own tables now, and a name outside them reads as
// "nothing to say" rather than as a fact.
check('a live step that is not one of the eleven real steps is not reported as a step',
	statusOf(entry2, { state: 'installing', step: 'made-up-step' }).step, null);
check('confirmed: made-up-step is not a real step at all', stepKnown('made-up-step'), false);
check('a real step name still travels', statusOf(entry2, { state: 'installing', step: 'apk' }).step, 'apk');
check('a live state that is none of installing/done/failed does not overwrite the record',
	statusOf(entry2, { state: 'bogus-state', step: 'apk' }).state, 'installing');
check('while a real live state still wins over the record',
	statusOf(entry2, { state: 'failed', step: 'apk' }).state, 'failed');

// PINNED AS THE REPAIR. `readRecord()` and `identityOf()` both copy
// `packages` with a fresh spread before handing it back; `statusOf()` was
// the one that did not, and answered `one.packages` directly - so a caller
// of `update_status` held the exact array the persisted record was still
// holding, and pushing onto one reply corrupted every later reply built
// from the same record object.
let entryForLeak = readRecord({ state: 'installing', from: 'a', to: 'b', packages: [ 'p1', 'p2' ] });
let status1 = statusOf(entryForLeak, null);

push(status1.packages, 'leaked-from-a-status-reply');

let status2 = statusOf(entryForLeak, null);

check('a second status reply for the same job does not see the first reply mutation',
	join(',', status2.packages), 'p1,p2');
check('and the record itself was never touched', join(',', entryForLeak.packages), 'p1,p2');

// --------------------------------------- STEPS/POST_APK_STEPS: the shared array

// PINNED AS THE REPAIR. The header used to argue STEPS needed no
// copy-on-export protection because nothing IN THIS FILE walks it and
// pushes onto it - an argument about this file's own callers, silent about
// every other file in the process, and the exact reading that cost
// `snapshot_meta.PACKAGES` a repair at T37 and `api/uci_text.PACKAGES` one
// before that. The array is private now and the export is a copy of it.
// Run last anyway, because it mutates a copy every other importer in this
// process also holds.
let beforePush = stepKnown('smuggled-step');

push(STEPS, 'smuggled-step');

let afterPush = stepKnown('smuggled-step');

check('before anyone pushes onto it, a name nobody defined is not a step', beforePush, false);
check('and pushing onto the exported copy still does not make stepKnown believe a step that does not exist',
	afterPush, false);
check('the fresh walk is unchanged by it too', length(steps()), 11);

report();
