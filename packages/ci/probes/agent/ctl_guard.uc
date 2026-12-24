// `bm.agent.ctl.guard` - the commit-confirm state machine - driven against the
// fakes, with the REAL `bm.agent.ctl.snapshot` and `bm.agent.ctl.restore`
// underneath it.
//
// WHY THE TWO NEIGHBOURS ARE REAL AND NOT STUBBED. Neither has an injection
// seam - they are ordinary modules and `bm/agent/ctl/guard.uc:81-82` imports
// their names directly - so there is nothing to swap. That is the honest way
// round here anyway: the claim this file has to check is not "arm called
// take", it is "after arm, there is a snapshot on this router and a record
// pointing at it", and only a real `take()` writing into a real store can
// answer that. So the fakes are seeded until `snapshot.take()` genuinely
// succeeds - a shell whose `capture` answers one package's `uci export`, a
// uci that can load and commit, a store that can be `mkdirp`'d - and every
// assertion below reads the STORE afterwards.
//
// WHAT THIS FILE IS FOR. Every failure mode in the file under test ends with a
// router nobody can reach, and they divide into two:
//
//   a guard that is armed with nothing behind it - a record on disk and no
//   timer - which is a change that stands for ever with nobody having
//   confirmed it, and a next boot that restores a snapshot of a change that
//   was never made;
//
//   a guard that says it is not armed when it is, or the reverse, which is a
//   `bmctl config` and a LuCI page telling an operator the opposite of what
//   the router will do in two minutes.
//
// So the assertions here are weighted towards ORDER, towards what is left on
// disk on the failure roads, and towards the two strings that are compared BY
// VALUE somewhere else in the tree.
//
// ----------------------------------------------------------- THE ORDER PROOFS
//
// Three of the rules in the file under test are of the form "X must happen
// before Y", and the reason each exists is what survives a crash between them.
// An assertion that only reads the end state cannot tell those apart from the
// same two things in the other order, so this probe does not write one: the
// runner handed to `api/shell.attach` is a RECORDER that writes down, at the
// moment of every `run` and every `capture`, whether `/etc/bm/state/guard.json`
// was on disk. That turns each ordering into a fact somebody measured:
//
//   `arm`     `runSaw[0].guard` is TRUE - the record was already there when
//             `/etc/init.d/bm-guard start` ran (`guard.uc:268` before `:284`).
//   `confirm` `runSaw[0].guard` is FALSE - the record was gone before the
//             timer was stopped (`guard.uc:326` before `:329`).
//   `finish`  `captureSaw[0].guard` is FALSE - the record was gone before the
//             restore read anything (`guard.uc:345` before `:351`). The first
//             capture inside a restore is `diff` -> `diffPackage` ->
//             `currentExport` -> `api/uci_text.exportPackage`
//             (`agent/ctl/restore.uc:213`, `agent/ctl/snapshot.uc:620-633`),
//             which is the earliest observable moment inside it.
//
// WHAT IS NOT PROVED, said here rather than left to be assumed. `api/state.remove`
// answering FALSE - the record that would not unlink - is unreachable from
// this harness: `packages/ci/fakes/fs.uc:216-230` has no fault seam for
// `unlink` (`packages/ci/fakes/fs_faults.uc:95` arms `rename`, `chmod`,
// `short`, `size`, `mode`, `mkdtemp` and `lsdir`, and nothing else), and the
// only `false` the fake can produce is "the file was not there", which
// `active()` has already ruled out on every road that calls `remove`. So the
// four `err` sentences at `guard.uc:305`, `:327`, `:346` and `:443` - the
// whole of what T37 added over the legacy file's discarded return values - are
// unasserted here, and a probe that could reach them needs that seam first.
//
// The other unreachable road is `guard.uc:293`'s `'api/procd said nothing
// about it'`: `api/procd.service` fills `reason` on every road it answers
// `ok:false` (`api/procd.uc:284`, `:300`, `:303-306`), so a failing envelope
// with a null reason cannot arrive. Not a defect - a boundary test on another
// module's answer - but it is dead text, and nothing below pretends to cover it.
//
// OWN DOUBLE, NOT THE SHARED FAKE (shell): the runner records, at every run and every capture, whether /etc/bm/state/guard.json was on disk at that instant - which is the only way to MEASURE the three ordering rules this file exists for (record before timer, record gone before restore) rather than infer them from an end state, and the shared runner keeps no such witness

import * as apiFs from 'bm.api.fs';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiShell from 'bm.api.shell';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as rtnlFake from 'rtnl';
import * as shellFake from 'shell';
import * as store from 'fs';
import * as uciFake from 'uci';

import * as guard from 'bm.agent.ctl.guard';

import { isGuard } from 'bm.agent.model.snapshot_meta';
import { isRefusal } from 'bm.lib.errors';
import { list as snapshotList, meta as snapshotMeta, take as snapshotTake } from 'bm.agent.ctl.snapshot';
import { check, says, report } from 'probe';

/** How many snapshots were taken to record the state a restore of `id` undid.
 * `bm/agent/ctl/restore.uc` names them `before-restore-<id>`. */
function beforeRestoreCount(id) {
	let n = 0;

	for (let one in snapshotList()) {
		if (one.reason == 'before-restore-' + id)
			n++;
	}

	return n;
}

log.capture();

// ------------------------------------------------------------------ fixtures

// The one state file this whole subsystem turns on. Spelled out rather than
// derived, because a probe that built it from `api/state.DIR` would follow the
// module under test if that constant ever moved, and this is the path
// `packages/bm-agent/files/etc/init.d/bm-guard:21` holds its own copy of.
const GUARD_JSON = '/etc/bm/state/guard.json';

const SNAP_DIR = '/etc/bm/snapshots';

// THIS SENTENCE IS AN INTERFACE. `bm/agent/ctl/guard.uc:126`, verbatim, and the
// third copy in the tree beside `bm/guard.uc:91` (where `armed()` compares it
// to tell "one is already armed" from every other reason arming failed) and
// `packages/ci/probes/api/guard.uc:61`. A reword in the controller with this
// line left alone is exactly what must go RED here, so it is written out and
// never derived from the module.
const ALREADY = 'a guard is already armed - confirm or cancel it first';

// The refusal `arm` answers when the timer would not start. Also written out:
// `bmctl config guard` renders it and the 2.5.0 golden output carries it.
const NO_TIMER = 'cannot start /etc/init.d/bm-guard, so nothing would put the change back';

const NO_RECORD = 'cannot write the guard record';
const NO_GUARD = 'no guard is armed';
const BAD_WINDOW = 'timeout has to be between 15 and 3600 seconds';

// One package's `uci export`, in the shape `api/uci_text.exportPackage`
// insists on: its own `package` line first (`api/uci_text.uc:487`) and one
// `config` section, so `counted()` agrees between what a restore writes and
// what it reads back (`api/uci_text.uc:407-416`). The fake `capture` answers
// this for every one of the six names asked, and only `network` gets past
// `declares(head) != pkg` - which is a router with five packages absent, the
// road `api/uci_text.uc:434-437` describes, and enough for `take()` to have
// captured something.
const NETWORK = "package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.1'\n\n";

// A snapshot id planted by hand, in the shape `take()` writes: `<epoch>-<slug>`
// (`agent/ctl/snapshot.uc:405`). The epoch is old on purpose so that pruning,
// if it ever fires, takes this one and not the one an assertion is about.
const PLANTED = '1700000000-guard-probe';

// What the recorder saw. Each entry is `{argv, guard}` - the command, and
// whether the guard record was on disk AT THAT MOMENT.
let runSaw = [];
let captureSaw = [];

/** Is the record on disk right now? Read straight off the store rather than
 * through `api/fs`, so the observation cannot itself be defeated by the thing
 * being observed. `access` answers true or NULL and never false
 * (`packages/ci/fakes/fs.uc:441-448`), so the compare is against `true`. */
function guardOnDisk() {
	return store.access(GUARD_JSON, null) === true;
}

/**
 * The runner `api/shell.attach` takes, wrapping the shell fake.
 *
 * `run` and `capture` are the two doors (`api/shell.uc:202`,
 * `api/shell_capture.uc:198`); everything about what they ANSWER is left to
 * `packages/ci/fakes/shell.uc`, and all this adds is the timestamp-free
 * ordering fact above.
 */
function runner() {
	return {
		run: function(command, ms) {
			push(runSaw, { argv: command, guard: guardOnDisk() });

			return shellFake.run(command, ms);
		},
		capture: function(command, ms) {
			push(captureSaw, { argv: command, guard: guardOnDisk() });

			return shellFake.capture(command, ms);
		}
	};
}

/** Both observation logs emptied and the store's counters with them, WITHOUT
 * touching the store: a section that has already armed a guard needs the
 * snapshot and the record it made to still be there. */
function clearSeen() {
	runSaw = [];
	captureSaw = [];
	store.resetCounters();
	uciFake.resetCounters();
	log.capture();
}

/**
 * Everything back to an empty router.
 *
 * `store.wipe()` clears the files, the directories AND the armed faults and
 * the popen state (`packages/ci/fakes/fs.uc:109-121`), so the popen arming has
 * to be redone after it - which is why the order below is not rearrangeable.
 *
 * `setPopen(<a body>)` is what makes `fs.popen(cmd, 'w')` hand back a handle at
 * all - the fake answers null while the body is unset
 * (`packages/ci/fakes/fs_proc.uc:129-130`) - and the body itself is never read
 * on this door: `api/shell.uc:321-322` writes and closes and never
 * calls `read`. A NON-EMPTY string, deliberately: the fake's own test is
 * `popenBody == null`, ucode's loose compare, which an empty string could
 * satisfy. `setPopenClose(0)` is the INT status
 * `api/shell.uc:327-328` requires; the fake's default `true` is
 * deliberately not one.
 */
function reset() {
	store.wipe();
	shellFake.resetLog();
	shellFake.setRun(0);
	shellFake.setCapture(0, NETWORK);
	store.setPopen('the read side of uci import is never read');
	store.setPopenClose(0);
	clearSeen();
}

/** The `n`th command the recorder saw, or a shape that FAILS an assertion
 * rather than raising. A mutation that stops the shell being called at all
 * must red where it is claimed and leave every later assertion still running;
 * a probe that dies on `runSaw[0]` reports one finding where it had ten. */
function runAt(n) {
	return (length(runSaw) > n) ? runSaw[n] : { argv: [ 'nothing was run' ], guard: null };
}

/** The same for the capture door. */
function captureAt(n) {
	return (length(captureSaw) > n) ? captureSaw[n] : { argv: [ 'nothing was captured' ], guard: null };
}

/** The LAST command the recorder saw, on the same terms - which is what the
 * "the timer is stopped after the restore, not before it" claims read. */
function lastRun() {
	return length(runSaw) ? runSaw[length(runSaw) - 1] : { argv: [ 'nothing was run' ], guard: null };
}

/** An argv rendered the one way both sides of an assertion can agree on. */
function asArgv(list) {
	return sprintf('%J', list);
}

/** Plant a guard record the way `arm` writes one (`guard.uc:307-312`), without
 * going through `arm`. `packages/ci/probes/contract/baseline_2_5_0.uc:229-233` does the same for the same
 * reason: every read of a record, and every early exit off one, is reachable
 * without a snapshot having to exist. */
function plantGuard(id, deadline) {
	store.seed(GUARD_JSON, sprintf('{"snapshot":%J,"reason":"probe","armedAt":%d,"deadline":%d}',
		id, deadline - 120, deadline));
}

/** A snapshot on disk in the shape `take()` leaves one: a meta.json naming the
 * packages, and one export file per name. */
function plantSnapshot(id) {
	store.seed(SNAP_DIR + '/' + id + '/meta.json',
		sprintf('{"id":%J,"at":1700000000,"reason":"probe","release":"2.5.0","schema":3,"packages":["network"],"baseline":false}', id));
	store.seed(SNAP_DIR + '/' + id + '/uci/network.uci', NETWORK);
}

/** How many snapshots on this router the MODEL calls guard snapshots. Asked of
 * `agent/model/snapshot_meta.uc:283-292`'s `isGuard` rather than of a pattern written here,
 * because R20's whole two-class retention rests on that function and a probe
 * with its own copy of the rule would agree with a broken one. */
function guardSnapshots() {
	let n = 0;

	for (let row in snapshotList()) {
		if (type(row) == 'object' && isGuard(row.id))
			n++;
	}

	return n;
}

/** A snapshot's recorded reason, or null - never a raise on a meta.json that
 * is not there. */
function reasonOfSnapshot(id) {
	let one = snapshotMeta(id);

	return (type(one) == 'object' && type(one.reason) == 'string') ? one.reason : null;
}

/** The last `n` characters of a string, for the "the id ENDS with the guard
 * segment" assertions. */
function tail(text, n) {
	return (type(text) == 'string') ? substr(text, -n) : null;
}

/** `word` repeated, for the reason that is longer than `slug`'s 32-character
 * cap (`agent/model/snapshot_meta.uc:155-166`). */
function repeated(word, times) {
	let out = '';

	for (let i = 0; i < times; i++)
		out += word;

	return out;
}

// ------------------------------------------------------------------- the wiring
//
// Four api modules, each attached at its OWN door, which is what a daemon does:
// `api/procd` is not attached to anything here at all, because its verb goes
// through `api/shell` (`api/procd.uc:297`) and its bus is only read by
// `running()`, which this file never calls.
//
// AND EVERY ATTACH IS ASSERTED. An `attach` that answered false leaves the
// module pointed at the real system, where on this build every read answers
// null and a probe passes for the wrong reason - the single commonest way a
// file in this directory proves nothing.

check('the guard probe has the fake store behind api/fs', apiFs.attach({ fs: store }), true);
check('the guard probe has a recording runner behind api/shell', apiShell.attach(runner()), true);
check('the guard probe has an in-memory uci behind api/uci, so a restore can really commit',
	apiUci.attach({ uci: uciFake }), true);
check('the guard probe has a netlink fake behind api/rtnl, so a snapshot renders rules.txt from evidence',
	apiRtnl.attach({ rtnl: rtnlFake }), true);

// The store the code under test reads is the store this file writes. Asserted
// rather than assumed: an attach that answered true and left `os` alone would
// pass every line above.
store.seed('/etc/bm/guard-probe-witness', 'the fake');
check('and the reads really reach it', apiFs.readText('/etc/bm/guard-probe-witness', null), 'the fake');

// `network` has to EXIST in the uci fake before a commit of it can land -
// `cursor.load` answers null for a package the store has never heard of
// (`packages/ci/fakes/uci.uc:368-370`) and `api/uci_commit.uc:192-193` reads
// that as "nothing was written". A package is created by its first `set`
// (`packages/ci/fakes/uci.uc:346`). Seeded once and never wiped: `store.wipe()`
// is the FILESYSTEM fake and does not reach this one.
let seedCursor = uciFake.cursor();
seedCursor.set('network', 'lan', 'interface');
seedCursor.set('network', 'lan', 'proto', 'static');

check('the two minutes a guard runs for by default', guard.DEFAULT_TIMEOUT, 120);

// --------------------------------------------------- nothing armed, read back

reset();

check('a router with no guard record has no guard in force', guard.active(), null);
check('and its status says armed:false rather than an empty guard', guard.status().armed, false);
check('with no countdown at all, because there is nothing to count', guard.status().remaining, null);
check('and no snapshot named on it', guard.status().snapshot, null);

// --------------------------------------------- a guard.json that will not read
//
// EVERY ONE OF THESE MUST READ AS "NOTHING ARMED", never as an armed guard
// with a missing deadline. `active()` (`guard.uc:157`) tests the object AND the
// int `deadline`, and both halves matter: the first keeps a refusal object -
// which `api/state.read` can answer (`api/state.uc:178-182`) - from being
// handed out as a record, and the second is what stops `status()` publishing
// `remaining: null - time()` and `expire()` comparing a string to a clock.

reset();
store.seed(GUARD_JSON, '[1,2,3]');
check('a guard record that is an ARRAY is not a guard', guard.active(), null);

reset();
store.seed(GUARD_JSON, '"armed"');
check('a guard record that is a bare JSON string is not a guard', guard.active(), null);

reset();
store.seed(GUARD_JSON, '{not json at all');
check('a guard record that will not parse is not a guard', guard.active(), null);

reset();
store.seed(GUARD_JSON, '{}');
check('a guard record with nothing in it is not a guard', guard.active(), null);

reset();
store.seed(GUARD_JSON, '{"snapshot":"1700000000-guard-probe","reason":"probe","armedAt":1700000000}');
check('a guard record with NO deadline is not a guard', guard.active(), null);
check('and its status is armed:false, not an armed guard with a null countdown',
	guard.status().armed, false);
check('and the timer is told to stop, not to wait: expire answers code 0 over it',
	guard.expire().code, 0);

reset();
store.seed(GUARD_JSON, '{"snapshot":"1700000000-guard-probe","deadline":"1700000000"}');
check('a guard record whose deadline is a STRING is not a guard', guard.active(), null);
check('and expire over it is done rather than counting', guard.expire().done, true);

reset();
store.seed(GUARD_JSON, '{"snapshot":"1700000000-guard-probe","deadline":1700000000.5}');
check('a guard record whose deadline is a FLOAT is not a guard either - type(x) == int is the test',
	guard.active(), null);

// A record nothing can read must not leave the router unable to arm a new one.
reset();
store.seed(GUARD_JSON, '{not json at all');
let overCorrupt = guard.arm({ reason: 'over-corrupt' });
check('an unreadable guard.json does not lock the router out of arming a fresh guard',
	overCorrupt.ok, true);
check('and the new record is the one that reads back afterwards',
	guard.active().snapshot, overCorrupt.snapshot);

// ------------------------------------------------------- status of a real guard

reset();
plantGuard(PLANTED, time() + 600);

let live = guard.status();

check('an armed guard says so', live.armed, true);
check('and names the snapshot it would put back', live.snapshot, PLANTED);
check('and the reason it was armed for', live.reason, 'probe');
check('and counts down towards the deadline', live.remaining > 0, true);
check('with the deadline itself on the answer, so a surface need not add it up',
	type(live.deadline), 'int');

reset();
plantGuard(PLANTED, time() - 30);

let overdue = guard.status();

check('an OVERDUE guard is still armed - nothing prunes the record on its deadline',
	overdue.armed, true);
check('AND ITS remaining IS NEGATIVE, not a countdown that has gone strange',
	overdue.remaining < 0, true);
check('and it is an int, so a surface can compare it against zero',
	type(overdue.remaining), 'int');

// ------------------------------------------- arm() refuses while one is armed
//
// THE ONE REFUSAL THAT REFUSES THE OPERATION rather than running it unguarded.
// `bm/guard.uc:91`'s `ALREADY` is compared to this string BY VALUE, so it is
// asserted character for character and not as `ok:false`.

reset();
plantGuard(PLANTED, time() + 600);
clearSeen();

let second = guard.arm({ reason: 'the-second-one', timeout: 120 });

check('a guard armed while one is already in force is refused', second.ok, false);
check('IN THE EXACT SENTENCE bm/guard.uc COMPARES BY VALUE', second.reason, ALREADY);
says('and it is a sentence for a person, not a slug', second.reason,
	/^a guard is already armed - confirm or cancel it first$/);
check('the refusal is recognisable as one by bm.lib.errors', isRefusal(second), true);
check('AND NO SNAPSHOT WAS TAKEN FOR IT - the refusal is before take(), not after',
	length(captureSaw), 0);
check('and no timer was touched', length(runSaw), 0);
check('and the record already there is untouched', guard.active().snapshot, PLANTED);

// THE ORDER OF THE TWO TESTS INSIDE arm() IS ITSELF THE SAFETY PROPERTY. If the
// timeout check ran first, an armed router asked for a guard with a nonsense
// window would answer the WINDOW sentence, `bm/guard.uc`'s `armed()` would not
// recognise it, and the caller would run its write UNGUARDED with a guard
// already in force.
let secondBadWindow = guard.arm({ reason: 'the-second-one', timeout: 1 });

check('an armed router asked for a guard with a nonsense window still answers ALREADY, not the window complaint',
	secondBadWindow.reason, ALREADY);

// -------------------------------------------------------------- the window
//
// 15..3600 (`guard.uc:104-105`), and what an absent, zero, negative, string or
// float timeout does. Each refusal is checked for having happened BEFORE the
// snapshot: a router that refuses the window and takes a snapshot anyway fills
// its overlay from a typo.

reset();
let tooShort = guard.arm({ timeout: 14 });

check('a fourteen-second guard is refused - there is not time for the change to settle',
	tooShort.ok, false);
check('and the sentence names both ends of the window', tooShort.reason, BAD_WINDOW);
check('AND NOTHING WAS SNAPSHOTTED FOR IT', length(captureSaw), 0);

reset();
check('a guard longer than an hour is refused', guard.arm({ timeout: 3601 }).reason, BAD_WINDOW);

reset();
check('a ZERO timeout is refused rather than quietly becoming the default',
	guard.arm({ timeout: 0 }).reason, BAD_WINDOW);

reset();
check('and a negative one is refused too', guard.arm({ timeout: -1 }).reason, BAD_WINDOW);

reset();
check('the shortest guard the router will arm is fifteen seconds', guard.arm({ timeout: 15 }).timeout, 15);

reset();
check('and the longest is an hour', guard.arm({ timeout: 3600 }).timeout, 3600);

reset();
check('a guard armed with no options at all runs for the default two minutes',
	guard.arm().timeout, 120);

// A BAD TIMEOUT REFUSES; IT DOES NOT SUBSTITUTE. This probe found it the other
// way round: `'60'` and `90.5` were silently turned into 120 and answered
// `{ok:true}`, while `0` and `-1` reached the bounds test and were refused - so
// one class of bad value said so and another handed back a window three times
// the one the caller asked for. A guard is a promise about a deadline.
reset();
let stringWindow = guard.arm({ timeout: '60' });

check('a timeout handed over as a STRING is refused, not silently replaced by the default',
	stringWindow.ok, false);
check('and the refusal names what arrived', stringWindow.reason, 'timeout is string, and a guard window is a whole number of seconds');
check('nothing was armed by it', apiFs.exists(GUARD_JSON), false);

reset();
let fractionWindow = guard.arm({ timeout: 90.5 });

check('a FRACTIONAL timeout is refused on the same terms', fractionWindow.ok, false);
check('and says double rather than int', fractionWindow.reason, 'timeout is double, and a guard window is a whole number of seconds');

// The bus road is unchanged, and that is the half that had to stay: `guard_arm`
// declares `timeout: 0` and `bm/agent.uc:130-134` turns 0-or-absent into
// `null` before calling, so a caller naming no window still gets 120.
reset();
check('an explicit null timeout is still the default, because that is what the ubus wrapper sends',
	guard.arm({ timeout: null }).timeout, 120);

// ------------------------------------------------------------- the snapshot id
//
// `'guard-' + reason` IS A RETENTION CLASS AND NOT A LABEL (`bm/agent/ctl/guard.uc:284`).
// The id `take()` builds is `<epoch>-<slug(reason)>`
// (`agent/ctl/snapshot.uc:405`), so the prefix becomes the first slug segment
// after the epoch, and that segment is the ONLY evidence
// `snapshot_meta.isGuard` has (`:177-186`). Every assertion below asks that
// function rather than a pattern written here.

reset();
let tuned = guard.arm({ reason: 'tune-set' });

check('arming for a named reason succeeds', tuned.ok, true);
check('THE SNAPSHOT IT TOOK IS A GUARD SNAPSHOT BY THE MODEL THAT PRUNES THEM',
	isGuard(tuned.snapshot), true);
check('and the reason is the first slug segment after the epoch, not a prefix',
	tail(tuned.snapshot, 15), '-guard-tune-set');
check('the snapshot directory is really on disk', apiFs.isDir(SNAP_DIR + '/' + tuned.snapshot), true);
check('and its meta.json records the grouping-carrying reason take() was given',
	reasonOfSnapshot(tuned.snapshot), 'guard-tune-set');
check('the record on disk names that same snapshot', guard.active().snapshot, tuned.snapshot);
check('and exactly one guard snapshot exists for one arm', guardSnapshots(), 1);
says('the operator is told what was armed and for how long', log.find(/guard armed for/),
	/guard armed for 120s against snapshot [0-9]+-guard-tune-set \(tune-set\)/);

// A reason full of path traversal. `slug` reduces every run of non-alphanumerics
// to one dash (`agent/model/snapshot_meta.uc:155-166`), so nothing here can
// name a directory outside the snapshot tree - but the claim is worth an
// assertion rather than a reading of the regex, because the value arrives from
// `agent.uc:133`'s `text(args.reason)` off a bus call a LuCI web session can
// make.
reset();
let traversal = guard.arm({ reason: '../../etc/passwd' });

check('a reason full of dot-segments still arms', traversal.ok, true);
check('AND THE ID IT PRODUCED CARRIES NO DOT-SEGMENT', match(traversal.snapshot, /\.\./) === null, true);
check('and no slash', match(traversal.snapshot, /\//) === null, true);
check('it is still a guard snapshot to the pruner', isGuard(traversal.snapshot), true);
check('the directory it made is under the snapshot tree and nowhere else',
	apiFs.isDir(SNAP_DIR + '/' + traversal.snapshot), true);
check('and nothing landed at the path the reason spelled out', apiFs.exists('/etc/passwd'), false);

// A reason longer than the 32 characters `slug` caps a directory name at.
reset();
let longReason = guard.arm({ reason: repeated('ab', 40) });

check('a reason far longer than a directory name still arms', longReason.ok, true);
check('and the id it produced is still recognised as a guard snapshot',
	isGuard(longReason.snapshot), true);

// ---------------------------------------------------------- the empty reason
//
// `bm/guard.uc:97-100` records that a caller's empty string is handed straight
// through, and `bm/guard.uc`'s own `reasonOf` exists to stop it - but that
// guard is on the WRAPPER, one file away. `guard_arm` (`agent.uc:130-134`)
// reaches `arm()` directly with `text(args.reason)`, which for a bus call that
// named no reason is `''`, and the LuCI app grants that method to a web
// session. So this is what the shipped door actually does with it, asserted
// rather than assumed.
//
// (That paragraph in `bm/guard.uc` names `agent.uc:193` for the pass-through.
// The handler is at `:130-134` today. The citation is recorded as drifted in
// this probe's report rather than corrected here - this file may not edit that
// one.)

// AN EMPTY REASON IS THE WORD `guard`, AND THAT IS A REPAIR THIS PROBE FOUND.
// The type test alone let `''` through, because `''` IS a string - so the
// router got `<epoch>-guard-` with a dangling hyphen, `bmctl config status`
// printed `guard on <id>: 118s left ()`, and the `logread` line had nothing
// between its brackets. Reachable from the bus, not only in-process:
// `guard_arm` declares `reason: ''` and passes `text(args.reason)`, and LuCI
// grants that method to a web session. The rule existed in `bm/guard.uc`'s
// `reasonOf` and guarded the WRAPPERS, which D134 left behind when the state
// machine moved here.
reset();
let emptyReason = guard.arm({ reason: '' });

check('a guard armed with an EMPTY reason still arms', emptyReason.ok, true);
check('THE RECORD CARRIES THE WORD GUARD, not an empty string a surface would render as nothing',
	guard.status().reason, 'guard');
check('the id carries a whole segment rather than a dangling hyphen',
	tail(emptyReason.snapshot, 12), '-guard-guard');
check('which snapshot_meta.isGuard recognises', isGuard(emptyReason.snapshot), true);
check('and the snapshot meta.json records a reason a person can read',
	reasonOfSnapshot(emptyReason.snapshot), 'guard-guard');
says('and the operator line has the word in its brackets', log.find(/guard armed for/), / \(guard\)/);

// Whitespace is no more a reason than emptiness, and it arrives by the same
// road: a caller typing a space into a form.
reset();
check('a reason of nothing but spaces is the word guard too', guard.arm({ reason: '   ' }).ok, true);
check('and reads back as such', guard.status().reason, 'guard');

// An ABSENT reason takes the same road now, where before the two differed:
// the type test caught null and defaulted it, and let `''` through.
reset();
let nullReason = guard.arm({ reason: null });

check('a guard armed with a NULL reason falls back to the word guard', guard.status().reason, 'guard');
check('and its id carries the same doubled segment the empty one does',
	tail(nullReason.snapshot, 12), '-guard-guard');
check('which is also a guard snapshot to the pruner', isGuard(nullReason.snapshot), true);

reset();
check('a reason that is not a string at all falls back the same way',
	guard.arm({ reason: 17 }).ok, true);
check('to the word guard', guard.status().reason, 'guard');

// ------------------------------------------ the record, the timer, and the order
//
// THE SENSE OF `bm/agent/ctl/guard.uc:349`'s TEST IS THE WORST THING IN THE FILE TO GET
// BACKWARDS, so all three roads through it are asserted: a start that worked, a
// start that exited non-zero, and a start that never ran at all. The third is
// the one a LOOSE `code != 0` test reads as a SUCCESS - `api/procd.service`
// answers `code: null` for it (`api/procd.uc:300`) - and it is the road that
// leaves a record on disk announcing an armed guard with nothing behind it.

reset();
let started = guard.arm({ reason: 'starts', timeout: 60 });

check('a guard whose timer starts is armed', started.ok, true);
check('for the window the caller asked for', started.timeout, 60);
check('and the deadline it answers is the one on the record',
	guard.status().deadline, started.deadline);
check('THE RECORD IS ON DISK AFTERWARDS', apiFs.exists(GUARD_JSON), true);
check('exactly one command was run to arm it', length(runSaw), 1);
check('AND IT IS /etc/init.d/bm-guard start', asArgv(runAt(0).argv),
	asArgv([ '/etc/init.d/bm-guard', 'start' ]));
check('THE RECORD WAS ALREADY ON DISK WHEN THE TIMER WAS STARTED - the timer reads that file first',
	runAt(0).guard, true);

reset();
shellFake.setRun(1);
let refusedStart = guard.arm({ reason: 'will-not-start' });

check('a guard whose init script exits non-zero is NOT armed', refusedStart.ok, false);
check('and the caller is told nothing would put the change back', refusedStart.reason, NO_TIMER);
check('THE RECORD IS GONE - a record with no timer behind it is the one outcome this file exists to prevent',
	apiFs.exists(GUARD_JSON), false);
check('and a guard whose init script exited non-zero reads back as no guard at all',
	guard.active(), null);
check('the timer was asked exactly once', length(runSaw), 1);
check('and the record was on disk when it was asked, so the rollback is a rollback',
	runAt(0).guard, true);
says('the init script exit status reaches logread', log.find(/bm-guard start did not run/), /exited 1/);

reset();
shellFake.setRun(null);
let noStatus = guard.arm({ reason: 'no-status' });

check('A TIMER THAT NEVER RAN AT ALL IS ALSO A FAILURE TO ARM - api/procd answers code:null there',
	noStatus.ok, false);
check('with the same sentence, because the caller can do nothing different about it',
	noStatus.reason, NO_TIMER);
check('AND THE RECORD IS GONE ON THAT ROAD TOO', apiFs.exists(GUARD_JSON), false);
says('and logread carries what api/procd said about it',
	log.find(/bm-guard start did not run/), /could not be run/);

// The other half of "the record is written BEFORE the timer starts": when the
// record cannot be written, the timer is never started at all. `/etc/bm/state`
// seeded as a FILE is what `api/fs_write.uc:139-153`'s `mkdirp` cannot make a directory of,
// so `api/state.uc:215-219`'s `write` answers false without reaching `writeJson`.
reset();
store.seed('/etc/bm/state', 'a file where the state directory should be');
let noWrite = guard.arm({ reason: 'no-record' });

check('a guard whose record will not write is not armed', noWrite.ok, false);
check('and the sentence says which half failed', noWrite.reason, NO_RECORD);
check('NO TIMER WAS STARTED, because the record is what the timer reads', length(runSaw), 0);
check('and a guard whose record would not write reads back as no guard at all',
	guard.active(), null);
says('and the state layer names the directory it could not make',
	log.find(/state.write/), /\/etc\/bm\/state is not there and could not be made/);
check('THE SNAPSHOT IT TOOK IS LEFT BEHIND WITH NOTHING POINTING AT IT - it is the pruner that reclaims it',
	guardSnapshots(), 1);

// ------------------------------------------------------------------- confirm

reset();
let toConfirm = guard.arm({ reason: 'confirmed' });
clearSeen();

let confirmed = guard.confirm();

check('confirming an armed guard succeeds', confirmed.ok, true);
check('and names the snapshot that was kept', confirmed.snapshot, toConfirm.snapshot);
check('THE RECORD IS GONE, which is what disarms it', apiFs.exists(GUARD_JSON), false);
check('and nothing reads back as armed after a confirm', guard.active(), null);
check('the status a surface would render says so', guard.status().armed, false);
check('one command was run to tidy up', length(runSaw), 1);
check('and it is /etc/init.d/bm-guard stop', asArgv(runAt(0).argv),
	asArgv([ '/etc/init.d/bm-guard', 'stop' ]));
check('THE RECORD WAS ALREADY GONE WHEN THE TIMER WAS STOPPED - removing it is the disarm, stopping is tidying',
	runAt(0).guard, false);
check('THE SNAPSHOT STAYS - confirm is not cleanup', apiFs.isDir(SNAP_DIR + '/' + toConfirm.snapshot), true);
check('and it stays readable, so it is still in the history a person browses',
	reasonOfSnapshot(toConfirm.snapshot), 'guard-confirmed');
check('and nothing was restored on the way out', length(captureSaw), 0);

reset();
let confirmNothing = guard.confirm();

check('confirming when nothing is armed is refused', confirmNothing.ok, false);
check('in the words bmctl renders', confirmNothing.reason, NO_GUARD);
check('and no timer is stopped that was never started', length(runSaw), 0);

// -------------------------------------------------------------------- cancel

reset();
let toCancel = guard.arm({ reason: 'cancelme' });
clearSeen();

let cancelled = guard.cancel();

check('cancelling an armed guard puts the snapshot back', cancelled.ok, true);
check('and says which snapshot it was', cancelled.snapshot, toCancel.snapshot);
check('and why it went back', cancelled.why, 'cancelled');
check('THE RECORD IS GONE afterwards', apiFs.exists(GUARD_JSON), false);
check('THE RECORD WENT BEFORE THE RESTORE READ ANYTHING - a record still there starts a second restore on top of this one',
	captureAt(0).guard, false);
check('the restore really put the network package back',
	asArgv(cancelled.restored), asArgv([ 'network' ]));

// SNAPSHOTFIRST, WHICH IS THE HALF THAT MAKES A CANCEL DIAGNOSABLE. `finish()`
// restores with `{snapshotFirst: true}` (`bm/agent/ctl/guard.uc:411`), so the
// BROKEN state is copied before it is undone - that copy is the only evidence
// of what actually went wrong, and it is worth far more than the kilobytes it
// costs. Counted on the store rather than trusted: after a cancel there is one
// more snapshot than the guard's own, and its reason names the id it preceded.
check('AND THE BROKEN STATE WAS COPIED BEFORE IT WAS UNDONE - the before-restore snapshot is what makes a cancel diagnosable',
	beforeRestoreCount(toCancel.snapshot), 1);
// ONE COMMAND, NOT TWO, AND THAT IS `agent/ctl/restore.uc`'s RULE RATHER THAN
// THIS FILE'S. The fixture's stored `network` text is byte-identical to what
// the fake router exports, so the restore writes it back and reloads nothing:
// Section 5.2 says a service is reloaded only for a package that actually
// changed, and T37 made that true (`changedIn`). It is the right answer here
// and it is NOT the shape a real cancel has - a guard is cancelled because
// something changed, so `diff` is non-empty and netifd IS told. That half is
// asserted where it belongs, in `packages/ci/probes/agent/ctl_restore.uc`'s
// reload-order block, against a router whose stored and live texts differ;
// building a second changing-router fixture here would test that file's rule
// twice and this file's not at all.
check('one command was run to cancel: the timer stop, because nothing on this router moved',
	length(runSaw), 1);
check('THE TIMER IS STOPPED LAST, after the restore and not before it',
	asArgv(lastRun().argv), asArgv([ '/etc/init.d/bm-guard', 'stop' ]));
check('and the uci commit that put it back really happened', uciFake.commits('network'), 1);
says('and the operator is told before the restore starts, not after it',
	log.find(/guard cancelled/), /restoring snapshot [0-9]+-guard-cancelme/);

reset();
let cancelNothing = guard.cancel();

check('cancelling when nothing is armed is refused', cancelNothing.ok, false);
check('in the same words as a confirm with nothing armed', cancelNothing.reason, NO_GUARD);
check('and nothing at all is run', length(runSaw), 0);
check('and nothing at all is read for a restore', length(captureSaw), 0);

// -------------------------------------------------------------------- expire
//
// THE THREE NUMBERS ARE AN INTERFACE AND MAY NOT BE RENUMBERED. The caller is
// `packages/bm-agent/files/usr/libexec/bm/guard-timer.sh:22-35`, a shell loop with no JSON parser, which
// branches on `-ne 2` alone and exits with whatever else it got;
// `bm/cliconfig.uc:294` is `return result.code`. A 2 that became a 0 stops the
// countdown one poll in; a 0 that became a 2 makes procd respawn a resolved
// guard until it hits the retry limit (`packages/bm-agent/files/etc/init.d/bm-guard:35`).

reset();
let expireIdle = guard.expire();

check('expire with nothing armed is done', expireIdle.done, true);
check('AND ANSWERS 0, which ends the timer loop', expireIdle.code, 0);
check('and it stops no service, because there is nothing it knows to be running',
	length(runSaw), 0);

reset();
plantGuard(PLANTED, time() + 600);
clearSeen();

let expireEarly = guard.expire();

check('expire inside the deadline is NOT done', expireEarly.done, false);
check('AND ANSWERS 2, which is the only value that makes the timer ask again',
	expireEarly.code, 2);
check('and reports how long is left', expireEarly.remaining > 0, true);
check('THE RECORD IS STILL THERE - nothing is resolved by a poll that came early',
	apiFs.exists(GUARD_JSON), true);
check('and an early poll runs no command at all', length(runSaw), 0);
check('and writes nothing to the overlay either', store.writes(), 0);

// Past the deadline with a snapshot that is not there: the restore cannot work,
// and "another few seconds will not fix this" is exit 1.
reset();
plantGuard('1700000000-guard-gone', time() - 5);
clearSeen();

let expireBroken = guard.expire();

check('expire past the deadline over a snapshot that is not there is done', expireBroken.done, true);
check('AND ANSWERS 1 - something is wrong that another few seconds will not fix',
	expireBroken.code, 1);
// THE SENTENCE IN `reason` AND THE SLUG BESIDE IT, which is this file's
// boundary rule and the opposite of `agent/ctl/restore.uc`'s. `bm/guard.uc`
// binds `cancel` straight through to `guard_cancel`, so `reason` is what a
// 2.5.0 LuCI banner and `bmctl config cancel` print, and it is the ONE line
// an operator has in `logread` after an unattended expiry. The slug still
// travels, for a caller that branches.
check('the restore failure reaches the operator as a sentence, not as a slug',
	expireBroken.result.reason, 'no snapshot called "1700000000-guard-gone"');
check('and the slug a surface would branch on travels beside it',
	expireBroken.result.slug, 'no-snapshot');
check('and the record is gone anyway, because whatever is on this router was never confirmed',
	apiFs.exists(GUARD_JSON), false);

// Past the deadline with a snapshot that restores: exit 0.
reset();
let toExpire = guard.arm({ reason: 'expireme' });
plantGuard(toExpire.snapshot, time() - 5);
clearSeen();

let expired = guard.expire();

check('expire past the deadline over a snapshot that restores is done', expired.done, true);
check('AND ANSWERS 0, the same number as a confirmed guard - there is nothing left to guard',
	expired.code, 0);
check('and the restore it ran succeeded', expired.result.ok, true);
check('and says the guard expired rather than that somebody cancelled it',
	expired.result.why, 'expired');
check('the record of an expired guard is gone', apiFs.exists(GUARD_JSON), false);
check('THE RECORD WENT BEFORE THE RESTORE READ ANYTHING here too', captureAt(0).guard, false);
check('and the timer is stopped last on this road as well',
	asArgv(lastRun().argv), asArgv([ '/etc/init.d/bm-guard', 'stop' ]));
says('and the operator is told which snapshot went back',
	log.find(/guard expired/), /guard expired; snapshot [0-9]+-guard-expireme restored/);

// A record this process did not write, over a snapshot it did not take: the
// REBOOT road, and the reason the deadline lives in a file rather than in the
// timer's memory. `packages/bm-agent/files/etc/init.d/bm-guard:23-27` starts the timer off the file
// alone - `[ -f "$GUARD" ] || return 0` and then a procd instance - so on the
// next boot the state machine has to work from a record it has never seen and
// expire it at once, because a router that rebooted mid-change was never
// confirmed.
reset();
plantSnapshot(PLANTED);
plantGuard(PLANTED, time() - 1);
clearSeen();

let afterReboot = guard.expire();

check('a guard record left behind by a reboot expires from the file alone', afterReboot.done, true);
check('and answers 0 once the snapshot it names has gone back', afterReboot.code, 0);
check('the planted snapshot is the one that was restored', afterReboot.result.snapshot, PLANTED);
check('and the record it was read from is gone', apiFs.exists(GUARD_JSON), false);

// -------------------------------------------------------------------- forget
//
// The third answer, and the one `prerm` needs. It is NOT `confirm` - nothing
// was checked - and it is NOT `cancel` - nothing is put back. The assertion
// that matters most is the negative one: a `forget` that restored would reload
// somebody's network as a parting gift on every package removal.

reset();
let toForget = guard.arm({ reason: 'forgetme' });
clearSeen();

let forgotten = guard.forget();

check('forget answers ok', forgotten.ok, true);
check('the record a forget dropped is gone', apiFs.exists(GUARD_JSON), false);
check('and nothing reads back as armed after a forget', guard.active(), null);
check('NOTHING WAS RESTORED - a restore always reads the live config first, and nothing was read',
	length(captureSaw), 0);
check('AND THE CONFIGURATION WAS NOT COMMITTED', uciFake.commits('network'), 0);
check('THE SNAPSHOT STAYS WHERE IT IS', apiFs.isDir(SNAP_DIR + '/' + toForget.snapshot), true);
check('and the forgotten guard snapshot is still readable',
	reasonOfSnapshot(toForget.snapshot), 'guard-forgetme');
check('forget runs exactly one command', length(runSaw), 1);
check('and it is the timer being stopped, so procd does not respawn a countdown with nothing to count',
	asArgv(runAt(0).argv), asArgv([ '/etc/init.d/bm-guard', 'stop' ]));

reset();
let forgotNothing = guard.forget();

check('forget with NOTHING armed is still ok - it asks for a state, not for a change',
	forgotNothing.ok, true);
check('and it still stops the timer', asArgv(runAt(0).argv),
	asArgv([ '/etc/init.d/bm-guard', 'stop' ]));
check('and it logs no error, because a router with no guard is prerm\'s ordinary road',
	log.count(/forget could not remove/), 0);

// A forget over a record that will not read: the record is unlinked, nothing is
// restored, and - because `active()` is stricter than "a file is there"
// (`bm/agent/ctl/guard.uc:163-175`) - the answer is still ok.
reset();
store.seed(GUARD_JSON, '{not json at all');
clearSeen();

let forgotCorrupt = guard.forget();

check('forget over an unreadable guard record is ok too', forgotCorrupt.ok, true);
check('and the unreadable record is off the disk', apiFs.exists(GUARD_JSON), false);
check('with nothing restored', length(captureSaw), 0);

// ------------------------------ nothing else arms a guard (T44, M3 verification)
//
// `bm.agent readiness`'s M3 list carries "`guard_status.armed` false after every
// 2.5.0-fixture write", and until T44 nothing asserted it: the guard's own
// probe proved that `arm()` arms and that a broken record does not, and every
// OTHER write in the milestone was simply assumed to leave the guard alone.
// `take()` is the one worth pinning, because it is the call `arm()` itself makes
// - a snapshot is what a guard is a promise about - so an `arm()` that leaked
// its record-writing into `take()` would look identical from the outside until
// a router with a plain `bmctl snapshot` behind it started counting down to a
// rollback nobody asked for.
//
// THESE FOUR CARRY NO TEETH CASE OF THEIR OWN, said here rather than left for
// somebody to discover from the manifest. The property - "a status that says
// armed when nothing is" - already has one ("a guard whose record will not
// write is not armed", `packages/ci/teeth/agent-ctl-guard.json`); what these
// add is a second ARRANGEMENT of it, and every mutation that would red them is
// an addition to code that does not exist (a `take()` that writes a guard
// record, a `take()` that starts a timer) rather than a change to code that
// does. A plant has to be a change to shipped code, so there is none to write.
reset();

let plain = snapshotTake('probe', null);

check('an ordinary snapshot is taken', plain.ok, true);
check('AND IT ARMS NOTHING - a write is not a promise to undo itself',
	guard.status().armed, false);
check('there is no guard record on the disk for it either', apiFs.exists(GUARD_JSON), false);
check('and no countdown timer was started', length(runSaw), 0);

report();
