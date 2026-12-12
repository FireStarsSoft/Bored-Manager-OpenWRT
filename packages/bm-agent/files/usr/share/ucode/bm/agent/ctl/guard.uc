// Commit-confirm: a change that nobody confirms puts itself back.
//
// This is the one thing in the whole project that cannot be done from the app.
// Once a change has taken SSH down there is nobody left to type the command
// that would undo it - the connection the command would arrive on is the thing
// that broke. So the undo has to be armed *before* the change, by something
// already on the router, running on a timer that is not the process making the
// change. It is the same idea as `commit confirmed` on JunOS and RouterOS, for
// the same reason.
//
// The shape of it:
//
//   arm      snapshot, write the deadline, start /etc/init.d/bm-guard
//   ...      the change is applied by whoever asked for the guard
//   confirm  the caller got an answer back, so the change stands: file removed,
//            timer stopped
//   expire   nobody confirmed in time: the snapshot goes back and the network
//            is reloaded
//
// The deadline lives in a file rather than in the timer's memory, which is what
// makes it survive the timer being killed and the router being rebooted: on the
// next boot the init script sees the file, starts the timer again, and it
// expires immediately - which is exactly right, because a router that rebooted
// mid-change was never confirmed.
//
// That paragraph is not a description of an intention; it is `start_service()`
// in `packages/bm-agent/files/etc/init.d/bm-guard:23-27`, whose whole body past the comment is
// `[ -f "$GUARD" ] || return 0` and then a procd instance. The record IS the
// arming.
//
// (The header above is `bm/guard.uc:1-24`, carried over rather than summarised,
// because it is the argument for the subsystem existing and it has to travel
// with the code that implements it.)
//
// --------------------------------------------- WHAT CAME HERE AND WHAT DID NOT
//
// `bm/guard.uc:1-216` - the state machine, `active/status/arm/confirm/cancel/
// expire/forget` plus the private `finish` and `service` - and nothing else.
//
// `withGuard` and `withGuardAsync` (`bm/guard.uc:218-579`) DO NOT COME, and
// this file neither moves them, imports them nor names them at a call site
// (D134, open item O75). They have to be reachable from all three daemons, and
// `packages/docs/layers.md#anchor:feature-scoping` refuses `ctl -> ctl` across
// features: putting them here would be green today and red at T47/T51/T60, when
// `bm-pppoe-pool` and `bm-wanbind` stop being `legacy` and can no longer reach
// a `bm.agent` controller at all. `api` was where they used to live and D80/D84
// took them out for the opposite reason - four steps across two subsystems with
// a policy between them is coordination, which
// `packages/docs/layers.md#anchor:api-independence` refuses in `api`. `lib` and
// `model` may not import `api/ubus`. So there is no layer in today's model that
// can hold them, and until one exists they stay in `bm/guard.uc`, which is
// `legacy` and may reach `api`.
//
// NOTHING HERE IMPORTS `bm.guard`. The legacy file becomes a shim that
// re-exports the names below; an import in the other direction would close that
// into a cycle.
//
// ------------------------------------------------------ THE THREE PORTED DOORS
//
// Same behaviour, different doors, and each one changed shape on the way:
//
//   `bm.state`  -> `bm.api.state`.  `write` no longer answers a plain truthy
//                  value on every road; see `arm`.
//   `system()`  -> `bm.api.procd.service`.  A ctl file may not call `system` at
//                  all (`packages/docs/layers.md#anchor:refusals`); see
//                  `service` below and the SHOUTING block in `arm`.
//   `bm.log`    -> `bm.lib.log`.
//
// `bm.snapshot.take` and `bm.restore.restore` become `bm.agent.ctl.snapshot`
// and `bm.agent.ctl.restore` - the same two names with the same two meanings,
// one layer along.
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/guard.uc` and the other flat files this one was
// ported from became SHIMS in the same task - a few dozen lines of re-export - so those
// line numbers resolve to nothing, or worse, to a line of the shim that says
// something else entirely. They are kept because a reader comparing the port
// against the release it came from needs to know WHERE in that file each
// decision sat, and `git show` is where the file itself is.
//
// No gate can see this: `check-docs.mjs` reads `packages/docs/` and nothing
// else, so a `file:line` in a `.uc` header is checked by nobody. It is said
// here once rather than left to be discovered - and it is the reason a
// citation into a file that is still LIVE was audited line by line at T37,
// while these were not.

import { err, notice } from 'bm.lib.log';
import { service as procdService } from 'bm.api.procd';
// `DIR` is imported for ONE log sentence and no path this file builds. The
// sentence names the file a person has to delete by hand on the worst road in
// `arm`, and `bm/api/state.uc:87-92` records that spelling `/etc/bm` out as a
// literal is how three copies of it came to exist; deriving it costs one name
// on a line that was already here.
import { DIR, read, remove, write } from 'bm.api.state';
import { restore } from 'bm.agent.ctl.restore';
import { take } from 'bm.agent.ctl.snapshot';
// The one table that decides run/arm/join, shared with the two daemons rather
// than spelled a second time here. `bm/ctl/guarded.uc`'s own wrappers cannot
// be used from this package: they arm over the bus, and for `bm.agent` that
// is a synchronous call to its own object from inside its own uloop.
import { routeGuard } from 'bm.ctl.guarded';

// The one state name this file reads or writes, and it has one writer in the
// whole tree (`bm/api/state.uc:52-53`). It is inside `^[A-Za-z0-9_-]{1,48}$`
// (`bm/api/state.uc`'s `NAME`), which is what makes `api/state`'s `bad-state-name`
// refusal unreachable from here - see `arm` for why the test still allows for
// it.
const NAME = 'guard';

// The init script the record arms. A row of `api/procd`'s per-service verb
// table carrying all six verbs (`bm/api/procd.uc:145`), so `start` and `stop`
// are both sayable and nothing outside that row is.
const SERVICE = 'bm-guard';

/**
 * Two minutes. Long enough for an app on the far side of a slow link to read
 * the router back and confirm, short enough that somebody watching a dead SSH
 * session does not give up first.
 */
export const DEFAULT_TIMEOUT = 120;

// Below this there is not enough time for the change to settle, let alone for
// anything to check it; above it, a person waiting for their network to come
// back has already power-cycled the router.
const MIN_TIMEOUT = 15;
const MAX_TIMEOUT = 3600;

// THIS SENTENCE IS AN INTERFACE, NOT A MESSAGE. DO NOT REWORD IT AND DO NOT
// SLUGIFY IT.
//
// It is compared BY VALUE by `bm/guard.uc:250`'s `const ALREADY`, which is what
// `armed()` (`bm/guard.uc:351`) tests to tell "one is already armed" - the one
// answer that refuses a guarded write outright - from every other reason arming
// failed, which run unguarded instead. `packages/ci/probes/api/guard.uc:61`
// holds its own copy, and the answer recorded for
// `packages/ci/probes/contract/baseline_2_5_0.uc:189` - a `guard_arm` made
// against a record planted one line earlier at `:187` - carries it verbatim
// into the golden output. A reword here silently turns that row into an
// unguarded run.
//
// AND IT IS NOT A `bm.lib.errors.refusal`. Every `{ok:false, reason}` this file
// answers is a REPORT a surface prints, not the slug shape `bm.lib.errors` asks
// for; converting these to slugs would break the comparison above and every
// sentence `bmctl config` renders. The distinction is the one
// `packages/docs/layers.md#anchor:refusals` draws, read from the side that does
// not apply.
const ALREADY = 'a guard is already armed - confirm or cancel it first';

/**
 * `/etc/init.d/bm-guard <action>`, through the one door a ctl file has.
 *
 * WAS `system([ '/etc/init.d/bm-guard', action ])` (`bm/guard.uc:49-53`). The
 * reason it was `system` and not `popen` is unchanged and still worth keeping:
 * nothing here reads the output, and the guard has to work when the router is
 * in a state where reading a pipe is the least of the worries.
 *
 * The answer is `{ok, code, reason}` (`bm/api/procd.uc:280-307`), never the raw
 * int the legacy call returned, and the two failure shapes it folds together
 * are worth naming once here rather than at each call site: a verb outside the
 * table answers `{ok:false, code:null}` without running anything
 * (`bm/api/procd.uc:284`) and a run that would not spawn answers the same
 * (`:299-300`). `code: null` is therefore "this never ran", and `ok` is
 * `code == 0` (`:303`).
 */
function service(action) {
	return procdService(SERVICE, action);
}

/** The guard in force, or null. */
export function active() {
	let entry = read(NAME);

	// `api/state.read` answers the value, `null` for absent-or-unparseable, or a
	// refusal for a name outside its pattern (`bm/api/state.uc:178-182`). A
	// refusal is an OBJECT, so the second half of this test is what keeps one
	// from being handed out as a guard record; `NAME` cannot earn one, and the
	// test was already written this way at `bm/guard.uc:58`.
	if (type(entry) != 'object' || type(entry.deadline) != 'int')
		return null;

	return entry;
};

/**
 * The guard in force, reshaped into the wire-safe answer a caller reads
 * rather than the raw record `active()` returns: `{armed:false}` when
 * nothing is armed, `{armed:true, snapshot, reason, armedAt, deadline,
 * remaining}` when something is. This IS `guard_status` -
 * `bm/agent/ctl/router.uc:107` binds it as `status as guardStatus` under
 * `bm.agent.ctl.guard.status` - so it is what every surface polls to render
 * an armed banner or a countdown; `active()` two functions above answers
 * null or an object with no field a caller may safely assume, which is why
 * no view or controller calls it - only `packages/ci/probes/agent/ctl_guard.uc`
 * reaches past this shape to assert on the raw record directly.
 */
export function status() {
	let entry = active();

	if (!entry)
		return { armed: false };

	return {
		armed: true,
		snapshot: entry.snapshot,
		reason: entry.reason,
		armedAt: entry.armedAt,
		deadline: entry.deadline,
		// Negative once it is overdue, which is a state a surface should show as
		// "restoring" rather than as a countdown that has gone strange.
		//
		// IT REALLY IS REACHABLE, and the checked answer belongs beside the claim.
		// Nothing prunes this record on its deadline: `active()` above tests only
		// that `deadline` is an int, and the only writers of `guard.json` in the
		// whole tree are the functions in this file (`bm/api/state.uc:52-53` says
		// so and a repo-wide search agrees). So an overdue record simply sits
		// there until something here removes it. Three ordinary ways in: the timer
		// polls every two seconds (`packages/bm-agent/files/usr/libexec/bm/guard-timer.sh:20`), so every
		// guard passes through up to two seconds of negative; `/etc/init.d/bm-guard`
		// is `START=96`, after `bm-agent`, so a `status()` answered during boot
		// reads a record whose deadline expired while the router was off; and
		// procd gives up after five respawns (`packages/bm-agent/files/etc/init.d/bm-guard:35`), after
		// which the record is overdue with nothing counting at all.
		//
		// WHICH IS WHY "restoring" IS THE OPTIMISTIC READING AND NOT THE ONLY ONE.
		// The two surfaces that render it say "restoring now" outright
		// (`bm/cliconfig.uc:278-279`, `packages/bm-ui/src/components/GuardBar.tsx:92`; LuCI's until 2.7.0)
		// and the third clamps it away
		// (module 3.6.0's readiness rows clamped it with `Math.max(remaining, 0)`;
		// 3.7.0 renders this row as the router wrote it). On the
		// last two roads above nothing is restoring and nothing is going to; the
		// honest sentence is "the deadline has passed", and telling the two apart
		// needs a fact this record does not carry - whether the timer is alive.
		// Left as it is, because a wrong "restoring" is a person waiting a moment
		// too long and a wrong "nothing is happening" is a person power-cycling a
		// router mid-restore. Recorded for the design owner rather than decided
		// here.
		remaining: entry.deadline - time()
	};
};

/**
 * Arm the guard. Returns { ok, snapshot, deadline }.
 *
 * The snapshot is taken here rather than by the caller, because the whole
 * promise is that the thing to go back to was captured before the change, and a
 * caller that forgot would only find out at the moment it mattered.
 */
export function arm(options) {
	let opts = type(options) == 'object' ? options : {};

	if (active())
		return { ok: false, reason: ALREADY };

	// A TIMEOUT THAT IS NOT AN INT IS REFUSED, NOT SUBSTITUTED, and that is a
	// change from the line this ports. `type(opts.timeout) == 'int' ? ... :
	// DEFAULT_TIMEOUT` turned `'60'` and `90.5` into 120 SILENTLY, while `0`
	// and `-1` reached the bounds test and were refused - so one class of bad
	// value said so and another substituted a window three times the one the
	// caller asked for and reported `{ok:true, timeout:120}`. A guard is a
	// promise about a deadline; answering `ok` over a different deadline is
	// the shape of promise this file must not make.
	//
	// `null` AND ABSENT STILL MEAN THE DEFAULT, because that is what
	// `bm/agent.uc:130-134` sends: `guard_arm`'s template declares
	// `timeout: 0` and the wrapper turns 0-or-absent into `null` before
	// calling. So the bus road is unchanged and only an in-process caller
	// with a bug can reach the new refusal.
	if (opts.timeout !== null && type(opts.timeout) != 'int') {
		return {
			ok: false,
			reason: 'timeout is ' + type(opts.timeout) + ', and a guard window is a whole number of seconds'
		};
	}

	let timeout = type(opts.timeout) == 'int' ? opts.timeout : DEFAULT_TIMEOUT;
	if (timeout < MIN_TIMEOUT || timeout > MAX_TIMEOUT) {
		return {
			ok: false,
			reason: sprintf('timeout has to be between %d and %d seconds', MIN_TIMEOUT, MAX_TIMEOUT)
		};
	}

	// AN EMPTY REASON IS `'guard'`, AND THE TYPE TEST ALONE DID NOT DO THAT.
	// `''` IS a string, so it passed straight through and the router got a
	// snapshot called `<epoch>-guard-` with a dangling hyphen, a `logread` line
	// reading `guard armed for 120s against snapshot <id> ()`, and
	// `bmctl config status` printing `guard on <id>: 118s left ()`. It is
	// reachable from the bus, not only in-process: `bm/agent.uc:130-134`'s
	// `guard_arm` declares `reason: ''` and passes `text(args.reason)`, so a
	// call naming no reason sends exactly this - and LuCI grants `guard_arm`
	// to a web session.
	//
	// THE RULE EXISTED AND D134 MOVED THE CODE OUT FROM UNDER IT.
	// `bm/guard.uc`'s `reasonOf` trims and defaults for exactly this
	// ("a reason is never empty by the time it leaves this file"), but it
	// guards the WRAPPERS, which stayed behind when the state machine came
	// here - so `bm.agent`'s own `guard_arm` road, which calls `arm()`
	// directly, never passed through it. Found at T37 by the probe agent.
	// Trimmed as well as defaulted, for the same reason: `'  '` is no more a
	// reason than `''` is.
	let said = (type(opts.reason) == 'string') ? trim(opts.reason) : '';
	let reason = length(said) ? said : 'guard';

	// `'guard-' + reason` IS A RETENTION CLASS, NOT A LABEL. `bm/guard.uc:104`,
	// unchanged to the character. The id a snapshot ends up with is
	// `sprintf('%d-%s', time(), slug(reason))` (legacy `bm/snapshot.uc:242`,
	// which `bm.agent.ctl.snapshot` carries over unchanged), so this prefix
	// becomes the FIRST SLUG SEGMENT AFTER THE EPOCH -
	// `1757000000-guard-tune_set` - and that
	// segment is the only evidence `bm.agent.model.snapshot_meta.isGuard` has
	// (`:177-186`, matching `^[0-9]+-guard(-[a-z0-9-]*)?$`). A `guard-` PREFIX
	// test would match no real id at all. R20 prunes guard
	// snapshots in a class of their own precisely because one is armed before
	// every write, and ten of them would otherwise push out every snapshot a
	// person took by hand (`bm/agent/model/snapshot_meta.uc:19-30`). Change this
	// string and R20 goes on looking implemented while matching nothing.
	let snapshot = take('guard-' + reason);

	// `type(...) != 'object'` FIRST, in a file that tests it everywhere else.
	// `take()` always answers an object today; the day it gains a `null` road
	// this line raises inside a daemon instead of refusing, and reaching into
	// a null raises on this build. One test, at the boundary between two
	// controllers, is what keeps that a refusal.
	if (type(snapshot) != 'object' || !snapshot.ok)
		return { ok: false, reason: 'cannot take a snapshot to guard with: ' + snapshot.reason };

	let entry = {
		snapshot: snapshot.id,
		reason: reason,
		armedAt: time(),
		deadline: time() + timeout
	};

	// `!== true`, WHERE `bm/guard.uc:115` WROTE `!write(...)`. `api/state.write`
	// has three answers, not two (`bm/api/state.uc:208-231`): `true`, `false` for
	// a write that did not land, and a REFUSAL OBJECT for a name outside
	// `^[A-Za-z0-9_-]{1,48}$`. An object is truthy, so the negation would have read a
	// refusal as a success and armed a guard with no record behind it. `NAME`
	// cannot earn that refusal today, which is the only reason the legacy line
	// was not a live bug; `!== true` costs nothing and stays right if the name
	// ever changes.
	//
	// `ensure()` IS NOT CALLED HERE, deliberately. `api/state.write` calls it
	// itself before writing and logs when the directory cannot be made
	// (`bm/api/state.uc:214-218`), exactly as the legacy `bm/state.uc:143-144`
	// did. A second `mkdirp` per arm would answer a question this file does not
	// read.
	if (write(NAME, entry) !== true)
		return { ok: false, reason: 'cannot write the guard record' };

	// Started after the record, never before: the timer's first act is to read
	// that file, and a timer that finds nothing simply stops.
	//
	// THE SENSE OF THE TEST BELOW IS THE WORST THING IN THIS FILE TO GET
	// BACKWARDS. Legacy asked `service('start') !== 0` against a raw exit status
	// (`bm/guard.uc:120`). `api/procd.service` answers an envelope whose `ok` IS
	// `code == 0` (`bm/api/procd.uc:303`), so the faithful port is `ok !== true`
	// - and NOT `code !== 0`, because a verb the table refuses (`:284`) and a run
	// that never spawned (`:299-300`) both carry `code: null` alongside
	// `ok: false`, and only the `ok` test reads those as failures. Inverted, this
	// line leaves a record on disk announcing an armed guard with no timer behind
	// it: the change stands for ever with nobody having confirmed it, which is
	// the single outcome this whole file exists to make impossible.
	let started = service('start');

	// The envelope comes from `api` and is always an object; the type test is
	// this file's own boundary rule, and it is one compare against a language
	// where reaching into a null raises.
	if (type(started) != 'object' || started.ok !== true) {
		// procd's own sentence goes in the log rather than into the reason below,
		// which stays the sentence it has always been.
		err('guard: /etc/init.d/' + SERVICE + ' start did not run: ' +
			((type(started) == 'object' && started.reason != null) ? started.reason : 'api/procd said nothing about it'));

		// AND THE ROLLBACK IS CHECKED, where `bm/guard.uc:121` discarded it.
		// `api/state.remove` answers a bool (`bm/api/state.uc:236-240`, into
		// `api/fs.unlink`, `api/fs_write.uc:165-171`); the record was written one
		// statement ago, so `false` here means it is STILL ON DISK. That is the
		// worst state this file can leave behind and it used to be silent: the
		// next `arm` refuses with ALREADY, and the next boot starts a timer that
		// expires immediately and restores a snapshot of a change that was never
		// applied. Logged, not branched on - there is nothing further this
		// function can do about it, and the answer below is a refusal either way.
		if (remove(NAME) !== true)
			err('guard: the timer would not start AND the guard record could not be removed; this router now claims an armed guard with nothing behind it, and the next boot will restore ' + entry.snapshot + ' against a change that was never made. Remove ' + DIR + '/' + NAME + '.json by hand.');

		return { ok: false, reason: 'cannot start /etc/init.d/bm-guard, so nothing would put the change back' };
	}

	notice(sprintf('guard armed for %ds against snapshot %s (%s)', timeout, entry.snapshot, reason));
	return { ok: true, snapshot: entry.snapshot, deadline: entry.deadline, timeout: timeout };
};

/** Keep the change. Removing the record is what disarms it; the rest is tidying. */
export function confirm() {
	let entry = active();
	if (!entry)
		return { ok: false, reason: 'no guard is armed' };

	// Same check, same reasoning as `arm`'s rollback and `finish`'s: a `false`
	// here means the record survived, so the guard the caller was just told is
	// confirmed will restore their change anyway. The ANSWER is unchanged from
	// `bm/guard.uc:135-138` - `agent.uc`'s `guard_confirm` and the recorded
	// baseline both read `{ok:true, snapshot}` - so this reports rather than
	// refuses, and the sentence is what makes the next bug report actionable.
	if (remove(NAME) !== true)
		err('guard: confirmed, but the guard record was not removed; the timer may still restore ' + entry.snapshot + ' at the deadline');

	service('stop');
	notice('guard confirmed; snapshot ' + entry.snapshot + ' kept for the history');
	return { ok: true, snapshot: entry.snapshot };
};

function finish(entry, why) {
	// The record goes first. A restore reloads the network, and if that takes
	// long enough for the timer to come round again, a record still on disk
	// would start a second restore on top of the first.
	//
	// THE ORDER ALONE DOES NOT CARRY THAT CLAIM, and `bm/guard.uc:145` threw away
	// the only fact that would. `remove` answers a bool, and `false` means the
	// file is still there - a read-only overlay is enough - so the paragraph
	// above describes an outcome the line below cannot guarantee on its own. It
	// is logged and not branched on: the restore has to happen either way,
	// because whatever is on this router right now is a change nobody confirmed.
	if (remove(NAME) !== true)
		err('guard: the guard record was not removed before restoring ' + entry.snapshot + '; if it is still on disk the timer can start a second restore on top of this one');

	// snapshotFirst so the broken state is captured before it is undone: that
	// copy is the only evidence of what actually went wrong, and it is worth
	// far more than the few kilobytes it costs.
	let result = restore(entry.snapshot, { snapshotFirst: true });

	service('stop');

	// The same boundary test as `arm`'s, for the same reason.
	if (type(result) != 'object' || !result.ok) {
		// THE SENTENCE GOES IN `reason` AND THE SLUG BESIDE IT, which is the
		// opposite of what `agent/ctl/restore.uc` does and is deliberate at this
		// one boundary. Every refusal this file answers is a REPORT a person
		// reads - "no guard is armed", this file's own `const ALREADY` - not a
		// `bm.lib.errors` refusal, and `bm/guard.uc` binds `cancel` straight
		// through to `guard_cancel`, so whatever lands in `reason` here is what
		// a 2.5.0 LuCI banner and `bmctl config cancel` print. The restore
		// controller answers the other way round (slug in `reason`, sentence in
		// `detail`), so taking its `reason` unchanged would have put
		// `import-failed` on that banner and in the ONE `logread` line an
		// operator has after an unattended expiry - the countdown fired, the
		// restore did not work, and nobody was watching. The slug is not lost:
		// it travels as `slug`, for a caller that branches.
		let said = (type(result.detail) == 'string') ? result.detail : result.reason;

		err('guard ' + why + ' but the restore failed: ' + said);
		return { ok: false, reason: said, slug: result.reason, snapshot: entry.snapshot };
	}

	notice('guard ' + why + '; snapshot ' + entry.snapshot + ' restored');
	return { ok: true, snapshot: entry.snapshot, restored: result.restored, why: why };
}

/**
 * Put it back now, without waiting for the deadline. What "Undo" is.
 */
export function cancel() {
	let entry = active();
	if (!entry)
		return { ok: false, reason: 'no guard is armed' };

	notice('guard cancelled; restoring snapshot ' + entry.snapshot);
	return finish(entry, 'cancelled');
};

/**
 * What the timer calls, once every few seconds.
 *
 * The three answers are exit codes rather than a report, because the caller is
 * a shell loop with no JSON parser and no need for one:
 *
 *   0  nothing left to guard - confirmed, cancelled, or just restored
 *   2  still inside the deadline; ask again shortly
 *   1  something is wrong that another few seconds will not fix
 *
 * THE THREE NUMBERS ARE AN INTERFACE AND MAY NOT BE RENUMBERED. The loop is
 * `packages/bm-agent/files/usr/libexec/bm/guard-timer.sh:22-35`, which branches on `-ne 2` alone and
 * `exit`s with whatever else it got; `bm/cliconfig.uc:288-295` is what turns
 * this record into that process exit status, `return result.code` at `:294`.
 * A 2 that became a 0 stops the countdown one poll in, and a 0 that became a 2
 * makes procd respawn a resolved guard until it hits the retry limit.
 */
export function expire() {
	let entry = active();
	if (!entry)
		return { done: true, code: 0 };

	if (time() < entry.deadline)
		return { done: false, code: 2, remaining: entry.deadline - time() };

	let result = finish(entry, 'expired');
	return { done: true, code: result.ok ? 0 : 1, result: result };
};

/**
 * Drop the record without restoring anything.
 *
 * The third answer, and the one `prerm` needs: the packages are going away, so
 * there will shortly be nothing left to expire the guard, and firing it on the
 * way out would reload somebody's network as a parting gift. It is not
 * `confirm` - nothing was checked and nothing is being promised - and it is not
 * `cancel`, which would put the change back. The snapshot stays where it is.
 *
 * Always ok, deliberately. "There was nothing armed" is the state this asks
 * for, not a failure to reach it.
 */
export function forget() {
	// THE `active()` READ IS WHAT MAKES THE LOG LINE BELOW HONEST, and it is the
	// only reason it is here. `api/state.remove` answers a bool that folds two
	// findings into one `false`: `api/fs.unlink` is `os.unlink(path) === true`
	// (`api/fs_write.uc:170`), so a file that was never there and a file that
	// could not be unlinked are the same answer. "There was nothing armed" is
	// this function's ORDINARY road - `bm/cliconfig.uc:262` renders it as "no
	// guard was armed" - so logging on a bare `false` would put a warning in
	// `logread` every time `prerm` runs on a router with no guard. Knowing a
	// record was there first is what separates the two, and it costs one read on
	// a path that runs twice in a package's life.
	//
	// It is not a perfect separator and the gap is worth one line: `active()` is
	// stricter than "a file is there" - it answers null for a record that will
	// not parse or carries no int `deadline` (`:152`) - so an unreadable record
	// that also would not unlink goes unlogged. Chosen over an `api/fs.exists`
	// import for a corner of a corner, and written down rather than left to be
	// discovered.
	//
	// The `ok` is still about the STATE ASKED FOR and not about this call, which
	// is the whole of the paragraph above. `bm/guard.uc:210` discarded `remove`'s
	// answer entirely, and on that road `prerm` walks away believing the
	// countdown is gone when the record is still on the overlay.
	let entry = active();

	if (remove(NAME) !== true && entry)
		err('guard: forget could not remove the guard record for snapshot ' + entry.snapshot + '; it is still on disk, and a timer that is still running will restore that snapshot at the deadline');

	// Same order as confirm(): the record is what disarms, stopping the timer is
	// tidying. Without it procd would respawn a countdown that finds nothing to
	// count until it hits the retry limit.
	service('stop');
	return { ok: true };
};

/**
 * `config_restore`, with the guard §5.2 has always said it runs inside.
 *
 * WHY THIS IS HERE AND NOT IN `restore.uc`. `cancel` and `expire` above both
 * call `restore()` to put a snapshot back. If the arming lived inside
 * `restore()`, a cancel under the 3.0.0 `auto` default would arm a SECOND
 * guard while undoing the first, and a router that kept failing would arm one
 * per countdown for ever. `restore.uc`'s header says nothing in that file
 * arms anything; that stays true, and the verb that a person calls arms here
 * instead, where the guard already lives.
 *
 * THE ROWS ARE `bm/ctl/guarded.uc`'s, not a second copy: `'off'` runs bare,
 * `'arm'` arms, an absent key or `''` asks the policy (`auto` from 3.0.0), and
 * a snapshot id RUNS INSIDE the guard already armed for it. A join whose id is
 * not the armed one is refused rather than silently run bare - a caller that
 * named a guard is telling us it believes it is covered, and running anyway
 * would make that belief false at the one moment it matters.
 *
 * `guard` is hung off the answer the way `update_apply` hangs it off its own
 * (`bm/agent/ctl/update.uc:1212-1226`), so a surface can say what net the
 * change ran under without a second call.
 */
export function runGuarded(guardArg, reason, fn, timeout) {
	let step = routeGuard(guardArg);

	if (step.mode == 'join') {
		let live = active();

		if (!live || live.snapshot != step.want)
			return { ok: false, guard: { armed: false },
				reason: 'no guard is armed for ' + step.want + ', so this would have run with no net at all' };

		return { ...fn(), guard: { armed: true, snapshot: live.snapshot, joined: true } };
	}

	if (step.mode != 'arm')
		return { ...fn(), guard: { armed: false } };

	let armed = arm({ timeout: timeout, reason: reason });

	if (!armed.ok)
		return { ok: false, guard: { armed: false },
			reason: 'could not arm the guard, so nothing was started: ' + armed.reason };

	// The `Guard` RECORD, built here rather than `arm()`'s own reply passed
	// through. They are close enough to be mistaken for each other and are not
	// the same shape: `arm()` answers `{ok, snapshot, deadline, timeout}`, and
	// `ok` and `timeout` are not fields of the record the contract publishes
	// under this key (`packages/contract/bm.agent.json`, record `Guard`). A
	// caller reading `guard.ok` would be reading a key no other guarded verb
	// carries.
	return { ...fn(), guard: { armed: true, snapshot: armed.snapshot, deadline: armed.deadline } };
};

/** `config_restore`, on the arming list since §5.2 was written. */
export function restoreGuarded(id, options) {
	let opts = (type(options) == 'object') ? options : {};

	// A DRY RUN ARMS NOTHING. It reads every package and writes none
	// (`bm/agent/ctl/restore.uc:615`), so a countdown over it would take a
	// snapshot of a router nothing was about to change, and would then be in
	// the way of the real restore that follows it - `arm` refuses a second
	// guard while one is live.
	if (opts.dryRun === true)
		return restore(id, { dryRun: true });

	return runGuarded(opts.guard, 'restore-' + id, () => restore(id, {}), opts.timeout);
};
