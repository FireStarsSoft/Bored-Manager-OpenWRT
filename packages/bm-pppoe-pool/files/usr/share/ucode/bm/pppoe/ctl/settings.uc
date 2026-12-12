// The four numbers this daemon runs on, read and written.
//
// `enabled` (whether it watches at all), `counter_interval` (how often a pass
// happens), `redial_after` and `redial_batch` (how patient the watchdog is and
// how many members it may dial at once). They live in `/etc/config/bm_pppoe`'s
// `main` section, and nothing else in this package writes that section.
//
// THIS IS THE FIFTH ARMING VERB, AND THE FIRST THAT IS NOT A POOL. §5.2's
// closed list is `bm.pppoe pool_create, pool_add, pool_set, pool_delete,
// settings_set` (`bm/ctl/guarded.uc:8`), and T47 wired the four pool verbs;
// this one was left behind in `pppoe/service.uc` because there was no
// controller to put it in. `settings_set` with `enabled: false` stops the
// watchdog on a router whose sessions are being watched by nothing else, which
// is exactly the class of change a countdown exists for: the guard arms, the
// work runs, and if nobody says "keep it" the agent rolls the config back.
//
// `withGuardAsync` AND NOT `withGuard`, for the reason `ctl/pools.uc` gives at
// length: on the `off` road - every call at today's default policy - `fn` runs
// and `done` is called before the wrapper returns, so the shim in
// `pppoe/service.uc` can capture the reply in a local and say so if the road
// ever went asynchronous under it. T50 gives the view the `defer`/`reply` pair
// this shape was written for.
//
// WHAT IS NOT GUARDED, and deliberately: `settings_get`. It reads.

import { commit as uciCommit, ensureSection, writeOptions } from 'bm.api.uci';
import { refusedBeforeGuard, withGuardAsync } from 'bm.ctl.guarded';
import { isRefusal, reasonOf } from 'bm.lib.errors';

import * as settingsModel from 'bm.pppoe.model.settings';
import * as live from 'bm.pppoe.ctl.live';

const PACKAGE = 'bm_pppoe';
const SECTION = 'main';
const KIND = 'pppoe';

/**
 * The settings as the wire spells them.
 *
 * Read off `ctl/live`'s held record rather than off the disk: the controller
 * re-reads `/etc/config/bm_pppoe` whenever it is told to, and a `settings_get`
 * that opened its own cursor could answer something the running loops are not
 * using.
 */
export function get() {
	let main = live.settings();

	return {
		enabled: main.enabled,
		counter_interval: main.counterInterval,
		redial_after: main.redialAfter,
		redial_batch: main.redialBatch
	};
};

/**
 * Only the keys that arrived are written, and the ones that did not are LEFT.
 *
 * `managed` is exactly the keys being written rather than all four, which is
 * the difference between a partial edit and a reset: `api/uci.writeOptions`
 * removes every managed option the caller did not ask for, so naming all four
 * here would make `settings_set { counter_interval: 20 }` delete `redial_after`
 * from the file and put the daemon back on the default for it.
 *
 * THROUGH `api/uci` AND NOT A RAW CURSOR, which is what T49 changes about this
 * write (`pppoe/service.uc:258-275` opened its own). Three things come with the
 * door: a section of this name and another TYPE is refused rather than written
 * onto, a value uci cannot hold is refused by name, and a commit that lands
 * invalidates the api's read cache and tells the other daemon to do the same -
 * none of which the raw cursor did.
 */
function write(args) {
	let wanted = {};

	if (exists(args, 'enabled'))
		wanted.enabled = (args.enabled === true || args.enabled == '1') ? '1' : '0';
	if (exists(args, 'counter_interval'))
		wanted.counter_interval = sprintf('%d', args.counter_interval);
	if (exists(args, 'redial_after'))
		wanted.redial_after = sprintf('%d', args.redial_after);
	if (exists(args, 'redial_batch'))
		wanted.redial_batch = sprintf('%d', args.redial_batch);

	if (!length(keys(wanted)))
		return { ok: true, changed: [] };

	let made = ensureSection(PACKAGE, SECTION, KIND);

	if (made.ok !== true)
		return made;

	let written = writeOptions(PACKAGE, SECTION, wanted, keys(wanted));

	if (written.ok !== true)
		return written;

	let landed = uciCommit(PACKAGE);

	// `null` is every road on which uci did not answer - no cursor, a package
	// that would not load, a commit that did not land - and it is not something
	// a caller can fix by fixing its call, so it keeps 2.5.0's own sentence.
	if (landed === null || landed.ok !== true)
		return { ok: false, reason: 'the settings could not be committed' };

	return { ok: true, changed: written.changed };
};

/**
 * The work `settings_set` does, inside the guard.
 *
 * THE RANGE CHECK IS NOT HERE ANY MORE, AND THAT IS ONE SPELLING RATHER THAN
 * TWO. It moved up into `set()` at T52 so a refused write never arms a guard
 * (O102). Leaving a copy behind read as defence in depth and was not: `set()`
 * is this function's only caller, so the second copy could not be reached from
 * any road - and the teeth matrix said so out loud, turning an existing case
 * ("settings_set skipping the range check") green, because knocking out one of
 * two identical gates changes nothing. `model/settings.uc`'s own header is
 * about exactly this shape for the bounds themselves; the same argument
 * applies to the call.
 *
 * `ctl/pools.uc` keeps its checks in both places and that is NOT the same
 * situation: `createPool` is reached by two verbs, only one of which can
 * pre-check, and `setPool` still owns the payload road the early check skips.
 * There the second copy is reachable; here it was not.
 */
function setSettings(args) {
	try {
		let done = write(args);

		if (done.ok !== true) {
			return {
				ok: false,
				reason: isRefusal(done) ? reasonOf(done) : (type(done.reason) == 'string' ? done.reason : 'the settings could not be written')
			};
		}
	}
	catch (e) {
		return { ok: false, reason: 'cannot write settings: ' + e };
	}

	// Applied now, not at the next restart: the pass timer is re-armed with the
	// new interval, and a daemon switched off stops watching immediately. The
	// controller owns the loops, so it is the one that does it.
	live.applySettings();

	return { ok: true, settings: get() };
};

/**
 * O102, AND THE ORDER IS THE WHOLE OF IT.
 *
 * The range check is a pure function over the caller's own arguments
 * (`model/settings.refusal`) and writes nothing, so it runs OUT HERE, before
 * the wrapper. `withGuardAsync` arms first and runs `fn` second, so until T52
 * `settings_set { counter_interval: 0 }` - one digit short - cost `bm.agent` a
 * snapshot and a live countdown before this object's own check refused it, and
 * the corrected command a second later was refused as well because the agent
 * will not arm a second guard while one is live. A typo locked the operator
 * out until the countdown expired.
 *
 * AND IT IS THE ONLY COPY. The first draft left one inside `setSettings` as
 * well; `setSettings` has exactly one caller, so that copy was unreachable, and
 * the teeth matrix proved it by turning an existing case green - see that
 * function's own header.
 */
export function set(args, done, caller) {
	let refused = settingsModel.refusal(args);

	if (refused)
		return refusedBeforeGuard(refused, null, done);

	return withGuardAsync(args.guard, 'settings_set', () => setSettings(args), caller, done);
};
