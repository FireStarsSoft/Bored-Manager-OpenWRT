// The init-script verbs, procd's own liveness, and the two things a daemon does
// with a service that is not "run it now". §4.13.
//
// PER-SERVICE VERB ALLOWLISTS, NOT ONE VERB LIST (§4's eighth convention [K7]).
// `/etc/init.d/firewall stop` is not "stop the firewall": `stop_service()` is
// `fw4 flush` (`firewall4-src/root/etc/init.d/firewall:20-22`), and `flush()` is
//
//     nft list tables | while read dummy family table; do
//             nft delete table "$family" "$table"
//     done
//
// (`firewall4-src/root/sbin/fw4:58-69`) - every nft table of EVERY family on the
// router, including tables no OpenWrt package owns. One global verb list would
// make that one typo away for every caller in this tree; a table keyed by
// service is what makes `('firewall','stop')` unsayable. `fw4 restart` is not
// the same trap - it is `stop || rm -f $STATE; start` where `stop()` deletes
// only `inet fw4` (`fw4:48-56`, dispatch at `:107-111`) - but `firewall` still
// gets `reload` alone here, because nothing in this tree has a reason to take
// the ruleset down and put it back.
//
// -------------------------------------------------------------- upgrade facts
//
// Everything below was read in the pinned clones, and each line is the one a
// reader should open rather than trust this paragraph.
//
// `reload` FALLS BACK TO `start`, NOT `restart`. For a `USE_PROCD=1` script,
// `reload()` runs `reload_service` if the script defines one and otherwise
// `start` (`openwrt-src/package/base-files/files/etc/rc.common:165-172`). That
// block is sourced AFTER the init script itself (`:119`, then `[ -n
// "$USE_PROCD" ] && {` at `:121`), so it overrides the non-procd default at
// `:19-21` where `reload()` really is `restart`. Which of the two a given
// service does depends on which kind of script it is.
//
// `start` RE-SENDS THE SERVICE DEFINITION, and procd restarts a RUNNING
// instance only when that definition CHANGED. `start` is `rc_procd
// start_service` (`rc.common:137-142`), which is `procd_open_service` … the
// script's own `start_service` … `procd_close_service "set"`; procd's `set`
// reaches `instance_update` (`procd-src/service/instance.c:1572-1592`): an
// instance that is not running is started, one that is running is restarted
// only `if (changed)` (`:1583-1584`), where `changed` is
// `instance_config_changed` (`:944-1063`; §4.13 cites `:945-1010`, which is the
// same function short of its last fifty lines) - command, env, user, limits,
// respawn numbers, and THE TRACKED `file` LIST at `:971`, whose comparison is an
// md5 of each file's contents (`instance_file_cmp` `:1083-1089`,
// `instance_file_update` `:1092-1122`). So `procd_set_param file`
// on a config file is what makes an upgrade of that file a restart, and an
// upgrade that changes only the ucode a daemon runs changes NOTHING procd
// compares - which is why bm's own postinst defers a restart of its own
// (`packages/bm-agent/Makefile:270-291`).
//
// A PROCD-INTERNAL RESTART RUNS ONLY THE `running` VERB. `instance_exit` ends
// with `if (restart) { instance_start(in); rc(in->srv->name, "running"); }`
// (`instance.c:887-890`), and `rc()` runs `/etc/init.d/<name> <param>`
// (`procd-src/rcS.c:209-212`) - so the only init-script code a procd restart
// executes is `running()`, which is `service_running` (`rc.common:174-176`).
// `stop()` - and with it `service_stopped` (`rc.common:156-163`) - is reached
// ONLY from rc.common's own `stop`/`restart` (`:23-28`), i.e. from an explicit
// stop, or from `reload_service`'s `|| restart` fallback where a script writes
// one. A cleanup a daemon needs on every restart cannot live in `service_stopped`.
//
// apk's SEQUENCE, and the one part of it that is not in any clone.
// `default_postinst` (`openwrt-src/package/base-files/files/lib/functions.sh:354-413`)
// ends with a loop over every `/etc/init.d/` file the package installed
// (`:400-410`): `enable` unless `PKG_UPGRADE=1` (`:405-407`) and then `start`
// unconditionally (`:408`) - on an install AND on an upgrade. `default_prerm`
// (`:219-248`) is the mirror, `disable` under the same guard (`:240-242`) and
// `stop` unconditionally (`:243`), and the build generates it into
// `pre-deinstall` alone (`openwrt-src/include/package-pack.mk:548-556`);
// `post-upgrade` is `export PKG_UPGRADE=1` plus the post-install body
// (`:542-546`). THAT apk-tools 3.0.5 RUNS pre-/post-upgrade AND NEVER
// pre-deinstall ON AN UPGRADE IS APK BEHAVIOUR, NOT IN THE CLONE: apk-tools is
// not vendored here, so it is verify-on-rig (T69's `logread` row), and the
// `PKG_UPGRADE` guards stay as belt and braces [F01].
//
// `respawn 3600 5 0` = threshold, delay, retry. `instance_config_parse` reads
// the three in that order with defaults `{3600, 5, 5}` (`instance.c:1318-1333`),
// and `instance_exit` uses them: `runtime < respawn_threshold` is what counts a
// crash (`:871-874`), so the threshold is a MINIMUM UPTIME and not an interval;
// `respawn_timeout` is the delay before the next start (`:883`); and the crash
// loop is `respawn_count > respawn_retry && respawn_retry > 0` (`:875`), so
// retry 0 means NEVER GIVE UP rather than never retry.
//
// ------------------------------------------------------- what no fake can say
//
// (The D47 rule: when correctness rests on state a C library keeps and the fake
// does not model, the header says so.)
//   - `running()` READS PROCD'S TABLE, and the fake is a table this process
//     wrote. That only services registered through `service set` appear in it
//     (`service_handle_list`, `procd-src/service/service.c:514-544`) is the
//     whole reason an absent name answers `null` here, and it is unprovable
//     without a procd.
//   - `service()` SPAWNS NOTHING under a probe: `api/shell`'s injected runner
//     records the argv and answers an armed status. That `/etc/init.d/x reload`
//     does what this header says it does is the rc.common reading above, not
//     anything a probe ran.
//   - `deferRestart()` FORKS NOTHING. The fake records what `uloop.process`
//     would have exec'd; whether the exec closes the ubus socket (`FD_CLOEXEC`
//     via libubox `usock`) is not vendored and is marked verify-on-router in
//     `api/loop.process`.
//   - `running()` RESTS ON A libubox TYPE ALIAS NOTHING HERE VENDORS, and this
//     is the sentence that says which. procd writes the flag as an 8-bit
//     integer - `blobmsg_add_u8(b, "running", in->proc.pending);`
//     (`procd-src/service/instance.c:1676`) - and ucode's `blob_to_ucv`
//     (`ucode-src/lib/ubus.c:313-362`) has ONE boolean arm,
//     `case BLOBMSG_TYPE_BOOL: return ucv_boolean_new(*(uint8_t *)data);`
//     (`:328-329`), and NO `BLOBMSG_TYPE_INT8` case at all; an unmatched id
//     falls to `default: return NULL` (`:360-361`). So `=== true` below is
//     right only because libubox defines `BLOBMSG_TYPE_BOOL` as an alias of
//     `BLOBMSG_TYPE_INT8`. `blobmsg.h` is nowhere in this tree. If the alias
//     did not hold, `running` would arrive as null and `running()` would answer
//     FALSE for every running instance on the router - a silent, total
//     inversion. VERIFY ON ROUTER, alongside the `FD_CLOEXEC` row above. The
//     probe covers the half it can: a bus that answers the INT 1 or the STRING
//     'true' is not a running instance either (D40).
//   - A LOST BUS. `fakes/ubus.uc`'s `lose()`/`restore()` are module flags, so a
//     subscriber handle taken before a loss keeps delivering here; on the router
//     it points into a freed `struct ubus_context`. What `onBusLost` below is
//     asserted for is therefore that this file stops CLAIMING to be subscribed
//     and makes a fresh registration - never that events actually resume.
//   - THE VERB'S RUN IS NOT BOUNDED INSIDE A DAEMON [D44, open item O23].
//     `service()` goes through `api/shell.run`, whose `system(argv, ms)` timeout
//     is defeated by any OTHER child of this process exiting inside the window
//     (`ucode-src/lib.c:4020-4037`, written out at `bm/api/shell.uc:35-49`) - and
//     a daemon holding a `loop.process` child is exactly that shape. `fw4
//     reload` on a large ruleset can then block the loop for as long as it
//     takes. `serviceAsync()` isolates this same external call in a task child
//     without sibling children. Its 30 s timeout kills the direct init-script
//     child only, not every descendant; it is not a process-tree supervisor.
// `packages/docs/layers.md#anchor:api-answers`: `running()` is the textbook value/null pair (no refusal - a bad name is logged and answered null rather than asking the bus); `service()`/`deferRestart()` are writes and never answer null, per the anchor's write rule.

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { initd, deferredRestart } from 'bm.api.shell_argv';
import { run as shellRun } from 'bm.api.shell';
import * as loop from 'bm.api.loop';

// §4.13's table, and the only place a service name meets a verb in this tree.
// `bm-*` get the full set because they are this project's own daemons and
// `bmctl`/LuCI drive all six; everything else gets the least that works.
const VERBS = {
	firewall: [ 'reload' ],
	dnsmasq: [ 'reload', 'restart' ],
	network: [ 'reload' ],
	rpcd: [ 'reload' ],
	'bm-agent': [ 'start', 'stop', 'restart', 'reload', 'enable', 'disable' ],
	'bm-guard': [ 'start', 'stop', 'restart', 'reload', 'enable', 'disable' ],
	'bm-pppoe': [ 'start', 'stop', 'restart', 'reload', 'enable', 'disable' ],
	'bm-wanbind': [ 'start', 'stop', 'restart', 'reload', 'enable', 'disable' ]
};

// One sentence for every refusal of the table, in §4.13's own words, so a
// caller can compare against it rather than parse a reason built per call.
const REFUSED = 'verb not allowed for service';

// `fw4 reload` on a large ruleset is seconds, not milliseconds; the 30 s here is
// `bm/pppoe/service.uc:51`'s `FIREWALL_TIMEOUT_MS` kept, and it is a ceiling on a
// pathological run rather than a bound this process can rely on (header).
const VERB_MS = 30000;

// The trailing window of §4.13's coalescer, from `bm/pppoe/service.uc:50`'s
// `RELOAD_COALESCE = 3` seconds.
const COALESCE_MS = 3000;

// A service name procd would accept, matched before the bus is asked. Same
// shape as `api/shell_argv`'s `SERVICE`, because a name that cannot be an init
// script is not a name procd is holding either.
const SERVICE = /^[a-z][a-z0-9_-]{0,31}$/;

// The four notify types §4.13 asks `onServiceEvent` for. `instance.*` are
// `service_event(type, service, instance)` (`service.c:1150-1153`) and carry
// `{service, instance}`; `config.change` is re-broadcast by
// `service_handle_event` and carries `{config: <package>}` (`:785-793`) - two
// different data shapes on one channel, which is why a handler is given the
// type as well.
const EVENTS = /^(instance\.stop|instance\.respawn|instance\.fail|config\.change)$/;

// The child's WHOLE environment for a deferred restart, because
// `uloop.process`'s `execvpe` takes exactly what it is given and nothing of this
// process's (`api/loop.process`'s header, `ucode-src/lib/uloop.c:1026-1050`).
// The value is OpenWrt's own default init PATH,
// `openwrt-src/rules.mk:200-201` (`TARGET_INIT_PATH`, substituted into
// `openwrt-src/package/base-files/files/etc/profile:20` by `openwrt-src/package/base-files/Makefile:195`); a build that sets
// `CONFIG_TARGET_INIT_PATH` would differ, which is a verify-on-router detail and
// not a reason to hand the child no PATH at all.
const CHILD_ENV = { PATH: '/usr/sbin:/sbin:/usr/bin:/bin' };

// The `api/ubus`-shaped object `attach({bus})` handed in, or null. Null is a
// supported state, not a failure: `bmctl` and rpcd's `ctl/status` attach no bus,
// and `running()`/`onServiceEvent()` say so rather than pretending.
let bus = null;

// One subscription for the whole process however many handlers are added - the
// same rule, and the same reason, as `api/uci_events.onChange`: a second
// subscriber on `service` would deliver every notify twice.
let handlers = [];
let subscription = null;

// The bus object `onLost` has already been armed on. `api/ubus.onLost` is
// push-only (`api/ubus.uc:385-393`), so arming twice on one bus would drop and
// re-make the subscription once per registration on every loss.
let lostBus = null;

// Whether `onBusLost` is already inside its own re-subscribe. See its header:
// nothing in this tree's fakes can reach the shape that needs it.
let losing = false;

/** Whether this could be the bus: `api/ubus`'s `call` and `subscribe`. `null` is
 * usable - it is the explicit clear. */
export function busUsable(candidate) {
	if (candidate === null)
		return true;

	return (type(candidate) == 'object' && type(candidate.call) == 'function' &&
	        type(candidate.subscribe) == 'function');
};

/**
 * §4 convention 4. THE SHAPE IS `api/ubus`'s, not the C module's, for the reason
 * `api/uci_events.attachBus` gives: a raw connection attached here would be a
 * subscriber registered outside `ubus.guard`, and §4's sixth convention puts
 * that wrapping in `api/ubus`.
 *
 * `api/shell` and `api/loop` are NOT injected here - they are imported, and a
 * probe attaches the fakes to those two files themselves. api may import api
 * (`packages/docs/layers.md#table:edges`), and one injection point per module is
 * what keeps `attach` meaning "the OS contact this file makes", rather than a
 * second copy of every neighbour's.
 */
export function attach(deps) {
	if (type(deps) != 'object' || !busUsable(deps.bus)) {
		err('procd.attach refused: a bus is an object with call(object, method, args) and subscribe(object, cb)');

		return false;
	}

	// A registration belongs to the bus it was made on - and DROPPING IT BY
	// ASSIGNMENT IS NOT DISOWNING IT. `api/ubus.subscribe`'s handle carries a
	// real `remove` (`api/ubus.uc:973`, into `sub.remove()` -
	// `ucode-src/lib/ubus.c:2175-2189`), and a subscriber left registered on a
	// bus that is still alive keeps firing into `onNotify` for the life of the
	// process. This is open item O34's shape, and this is O34's fix.
	if (bus !== deps.bus && subscription !== null) {
		try {
			subscription.remove();
		}
		catch (e) {
			err('procd.attach: removing the old service subscription raised: ' + e);
		}

		subscription = null;
	}

	bus = deps.bus;

	return true;
};

/** Is this verb allowed for this service? The table and nothing else: a name
 * that is not in it has no allowed verbs at all, which is the answer for every
 * service on the router this tree has no business driving. */
function allows(name, verb) {
	if (type(name) != 'string' || type(verb) != 'string' || !exists(VERBS, name))
		return false;

	for (let one in VERBS[name]) {
		if (one == verb)
			return true;
	}

	return false;
}

/**
 * `/etc/init.d/<name> <verb>`, for a pair the table above allows.
 *
 * `{ok, code, reason}`. A refusal by policy is NEVER null (§4's second
 * convention): it is `{ok:false, reason:'verb not allowed for service'}`, so a
 * caller can tell "this tree declined" from "the router did not answer", which
 * is `code:null`.
 */
export function service(name, verb) {
	if (!allows(name, verb)) {
		notice('procd.service refused ' + sprintf('%J', name) + ' ' + sprintf('%J', verb) + ': ' + REFUSED);

		return { ok: false, code: null, reason: REFUSED };
	}

	let argv = initd(name, verb);

	// `isRefusal`, not `=== null`: `api/shell_argv.initd` answers a refusal SHAPE
	// now, and a shape is truthy, so the old test let a refusal fall through into
	// `shellRun` as though it were an argv. The refusal's own sentence travels
	// too - it names WHICH half was refused, the service or the verb, which
	// "see logread" never did.
	if (isRefusal(argv))
		return { ok: false, code: null, reason: 'the init.d argv was refused: ' + reasonOf(argv) };

	let code = shellRun(argv, VERB_MS);

	if (type(code) != 'int')
		return { ok: false, code: null, reason: '/etc/init.d/' + name + ' ' + verb + ' could not be run' };

	return {
		ok: (code == 0),
		code: code,
		reason: (code == 0) ? null : ('/etc/init.d/' + name + ' ' + verb + ' exited ' + code)
	};
};

/** The same one external call, without blocking the daemon's ubus/uloop.
 * The child touches neither the bus nor state. Its returned service envelope
 * wins over the finished-without-answer watchdog, as in agent/runtime/jobs.
 * Start/refusal is {ok, reason}; cb is settled once with {ok, code, reason}.
 * The existing 30 s system timeout runs in a child with no sibling children.
 * It bounds the direct init-script child, not arbitrary descendants. Allocate
 * the exit watchdog before forking so refusal cannot leave an unwatched task.
 */
export function serviceAsync(name, verb, cb) {
	let done = type(cb) == 'function' ? cb : function() {};
	let answered = false;
	let watch = null;
	let child = null;
	let raisedLogged = false;
	let settle = function(value) {
		if (answered)
			return;
		answered = true;
		if (watch !== null) {
			watch.cancel();
			watch = null;
		}
		try { done(value); }
		catch (e) { err('procd.serviceAsync: callback raised: ' + e); }
	};
	if (!allows(name, verb)) {
		settle({ ok: false, code: null, reason: REFUSED });
		return { ok: false, reason: REFUSED };
	}
	watch = loop.rearming(1000, function() {
			if (answered || child === null)
				return;
			let finished = false;
			try { finished = child.finished() === true; }
			catch (e) {
				if (!raisedLogged) {
					raisedLogged = true;
					err('procd.serviceAsync: cannot confirm service child exit: ' + e);
				}
			}
			if (finished)
				settle({ ok: false, code: null, reason: 'the service child ended without answering - killed, or out of memory' });
	});
	if (watch === null) {
		let reason = 'the service child exit watchdog could not be started';
		settle({ ok: false, code: null, reason: reason });
		return { ok: false, reason: reason };
	}
	child = loop.task(() => service(name, verb), function(value) {
		let valid = type(value) == 'object' && type(value.ok) == 'bool'
			&& exists(value, 'code') && exists(value, 'reason')
			&& (type(value.code) == 'int' || value.code === null)
			&& (value.ok ? value.code === 0 && value.reason === null
				: value.code !== 0 && type(value.reason) == 'string' && length(value.reason) > 0);
		settle(valid ? { ok: value.ok, code: value.code, reason: value.reason }
			: { ok: false, code: null, reason: 'the service child answered no service result' });
	});
	if (child === null) {
		let reason = 'the service task could not be started';
		settle({ ok: false, code: null, reason: reason });
		return { ok: false, reason: reason };
	}
	return { ok: true, reason: null };
};

/**
 * Is any instance of this service running? `true`, `false`, or `null` for "not
 * read" - AND `null` IS ALSO "NOT REGISTERED", deliberately.
 *
 * `service list [{name}]` answers from procd's own table
 * (`service_handle_list`, `service.c:514-544` over `service_dump` `:482-512`
 * and `instance_dump` `instance.c:1668-1685`), and only what was registered
 * through `service set` is in it. A name that is absent is therefore a service
 * procd has never been told about - which is NOT the same fact as a service
 * that is stopped, and answering `false` would erase the difference [N6]. A
 * service that IS in the table with no instances at all answers `false`: procd
 * knows it and nothing of it is running, which is what `procd_running` reports
 * for the same shape (`openwrt-src/package/system/procd/files/procd.sh:519-529`).
 *
 * IT AGREES WITH `procd_running` ON THAT SHAPE AND DELIBERATELY DIFFERS ON
 * ANOTHER. `procd_running` reads the FIRST instance only - the flag is `-l 1`
 * in `jsonfilter -l 1 -e "@['$service'].instances[$instance].running"`
 * (`procd.sh:526`), compared against the string `true` at `:528`. This scans
 * every instance and answers true on the first live one, so for a service with
 * two instances whose first is down the two disagree; the any-instance reading
 * is the one this tree wants, and quoting the flag is how a reader can tell
 * that was a choice.
 *
 * ONE SHAPE IS ANSWERED `false` THAT ARGUABLY IS NOT ONE. A reply whose
 * `instances` is an ARRAY, or whose service entry is not a table at all, fails
 * the `type(...) != 'object'` test and reads as "nothing is running" rather
 * than as "that was not procd". Left as it is because procd cannot send either:
 * `service_handle_list` keys on `s->name` after an exact `strcmp`
 * (`service.c:535-536`) and `instance_dump` always opens a table
 * (`instance.c:1675`). It is written down rather than defended.
 *
 * NEVER `pidof`, and no fork at all: `pidof` is absent on some BusyBox builds
 * (§4.13), and this runs on a daemon's loop.
 */
export function running(name) {
	if (type(name) != 'string' || !match(name, SERVICE)) {
		err('procd.running refused: ' + sprintf('%J', name) + ' is not a service name');

		return null;
	}

	if (bus === null)
		return null;

	// The bus is somebody else's object (§4 convention 4), so the call sits in a
	// try/catch even though `api/ubus.call` never raises: §4's first convention
	// is about this file's boundary, not about the one module it expects.
	let answer = null;

	try {
		answer = bus.call('service', 'list', { name: name });
	}
	catch (e) {
		err('procd.running(' + name + '): the bus call raised: ' + e);

		return null;
	}

	if (type(answer) != 'object' || answer.ok !== true || type(answer.data) != 'object')
		return null;

	if (!exists(answer.data, name))
		return null;

	let entry = answer.data[name];
	let instances = (type(entry) == 'object') ? entry.instances : null;

	if (type(instances) != 'object')
		return false;

	for (let key in instances) {
		if (type(instances[key]) == 'object' && instances[key].running === true)
			return true;
	}

	return false;
};

/**
 * Fold a burst of requests into one run, on `api/loop`'s timers.
 *
 * The shape is `bm/pppoe/service.uc:253-278`'s (`reloadSoon`), leading-edge:
 * the FIRST request runs at once, because a single edit should reload now, and
 * what is folded is everything that arrives while the window is open. The
 * window opens when the previous run FINISHED rather than when it started,
 * "because a reload of a large config can outlast the window" (`:243-246`).
 *
 * IT IS NOT `reloadSoon`'s WINDOW, and the difference is worth a line rather
 * than a claim of sameness. `reloadSoon` EXTENDS: every request inside the
 * window calls `state.reloadTimer.set(RELOAD_COALESCE * 1000)` (`:265-268`), so
 * a burst that never pauses never runs. This is a fixed window: it runs once
 * per window for as long as a burst continues, which cannot starve.
 *
 * NO CLOCK IS READ. The original compares `time()` against the last run; here
 * the open window IS the armed timer, so the whole thing runs on the virtual
 * clock a probe winds - and a coalescer whose window is a wall-clock comparison
 * is one no probe can ever advance past.
 *
 * `soon()` answers true when it ran `fn` now and false when it folded the
 * request into the window. `flush()` runs a pending burst immediately and
 * answers whether there was one - and answers FALSE from inside `fn`, where the
 * burst is already owed to the window that is about to open. `pending()` is
 * whether anything is owed, and it is honest for the whole of `fn`'s run.
 * `fn` is called inside a try/catch on BOTH roads - the timer's callback is
 * fenced by `api/loop`, the leading edge is not, and §4's first convention
 * holds for both.
 *
 * THERE IS NO `stop()`. A daemon shutting down with a burst owed loses it:
 * `loop.done()` cancels every timeout (`uloop.c:382-388`) and nothing here
 * reports what was owed. That is a runtime concern rather than this file's, and
 * it is written down so the runtime author meets it rather than discovers it.
 */
export function coalescer(fn, delayMs) {
	if (type(fn) != 'function')
		return null;

	let ms = (type(delayMs) == 'int' && delayMs > 0) ? delayMs : COALESCE_MS;
	let owed = 0;
	let armed = null;

	// True for the whole of `fn`'s run, and `armed` cannot stand in for it: the
	// window is opened AFTER `fn` returns - that is the rule above - so for the
	// whole of a run `armed` is null, and a `soon()` made from INSIDE `fn` used
	// to take the leading edge and call `fire()` from inside `fire()`. One
	// request then cost one run of `fn` per level until ucode's recursion limit
	// (measured: 333 runs and 331 orphaned timers, the recursion swallowed by
	// this function's own catch), with `pending()` answering false all the way
	// down. It is not a hypothetical shape: `api/firewall.reload()` runs behind
	// this coalescer, and a firewall reload has procd re-broadcast
	// `config.change` on its own `service` object
	// (`procd-src/service/service.c:785-793`) - the channel `onServiceEvent`
	// below subscribes to.
	let firing = false;

	// Declared before the function that arms it, and assigned after the function
	// it calls: ucode resolves a name when it compiles the function that mentions
	// it, so the pair has to be spelled in this order or one of them is a global
	// load that raises the first time it runs.
	let reopen = null;

	let fire = function() {
		owed = 0;
		firing = true;

		try {
			fn();
		}
		catch (e) {
			err('procd.coalescer: the coalesced call raised and was contained here: ' + e);
		}

		// Cleared before the window is armed and never inside the try, because
		// ucode has no `finally`: a raise that left this true would make every
		// later request fold into a window that never opens.
		firing = false;
		armed = loop.timer(ms, reopen);
	};

	reopen = function() {
		armed = null;

		if (owed > 0)
			fire();
	};

	return {
		soon: function() {
			if (armed === null && !firing) {
				fire();

				return true;
			}

			owed++;

			return false;
		},

		flush: function() {
			if (owed < 1 || firing)
				return false;

			if (armed !== null)
				armed.cancel();

			armed = null;
			fire();

			return true;
		},

		pending: function() {
			return (owed > 0);
		}
	};
};

/**
 * `sh -c 'sleep <sec>; /etc/init.d/<service> restart'`, detached onto the loop -
 * what `packages/bm-agent/Makefile:290` runs in postinst, for a caller that
 * is itself the service being restarted (`bmctl update`, `update_apply`) and
 * must answer before it dies.
 *
 * THE TABLE APPLIES HERE TOO. The verb is `restart`, so a service that may not
 * be restarted may not be deferred-restarted either; without that check this
 * function would be the way round §4.13's own rule.
 *
 * The argv comes from `api/shell_argv.deferredRestart` - the builder allowlist -
 * even though `uloop.process` does not consult the register `api/shell.run`
 * checks against. One place spells the command; this is the only door that runs
 * it without going through `run()`.
 *
 * A SECOND CALL IS A SECOND CHILD, and there is nothing to cancel either with.
 * The `loop.process` handle is deliberately not returned - §4.13's shape is
 * `{ok, argv, delaySec}` - so two callers, or one caller twice, start two
 * `sleep`s and two restarts. `update_apply` is the caller that would want to
 * retire a superseded restart and cannot; that is a caller's problem to solve by
 * not asking twice, and it is written here rather than found later.
 *
 * THE GATE IS THE `restart` VERB AND NOTHING NARROWER. `dnsmasq` carries
 * `restart` for the synchronous `service()` road, so `deferRestart('dnsmasq',3)`
 * is allowed although nothing in this tree defers a foreign service - the
 * function is for a caller that IS the service being restarted. A narrower door
 * would be a second table, and §4.13 has one table.
 */
export function deferRestart(service, sec) {
	if (!allows(service, 'restart')) {
		notice('procd.deferRestart refused ' + sprintf('%J', service) + ': ' + REFUSED);

		return { ok: false, reason: REFUSED };
	}

	let argv = deferredRestart(service, sec);

	// Same change as `service()` above, and for the same reason: the builder
	// answers a refusal SHAPE, a shape is truthy, and the old test handed that
	// object to `loop.process` as an argv. The builder's sentence travels with
	// it - a delay outside 1..600 now says so in the reason a caller reads.
	if (isRefusal(argv))
		return { ok: false, reason: 'the deferred restart argv was refused: ' + reasonOf(argv) };

	let handle = loop.process(argv[0], slice(argv, 1), CHILD_ENV, function(code) {
		if (code != 0)
			err('the deferred restart of ' + service + ' exited ' + code);
	});

	if (handle == null)
		return { ok: false, reason: 'uloop.process would not start ' + argv[0] };

	return { ok: true, argv: argv, delaySec: sec };
};

/** One notify from procd's `service` object. `{type, data, info}` verbatim
 * (`ucode-src/lib/ubus.c:2044-2069`), and RETURNING ANYTHING would be sent back
 * to the notifier as a reply, so this returns nothing. Every `service event`
 * also produces an `event.trigger` notify (`service.c:783`), which is why the
 * type is tested rather than assumed. */
function onNotify(msg) {
	if (type(msg) != 'object' || type(msg.type) != 'string' || !match(msg.type, EVENTS))
		return;

	let data = (type(msg.data) == 'object') ? msg.data : {};

	for (let cb in handlers) {
		try {
			cb(msg.type, data);
		}
		catch (e) {
			err('procd.onServiceEvent handler raised on ' + msg.type + ': ' + e);
		}
	}
}

/** The one subscription, made now. Answers whether there is one afterwards. */
function subscribeNow() {
	try {
		subscription = bus.subscribe('service', onNotify);
	}
	catch (e) {
		err('procd.onServiceEvent: subscribing to service raised: ' + e);
		subscription = null;
	}

	return (subscription !== null);
}

/**
 * The bus was dropped. WITHOUT THIS, ONE ubusd RESTART MADE A DAEMON DEAF FOR
 * GOOD and said nothing: `attach`'s `bus !== deps.bus` never fires again,
 * because a daemon attaches the `api/ubus` MODULE once and that object does not
 * change across a reconnect, so `subscription` stayed non-null, `onServiceEvent`
 * kept answering `{ok:true, subscribed:true}`, and no `instance.stop`,
 * `instance.respawn`, `instance.fail` or `config.change` was ever delivered
 * again.
 *
 * The old handle is DROPPED, not removed: `api/ubus` bumps its epoch inside
 * `noteLost` before it calls this (`api/ubus.uc:369-384`), so `remove()` on a
 * handle made before the loss is refused on purpose - a subscriber pins its
 * connection by raw pointer alone (`ucode-src/lib/ubus.c:2210-2221`) and that
 * `struct ubus_context` is freed.
 *
 * The re-subscribe here is one attempt, not a retry loop. When the bus is still
 * down at this instant it fails and says so, and the next `onServiceEvent` makes
 * one; a daemon that needs events to come back by themselves needs a timer, and
 * that belongs to the runtime rather than to this file.
 *
 * `losing` IS NOT DEFENSIVE PADDING, and no fake here can reach what it stops.
 * `api/ubus.noteLost` calls its handlers with `live` already false, so a failed
 * CONNECT inside the re-subscribe is refused re-entry by `noteLost`'s own first
 * line. But a connection that OPENS - `connFor` sets `live = true` again
 * (`api/ubus.uc:445`) - and then has the subscription refused with
 * CONNECTION_FAILED reaches `noteLost` a second time with `live` true, which
 * calls this again, which subscribes again: unbounded recursion that ends the
 * daemon. `fakes/ubus.uc`'s `connect()` refuses outright while `lose()` is set
 * (`:696-700`), so the probe below can never produce that pair. VERIFY ON
 * ROUTER; the latch is what makes the answer "one attempt" either way.
 */
function onBusLost(where) {
	if (bus === null || bus !== lostBus || losing)
		return;

	subscription = null;

	if (length(handlers) < 1)
		return;

	// Lifted on the only road out, because ucode has no `finally` and
	// `subscribeNow` catches everything it calls.
	losing = true;
	subscribeNow();
	losing = false;

	if (subscription === null)
		notice('procd: the bus was lost at ' + where + ' and the service subscription could not be re-made; no procd event is seen until onServiceEvent is called again');
	else
		notice('procd: the bus was lost at ' + where + '; the service subscription was re-made');
}

/**
 * Tell me when procd stops, respawns or gives up on an instance, or when
 * somebody announces a config change - `cb(type, data)`.
 *
 * The channel is procd's own `service` object (`main_object.name = "service"`,
 * `service.c:1093-1095`), which every one of these arrives on as a notify
 * (`ubus_event_bcast` at `:748-760`). It is the same channel `api/uci.onChange`
 * subscribes to for `config.change` alone, and the two subscriptions are
 * separate on purpose: the invalidation of a uci snapshot and a daemon's
 * reaction to a dead instance are not one handler's business.
 */
export function onServiceEvent(cb) {
	if (type(cb) != 'function')
		return { ok: false, subscribed: false, reason: 'onServiceEvent(cb) takes a function' };

	if (bus === null)
		return { ok: false, subscribed: false, reason: 'no bus is attached, so nothing was registered' };

	if (subscription === null)
		subscribeNow();

	// Armed once per bus object, and only on a bus that has the hook: §4.13's
	// shape check asks for `call` and `subscribe` alone, so a caller may hand in
	// a bus with no `onLost` and get a subscription that does not survive a
	// reconnect - which is the honest answer for a bus that cannot report one.
	if (bus !== lostBus && type(bus.onLost) == 'function') {
		if (bus.onLost(onBusLost) === true)
			lostBus = bus;
	}

	push(handlers, cb);

	if (subscription === null)
		notice('procd.onServiceEvent registered no subscription; procd events will not be seen');

	return {
		ok: (subscription !== null),
		subscribed: (subscription !== null),
		reason: (subscription !== null) ? null : 'the bus refused the subscription; see logread'
	};
};

/** Forget every handler - what a probe needs between blocks. The subscription is
 * NOT touched: it belongs to the attached bus and is dropped by `attach` when
 * that changes, so calling this and then `onServiceEvent` again re-uses the one
 * subscription rather than making a second that doubles every notify. */
export function forgetHandlers() {
	handlers = [];
};
