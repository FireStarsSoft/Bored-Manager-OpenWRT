// The fast sweep, moved onto the router. §5.2's `dashboard`, `devices` and
// `interfaces` rows [P5].
//
// WHAT THIS REPLACES. Until 3.6.0 the module sampled a router by opening an
// SSH connection every five seconds and running one bounded shell that printed
// `===SYS===`, `===DEV===`, `===LEASES===`, `===RULES===` and - on a widening
// cadence - `===DUMP===`, then parsed the text back into a model
// (`openwrt/main/service/command.ts buildFastSweepCommand`,
// `service/fast.ts sampleFast`). Everything about that shape was forced by
// being OUTSIDE the router: the awk program that summed `/proc/net/dev`
// router-side existed because shipping ten thousand lines over SSH was past
// the executor's output cap; the dump cadence existed because the dump is the
// one section that grows with the router; the `RULESOK` sentinel existed
// because a hidden `ip` failure is indistinguishable from "no rules" once it
// has become text.
//
// None of those costs survive the move. The sections become api calls -
// `api/board.info`, `api/proc.links`, `api/dnsmasq.leases` - and the interface
// list is not a section at all: it is `bm/agent/ctl/iface_store.uc`, fed by
// netifd's own notifies and corrected by a continuous audit, so there is no
// dump to pace and no cadence to widen. `RULESOK` has no successor here
// because nothing in this file runs `ip`.
//
// THE ARITHMETIC IS NOT HERE. `bm/agent/model/dashboard.uc` folds a sample
// into the payload and into one series point; this file READS the router and
// decides when. That split is why the LuCI front page and the app's dashboard
// can stop disagreeing about how many clients a router has: there is one
// `overview()` now, and both read it.
//
// ---------------------------------------------------------------------------
// THE SAMPLER IS WATCH-DRIVEN, AND THAT IS A COST DECISION [R15]
//
// A five-second timer that runs for ever on a router nobody is looking at is
// the one thing this port could get obviously wrong: the module only sampled
// while its own page was open, because the sweep was a connection it had to
// hold. So the timer here is armed by a `dashboard {watch:true}` call and
// STOPS ITSELF sixty seconds after the last one. A surface that keeps polling
// keeps it alive; a browser tab that was closed lets it die without anybody
// having to say so, which is the only cancellation that survives a client
// crashing.
//
// `dashboard` with no `watch` still answers - from the ring, and with
// `sampling:false` so a caller can see that what it is reading is not being
// refreshed. It does NOT take a sample of its own: a poller that wanted live
// figures without arming the sampler would get a five-second cadence anyway
// and pay for it on every single call.
//
// ---------------------------------------------------------------------------
// THE TWO DAEMONS ARE ASKED, NEVER IMPORTED, AND THE CALLER IS INJECTED [F41]
//
// `bm.pppoe info` and `bm.wanbind info` are the two witnesses the model folds
// in. Asking them with a blocking `ubus.call` from inside the agent's own loop
// is a nested uloop - the agent stops serving, including serving the daemons
// it is waiting on - so this file takes the same `caller(object, method, args,
// cb, settle)` `bm/agent/ctl/capacity.uc` defines and NEVER picks one. The
// runtime passes `deferredCaller()`, `bmctl` passes `directCaller()`, and a
// call with no caller at all is refused rather than defaulted, because a
// default is how a daemon makes a blocking call nobody meant it to make.
//
// AND A DAEMON THAT DID NOT ANSWER CONTRIBUTES `null`, NEVER ZERO. The model
// is written for that (`dashboard.uc`'s header: `bindingTotals(null)` is
// null), and it is what makes the dashboard keep working with both daemons
// stopped - the 3.4.0 "still works without" row. A `0` there reads as "the
// pool is full", on exactly the ticks when nothing knows yet.

import { info as boardInfo } from 'bm.api.board';
import { leases as dnsmasqLeases } from 'bm.api.dnsmasq';
import { tail as logTail } from 'bm.api.logread';
import { rearming } from 'bm.api.loop';
import { cpus as cpuCount, links as procLinks } from 'bm.api.proc';
import { sectionsOfType } from 'bm.api.uci';
import { millis } from 'bm.lib.clock';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug } from 'bm.lib.log';
import { arrayOr, intOr, number, objectOr, text } from 'bm.lib.uci_values';
import * as deviceJoin from 'bm.agent.ctl.device_join';
import { guard as pageGuard, normalize as pageOf, window as pageOut } from 'bm.model.paging';
import { POOL_TABLE_BASE_DEFAULT } from 'bm.model.tables';
import {
	SERIES_MAX,
	overview as buildOverview,
	pppoeLogErrors,
	rateOf,
	seriesPoint
} from 'bm.agent.model.dashboard';
import * as store from 'bm.agent.ctl.iface_store';

/** The tick, in milliseconds. Five seconds, which is the cadence the module
 * sampled at and the one every chart in the app and in LuCI is drawn for. */
export const SAMPLE_MS = 5000;

/** How long after the last `watch:true` the sampler keeps going. Sixty
 * seconds is twelve missed polls: long enough that a slow page or a reload
 * does not stop the chart, short enough that a closed tab costs one minute of
 * sampling rather than the life of the daemon. */
export const IDLE_MS = 60000;

/** How often the pppd/netifd log is re-read for per-session error codes.
 * Thirty seconds rather than five: it is a `logread` process and 300 lines of
 * text, it is the slow sweep's section in the original (`service/slow.ts`),
 * and a failure code does not change between two five-second ticks. */
export const LOG_EVERY_MS = 30000;

/** Lines of `logread` read each time, matching `SLOW_COMMAND`'s `-l 300`. */
const LOG_LINES = 300;

/** The page both list verbs answer with, and the ceiling on one. 500 is what
 * every other list verb in this tree uses; `paging.guard` is what actually
 * stops an oversized reply, and it measures bytes rather than rows. */
const PAGE = { default: 500, max: 500 };

/** 512 KB, §6a's windowed-reply budget. */
const REPLY_BUDGET = 524288;

let series = [];
let latest = null;
let sampledAt = 0;
let lastWatch = 0;
let sampler = null;
let taken = 0;

// The previous `/proc/net/dev` reading and when it was taken, which is the
// whole of how a rate is worked out. Null until the first sample: one reading
// is a counter, not a rate, and the first tick after a start therefore reports
// zero rather than "everything since boot, divided by five seconds".
let before = null;

// The rates the last sample measured, by device name. Kept rather than
// rebuilt out of `latest`: the overview's row list is capped at
// `MAX_PUSH_IFACES` (64), so a table of five thousand interfaces read back
// from it would show rates for the first sixty-four and zeroes for the rest.
let lastRates = {};

// The per-session error codes read out of the log, and when. Kept across ticks
// because they are re-read on their own cadence.
let logErrors = {};
let logAt = 0;

/**
 * `ubus call system info` folded to the four numbers the model wants.
 *
 * `openwrt/main/parse.ts:101-115` is the original and the two oddities are
 * both its findings: `load` is an ARRAY whose first entry is a fixed-point
 * integer scaled by 65536 (procd copies the kernel's own `sysinfo.loads`), and
 * `memory.available` is the honest free figure where the kernel offers it -
 * `free` alone counts the page cache as used and reports a healthy router as
 * nearly full.
 *
 * Null in, and every field is 0: the model renders that as a router that has
 * not answered yet, and `overview` carries a `read` flag of its own for the
 * caller that needs to tell the two apart.
 */
function sysFrom(info) {
	let one = objectOr(info);
	let memory = objectOr(one.memory);
	let load = arrayOr(one.load);
	let raw = length(load) && (type(load[0]) == 'int' || type(load[0]) == 'double') && load[0] >= 0 ? load[0] : null;
	let free = number(memory.available, number(memory.free, 0));

	return {
		uptimeSec: number(one.uptime, 0),
		load1: raw === null ? null : raw / 65536.0,
		memTotal: number(memory.total, 0),
		memFree: (free > 0) ? free : 0,
		cpus: cpuCount()
	};
}

/**
 * The configured pools, as `bm.model.pool_naming.memberOf` needs them.
 *
 * ONLY THE `pool` SECTIONS ARE WALKED, and that is the cost decision on this
 * path: `bm/agent/ctl/capacity.uc`'s `poolsConfigured()` answers a richer row
 * - member counts, zones, the legacy flag - by also walking every `member`
 * section, which on a 5,000-session router is 5,000 sections read every time
 * it is called. `memberOf` needs `prefix` and `tableBase` and nothing else, so
 * this reads the handful of pool sections and stops. The two readers are not
 * merged for exactly that reason, and this comment is the reason they are not.
 */
function poolsConfigured() {
	let out = [];
	let found = sectionsOfType('bm_pppoe', 'pool');

	if (type(found) != 'array')
		return out;

	for (let one in found) {
		let options = objectOr(one.options);

		push(out, {
			id: text(one.name),
			prefix: text(options.prefix),
			tableBase: number(options.table_base, POOL_TABLE_BASE_DEFAULT)
		});
	}

	return out;
}

/**
 * Every device name this sample could want a rate for.
 *
 * Bounded by the store rather than by `/proc/net/dev`: a router carries `lo`,
 * bridges, every VLAN and every `pppoe-*`, and the ones worth a rate are the
 * ones an interface row will be built from. Three names per interface because
 * `dashboard.rateOf` looks a row up by `l3Device`, then `device`, then `name`,
 * and which one carries the counters differs by protocol.
 */
function wanted(ifaces) {
	let out = {};

	for (let one in ifaces) {
		for (let name in [ text(one.l3Device), text(one.device), text(one.name) ]) {
			if (length(name))
				out[name] = true;
		}
	}

	return out;
}

/**
 * `{device: {rx, tx}}` in bytes per second, and the counters to diff against
 * next time.
 *
 * THE FIRST SAMPLE HAS NO RATE and says 0, which is not the same as a link
 * that moved nothing - but it is the only honest answer from one reading, and
 * it is what the original did (`service/fast.ts:64-88`, `elapsed > 0 &&
 * before != null`). Five seconds later it is a real number.
 *
 * A COUNTER THAT WENT BACKWARDS IS FLOORED AT 0, never reported as a negative
 * rate: that is an interface that was recreated, or `/proc/net/dev`'s 32-bit
 * counters wrapping on a long-lived link, and both mean "unknown" rather than
 * "negative traffic".
 */
function ratesFrom(now, at, keys) {
	let rates = {};
	let taking = {};

	if (now === null)
		return { rates: rates, counters: null };

	let elapsed = (before !== null && at > before.at) ? ((at - before.at) / 1000.0) : 0;

	for (let name in keys) {
		let counters = now.get(name);

		if (counters === null)
			continue;

		let rx = number(counters.rx, 0);
		let tx = number(counters.tx, 0);

		taking[name] = { rx: rx, tx: tx };

		let had = (before !== null && exists(before.counters, name)) ? before.counters[name] : null;

		if (had === null || elapsed <= 0) {
			rates[name] = { rx: 0, tx: 0 };

			continue;
		}

		rates[name] = {
			rx: (rx > had.rx) ? int((rx - had.rx) / elapsed) : 0,
			tx: (tx > had.tx) ? int((tx - had.tx) / elapsed) : 0
		};
	}

	return { rates: rates, counters: taking };
}

/**
 * The log, re-read at most every `LOG_EVERY_MS`.
 *
 * A refusal or a null leaves the previous map in place, which is the same
 * keep-the-last-good-answer rule `service/slow.ts:77-93` applies to every
 * section it reads: one `logread` that did not run is a hiccup, not a router
 * whose sessions all recovered at once.
 */
function refreshLogErrors(at) {
	if (logAt > 0 && (at - logAt) < LOG_EVERY_MS)
		return logErrors;

	let lines = logTail(LOG_LINES, 'pppd');

	if (isRefusal(lines)) {
		debug('metrics: logread refused (' + reasonOf(lines) + '); keeping the last error map');

		return logErrors;
	}

	if (type(lines) != 'array')
		return logErrors;

	logAt = at;
	logErrors = pppoeLogErrors(lines);

	return logErrors;
}

/**
 * netifd's error code for a row, or the log's, or none.
 *
 * The order is the original's (`service/fast.ts:240-243`): what netifd said
 * wins, the log fills in for an interface that is NOT UP and that netifd had
 * nothing to say about, and an interface that is up is never given an error
 * out of a log line that may be minutes old.
 */
function enriched(ifaces, errors) {
	let out = [];

	for (let one in ifaces) {
		let code = one.errorCode;

		if (!length(text(code)) && one.up !== true && exists(errors, one.name))
			code = errors[one.name];

		push(out, { ...one, errorCode: code });
	}

	return out;
}

/**
 * Ask both daemons, then hand the pair on.
 *
 * `pending` starts at two and every road out of a call runs `settle` - which
 * is the contract `capacity.uc` states and the reason a reply callback that
 * RAISES still lets this finish [U2]. A daemon that refused, timed out or is
 * not on the bus leaves its half null, and the model reads null as "not
 * answered" rather than as zero.
 */
function gather(caller, cb) {
	let pending = 2;
	let out = { pools: null, binding: null };

	let settle = function() {
		pending--;

		if (pending == 0)
			cb(out);
	};

	caller('bm.pppoe', 'info', {}, function(answer) {
		if (type(answer) == 'object' && answer.ok === true)
			out.pools = answer.data;
	}, settle);

	caller('bm.wanbind', 'info', {}, function(answer) {
		if (type(answer) == 'object' && answer.ok === true)
			out.binding = answer.data;
	}, settle);
}

/** One point on the ring, oldest dropped. */
function remember(view) {
	latest = view;
	sampledAt = intOr(view.t, 0);
	taken++;

	push(series, seriesPoint(view));

	while (length(series) > SERIES_MAX)
		shift(series);

	return view;
}

/** A complete lease count, or null when any configured source is unread.
 * Other dashboard measurements remain usable when this one is unknown. */
function leaseCount() {
	let held = dnsmasqLeases();

	return (held === null) ? null : held.count();
}

/**
 * One sample: read the router, ask the daemons, fold, remember.
 *
 * `options.caller` is required - see the header. `options.done` receives the
 * overview, and the overview is ALSO returned when the caller is synchronous,
 * which is what makes `bmctl` a one-liner and a probe a straight line.
 *
 * ONE `links()` PER SAMPLE, which is a requirement of this task rather than an
 * optimisation: `/proc/net/dev` on a 5,000-session router is the single most
 * expensive read on this path, and a second call would also produce two
 * different readings inside one sample - so the pool aggregate and the
 * interface rows would disagree about the same five seconds.
 */
export function sample(options) {
	let opts = objectOr(options);
	let caller = opts.caller;
	let done = (type(opts.done) == 'function') ? opts.done : null;

	if (type(caller) != 'function') {
		let refused = { ok: false, reason: 'no-caller' };

		if (done !== null)
			done(refused);

		return refused;
	}

	let at = millis();
	let held = store.snapshot();
	let rows = enriched(held.ifaces, refreshLogErrors(at));
	let links = procLinks(null);
	let measured = ratesFrom(links, at, wanted(rows));

	before = (measured.counters === null) ? before : { at: at, counters: measured.counters };
	lastRates = measured.rates;

	let now = {
		t: at,
		sys: sysFrom(boardInfo()),
		ifaces: rows,
		pools: poolsConfigured(),
		rates: measured.rates,
		leases: leaseCount()
	};

	let answer = null;

	gather(caller, function(pair) {
		let view = buildOverview(now, pair.pools, pair.binding);

		// The store's completeness rides on the payload rather than being
		// folded into it: the model is about arithmetic and this is about how
		// much of the router was read [F16]. A caller treats `read:false`
		// exactly as it treats a null.
		view.read = held.read;
		view.auditing = held.auditing;

		answer = remember(view);

		if (done !== null)
			done(answer);
	});

	return answer;
};

/** Whether the sampler should still be running: a watch inside `IDLE_MS`. */
function watched(at) {
	return (lastWatch > 0) && ((at - lastWatch) < IDLE_MS);
}

/**
 * Stop the sampler. Idempotent, and safe from inside the tick - `loop.rearming`
 * honours a `cancel()` made from within its own callback, which is exactly
 * what the idle test below does.
 */
export function stop() {
	if (sampler === null)
		return false;

	sampler.cancel();
	sampler = null;

	return true;
};

/**
 * Arm the sampler, if it is not already running.
 *
 * The tick tests the idle window FIRST and cancels itself before doing any
 * work, so the last tick of a watch costs nothing. `loop.rearming` rather than
 * `interval`: the next arming is measured from when the sample FINISHED, so a
 * router that cannot sample in five seconds slows down instead of queueing
 * samples behind each other.
 */
function arm(caller) {
	if (sampler !== null)
		return sampler;

	sampler = rearming(SAMPLE_MS, function() {
		if (!watched(millis())) {
			stop();

			return;
		}

		sample({ caller: caller });
	});

	if (sampler === null)
		debug('metrics: no uloop timer, so the sampler is not running - every dashboard read answers from the ring');

	return sampler;
}

/**
 * `{overview, series, read, sampling}` - §5.2's `dashboard` row.
 *
 * `watch:true` is what keeps the sampler alive, and it takes a sample AT ONCE
 * if there is none yet: a page that has just opened would otherwise show an
 * empty chart for five seconds and a `null` overview, which reads as a broken
 * router rather than as one nobody has looked at yet.
 *
 * `series` is the whole ring - sixty points, five minutes at this cadence -
 * and is not paged: it is bounded by construction, which is the only reason a
 * list verb in this tree is allowed to be unpaged.
 */
export function dashboard(options) {
	let opts = objectOr(options);
	let want = (opts.watch === true);
	let done = (type(opts.done) == 'function') ? opts.done : null;

	let answer = function(view) {
		let out = {
			overview: view,
			series: [ ...series ],
			sampling: (sampler !== null),
			watchedUntil: (lastWatch > 0) ? (lastWatch + IDLE_MS) : 0,
			sampledAt: sampledAt,
			// The ring can be old after an idle period. Readers need its age
			// on this same monotonic clock, independently of either wall clock.
			observedAt: millis(),
			read: (view !== null) && (view.read !== false)
		};

		if (done !== null)
			done(out);

		return out;
	};

	if (!want)
		return answer(latest);

	lastWatch = millis();

	if (type(opts.caller) == 'function')
		arm(opts.caller);

	// The first read under a watch samples now rather than in five seconds.
	// Every later one reads the ring, which is what keeps a poller cheap.
	if (latest !== null || type(opts.caller) != 'function')
		return answer(latest);

	let first = null;

	sample({ caller: opts.caller, done: function(view) { first = view; } });

	return answer((type(first) == 'object' && first.ok === false) ? null : first);
};

/**
 * `bm.wanbind assignments` and `bm.wanbind bindings`, indexed by MAC.
 *
 * A binding names its target as `{targetKind, label}` - `ip` or `mac` - so
 * only the MAC ones can be joined here; an IP binding is joined by address in
 * the loop above through the lease that carries it, and that is the reason
 * `byIp` exists beside `byMac`.
 *
 * `read` is false where the binder did not answer AT ALL. It is not false for
 * a binder that answered with nothing: a router with no bindings is a fact,
 * and reporting it as an unread would put every device table behind a warning
 * for the ordinary case.
 */

/**
 * The client table: every lease, joined with whatever the binder says about
 * it. §5.2's `devices` row.
 *
 * THE LEASE FILE IS THE SPINE and the binder is the join, not the other way
 * round: a device with a lease and no binding is a row (it is a client on this
 * router), and a binding whose client has never appeared is not (nothing is
 * connected). That is the same choice the app's device table makes, and it is
 * why `wan`/`state` are empty strings rather than absent - a table renders a
 * blank cell, and a missing key renders `undefined`.
 *
 * TWO SOURCES OF A WAN, and the 1-1 binding wins. An `assignment` is an
 * instance handing a client one of a pool's WANs; a `binding` is somebody
 * having said "this device goes out of that WAN" by hand. Where both name a
 * device the hand-placed one is what a person expects to see, and the
 * instance's seat is the thing that will move.
 */
export function devices(options) {
	let opts = objectOr(options);
	let caller = opts.caller;
	let done = (type(opts.done) == 'function') ? opts.done : null;
	let page = pageOf(opts.args, { ...PAGE, sortKeys: [ 'host', 'mac', 'ip', 'wan', 'state' ] });

	let finish = function(rows, read) {
		let out = pageOut(rows, page, [ 'host', 'mac', 'ip', 'lan', 'wan', 'state' ]);

		out.devices = out.rows;
		delete out.rows;
		out.read = read;

		let refused = pageGuard(out, { budget: REPLY_BUDGET, rows: 'devices', windowed: page.windowed });

		if (refused !== null)
			out = refused;

		if (done !== null)
			done(out);

		return out;
	};

	let held = dnsmasqLeases();

	if (held === null)
		return finish([], false);

	if (type(caller) != 'function') {
		let refused = { ok: false, reason: 'no-caller' };

		if (done !== null)
			done(refused);

		return refused;
	}

	let answer = null;

	deviceJoin.read(caller, function(seen) {
		let rows = [];

		for (let lease in held.page(0, held.count())) {
			// A BINDING NAMES EITHER A MAC OR AN ADDRESS, and both have to
			// be joined or half of them are invisible here. `targetKind` is
			// the discriminator (`bm/wanbind/direct.uc`'s row shape) and the
			// lease carries both keys, so the MAC map is tried first - it is
			// the stable identity - and the address map second.
			let bound = exists(seen.bindings, lease.mac) ? seen.bindings[lease.mac] : null;

			if (bound === null && exists(seen.byIp, lease.ip))
				bound = seen.byIp[lease.ip];

			let seat = exists(seen.assignments, lease.mac) ? seen.assignments[lease.mac] : null;
			let which = (bound !== null) ? bound : seat;

			push(rows, {
				host: text(lease.host),
				mac: text(lease.mac),
				ip: text(lease.ip),
				lan: (which !== null) ? text(which.lan) : '',
				instance: (which !== null) ? text(which.instance) : '',
				wan: (which !== null) ? text(which.wan) : '',
				state: (which !== null) ? text(which.state) : '',
				wanStatus: (which !== null) ? text(which.wanStatus) : '',
				expires: intOr(lease.expires, 0)
			});
		}

		answer = finish(rows, seen.read);
	});

	return answer;
};

/**
 * The interface table, paged. §5.2's `interfaces` row.
 *
 * Straight off the store, with the rates of the last sample joined on - not a
 * fresh `links()` read, because two readings five milliseconds apart produce a
 * rate of either zero or nonsense, and because this verb must cost nothing on
 * a router nobody is sampling. A table opened without the dashboard shows
 * every interface with no rates, which is honest: nothing has measured them.
 *
 * `read:false` WHILE THE STORE IS INCOMPLETE [F16], with `auditing:{done,
 * total}` beside it so a surface can say "auditing 350 of 5000" rather than
 * showing a short list as though it were the router.
 */
export function interfaces(options) {
	let opts = objectOr(options);
	// THREE SORT KEYS, AND `state` IS NOT ONE OF THEM. T41 listed it, and no row
	// below carries a `state` field - `up` and `pending` are what a row says - so
	// `sort:'state'` was accepted and then ordered every row as equal, which reads
	// as a sort that worked. Found writing the T42 contract, whose `sortKeys` for
	// this verb is these three.
	let page = pageOf(opts.args, { ...PAGE, sortKeys: [ 'name', 'proto', 'device' ] });
	let held = store.snapshot();
	let rates = lastRates;
	let rows = [];

	for (let one in enriched(held.ifaces, logErrors)) {
		let counters = rateOf(rates, one);
		let ipv4 = objectOr(one.ipv4);

		push(rows, {
			name: one.name,
			proto: text(one.proto),
			device: length(text(one.l3Device)) ? text(one.l3Device) : text(one.device),
			// NETIFD'S MAIN DEVICE, UNCOLLAPSED. `device` above is what a table
			// shows - the layer-3 device once there is one - and for a PPPoE
			// session that is `pppoe-<name>`, which says nothing about the port
			// it dials on. The module's binding page counts an instance's pool
			// by the carrier its WANs sit on (`eth4.100`, the slot `eth4m3`),
			// and read off `device` a session would leave the pool the moment
			// it came up and rejoin it when it dropped. Empty when netifd
			// reports no main device (`api/netifd.uc:29-40` lists when).
			mainDevice: text(one.device),
			up: one.up,
			pending: one.pending,
			errorCode: text(one.errorCode),
			table: one.table,
			l3Device: text(one.l3Device),
			// `%d`, for the reason `bm/agent/model/dashboard.uc`'s
			// `overviewIface` gives at the same line: the mask is an integer
			// prefix length and `text()` would drop it.
			ipv4: one.ipv4 ? sprintf('%s/%d', text(ipv4.addr), intOr(ipv4.mask, 32)) : '',
			uptimeSec: one.uptimeSec,
			rxRate: intOr(counters.rx, 0),
			txRate: intOr(counters.tx, 0)
		});
	}

	let out = pageOut(rows, page, [ 'name', 'proto', 'device', 'ipv4', 'errorCode' ]);

	out.interfaces = out.rows;
	delete out.rows;
	out.read = held.read;
	out.auditing = held.auditing;
	out.source = held.source;

	let refused = pageGuard(out, { budget: REPLY_BUDGET, rows: 'interfaces', windowed: page.windowed });

	return (refused === null) ? out : refused;
};

/** What the sampler is doing, for `info`, `selftest` and a probe. */
export function state() {
	return {
		sampling: (sampler !== null),
		lastWatch: lastWatch,
		sampledAt: sampledAt,
		samples: taken,
		points: length(series),
		logAt: logAt,
		store: store.stats()
	};
};

/**
 * Everything forgotten: the ring, the last overview, the counters, the log
 * map and the watch. The sampler is CANCELLED rather than left running,
 * because a probe that reset the state and left a timer armed would have the
 * next section's first assertion raced by the previous section's sampler.
 */
export function reset() {
	stop();
	series = [];
	latest = null;
	sampledAt = 0;
	lastWatch = 0;
	taken = 0;
	before = null;
	logErrors = {};
	logAt = 0;

	return true;
};
