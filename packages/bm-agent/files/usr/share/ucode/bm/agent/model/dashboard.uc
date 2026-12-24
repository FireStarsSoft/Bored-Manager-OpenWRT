// The dashboard payload: one sample of the router folded down to something
// small enough to push on every tick, and one point of it small enough to keep
// sixty of.
//
// Ported from `openwrt/main/service/overview.ts buildOverview` (:205-273) and
// from the summing half of the LuCI front page,
// `packages/luci-app-bm/htdocs/luci-static/resources/view/bm/overview.js:259-330`.
// Those two are the reason this file exists: they folded the same router the
// same way and did not agree about it. The app counted a pool from netifd's
// interface list and corrected it from `bm.pppoe`; the LuCI page summed
// `pool.pools[]` and never saw the interface list at all; and the two counted
// clients differently enough that the front page and the dashboard could show
// one router two ways in the same glance. Written once here, both of them read
// it (T41 for the agent, T77 for the router UI's Overview, which replaced that LuCI page), and neither carries the arithmetic.
//
// NO CLOCK. Every timestamp is derived from `sample.t`, which is the tick the
// caller stamped - `startedAtFrom` turns an uptime into an absolute start on
// the reader's clock rather than on the router's, because the router's own
// epoch is not comparable with anybody else's. A model that read a clock would
// also be a model no probe could pin, which is the other half of the rule.
//
// THE REFUTE RULE, and it is the difference between this file and both of its
// sources: a daemon that did not answer contributes `null`, never `0`. The
// LuCI page already knew this - it prints a dash rather than a confident nought
// beside a card that says "not answering" - and the TS one did not: its
// `defaultBindingTotals` invents `wanFree: 0` during activation, which reads as
// "the pool is full" on exactly the ticks when nothing knows yet. Here
// `bindingTotals(null)` is `null` and `overview` carries the nulls through.

import { bytes } from 'bm.lib.size';
import { arrayOr, intOr, objectOr, text } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';
import * as naming from 'bm.model.pool_naming';

/**
 * The most interface rows one payload carries.
 *
 * Pool sessions are never among them - they are what `poolAgg` counts - so this
 * is a cap on the interfaces a person actually reads. `ifOmitted` says how many
 * did not fit, which is the number that was missing while the table simply
 * stopped at sixty-four and said nothing about the other five thousand.
 */
export const MAX_PUSH_IFACES = 64;

/**
 * The per-tick byte budget the row list is trimmed down to.
 *
 * TEN kilobytes, where the TypeScript original's was eight
 * (`service/overview.ts:27`), and the difference is not a change of policy - it
 * is what keeps the two constants a matched pair. `MAX_PUSH_IFACES` was chosen
 * so that sixty-four rows fit inside the budget, and the budget was measured
 * against `JSON.stringify`, which writes no space after a colon or a comma.
 * ucode's `%J` writes one after each, which is about a sixth more for a row of
 * short strings: at 8192 the byte loop always fired first and the row cap was
 * dead code no input could reach, so a router would push 55 rows and report 15
 * omitted while the constant above said 64.
 */
export const MAX_OVERVIEW_BYTES = 10240;

/** How many points the series ring holds: five minutes at a five-second tick. */
export const SERIES_MAX = 60;

/** Seconds as the shortest label that still says what a person needs. */
export function uptimeLabel(secondsRaw) {
	let seconds = intOr(secondsRaw, 0);

	if (seconds < 0)
		seconds = 0;

	// `int()` around each one although ucode's `/` on two integers ALREADY
	// truncates (`ucode-src/vm.c:1755-1770`; 90061 / 86400 is 1 on the pinned
	// build, not 1.042). It is here because the truncation is a property of the
	// operands rather than of the operator: one double anywhere in the chain -
	// an `uptimeSec` that arrived from JSON as 3600.0, say - and every branch
	// below reads a fraction while `%d` prints a whole number, which is the
	// hardest kind of disagreement to find. The `int()` makes the type the
	// same whatever arrived.
	let days = int(seconds / 86400);
	seconds = seconds % 86400;

	let hours = int(seconds / 3600);
	seconds = seconds % 3600;

	let minutes = int(seconds / 60);

	if (days)
		return sprintf('%dd %dh', days, hours);

	if (hours)
		return sprintf('%dh %dm', hours, minutes);

	if (minutes)
		return sprintf('%dm', minutes);

	return sprintf('%ds', seconds);
};

/**
 * Whole percent of RAM in use; 0 on a router that reported no total.
 *
 * The one place a zero is the right answer for a missing fact, and only because
 * the row above it - `memTotal` - is the fact a reader checks: a percentage of
 * nothing is not unknown, it is not a percentage.
 */
export function memPercent(total, free) {
	let all = intOr(total, 0);

	if (all <= 0)
		return 0;

	let used = all - intOr(free, 0);

	if (used < 0)
		used = 0;

	if (used > all)
		used = all;

	// Rounded to the nearest whole percent, the way the TS original's
	// `Math.round` does: add half a divisor before dividing, then take the
	// integer part. `int()` for the same reason as `uptimeLabel`'s - integer
	// division is a property of the operands here, and `memTotal` is a number
	// somebody else read.
	return int(((used * 100) + (all / 2)) / all);
};

/**
 * When a thing that has been up for `uptimeSec` started, on the caller's clock.
 *
 * Derived from the sample time rather than read off the router, because the
 * router's own epoch is not comparable with the reader's; a renderer needs an
 * absolute start to count from and this is the only one that means anything.
 * Zero for something that has not been up at all, which a renderer draws as no
 * start rather than as the epoch.
 */
export function startedAtFrom(sampleT, uptimeSec) {
	let up = intOr(uptimeSec, 0);

	return (up > 0) ? (intOr(sampleT, 0) - (up * 1000)) : 0;
};

/** One of `up`, `dialing`, `error`, `stopped` for one interface. */
export function stateOf(iface) {
	let one = objectOr(iface);

	if (one.up === true && one.ipv4)
		return 'up';

	if (length(text(one.errorCode)))
		return 'error';

	if (one.pending === true || one.autostart === true)
		return 'dialing';

	return 'stopped';
};

/**
 * Whether this interface is a session one of `pools` dialled.
 *
 * By the naming rule and nothing else: `bm.model.pool_naming.memberOf` is what
 * decides which pool a logical name belongs to, and the `pppoe-` device is the
 * same name with the daemon's prefix on it. The TS original spelled a range
 * check of its own here (`logicalInRanges`, `overview.ts:30-38`) with a
 * `/^[0-9]{1,5}$/` that let a five-digit legacy sequence through as a VLAN; the
 * model's own rule is four digits, because that is what a VLAN is, and a legacy
 * sequence is `bm.pppoe.legacy`'s business rather than the dashboard's.
 */
export function isPoolIface(pools, iface) {
	let one = objectOr(iface);

	if (naming.memberOf(pools, text(one.name)) !== null)
		return true;

	let device = text(one.l3Device);

	if (substr(device, 0, 6) == 'pppoe-')
		return naming.memberOf(pools, substr(device, 6)) !== null;

	return false;
};

/** The counters for one interface, by whichever of its three names has them. */
export function rateOf(rates, iface) {
	let table = objectOr(rates);
	let one = objectOr(iface);

	for (let name in [ text(one.l3Device), text(one.device), text(one.name) ]) {
		if (length(name) && type(table[name]) == 'object')
			return table[name];
	}

	return { rx: 0, tx: 0 };
};

/** One row of the interface table. */
export function overviewIface(iface, rate, sampleT) {
	let one = objectOr(iface);
	let counters = objectOr(rate);
	let status = stateOf(one);
	let ipv4 = objectOr(one.ipv4);

	return {
		name: text(one.name),
		proto: text(one.proto),
		device: length(text(one.l3Device)) ? text(one.l3Device) : text(one.device),
		status: status,
		// `%d` AND NOT `%s`, AND THE MASK IS A PREFIX LENGTH. `mask` arrives
		// from `api/netifd.normalise` as `number(one.mask, 32)` - an integer
		// between 0 and 32, which is what netifd puts in `ipv4-address[].mask`
		// and what `openwrt/main/parse.ts:74-76` reads it as. `text()` answers
		// `''` for anything that is not a string
		// (`bm/lib/uci_values.uc`), so the `%s` this used to be rendered every
		// address on the router as `10.9.0.1/` with the mask silently gone.
		// Nothing caught it because this file's own probe passed dotted-quad
		// STRINGS ('255.255.255.0') - a shape `api/netifd` has never produced -
		// so the fixture agreed with the defect. Found at T41, when a controller
		// first fed this model a real netifd row.
		ipv4: one.ipv4 ? sprintf('%s/%d', text(ipv4.addr), intOr(ipv4.mask, 32)) : '',
		upSince: (status == 'up') ? startedAtFrom(sampleT, one.uptimeSec) : 0,
		uptimeLabel: uptimeLabel(one.uptimeSec),
		rxRate: intOr(counters.rx, 0),
		txRate: intOr(counters.tx, 0)
	};
};

/**
 * The pool, as one row, from whichever of the two witnesses answered.
 *
 * `reply` is `bm.pppoe info` and wins when it is there, because the daemon
 * counts its own sessions and the interface list only shows the ones netifd has
 * heard of. `ifaces` is the fallback, and it is a real one rather than a
 * placeholder: a dashboard that went blank when a daemon restarted is the
 * "still works when a piece is missing" line 3.4.0 shipped.
 *
 * `total` is the larger of the two, and the remainder after the four states are
 * counted goes to `dialing` - a member the daemon knows about and netifd has
 * not seen yet is dialling, and leaving it out made the four states add up to
 * less than the total on every page that showed both.
 */
export function aggregatePools(reply, ifaces, rates) {
	let rows = arrayOr(ifaces);
	let out = { total: length(rows), up: 0, dialing: 0, error: 0, stopped: 0, rx: 0, tx: 0 };

	for (let one in rows) {
		let counters = rateOf(rates, one);

		let where = stateOf(one);

		out[where] = out[where] + 1;
		out.rx = out.rx + intOr(counters.rx, 0);
		out.tx = out.tx + intOr(counters.tx, 0);
	}

	let said = objectOr(reply);
	let pools = arrayOr(said.pools);

	if (length(pools)) {
		let total = 0;
		let up = 0;
		let dialing = 0;
		let broken = 0;
		let stopped = 0;

		let rx = 0;
		let tx = 0;

		for (let pool in pools) {
			let rate = objectOr(pool.rate);

			total += intOr(pool.members, 0);
			up += intOr(pool.up, 0);
			dialing += intOr(pool.dialing, 0);
			broken += intOr(pool.error, 0);

			// SIX STATES FOLD INTO FOUR, and `down` and `unwritten` are the two
			// that were being dropped. `bm.pppoe info` answers
			// `members/up/dialing/down/error/stopped/unwritten`
			// (`bm/pppoe/model/sessions.uc:476`); this reply has four. Reading only
			// four of the six left the other two to the unclassified rule below,
			// which calls everything it cannot place `dialing` - so a session
			// the pool daemon had classified as DROPPED was drawn on the
			// dashboard as one that is redialling, which is the one distinction
			// somebody watching a pool is watching for.
			stopped += intOr(pool.stopped, 0) + intOr(pool.down, 0) + intOr(pool.unwritten, 0);

			rx += intOr(rate.rxBps, 0);
			tx += intOr(rate.txBps, 0);
		}

		out.total = (total > out.total) ? total : out.total;
		out.up = up;
		out.dialing = dialing;
		out.error = broken;
		out.stopped = stopped;

		// The daemon's own throughput wins with its own counts, for the same
		// reason: netifd's per-device counters only cover the sessions netifd
		// has heard of, so a reply that says five hundred sessions beside a
		// throughput of nought is this page contradicting itself. The LuCI
		// front page sums exactly these two keys (`overview.js:264-266`).
		if (rx > 0 || tx > 0) {
			out.rx = rx;
			out.tx = tx;
		}
	}

	let unclassified = out.total - out.up - out.dialing - out.error - out.stopped;

	if (unclassified > 0)
		out.dialing = out.dialing + unclassified;

	return out;
};

/**
 * What WAN Binding is achieving, or null when it did not answer.
 *
 * Null and not zeroes, which is the whole difference from the TS original: a
 * tile reading a confident 0 beside a card that says "not answering" is one
 * page contradicting itself about one router in one glance.
 *
 * Both halves of the daemon are summed, because they are separate lists of
 * separate things: `core` is the addresses somebody bound by hand and
 * `instances[]` are the pools. A router with six hand-placed bindings and no
 * instance read "0 bound" off the pools alone.
 *
 * `held`, `fallback` and `stranded` are in neither `bound` nor `waiting`, and
 * that is deliberate: a held or fallback address has a route - the router's own
 * default one - so counting it as waiting puts a client that is online in the
 * tile people read as "not online". `directHeld` reports held on its own, which
 * is the only place a hand-placed binding whose WAN went away is visible.
 */
export function bindingTotals(reply) {
	if (type(reply) != 'object')
		return null;

	let core = objectOr(reply.core);
	let bound = intOr(core.bound, 0);
	let waiting = intOr(core.waiting, 0);
	let free = 0;

	for (let one in arrayOr(reply.instances)) {
		bound += intOr(one.bound, 0);
		waiting += intOr(one.waiting, 0);
		free += intOr(one.free, 0);
	}

	return {
		bound: bound,
		waiting: waiting,
		wanFree: free,
		// A hand-placed binding whose WAN is gone. `direct.summary()` calls it
		// `stranded`, the app calls the number `wanErrBound`, and they are the
		// same address: one that names a WAN which is not carrying.
		wanErrBound: intOr(core.stranded, 0),
		directOk: intOr(core.bound, 0),
		directHeld: intOr(core.held, 0)
	};
};

/**
 * The whole payload for one tick.
 *
 * `pools` is `bm.pppoe info` or null, `binding` is `bm.wanbind info` or null,
 * and `sample` is what the sampler read off this router. Interfaces this
 * router dialled are counted into `poolAgg` and never listed: ten thousand of
 * them would be ten thousand rows on every sample.
 */
export function overview(sample, pools, binding) {
	let now = objectOr(sample);
	let sys = objectOr(now.sys);
	let ifaces = arrayOr(now.ifaces);
	let known = arrayOr(now.pools);

	let poolIfaces = [];
	let others = [];

	for (let one in ifaces) {
		if (isPoolIface(known, one))
			push(poolIfaces, one);
		else
			push(others, one);
	}

	others = sort([ ...others ], (a, b) => (text(a.name) < text(b.name)) ? -1 : ((text(a.name) > text(b.name)) ? 1 : 0));

	let rows = [];

	for (let one in others) {
		if (length(rows) >= MAX_PUSH_IFACES)
			break;

		push(rows, overviewIface(one, rateOf(now.rates, one), now.t));
	}

	let poolAgg = aggregatePools(pools, poolIfaces, now.rates);
	let totals = bindingTotals(binding);

	let out = {
		t: intOr(now.t, 0),
		sys: {
			uptimeSec: intOr(sys.uptimeSec, 0),
			uptimeLabel: uptimeLabel(sys.uptimeSec),
			bootAt: startedAtFrom(now.t, sys.uptimeSec),
			memTotal: intOr(sys.memTotal, 0),
			memFree: intOr(sys.memFree, 0),
			memUsed: (intOr(sys.memTotal, 0) > intOr(sys.memFree, 0))
				? (intOr(sys.memTotal, 0) - intOr(sys.memFree, 0)) : 0,
			memPct: memPercent(sys.memTotal, sys.memFree),
			load1: sys.load1,
			cpus: sys.cpus
		},
		counts: {
			ifTotal: length(ifaces),
			// Seeded with the cap's own answer, then corrected once the budget
			// loop below has stopped popping rows off. Counted twice because
			// there are two cuts and neither of them was visible anywhere.
			ifOmitted: length(ifaces) - length(rows),
			wanUp: poolAgg.up,
			wanErr: poolAgg.error,
			pppDial: poolAgg.dialing,
			devices: (type(now.leases) == 'int' && now.leases >= 0) ? now.leases : null,
			bound: (totals == null) ? null : totals.bound,
			waiting: (totals == null) ? null : totals.waiting,
			wanFree: (totals == null) ? null : totals.wanFree,
			wanErrBound: (totals == null) ? null : totals.wanErrBound,
			directOk: (totals == null) ? null : totals.directOk,
			directHeld: (totals == null) ? null : totals.directHeld
		},
		ifaces: rows,
		poolAgg: poolAgg
	};

	// The second cut: keep the payload inside its per-tick budget even when
	// interface names and addresses are unusually long.
	while (length(out.ifaces) > 0 && bytes(out) > MAX_OVERVIEW_BYTES)
		pop(out.ifaces);

	out.counts.ifOmitted = length(ifaces) - length(out.ifaces);

	return out;
};

/**
 * One point of the series ring.
 *
 * Every number a chart draws has to exist as a key by the time the point is
 * written, because a chart block reads keys off a point and a spec cannot sum
 * anything. That is why the four counters the tiles do not show are here too.
 */
export function seriesPoint(view) {
	let one = objectOr(view);
	let counts = objectOr(one.counts);
	let pool = objectOr(one.poolAgg);
	let sys = objectOr(one.sys);

	return {
		t: intOr(one.t, 0),
		wanUp: intOr(counts.wanUp, 0),
		wanErr: intOr(counts.wanErr, 0),
		pppDial: intOr(counts.pppDial, 0),
		devices: (type(counts.devices) == 'int' && counts.devices >= 0) ? counts.devices : null,
		bound: counts.bound,
		waiting: counts.waiting,
		wanFree: counts.wanFree,
		wanErrBound: counts.wanErrBound,
		directOk: counts.directOk,
		directHeld: counts.directHeld,
		rx: intOr(pool.rx, 0),
		tx: intOr(pool.tx, 0),
		load1: sys.load1,
		memPct: intOr(sys.memPct, 0)
	};
};

// ------------------------------------------------- the log, read for a reason
//
// T41's half. `openwrt/main/parse.ts:388-423` (`logErrorCode` and
// `parsePppoeLogErrors`) turned `logread -l 300 | grep -E 'pppd|netifd'` into
// "which interface last failed, and how". It is text in, structure out and no
// I/O, so it is a model rather than a controller - `api/logread.tail` does the
// reading and hands this an array of lines.
//
// WHY THE ROUTER NEEDS IT AT ALL when netifd already reports `errors[]`: a
// PPPoE session that never came up often has NO netifd error to report. netifd
// says `pending` or `autostart` with an empty `errors`, and the reason -
// authentication refused, no PADO, the peer hung up - is only ever in pppd's
// own lines. The app enriched from the log for exactly that
// (`service/fast.ts:240-243`, `iface.errorCode || (!iface.up ? …)`), and the
// enrichment is what makes a red row on the dashboard say something a person
// can act on rather than "down".

// NO `\b` ANYWHERE BELOW, and it is not a style choice. ucode compiles a
// regex with `regcomp` and the router's libc is musl, which has no `\b` - it
// reads the escape as a literal "b" (`scripts/check-packages.mjs` refuses it
// for exactly that reason). Every one of these patterns would therefore match
// NOTHING on a router and match perfectly on the glibc machine a probe runs
// on, which is the worst failure mode available: green here, silent there.
// The POSIX spelling is an explicit boundary group - `(^|[^a-z])` - which
// costs one capture, so every `match()` below reads `[2]` rather than `[1]`.

/** The six codes, in the order `parse.ts` tests them. */
const LOG_CODES = [
	[ 'AUTH_FAILED', /auth(entication)? failed|PAP.*fail|CHAP.*fail|access denied/i ],
	[ 'NO_PADO', /PADO.*(timeout|not received)|no PADO|unable to complete discovery/i ],
	[ 'PEER_TERMINATED', /peer.*terminat|LCP terminated by peer/i ],
	[ 'LINK_LOST', /link.*(lost|down)|connection terminated|modem hangup/i ],
	[ 'TIMEOUT', /timed? *out|timeout/i ],
	[ 'UNKNOWN', /(^|[^a-z])(error|failed)([^a-z]|$)/i ]
];

/** A line that says the session came UP, which CLEARS whatever was recorded. */
const LOG_RECOVERED = /is now up|connection established|authentication succeeded/i;

/**
 * The interface one log line is about, or null.
 *
 * Three spellings, in `parse.ts`'s own order of preference: the quoted form
 * pppd writes (`Interface 'fpt0001'`), the netdev form netifd writes
 * (`pppoe-fpt0001`), and the bare `interface=fpt0001` one. The name is
 * bounded at fifteen characters because that is what a Linux interface name
 * is, and an unbounded capture here would let one enormous log line become a
 * key in the map this builds.
 */
function lineIface(line) {
	let quoted = match(line, /(^|[^a-z])Interface ['"]([^'"]+)['"]/i);

	if (quoted)
		return quoted[2];

	let netdev = match(line, /(^|[^a-z0-9_])pppoe-([a-z][a-z0-9_]{0,14})([^a-z0-9_]|$)/i);

	if (netdev)
		return netdev[2];

	let explicit = match(line, /(^|[^a-z0-9_])interface[ =:]([a-z][a-z0-9_]{0,14})([^a-z0-9_]|$)/i);

	return explicit ? explicit[2] : null;
}

/**
 * `{interface: code}` for every session the log says something bad about, and
 * nothing for the ones it does not.
 *
 * THE PID MAP IS WHY THIS IS NOT A ONE-LINE FILTER. pppd names the interface
 * once, when it starts, and every line after that carries only its pid -
 * `pppd[2431]: PAP authentication failed` names nobody. So the pid seen beside
 * a name is remembered and used for the lines that follow it, which is the
 * whole reason `parse.ts` kept an `ifaceByPid` and the reason a log read in
 * the wrong order would attribute an error to the previous session on that
 * pid. Lines arrive oldest first (`api/logread.tail` says so), which is the
 * order this depends on.
 *
 * A RECOVERY LINE CLEARS THE ENTRY rather than being recorded as another
 * state: the question this answers is "why is this one down NOW", and a
 * session that came up after its failure is not down. That is also why the
 * last line wins for any given interface - the map is a fold over time, not a
 * count.
 *
 * `lines` that is not an array answers `{}`, which is the same as a log with
 * nothing in it. It cannot be a refusal: `api/logread.tail` already refuses on
 * its own behalf, and a caller that passed one of those through would be
 * handing this a shape it has no way to tell from a silent log.
 */
export function pppoeLogErrors(lines) {
	let out = {};
	let byPid = {};

	for (let line in arrayOr(lines)) {
		let one = text(line);
		let found = match(one, /(^|[^a-z0-9_])pppd\[([0-9]+)\]/i);
		let pid = found ? found[2] : null;
		let direct = lineIface(one);

		if (pid !== null && direct !== null)
			byPid[pid] = direct;

		let name = (direct !== null)
			? direct
			: ((pid !== null && exists(byPid, pid)) ? byPid[pid] : null);

		if (name === null)
			continue;

		if (match(one, LOG_RECOVERED)) {
			delete out[name];

			continue;
		}

		for (let row in LOG_CODES) {
			if (match(one, row[1])) {
				out[name] = row[0];

				break;
			}
		}
	}

	return out;
};
