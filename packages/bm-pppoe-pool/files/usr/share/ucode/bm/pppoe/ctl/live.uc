// Where a session's truth comes from, and how honest this daemon is about how
// much of it has been read. §5.3's `live.uc` [N4, P15, F16, F17].
//
// 2.5.0 read `network.interface dump` every counter pass and listened to the
// broadcast EVENT `network.interface` for the moments in between. Both halves
// change here, and neither for tidiness:
//
//   the event  ->  the notify.   The broadcast event carries `{action,
//                  interface}` and nothing else (`netifd-src/ubus.c:1224-1231`),
//                  is emitted only for IFEV_UP/IFEV_DOWN, and is a strict
//                  subset of the notify stream - so a session that came up with
//                  an address, or went down with an error, arrived here as the
//                  bare word `ifup`/`ifdown` and everything else waited for the
//                  next dump. `api/netifd.subscribe` gets `interface.update`
//                  and `interface.down`, each carrying the FULL status dump
//                  (`ubus.c:1233-1242`), so the fold is complete the instant it
//                  arrives. [F17] is the rule: one mechanism per event, and for
//                  netifd state that mechanism is the subscriber.
//
//   every pass ->  once, then audited.   A dump at 5000 interfaces is about
//                  4.5 MB of ubus message; §2.2's H3 row is the whole argument,
//                  and `DUMP_MAX` (1160 by default) is the ceiling. One dump is
//                  attempted only below the ceiling, including at start; the
//                  configured UCI count protects a cold store from a huge RPC
//                  [F16]. Otherwise reading uses `api/netifd.audit` - fifty
//                  names a second on a 1 s timer, wrapping round for ever - plus
//                  a 60 s dump while the router is small enough for one.
//
// AND THE FLAG THAT MAKES BOTH SAFE [F16]. A table is `complete:false` from the
// moment it is built until one whole read has landed: one dump that answered,
// or one audit sweep that finished with nothing dark in it. While it is false
// every reply says `read:false` and carries `auditing:{done,total}`, and
// `model/sessions.dueForRedial` answers nothing at all - so a daemon that has
// read a tenth of the router does not redial the nine tenths it has not looked
// at yet. T46 built those three fields and left them for this file to write
// (D222); this is their writer.
//
// ---------------------------------------------------------------------------
// THE KERNEL IS A TRIGGER HERE, NOT A SOURCE
//
// §5.3 says `rtnl.listen` "sets carrier/address for `pppoe-*` devices". What it
// does here is narrower and is a decision, not an omission: an RTM_NEWLINK /
// RTM_DELLINK / RTM_NEWADDR / RTM_DELADDR naming a device this daemon owns
// moves that member to the FRONT of the audit queue, and the reading itself is
// still `api/netifd.status`. Three reasons, in the order they mattered:
//
//   one writer per field.  A session row's `up`, `pending`, `ipv4`, `table`,
//                          `errorCode` and `autostart` are netifd's answers.
//                          Taking half of them off netlink flag arithmetic
//                          would put kernel semantics in a controller and give
//                          two writers to one field, which is the defect class
//                          `wanbind-two-writers` cost this project a release.
//   volume.                Boot at 5000 sessions is 5000 NEWLINK and 5000
//                          NEWADDR messages in a few seconds. Reading on the
//                          edge is a status call per message; a queue drained
//                          at a fixed budget is bounded by construction.
//   what it buys.          The point of the kernel signal is LATENCY - the
//                          member that just changed is read within a second
//                          instead of at its turn in a sweep that may be a
//                          hundred seconds away. A priority queue delivers
//                          exactly that and nothing else is claimed.
//
// The ceiling is therefore `PRIORITY_BUDGET + AUDIT_BUDGET` status calls a
// second, whatever the router is doing: 75 with the defaults here.
//
// ---------------------------------------------------------------------------
// WHAT THIS FILE DOES NOT DO
//
// It publishes nothing and answers no ubus verb: `pppoe/view/ubus.uc` does
// (T50), reading this file's store through the accessors at the bottom. Its
// pass and audit timers are armed by `start()`, which `pppoe/runtime/daemon.uc`
// calls at boot (T51); the clock that retries a lost netifd object is
// `pppoe/runtime/rejoin.uc`'s since T66 (O105).

import {
	audit as buildAudit,
	down as netifdDown,
	dump as netifdDump,
	dumpMax,
	status as netifdStatus,
	subscribe as netifdSubscribe,
	up as netifdUp
} from 'bm.api.netifd';
import { mtime as fileMtime } from 'bm.api.fs';
import { rearming } from 'bm.api.loop';
import { listen as rtnlListen, numbers as rtnlNumbers } from 'bm.api.rtnl';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { number, objectOr, text } from 'bm.lib.uci_values';
import { millis as clockMillis } from 'bm.lib.clock';
import * as totals from 'bm.lib.pass_totals';
import { sectionFor } from 'bm.model.pool_naming';
import * as records from 'bm.pppoe.ctl.records';
import * as counters from 'bm.pppoe.ctl.counters';
import * as pools from 'bm.pppoe.ctl.pools';
import * as network from 'bm.pppoe.ctl.network';
import * as sessionsModel from 'bm.pppoe.model.sessions';

// -------------------------------------------------- what the session table says
//
// `pppoe/sessions.uc` was a shim over `bm.pppoe.model.sessions` with exactly
// three things of its own in it: the log lines. The model is pure - it reads no
// clock and writes nothing to syslog - so the three sentences below are what
// that file was for, and T51 puts them in its only caller rather than keeping a
// file alive to hold them. Every one is unchanged from what the router printed
// in 2.5.0.
//
// These sit at the top of the file because ucode does not hoist: a call above
// the definition resolves the name as a global at run time and raises when it
// is reached, which is the shape `name-resolution.uc` exists to catch.

/**
 * Fold the freshly read `{ written, ghosts }` into the table, and say so about
 * any ghost that is new.
 *
 * Ghosts are reported once per appearance rather than every pass: a warning
 * that repeats every five seconds is a warning nobody reads. The model answers
 * which ghost names are new since last time; saying so out loud is this file's
 * job.
 */
function observeWritten(st, state) {
	if (state === null) {
		if (st.writtenRead !== false)
			st.netifdRead = st.complete;
		st.writtenRead = false;
		sessionsModel.setComplete(st, false);
		return false;
	}

	let recovering = st.writtenRead === false;
	st.writtenRead = true;
	let added = sessionsModel.observeWritten(st, state);
	if (recovering)
		sessionsModel.setComplete(st, st.netifdRead === true);

	for (let name in added) {
		err(sprintf('section %s looks like pool %s but is in no record; leaving it alone',
			name, st.pool.id));
	}
	return true;
};

/** One line per pass, at debug, so a busy router can be watched. */
function traceSessions(st) {
	debug(sessionsModel.traceLine(st));
};

/** And one line at notice when a redial actually happens. */
function announceRedials(st, names) {
	let line = sessionsModel.announceLine(st, names);

	if (line)
		notice(line);
};


/**
 * Names the audit reads per tick, and the timer is one second - so this is
 * names per second. Fifty is §4.8's own default: 5000 members is about a
 * hundred seconds to the first complete sweep, where a per-pass budget would
 * have been tens of minutes.
 */
export const AUDIT_BUDGET = 50;

/** Names the kernel put at the front of the queue, read per tick. Half the
 * sweep budget: a flapping router must not be able to starve the sweep that
 * decides `complete`, and a quiet one never fills this queue at all. */
export const PRIORITY_BUDGET = 25;

/** The audit timer, and the dump audit under the ceiling. */
const AUDIT_MS = 1000;
const DUMP_AUDIT_MS = 60000;

/** How often a netifd that is not answering is worth another line in syslog -
 * 2.5.0's own number, and its sentences are kept word for word below. */
const BLIND_LOG_EVERY = 60;

/** What the config cadence watches, and how often it reads anyway when the
 * filesystem will not say. Twelve passes is once a minute at the default
 * counter interval. */
const NETWORK_FILE = '/etc/config/network';
const CONFIG_EVERY = 12;

/** The device netifd builds for a pppoe session is `pppoe-<section>`
 * (`netifd-src/proto-shell.c`, and every router this project has been on), so
 * one prefix is the whole of the device -> section map the kernel road needs. */
const PPPOE_DEVICE = /^pppoe-(.+)$/;

// WHY THIS IS A `let` AND NOT SIMPLY `lost` AT THE CALL SITE. ucode does not
// hoist: a function body that mentions a name declared BELOW it compiles clean
// and reaches for a global at run time, which is how two calls shipped into
// 2.5.0 that could never have worked. `begin()` hands netifd a callback for
// "the object went away", and its default - used whenever a caller does not
// supply its own, which `runtime/rejoin.uc` now always does - is `lost()`,
// declared far below it in this file. One of the two has to be late-bound,
// and a variable assigned at the bottom of this file says so where a reader
// will see it.
let lostHandler = null;

let state = {
	// The settings record, re-read on every `load()` and by `applySettings()`.
	main: { enabled: true, counterInterval: 5, redialAfter: 120, redialBatch: 20 },

	// id -> session table, and the order they were declared in.
	pools: {},
	order: [],

	// Which pool each member section belongs to, worked out once per load.
	//
	// The dump loop asked every pool whether it owned each interface, and a
	// pool answered by walking its member list - a quarter of a million
	// comparisons per pass at five hundred sessions. It is also the audit's
	// name list and the kernel road's lookup.
	bySection: {},
	indexSize: 0,
	indexBuilds: 0,

	counters: null,
	countersAt: 0,
	rates: { pools: {}, devices: {} },
	ticks: 0,
	passTotals: totals.create(0),
	networkMtime: 0,

	// netifd not answering. The shape is 2.5.0's, to the key: it is handed
	// straight to `model/sessions.setBlind` and reaches `info` and `sessions`
	// as the `blind` field a surface already draws.
	blind: null,
	blindWhere: '',

	// The reading machinery. `source` is how the tables were last filled -
	// `dump`, `audit` or `none`; `detached` is netifd itself known to be gone,
	// which is a different fact from "not yet swept" and is why `tick()` stops
	// asking while it is set.
	auditor: null,
	subscription: null,

	// The removal callback the runtime handed `start()` - `bm.pppoe.runtime.
	// rejoin`'s `onRemove` - kept so a re-enable from `applySettings()` hands
	// netifd the same one rather than falling back to `lostHandler`, which
	// records a loss and arms no retry since O105 moved the clock out (T66).
	removal: null,
	complete: false,

	// The auditor's own sweep number as this file last saw it. `counts.sweeps`
	// is a count of WHOLE PASSES over the member list, so it moves every time
	// that number does - not only on the sweep that first made the tables
	// complete, which is what it counted until a probe asked it for the second
	// one.
	sweepSeen: 0,
	kernel: null,
	source: 'none',
	detached: false,
	rejoin: { how: null, lost: 0, at: 0 },

	// Members the kernel named since the last tick, and how many.
	priority: {},
	priorityCount: 0,

	// Held rather than dropped: a uloop timer whose only reference has gone out
	// of scope may not be there when it is needed.
	passTimer: null,
	auditTimer: null,
	dumpTimer: null,

	counts: {
		folds: 0, fills: 0, refused: 0, blind: 0, sweeps: 0,
		dark: 0, missing: 0, kernelEvents: 0, priorityReads: 0, dumpAudits: 0
	},

	// Where the last pass spent its time, and how much of the router it looked
	// at. `dumpEntries` counts the interface readings folded since the previous
	// pass - from a notify, a priority read or a sweep - which is what the
	// number meant when one dump per pass was the only road.
	pass: {
		configMs: 0,
		dumpMs: 0,
		counterMs: 0,
		watchdogMs: 0,
		totalMs: 0,
		dumpEntries: 0,
		configReads: 0
	},
	lastPassMs: 0,
	folded: 0
};

/**
 * Milliseconds off the monotonic clock, for measuring one pass. Monotonic
 * rather than the wall clock: an NTP step during a pass would otherwise be
 * reported as the pass having taken an hour, or minus one.
 */
function millis() {
	return clockMillis();
}

/** Every session table, in declaration order. */
function each() {
	let out = [];
	for (let id in state.order)
		push(out, state.pools[id]);
	return out;
}

/** Configuration and netifd are independent sources of session status. */
function configurationRead() {
	for (let st in each()) {
		if (st.writtenRead === false)
			return false;
	}
	return true;
}

// ---------------------------------------------------------------------------
// Folding one interface in.

/**
 * The error a row shows, and it is the LAST one rather than the first.
 *
 * `api/netifd.normalise` hands `errorCode` as `errors[0].code`, which is the
 * OLDEST entry: netifd appends with `interface_add_error` and clears the list
 * only on the arm of `interface_set_up` that does work (`netifd-src/interface.c:1148`,
 * below the early return at `:1145-1146`). 2.5.0 read the last entry, a
 * session that failed twice for different reasons showed the reason it failed
 * THIS time, and that is the more useful of the two - so this file takes the
 * array rather than the api's convenience field, and says so here because the
 * two disagreeing quietly would be worse than either.
 */
function lastErrorOf(one) {
	let list = (type(one.errors) == 'array') ? one.errors : [];

	if (!length(list))
		return '';

	let last = list[length(list) - 1];

	return (type(last) == 'object' && type(last.code) == 'string') ? last.code : '';
}

/**
 * One normalised interface, folded into whichever pool owns it.
 *
 * The shape handed to the model is 2.5.0's, key for key, and the three
 * conversions are the whole of what `api/netifd.normalise` spells differently:
 * `errorCode` is the last error rather than the first (above), `table` is
 * `null` rather than `0` when netifd carries none (it omits `ip4table` for 0,
 * `ubus.c:858-859`), and `ipv4` is `{addr, mask}` without the `ptp` key the
 * api adds - a new key inside a `SessionRow` is a contract change and this is
 * not the task that makes it.
 */
function foldOne(one, now) {
	let st = state.bySection[one.name];

	if (!st)
		return false;

	state.counts.folds++;
	state.folded++;

	return sessionsModel.observe(st, {
		name: one.name,
		up: one.up === true,
		pending: one.pending === true,
		autostart: one.autostart !== false,
		uptime: number(one.uptime, 0),
		ipv4: (type(one.ipv4) == 'object') ? { addr: one.ipv4.addr, mask: number(one.ipv4.mask, 32) } : null,
		errorCode: lastErrorOf(one),
		table: number(one.table, 0) ? number(one.table, 0) : null
	}, now);
}

/**
 * One notify, folded in. `api/netifd.subscribe` has already normalised it.
 *
 * BOTH EVENTS ARE A WRITE AND NEITHER IS A DELETE: `interface.down` carries the
 * full status dump, so the row that arrives with it is the session as it now
 * is - down, with whatever error took it down. A session that is GONE is
 * discovered by the audit, where `status()` answers NOT_FOUND.
 *
 * A FOLD DOES NOT MAKE A TABLE COMPLETE. One session is one session; the flag
 * is about having read the whole of a pool, and a table that turned complete on
 * its first notify would answer `read:true` with one member of five hundred.
 */
export function fold(event) {
	let message = objectOr(event);
	let one = objectOr(message.iface);

	// A notify arriving while this store is waiting is netifd's own
	// `new_obj_cb` firing - the object came back and told us, unprompted,
	// before the rejoin timer got to it [U15].
	if (state.rejoin.how == 'waiting')
		state.rejoin.how = 'new_obj_cb';

	if (!length(text(one.name)))
		return false;

	return foldOne(one, time());
};

// ---------------------------------------------------------------------------
// The audit, and the kernel's queue in front of it.

/** Every member section this daemon owns - the audit's name list, and the one
 * seed it needs. A pool daemon knows its members before it ever reaches netifd,
 * which is why this file needs no uci seed of its own. */
function auditNames() {
	let out = [];

	for (let name in state.bySection)
		push(out, name);

	return out;
}

/**
 * Install the auditor, or re-point the one that exists at the current names.
 *
 * `names()` rather than a fresh `audit()` where one already exists: it keeps
 * the cursor on the name it was reading, so a router whose pools are edited
 * while a sweep is running does not restart that sweep every time.
 */
function armAudit() {
	if (state.auditor === null)
		state.auditor = buildAudit(auditNames(), AUDIT_BUDGET);
	else
		state.auditor.names(auditNames());

	return state.auditor;
}

/** Carry the sweep's progress onto every table, or clear it once they are
 * complete. What a reply's `auditing` key is built from. */
function carryProgress() {
	let progress = (state.auditor !== null) ? state.auditor.report() : null;
	let held = (progress === null)
		? null
		: { done: number(progress.done, 0), total: number(progress.total, 0) };

	for (let st in each())
		sessionsModel.setAuditing(st, state.complete ? null : held);
}

/** Say the tables have been read whole, or that they have not. One auditor
 * sweeps every pool's members together, so the flag moves for all of them at
 * once - per-pool granularity would need a per-pool cursor and a per-pool
 * sweep, and nothing on the wire asks one pool whether the OTHER has been
 * read. */
function setComplete(yes) {
	state.complete = (yes === true);

	for (let st in each()) {
		st.netifdRead = state.complete;
		sessionsModel.setComplete(st, state.complete && st.writtenRead !== false);
	}

	carryProgress();
}

/** netifd did not answer. 2.5.0's record, its sentence and its cadence, kept
 * to the word - a surface draws this object. */
function noteBlind(where, now) {
	if (!state.blind)
		state.blind = { since: now, failures: 0, loggedAt: 0 };

	state.blind.failures = state.blind.failures + 1;
	state.blindWhere = where;
	state.counts.blind++;

	for (let st in each())
		sessionsModel.setBlind(st, state.blind);

	// Once a minute rather than once a read: a netifd that has been gone for an
	// hour is one fault, not seven hundred and twenty.
	if (now - state.blind.loggedAt >= BLIND_LOG_EVERY) {
		state.blind.loggedAt = now;

		if (where == 'dump') {
			err(sprintf('netifd is not answering network.interface dump (%d failure(s) since %ds ago); session state is running on events alone',
				state.blind.failures, now - state.blind.since));
		}
		else {
			err(sprintf('netifd is not answering the session audit (%d failure(s) since %ds ago); session state is running on events alone',
				state.blind.failures, now - state.blind.since));
		}
	}
}

/** netifd answered again. Also 2.5.0's sentence. */
function noteAnswered(now) {
	if (!state.blind)
		return;

	notice(sprintf('netifd is answering again after %d failed dump(s) over %ds',
		state.blind.failures, now - state.blind.since));

	state.blind = null;
	state.blindWhere = '';

	for (let st in each())
		sessionsModel.setBlind(st, null);
}

/** The kernel named a member: read it next, not in a hundred seconds. */
function markPriority(section) {
	if (!exists(state.bySection, section) || state.priority[section] === true)
		return false;

	state.priority[section] = true;
	state.priorityCount = state.priorityCount + 1;

	return true;
}

/**
 * One netlink message. `{msg, cmd}` is `cb_listener_event`'s own shape
 * (`ucode-src/lib/rtnl.c:3686-3688`); `msg.dev` is the device the message is about, and a
 * message about anything but one of our sessions' devices is dropped here.
 */
function kernelEvent(event) {
	let message = objectOr(event);
	let dev = text(objectOr(message.msg).dev);

	if (!length(dev))
		return false;

	let found = match(dev, PPPOE_DEVICE);

	if (!found)
		return false;

	state.counts.kernelEvents++;

	return markPriority(found[1]);
}

/**
 * Read the names the kernel flagged, up to the budget, and fold them.
 *
 * `status()` is the same call the sweep makes, so this is the sweep's own
 * evidence arriving early rather than a second kind of reading. A name that
 * answers NOT_FOUND is simply dropped from the queue: the sweep will meet it
 * again, and `missing` is its decision to make, not this one's.
 */
function drainPriority(now) {
	if (state.priorityCount == 0)
		return 0;

	let taken = 0;

	for (let name in state.priority) {
		if (taken >= PRIORITY_BUDGET)
			break;

		delete state.priority[name];
		state.priorityCount = state.priorityCount - 1;
		taken++;

		let answer = netifdStatus(name);

		if (type(answer) == 'object' && answer.ok === true && answer.iface !== null)
			foldOne(answer.iface, now);
	}

	state.counts.priorityReads += taken;

	return taken;
}

/**
 * One second of reading: the kernel's queue first, then the sweep.
 *
 * `detached` IS CHECKED BEFORE ANY OF IT. Netifd entirely gone answers
 * NOT_FOUND for every name just as readily as one section genuinely removed
 * does; a sweep that kept ticking against an absent netifd would read "gone"
 * for everything, finish a sweep over nothing and report the tables complete -
 * the precise lie [F16] exists to refuse. The agent's store learned this the
 * hard way (`agent/ctl/iface_store.uc`'s `detached`), and this is the same
 * gate in the same place.
 */
export function tick() {
	if (state.detached || state.auditor === null)
		return null;

	let now = time();
	let started = millis();
	let early = drainPriority(now);
	let answer = state.auditor.tick();
	if (answer.available === false) {
		state.sweepSeen = 0;
		setComplete(false);
		noteBlind('netifd availability', now);
		return { ...answer, read: 0, early: early };
	}

	for (let one in answer.ifaces)
		foldOne(one, now);

	state.counts.missing += length(answer.missing);

	if (length(answer.dark)) {
		state.counts.dark += length(answer.dark);
		noteBlind('audit', now);
	}
	else if (length(answer.ifaces) && state.blind && state.blindWhere == 'audit') {
		noteAnswered(now);
	}

	let swept = number(answer.sweep, 0);

	if (swept > state.sweepSeen) {
		state.counts.sweeps += (swept - state.sweepSeen);
		state.sweepSeen = swept;
	}

	if (!state.complete && swept >= 1) {
		state.source = 'audit';
		setComplete(true);
		notice(sprintf('the session audit has read every member once (%d of %d); redialling is on again',
			number(answer.done, 0), number(answer.total, 0)));
	}
	else {
		carryProgress();
	}

	state.pass.dumpMs = millis() - started;

	return { done: answer.done, total: answer.total, sweep: answer.sweep,
		read: length(answer.ifaces), missing: length(answer.missing),
		dark: length(answer.dark), early: early };
};

// ---------------------------------------------------------------------------
// The fill.

/**
 * One dump, folded into every table.
 *
 * THREE ANSWERS AND THEY MEAN DIFFERENT THINGS:
 *
 *   `{ok:true}`              every member netifd named is folded and the tables
 *                            are complete.
 *   `{ok:false,'too-large'}` policy, not failure: this router is past
 *                            `DUMP_MAX` and the audit is the reading from now
 *                            on. Nothing is logged as an error and `blind` does
 *                            not move - a refused call is not a silent netifd.
 *   `null`                   netifd said nothing. The tables keep what they had
 *                            - a failed read never empties a table - and this
 *                            counts as blind.
 *
 * `known` is this daemon's member count, which is the best number it has and
 * not the number the ceiling is really about: the dump carries the WHOLE
 * router, our members plus everything else on it. The API also preflights the
 * configured interface count, even at boot, then checks the answer's count
 * for runtime-only interfaces absent from the configuration.
 */
export function fill(opts) {
	let options = objectOr(opts);
	let atStart = (options.atStart === true);
	let now = time();

	let answer = netifdDump({ atStart: atStart, known: state.indexSize });

	if (type(answer) == 'object' && answer.ok === true) {
		let seen = 0;

		for (let one in answer.ifaces) {
			if (foldOne(one, now))
				seen++;
		}

		state.counts.fills++;
		state.source = 'dump';
		noteAnswered(now);
		armAudit();
		setComplete(true);

		return { ok: true, source: 'dump', folded: seen };
	}

	if (isRefusal(answer)) {
		state.counts.refused++;
		state.source = 'audit';
		armAudit();
		carryProgress();
		debug('live: the dump was refused (' + reasonOf(answer) +
			'), so this router-s sessions are read by audit from here on');

		return { ok: false, source: 'audit', reason: reasonOf(answer) };
	}

	noteBlind('dump', now);
	armAudit();
	carryProgress();

	return { ok: false, source: state.source, reason: 'no-answer' };
};

/**
 * The 60 s dump audit, below the ceiling only.
 *
 * Above `DUMP_MAX` the continuous sweep IS the correction channel; below it a
 * whole read every minute is cheap and catches anything the notify stream lost
 * in one go rather than in a sweep's worth of seconds [P15]. The ceiling is
 * asked for per call rather than remembered, so a router that grows past it
 * between two minutes stops dumping without anything else having to notice.
 */
export function dumpAudit() {
	if (state.detached)
		return null;

	if (state.indexSize > dumpMax(null))
		return null;

	state.counts.dumpAudits++;

	return fill({ atStart: false });
};

// ---------------------------------------------------------------------------
// Subscribe, lose, re-subscribe.

/** Watch the kernel for the devices our sessions dial over. One listener for
 * the life of the process; a second `listen` would be a second callback on the
 * same socket and nothing removes the first. */
function listenKernel() {
	if (state.kernel !== null)
		return true;

	let C = rtnlNumbers();

	// Groups decide whether a message reaches the socket at all; `cmds` decides
	// whether this listener is called once it has. Asking for RTM_NEWADDR
	// without joining RTNLGRP_IPV4_IFADDR registers a listener that is never
	// called (`api/rtnl.uc`'s header).
	state.kernel = rtnlListen(
		[ C.RTNLGRP_LINK, C.RTNLGRP_IPV4_IFADDR ],
		[ C.RTM_NEWLINK, C.RTM_DELLINK, C.RTM_NEWADDR, C.RTM_DELADDR ],
		kernelEvent);

	if (state.kernel === null) {
		notice('live: the kernel would not take a link/address listener; sessions are read by notify and audit alone');

		return false;
	}

	return true;
}

/**
 * Subscribe, then fill - in that order, which is §7's bootstrap rule and not a
 * preference [N4]: a fill that ran first would miss every change made while it
 * was running, and there is no second chance at those.
 *
 * The race this cannot win, written down rather than denied: a notify netifd
 * generated BEFORE the dump was taken can be dispatched AFTER the dump reply
 * has landed, and the older fact then overwrites the newer one. Neither end
 * stamps a sequence number, so it cannot be ordered away; the next real change
 * corrects it, and the sweep corrects it regardless within one pass.
 */
export function begin(onLost) {
	let handle = netifdSubscribe(fold, (type(onLost) == 'function') ? onLost : function(id) {
		if (type(lostHandler) == 'function')
			lostHandler(id);
	});
	let subscribed = !(handle === null || isRefusal(handle));

	if (subscribed) {
		state.subscription = handle;
		state.detached = false;

		if (state.rejoin.how == 'waiting')
			state.rejoin.how = 'resubscribe';
	}
	else {
		state.detached = true;
		setComplete(false);
		err('live: could not subscribe to netifd (' +
			(isRefusal(handle) ? reasonOf(handle) : 'the bus handed back no handle') +
			'); the audit waits until a subscription succeeds');
	}

	listenKernel();

	let filled = fill({ atStart: true });

	return { subscribed: subscribed, source: filled.source, pools: length(state.order),
		read: state.complete };
};

/**
 * netifd went away - the aggregate object was dropped, or the connection was
 * lost.
 *
 * The rows are KEPT and the flag is dropped, which is the whole point of having
 * a flag: what the tables hold is the last thing netifd said, and it is still
 * the best answer available - but it is no longer evidence that the router
 * looks like this, so every reply says `read:false` until a fill lands. The
 * auditor's sweep counter goes back to zero for the same reason §4.8 gives: a
 * completeness signal taken from a process that no longer exists is not one.
 */
export function lost() {
	state.detached = true;
	state.source = 'none';

	state.rejoin.how = 'waiting';
	state.rejoin.lost = state.rejoin.lost + 1;
	state.rejoin.at = time();

	if (state.auditor !== null)
		state.auditor.reset();

	// The auditor's sweep number went back to zero with it, so this file's copy
	// has to as well or the next sweep would look like no sweep at all.
	state.sweepSeen = 0;

	setComplete(false);

	err('netifd went away; every session reply says read:false until the tables have been filled again');

	return { read: false, pools: length(state.order) };
};

// ---------------------------------------------------------------------------
// The record, and the loops around it.

/**
 * Read the pool records and build one session table per pool.
 *
 * Done at start and after every mutation. A pool that kept its prefix keeps its
 * live state - which sessions are up, how long they have been down, its place
 * in the watchdog queue - and takes the fresh record for everything else.
 *
 * A REBUILD IS NOT A READ OF THE ROUTER, so it never makes a table complete: a
 * pool that was created a second ago has a table full of members nothing has
 * looked at yet. `create()` starts it at `complete:false` and the audit, which
 * is re-pointed at the new names here, is what finishes it.
 */
export function load() {
	state.main = records.settings();

	let all = records.pools();
	let networkRead = length(all) ? network.readState() : null;
	let carriers = {};
	for (let one in all) carriers[one.carrier] = true;
	let devices = pools.deviceInfo(keys(carriers));
	let next = {};
	let order = [];

	for (let one in all) {
		let existing = state.pools[one.id];
		let st = (existing && existing.pool.prefix == one.prefix) ? existing : sessionsModel.create(one);

		// Through the model rather than by assignment: the table's member
		// index, its per-status sets and its watchdog queue are all built off
		// this record, so handing it over is a call and not a field write.
		sessionsModel.adopt(st, one);
		st.carrierMac = pools.carrierMacOf(one.carrier, devices ?? {});
		observeWritten(st, network.stateOf(one, networkRead));

		next[one.id] = st;
		push(order, one.id);
	}

	state.pools = next;
	state.order = order;

	state.bySection = {};
	state.indexSize = 0;

	for (let st in each()) {
		for (let member in st.pool.members) {
			let name = sectionFor(st.pool.prefix, member.vlan);

			if (!length(name))
				continue;

			state.bySection[name] = st;
			state.indexSize = state.indexSize + 1;
		}
	}

	state.indexBuilds = state.indexBuilds + 1;

	// The sweep has to learn the names this rebuild added or removed, and keep
	// its cursor where it was for the ones that stayed.
	if (state.auditor !== null) {
		state.auditor.names(auditNames());
		carryProgress();
	}

	notice(sprintf('loaded %d pool(s), counters every %ds, redial after %ds',
		length(order), state.main.counterInterval, state.main.redialAfter));
};

/**
 * Whether /etc/config/network is worth reading again.
 *
 * `stat` when the filesystem answers, a slow cadence when it does not. The
 * fallback matters more than it looks: reading nothing at all until a restart
 * would mean a section somebody enabled by hand never taking effect, so "could
 * not tell" has to mean "read it soon" rather than "assume nothing changed".
 */
function configStale() {
	// A failed read must be retried even if the file's mtime did not change.
	if (!configurationRead())
		return true;

	// `api/fs.mtime` answers an int, `null` for a path with no answer, or a
	// refusal for a path this daemon asked wrongly. Only the int is a stamp;
	// both other answers are "could not tell", which the cadence covers.
	let when = fileMtime(NETWORK_FILE);

	if (type(when) != 'int') {
		state.networkMtime = 0;
		return (state.ticks % CONFIG_EVERY) == 0;
	}

	if (when == state.networkMtime)
		return false;

	state.networkMtime = when;
	return true;
}

/** One counter reading, and the rates since the last one. */
function meter(now) {
	let records = [];

	for (let st in each())
		push(records, st.pool);

	let current = counters.read(records);

	if (current === null)
		return;

	let seconds = state.countersAt ? (now - state.countersAt) : 0;

	state.rates = counters.rate(state.counters, current, seconds);
	state.counters = current;
	state.countersAt = now;
}

/**
 * Redial whatever has been down longer than the router should tolerate.
 *
 * A table that has not been read whole answers no candidate at all - the refusal
 * is `model/sessions.dueForRedial`'s, taken on `complete` [F16], and it is why
 * a daemon that has swept a tenth of a 5000-session router redials nothing
 * rather than everything.
 */
function watchdog(now) {
	if (!state.main.redialAfter)
		return 0;

	let started = 0;
	let budget = state.main.redialBatch;

	for (let st in each()) {
		if (budget <= 0)
			break;

		let due = sessionsModel.dueForRedial(st, state.main.redialAfter, budget, now);
		announceRedials(st, due);

		for (let section in due) {
			// down then up, because netifd will not re-dial an interface it
			// already considers up-but-failing, and `up` alone on a session in
			// that state does nothing at all.
			netifdDown(section);
			netifdUp(section);
			sessionsModel.redialled(st, section, now);
			started++;
			budget--;
		}
	}

	return started;
}

/**
 * The counter pass: what this daemon does while nothing is asking.
 *
 * IT NO LONGER DUMPS. Session state arrives on the notify stream and is
 * corrected by the audit; what is left here is the file the sections are
 * written in, the counters, and the watchdog. `pass.dumpMs`/`dumpEntries` keep
 * their names and now describe the reading that happened since the previous
 * pass, whichever road it came in on.
 */
function runPass() {
	let now = time();
	let started = millis();
	let mark = started;

	state.pass.dumpEntries = state.folded;
	state.folded = 0;
	state.pass.configReads = 0;

	// /etc/config/network, and only when it has changed. This read every
	// member's section on every pass - five hundred sections re-parsed every
	// five seconds to find out something that changes when somebody edits the
	// file.
	if (configStale()) {
		let tables = each();
		let networkRead = length(tables) ? network.readState() : null;
		for (let st in tables)
			observeWritten(st, network.stateOf(st.pool, networkRead));

		state.pass.configReads = 1;
	}

	for (let st in each()) {
		if (!length(st.carrierMac))
			st.carrierMac = pools.carrierMacOf(st.pool.carrier, null);
	}

	state.pass.configMs = millis() - mark;
	mark = millis();

	meter(now);

	state.pass.counterMs = millis() - mark;
	mark = millis();

	watchdog(now);

	state.pass.watchdogMs = millis() - mark;

	for (let st in each()) {
		st.lastPassAt = now;
		traceSessions(st);
	}

	state.pass.totalMs = millis() - started;
	state.lastPassMs = state.pass.totalMs;
	state.ticks = state.ticks + 1;
};

/** Account for every attempt, including a fault between two stats reads. */
export function pass() {
	let started = millis();
	try {
		runPass();
	}
	catch (e) {
		totals.record(state.passTotals, started, millis(), 'error');
		die(e.message);
	}
	totals.record(state.passTotals, started, millis(),
		state.complete && configurationRead() ? 'ok' : 'unread');
};

// ---------------------------------------------------------------------------
// Timers. The counter pass, the 1 s audit and the 60 s dump audit stay here:
// they are this file's own reading cadence, not a reaction to losing or
// regaining the bus. The netifd-retry clock that used to sit alongside them
// (`rejoinSoon()`) moved to `bm.pppoe.runtime.rejoin` at T66 (O105), sharing
// a timer there with the object re-serve retry `runtime/daemon.uc` already
// owned.

function schedulePass() {
	if (state.passTimer !== null) {
		state.passTimer.set(state.main.counterInterval * 1000);

		return;
	}

	state.passTimer = rearming(state.main.counterInterval * 1000, pass);
}

/** Subscribe, fill, and arm the three timers: the counter pass, the 1 s audit
 * and the 60 s dump audit. `onRemove` is forwarded to `begin()` unchanged -
 * `bm.pppoe.runtime.rejoin` (O105, T66) is the caller that has one: it hands
 * over its own `onRemove` door so netifd dropping the object arms the shared
 * retry clock instead of falling through to this file's default
 * `lostHandler`. A caller with nothing to hand over - a probe driving this
 * package directly - gets the old behaviour: `begin(null)` and `lostHandler`
 * takes it from there. The callback is remembered even when this start is
 * refused as disabled, because the re-enable that follows is the start that
 * subscribes. */
export function start(onRemove) {
	if (type(onRemove) == 'function')
		state.removal = onRemove;

	if (!state.main.enabled) {
		notice('disabled in /etc/config/bm_pppoe; answering questions and watching nothing');

		return { ok: false, reason: 'disabled' };
	}

	let began = begin(state.removal);

	pass();
	schedulePass();

	if (state.auditTimer === null)
		state.auditTimer = rearming(AUDIT_MS, tick);

	if (state.dumpTimer === null)
		state.dumpTimer = rearming(DUMP_AUDIT_MS, dumpAudit);

	return { ok: true, subscribed: began.subscribed, source: began.source };
};

/** Stop the loops. A daemon somebody disabled keeps answering questions and
 * stops watching - it does not unsubscribe, because the subscription is
 * `api/netifd`'s and a second `subscribe` there disowns the first anyway. */
export function stopLoops() {
	for (let held in [ state.passTimer, state.auditTimer, state.dumpTimer ]) {
		if (held !== null)
			held.cancel();
	}

	state.passTimer = null;
	state.auditTimer = null;
	state.dumpTimer = null;

	return true;
};

/** The settings record, for `settings_get`. */
export function settings() {
	return state.main;
};

/**
 * Settings changed: re-read them and apply the two that are loops rather than
 * numbers - the pass interval, and whether this daemon watches at all.
 * Applied now, not at the next restart.
 *
 * A RE-ENABLE CALLS `start()` WITH NO `onRemove` OF ITS OWN, and gets the one
 * the runtime handed the boot-time `start()` all the same (`state.removal`):
 * since O105 moved the retry clock out of `lost()` (T66), a re-subscribe that
 * fell back to `lostHandler` would record netifd going away and never try to
 * come back.
 */
export function applySettings() {
	let was = state.main.enabled;

	state.main = records.settings();

	if (!state.main.enabled) {
		stopLoops();

		return state.main;
	}

	if (!was)
		start();
	else
		schedulePass();

	return state.main;
};

// ---------------------------------------------------------------------------
// What the doors read.

/** One pool's live table, by id, or null. */
export function poolState(id) {
	let name = text(id);

	return exists(state.pools, name) ? state.pools[name] : null;
};

/** Every table, in declaration order - for the readers that walk them all. */
export function tables() {
	return each();
};

/** Which pool owns a section, or null - one lookup, never a walk. */
export function ownerOf(name) {
	let section = text(name);

	return exists(state.bySection, section) ? state.bySection[section] : null;
};

/** The per-device and per-pool rates the last counter reading produced. */
export function rates() {
	return state.rates;
};

/** Re-read `/etc/config/network` into every table, now rather than at the next
 * pass - what a verb that just wrote `option auto` calls. */
export function rescanWritten() {
	let tables = each();
	let networkRead = length(tables) ? network.readState() : null;
	for (let st in tables)
		observeWritten(st, network.stateOf(st.pool, networkRead));

	return configurationRead();
};

/**
 * Sections of this pool that are up right now, for the high-risk warnings.
 *
 * Handed to `bm.pppoe.ctl.pools` through `attachLive` at the bottom of this
 * file: `pools.uc` may not import this one back (a controller importing its own
 * caller is the cycle T47 took apart), so the seam stays and this file is now
 * what fills it.
 */
export function upOf(id) {
	let out = {};
	let st = state.pools[text(id)];

	if (!st)
		return out;

	for (let name in st.sessions) {
		if (st.sessions[name].up)
			out[name] = true;
	}

	return out;
};

/**
 * The read, as a door has to say it [F16]: `read` is `complete` under the
 * §6a envelope's name, `auditing` is `{done,total}` while a sweep is under way,
 * and `blind` is what netifd's silence last looked like.
 *
 * Completeness requires both a whole netifd read and readable configuration.
 * A failed configuration read retains known states but gates every reply and
 * the affected pool's watchdog until both sources have recovered.
 */
export function readState() {
	let progress = (state.auditor !== null) ? state.auditor.report() : null;
	let configRead = configurationRead();

	return {
		read: state.complete && configRead,
		complete: state.complete && configRead,
		auditing: (state.complete || progress === null)
			? null
			: { done: number(progress.done, 0), total: number(progress.total, 0) },
		blind: state.blind,
		reason: configRead ? '' : 'The network configuration could not be read. Session states are the last known values; restore access to /etc/config/network and refresh.'
	};
};

/** What netifd's silence last looked like, or null while it is answering. */
export function blindState() {
	return state.blind;
};

/** What this file has done, for `stats`, for `selftest` and for a probe. */
export function stats() {
	let events = 0;
	let redials = 0;
	let known = 0;
	let waiting = 0;

	for (let st in each()) {
		events += st.events;
		redials += st.redials;
		known += length(st.sessions);
		waiting += sessionsModel.queueDepth(st);
	}

	return {
		...state.counts,
		ticks: state.ticks,
		eventsHandled: events,
		redials: redials,
		sessions: known,
		queueDepth: waiting,
		pass: state.pass,
		passTotals: totals.snapshot(state.passTotals),
		lastPassMs: state.lastPassMs,
		indexSize: state.indexSize,
		indexBuilds: state.indexBuilds,
		source: state.source,
		complete: state.complete && configurationRead(),
		detached: state.detached,
		queued: state.priorityCount,
		subscribed: (state.subscription !== null),
		kernel: (state.kernel !== null),
		rejoin: { how: state.rejoin.how, lost: state.rejoin.lost, at: state.rejoin.at }
	};
};

/**
 * Everything forgotten: tables, completeness, auditor, counters - for a probe
 * that wants a second router in the same process.
 *
 * The subscription is NOT dropped, because it belongs to `api/netifd` and a
 * second `subscribe()` there disowns the first (O34).
 */
export function reset() {
	state.passTotals = totals.create(state.passTotals.generation + 1);
	state.pools = {};
	state.order = [];
	state.bySection = {};
	state.indexSize = 0;
	state.auditor = null;
	state.source = 'none';
	state.complete = false;
	state.sweepSeen = 0;
	state.detached = false;
	state.blind = null;
	state.blindWhere = '';
	state.priority = {};
	state.priorityCount = 0;
	state.rejoin = { how: null, lost: 0, at: 0 };
	state.counts = { folds: 0, fills: 0, refused: 0, blind: 0, sweeps: 0,
		dark: 0, missing: 0, kernelEvents: 0, priorityReads: 0, dumpAudits: 0 };

	return true;
};

// Late-bound, for the reason written above `let lostHandler`.
lostHandler = lost;

// The seam T47 left: `pools.uc` asks this file which sessions are up before it
// warns about a high-risk edit, and re-reads the records after one. Declared
// last because ucode does not hoist - both names have to exist above this line.
pools.attachLive({ liveUpOf: upOf, rebuild: load });
