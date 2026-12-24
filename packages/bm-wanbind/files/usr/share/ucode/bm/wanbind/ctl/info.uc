// What the daemon says about itself: `info`, `stats`, `settings_get`, and the
// two readings of the router's interfaces a form opens on - `layout` and
// `wans`.
//
// T63, out of `service.uc`. Nothing here writes and nothing here arms a guard.
//
// `layout` AND `wans` ARE HERE AND NOT IN `ctl/lan.uc` AND `ctl/wans.uc`, where
// §5.4's table maps them, and the reason is an import cycle rather than a
// preference. `wans` names, for every interface, which instance holds it and
// which bindings name it - so it reads the seats, the pass's reservations and
// the binding half's rows. `ctl/pass.uc` and `ctl/direct.uc` both import
// `ctl/lan.uc` and `ctl/wans.uc`, so either of those importing them back is a
// ring, and ucode hands the second importer of a ring a half-built module. This
// file is imported by nothing but the door, which makes it the one place a
// reading that spans every controller can live.
//
// `RELEASE` AND `API_VERSION` LIVE HERE, where `info` answers them, the way
// `bm/pppoe/ctl/sessions.uc` holds the pool daemon's since T49 - and
// `scripts/check-contract.mjs` reads `API_VERSION` from this file, and
// `scripts/check-packages.mjs` holds `RELEASE` to packages/version.json wherever
// it is written. `bm.wanbind.runtime.daemon` imports `RELEASE` for its own boot
// banner since T66; `API_VERSION` is not re-exported anywhere.

import * as fsApi from 'bm.api.fs';
import { normalize as pageOf, guard as pageGuard, window as pageWindow } from 'bm.model.paging';

import * as cfg from 'bm.wanbind.ctl.config';
import * as engine from 'bm.wanbind.ctl.engine';
import * as pools from 'bm.wanbind.ctl.pools';

// `pool` and `state`, the two readers every surface that names a WAN's state
// was written against.
import * as wansModel from 'bm.wanbind.model.wans';

import * as seats from 'bm.wanbind.ctl.seats';
import * as direct from 'bm.wanbind.ctl.direct';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as settingsCtl from 'bm.wanbind.ctl.settings';
import * as supportCtl from 'bm.wanbind.ctl.support';
import { matchText as match } from 'bm.lib.pattern';

/** This package's own version, independent of `API_VERSION` below - see the
 * file header for why both live here rather than in `runtime/daemon.uc` or
 * `ctl/settings.uc`. */
export const RELEASE = '3.0.0';

/**
 * The ubus contract version, separate from the release.
 *
 * The module refuses to drive a version it does not know and falls back to
 * SSH rather than guessing, so this moves only when the shape of a call
 * changes in a way an older module cannot cope with.
 *
 * The binding methods added in 2.3.0 did not move it, and deliberately. An
 * older module never calls them, so nothing it does breaks; a newer one has to
 * know whether this router has them, and it learns that from `direct` in the
 * feature descriptor's `provides` rather than from a number it would have to
 * compare. A capability is a thing a router either offers or does not, which is
 * exactly the question being asked.
 *
 * 2.4.0 moves it, because this time an older module is broken by the change
 * rather than merely unaware of it. `stats` and `reconcile` renamed the key a
 * 2.3.0 module reads the binding numbers out of - `direct` is `core` now, since
 * one engine writes every rule on the router and a key called `direct` would be
 * read as being about one of the two kinds - and a module reading the old name
 * would report zero of everything and say nothing was wrong. The number is what
 * tells it to stop and say so instead.
 */
export const API_VERSION = 4;

const STARTED = time();

let state = {
	// How many ubus calls this process has answered. Bumped by the door, never
	// by a controller, so a probe or a CLI reaching past the door into a
	// controller is not counted as a caller.
	served: 0
};

function text(value) {
	return type(value) == 'string' ? value : '';
}

/** A whole number out of whatever a caller sent, and 0 for anything else. */
function count(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(value);

	return 0;
}

/** The same, with a real default behind it. */
function numberOr(value, fallback) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(trim(value));

	return fallback;
}

/**
 * Resident set size in kilobytes, or -1 when /proc did not say.
 *
 * Through `bm.api.fs.procSelfStatus` rather than a `readfile` of its own: a ctl
 * file may not import a C module, and the probe filesystem answers null for
 * `/proc/self/status`, so this number is bound on the rig only [F35].
 */
function rssKb() {
	let status = fsApi.procSelfStatus();

	if (type(status) != 'string')
		return -1;

	let found = match(status, /VmRSS:[ \t]+([0-9]+)/);
	return found ? int(found[1]) : -1;
}

/** One more call answered. The door calls this, and only the door. */
export function served() {
	state.served = state.served + 1;

	return state.served;
};

/**
 * One instance's row of `info()`'s `instances` array below - bound clients,
 * the seat ceiling, the fenced address range in both the form a human typed
 * and the CIDRs the fail-closed catch-all actually reads, and why the last
 * seating attempt did or did not work. `st` is one entry of `seats.each()`;
 * this shapes what the pass already decided rather than deciding anything
 * itself.
 */
export function summary(st) {
	let bound = 0;
	let seats = 0;
	let carrying = 0;
	let limit = (type(st.instance.clientsPerWan) == 'int') ? st.instance.clientsPerWan : 1;

	for (let name in st.wanOwners) {
		let load = engine.wanLoad(st, name);

		if (load < 1)
			continue;

		bound = bound + load;
		carrying++;
	}

	// What the pool could seat, or -1 for a pool with no limit. The pool itself
	// is what `free` counts; this is the ceiling that number is heading for.
	seats = (limit == 0) ? -1 : (length(st.freeWans) + carrying) * limit;

	return {
		id: st.instance.id,
		lan: st.instance.lan,
		carrier: st.instance.carrier,
		enabled: true,
		ready: st.ready,
		lanCidr: st.lanCidr,
		sticky: st.instance.sticky,
		remap: st.instance.remap,
		bound: bound,
		clientsPerWan: limit,
		seats: seats,
		carrying: carrying,

		// Which addresses this instance is willing to bind, said twice because
		// the two readings are wanted by different surfaces. `range` is what
		// somebody typed, and it is null rather than a pair of empty strings on
		// an ordinary whole-LAN instance so that a page branches on one thing.
		// `cidrs` is the same fact as the blocks the fail-closed catch-all is
		// written as - so "which addresses does this instance fence" is
		// answerable without reading the router's rule table - and it is empty
		// until the first pass has run, which is the truth about it.
		range: (length(st.instance.rangeFrom) && length(st.instance.rangeTo))
			? { from: st.instance.rangeFrom, to: st.instance.rangeTo }
			: null,
		cidrs: st.scope,

		waiting: length(st.waiting),
		held: length(st.held),
		free: length(st.freeWans),
		devices: length(st.devices),
		lastPassAt: st.lastPassAt,
		lastPassMs: st.lastPassMs,

		// `lastReason` answers one question: why the last attempt to seat a
		// client failed. That is the right sentence beside a queued client and
		// the wrong one beside an instance that is not ready at all - and it
		// goes stale, because nothing clears it when the world moves. An
		// instance whose LAN lost its address kept telling every surface the
		// pool was full.
		//
		// `notReady` is what the pass itself put here on its way out of the
		// early return, so while the instance is not ready that is the sentence,
		// and the button and the list stop describing the same router two ways.
		// A read failure lasts until facts are complete again. It must neither
		// overwrite a seating failure nor survive as a stale audit warning.
		reason: length(text(st.readReason)) ? st.readReason
			: ((!st.ready && length(st.notReady)) ? st.notReady : st.lastReason)
	};
};

/**
 * What the kernel did with the rules the last passes wrote.
 *
 * Lifted out of `stats` because `info` carries it too, and a second reading of
 * the same numbers a few lines apart is how two surfaces come to disagree about
 * whether this router is holding what it was told.
 *
 * `unverified` is the number that matters and the reason any of this exists: a
 * rule the socket accepted and the kernel is not holding a moment later is the
 * whole explanation for an address being on the wrong WAN while every row on
 * every page reads bound.
 */
function netlinkCounters() {
	let one = direct.summary();

	return {
		written: one.written,
		verified: one.written - one.unverified,
		unverified: one.unverified,
		removed: one.removed,
		lastUnverified: one.lastUnverified
	};
}

/** Everything the module needs to decide whether to drive this router here -
 * the one-line docblock `service.uc` had stacked above `netlinkCounters`'s. */
export function info(opts) {
	let snap = cfg.snapshot();
	let facts = wansCtl.readState();

	let out = [];
	for (let st in seats.each())
		push(out, summary(st));

	let reply = {
		name: 'bm-wanbind',
		release: RELEASE,
		apiVersion: API_VERSION,

		// `enabled` is the instance half's switch and nothing else, which is not
		// what its name suggests to anything reading this answer - so the other
		// half says for itself whether it is being kept in force rather than
		// leaving a surface to infer it and get it backwards.
		enabled: seats.main().enabled,
		bindingsMaintained: bindCtl.BINDINGS_MAINTAINED,
		supportAvailable: true,
		interval: seats.main().interval,
		started: STARTED,
		uptime: time() - STARTED,

		// The whole of `config wanbind 'main'`, the same object `settings_get`
		// answers with. Here as well because every surface that draws this
		// answer also has to decide what to offer as the default for a *new*
		// instance, and a second call to find that out is a second chance for
		// the two to be read a tick apart and disagree.
		settings: settingsCtl.read(snap),

		instances: out,

		// Everything in the file, including whatever this daemon refused and
		// whatever is switched off - neither of which has an entry in
		// `instances` above, because neither has any state to report. A page
		// that drew only `instances` would leave out exactly the rows somebody
		// opened it to fix.
		configured: cfg.configured(snap),

		// The one-to-one half's own totals, and what the kernel did with the
		// last pass's writes. Both are on `stats` as well, and both are here
		// because this is the call every surface makes first: a page that had to
		// fetch `stats` to find out whether any binding exists would either make
		// two calls to draw one row or quietly leave the hand-placed bindings
		// out of its counts, which is what the first draft of the page did.
		core: direct.summary(),
		netlink: netlinkCounters(),

		// Whether the daemon can see the router at all. Everything above is a
		// decision made from netifd's interface list, so a page that drew them
		// without this would be showing the last good pass as though it were now.
		netifd: passCtl.netifdState(),

		// And whether the WAN facts every pass decides from have been read whole
		// (design §5.4, T79). Above the dump ceiling the store is filled by the
		// one-second audit, and until its first sweep finishes no seat moves and
		// no binding is written - which a page has to be able to say, with how far
		// the sweep has got, instead of drawing the last pass as though it were now.
		// `read` is the §6a envelope's word for `complete`, spelled out the way
		// `bm.pppoe info` spells it.
		read: facts.read,
		complete: facts.complete,
		auditing: facts.auditing,

		// And whether a bound address can still reach the networks this router
		// serves. A page that showed a row as bound while this was unusable
		// would be describing a machine that has the internet and cannot reach
		// the printer beside it.
		local: cfg.localBand(snap)
	};
	// Capacity explicitly asks for the extra configuration/lease reads. The
	// frequent info poll keeps its original one-snapshot cost.
	if (type(opts) == 'object' && opts.support === true) reply.support = supportCtl.report(snap);
	return reply;
};

/**
 * `bm.wanbind stats`: what this PROCESS has done, summed across every
 * instance `seats.each()` holds - events, client assignments and releases,
 * how many are still queued, how long the slowest pass took - plus the same
 * `core`/`netlink` write-and-verify counts `info()` carries, because a
 * watchdog calling this is asking the same "is this router still moving"
 * question a page is.
 */
export function stats() {
	let events = 0;
	let assigns = 0;
	let releases = 0;
	let queue = 0;
	let lastPassMs = 0;

	for (let st in seats.each()) {
		events += st.events;
		assigns += st.assigns;
		releases += st.releases;
		queue += length(st.waiting);
		if (st.lastPassMs > lastPassMs)
			lastPassMs = st.lastPassMs;
	}

	// Read once. Two calls a few statements apart are two different routers as
	// far as anything comparing `written` against `unverified` is concerned.
	let core = direct.summary();
	let written = count(core.written);
	let unverified = count(core.unverified);

	// One reading of the pass controller for the whole reply: `report()` builds
	// copies, and three calls would be three of them.
	let passReport = passCtl.report();

	return {
		rssKb: rssKb(),
		uptime: time() - STARTED,
		served: state.served,
		ticks: passCtl.report().ticks,
		eventsHandled: events,
		assigned: assigns,
		released: releases,
		queueDepth: queue,
		lastPassMs: lastPassMs,

		// The other half's own numbers, kept separate rather than added into
		// the ones above. A binding and an instance assignment are not the same
		// unit and a total of the two would answer no question anybody has.
		//
		// Called `core` since 2.4.0, and `direct` before it. The name was
		// accurate while this engine wrote nothing but the hand-placed
		// bindings; it writes every rule this daemon puts on the router now, so
		// a key called `direct` would be read as being about one of the two
		// kinds of binding rather than about the engine underneath both.
		core: core,

		// What the kernel was still holding a moment after each write, which is
		// a different question from how many writes the socket accepted.
		//
		// It is here rather than left inside `core` because it is a fact about
		// this router rather than about the bindings on it: a rule that is
		// accepted and gone a moment later is the signature of something else
		// removing rules in this band, and this number is the answer to "why is
		// that address on the wrong WAN when every row reads bound".
		//
		// `verified` is derived rather than counted. Every write is read back,
		// so what did not come back missing landed.
		netlink: {
			written: written,
			verified: (written > unverified) ? written - unverified : 0,
			unverified: unverified,
			removed: count(core.removed),
			lastUnverified: (type(core.lastUnverified) == 'array') ? core.lastUnverified : []
		},

		// The same verdict `info` carries, because this is the call a watchdog
		// makes: every number above is a count of decisions taken from netifd's
		// interface list, and one that stopped moving because nothing can be
		// read is not the same as one that stopped moving because nothing
		// changed.
		netifd: passCtl.netifdState(),

		// What asked for the last pass, and how many requests it answered.
		//
		// `owed` is what has asked since and is still waiting, so a router that
		// is being talked to faster than it can reconcile says which caller is
		// doing the talking rather than only that it is busy.
		pass: {
			kind: passReport.lastPass.kind,
			at: passReport.lastPass.at,
			folded: passReport.lastPass.folded,

			// What has asked since and is still waiting, which is a different
			// number from what the last pass answered: a router being talked to
			// faster than it reconciles has a `waiting` that never reaches zero.
			waiting: passReport.folded,
			coalesced: passReport.coalesced,
			pending: (passReport.dueAt != 0),
			due: passReport.dueAt,
			owed: passReport.owed
		},

		// Where the last pass spent its time. A pass that takes longer than the
		// interval is a router whose passes overlap, and which part is slow is
		// the whole question.
		timings: passReport.timings,
		passTotals: passReport.passTotals
	};
};

/** `settings_get`. */
export function settingsGet() {
	return settingsCtl.get();
};

/**
 * The paging block of `packages/contract/bm.wanbind.json`'s `layout`, carried
 * here because a controller cannot read the contract at run time.
 *
 * `name`, `role`, `cidr`, `device` and `zone` are five of the eight keys
 * `bm.wanbind.model.layout.classify` puts on every row (`lanEvidence` and
 * `uplinkEvidence` are sentences, not columns, and `zoneMasquerades` is a fact
 * about the zone rather than about the interface). It carried `legacy:
 * 'unbounded'` until 3.0.0 - a router has interfaces in the tens, not the
 * thousands - and now states the window the contract states, because this spec
 * is hand-written here and `normalize` reads `legacy` before `default`/`max`
 * (see `ctl/bind.uc`'s own note on the same trap).
 */
export const PAGE_INTERFACES = {
	rows: 'interfaces',
	// The window the contract states for this verb
	// (`packages/contract/bm.wanbind.json`, `paging.default`/`paging.max`). It is
	// written out here because a controller builds its own spec object rather
	// than reading the contract file at run time - which is exactly how the
	// 3.0.0 cut-over nearly missed this verb: `legacy` left the contract and
	// stayed here, and `normalize` reads `legacy` before it reads these two.
	default: 500,
	max: 500,
	filterFields: [ 'name', 'role', 'cidr', 'device', 'zone' ],
	sortKeys: [ 'name', 'role', 'device' ]
};

/**
 * What this router thinks each of its interfaces is, and why.
 *
 * Read here rather than worked out by whoever is asking, because the answer has
 * to be the one the daemon itself acts on. A surface that offered a LAN address
 * the daemon reads as being on the way out would be offering a binding that
 * cannot be made - and the evidence below is what turns that from an argument
 * into something an operator can check.
 *
 * A refusal rather than an empty list when netifd did not answer. An empty list
 * says this router has no interfaces at all, and everything reading it would
 * act on that. The refusal road is unaffected by paging: a caller cannot page
 * through interfaces nobody could read.
 *
 * PAGED SINCE T64, AND ONLY WHEN ASKED. `opts` carrying none of the four paging
 * keys (`bm.model.paging.asked` false) gets exactly today's two-key reply; one
 * carrying any of them gets the windowed envelope - `total`, `filteredCount`,
 * `offset`, `limit`, `capped`, `sort` - on top of it, and may be refused with
 * `page-too-large` the way `bindings`/`assignments`/`waiting`/`wans` can be.
 */
export function interfaces(opts, internalAll) {
	let page = pageOf(opts, PAGE_INTERFACES);
	let got = wansCtl.bus() ? wansCtl.readNow() : null;
	let out = got ? lanCtl.read({ ifaces: got.list }) : null;

	if (out === null) {
		// Every key the good answer carries, so a reader can draw an empty table
		// and the refusal beside it rather than having to check `ok` before it
		// touches anything. A caller that indexed `interfaces` on a refusal got
		// null and stopped.
		return {
			ok: false,
			reason: 'netifd did not answer, so nothing can be said about this router\'s interfaces. Try again, and if it keeps happening check that netifd is running - `ubus call network.interface dump`',
			interfaces: [],
			stated: false
		};
	}

	// THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2). Until then a request that named
	// no paging key got every row in file order, which is what every caller
	// written before T64 had always received; from 3.0.0 an absent `limit` is
	// the default page like any other window, and the contract carries no
	// `legacy` value for this verb to read. Both callers that walk this list
	// - the module and the router's own page - have paged since T72.

	// In-process projections need the whole set before their own window.
	// This second argument is never decoded from an ubus request.
	if (internalAll === true)
		return { ok: true, interfaces: out.list, read: got.read, auditing: got.auditing };
	let windowed = pageWindow(out.list, page, PAGE_INTERFACES.filterFields);
	let reply = {
		ok: true,
		interfaces: windowed.rows,
		stated: out.stated,

		// Whether this is the whole router (T79). It was on the windowed road
		// only until 3.0.0, so the two-key legacy reply stayed exactly what a
		// 2.5.0 caller read; that road is gone and every caller gets these.
		read: got.read,
		auditing: got.auditing,
		total: windowed.total,
		filteredCount: windowed.filtered,
		offset: windowed.offset,
		limit: windowed.limit,
		capped: windowed.capped,
		sort: windowed.sort
	};

	let refused = pageGuard(reply, { windowed: page.windowed, rows: PAGE_INTERFACES.rows });

	return (refused !== null) ? refused : reply;
};

/**
 * `bound` when a binding has this WAN and nothing else is wrong with it.
 *
 * Only over `available`: a WAN that is dialling or in error has something more
 * urgent to say about itself, and a binding on it does not make that less true.
 */
function boundState(bindings, state) {
	if (state != 'available' || type(bindings) != 'array')
		return state;

	for (let one in bindings) {
		// Enabled *and* usable, which is what reserves the line. A binding the
		// reader refused writes no rule, so nothing is leaving by this WAN on
		// its account and no instance is being kept off it.
		if (one.enabled === true && one.usable === true)
			return 'bound';
	}

	return state;
}

/**
 * The paging block of `packages/contract/bm.wanbind.json`'s `wans`, carried
 * here because a controller cannot read the contract at run time.
 *
 * Every name below is a key the row built further down in this function
 * really carries. `carrier` and `pool` are worth searching a picker by as much
 * as `name` is - a router dialling a PPPoE pool has thirty-two `wans` rows that
 * differ only in a number, and `carrier`/`pool` are the two things that group
 * them. It carried `legacy: 'unbounded'` until 3.0.0 for the same reason
 * `PAGE_INTERFACES` did, and states a window now for the same reason.
 */
export const PAGE_WANLIST = {
	rows: 'wans',
	// The window the contract states for this verb
	// (`packages/contract/bm.wanbind.json`, `paging.default`/`paging.max`). It is
	// written out here because a controller builds its own spec object rather
	// than reading the contract file at run time - which is exactly how the
	// 3.0.0 cut-over nearly missed this verb: `legacy` left the contract and
	// stayed here, and `normalize` reads `legacy` before it reads these two.
	default: 500,
	max: 500,
	filterFields: [ 'name', 'proto', 'device', 'carrier', 'zone', 'role', 'instance', 'pool', 'state' ],
	sortKeys: [ 'name', 'state', 'table', 'instance' ]
};

/**
 * Every interface this router could bind through, and the devices they sit on.
 *
 * One netifd dump and one classification for the whole answer, which is what
 * makes this cheap enough for a form to open on. It is the union of three
 * questions a surface used to ask separately and then have to reconcile: what
 * netifd says, what this router reads each interface as, and what this daemon
 * is currently doing with it.
 *
 * `carriers` is the same list grouped by the device underneath, because a
 * carrier is what an instance names and a VLAN is not something anybody wants
 * to type out of `ip link`. A trailing `.101` is always the VLAN tag; a trailing
 * `m1` is read as a macvlan slot only where a `carrier_mode direct` pool on this
 * router names that port, because `ptm0` and `atm0` are what DSL routers route
 * over and a carrier called `pt` is one nothing answers to. That is deliberately
 * narrower than `wansModel.pool`, which strips the slot wherever it sees it.
 *
 * PAGED SINCE T64, ON `wans` ALONE. `carriers` is never windowed - a router has
 * carriers in the tens, grouping the very `wans` rows a window would have cut,
 * and a picker asking for a carrier's whole member list would find half of it
 * missing because a page boundary fell inside a pool. A caller that carries
 * none of the four paging keys gets today's `{ok, reason, wans, carriers}`
 * unchanged; one that carries any of them gets the envelope on `wans` and may
 * be refused with `page-too-large` measured over the whole reply, `carriers`
 * included.
 */
export function wanList(opts, internalAll) {
	let page = pageOf(opts, PAGE_WANLIST);
	let got = wansCtl.bus() ? wansCtl.readNow() : null;
	let list = got ? got.list : null;

	if (list === null) {
		return {
			ok: false,
			reason: 'netifd did not answer, so nothing can be said about this router\'s interfaces. Try again, and if it keeps happening check that netifd is running - `ubus call network.interface dump`',
			wans: [],
			carriers: []
		};
	}

	let view = lanCtl.classify(list, lanCtl.statements(null));
	let verdicts = (type(view.byName) == 'object') ? view.byName : {};
	let settings = settingsCtl.read();

	// Which instance owns which interface, and who is on it. Built from the
	// pool the same way the pass builds it, so a surface and a pass cannot
	// disagree about what is in a carrier.
	let owner = {};
	let holders = {};
	let warnUptime = {};
	let reserved = passCtl.reservedWans();

	// Which pool a session belongs to, and which bindings name it. Both read off
	// the files rather than asked for: the pool daemon is optional and may be
	// stopped, and a picker that lost these the moment it was would be at its
	// least helpful exactly when somebody was looking at a broken router.
	let poolList = pools.read();

	// The ports a pool dials macvlan slots on. Read once, and the only reason a
	// `<port>m<n>` name is read as a slot of `<port>` at all.
	let directCarriers = {};

	for (let one in poolList) {
		if (one.carrierMode == 'direct' && length(one.carrier))
			directCarriers[one.carrier] = true;
	}

	let boundBy = {};

	for (let row in direct.bindings()) {
		// No `source` test. These are the pass's own rows and every one of them
		// is a `config direct` section by construction - `source: 'manual'` is
		// stamped on by the `bindings` verb further down this file, not by the
		// pass, so asking for it here skipped every row and left this map empty
		// on every router: no WAN ever reported a binding, and `bound` could
		// not happen.
		if (type(row) != 'object')
			continue;

		let wan = text(row.wan);

		if (!length(wan))
			continue;

		if (!exists(boundBy, wan))
			boundBy[wan] = [];

		push(boundBy[wan], {
			id: text(row.id),
			name: text(row.name),
			label: text(row.label),
			enabled: (row.enabled === true),

			// The same test `reservedWans` makes, carried rather than applied,
			// because a refused binding is worth showing and is not worth
			// calling `bound`. Without it the two readers of this same list
			// disagreed: the picker said a WAN was taken while every instance
			// went on seating clients on it, which is the worse of the two
			// wrong answers to be given about a line.
			usable: (row.usable === true),
			state: text(row.state)
		});
	}

	for (let st in seats.each()) {
		for (let one in wansModel.pool(list, st.instance, reserved)) {
			owner[one.name] = st.instance.id;
			warnUptime[one.name] = st.instance.wanWarnUptime;

			let who = [];
			for (let mac in engine.wanHolders(st, one.name))
				push(who, mac);

			holders[one.name] = who;
		}
	}

	let out = [];
	let byCarrier = {};
	let order = [];

	for (let one in list) {
		let verdict = verdicts[one.name];
		let device = length(one.device) ? one.device : one.l3Device;

		// The carrier is the device with its VLAN tag - or its macvlan slot -
		// taken off, which is the name an instance is configured with.
		//
		// The slot form was learned by `wansModel.carrierMatches` and not by this,
		// and this is the list every picker offers: a pool in direct carrier
		// mode on `eth4` dials over `eth4m1`, `eth4m2` and so on, so the module
		// offered thirty-two carriers of one session each and never `eth4` -
		// the one value that would have handed out the whole pool.
		//
		// Stripped only when a pool on this router says that is what it is.
		// `m<digits>` is not a shape only macvlans have: `ptm0` and `atm0` are
		// the DSL devices a VDSL and an ADSL router route over, and grouping
		// those under `pt` and `at` would invent a carrier no picker should
		// offer and no interface answers to.
		let tagged = match(device, /^(.+)\.[0-9]+$/);
		let slot = tagged ? null : match(device, /^(.+)m[0-9]+$/);
		let carrier = tagged ? tagged[1] : device;

		if (slot != null && directCarriers[slot[1]] === true)
			carrier = slot[1];

		push(out, {
			name: one.name,
			proto: one.proto,
			device: one.device,
			l3Device: one.l3Device,
			carrier: carrier,
			up: one.up,
			pending: one.pending,
			uptime: one.uptime,
			errorCode: wansModel.wireError(one),
			ipv4: wansModel.wireAddress(one),
			table: (type(one.table) == 'int') ? one.table : 0,
			zone: verdict ? text(verdict.zone) : '',
			role: verdict ? verdict.role : 'unclear',

			// The classifier's own words, so that a refusal about this
			// interface can be checked against the router rather than argued
			// with. Whichever side it came down on is the side quoted.
			//
			// A list rather than the joined phrase `layout.clauses` builds: a
			// caller can always join a list, and cannot reliably take one apart.
			// The pickers show these under an option, where one clause per line
			// reads better than a sentence anyway.
			evidence: verdict
				? ((verdict.role == 'lan') ? verdict.lanEvidence : verdict.uplinkEvidence)
				: [],

			instance: text(owner[one.name]),
			holders: (type(holders[one.name]) == 'array') ? holders[one.name] : [],

			// The PPPoE pool this session belongs to, if it is one. A picker
			// listing thirty-two sessions of one pool used to show thirty-two
			// lines that differed only in a number nobody chose.
			pool: (pools.memberOf(poolList, one.name) != null)
				? pools.memberOf(poolList, one.name).pool.id
				: '',

			// The one-to-one bindings that name it. `instance` and `holders`
			// were built from instances alone, so a WAN carrying a binding
			// reported itself as belonging to nobody and holding nothing.
			bindings: (type(boundBy[one.name]) == 'array') ? boundBy[one.name] : [],

			// The same word `assignments` and the LuCI table use. `dialing` is
			// deliberately not an error: a pool of five thousand PPPoE sessions
			// has some of them dialling at any moment, and a page that painted
			// those red would be red permanently.
			// `bound` is a real answer here now. It never was before - the word
			// was in the module's comment about this field and nothing could
			// ever produce it - so a picker could not say that the WAN somebody
			// was about to choose already carries somebody.
			state: boundState(boundBy[one.name],
				wansModel.state(one, numberOr(warnUptime[one.name], settings.wan_warn_uptime)))
		});

		if (!length(carrier))
			continue;

		if (!(carrier in byCarrier)) {
			byCarrier[carrier] = { device: carrier, up: false, wans: [] };
			push(order, carrier);
		}

		push(byCarrier[carrier].wans, one.name);

		// Up when anything on it is up. A carrier is a piece of cable rather
		// than an interface, and the only thing anybody wants to know about it
		// here is whether choosing it would give an instance a pool at all.
		if (one.up)
			byCarrier[carrier].up = true;
	}

	let carriers = [];
	for (let name in order)
		push(carriers, byCarrier[name]);

	// THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2). Until then a request that named
	// no paging key got every row in file order, which is what every caller
	// written before T64 had always received; from 3.0.0 an absent `limit` is
	// the default page like any other window, and the contract carries no
	// `legacy` value for this verb to read. Both callers that walk this list
	// - the module and the router's own page - have paged since T72.

	if (internalAll === true)
		return { ok: true, wans: out, carriers: carriers, read: got.read, auditing: got.auditing };
	let windowed = pageWindow(out, page, PAGE_WANLIST.filterFields);
	let reply = {
		ok: true,
		reason: null,
		wans: windowed.rows,

		// Whether this is every WAN on the router (T79): above the dump ceiling the
		// list is the audit's so far, and a picker has to say so. These were on
		// the windowed road only until 3.0.0; every caller gets them now.
		read: got.read,
		auditing: got.auditing,

		// Never windowed - see the doc comment above.
		carriers: carriers,

		total: windowed.total,
		filteredCount: windowed.filtered,
		offset: windowed.offset,
		limit: windowed.limit,
		capped: windowed.capped,
		sort: windowed.sort
	};

	let refused = pageGuard(reply, { windowed: page.windowed, rows: PAGE_WANLIST.rows });

	return (refused !== null) ? refused : reply;
};
