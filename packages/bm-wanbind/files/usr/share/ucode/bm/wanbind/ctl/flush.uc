// Taking an instance's rules off the router without taking anybody else's.
//
// T62 CREATED THIS FILE WITH THE THREE SCOPE QUESTIONS. They are what
// `instance_set` asks before it flushes an instance whose numbers are moving,
// what `instance_delete` asks before it removes one, and what `flush` asks for
// every instance it names. T63 brought the verb, and with it the one thing the
// verb could not do before: be the SAME flush for both of its doors.
//
// TWO DOORS, ONE IMPLEMENTATION, TWO KINDS OF STATE [B15]. The daemon's `flush`
// scopes by bookkeeping a fresh process does not have - the subnet each engine
// state remembers, and `stranded`, the instances whose refused flush left rules
// behind after their section left the file. `bmwan flush` runs with the service
// stopped, which is exactly when that bookkeeping is gone, and it used to read
// only the file and the kernel - so it could not take a stranded instance's
// fail-closed catch-all off at all, and `apk del` left a LAN pointed at a table
// nothing fills. So `flush(args, { state: null })` is the no-state mode, and the
// two modes differ ONLY in what they know, never in what they do:
//
//   a full flush        is the classifier's answer in both. Every rule
//                       `model/monitor_classify` owns to this package - client,
//                       local, hold, the direct bindings, and the catch-all -
//                       comes off, and so does every `unreachable default` in a
//                       catch-all table, whether or not a section still claims
//                       it. A catch-all no section names is recognised by what
//                       it IS: a subnet in the catch-all band pointing at a
//                       table whose default is unreachable. `foreign`, `netifd`
//                       and `kernel` rules stay. The daemon's full flush runs
//                       exactly this sweep and then clears its own books.
//   a named flush       keeps the three-rung scope below in both, and the
//                       daemon's first rung - what an engine state remembers -
//                       is the one the no-state mode does not have. Its
//                       siblings' claims are recomputed from the file and from
//                       netifd instead of from the states.
//
// A FLUSH NEVER ARMS A GUARD (§5.2). It is what `guard_cancel` and
// `config_restore` reach on their way to putting a router back, and a flush
// that armed would be a guard arming inside the undo of a guard.
//
// THE PROBLEM ALL THREE ANSWER. `ruleset.flush` hands a subnet to
// `ownedClientRules`, and without one that keeps nothing but the priority
// range - and the reader refuses two instances sharing a `catch_all_pref`
// while permitting them to share `rule_pref_base`, which is 20000 for every
// instance this package creates. So a flush with no subnet is every instance's
// flush, and `bmwan flush --instance` has always refused to perform one.

import { notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import * as rtnl from 'bm.api.rtnl';

import * as bands from 'bm.model.bands';

import * as cfg from 'bm.wanbind.ctl.config';
import * as engine from 'bm.wanbind.ctl.engine';
import * as classifier from 'bm.wanbind.model.monitor_classify';
import * as monitorModel from 'bm.wanbind.model.monitor_report';

import * as seats from 'bm.wanbind.ctl.seats';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as direct from 'bm.wanbind.ctl.direct';
import * as wansCtl from 'bm.wanbind.ctl.wans';

// `lanCidr` and nothing else. `bm.lib.ipv4` has no reader of netifd's list, and
// the one this package has is `bm.wanbind.model.wans_net` since job R1 (T65).
import * as wans from 'bm.wanbind.model.wans_net';

/**
 * Is another instance still going to be fencing with this one's table?
 *
 * The catch-all table is shared by default - `config.uc` refuses a shared
 * `catch_all_pref` and has never refused a shared `catch_all_table`, because
 * two instances pointing unassigned traffic at one blackhole is ordinary. So
 * "take my fence down" and "take the fence down" are different sentences, and
 * `ruleset.flush` was only ever told the second one.
 *
 * `going` names the instances this call is taking down, so the uninstall flush
 * - where every instance is going and nobody is left - still empties the table.
 *
 * Enabled, not merely usable: a switched-off instance fences nothing, and
 * leaving an `unreachable default` behind for it would be worse than tidy. On
 * the default router that table is 253, which is the kernel's own `default`
 * table and is consulted by ip rule 32767 - a blackhole left in it is a
 * blackhole for anything that falls that far.
 */
export function tableStillFenced(snap, instance, going) {
	for (let one in cfg.instances(snap)) {
		if (one.id == instance.id)
			continue;

		if (going && going[one.id])
			continue;

		if (one.enabled && one.catchAllTable == instance.catchAllTable)
			return true;
	}

	return false;
};

/** Every instance this process holds a state for, as `{instance, lanCidr}` -
 * what the daemon's own siblings are. */
function siblingsHeld() {
	let out = [];
	let held = seats.all();

	for (let id in held)
		push(out, { instance: held[id].instance, lanCidr: held[id].lanCidr });

	return out;
}

/** The same question with no daemon: every usable section, with nothing
 * remembered, so each one's subnet comes from netifd or not at all. */
function siblingsFiled(snap) {
	let out = [];

	for (let one in cfg.instances(snap))
		push(out, { instance: one, lanCidr: null });

	return out;
}

/**
 * The rule priorities another instance can be shown to own.
 *
 * `rule_pref_base` is 20000 for every instance this package creates and
 * `config.uc` has never refused a shared one, so "in my band" and "mine" are
 * different claims on any router with two instances. This answers the second
 * one for everybody ELSE, so what is left over can be treated as possibly this
 * instance's.
 *
 * A sibling's own subnet is what makes its rules attributable, and it comes
 * from the same ladder the flush itself uses: what that instance remembers
 * first, what netifd says now second. An instance whose subnet nothing can name
 * claims nothing here - which is what keeps the blind two-instance flush
 * refused, because there its rules genuinely cannot be told from this one's.
 *
 * Its fence is claimed unconditionally: `config.uc` refuses a shared
 * `catch_all_pref`, so that priority is its own by construction.
 *
 * `siblings` is `[{instance, lanCidr}]` and defaults to the states this process
 * holds; the no-state flush hands the file's sections instead (T63).
 */
export function claimedPrefs(instance, list, present, siblings) {
	let claimed = {};
	let others = (type(siblings) == 'array') ? siblings : siblingsHeld();

	for (let other in others) {
		if (other.instance.id == instance.id)
			continue;

		claimed[sprintf('%d', other.instance.catchAllPref)] = true;

		let cidr = (type(other.lanCidr) == 'string' && length(other.lanCidr))
			? other.lanCidr
			: ((list !== null) ? wans.lanCidr(list, other.instance.lan) : null);

		if (!cidr)
			continue;

		for (let one in ruleset.ownedClientRules(present, other.instance, cidr))
			claimed[sprintf('%d', one.pref)] = true;
	}

	return claimed;
};

/**
 * What to scope a flush by, or the sentence saying why it must not happen.
 *
 * `ruleset.flush` hands this to `ownedClientRules`, which without a subnet keeps
 * nothing but the priority range - so a flush with no subnet is every
 * instance's flush, and `bmwan flush --instance` has always refused to perform
 * one. The daemon did it anyway, which made the ubus path - the one LuCI and
 * the app have - the path that takes a sibling's clients off the router.
 *
 * Three answers, in order:
 *
 *   1. What the daemon already holds. That is the subnet those rules were
 *      written against, which is a better answer than netifd's now.
 *   2. What netifd says now, for an instance the daemon has no state for or has
 *      not passed over yet.
 *   3. Neither - and then it depends on whether there is anything to lose. An
 *      instance that wrote nothing can be flushed blind, because a wide flush of
 *      nothing is nothing; that is what keeps Stop and Delete working on an
 *      instance whose LAN is down. Otherwise: refused, in the CLI's own words.
 */
export function scope(instance, st, list, present, siblings) {
	if (st && type(st.lanCidr) == 'string' && length(st.lanCidr))
		return { lanCidr: st.lanCidr, reason: null, takeClients: true };

	let named = (list !== null) ? wans.lanCidr(list, instance.lan) : null;

	if (named)
		return { lanCidr: named, reason: null, takeClients: true };

	// What a blind flush would take that is not this instance's to take.
	//
	// Only the client band is in question. This instance's fence is at
	// `catchAllPref`, a priority `config.uc` refuses to let two instances share,
	// and `ruleset.flush` removes it whether or not there is a subnet to scope
	// by - so it is the rule the caller ASKED to remove and the one rule scoping
	// has no bearing on. Counting it here meant the hatch could only ever open
	// on an instance with no fence at all, which is an instance the flush would
	// take nothing from: Stop, switch-off and Delete were refused for every
	// instance that had actually fenced its LAN and seated nobody.
	//
	// The table those fences point into is a separate question with a separate
	// answer - see `tableStillFenced`.
	let wide = ruleset.ownedClientRules(present, instance, null);

	// What is in the band, and whose?
	//
	// One gate, not two. An earlier draft returned here when the band was empty
	// and again below when nothing in it was this instance's, which is the same
	// decision written twice - and the empty band is just the case where the
	// loop below counts nothing, so the second answer already covered it.
	//
	// Asking only "is the band empty" refused Stop, Delete and every edit for an
	// instance whose LAN is down whenever ANY sibling had seated a client, which
	// is the ordinary two-instance router - and sent the operator to `bmwan
	// flush` with no `--instance`, which takes the sibling's rules and fence off
	// and causes the outage this refusal exists to prevent.
	//
	// A rule that is demonstrably the sibling's is a reason to leave it alone,
	// not a reason to refuse. What is left unattributed may be this instance's,
	// and removing that blind is the thing worth refusing over.
	let claimed = claimedPrefs(instance, list, present, siblings);
	let mine = 0;

	for (let one in wide) {
		if (!claimed[sprintf('%d', one.pref)])
			mine++;
	}

	if (!mine)
		return { lanCidr: null, reason: null, takeClients: false };

	return {
		lanCidr: null,
		reason: sprintf('the subnet %s hands addresses out on could not be read - netifd names no IPv4 address on %s, or is not answering - so its rules cannot be told from those of another instance on the same LAN. Nothing was removed. Bring %s up and try again, or use `bmwan flush` with no --instance, which takes every rule this package wrote off',
			instance.id, instance.lan, instance.lan)
	};
};

// ---------------------------------------------------------------------------
// The stranded book.
//
// Instances whose rules are still on the router and whose state has been thrown
// away - a drop-flush that was refused, on a section that has since left the
// file. Without this they stop being nameable by anything: `flush` walks the
// held states and the sections in the file, and after a reload such an instance
// is in neither, so its fail-closed catch-all outlives every pass.
//
// Keyed by id, holding the instance record and the subnet its rules were
// written against - which is exactly what a later flush needs to scope by.
// Deliberately NOT the registry: the pass walks that, and a section the
// operator deleted must not be maintained. `service.uc` kept this book until
// T63; `ctl/reload.uc` writes it and the flush below reads it.

let book = { stranded: {} };

/** Remember an instance whose rules could not come off before it was dropped. */
export function strand(id, instance, lanCidr) {
	book.stranded[id] = { instance: instance, lanCidr: lanCidr };
};

/** And forget it once they have. */
export function unstrand(id) {
	delete book.stranded[id];
};

/** The ids owed a flush, sorted. */
export function stranded() {
	return sort(keys(book.stranded));
};

// ---------------------------------------------------------------------------
// The verb.

function text(value) {
	return type(value) == 'string' ? value : '';
}

function count(value) {
	return (type(value) == 'int') ? value : 0;
}

function numberOr(value, fallback) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(trim(value));

	return fallback;
}

/** How far above `catch_all_pref_base` an instance may be seated. */
const CATCH_ALL_SPAN = bands.CATCH_ALL_SPAN;

/** Object keys are labels or strings in ucode, never integers. */
function key(value) {
	return sprintf('%d', value);
}

/** netifd's interfaces as the flush has always asked for them: null with no bus. */
function liveList() {
	return wansCtl.bus() ? wansCtl.dumpNow() : null;
}

/** The owners a full flush takes off. `catch-all` is taken too, and LAST - see
 * `flushAll` - so it is not in this set. */
const TAKEN = { client: true, local: true, hold: true, manual: true };

/**
 * How many rules this sweep asks for at a time.
 *
 * NOT a page ceiling, and the difference cost a release. `model/monitor_report`
 * used to hold ONE number for both questions - how many rows a bus reply may
 * carry, and how far an internal walk may read - and this file was written
 * when those were the same 5000. R14 brought the bus page down to 500 and left
 * the walk at 5000 under `scan`, so a request from here that did not say
 * `scan` was silently clamped to 500 while the loop below still stepped by
 * 5000: on a router with more than five hundred rules the sweep collected the
 * first five hundred, jumped clean over the rest, saw an empty page, and
 * reported that it had removed everything. `flushAll` is what runs on stop, on
 * uninstall, and before every `config_restore`.
 *
 * Two things stop it happening again: `scan: true` below says out loud that
 * this is a whole-table walk rather than a page, and the loop steps by the
 * rows it was ACTUALLY given rather than by the number it asked for - so the
 * ceiling can move again without taking this with it.
 */
const PAGE = 5000;

/**
 * One named instance off the router, and nothing else.
 *
 * `service.uc`'s named flush, unchanged in what it takes and in every sentence
 * it refuses with. The escapes are the router's, not any instance's, so only a
 * flush of everything takes them.
 */
function flushInstance(id, stateless) {
	let snap = cfg.snapshot();
	let present = rtnl.rules();

	if (present === null)
		return { ok: false, reason: 'the router\'s ip rules could not be read, so nothing was removed' };

	let removed = 0;
	let seen = {};
	let found = false;

	// A named flush has to be told from its siblings, so netifd is asked - once.
	let list = liveList();

	// What the siblings claim. The daemon weighs the states it holds; a process
	// with none weighs the file's sections and netifd's subnets for them.
	let siblings = stateless ? siblingsFiled(snap) : null;

	if (!stateless) {
		for (let st in seats.each()) {
			if (st.instance.id != id)
				continue;

			let owed = scope(st.instance, st, list, present);

			if (owed.reason)
				return { ok: false, reason: owed.reason, removed: removed, bindings: 0, forwardings: 0 };

			removed += ruleset.flush(st.instance, present, owed.lanCidr, {
				keepTable: tableStillFenced(snap, st.instance, {}),
				takeClients: owed.takeClients !== false
			});
			st.ready = false;

			// And the seating with it. `st.ready` alone stopped the pass and the
			// fast path; it did not stop `assignments`, `summary` or `verify`,
			// which went on answering out of a pool and a device table describing
			// rules that are no longer on the router.
			engine.forgetAll(st);
			st.notReady = 'its rules were taken off the router; the next pass puts them back';

			seen[st.instance.id] = true;
			found = true;
		}
	}

	// An instance this daemon holds no state for still has rules on the router:
	// switched off after they were written, or edited out of being one of ours.
	// Only instances the configuration still makes sense for - a refused one has
	// a priority range that does not add up, and deleting by a range that does
	// not add up is how you take somebody else's rules off.
	for (let one in cfg.instances(snap)) {
		if (seen[one.id] || one.id != id)
			continue;

		let owed = scope(one, null, list, present, siblings);

		if (owed.reason)
			return { ok: false, reason: owed.reason, removed: removed, bindings: 0, forwardings: 0 };

		removed += ruleset.flush(one, present, owed.lanCidr, {
			keepTable: tableStillFenced(snap, one, {}),
			takeClients: owed.takeClients !== false
		});

		found = true;
	}

	// And what an earlier reload could not take off and no longer has a state or
	// a section to be found by. A refusal leaves the entry for the next attempt.
	if (!stateless && exists(book.stranded, id)) {
		let owed = book.stranded[id];
		let how = scope(owed.instance, owed, list, present);

		if (how.reason)
			return { ok: false, reason: how.reason, removed: removed, bindings: 0, forwardings: 0 };

		removed += ruleset.flush(owed.instance, present, how.lanCidr, {
			keepTable: tableStillFenced(snap, owed.instance, {}),
			takeClients: how.takeClients !== false
		});

		found = true;
		delete book.stranded[id];
	}

	// A name that matched nothing anywhere. Falling out of every loop used to
	// return ok with `removed: 0` - a success for work that was never done, on the
	// one recovery the reload drop loop names.
	if (!found) {
		return {
			ok: false,
			reason: sprintf('there is no instance called %s - the daemon holds no state for it, /etc/config/bm_wanbind has no section for it, and nothing is owed for it. Nothing was removed. `bmwan flush` with no --instance takes off every rule this package wrote', id),
			removed: 0,
			bindings: 0,
			forwardings: 0
		};
	}

	return { ok: true, reason: null, removed: removed, bindings: 0, forwardings: 0 };
}

/**
 * The instances whose rules a full flush is about: every usable section, every
 * state the daemon holds and every stranded entry - and every catch-all on the
 * router that nothing names any more.
 *
 * A GHOST is the last of those, and it is what the no-state mode exists for. Its
 * section is gone and no process remembers it, so the only evidence left is on
 * the router: a rule selecting a SUBNET, at a priority inside the catch-all band
 * (`catch_all_pref_base` and the thousand above it, which is where this package
 * seats every instance it creates), looking up a table whose default route is
 * `unreachable`. That shape is this package's fence and nothing else's; the
 * kernel's own `default` table rule is bare, and a hand-written blackhole at a
 * number outside the band is left exactly where it is.
 */
function instancesFor(snap, stateless, rules, facts) {
	let out = [];
	let known = {};
	let fences = {};

	let add = function(one) {
		if (type(one) != 'object' || known[one.id] === true)
			return;

		known[one.id] = true;
		fences[key(one.catchAllPref)] = true;
		push(out, one);
	};

	if (!stateless) {
		for (let st in seats.each())
			add(st.instance);

		for (let id in keys(book.stranded))
			add(book.stranded[id].instance);
	}

	for (let one in cfg.instances(snap))
		add(one);

	let raw = cfg.main(snap).raw;
	let base = numberOr(raw.catch_all_pref_base, bands.CATCH_ALL_PREF_BASE);
	let clients = numberOr(raw.rule_pref_base, bands.RULE_PREF_BASE);

	for (let one in rules) {
		if (!length(one.cidr) || one.pref < base || one.pref >= base + CATCH_ALL_SPAN)
			continue;

		if (fences[key(one.pref)] === true)
			continue;

		let held = facts[key(one.table)];

		if (held == null || held.unreachable !== true)
			continue;

		fences[key(one.pref)] = true;

		push(out, {
			id: '',
			lan: '',
			usable: true,
			enabled: true,
			rangeFrom: '',
			rangeTo: '',
			rulePrefBase: clients,
			catchAllPref: one.pref,
			catchAllTable: one.table
		});
	}

	return out;
}

/** One rule off the router, by whichever selector it has. */
function dropRule(row) {
	if (length(text(row.cidr)))
		return rtnl.remove(row.pref, row.cidr, row.table);

	if (length(text(row.dst)))
		return rtnl.removeDest(row.pref, row.dst, row.table);

	return false;
}

/**
 * Every rule and every fence this package wrote, off the router - the uninstall,
 * what `prerm` and the init script's `service_stopped` reach, and the classifier's
 * answer in both modes.
 *
 * THE ORDER IS `ruleset.flush`'s, for its reason: client rules, escapes, holds and
 * the direct bindings first, the catch-all rules after them and the tables last,
 * so at no point is a LAN pointed at an unreachable table with nothing above it.
 *
 * netifd is NOT asked. The uninstall runs on a router whose network may be going
 * down too, and a flush that depended on it would leave everything behind on
 * exactly that router. netifd's own rules need no interface list to be left
 * alone: without one nothing claims them, and a rule nothing claims is `foreign`.
 */
function flushAll(stateless) {
	let snap = cfg.snapshot();
	let local = cfg.localBand(snap);
	let held = rtnl.destRules();

	// The escapes are the router's, not any instance's, and their band is this
	// package's by construction - so the whole band goes, whatever table a rule
	// in it names.
	if (held !== null)
		ruleset.flushLocal(local.base, local.top, held);

	let all = rtnl.allRules();

	if (all === null)
		return { ok: false, reason: 'the router\'s ip rules could not be read, so nothing was removed' };

	let routes = rtnl.routes() ?? [];
	let facts = classifier.routeFacts(routes);
	let instances = instancesFor(snap, stateless, all, facts);

	// The pass's own rows where there has been a pass, because a held binding's
	// row names its hold table and a section does not; the sections otherwise.
	let rows = stateless ? [] : direct.bindings();
	let bindingRows = length(rows) ? rows : cfg.directConfigured(snap);

	let asked = {
		rules: all,
		routes: routes,
		reasons: false,
		collapse: false,
		band: cfg.directBand(snap),
		local: local,
		instances: instances,
		bindings: bindingRows,
		assignments: stateless ? [] : seats.allAssignments(''),
		interfaces: [],
		// See `PAGE`: this is a walk over the whole table, not a page somebody
		// asked for, and `scan` is what tells `model/monitor_report` apart.
		scan: true,
		limit: PAGE,
		offset: 0
	};

	let placed = [];

	while (true) {
		let page = monitorModel.report(asked);

		if (page.read !== true)
			return { ok: false, reason: 'the router\'s ip rules could not be read, so nothing was removed' };

		let took = 0;

		for (let row in page.rules) {
			push(placed, row);
			took++;
		}

		if (page.capped !== true)
			break;

		// BY WHAT CAME BACK, never by what was asked for. A page smaller than
		// `PAGE` is the normal answer the moment any ceiling below it applies,
		// and stepping by the request would skip everything in between.
		if (took < 1)
			break;

		asked.offset = asked.offset + took;
	}

	let removed = 0;
	let taken = 0;
	let fences = [];
	let empty = {};

	for (let row in placed) {
		if (row.owner == 'catch-all') {
			push(fences, row);
			continue;
		}

		if (TAKEN[row.owner] !== true)
			continue;

		// A binding's rule into a table whose default goes nowhere is a HOLD, and
		// the table is emptied with the fences below.
		let at = facts[key(row.table)];

		if (row.owner == 'manual' && at != null && at.unreachable === true)
			empty[key(row.table)] = row.table;

		if (!dropRule(row))
			continue;

		if (row.owner == 'manual')
			taken++;
		else
			removed++;
	}

	for (let row in fences) {
		if (dropRule(row))
			removed++;
	}

	for (let one in instances) {
		if (type(one.catchAllTable) == 'int' && one.catchAllTable > 0)
			empty[key(one.catchAllTable)] = one.catchAllTable;
	}

	for (let at in keys(empty))
		ruleset.removeUnreachableDefault({ id: '', catchAllTable: empty[at] });

	// The daemon's books, which describe rules that are no longer on the router.
	if (!stateless) {
		for (let st in seats.each()) {
			st.ready = false;
			engine.forgetAll(st);
			st.notReady = 'its rules were taken off the router; the next pass puts them back';
		}

		book.stranded = {};
	}

	// And the one-to-one bindings' firewall paths, which belong to no instance.
	// `direct.flush` also sweeps the direct band itself; the sweep above has taken
	// every rule in it already, so what it counts there is what arrived since.
	let bindings = direct.flush();

	notice(sprintf('full flush%s: %d rule(s), %d binding rule(s), %d table(s) emptied',
		stateless ? ' with no daemon state' : '', removed, taken + count(bindings.removed), length(keys(empty))));

	return {
		// Not a success when half of it did not happen. A `prerm` that reported
		// ok while leaving every binding's rule on the router is how a package
		// removal turns into an address with a route to a table nothing
		// maintains and no service left to explain it.
		ok: bindings.ok === true,
		reason: (bindings.ok === true) ? null : text(bindings.reason),
		removed: removed + taken + count(bindings.removed),
		bindings: taken + count(bindings.removed),
		forwardings: count(bindings.swept)
	};
}

/**
 * Take this package's rules off the router: one instance's, or every one.
 *
 * `opts.state === null` is the no-state mode - `bmwan flush` with the service
 * stopped - and see the header for the one thing it does not know. Either way a
 * flush that names an instance leaves the bindings, the escapes and every
 * sibling alone, and a flush that names none leaves nothing this package wrote.
 */
export function flush(args, opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let stateless = exists(options, 'state') && options.state === null;
	let id = (type(args) == 'object') ? text(args.instance) : '';

	return length(id) ? flushInstance(id, stateless) : flushAll(stateless);
};
