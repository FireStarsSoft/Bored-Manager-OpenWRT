// The write path: one address, one port, written down and read back.
//
// T61, out of `service.uc`. What is here is everything `bind` and `unbind` do,
// plus the four readings and the rollback that `bind_many`, `bind_check` and
// the instance verbs share. The order is the whole of the contract and is not
// a preference:
//
//   plan          `bm.wanbind.model.bind_plan.plan` over ONE reading of the
//                 router (`bindContext` below). The check path and the write
//                 path read the same answer, which is why they can no longer
//                 disagree - before T56 each read the router for itself, in a
//                 different order, and every release since 3.3.0 found another
//                 field where the two had drifted apart.
//   write         the section into a cursor, in place.
//   commit        once, for the call.
//   read back     `bm.wanbind.config` is the only thing that decides whether a
//                 binding is one this router can act on, so what was written is
//                 put through exactly the checks a section typed in by hand
//                 goes through.
//   collateral    and whether anything ELSE in the file stopped reading,
//                 because a write that takes a neighbour's priority reads back
//                 perfectly clean on its own section.
//   restore       the section exactly as UCI held it - raw options, not the
//                 record with the defaults filled in.
//
// THE GUARD, SINCE T63 (O109). `bind` and `unbind` are on §5.2's closed arming
// list, and T61 could not arm them: `withGuardAsync` answers through a deferred
// ubus request, and the request existed only inside `service.uc`'s method table,
// which did not hand it down. T63 changed that table to pass `req` and gave
// every arming verb the calling shape `bm.pppoe`'s have had since T49 -
// `(args, done, caller)` - so the door decides whether the request can be held
// open and this file decides what runs under the guard. Two rules from O102 go
// with it, and `guardFor` below is both of them: a call that is going to be
// REFUSED arms nothing, so the plan is asked before anything is armed whenever
// something would be; and the policy is read ONCE a call, because it is a uci
// read and the batch counters in `probes/wanbind-scale.uc` count every one.

import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import { refusedBeforeGuard, withGuardAsync, wouldArm } from 'bm.ctl.guarded';

import { normalize as pageOf, guard as pageGuard, window as pageWindow } from 'bm.model.paging';

import { WAN_TABLE_SPAN } from 'bm.model.tables';

import * as rtnl from 'bm.api.rtnl';

import * as cfg from 'bm.wanbind.ctl.config';
import * as planModel from 'bm.wanbind.model.bind_plan';
import * as pools from 'bm.wanbind.ctl.pools';
import * as engine from 'bm.wanbind.ctl.engine';

import * as prep from 'bm.wanbind.ctl.prepare';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as tableCtl from 'bm.wanbind.ctl.tables';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as direct from 'bm.wanbind.ctl.direct';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as seats from 'bm.wanbind.ctl.seats';

const PACKAGE = 'bm_wanbind';

/**
 * The one-to-one bindings are kept in force whether or not the instance half is
 * switched on.
 *
 * `option enabled` on the main section is the instance half's switch - it says
 * no client on any LAN is to be handed a WAN out of a pool - and it predates
 * bindings by a release. A binding belongs to no instance: it is a section in
 * this router's own configuration saying one address leaves by one port, and
 * nothing about pooling being switched off says anything about that. So the
 * pass runs the direct half either way.
 *
 * Answered as a field on `info` and `bindings` rather than left to be inferred,
 * because `enabled: false` is exactly what a surface would read as "this router
 * is doing nothing" - and it would then be wrong about every binding on it.
 */
export const BINDINGS_MAINTAINED = true;

/**
 * The four readers this file's bodies were written against, kept as they were.
 *
 * NOT `bm.lib.uci_values`, and that is a decision rather than an oversight.
 * `text()` there TRIMS and this one does not; `number()` there has a `double`
 * arm with a caller-supplied fallback and a different reading of a string with
 * spaces around it. Every refusal sentence and every stamped number below was
 * written against these, and swapping them is a change to what a binding is
 * called and which priority it gets - not a move of it. Before T66,
 * `wanbind/service.uc` kept the same four for the verbs that had not moved yet;
 * T66 deleted that file and made the two sets one, with the evidence in front of it.
 */
function text(value) {
	return type(value) == 'string' ? value : '';
}

function count(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(value);

	return 0;
}

function numberOr(value, fallback) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(trim(value));

	return fallback;
}

function objectOr(value) {
	return (type(value) == 'object') ? value : {};
}

/** A UCI cursor, or null - never an exception out of a ubus callback.
 * `bm.wanbind.ctl.prepare.openConfig` since T61, which is `bm.api.uci.open()`
 * with the same two answers. */
function openConfig() {
	return prep.openConfig();
}

/** Ask for a pass shortly, and fold this request into any already asked for.
 * `bm.wanbind.ctl.pass.soon`. */
function passSoon(reason) {
	return passCtl.soon(reason);
}

/**
 * What `withGuardAsync` is handed, once `wouldArm` has already been asked.
 *
 * `wouldArm` reads the guard policy when the caller sent nothing - one uci read
 * - and `withGuardAsync` would read it again. When the answer was "nothing
 * arms", an empty or `off` guard is handed over as `off`, which is the same road
 * with no second read; a snapshot id to join, or anything that is not a
 * string, is handed over exactly as it was sent, because joining is not arming
 * and `wouldArm` said nothing about it.
 */
export function guardFor(sent, arms) {
	let guard = (type(sent) == 'object') ? sent.guard : null;

	if (arms)
		return guard;

	if (guard == null || (type(guard) == 'string' && (trim(guard) == '' || lc(trim(guard)) == 'off')))
		return 'off';

	return guard;
};

/** The binding by that name as the file has it, refused ones included. */
export function configuredBinding(id, snap) {
	for (let one in cfg.directConfigured(snap)) {
		if (one.id == id)
			return one;
	}

	return null;
};

/**
 * The routing table netifd says that WAN puts its default route in.
 *
 * Asked once, when a binding is created and there is no rule yet to disagree
 * with. It is never asked again: `bm.wanbind.config` reads a binding's `table`
 * exactly as written for the same reason it reads its `pref` that way - the
 * number is what the rule already on the router was written against, and
 * recomputing it from today's netifd would leave the real rule behind, unowned
 * and still carrying traffic.
 *
 * 0 when netifd could not be asked or that interface has no `ip4table`, which
 * is refused rather than guessed at.
 */
function wanTable(name) {
	// One interface, asked about by name. The whole dump answers it too, and at
	// five hundred sessions that is a few hundred kilobytes of reply to read one
	// number out of - on the call somebody makes when they press Save.
	let one = wansCtl.status(name);

	if (one.ok && one.iface != null)
		return count(one.iface.table);

	// Either netifd did not answer or it does not know that name, and ubus does
	// not tell this binding which. The dump does, and this is the line that
	// decides what number goes into a section, so it asks.
	let list = wansCtl.dumpNow();

	if (list === null)
		return 0;

	for (let row in list) {
		if (row.name == name)
			return count(row.table);
	}

	return 0;
}

/**
 * One section exactly as UCI holds it, for putting back after a refused write.
 *
 * Raw options rather than the record `configured()` builds, and that is the
 * whole point of it. That record has every default filled in, so a section
 * restored from it would come back carrying an `option release_grace '120'`
 * this daemon invented on the way past - a section that reads the same today
 * and differently the day a default moves. What a person actually wrote is what
 * goes back, including the options they left out staying out.
 */
export function rawSection(id) {
	let uci = openConfig();

	if (!uci)
		return null;

	let all = uci.get_all(PACKAGE, id);
	return (type(all) == 'object') ? all : null;
};

/**
 * Put the section back the way it was, after a write the config reader refused.
 *
 * The alternative is leaving the file in the state that was just refused, which
 * on an edit means the binding that was working before the call is now one that
 * writes no rule - a change that was reported as a failure having taken effect
 * anyway.
 *
 * Copied key for key from what the section held before the write - `previous` is
 * `rawSection(id)`, or null when there was no such section - rather than named
 * field by field. Named field by field it wrote back only what this package
 * models, so a refused edit silently dropped an option somebody else's tooling
 * had put there and *added* `option enabled` and `option when_down` to a
 * hand-written section that had neither.
 *
 * And in place: the section is not deleted first. libuci appends a section it is
 * asked to create, and position is semantics in this file - `readDirect` awards
 * a contested priority or address to the section it reaches first. Deleting and
 * re-creating, a call that answers "was not written" moved the section it claims
 * to have put back to the end of the file, handed its priority to whichever
 * section had been refused for wanting it, and at the next pass took the rule off
 * one address and gave it to another. The failure was caused by an edit the
 * operator had been told had failed.
 *
 * No commit: the caller owns that, because a batch has to put several sections
 * back in one write and then read the file it actually left behind.
 */
export function putBack(uci, id, previous) {
	let kept = (type(previous) == 'object') ? previous : null;

	// The correct undo of a refused create is the delete.
	if (!kept) {
		uci.delete(PACKAGE, id);
		return true;
	}

	let sectionType = text(kept['.type']);

	if (!length(sectionType))
		return false;

	// Only when this write created it. An edit's section is already there and
	// asking for it again is what would move it.
	if (uci.get(PACKAGE, id) == null)
		uci.set(PACKAGE, id, sectionType);

	let now = uci.get_all(PACKAGE, id);

	for (let key in kept) {
		// UCI's own bookkeeping - .name, .type, .anonymous, .index - is not an
		// option, and setting one would write it into the file as one.
		if (substr(key, 0, 1) == '.')
			continue;

		uci.set(PACKAGE, id, key, kept[key]);
	}

	// And the options this write added that were not there before it.
	if (type(now) == 'object') {
		for (let key in now) {
			if (substr(key, 0, 1) == '.' || exists(kept, key))
				continue;

			uci.delete(PACKAGE, id, key);
		}
	}

	return true;
};

/**
 * `putBack`, committed, for one section - a binding's, an instance's or the
 * main section's.
 *
 * ONE RESTORE FOR ALL THREE SINCE T62, and the instance half is the reason the
 * in-place rule above is not only a binding's. `readInstances` is
 * order-sensitive too: "First in file order keeps what it claimed" - it refuses
 * the *later* of two enabled instances that overlap on a LAN, and the later of
 * two claiming one `catch_all_pref`. So the delete-and-re-create the instance
 * half used to do moved the section it claimed to have put back to the end of
 * the file, handed a LAN's whole scope and a catch-all priority to whichever
 * instance had been refused for wanting them, and stopped every client the
 * first one was seating - caused by an edit the operator had been told had
 * failed. `service.uc` carried a second copy of this function for that half,
 * with the same three sentences, and `settings_set` reached it for `main`.
 *
 * `kind` is for the sentences only - `binding`, `instance`, `settings` - and
 * the section's own type comes from what was there.
 */
export function restore(id, previous, kind) {
	let what = (type(kind) == 'string' && length(kind)) ? kind : 'binding';

	// Nothing to answer here - the caller is already returning the refusal that
	// brought us in - so the only thing this can do about a config it cannot
	// open is say so where somebody will find it afterwards.
	let uci = openConfig();

	if (!uci) {
		err(what + ' ' + id + ': /etc/config could not be opened, so the refused write was left exactly as it is; check /etc/config/bm_wanbind by hand');
		return;
	}

	if (!putBack(uci, id, previous)) {
		err(what + ' ' + id + ': the section that was there had no type, so it could not be put back; check /etc/config/bm_wanbind by hand');
		return;
	}

	if (uci.commit(PACKAGE) === null)
		err(what + ' ' + id + ': the refused write could not be undone; check /etc/config/bm_wanbind by hand');
};

/**
 * Every routing table number something on this router is already routing
 * through.
 *
 * Four sources, and leaving any of them out is the same failure wearing a
 * different hat: two interfaces sharing one table is one connection's traffic
 * leaving by another's port. netifd's dump is what is true now; the `ip4table`
 * options in /etc/config/network are what will be true after the next reload,
 * and a table written a moment ago is in the second and not the first; a
 * binding's stamped table carries that binding's WAN.
 *
 * 254 and 255 are the router's own. 253 is deliberately not claimed here -
 * OpenWrt leaves `default` empty, which is exactly what makes it the natural
 * home for an `unreachable default` - so the two callers below add it or not
 * according to what they are choosing a number for.
 *
 * Keyed by the number written out, because ucode object literals take labels
 * and strings and not integers. `rules.uc` keeps the same set the same way.
 */
export function routedTables(list, snap, given) {
	let taken = {};
	let uci = (type(given) == 'object' && given != null) ? given : openConfig();

	let claim = function(n) {
		if (type(n) == 'int' && n > 0)
			taken[sprintf('%d', n)] = true;
	};

	claim(254);
	claim(255);

	for (let one in (type(list) == 'array') ? list : [])
		claim(one.table);

	// Every `option ip4table` in the file, whether or not netifd has read it.
	//
	// It used to be asked only about interfaces already in netifd's dump, which
	// left one gap that mattered: a PPPoE pool writes its members' sections and
	// reloads, and between those two moments every one of those numbers was
	// invisible here. A WAN prepared in that window could be handed a table a
	// session was about to take, and then both of them wrote routes into it.
	if (uci) {
		try {
			uci.foreach('network', 'interface', (section) => {
				claim(numberOr(uci.get('network', section['.name'], 'ip4table'), 0));
			});
		}
		catch (e) {
			err('cannot read /etc/config/network for its tables: ' + e);
		}
	}

	for (let one in cfg.directConfigured(snap))
		claim(one.table);

	return taken;
};

/**
 * The same, for choosing a table to give a WAN that has none.
 *
 * Two more are off limits here than when a catch-all table is being chosen. A
 * WAN may not be handed 253 or any instance's `catch_all_table`, because those
 * hold nothing but `unreachable default`: every client seated on that WAN would
 * be dropped while every row on every surface read bound.
 *
 * Handed to `prepare` rather than left to it, so that one call preparing four
 * WANs cannot give two of them the same number - `prepare` adds each one it
 * allocates as it goes, and this is what it starts from.
 */
export function wanTablesTaken(list, snap, given) {
	let taken = routedTables(list, snap, given);

	taken['253'] = true;

	for (let one in cfg.configured(snap)) {
		if (one.catchAllTable > 0)
			taken[sprintf('%d', one.catchAllTable)] = true;
	}

	return taken;
};

/**
 * Why this router can hand out no WAN routing table at all, or null.
 *
 * The band and the pools' windows can be configured on top of each other - a
 * router upgraded from a release whose binder allocated at 10000 has exactly
 * that, because the setting was written into the file by every settings Save and
 * the default moved to 9000 under it. `settingsSet` refuses a *new* base that
 * overlaps; nothing re-tested a base already on disk, so the allocator quietly
 * skipped all thousand candidates and every surface blamed the interface.
 */
export function bandOnPool(snap, given) {
	let base = passCtl.tableBaseOf(snap);
	let windows = pools.windows((type(given) == 'array') ? given : pools.read());
	let named = [];
	let seen = {};

	for (let candidate = base; candidate < base + WAN_TABLE_SPAN; candidate++) {
		let on = pools.inWindow(windows, candidate);

		if (on == null)
			return null;

		// Every window the band runs through, not the first. Two pools may sit
		// next to each other and cover the band between them, and naming only
		// the one the band starts in sent the operator to move clear of a
		// window that was not the whole obstacle - where the settings gate then
		// refused their new number for a pool they had not been told about.
		if (seen[on.id] !== true) {
			seen[on.id] = true;
			push(named, sprintf('%s (%d-%d)', on.id, on.from, on.to));
		}
	}

	if (!length(named))
		return null;

	return sprintf('wan_table_base %d opens %d-%d, and every number in it is inside a PPPoE pool\'s table window - %s - so there is none left to give a WAN of its own. Move the band with `wan_table_base`, or move the pool\'s `table_base`',
		base, base, base + WAN_TABLE_SPAN - 1, join(', ', named));
};

/**
 * Give a WAN the routing table `bm.wanbind.model.bind_plan` chose for it.
 *
 * Two lines of ceremony over `bm.wanbind.ctl.tables.allocateWanTable`, which
 * is THE allocator since T59. What used to be here was a second writer of
 * `option ip4table`: a `uci.set`, a commit and a bare `network reload`, beside
 * `prepare.ensureWanTable` which read `pools.memberOf` first and this did not.
 * So `bind` said "f0102 takes table 10102 from pool f0" and wrote nothing,
 * while an instance preparing the same session wrote 8000-something into a
 * section the pool owns. Two writers, two numbers, one interface.
 *
 * Which number to give a WAN is arithmetic and was already elsewhere: the scan
 * is `bind_plan.chooseWanTable`, which is `bm.model.tables.freeTable`, which
 * `check-layering.mjs` keeps the only copy of (T56, D303).
 *
 * THE LAN GUARD WENT WITH THE WRITE, and that is the point of moving it rather
 * than a consequence: `bind` used to take a WAN name on trust, find no
 * `option ip4table` on it and write one - and the name it had been given was a
 * LAN. netifd reloaded, that LAN's connected route moved out of `main`, and
 * nothing else on the router could reach the subnet. A refusal a caller may
 * skip is not a guard, so it is made at the line where the damage would be
 * done, which is now one line for every caller instead of one caller's.
 *
 * The write is committed, netifd is asked to re-read the file, AND THE ANSWER
 * IS READ BACK - `network.interface.<wan> status`, because a `reload_ip`
 * emits no notify and everything downstream would otherwise read `table: null`
 * for minutes [N2]. The read-back is folded into `ready.live`, which is the
 * list this same call's `bind_check` findings were built from.
 */
function writeWanTable(wan, table, ready) {
	let uci = openConfig();

	if (!uci) {
		err(sprintf('%s was not given a routing table: /etc/config could not be opened', wan));
		return false;
	}

	let view = objectOr(ready.view);

	let done = tableCtl.allocateWanTable(wan, {
		uci: uci,
		stamped: table,
		taken: objectOr(ready.taken),
		whose: 'this binding',
		verdicts: view.byName,
		tableBase: ready.tableBase,
		bus: wansCtl.bus(),
		facts: ready.live
	});

	if (!done.ok) {
		err(sprintf('%s was not given a routing table: %s', wan, done.reason));
		return false;
	}

	return true;
}

/**
 * Everything one binding call has to read off the router, read once.
 *
 * The impure half of `bind`, `bind_many` and `bind_check`, and the reason the
 * three of them can no longer disagree: there is one place the router is read
 * for a binding call and one place the answer is decided
 * (`bm.wanbind.model.bind_plan`). Before T56 the write path read the router in
 * `bindPlan` and the check path read it again in `bindCheck`, in a different
 * order, asking slightly different questions - and every release since 3.3.0
 * found another field where the two had drifted apart.
 *
 * `ctx` is what a batch carries between entries: the view it classified once,
 * the section names, priorities, addresses and WAN tables it has handed out and
 * not written yet. A single `bind` passes `{ snap }` and `routerView` dumps
 * netifd here.
 */
export function context(args, ctx) {
	let snap = ctx.snap;
	let id = trim(text(args.id));
	let ip = trim(text(args.ip));
	let mac = trim(text(args.mac));
	let wan = trim(text(args.wan));

	let view = lanCtl.routerView(ctx);
	let live = (type(ctx.live) == 'array') ? ctx.live : null;
	let previous = length(id) ? configuredBinding(id, snap) : null;
	let lease = length(mac) ? lanCtl.leaseFor(mac, null) : null;

	// `lanChoice` checks a *named* LAN hard only when it is a change, because
	// every edit surface resends the section's own value on every save. Handing
	// it `null` for `previous` made the check treat every edit as a create.
	let choice = lanCtl.lanChoice({
		named: trim(text(args.lan)),
		previous: previous,
		label: length(ip) ? ip : mac,
		address: length(ip) ? ip : ((lease && lease.found) ? text(lease.found.ip) : ''),
		view: view
	});

	let out = {
		snap: snap,
		view: view,
		live: live,
		choice: choice,
		lease: lease,
		member: null,
		windows: [],
		written: 0,
		tableBase: passCtl.tableBaseOf(snap),
		taken: {},
		blocked: null,
		ids: ctx.ids,
		claimed: ctx.claimed,
		targets: ctx.targets,
		shared: ctx.taken
	};

	// And the two files nothing below reads unless this binding still has no
	// routing table after the three cheap answers - sent, the section's own,
	// netifd's. Read unconditionally, a check on a router with five hundred
	// bindings opened /etc/config/network and /etc/config/bm_pppoe on every
	// keystroke for a number it already had. `knownTable` is the plan's own
	// first three steps, asked here rather than copied.
	if (!length(wan) || planModel.knownTable(args, previous, live, wan).table)
		return out;

	// What the file already says, read whether or not netifd answered - because
	// an option written and not yet reloaded is in the file and not in the dump,
	// and a reader that asked only netifd would write a second number over
	// somebody else's.
	let uci = openConfig();
	let said = uci ? uci.get('network', wan, 'ip4table') : null;

	if (said != null)
		out.written = numberOr('' + said, 0);

	let poolList = pools.read();

	out.member = pools.memberOf(poolList, wan);
	out.windows = pools.windows(poolList);
	out.taken = wanTablesTaken(live, snap, uci);
	out.blocked = bandOnPool(snap, poolList);

	return out;
};

/**
 * Everything `bind` decides before it writes anything, decided once.
 *
 * The decision is `bm.wanbind.model.bind_plan.plan` and the findings it hands
 * back are the ones `bind_check` renders, so the check and the write are one
 * answer read twice rather than two answers kept in step by hand.
 *
 * The one write that happens here rather than below is `option ip4table` on a
 * WAN that has none. It moved AFTER the refusals at T56: the allocator used to
 * run in the middle of the plan, so a call refused a moment later for its LAN
 * had already committed a number to /etc/config/network and reloaded netifd for
 * a binding that was never written.
 */
export function bindPlan(args, ctx) {
	let ready = context(args, ctx);
	let planned = planModel.plan(args, ready);

	if (!planned.ok)
		return { ok: false, reason: planned.reason, findings: planned.findings };

	let spec = planned.section;

	if (planned.allocated.writeTable && !writeWanTable(spec.wan, spec.table, ready)) {
		return {
			ok: false,
			reason: sprintf('netifd reports no ip4table for %s, so there is no table for this binding to point at, and one could not be written. Give that interface `option ip4table` in /etc/config/network - a WAN with no table of its own has no route this binding could send anything down', spec.wan),
			findings: planned.findings
		};
	}

	// What UCI actually holds, for `putBack`. The read record has every default
	// filled in and knows only the options this package models, so restoring
	// from it invented `option enabled` on a hand-written section that had none
	// and dropped anything it does not model. Read here, before the batch's own
	// writes reach the file, because after them there is nothing left saying
	// what was there.
	spec.previous = configuredBinding(spec.id, ready.snap);
	spec.previousRaw = spec.previous ? rawSection(spec.id) : null;

	return { ok: true, spec: spec, findings: planned.findings };
};

/** One binding's fields into the cursor. No commit: the caller owns that. */
export function writeBindSection(uci, spec) {
	let id = spec.id;

	uci.set(PACKAGE, id, 'direct');
	uci.set(PACKAGE, id, 'enabled', spec.enabled ? '1' : '0');

	if (length(spec.name) && spec.name != id)
		uci.set(PACKAGE, id, 'name', spec.name);
	else
		uci.delete(PACKAGE, id, 'name');

	// The two are exclusive, so setting one always removes the other. An edit
	// that moved a binding from an address to a MAC would otherwise leave both
	// in the section, which `bm.wanbind.config` refuses - correctly, and for a
	// reason that would have nothing to do with what was asked for.
	if (length(spec.ip)) {
		uci.set(PACKAGE, id, 'ip', spec.ip);
		uci.delete(PACKAGE, id, 'mac');
	}
	else {
		uci.set(PACKAGE, id, 'mac', spec.mac);
		uci.delete(PACKAGE, id, 'ip');
	}

	uci.set(PACKAGE, id, 'wan', spec.wan);

	if (length(spec.lan))
		uci.set(PACKAGE, id, 'lan', spec.lan);
	else
		uci.delete(PACKAGE, id, 'lan');

	uci.set(PACKAGE, id, 'when_down', spec.whenDown);
	uci.set(PACKAGE, id, 'pref', sprintf('%d', spec.pref));
	uci.set(PACKAGE, id, 'table', sprintf('%d', spec.table));

	return true;
};

/**
 * Which sections the reader refuses, before a write, as id -> reason or ''.
 *
 * The pair below it is the read-back's missing half. `readDirect` settles a
 * collision between two sections by file order - the one it reaches first keeps
 * the address or the priority, and the reason goes on the one after it - so a
 * write that takes a priority a *later* section already had reads back perfectly
 * clean on its own section and leaves the other refused. `bind` verified only
 * `configuredBinding(id)`, printed its receipt and answered ok; the neighbour
 * lost its rule at the next pass, and the only trace of it anywhere was one
 * syslog line. `bind_check` refuses this case, so the check and the write
 * disagreed about the one thing they exist to agree about.
 */
export function refusalsOf(snap) {
	let out = {};

	for (let one in cfg.directConfigured(snap))
		out[one.id] = (one.reason == null) ? '' : one.reason;

	return out;
};

/**
 * The bystanders a write broke: refused now, clean before, and not its own.
 *
 * A section that did not exist before this write is not a bystander - it is
 * either the section being written or somebody else's edit racing this one, and
 * neither is something this call may undo.
 */
export function collateral(before, snap, mine) {
	let out = [];

	for (let one in cfg.directConfigured(snap)) {
		if (one.reason == null || exists(mine, one.id))
			continue;

		if (!exists(before, one.id) || length(before[one.id]))
			continue;

		// And who took it, which the reader records rather than this working it
		// out again. A section can stop reading for reasons that are nothing to do
		// with this write - another writer editing the same file between the two
		// snapshots, or an instance whose `rule_pref_base` moved down under a
		// binding's stamped priority - and `one.blame` is empty for all of them,
		// because only the collision pass fills it in.
		//
		// Worked out here instead, by scanning for a section sharing the priority
		// or the address, it could name the wrong one: `readDirect` refuses a
		// section for the *first* of the two collisions it finds, so a binding
		// that lost its priority to one section and its address to another was
		// blamed on whichever sat earlier in the file. `bind_many` then put back
		// an entry that had taken nothing and reported the entry that had taken
		// the priority as written.
		push(out, { id: one.id, reason: one.reason, blame: text(one.blame) });
	}

	return out;
};

/**
 * Add a binding, or change one that is there.
 *
 * One method for both because the router is the source of truth: the module
 * says what the section should contain and this makes the file say it, which
 * means a module that lost track of what it had already written converges
 * rather than creating a second binding for the same address.
 *
 * `pref` and `table` are stamped once and then left alone. A caller that sends
 * them - the module does, because its own records carry them - has them written
 * exactly as sent; a caller that does not gets one allocated here, and only
 * here, on the way in. An edit that omits them keeps the numbers the existing
 * section already has rather than allocating again, because the rule on the
 * router is at the old number and would otherwise be left behind.
 *
 * `name`, `lan` and `when_down` are read the same way, and everything a caller
 * does not send on an existing section is left as the section has it. The only
 * fields an edit must always carry are the ones that say what this binding is:
 * the target - `ip` or `mac` - and the `wan` it leaves by.
 */
function write(args) {
	let snap = cfg.snapshot();
	let planned = bindPlan(args, { snap: snap });

	if (!planned.ok)
		return { ok: false, reason: planned.reason };

	let spec = planned.spec;
	let id = spec.id;
	let uci = openConfig();

	if (!uci) {
		return { ok: false, reason: 'the binding was not written: /etc/config could not be opened, so nothing in /etc/config/bm_wanbind was changed. Check that the overlay is mounted and writable' };
	}

	// Read off the pre-write snapshot, because after the commit there is no way
	// left to tell a section this call broke from one that was already broken.
	let before = refusalsOf(snap);

	writeBindSection(uci, spec);

	if (uci.commit(PACKAGE) === null) {
		return { ok: false, reason: 'the binding would not commit to /etc/config/bm_wanbind; the file may be read-only or the overlay full' };
	}

	// The file has changed, so the read this call arrived with describes a
	// router that no longer exists. Everything below asks what was actually
	// written, which is not the question every line above was asking.
	snap = cfg.snapshot();

	// Read back rather than trusted. Everything above is a field going into a
	// file; whether those fields are a binding this router can act on is one
	// question with one answer, and it is `bm.wanbind.config`'s.
	let written = configuredBinding(id, snap);

	if (!written || written.reason) {
		restore(id, spec.previousRaw);
		return { ok: false, reason: written ? written.reason : 'the binding was written but cannot be read back out of /etc/config/bm_wanbind' };
	}

	// And whether anything else in the file stopped reading. Put back and
	// refused rather than reported, because that is what `bind_check` already
	// promises for this case and because the alternative is a receipt for a
	// write that silently took another binding off the router.
	let mine = {};
	mine[id] = true;

	for (let victim in collateral(before, snap, mine)) {
		// Nobody named. `collateral` hands back only sections that are refused
		// now and read clean before, and only the collision pass fills `blame` in
		// - so an empty one is a section that stopped reading for something that
		// is not a collision at all: another writer between the two snapshots, an
		// instance whose `rule_pref_base` moved down under a stamped priority.
		// Not this write's doing, so not this write's to undo. Said where
		// somebody will find it afterwards, which is more than the router used to
		// offer for either case.
		if (!length(victim.blame)) {
			err(sprintf('binding %s stopped reading while %s was being written, and not because of it: %s',
				victim.id, id, victim.reason));
			continue;
		}

		// And a blame that names anybody is this write's doing, whether or not it
		// names this section.
		//
		// It was tested as `victim.blame != id`, which let go of the case that
		// does not touch the victim OR the claimant: `readDirect` registers
		// neither claim for a section it refuses, so a section that was already
		// refused before this call was holding nothing. Free the number or the
		// address it had lost - which an ordinary edit of the section that beat
		// it does - and it comes alive, claims what it was refused for, and takes
		// that claim off whichever binding had been reading it. The blame names
		// the revived section, this write never touched it, and the router said
		// "and not because of it" about the one thing it had just done.
		restore(id, spec.previousRaw);

		return {
			ok: false,
			reason: (victim.blame == id)
				? sprintf('%s was not written: it would have taken binding %s off the router, and left it with no rule after the next pass. %s',
					id, victim.id, victim.reason)
				: sprintf('%s was not written: writing it would have brought %s back into force, which takes binding %s off the router and leaves it with no rule after the next pass. %s',
					id, victim.blame, victim.id, victim.reason)
		};
	}

	// Now, rather than in up to `interval` seconds. Somebody who pressed this
	// is watching the address they just bound, and a rule that appears half a
	// minute later looks exactly like one that was never written.
	//
	// Unless a pass is already due, in which case this write joins it: running
	// one here and another two seconds later is two sweeps of every binding on
	// the router for one edit, and the caller is told when its rule will appear
	// rather than being told it already has.
	let due = 0;

	if (passCtl.pending())
		due = passSoon('bind');
	else
		direct.run({ bus: wansCtl.bus(), now: time() });

	notice(sprintf('binding %s: %s leaves by %s, pref %d, table %d, %s when it is down',
		id, written.label, written.wan, written.pref, written.table, written.whenDown));

	// THE ROW IS NOT BUILT HERE, and that is the one shape T61 changed rather
	// than moved. `bindings(id)` is a READ verb - it folds this daemon's own
	// pass rows into what the file says, which is a surface's question and
	// T63's file - so a write controller that called it would be reaching up a
	// layer for a receipt. What this answers is what it DID: the id it wrote
	// and whether a pass is already due for it. `receipt()` in
	// `bm/wanbind/view/ubus_write.uc` reads the row off `bindings(id)` and
	// puts it in the reply, which is where a reply is composed anyway.
	if (due)
		return { ok: true, id: id, pending: true, due: due };

	return { ok: true, id: id };
}

/**
 * `bind`, under the guard.
 *
 * Asked the plan first when a guard would arm, and refused there without arming
 * when the plan refuses - the plan is the one decision the write makes too, so
 * a call it turns away is a call that was never going to write (O102). On the
 * `off` road nothing is asked twice: the write plans for itself.
 */
export function bind(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};
	let arms = wouldArm(sent.guard);

	if (arms) {
		let snap = cfg.snapshot();
		let planned = planModel.plan(sent, context(sent, { snap: snap }));

		if (!planned.ok)
			return refusedBeforeGuard(planned.reason, null, done);
	}

	return withGuardAsync(guardFor(sent, arms), 'bind', () => write(sent), caller, done);
};

function remove(args) {
	let snap = cfg.snapshot();

	let id = trim(text(args.id));

	if (!length(id))
		return { ok: false, reason: 'name the binding to remove' };

	let one = configuredBinding(id, snap);

	if (!one)
		return { ok: false, reason: sprintf('no binding called %s in /etc/config/bm_wanbind', id) };

	let band = cfg.directBand(snap);
	let stray = (one.pref >= 1 && (one.pref < band.base || one.pref > band.top));

	let uci = openConfig();

	if (!uci) {
		return { ok: false, reason: sprintf('%s was left alone: /etc/config could not be opened, so nothing was removed from /etc/config/bm_wanbind and its rule is still in force', id) };
	}

	uci.delete(PACKAGE, id);

	if (uci.commit(PACKAGE) === null)
		return { ok: false, reason: sprintf('%s would not be removed from /etc/config/bm_wanbind', id) };

	// The file has changed, so the read this call arrived with describes a
	// router that no longer exists. Everything below asks what was actually
	// written, which is not the question every line above was asking.
	snap = cfg.snapshot();

	// Out of the index the DHCP hook reads, before the pass rather than after
	// it: between the two, a lease event for the address this call just unbound
	// would otherwise still find a binding to move.
	direct.forget(id);

	let after = direct.run({ bus: wansCtl.bus(), now: time() });
	let removed = after.ok ? count(after.removed) : 0;

	notice(sprintf('binding %s removed, %d rule(s) with it', id, removed));

	return {
		ok: true,
		id: id,
		removed: removed,
		swept: after.ok ? count(after.swept) : 0,
		// Not null when there is something the caller has to do by hand, and
		// null when there is not. Both of these leave the section gone.
		reason: stray
			? sprintf('the section is gone, but %s was written at ip rule priority %d, outside the %d-%d band this daemon sweeps. Check `ip -4 rule show` and remove that rule by hand', id, one.pref, band.base, band.top)
			: (after.ok ? null : sprintf('the section is gone, but the rules could not be tidied up: %s. The next pass will do it', after.reason))
	};
}

/** `unbind`, under the guard. The two refusals that read nothing but the file
 * are answered before a guard would arm. */
export function unbind(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};
	let arms = wouldArm(sent.guard);

	if (arms) {
		let id = trim(text(sent.id));

		if (!length(id))
			return refusedBeforeGuard('name the binding to remove', null, done);

		if (!configuredBinding(id, cfg.snapshot()))
			return refusedBeforeGuard(sprintf('no binding called %s in /etc/config/bm_wanbind', id), null, done);
	}

	return withGuardAsync(guardFor(sent, arms), 'unbind', () => remove(sent), caller, done);
};

// ---------------------------------------------------------------------------
// The list: every binding in the file, and every seat an instance holds.
//
// T63, out of `service.uc`, and here because §5.4 maps `bindings` to this file.
// The receipt rule T61 wrote into `bind` above still holds: `bind` answers what
// it WROTE, and it is the door - `receipt()` in `bm/wanbind/view/ubus_write.uc`
// since T66 - that reads this list to draw the row. A write controller that called
// the read verb for its own reply would be answering a surface's question from
// inside a write.
//
// PAGED AT T64, UNBOUNDED BY DEFAULT UNTIL 3.0.0, WINDOWED FROM IT. `legacy:
// 'unbounded'` stood here because 2.5.0's `bindings` writes no window at all -
// `filtered` and `counts` describe the whole router whatever was narrowed - so
// a request naming none of the four paging keys got exactly that reply, byte
// for byte, however many bindings were on the router.
//
// The cut-over (T84) ended it, and the fact worth carrying is WHERE it had to
// be ended. Dropping `legacy` from `packages/contract/bm.wanbind.json` changed
// nothing at all: this file builds its own spec object rather than reading the
// contract at run time, and `bm.model.paging.normalize` reads `legacy` BEFORE
// it reads `default`/`max`. So the contract said 500 and the daemon answered
// five thousand, which is the exact shape of lie the contract exists to stop.
// Both had to move, and this one is the one a reader will not think to look
// at.

/**
 * The paging block of `packages/contract/bm.wanbind.json`'s `bindings`, carried
 * here because a controller cannot read the contract at run time; the two
 * copies are held to each other by `tests/unit/openwrt-paging-contract.test.ts`.
 *
 * Every name below is a key `bindings()` really writes onto a row - manual or
 * derived, refused or not - so a filter or a sort naming one of them never
 * silently matches nothing.
 */
export const PAGE = {
	rows: 'bindings',
	// The window the contract states for this verb
	// (`packages/contract/bm.wanbind.json`, `paging.default`/`paging.max`). It is
	// written out here because a controller builds its own spec object rather
	// than reading the contract file at run time - which is exactly how the
	// 3.0.0 cut-over nearly missed this verb: `legacy` left the contract and
	// stayed here, and `normalize` reads `legacy` before it reads these two.
	default: 500,
	max: 500,
	filterFields: [ 'id', 'name', 'label', 'ip', 'wan', 'lan', 'state', 'source' ],
	sortKeys: [ 'id', 'wan', 'state', 'pref' ]
};

/**
 * Whether the router's rule table agrees with each of these rows.
 *
 * One dump for the whole list, and nothing written. A row that reads bound,
 * held or fallback is claiming a rule at a priority, and `verified` is true
 * when that exact rule is there. A row claiming none - disabled, refused,
 * waiting for a lease to name an address - has nothing to check and is true,
 * because the question is whether the router matches what the row says, and for
 * those rows it does.
 *
 * False therefore means one of two things and both are worth the same colour: a
 * rule this daemon believes it wrote is not on the router, or the rule table
 * could not be read at all and nothing was confirmed. `verify` next door is
 * where the difference is spelled out, and it writes nothing either.
 */
function markVerified(rows) {
	let held = rtnl.rules();
	let seen = {};

	for (let one in (held === null) ? [] : held)
		seen[sprintf('%d|%s|%d', one.pref, one.cidr, one.table)] = true;

	for (let row in rows) {
		let claims = (row.state in [ 'bound', 'held', 'fallback' ]) &&
			row.pref >= 1 && row.table >= 1 && length(text(row.ip));

		row.verified = claims
			? (seen[sprintf('%d|%s/32|%d', row.pref, row.ip, row.table)] === true)
			: (held !== null);
	}

	return rows;
}

/**
 * The seats every instance is currently holding, as bindings.
 *
 * An instance is a generator of bindings rather than a different kind of thing:
 * it watches a LAN and hands out WANs, and what it produces on the wire is the
 * same address-to-table rule a hand-placed binding is. So the two belong in one
 * list, told apart by `source`, and a surface asking "what is bound on this
 * router" gets the answer rather than half of it and a second call to make.
 *
 * Their id is `<instance>:<mac>`, which is not a section name and is not meant
 * to be: nothing writes these, they exist for as long as the lease does, and
 * `unbind` refuses one by name rather than pretending it could remove it.
 *
 * `whenDown` is `hold` for all of them and is not a choice anybody made. An
 * instance's client that loses its WAN keeps its rule and is caught by the
 * instance's own fail-closed catch-all underneath, which is the same promise a
 * held binding makes by a different route.
 */
function derivedBindings() {
	let out = [];

	for (let st in seats.each()) {
		for (let wan in st.wanOwners) {
			for (let mac in engine.wanHolders(st, wan)) {
				let device = st.devices[mac];

				if (!device)
					continue;

				push(out, {
					id: sprintf('%s:%s', st.instance.id, mac),
					name: length(text(device.host)) ? text(device.host) : mac,
					enabled: true,
					usable: true,
					source: st.instance.id,
					instance: st.instance.id,
					targetKind: 'mac',
					label: mac,
					mac: mac,
					host: text(device.host),
					wan: wan,
					lan: st.instance.lan,
					lanCidr: text(st.lanCidr),
					lanZone: '',
					wanZone: '',
					whenDown: 'hold',
					pref: device.pref,
					table: device.table,
					stampedTable: device.table,
					wanTable: device.table,
					state: 'bound',
					parkedBy: 'catch-all',
					ip: text(device.ip),
					since: (type(st.assignedAt[mac]) == 'int') ? st.assignedAt[mac] : 0,
					reason: sprintf('seated by instance %s', st.instance.id),
					shadowedBy: '',
					forwarding: '',
					needsForwarding: false,
					needsTable: false,
					evidence: ''
				});
			}
		}
	}

	return out;
}

/**
 * Every binding in the file, with what the router is doing about it.
 *
 * The row is `bm.wanbind.direct`'s own, unchanged, wherever the last pass
 * produced one - one shape with one author, so that a field never means one
 * thing on this method and another on the LuCI page reading the same daemon.
 *
 * The rest is why this reads the file rather than only the pass. A binding the
 * pass has not reached - because it was written a second ago, because the first
 * pass has not run, because netifd was not answering when it did - is still a
 * binding somebody put in the file, and it is disproportionately the one they
 * are looking at a list to find. It appears with everything the file can say
 * about it and `state` empty, which is exactly what is true of it.
 *
 * `band` rides along because a caller about to add one needs to know which
 * priorities it may take, and whether it may take any at all.
 *
 * `opts` is the fourth, optional argument T64 adds - `offset`/`limit`/
 * `filter`/`sort` - and a caller that sends none of them (`bm.model.paging.
 * asked(opts) === false`, which is what every caller written before T64 does)
 * gets back exactly the object above, unchanged. Only a request naming at
 * least one of the four sees the windowed reply below it.
 */
export function bindings(id, source, opts) {
	let snap = cfg.snapshot();

	let live = {};

	for (let row in direct.bindings()) {
		if (type(row) == 'object' && length(text(row.id)))
			live[row.id] = row;
	}

	let out = [];

	for (let one in cfg.directConfigured(snap)) {
		if (length(id) && one.id != id)
			continue;

		// Copied rather than pushed by reference: the two fields added below
		// this loop would otherwise be written into the pass's own rows, and a
		// read method quietly editing the state it is reporting on is a thing
		// nobody looks for when the numbers stop adding up.
		if (type(live[one.id]) == 'object') {
			push(out, { ...live[one.id], source: 'manual' });
			continue;
		}

		push(out, {
			id: one.id,
			// Every row here is one somebody placed by hand: a `config direct`
			// section is the only kind of binding this daemon holds, and an
			// instance's client assignments are answered by `assignments`
			// rather than here. The field exists so that a reader never has to
			// work that out - it is the same word the monitor labels a rule
			// with, and what a surface showing hand-placed and pool-assigned
			// addresses in one table sorts on.
			source: 'manual',
			name: one.name,
			enabled: one.enabled,
			usable: one.usable,
			targetKind: one.targetKind,
			label: one.label,
			wan: one.wan,
			lan: one.lan,
			// Nothing has looked at the router for this row, so the LAN is
			// whatever the section says and nothing was worked out.
			lanInferred: false,
			lanCidr: '',
			lanZone: '',
			wanZone: '',
			whenDown: one.whenDown,
			// Nothing has looked at the router for this one, so there is no
			// rule to report and nothing that could be said about where its
			// traffic is going. 0 rather than the stamped number, which would
			// be this daemon claiming to have written a rule it has not.
			pref: one.pref,
			table: 0,
			stampedTable: one.table,
			wanTable: 0,
			state: '',
			// A MAC binding's address is whatever its lease says, and only a
			// pass reads leases. An address binding is its own answer.
			ip: (one.targetKind == 'ip') ? one.label : '',
			since: 0,
			reason: one.reason ? one.reason : 'no pass has reached this binding yet',
			shadowedBy: '',
			forwarding: '',
			needsForwarding: false,
			needsTable: false,
			evidence: ''
		});
	}

	for (let one in derivedBindings())
		push(out, one);

	let rows = markVerified(out);

	// Narrowed after the rows are built rather than before, so that `counts`
	// below is about the router rather than about the filter - a page showing
	// "3 by hand" beside a filtered list of one would be answering a question
	// nobody asked.
	let want = text(source);
	let wantId = text(id);
	let shown = [];
	let manual = 0;
	let derived = 0;
	let byState = {};

	for (let row in rows) {
		if (row.source == 'manual')
			manual++;
		else
			derived++;

		let key = length(row.state) ? row.state : 'pending';
		byState[key] = (type(byState[key]) == 'int' ? byState[key] : 0) + 1;

		if (length(want) && row.source != want)
			continue;

		if (length(wantId) && row.id != wantId)
			continue;

		push(shown, row);
	}

	// Every band a rule could legitimately sit in, so a reader does not have to
	// know this daemon's numbering to tell a binding from an instance's client.
	let bands = [];
	for (let one in cfg.configured(snap)) {
		push(bands, {
			id: one.id,
			base: one.rulePrefBase,
			top: one.catchAllPref - 1,
			catchAllPref: one.catchAllPref,
			catchAllTable: one.catchAllTable,
			scope: ruleset.catchAllCidrs(one, '')
		});
	}

	let reply = {
		// One rule dump for the whole list, after it is built, so that the
		// question "is the router actually doing this" costs the same on a
		// router with one binding and one with two hundred.
		bindings: shown,

		// Whether anything was asked for, and therefore whether an empty list
		// means "this router holds none" or "none matched what you asked".
		// Those are different sentences and a surface cannot tell them apart
		// from the list alone - which is how a filtered view comes to state a
		// fact about the whole router. UNCHANGED by paging: a page of a
		// narrowed list is still a narrowed list, and the bool this has always
		// answered is not the count T64 adds beside it.
		filtered: (length(want) > 0 || length(wantId) > 0),
		counts: { manual: manual, derived: derived, byState: byState },
		instances: bands,
		band: cfg.directBand(snap),

		// Whether anything is keeping these rows true. A list of bindings read
		// off a daemon that is not reconciling them is a list of intentions, and
		// the difference is not visible in any row - so it is said here rather
		// than left to be worked out from `info`'s `enabled`, which is about
		// instances and would be read as being about these.
		maintained: BINDINGS_MAINTAINED
	};

	// THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2). Until then a request that named
	// no paging key got every row in file order, which is what every caller
	// written before T64 had always received; from 3.0.0 an absent `limit` is
	// the default page like any other window, and the contract carries no
	// `legacy` value for this verb to read. Both callers that walk this list
	// - the module and the router's own page - have paged since T72.

	// The windowed road. `shown` is windowed rather than `out`, so `total`
	// counts the id/source-narrowed rows the table above already committed to
	// counting as "this router" - the same number `counts.manual + counts.
	// derived` would give, before the free-text `filter` narrows it further.
	let page = pageOf(opts, PAGE);
	let w = pageWindow(shown, page, PAGE.filterFields);

	let windowed = {
		bindings: w.rows,
		filtered: reply.filtered,
		counts: reply.counts,
		instances: reply.instances,
		band: reply.band,
		maintained: reply.maintained,
		total: w.total,
		filteredCount: w.filtered,
		offset: w.offset,
		limit: w.limit,
		capped: w.capped,
		sort: w.sort
	};

	let refused = pageGuard(windowed, { windowed: page.windowed, rows: PAGE.rows });

	return (refused !== null) ? refused : windowed;
};
