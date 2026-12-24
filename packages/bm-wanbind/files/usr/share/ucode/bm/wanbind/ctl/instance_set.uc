// Create an instance, change one, or take one off the router.
//
// T62, out of `service.uc`. Two verbs, and what they have in common is the
// thing that makes an instance different from a binding: an instance already
// has rules on the router, written at numbers its own section carries, so the
// order of the steps is not a matter of taste. A section whose numbers move
// while its rules are still in place is an instance whose next pass finds none
// of its own work and writes a second complete set. See "Taking rules off
// before the config stops describing them" in packages/README.md - this is
// that rule, carried out rather than described.
//
// THE EIGHT STEPS OF `instanceSet`, and every one of them is where it is on
// purpose - its own docblock numbers them:
//
//   flush-if-moved   by the PREVIOUS section's numbers, before the write,
//                    because after it the section no longer describes the
//                    rules that are on the router
//   write            the section into a cursor, in place
//   read-back        through `bm.wanbind.config`, and a refusal is put back
//                    exactly as UCI held it (`ctl/bind.restore`)
//   rebuild          the one engine state for this id, without a restart
//   prepare          the routing tables and the forwardings a rule is no use
//                    without
//   pass             now, rather than in up to `interval` seconds
//   verify           and what the kernel is actually holding, which is a
//                    different question from what the pass decided
//
// `instanceDelete` runs the same flush first and the section delete second -
// the opposite of `unbind`, whose rule is found by sweeping a band - and it is
// CALLABLE IN-PROCESS [B15]: nothing below needs a daemon. With no engine
// state for the id, the scope comes off netifd's answer, which is the second
// rung of `ctl/flush.scope` and exactly what `bmwan instance delete` does with
// the service stopped. T64 wires that CLI onto this function.
//
// GUARDED SINCE T63 (O109). §5.2 lists `instance_set` and `instance_delete` on
// the closed arming list; T62 met the wall `bind` met at T61 - the deferred ubus
// request lived in `service.uc`'s method table - and T63 took it down for all
// seven arming verbs at once. A spec the findings refuse, and a delete naming no
// section, are refused before a guard would arm (O102).
//
// THE DHCP CEILINGS GO THROUGH `bm.api.dnsmasq` SINCE T63 (O108). The flat
// `prepare.raiseDhcpLimits` was the last body in that file, a second reader and
// writer of /etc/config/dhcp beside the api that owns it; `raiseDhcpCeilings`
// below keeps the reply shape this verb has always had and the one behaviour the
// old body had and the api deliberately does not: it restarts dnsmasq even when
// nothing needed writing, because a first press that wrote the numbers and
// could not restart left the file right and the running process wrong.
//
// Nothing here restarts the daemon. procd does restart it when this file
// changes, which is how a hand edit takes effect and is deliberately not how
// these do: a restart drops every other instance's queue and takes every
// binding's rule off for the second or two it takes, and somebody editing one
// instance has not asked for that.

import { err, notice } from 'bm.lib.log';

// The one thing here that is not in the config and not on the wire: the
// sticky map and the holds. `bm.api.state` since T67 (O110), whose name filter
// takes every name UCI can hold; before that this read through the unfiltered
// `bm/state.uc` shim so an instance named `bmi_...` did not leave its file behind.
import { isRefusal } from 'bm.lib.errors';
import { matchText as match } from 'bm.lib.pattern';
import { read as readState, remove as removeState } from 'bm.api.state';

import * as rtnl from 'bm.api.rtnl';

import { finding, hasError } from 'bm.model.findings';

import * as cfg from 'bm.wanbind.ctl.config';
import * as engine from 'bm.wanbind.ctl.engine';
import * as pools from 'bm.wanbind.ctl.pools';
import * as wans from 'bm.wanbind.model.wans_net';
import * as wansModel from 'bm.wanbind.model.wans';

import { refusedBeforeGuard, withGuardAsync, wouldArm } from 'bm.ctl.guarded';

import * as dnsmasq from 'bm.api.dnsmasq';

import * as prep from 'bm.wanbind.ctl.prepare';
import * as prepInst from 'bm.wanbind.ctl.prepare_instance';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as seats from 'bm.wanbind.ctl.seats';
import * as events from 'bm.wanbind.ctl.events';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import * as verifyCtl from 'bm.wanbind.ctl.verify';
import * as findingsCtl from 'bm.wanbind.ctl.instance_findings';

const PACKAGE = 'bm_wanbind';

function text(value) {
	return type(value) == 'string' ? value : '';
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

/** A UCI cursor, or null - `bm.wanbind.ctl.prepare.openConfig`. */
function openConfig() {
	return prep.openConfig();
}

/**
 * Raise dnsmasq's two lease ceilings to what this pool can seat, and restart it.
 *
 * `bm.api.dnsmasq.raiseLimits` writes, commits and reads back - raise only, never
 * lower, one ceiling decided apart from the other - and says `restartRequired`
 * rather than restarting, because deciding when an outage of every DHCP
 * conversation in flight is worth it is a controller's. This is that controller.
 *
 * `{ok, wrote, reason}` is the shape `instance_set`'s reply has carried since
 * 2.4.0 and `bmwan instance set` prints; the api's own `{changed,
 * restartRequired, readBack}` is translated here rather than leaked.
 *
 * A pool that could seat nobody is not a ceiling to raise: answered as nothing
 * to do, which the api would refuse as a non-positive count.
 *
 * Exported for `probes/wanbind-direct.uc`, whose block about raising a ceiling
 * upwards drove the flat `prepare.raiseDhcpLimits` and is the parity witness for
 * this one.
 */
export function raiseDhcpCeilings(lan, wanted) {
	if (type(wanted) != 'int' || wanted < 1)
		return { ok: true, wrote: false, reason: '' };

	let done = dnsmasq.raiseLimits(lan, wanted);

	if (type(done) != 'object' || done.ok !== true) {
		return {
			ok: false,
			wrote: (type(done) == 'object' && done.changed === true),
			reason: (type(done) == 'object' && type(done.reason) == 'string') ? done.reason : 'the lease ceilings could not be raised'
		};
	}

	let wrote = (done.changed === true);

	// Restarted even when nothing was written: a ceiling on disk is not one in force.
	if (!prep.restartDnsmasq()) {
		return {
			ok: false,
			wrote: wrote,
			reason: wrote
				? 'the lease ceilings were written and dnsmasq was not restarted, so they are not in force yet'
				: 'the lease ceilings are already written and dnsmasq would not restart, so the numbers in force are still the old ones'
		};
	}

	if (wrote)
		notice(sprintf('%s: dnsmasq lease ceilings raised to %d', lan, wanted));

	return { ok: true, wrote: wrote, reason: '' };
};

/**
 * Create an instance, or change one that is there.
 *
 * One method for both, exactly as `bind` is: the router is the source of truth,
 * the caller says what the section should contain, and this makes the file say
 * it. A module that lost track of what it had already written converges rather
 * than creating a second instance for the same LAN.
 *
 * The order below is the whole of the method and none of it is arbitrary.
 *
 *   1. the name, before anything is read - a name that cannot be a section, or
 *      is already a binding, is refused before this touches the file
 *   2. the merge, absent meaning unchanged and, on a create, allocated
 *   3. the findings; one error and nothing at all is written
 *   4. the flush, if anything the rules were written against is moving. This is
 *      before the write and not after it, because after it the section no
 *      longer describes the rules that are on the router
 *   5. the write, then the read-back through the daemon's own reader. A section
 *      it refuses is put back exactly as it was
 *   6. the running process, rebuilt for this one id without a restart
 *   7. the two things on the router a rule is no use without
 *   8. a pass now, and then what the kernel is actually holding
 */
function write(args) {
	let snap = cfg.snapshot();

	// --- 1 to 3. The name, the merge and the findings: one reading, the same
	// one `instance_check` answers off (`ctl/instance_findings.context`).
	let ready = findingsCtl.context(args, snap);

	if (!ready.ok) {
		return {
			ok: false,
			reason: ready.refusal,
			findings: [ finding('error', 'id', ready.refusal) ],
			instance: null,
			flushed: 0,
			prepared: null,
			pass: null,
			verified: 0,
			unverified: 0
		};
	}

	let id = ready.id;
	let list = ready.list;
	let view = ready.view;
	let previous = ready.previous;
	let raw = ready.raw;
	let spec = ready.spec;
	let findings = ready.findings;

	if (hasError(findings)) {
		return {
			ok: false,
			reason: 'the spec did not pass validation',
			findings: findings,
			instance: previous,
			flushed: 0,
			prepared: null,
			pass: null,
			verified: 0,
			unverified: 0
		};
	}

	// --- 4. Take the rules off before the file stops describing them.
	let moves = findingsCtl.instanceMoves(spec, previous);
	let flushed = 0;

	if (previous && length(moves) && previous.usable) {
		let held = rtnl.rules();

		// A dump that failed is no information about anything, and writing the
		// new numbers on top of rules that are still there would leave a second
		// complete set on the router with nothing left that knew whose the
		// first one was. Refusing the whole call is the only honest answer.
		if (held === null) {
			return {
				ok: false,
				reason: sprintf('%s was left exactly as it is: the router\'s ip rules could not be read, so the rules written against its old numbers could not be taken off first. Try again, or run `bmwan flush --instance %s` and then make the change',
					id, id),
				findings: findings,
				instance: previous,
				flushed: 0,
				prepared: null,
				pass: null,
				verified: 0,
				unverified: 0
			};
		}

		// By the numbers the *previous* section carries, which are what the
		// rules on the router were written against. That is the entire reason
		// this happens here and not after the write.
		//
		// And scoped the same way every other flush is: with netifd silent this
		// passed null and took the whole priority range, which on a two-instance
		// router is the sibling's clients. Refused instead - the edit has not
		// been written yet, so refusing leaves a router that still works.
		let setScope = flushCtl.scope(previous, seats.get(id), list, held);

		if (setScope.reason) {
			return {
				ok: false,
				reason: setScope.reason,
				findings: findings,
				instance: previous,
				flushed: 0,
				prepared: null,
				pass: null,
				verified: 0,
				unverified: 0
			};
		}

		flushed = ruleset.flush(previous, held, setScope.lanCidr, {
			keepTable: flushCtl.tableStillFenced(snap, previous, null),
			takeClients: setScope.takeClients !== false
		});

		let was = seats.get(id);
		if (was) {
			was.ready = false;
			was.notReady = 'its rules were taken off the router for this edit; the next pass puts them back';
		}
	}
	else if (previous && length(moves)) {
		// A section the reader already refuses is one this daemon never ran, so
		// there is nothing of its to flush - and flushing by a priority range
		// that does not add up is how somebody else's rules come off. Said out
		// loud rather than done quietly, because it may have had rules from
		// before it was broken.
		notice(sprintf('instance %s: its numbers were already refused (%s), so nothing was taken off the router before this edit. If it had rules from before it broke, `ip -4 rule show` will still show them',
			id, previous.reason));
	}

	// --- 5. The section.
	let uci = openConfig();

	if (!uci) {
		return {
			ok: false,
			reason: 'nothing was written: /etc/config could not be opened, so /etc/config/bm_wanbind is exactly as it was. Check that the overlay is mounted and writable',
			findings: findings,
			instance: previous,
			flushed: flushed,
			prepared: null,
			pass: null,
			verified: 0,
			unverified: 0
		};
	}

	uci.set(PACKAGE, id, 'instance');
	uci.set(PACKAGE, id, 'enabled', spec.enabled ? '1' : '0');

	// The label every surface shows. `bm.wanbind.config` has no use for it - an
	// instance is known by its section name everywhere this daemon speaks - so
	// it is the one field here that is written and never read back, and the one
	// with no refusal attached to it.
	if (length(spec.name) && spec.name != id)
		uci.set(PACKAGE, id, 'name', spec.name);
	else
		uci.delete(PACKAGE, id, 'name');

	uci.set(PACKAGE, id, 'lan', spec.lan);
	uci.set(PACKAGE, id, 'carrier', spec.carrier);
	uci.set(PACKAGE, id, 'sticky', spec.sticky ? '1' : '0');
	uci.set(PACKAGE, id, 'remap', spec.remap ? '1' : '0');
	uci.set(PACKAGE, id, 'clients_per_wan', sprintf('%d', spec.clientsPerWan));

	// Both or neither, always. One end without the other reads as a whole-LAN
	// instance and binds every address the operator meant to leave alone; it is
	// refused above, but an edit that cleared only one of them would write
	// exactly that section, so the two are set and removed as a pair.
	if (length(spec.rangeFrom) && length(spec.rangeTo)) {
		uci.set(PACKAGE, id, 'range_from', spec.rangeFrom);
		uci.set(PACKAGE, id, 'range_to', spec.rangeTo);
	}
	else {
		uci.delete(PACKAGE, id, 'range_from');
		uci.delete(PACKAGE, id, 'range_to');
	}

	// Stamped, every one of them, including the three that are only ever the
	// main section's defaults today. That is what makes those defaults safe to
	// change on a running router: an instance carries its own copy and reads
	// that copy for ever, so moving a default decides what the next instance
	// gets and says nothing about this one.
	uci.set(PACKAGE, id, 'rule_pref_base', sprintf('%d', spec.rulePrefBase));
	uci.set(PACKAGE, id, 'catch_all_pref', sprintf('%d', spec.catchAllPref));
	uci.set(PACKAGE, id, 'catch_all_table', sprintf('%d', spec.catchAllTable));
	uci.set(PACKAGE, id, 'wan_warn_uptime', sprintf('%d', spec.wanWarnUptime));
	uci.set(PACKAGE, id, 'wan_error_grace', sprintf('%d', spec.wanErrorGrace));
	uci.set(PACKAGE, id, 'release_grace', sprintf('%d', spec.releaseGrace));

	if (uci.commit(PACKAGE) === null) {
		bindCtl.restore(id, raw, 'instance');
		return {
			ok: false,
			reason: 'the instance would not commit to /etc/config/bm_wanbind; the file may be read-only or the overlay full',
			findings: findings,
			instance: previous,
			flushed: flushed,
			prepared: null,
			pass: null,
			verified: 0,
			unverified: 0
		};
	}

	// The file has changed, so the read this call arrived with describes a
	// router that no longer exists. Everything below asks what was actually
	// written, which is not the question every line above was asking.
	snap = cfg.snapshot();

	// Read back rather than trusted. Everything above is a field going into a
	// file; whether those fields are an instance this router can act on is one
	// question with one answer, and it is `bm.wanbind.config`'s.
	let written = findingsCtl.configuredInstance(id, snap);

	if (!written || written.reason) {
		bindCtl.restore(id, raw, 'instance');
		return {
			ok: false,
			reason: written ? written.reason : 'the instance was written but cannot be read back out of /etc/config/bm_wanbind',
			findings: findings,
			instance: previous,
			flushed: flushed,
			prepared: null,
			pass: null,
			verified: 0,
			unverified: 0
		};
	}

	// --- 6. The running process, without restarting it.
	//
	// The state for this one id is thrown away and rebuilt, and the order is
	// re-read from the file so that a new instance takes its place in it. What
	// survives is what `engine.create` reads back out of /etc/bm/state - the
	// sticky choices and the holds - because those are the two decisions no
	// rule on the router records.
	seats.drop(id);

	if (written.usable && written.enabled)
		seats.put(id, engine.create(written));

	seats.reorder(snap);

	// --- 7. The two things on the router a rule is no use without.
	let prepared = { tables: [], forwardings: 0, catchAll: [], dhcp: null };
	let pool = (list !== null) ? wansModel.pool(list, written, passCtl.reservedWans()) : [];

	if (written.enabled) {
		// `taken` seeded rather than left empty. `prepare` numbers a WAN with no
		// table of its own from wan_table_base upwards and adds each number it
		// hands out, but it has no way of knowing what the rest of the router is
		// already routing through - and the first free-looking number on an
		// unseeded run is the base itself, which is very often already another
		// WAN's.
		let done = prepInst.prepareInstance(written, pool, view, {
			bus: wansCtl.bus(),
			defer: false,
			taken: bindCtl.wanTablesTaken(list, snap),
			tableBase: passCtl.tableBaseOf(snap),
			tablePools: pools.read(),
			tableWindows: pools.windows(pools.read()),
			// The list the read-back of each `ip4table` write is folded into.
			// `network reload` emits no notify, so without this the pool WAN
			// just stamped reads `table: null` for the rest of this call - and
			// the instance's own catch-all is decided on that read [N2, T59].
			facts: list
		});

		// Logged rather than returned as a failure. The section is written and
		// correct; what could not be done is a firewall forwarding or a routing
		// table, and the next pass tries again - where a refusal here would
		// leave the caller believing nothing had been written at all.
		if (!done.ok)
			err(sprintf('instance %s: %s', id, done.reason));

		if (spec.raiseDhcpLimits) {
			let lanCidr = (list !== null) ? wans.lanCidr(list, written.lan) : null;
			let wanted = findingsCtl.seatsFor(written, pool, ruleset.catchAllCidrs(written, lanCidr ? lanCidr : ''));

			prepared.dhcp = raiseDhcpCeilings(written.lan, wanted);

			if (!prepared.dhcp.ok)
				err(sprintf('instance %s: %s', id, prepared.dhcp.reason));
		}
	}

	// A fresh cursor: `prepare` committed /etc/config/network through one of its
	// own, and the one opened above has its idea of that package from before.
	let after = openConfig();

	for (let one in pool) {
		push(prepared.tables, {
			wan: one.name,
			table: after ? numberOr(after.get('network', one.name, 'ip4table'), 0) : 0
		});
	}

	// What fw4 will render, not what is present. `prepareInstance` returns
	// above its rewrite loop on several ordinary routers - a WAN netifd and the
	// file disagree about, which this very call reports as a warning and lets
	// through - so a count of sections said the LAN was let out over the pool
	// while fw4 was dropping it.
	let forwardRows = prepInst.instanceForwardings()[id] ?? [];
	let rendering = 0;

	for (let one in forwardRows) {
		if (one.render === true)
			rendering++;
	}

	prepared.forwardings = rendering;

	// --- 8. A pass now, rather than in up to `interval` seconds. Somebody who
	// pressed this is watching the clients they just scoped, and a rule that
	// appears half a minute later looks exactly like one that was never written.
	let passes = passCtl.pass();
	let report = null;

	if (seats.main().enabled) {
		// `pass()` reports in the registry's order, and a pass that failed
		// carries no instance name to match on - so the position in the list is
		// what identifies this one's row.
		let order = seats.ids();

		for (let i = 0; i < length(order); i++) {
			if (order[i] == id && i < length(passes))
				report = passes[i];
		}
	}

	let running = seats.get(id);
	prepared.catchAll = (running && length(running.scope))
		? running.scope
		: ruleset.catchAllCidrs(written, (list !== null) ? (wans.lanCidr(list, written.lan) ?? '') : '');

	// And what the kernel is actually holding, which is a different question
	// from what the pass decided. A write the socket accepted and something else
	// removed a moment later looks, from inside a pass, exactly like one that
	// landed.
	let checked = verifyCtl.rules(id);

	notice(sprintf('instance %s: %s on %s over %s, %d client(s) per WAN, %s',
		id, written.enabled ? 'running' : 'stopped', written.lan, written.carrier,
		written.clientsPerWan,
		(length(written.rangeFrom) && length(written.rangeTo))
			? sprintf('%s-%s', written.rangeFrom, written.rangeTo) : 'the whole LAN'));

	return {
		ok: true,
		reason: null,
		findings: findings,
		instance: written,
		flushed: flushed,
		prepared: prepared,
		pass: report,
		read: checked.read,
		verified: checked.read ? checked.present : 0,
		unverified: checked.read ? length(checked.missing) : 0
	};
}

/**
 * Take an instance off the router: its rules, its firewall path, its section
 * and what it remembered.
 *
 * The order is the opposite of `unbind` next door, and the difference is worth
 * being explicit about because getting it wrong strands rules. A binding's rule
 * is found by sweeping a band the daemon owns outright, so deleting the section
 * first is how the rule is described as unwanted. An instance's rules are found
 * by the priority range written in its own section - delete that first and the
 * only description of what to remove has gone with it.
 *
 * What could not be finished is reported rather than papered over, in the same
 * shape `unbind` uses: `ok` stays true because the instance really is gone, and
 * `reason` is the sentence saying what is still on the router.
 */
function remove(args) {
	let snap = cfg.snapshot();

	let id = trim(text(args.id));

	if (!length(id))
		return { ok: false, id: '', removed: 0, forwardings: 0, reason: 'name the instance to remove' };

	let one = findingsCtl.configuredInstance(id, snap);

	if (!one) {
		return {
			ok: false,
			id: id,
			removed: 0,
			forwardings: 0,
			reason: sprintf('no instance called %s in /etc/config/bm_wanbind', id)
		};
	}

	let notes = [];
	let removed = 0;

	if (one.usable) {
		let held = rtnl.rules();

		if (held === null) {
			return {
				ok: false,
				id: id,
				removed: 0,
				forwardings: 0,
				reason: sprintf('%s was left alone: the router\'s ip rules could not be read, so nothing could be taken off - and deleting the section first would lose the only description of which rules were its. Try again, or run `bmwan flush --instance %s` first',
					id, id)
			};
		}

		let list = findingsCtl.liveList();
		let delScope = flushCtl.scope(one, seats.get(id), list, held);

		// Refused rather than widened. The section is still in the file, so this
		// is recoverable; a sibling whose client rules were taken off by a delete
		// that could not tell them apart is not, until its next pass.
		if (delScope.reason)
			return { ok: false, reason: delScope.reason, removed: 0, instance: one };

		removed = ruleset.flush(one, held, delScope.lanCidr, {
			keepTable: flushCtl.tableStillFenced(snap, one, null),
			takeClients: delScope.takeClients !== false
		});
	}
	else {
		push(notes, sprintf('its numbers were refused (%s), so no rule was removed by them - deleting by a priority range that does not add up is how somebody else\'s rules come off. Check `ip -4 rule show` for anything it left from before it broke',
			one.reason));
	}

	let forwardings = prepInst.withdrawInstance(id, {});

	let uci = openConfig();

	if (!uci) {
		return {
			ok: false,
			id: id,
			removed: removed,
			forwardings: forwardings,
			reason: sprintf('%s had its rules taken off, but /etc/config could not be opened so the section is still in /etc/config/bm_wanbind - and the next pass will write every one of those rules again. Delete it by hand, or try again', id)
		};
	}

	uci.delete(PACKAGE, id);

	if (uci.commit(PACKAGE) === null) {
		return {
			ok: false,
			id: id,
			removed: removed,
			forwardings: forwardings,
			reason: sprintf('%s had its rules taken off and its section would not be removed from /etc/config/bm_wanbind, so the next pass will write them again', id)
		};
	}

	// The file has changed, so the read this call arrived with describes a
	// router that no longer exists. Everything below asks what was actually
	// written, which is not the question every line above was asking.
	snap = cfg.snapshot();

	seats.drop(id);
	seats.reorder(snap);
	events.forget(id);

	// The one thing here that is not in the config and not on the wire: the
	// sticky map and the holds, which is the only state on this router that no
	// rule records. Left behind, it is a file naming an instance that no longer
	// exists - and, if the name is ever reused, one that would hand the new
	// instance's clients the WAN choices of the old one's.
	let saved = engine.stateName(one);
	let remembered = readState(saved);

	// A refusal is `bm.api.state` declining the name, not a file it found: there
	// is nothing it could remove either, so there is nothing to say about one.
	if (remembered !== null && !isRefusal(remembered) && removeState(saved) !== true) {
		push(notes, sprintf('what it remembered is still in /etc/bm/state/%s.json; an instance created with this name again would start from those sticky choices and those holds', saved));
	}

	notice(sprintf('instance %s removed, %d rule(s) and %d firewall forwarding(s) with it', id, removed, forwardings));

	return {
		ok: true,
		id: id,
		removed: removed,
		forwardings: forwardings,
		reason: length(notes) ? join('; ', notes) : null
	};
}

/**
 * `instance_set`, under the guard.
 *
 * The findings are asked before a guard would arm, and a spec they refuse is
 * refused there in the reply shape the write refuses with - so a typo in a
 * priority costs `bm.agent` no snapshot and no countdown (O102). On the `off`
 * road the write asks for itself, once.
 */
export function instanceSet(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};
	let arms = wouldArm(sent.guard);

	if (arms) {
		let ready = findingsCtl.context(sent, cfg.snapshot());

		if (!ready.ok) {
			return refusedBeforeGuard(ready.refusal, {
				findings: [ finding('error', 'id', ready.refusal) ], instance: null, flushed: 0,
				prepared: null, pass: null, verified: 0, unverified: 0
			}, done);
		}

		if (hasError(ready.findings)) {
			return refusedBeforeGuard('the spec did not pass validation', {
				findings: ready.findings, instance: ready.previous, flushed: 0,
				prepared: null, pass: null, verified: 0, unverified: 0
			}, done);
		}
	}

	return withGuardAsync(bindCtl.guardFor(sent, arms), 'instance_set', () => write(sent), caller, done);
};

/** `instance_delete`, under the guard. A name with no section is refused before
 * a guard would arm. */
export function instanceDelete(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};
	let arms = wouldArm(sent.guard);

	if (arms) {
		let id = trim(text(sent.id));

		if (!length(id))
			return refusedBeforeGuard('name the instance to remove', { id: '', removed: 0, forwardings: 0 }, done);

		if (!findingsCtl.configuredInstance(id, cfg.snapshot())) {
			return refusedBeforeGuard(sprintf('no instance called %s in /etc/config/bm_wanbind', id),
				{ id: id, removed: 0, forwardings: 0 }, done);
		}
	}

	return withGuardAsync(bindCtl.guardFor(sent, arms), 'instance_delete', () => remove(sent), caller, done);
};
