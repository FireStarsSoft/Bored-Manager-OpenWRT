// A lease event from /etc/hotplug.d/dhcp/: the fast path, and what it does
// while the router has not been read whole.
//
// T63, out of `service.uc`. The fast path itself is unchanged - every instance
// and every binding that follows a device is told, in constant time, without
// reading the router - and what is NEW is the one state it used to get wrong.
//
// A LEASE THAT ARRIVES WHILE THE FACTS ARE INCOMPLETE IS HELD, NOT DROPPED [P15].
// On a router past the dump ceiling the WAN facts are the one-second audit's,
// and the first sweep after a restart takes about a hundred seconds at fifty
// names a second. Every DHCP conversation in that window used to reach
// `reconcile.lease` against an instance whose last pass had refused - `st.ready`
// false, "noted and nothing else" - and against a binding half that had never
// completed a pass. The event was spent: the client was seated only when the
// next pass happened to read the lease file, and a renewal onto a new address
// had its rule moved not at all. So while `complete` is false the event is kept
// in a bounded ring and applied the moment the store turns complete, and then a
// pass is asked for.
//
// BOUNDED, AND NEWEST WINS PER MAC. 1024 is more DHCP clients than one LAN of
// any router this runs on hands out, and one MAC renewing ten times during the
// fill is one fact - where it is now - not ten. A MAC already held keeps its
// place in the ring and takes the newer event's content; the ring full, the
// OLDEST MAC goes, because the pass that follows reads the lease file whole and
// will seat it anyway.
//
// TOLD BY THE STORE. `ctl/wans.onComplete` fires on the false -> true edge of
// `complete`, whichever reading made it - a fill or a finished sweep - and
// `attach()` below is how this file asks to be told.

import { notice } from 'bm.lib.log';

import * as leases from 'bm.wanbind.model.leases';

import * as seats from 'bm.wanbind.ctl.seats';
import * as reconcile from 'bm.wanbind.ctl.reconcile';
import * as direct from 'bm.wanbind.ctl.direct';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';

/** How many MACs the ring holds while the facts are incomplete. */
export const QUEUE_LIMIT = 1024;

let state = {
	// mac -> the newest event for it, and the MACs in the order they first
	// arrived.
	queue: {},
	order: [],

	held: 0,
	replaced: 0,
	dropped: 0,
	drained: 0,
	drains: 0
};

/** The event, applied: every instance, then every binding that follows a
 * device. `service.uc`'s `lease()` body since 2.3.0. */
function apply(event) {
	let now = time();
	let handled = [];

	// The same gate `pass()` puts on the instance half, for the same switch.
	//
	// `settingsSet` turning it off flushes every instance, and `flush()` clears
	// `st.ready`, which is what makes `reconcile.lease` refuse. `reloadConfig` is
	// the OTHER door onto that switch - it is what `reload_service` calls over
	// ubus, and therefore what `/sbin/reload_config`, a hand `uci commit
	// bm_wanbind` and LuCI's Save & Apply all reach - and it keeps every instance
	// state verbatim, `st.ready` included. So with the pools switched off through
	// that door the pass did nothing and this went on seating every client that
	// asked, which is the switch meaning two different things depending on how it
	// was reached.
	if (seats.main().enabled) {
		for (let st in seats.each()) {
			let result = reconcile.lease(st, event, { now: now });
			if (result.refresh === true)
				passCtl.soon('lease');
			if (result.ok)
				push(handled, { instance: st.instance.id, action: result.action, wan: result.wan });
		}
	}

	// And every binding that follows a device rather than an address, for the
	// same reason the instances are told: a laptop that renews onto a different
	// address has a rule written for where it used to be, and thirty seconds of
	// that is thirty seconds out of the port somebody chose it out of.
	let bound = direct.lease(event, { now: now });

	if (bound.ok && type(bound.handled) == 'array') {
		for (let one in bound.handled)
			push(handled, { binding: one.id, action: one.action });
	}

	if (!length(handled))
		return { ok: true, action: 'ignored' };

	return { ok: true, handled: handled };
}

/** Kept for the moment the store is read whole. */
function hold(event) {
	let mac = event.mac;

	if (exists(state.queue, mac)) {
		state.queue[mac] = event;
		state.replaced++;
	}
	else {
		if (length(state.order) >= QUEUE_LIMIT) {
			let oldest = shift(state.order);

			delete state.queue[oldest];
			state.dropped++;
		}

		state.queue[mac] = event;
		push(state.order, mac);
		state.held++;
	}

	return {
		ok: true,
		action: 'queued',
		reason: sprintf('the WAN facts have not been read whole yet, so this lease is held and applied the moment they are (%d held)',
			length(state.order))
	};
}

/**
 * One lease event. Applied now when the facts are complete, held when they are
 * not.
 */
export function lease(args) {
	let event = leases.fromEvent(args);
	if (!event)
		return { ok: false, reason: 'that is not a lease event this can act on' };

	if (!wansCtl.complete())
		return hold(event);

	return apply(event);
};

/**
 * Every held event, applied in the order the MACs first arrived - and then a
 * pass, because a held `add` is a client the instance may not have a device
 * record for yet, and the pass is what reads the lease file whole.
 *
 * Emptied BEFORE it is walked: `apply` can write a rule, a rule write can fail
 * and log, and nothing here should see a half-drained ring if anything it calls
 * ends up back in `lease()`.
 */
export function drain() {
	if (!length(state.order))
		return 0;

	let order = state.order;
	let queue = state.queue;

	state.order = [];
	state.queue = {};

	let applied = 0;

	for (let mac in order) {
		if (type(queue[mac]) != 'object')
			continue;

		apply(queue[mac]);
		applied++;
	}

	state.drained = state.drained + applied;
	state.drains++;

	notice(sprintf('the WAN facts are read whole; %d lease event(s) held while they were not have been applied', applied));

	passCtl.soon('lease');

	return applied;
};

/** Ask the store to say when it is read whole. The daemon calls this once. */
export function attach() {
	return wansCtl.onComplete(drain);
};

/** What the ring holds and has done - for `stats` and for a probe. */
export function pending() {
	return {
		held: length(state.order),
		queued: state.held,
		replaced: state.replaced,
		dropped: state.dropped,
		drained: state.drained,
		drains: state.drains
	};
};

/** Back to nothing, between blocks of a probe. The hook is left attached. */
export function reset() {
	state = { queue: {}, order: [], held: 0, replaced: 0, dropped: 0, drained: 0, drains: 0 };
};
