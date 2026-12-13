// The full pass, per instance: from what the router says, to what it should
// say.
//
// Runs at start, every `interval` seconds, and whenever something asks for it.
// Lease events do not come through `run()` - they are handled in constant time
// by `lease()` below and by `bm.wanbind.engine` - so this is the self-healing
// layer rather than the working one: the pass that notices a rule somebody
// removed by hand, a WAN that came back, a lease that expired while the daemon
// was stopped, or a router that rebooted with its rules and its memory
// disagreeing.
//
// T60, and what moved is the READING rather than the reasoning. Three facts
// this file used to fetch for itself now arrive on `ctx`, read once for the
// whole pass by `bm.wanbind.ctl.pass`:
//
//   `ctx.facts`    the WAN facts store [F16] - one netifd reading for every
//                  instance and the binding half, and the flag that says
//                  whether it is evidence.
//   `ctx.present`  the ip rules, one dump. Four instances used to mean four
//                  dumps of the same kernel a few milliseconds apart, which
//                  is four different routers as far as anything comparing
//                  them is concerned.
//   `ctx.leases`   the lease file, read once. Same argument, and it is also
//                  the read that has to agree with itself: `adopt` uses it as
//                  a tie-break between two records claiming one address, and
//                  two readings a millisecond apart could break the tie two
//                  ways inside one pass.
//   `ctx.network` the same network configuration snapshot the LAN classifier
//                  already read; adoption uses it only to identify an existing
//                  rule while a down WAN omits its effective table.
//
// AND NOTHING RUNS ON A STORE THAT HAS NOT BEEN READ WHOLE. `run()` refuses
// before it touches anything when `ctx.facts.complete` is false, and says how
// far the audit has got. That is [F16]'s requirement and the reason the flag
// exists at all: an incomplete store cannot tell an interface that is MISSING
// from one that has not been LOOKED AT yet, and a pass that seated clients off
// a half-read store would move every client on the router onto whichever two
// lines happened to be read first. On a router under the dump ceiling the
// store is complete by the time the first pass runs, so this refusal is
// invisible; above it, it is about a hundred seconds of the audit at fifty
// names a second, and no seat moves until then.
//
// Nothing else here is allowed to act on a missing answer either. A rule dump
// that failed, a lease file that would not read, a netlink socket that would
// not talk - all of them mean "change nothing this pass". Treating no answer
// as an empty answer would unbind every client on the router because one read
// failed.

import { debug, notice } from 'bm.lib.log';

import * as rtnl from 'bm.api.rtnl';

import * as engine from 'bm.wanbind.ctl.engine';
import * as rules from 'bm.wanbind.ctl.rules';
import * as adoptCtl from 'bm.wanbind.ctl.reconcile_adopt';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as model from 'bm.wanbind.model.wans';

// The three address readers that answer differently from `bm.lib.ipv4`'s on a
// four-digit octet and on leading whitespace (`probes/lib-ipv4.uc:113-125`),
// plus `lanCidr`/`lanDevice`, which are one call to this file's `network()`
// each. All five live at `bm.wanbind.model.wans_net` since job R1 (T65);
// whether any is swapped for `bm.lib.ipv4`'s corrected twin is still T66's
// decision.
import * as wans from 'bm.wanbind.model.wans_net';

function objectOr(value) {
	return type(value) == 'object' ? value : {};
}

/**
 * Milliseconds off the monotonic clock, for measuring one pass.
 *
 * Monotonic on purpose: a router that gets its first NTP reply half way
 * through a reconcile would otherwise report a pass that took two hours or
 * minus one, and the number exists to be compared against a budget.
 */
function millis() {
	let now = clock(true);
	return type(now) == 'array' ? (now[0] * 1000 + now[1] / 1000000) : 0;
}

/**
 * Bring the device table up to date with the lease file.
 *
 * A lease that has gone is not acted on here - `reconcile_adopt.expire` is
 * where the release grace is applied.
 */
function refreshDevices(st, current, now) {
	if (current === null)
		return;

	for (let mac in current) {
		let lease = current[mac];
		engine.seen(st, mac, lease.ip, lease.host, now);
	}
}

/** Everyone with a lease and no WAN goes in the queue, in lease-file order. */
function fillQueue(st, current, now) {
	if (current === null)
		return;

	for (let mac in current) {
		let device = st.devices[mac];
		if (!device || device.wan || st.held[mac])
			continue;

		// Reserved is not "waiting for a WAN": nothing coming free would change
		// it, and a queue that grew a permanent head would starve everybody
		// behind it. `waiting()` reports these separately, with a reason that
		// says a binding decides this address.
		if (st.reservedMacs[mac] !== null)
			continue;

		engine.enqueue(st, mac, now);
	}
}

/** Hand out free WANs until one of the two runs out. */
function drain(st, pool, now, facts) {
	let tables = {};
	let free = [];

	let usable = {};

	for (let wan in pool) {
		// THE FACTS STORE IS PASSED, which is [F16] at the one line where a WAN
		// becomes a seat: `model/wans.usable` answers false for every WAN while
		// the store has not been read whole. `run()` above has already refused
		// in that case, so this is the second of two locks on the same door -
		// and it is the one that holds if anything ever calls `drain` without
		// going through `run`.
		if (!model.usable(wan, st.instance.wanWarnUptime, facts))
			continue;

		// Recorded before the room test, not after it. "Can this line carry a
		// client" and "is there space on it right now" are different questions,
		// and `pin` asks the first one - it makes room itself.
		usable[wan.name] = true;

		// Room rather than emptiness. With the default limit of one client per
		// WAN the two are the same question; above it, a line carrying two of
		// four is still somewhere the next client can go.
		if (!engine.wanRoom(st, wan.name))
			continue;

		let table = model.tableOf(wan);

		if (table === null)
			continue;

		tables[wan.name] = table;
		push(free, wan.name);
	}

	// Tables for WANs that are taken are needed too: readdress and remap both
	// look one up for a WAN this pass did not hand out.
	//
	// `model.tableOf` and not the field: `engine.bind` refuses a WAN whose
	// entry here is not an int, and the api's record spells "no table" as the
	// int 0 - so writing the field straight in would have handed the binder a
	// table number the kernel has never heard of and it would have written the
	// rule.
	for (let wan in pool) {
		let table = model.tableOf(wan);

		if (table !== null)
			tables[wan.name] = table;
	}

	// Recorded BEFORE the pool is rebuilt, because `poolReset` fills the pool
	// through `poolPut` and `poolPut` now asks this very map whether a line may
	// go in. Set afterwards, the rebuild was judged against the PREVIOUS pass's
	// answer and a line that had only just become usable was refused entry to
	// its own pool until the pass after next.
	//
	// `usableKnown` is set here and never cleared: from this point on the map is
	// an answer, and an EMPTY map is the answer "none of them", not "nobody has
	// looked yet".
	st.usableWans = usable;
	st.usableKnown = true;

	engine.poolReset(st, free);
	st.tables = tables;

	let bound = 0;
	while (length(st.freeWans)) {
		let mac = engine.nextWaiting(st);
		if (!mac)
			break;

		let device = st.devices[mac];
		if (!device || !length(device.ip) || st.held[mac]) {
			// Out of the queue rather than skipped, or the next pass would find
			// it again and do the same nothing. fillQueue puts it back the
			// moment it has a lease and is not held.
			engine.dequeue(st, mac);
			continue;
		}

		let options = { now: now };
		if (device.avoid)
			options.avoid = device.avoid;
		if (device.prefer)
			options.prefer = device.prefer;

		let wan = engine.bind(st, mac, tables, options);
		if (!wan) {
			// Not a queue problem - no priority left, or a WAN with no table of
			// its own. Stop handing out this pass; the client is still in
			// `st.waiting` and compactQueue puts it back at the head of the
			// array, so it keeps its place rather than going to the back for
			// something that was not its fault.
			break;
		}

		delete device.avoid;
		delete device.prefer;
		bound++;
	}

	engine.compactQueue(st);
	return { bound: bound, tables: tables };
}

/**
 * One full pass.
 *
 * Returns a short report, which is what `bmwan status` prints and what the
 * module reads. `ok: false` is always accompanied by a reason: a pass that did
 * nothing because the router would not answer must not look like a pass that
 * did nothing because there was nothing to do.
 */
export function run(st, ctx) {
	let started = millis();
	let now = ctx.now;

	// The store, and the flag that says whether it is evidence.
	//
	// A caller that hands one over is the pass, which read the router once for
	// every instance. A caller that hands none is a door outside the pass, and
	// it gets the reading this function always took for itself - one netifd
	// read per call, through `ctl/wans.refresh`, so a probe or a ubus verb that
	// drives one instance with a bus and a clock behaves exactly as it did
	// before T60.
	let facts = (type(ctx.facts) == 'object' && type(ctx.facts.list) == 'array')
		? ctx.facts : wansCtl.refresh(ctx.bus, true);

	// Keep the store itself: its list/index may be replaced between passes.
	// One-shot callers may supply a list-shaped store without the index.
	if (type(facts.byName) != 'object')
		model.setList(facts, facts.list, facts.source);
	st.facts = facts;
	st.reservedWans = objectOr(ctx.reservedWans);

	if (facts.complete !== true) {
		// The same two sentences `ctl/pass.whyNotRead` writes, for the same
		// reason: "netifd did not answer" and "the audit has not finished a
		// sweep" are different routers and a caller must not be told they are
		// the same one.
		let progress = objectOr(facts.auditing);
		let reason = (type(facts.blind) != 'object' &&
		              type(progress.total) == 'int' && progress.total > 0)
			? sprintf('the WAN facts have not been read whole yet - the audit is at %d of %d interface(s) - so nothing was changed',
				(type(progress.done) == 'int') ? progress.done : 0, progress.total)
			: 'netifd did not answer, so nothing was changed';

		st.readReason = reason;

		return { ok: false, read: false, reason: reason };
	}

	st.readReason = '';
	let list = facts.list;

	// Same division: the pass cut this out of one rule dump for everybody, and
	// a caller outside it takes its own.
	let present = (type(ctx.present) == 'array') ? ctx.present : rtnl.rules();

	if (present === null)
		return { ok: false, reason: 'the router\'s ip rules could not be read, so nothing was changed' };

	let lanCidr = wans.lanCidr(list, st.instance.lan);
	if (!lanCidr) {
		// Kept as well as returned. The reply is read by whoever asked for this
		// pass; `notReady` is what the surfaces that refuse a client move read
		// afterwards, so that they can say why rather than guess.
		st.ready = false;
		st.notReady = sprintf('%s has no IPv4 address, so there is no subnet to bind clients from', st.instance.lan);

		return { ok: false, reason: st.notReady };
	}

	let onLan = wans.subnetReader(lanCidr);

	// What this instance is actually willing to bind: the whole LAN, or the
	// blocks covering exactly its range. Asked before the catch-all is written
	// because it is what the catch-all is written as.
	let scope = rules.catchAllCidrs(st.instance, lanCidr);
	let ranged = length(st.instance.rangeFrom) && length(st.instance.rangeTo);

	if (ranged && !wans.contains(lanCidr, st.instance.rangeFrom)) {
		st.ready = false;
		st.notReady = sprintf('range %s-%s is not inside %s subnet %s, so no lease could ever fall in it',
			st.instance.rangeFrom, st.instance.rangeTo, st.instance.lan, lanCidr);

		return { ok: false, reason: st.notReady };
	}

	if (ranged && !wans.contains(lanCidr, st.instance.rangeTo)) {
		st.ready = false;
		st.notReady = sprintf('range %s-%s reaches outside %s subnet %s, so part of it names addresses this instance could never bind',
			st.instance.rangeFrom, st.instance.rangeTo, st.instance.lan, lanCidr);

		return { ok: false, reason: st.notReady };
	}

	let pool = model.pool(list, st.instance, st.reservedWans);
	let adoptionProof = { network: ctx.network, effectiveWans: list, lanCidr: lanCidr };
	let identity = adoptCtl.tableIdentity(st, present, pool, adoptionProof);
	if (identity.read !== true) {
		st.readReason = identity.reason;
		return { ok: false, read: false, deferred: true, reason: identity.reason };
	}
	st.lanCidr = lanCidr;
	st.scope = scope;

	// The safety net first, every pass. It is cheap when it is already there,
	// and the one ordering that must never happen is client rules on a router
	// whose unassigned clients are not blocked.
	//
	// The connected route is written for the whole LAN even under a scoped
	// instance, and deliberately: it is what keeps the router itself reachable
	// from the addresses pointed at this table, and a device inside the range
	// still has to be able to reach the router beside it.
	let safe = rules.unreachableDefault(st.instance, lanCidr, wans.lanDevice(list, st.instance.lan)) &&
		rules.installCatchAll(st.instance, scope, present);

	if (!safe) {
		st.ready = false;
		st.notReady = 'the fail-closed catch-all is not in place, so no client was bound';

		return { ok: false, reason: st.notReady };
	}

	st.ready = true;
	st.notReady = '';

	// Without the exclusion this is where the whole thing came apart: the
	// surfaces computed the pool with it and the pass without, so a WAN a
	// binding had reserved was gone from every page and still being handed to
	// instance clients.
	//
	// Covered by `wanbind-service.uc`, which puts an instance on a carrier
	// carrying four WANs, one of them held one-to-one, and asserts this pass
	// reports a pool of three.
	// One reading of the lease file for the whole pass. `null` is no
	// information and never an empty LAN - see `reconcile_adopt.adopt`.
	let current = (exists(ctx, 'leases')) ? ctx.leases : lanCtl.leaseMap();

	if (current === null)
		debug('instance ' + st.instance.id + ': the lease file could not be read this pass');

	// Whose addresses this instance may not decide, this pass. Handed in by the
	// caller rather than read here, because it is a fact about the whole router
	// - every hand-placed binding on it - and two instances working it out
	// separately would be two chances to disagree.
	st.reserved = objectOr(ctx.reserved);

	refreshDevices(st, current, now);

	// Resolved to MACs before anything reads it, and this is the whole of the
	// fix for a reservation that never fired on any router.
	//
	// The caller keys a binding that follows a MAC by that MAC, and a binding
	// that follows an address by the address - it has nothing else to key it by,
	// since no device need exist yet. Every reader here is a device table, and
	// device tables are keyed by MAC. So on the one case people actually use -
	// `bmwan bind --ip` - the lookup was an address against a table of MACs, it
	// missed every time, and the instance went on seating an address a binding
	// already decided: two rules, the binding winning, and a pool WAN held open
	// for traffic that left by another one. Nothing said so on any surface.
	//
	// Done after `refreshDevices` because that is what puts this pass's leases
	// into `st.devices`, and an address can only be turned into a MAC by a lease.
	//
	// Only devices this instance is responsible for, which is what keeps the
	// set bounded: `st.devices` is narrowed to this instance's own leases below,
	// but the narrowing used to happen *after* this - so on a router with five
	// hundred bindings under four instances every instance held all five
	// hundred, and `waiting` answered with two thousand rows of devices that
	// are not waiting for anything.
	st.reservedMacs = {};

	for (let mac in st.devices) {
		let device = st.devices[mac];
		let ip = (type(device) == 'object' && type(device.ip) == 'string') ? device.ip : '';

		if (!length(ip) || !onLan(ip))
			continue;

		if (ranged && !wans.inRange(st.instance.rangeFrom, st.instance.rangeTo, ip))
			continue;

		if (st.reserved[mac] !== null)
			st.reservedMacs[mac] = st.reserved[mac];
		else if (st.reserved[ip] !== null)
			st.reservedMacs[mac] = st.reserved[ip];
	}

	let released = adoptCtl.expire(st, current, now);

	// A device that was seated before its binding was written gives its WAN back
	// now. The binding already decides the address; the client rule beneath it
	// steers nothing and the WAN it holds is one nobody can use.
	for (let mac in st.reservedMacs) {
		if (st.devices[mac] && st.devices[mac].wan) {
			engine.unbind(st, mac);
			notice(sprintf('instance %s: %s is bound by hand, so its pool WAN was given back',
				st.instance.id, mac));
		}

		engine.dequeue(st, mac);
	}

	// Only leases this instance owns. dnsmasq serves more than one network on
	// some routers, and a rule for an address this instance does not own would
	// take somebody else's client off their route - which since 2.4.0 includes
	// a second instance on the same LAN with a different range.
	//
	// A COPY, since T60. The lease map is one object shared by every instance
	// in the pass now, and the two `delete`s below used to run on the reader's
	// own private map - so on a router with two instances the first one to run
	// deleted every lease outside ITS range from the map the second one was
	// about to read, and the second instance saw an empty LAN. Narrowing is a
	// per-instance question about a shared fact, so it is done on a copy.
	let mine = null;

	if (current !== null) {
		mine = {};

		for (let mac in current) {
			let ip = current[mac].ip;

			if (!onLan(ip))
				continue;

			if (ranged && !wans.inRange(st.instance.rangeFrom, st.instance.rangeTo, ip))
				continue;

			mine[mac] = current[mac];
		}

		for (let mac in current) {
			if (mine[mac] == null)
				engine.forget(st, mac);
		}
	}

	let taken = adoptCtl.adopt(st, present, pool, mine, now, adoptionProof);
	adoptCtl.errorTimers(st, pool, now);
	let moved = adoptCtl.remap(st, pool, now);
	fillQueue(st, mine, now);
	let handed = drain(st, pool, now, facts);

	engine.persist(st, now, false);

	st.lastPassMs = millis() - started;
	st.lastPassAt = now;

	if (moved)
		notice(sprintf('instance %s: moved %d client(s) off a failing WAN', st.instance.id, moved));

	return {
		ok: true,
		read: true,
		instance: st.instance.id,
		lan: lanCidr,
		scope: scope,
		wans: length(pool),
		adopted: taken.adopted,
		removedStrays: taken.removed,
		released: released,
		remapped: moved,
		bound: handed.bound,
		waiting: length(st.waiting),
		passMs: st.lastPassMs
	};
};

/**
 * The fast path: one lease, handled without reading the router.
 *
 * Everything it needs is already in memory, which is the entire point - a lease
 * event costs the same on a router with four clients and one with four
 * thousand. A named choice is checked against the current WAN store; discovering
 * all free WANs or a deleted kernel rule remains the full pass's work.
 */
export function lease(st, event, ctx) {
	st.events = st.events + 1;

	if (!st.ready)
		return { ok: false, reason: 'this instance is not ready, so the event was noted and nothing else' };

	if (event.action == 'remove') {
		// Not released. The grace is what covers a client that will be back in
		// twenty seconds, and the reconcile pass is what ends it.
		let device = st.devices[event.mac];
		if (device)
			device.lastSeenAt = ctx.now;
		return { ok: true, action: 'noted' };
	}

	if (!length(event.ip) || !wans.contains(st.lanCidr, event.ip))
		return { ok: false, reason: 'that address is not on this instance\'s LAN' };

	// The same two questions the pass asks, on the path that answers first.
	//
	// `run()` decides membership three ways - the LAN subnet, the instance's own
	// address range, and the addresses a hand-placed binding has reserved - and
	// this path applied only the first. `st.lanCidr` is the WHOLE subnet, so
	// every lease for an address the operator had deliberately scoped OUT of the
	// pool was seated on a pool WAN with a rule at the instance's priority, and
	// nothing here asks for a pass: the correction waited for the timer, up to
	// `interval` seconds, on every single lease. This is the highest-frequency
	// surface the package has.
	if (length(st.instance.rangeFrom) && length(st.instance.rangeTo) &&
	    !wans.inRange(st.instance.rangeFrom, st.instance.rangeTo, event.ip)) {
		return { ok: false, reason: 'that address is outside the range this instance hands out' };
	}

	// And an address a one-to-one binding already decides. The binding's rule
	// sits below the instance's range so the kernel reaches it first: an
	// instance rule written under it steers nothing and holds a WAN open that
	// nobody can use. `fillQueue` builds `st.reservedMacs` for exactly this and
	// this path never read it.
	if (st.reserved[event.mac] !== null || st.reserved[event.ip] !== null)
		return { ok: true, action: 'reserved' };

	let device = engine.seen(st, event.mac, '', event.host, ctx.now);

	if (device.wan) {
		if (device.ip == event.ip)
			return { ok: true, action: 'unchanged', wan: device.wan };

		engine.readdress(st, event.mac, event.ip);
		return { ok: true, action: 'readdressed', wan: device.wan };
	}

	device.ip = event.ip;

	if (st.held[event.mac])
		return { ok: true, action: 'held' };

	let options = { now: ctx.now };
	if (device.avoid)
		options.avoid = device.avoid;
	if (device.prefer)
		options.prefer = device.prefer;

	let wan = engine.bind(st, event.mac, st.tables, options);
	if (!wan) {
		engine.enqueue(st, event.mac, ctx.now);
		return { ok: true, action: 'queued', reason: st.lastReason, refresh: st.allocationRefresh };
	}

	delete device.avoid;
	delete device.prefer;
	notice(sprintf('instance %s: %s (%s) bound to %s', st.instance.id, event.mac, event.ip, wan));
	return { ok: true, action: 'bound', wan: wan };
};
