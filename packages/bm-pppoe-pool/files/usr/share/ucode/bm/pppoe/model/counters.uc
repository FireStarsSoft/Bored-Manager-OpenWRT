// The arithmetic over one /proc/net/dev reading: which pool a kernel device
// belongs to, the zeroed accumulator a reading folds into, the fold itself,
// and the rate between two readings.
//
// This file does arithmetic over numbers somebody else read - the read is
// `bm.api.proc.netdev()`'s job (Design §11 T46: "the read is `api/proc`"),
// or today's `pppoe/counters.uc:read()` until T51 retires that file. Nothing
// below opens a file, calls `uci`, or reads a clock.
//
// /proc/net/dev has a line per interface with sixteen counters on it. Reading
// it is one open and one read whatever the number of interfaces, so a pool of
// five hundred costs the same as a pool of five - which is the point. The
// module used to do this sum with awk over SSH on every tick; here the answer
// is already where it is wanted, and it is kept per device as well as per
// pool because the new table shows a rate on every row.
//
// The counters are the kernel's own and they wrap. Nothing here tries to
// detect a wrap: a rate computed across one is wrong once every few days at
// gigabit speeds and self-corrects on the next pass, and the alternative -
// remembering enough to guess - is worse than a single wrong number.
//
// FOUR DIVERGENCES FROM `bm.api.proc.netdev()` STILL LIVE IN
// `pppoe/counters.uc`, in full at that file's `read()`, because the file
// read itself stays there until T51:
//   1. a read that parsed no device answers a zeroed total there (`zeros()`
//      below, called directly); `netdev()` answers null.
//   2. a device line carrying a non-numeric field is folded as `int()` gives
//      it there - a NaN included (`fold()` below, unchanged); `netdev()`
//      drops the whole line.
//   3. a body that fills the 4 MiB ceiling is read whole there; `netdev()`
//      refuses it as null.
//   4. `netdev()`'s refusal logs through `bm.lib.log`; that file logs
//      nothing.
// `total()` below is written so the arithmetic does not care which reader
// filled in its `netdev` argument - this file's own `zeros()`/`fold()` pair,
// or a controller holding `netdev()`'s answer once T49 wires it in. T51
// (Design §11) is where `pppoe/counters.uc` and its four divergences go.

import { vlanOfSection } from 'bm.model.pool_naming';

/**
 * Which pool a kernel device belongs to, and which member.
 *
 * A member's device is `pppoe-<prefix><vlan>` - netifd names it that way for
 * every `proto pppoe` interface - so the prefix comes off and the tail has to
 * be one of the pool's VLANs. Matching the member list and not just the
 * prefix keeps a ghost section's traffic out of the pool's numbers.
 *
 * NOT `bm.model.pool_naming.memberOf()`, though the two look interchangeable
 * and a reader fixing a bug here will be tempted to delegate to it. `memberOf`
 * resolves longest-prefix-wins across every pool and never looks at a member
 * list at all - it answers "whose window would this VLAN fall in". This
 * function requires the VLAN to be an ACTUAL member of the pool it matches,
 * which is what keeps a ghost section - a VLAN removed from the pool but
 * still dialling - out of that pool's traffic count. Delegating to `memberOf`
 * would let a deleted member's traffic keep landing in the pool's numbers.
 */
export function ownerOf(pools, name) {
	if (length(name) <= 6 || substr(name, 0, 6) != 'pppoe-')
		return null;

	let section = substr(name, 6);

	for (let one in pools) {
		let vlan = vlanOfSection(one.prefix, section);
		if (vlan === null)
			continue;

		for (let member in one.members) {
			if (member.vlan == vlan)
				return { id: one.id, section: section };
		}
	}

	return null;
};

/**
 * A fresh accumulator, one entry per record in `pools`, everything at zero:
 *
 *   { pools:   { id: { rxBytes, txBytes, rxPackets, txPackets, interfaces } },
 *     devices: {} }
 *
 * `fold()` below fills `devices` in, one key per device it is handed.
 */
export function zeros(pools) {
	let out = { pools: {}, devices: {} };

	for (let one in pools)
		out.pools[one.id] = { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0, interfaces: 0 };

	return out;
};

/**
 * One device's reading, folded into an accumulator `zeros()` built.
 *
 * FROM THE SAME `pools`. `owner.id` is read straight out of `out.pools`,
 * exactly as the inline code this was lifted from did, so an accumulator
 * built from a different record list than the `ownerOf()` that produced
 * `owner` throws here rather than answering. That is the caller's contract
 * and not a check, because the two callers that exist - `total()` below and
 * `pppoe/counters.uc:read()` - build both halves from one list a line apart,
 * and a guard would turn a mistake nobody can make today into a silent zero
 * for whoever makes it tomorrow.
 *
 * THE RENAME HAPPENS HERE AND NOWHERE ELSE. `counts` arrives in
 * `bm.api.proc.netdev()`'s own spelling - `{rx, tx, rxPackets, txPackets}` -
 * and that function's own docstring says why getting this wrong is silent:
 * "THE FIELD NAMES ARE `rx`/`tx` AND THE PORTED CODE CALLS THEM
 * `rxBytes`/`txBytes` ... A controller moving onto this door renames them,
 * and a `?? 0` written across that rename would turn every rate into zero
 * silently" (`bm/api/proc.uc`, `netdev()`'s doc comment). No other function in
 * this file touches either spelling.
 *
 * Whatever `counts` holds is added as it arrives - a NaN included. That is
 * divergence 2 of the four named in the header above: today's
 * `pppoe/counters.uc` folds whatever `int()` gave it, and adding a `?? 0`
 * here to paper over a missing or non-numeric field would silently invent a
 * reading that `bm.api.proc.netdev()` itself refuses to invent - it drops the
 * whole line instead. A caller that wants that refusal reads through
 * `bm.api.proc.netdev()`, not through this function; the difference between
 * the two is exactly what T51 retires.
 */
export function fold(out, owner, counts) {
	let entry = out.pools[owner.id];

	entry.rxBytes += counts.rx;
	entry.rxPackets += counts.rxPackets;
	entry.txBytes += counts.tx;
	entry.txPackets += counts.txPackets;
	entry.interfaces++;

	out.devices[owner.section] = { rxBytes: counts.rx, txBytes: counts.tx };
};

/**
 * `zeros(pools)` folded with every device `netdev` names that belongs to one
 * of `pools` - the whole of `read()`'s arithmetic in one call, for the
 * controller that will hold `bm.api.proc.netdev()`'s answer once T49 wires
 * it in.
 *
 * A `netdev` that is not an object answers `zeros(pools)`, not null: a map
 * that parsed no device is not the same event as a read that failed, and the
 * failure belongs to the reader - `bm.api.proc.netdev()`, or today's `read()`
 * in `pppoe/counters.uc` - never to this function, which was handed an
 * answer already and has no file or clock of its own to blame.
 *
 * `netdev`'s own key order drives the loop, so `devices` comes out in the
 * order the file listed interfaces in - the same order today's line-by-line
 * loop in `pppoe/counters.uc` produces.
 */
export function total(pools, netdev) {
	let out = zeros(pools);

	if (type(netdev) != 'object')
		return out;

	for (let name in netdev) {
		let owner = ownerOf(pools, name);
		if (owner === null)
			continue;

		fold(out, owner, netdev[name]);
	}

	return out;
};

function bps(previous, current, seconds) {
	if (!previous || !current || seconds <= 0)
		return { rxBps: 0, txBps: 0 };

	let rx = current.rxBytes - previous.rxBytes;
	let tx = current.txBytes - previous.txBytes;

	// Negative differences come back as zero rather than as a negative rate:
	// the only ways to get one are a counter wrap or an interface
	// disappearing, and neither is traffic flowing backwards.
	return {
		rxBps: (rx > 0) ? (rx / seconds) : 0,
		txBps: (tx > 0) ? (tx / seconds) : 0
	};
};

/**
 * Bytes per second between two read() results, pool by pool and device by
 * device. Shapes match read(): `{ pools: { id: rate }, devices: { section:
 * rate } }`, with zeroes wherever either side is missing.
 */
// T27 said this and bps() above would stay in pppoe/counters.uc "until T46
// moves them into pppoe/model/counters" - this file, this function, moved
// verbatim at T46. `pppoe/counters.uc`'s own `rate()` is now a one-line
// delegation onto this one.
/**
 * Bytes per second since `previous`, pool by pool and device by device, for
 * every id `current` carries.
 *
 * `previous` and `current` are two `read()`-shaped snapshots (or null);
 * `seconds` is the elapsed time between them. Answers `{pools: {id: {rxBps,
 * txBps}}, devices: {section: {rxBps, txBps}}}`. A null or otherwise falsy
 * `current` answers the same shape with both objects empty; an id `previous`
 * never saw, a `seconds` of zero or less, or byte counts that fell (a counter
 * wrap, or the interface disappearing) each answer `{rxBps: 0, txBps: 0}` for
 * that id rather than a negative rate - see `bps()` above.
 */
export function rate(previous, current, seconds) {
	let out = { pools: {}, devices: {} };

	if (!current)
		return out;

	for (let id in current.pools) {
		out.pools[id] = bps(previous ? previous.pools[id] : null, current.pools[id], seconds);
	}

	for (let section in current.devices) {
		out.devices[section] = bps(previous ? previous.devices[section] : null, current.devices[section], seconds);
	}

	return out;
};
