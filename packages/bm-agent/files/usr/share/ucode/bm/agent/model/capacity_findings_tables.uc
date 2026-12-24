// The half of the capacity findings that is about numbering: the one-to-one
// priority band, the routing-table windows, and the size of the router's own
// interface list.
//
// Split out of `bm/capfind.uc` (575 lines) at T36 along the finding dimension
// the design names: memory, CPU, sessions and bindings are next door in
// `capacity_findings.uc`, and tables, bands and dumps are here. Both are under
// the model ceiling on their own, which the one file was not.
//
// THIS FILE IS THE LEAF, and it is the leaf on purpose. The row shape and the
// closed `fix.kind` allowlist live here rather than next door because ucode
// resolves imports at load and has no circular-import story worth relying on:
// one of the two files has to be importable by the other without importing it
// back, and the one that is going to grow more rows is the one that should be
// doing the importing. So `capacity_findings.uc` imports `finding()` from here,
// and this file imports nothing from it. Both entry points - `requirements()`
// and `issues()` - are over there, so a caller never has to know this file
// exists.
//
// Every row is `{ key, level, label, detail, fix, values }`. NOT
// `bm.model.findings`'s three-key shape: that one is the two daemons' and this
// one has a `fix` a surface renders as a button, which is a different contract
// with a different reader. `bm/model/findings.uc:14-20` says so from the other
// side.
//
// `fix` is the part that has to be got right. It names an existing verb and
// arguments that verb already declares - ubus refuses an argument a method has
// not declared, so a fix that invented one would be a button that fails - and
// it is offered only when its precondition is *true*, not when it is unknown.

import { arrayOr } from 'bm.lib.uci_values';

/** The only fixes a row may offer. A kind outside this list is dropped. */
export const FIX_KINDS = [
	'tune_set',
	'wanbind_reconcile',
	'wanbind_settings_set',
	'wanbind_instance_set',
	'pool_reconcile'
];

/** A string, or an empty one - a sentence a caller can print without testing. */
export function text(value) {
	return type(value) == 'string' ? value : '';
};

/** An integer, or zero. Only ever used where a missing count means "none". */
export function number(value) {
	return type(value) == 'int' ? value : 0;
};

/** Kilobytes as whole megabytes, which is how a person reads memory. */
export function mb(kb) {
	return (type(kb) == 'int') ? (kb / 1024) : 0;
};

/**
 * One row, pushed onto `out` and also returned.
 *
 * `fix` is checked against the closed list above rather than trusted, because a
 * kind nothing knows how to run would be a button on a page that does nothing
 * and says nothing.
 */
export function finding(out, key, level, label, detail, fix, values) {
	let one = {
		key: key,
		level: level,
		label: label,
		detail: text(detail),
		fix: null,
		values: (type(values) == 'object') ? values : {}
	};

	if (type(fix) == 'object' && (fix.kind in FIX_KINDS))
		one.fix = { kind: fix.kind, args: (type(fix.args) == 'object') ? fix.args : {} };

	push(out, one);
	return one;
};

/** How much of the one-to-one priority band is spoken for. */
export function bandFindings(ctx, out) {
	let span = ctx.K.DIRECT_PREF_SPAN;
	let taken = ctx.load.configured.prefsClaimed;

	if (type(taken) != 'int')
		return;

	if (taken >= span) {
		finding(out, 'band', 'error',
			sprintf('Every one of the %d one-to-one priorities is taken', span),
			'A new binding has no number to take. Remove bindings that are no longer wanted, or seat those clients through an instance instead.',
			null, { taken: taken, span: span });
	}
	else if (taken * 10 > span * 9) {
		finding(out, 'band', 'warning',
			sprintf('%d of %d one-to-one priorities are taken', taken, span),
			'', null, { taken: taken, span: span });
	}
};

/** Whether the router's own interface list still fits in a ubus message. */
export function replyFindings(ctx, out) {
	let ceiling = ctx.ceiling.dimensions.dump;

	if (type(ceiling) != 'int' || ceiling <= 0)
		return;

	let have = ctx.load.configured.members;

	if (have >= ceiling) {
		finding(out, 'dump-size', 'error',
			sprintf('At %d interfaces the router\'s own interface list passes what ubus can carry', have),
			'Bored Manager audits interfaces individually above the dump ceiling. Firmware services such as the firewall may still request the full list and stop seeing interfaces when it cannot fit.',
			null, { have: have, ceiling: ceiling });
	}
	else if (have * 5 > ceiling * 4) {
		finding(out, 'dump-size', 'warning',
			sprintf('%d interfaces, against about %d before the router\'s interface list stops fitting in a ubus message', have, ceiling),
			'', null, { have: have, ceiling: ceiling });
	}
};

/** The lowest band that clears every pool window, as a fix. */
export function freeBand(tables) {
	for (let base = 1000; base <= 25000; base = base + 1000) {
		let clear = true;

		for (let pool in arrayOr(tables.pools)) {
			if (base <= pool.to && (base + 999) >= pool.from)
				clear = false;
		}

		if (clear)
			return { kind: 'wanbind_settings_set', args: { wan_table_base: base } };
	}

	return null;
};

/**
 * Whether the two daemons' routing tables can collide.
 *
 * They share one table space and neither can see the other's numbers from
 * inside itself: a PPPoE pool owns `table_base + vlan` for every member it
 * could ever dial, and bm-wanbind allocates a table for any WAN that has none
 * out of a band of its own. Both defaults used to be 10000, and the only thing
 * between them was that bm-wanbind skipped numbers it could see in netifd's
 * dump - so a member written to /etc/config/network and not yet reloaded was
 * invisible and its number could be given away. Two writers, one table, and the
 * second set of routes wins.
 *
 * Reported here because this is the only place that *reports* the comparison.
 * Both daemons read the other's file - bm-pppoe-pool's `check()` reads
 * `bm_wanbind` for the band, and bm-wanbind's `pools.uc` reads `bm_pppoe` for
 * the windows - and `bm.model.tables.collisions()` is the one rule both of
 * those refusals have been made of since T32. What no daemon does is say so in
 * a row somebody can act on, which is this function.
 */
export function tableFindings(ctx, out) {
	let tables = ctx.load.configured.tables;

	if (type(tables) != 'object')
		return;

	let clashes = [];

	for (let pool in arrayOr(tables.pools)) {
		if (pool.from <= tables.band.to && pool.to >= tables.band.from)
			push(clashes, pool);
	}

	if (length(clashes)) {
		let names = [];

		for (let pool in clashes)
			push(names, sprintf('%s (%d-%d)', pool.id, pool.from, pool.to));

		finding(out, 'tables', 'error',
			sprintf('bm-wanbind\'s WAN table band %d-%d overlaps %s',
				tables.band.from, tables.band.to, join(', ', names)),
			'A pool reserves its base plus every VLAN a member could carry, whether or not those members exist yet. Move one of the two bases so the windows do not meet; a WAN given a number out of a pool\'s window has its routes replaced the next time that pool dials.',
			freeBand(tables), {});

		return;
	}

	// The same number stamped twice. A pool member and a WAN with `option
	// ip4table` are both writing routes, and there is nothing in either file
	// saying the other is there.
	let seen = {};

	for (let claim in arrayOr(tables.claimed)) {
		let key = sprintf('%d', claim.table);

		if (exists(seen, key)) {
			finding(out, 'tables', 'error',
				sprintf('Routing table %d is claimed by both %s and %s', claim.table, seen[key], claim.name),
				'One table, two writers: whichever writes second replaces the other\'s routes, and neither file says the other is there.',
				null, {});
			return;
		}

		seen[key] = claim.name;
	}

	finding(out, 'tables', 'pass', 'Routing tables: the pools and the WAN band do not overlap', '', null, {});
};
