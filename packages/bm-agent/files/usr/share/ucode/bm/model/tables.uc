// Routing tables: who reserves which, who has stamped which, and where the
// two answers disagree.
//
// TWO DAEMONS SHARE ONE TABLE SPACE and neither can see the other's numbers
// from inside itself. A PPPoE pool owns `table_base + vlan` for every member
// it could ever dial - reserved whether or not that member exists yet, which
// is what makes the window 4095 wide. bm-wanbind allocates a WAN a table out
// of a band of its own, 9000 upwards. And anything at all may carry
// `option ip4table` in /etc/config/network. One table with two writers is not
// an error either of them reports: whichever writes second replaces the
// other's routes, both surfaces read fine, and the traffic goes to the wrong
// connection.
//
// FOUR READERS COMPARED THEM, DIFFERENTLY, AND THIS IS THE ONE:
//
//   `bm/capfind.uc:384-432`             band vs pool windows, then duplicate
//                                       ip4tables - and it RETURNS on the
//                                       first duplicate
//   `pppoe/config.uc:1235-1339`         the same two, plus in-window claims,
//                                       plus pool against pool; three named
//                                       then a count
//   `wanbind/service.uc:6144-6162`      the band being MOVED onto a window
//   (2.5.0; the file is half that now)
//   `wanbind/prepare.uc` before T56     allocation skipping a pool's window
//
// The folded rules take the better half of each, and one of those is a fix.
// `capfind`'s `return` after the first duplicate is the exact bug
// `pppoe/config.uc:1269-1275` had already found and written down in its own
// header - "the `break` under it hid every live collision behind it. The gate
// written to stop two writers sharing a table passed the router that had
// them" - and then only fixed on its own side. Here there is one loop and it
// finishes.
//
// WHAT `collisions()` CANNOT DECIDE, and does not pretend to. It compares
// numbers it is handed. Whether a WAN is up, whether a pool is dialling,
// whether netifd agrees with /etc/config/network - all of that is a read, and
// a read is a controller's. §5.1's input shape is `{pools, wanTableBase,
// bindings, ip4tables}` and this file widens it in exactly one place: a pool
// may carry `tables`, the numbers its members really use today. Without it an
// in-window claim can only be a warning, because "reserved" and "in use" are
// different things and refusing the first would make this release unable to
// edit the configuration the last one wrote (`pppoe/config.uc:1284-1289`).

import { number, text, objectOr, arrayOr } from 'bm.lib.uci_values';
import { finding, hasError } from 'bm.model.findings';
import { MAX_TABLE, tableRefusal } from 'bm.model.bands';

/**
 * Where bm-wanbind hands out WAN tables from, and how many.
 *
 * 9000 leaves the pool defaults alone, keeps 10000, 20000 and 30000 free for
 * a second and third pool, sits inside the window the settings form allows,
 * and is nowhere near the kernel's own 253, 254 and 255
 * (`bm/facts.uc:107-131`, which now reads these from here).
 */
export const WAN_TABLE_BASE_DEFAULT = 9000;
/** How many routing table numbers one WAN's window spans: 1000, so a base of
 * 9000 reserves 9000-9999 before the next WAN's window may start at 10000.
 * Read by `bandOf()` and `freeTable()` below to build and walk that range,
 * and imported directly by `bm.agent.ctl.capacity` (to report the `{from,
 * to}` band a WAN table occupies) and by `bm.wanbind.ctl.bind` and `.settings`
 * (`settings.uc` re-exports it under its own name) to walk or bound the same
 * window when assigning or validating a `wan_table_base`. */
export const WAN_TABLE_SPAN = 1000;

/**
 * How wide a pool's window is: `table_base` plus every VLAN a member can
 * carry. 4095 rather than the number of members, because the window has to be
 * reserved for the pool whether or not those VLANs are in it yet - a pool that
 * grows is a pool that starts using numbers nobody else may have taken
 * (`bm/facts.uc:138-146`).
 */
export const POOL_TABLE_SPAN = 4095;

/**
 * Where a pool hands out tables from when its section names no `table_base`.
 *
 * 10000, which is the first of the three numbers the comment above
 * `WAN_TABLE_BASE_DEFAULT` says are deliberately left free for pools - so the
 * two constants are a matched pair and reading them apart is how they drift.
 *
 * IT LIVED PRIVATELY IN A CONTROLLER UNTIL T41
 * (`bm/agent/ctl/capacity.uc`'s own `POOL_TABLE_BASE_DEFAULT`), and the second
 * reader is what moved it: `bm/agent/ctl/metrics.uc` needs the same fallback
 * to work out which pool an interface belongs to, and two controllers holding
 * one number privately is the shape `bm/lib/uci_packages.uc` (O78) was created
 * to end. A model is the right home rather than a lib, because this is a fact
 * about the table layout and every other fact about the table layout is here.
 */
export const POOL_TABLE_BASE_DEFAULT = 10000;

// 2.5.0's rendering rule, kept: three collisions named, then a count. A router
// where the whole band collides would otherwise answer with a hundred findings
// saying one thing (`pppoe/config.uc:1299-1303`).
const NAMED_MAX = 3;

/** `wan_table_base` as it was written, or the default. Three copies of this
 * read the same option: `wanbind/ctl/settings.uc:179`, `wanbind/prepare.uc` before T56
 * and `bm/capacity.uc:366-368`. */
export function tableBaseOf(said) {
	let base = number(said, 0);

	return (base >= 1) ? base : WAN_TABLE_BASE_DEFAULT;
};

/** The WAN table band a base opens. `bm/capacity.uc:917-920`,
 * `pppoe/config.uc:809`. */
export function bandOf(said) {
	let from = tableBaseOf(said);

	return { from: from, to: from + WAN_TABLE_SPAN - 1 };
};

/** The routing tables each pool has reserved, whether or not they are in use.
 * `wanbind/pools.uc`'s own `windows()`, named not lined: pre-T33, no surviving copy. */
export function windows(pools) {
	let out = [];

	for (let one in arrayOr(pools)) {
		let base = number(one.tableBase, 0);

		if (base < 1)
			continue;

		push(out, { id: text(one.id), from: base, to: base + POOL_TABLE_SPAN - 1 });
	}

	return out;
};

/** Which pool's window a table number falls in, or null.
 * `wanbind/pools.uc`'s own `inWindow()`, named not lined: pre-T33, no surviving copy. */
export function inWindow(list, table) {
	let want = number(table, 0);

	if (want < 1)
		return null;

	for (let one in arrayOr(list)) {
		if (want >= one.from && want <= one.to)
			return one;
	}

	return null;
};

/**
 * A free routing table number for a WAN that has none, or 0.
 *
 * `wanbind/prepare.uc` before T56. `taken` is every number already spoken for -
 * the router's own three, every table netifd reports, every table a section is
 * stamped with - handed in rather than read here, so that one pass preparing
 * several WANs cannot give two of them the same number.
 *
 * Refusing instead of allocating was how this package came to depend on the
 * app for the one thing it exists to do without it: `option ip4table` is not
 * part of a stock OpenWrt WAN, so on a router nobody had prepared, every bind
 * answered with an instruction to go and hand-edit /etc/config/network.
 */
export function freeTable(taken, base, list) {
	let claimed = objectOr(taken);
	let from = tableBaseOf(base);

	for (let candidate = from; candidate < from + WAN_TABLE_SPAN; candidate++) {
		if (claimed[sprintf('%d', candidate)] === true)
			continue;

		// Reserved by a PPPoE pool, whether or not that VLAN is dialled yet.
		if (inWindow(list, candidate) != null)
			continue;

		return candidate;
	}

	return 0;
};

/** Whether two closed ranges meet. */
function meets(a, b) {
	return (a.from <= b.to && a.to >= b.from);
}

/** One claim, recorded under its table number. */
function claim(byTable, table, kind, id, whose) {
	let key = sprintf('%d', table);

	if (!exists(byTable, key))
		byTable[key] = [];

	push(byTable[key], { kind: kind, id: id, whose: whose });
}

/**
 * The table numbers in the matrix, in NUMERIC order.
 *
 * `sort(keys(...))` alone is lexicographic - '10000' before '9000' - and the
 * three-then-a-count rule below names whichever three come first, so the
 * order is what an operator sees. Numbers read in number order.
 */
function tableKeys(byTable) {
	return sort(keys(byTable), (a, b) => int(a) - int(b));
}

/**
 * Every claim on one table, as the sentence an operator reads.
 *
 * `a`, `a and b`, `a, b and c`. Both readers this replaces wrote "claimed by
 * both %s and %s" (`bm/capfind.uc:422`) or appended " and " per owner
 * (`pppoe/config.uc:845-849`), and neither reads as English past two - which
 * is a real case, because the binder writes one number into two files and a
 * pool member may hold it as well. Which of them is the one to move is the
 * operator's decision and they need all of them.
 */
function whoseAll(list) {
	let names = [];

	for (let one in list)
		push(names, one.whose);

	if (length(names) < 2)
		return join('', names);

	let last = names[length(names) - 1];
	let rest = [];

	for (let i = 0; i < length(names) - 1; i++)
		push(rest, names[i]);

	return join(', ', rest) + ' and ' + last;
}

/**
 * The whole comparison, in one place.
 *
 * `input`:
 *   pools         `[{id, tableBase, tables?}]` - `tables` optional, the
 *                 numbers this pool's members use TODAY
 *   wanTableBase  what `option wan_table_base` says, or absent for the default
 *   bindings      `[{id, table}]` - the stamped one-to-one bindings
 *   ip4tables     `{iface: table}` - `option ip4table` in /etc/config/network
 *
 * Answers `{ok, findings, byTable, band, windows}`. `byTable` is the matrix:
 * one entry per table number that anything claims, holding every claimant of
 * it, so a caller may count, render or page it without re-deriving anything.
 * A pool's reserved WINDOW is not a claim and is not in it - only the numbers
 * a member really uses are - because a window is 4095 wide and a matrix of
 * every pool's window would be a matrix of the whole table space.
 */
export function collisions(input) {
	let one = (type(input) == 'object') ? input : {};
	let pools = arrayOr(one.pools);
	let band = bandOf(one.wanTableBase);
	let list = windows(pools);
	let byTable = {};
	let out = [];

	// A pool's window on the WAN band. Reported once per pool: which of the
	// two bases moves is the operator's decision, and they need both numbers.
	for (let pool in list) {
		if (!meets(pool, band))
			continue;

		push(out, finding('error', 'tables',
			sprintf('Table base %d opens %d-%d, which overlaps bm-wanbind\'s WAN table band %d-%d',
				pool.from, pool.from, pool.to, band.from, band.to)));
	}

	// Pool against pool. Each pair once - `j` starts past `i` - because "a
	// overlaps b" and "b overlaps a" are one fix said twice.
	for (let i = 0; i < length(list); i++) {
		for (let j = i + 1; j < length(list); j++) {
			if (!meets(list[i], list[j]))
				continue;

			push(out, finding('error', 'tables',
				sprintf('Pool %s\'s table window %d-%d overlaps pool %s\'s %d-%d',
					list[i].id, list[i].from, list[i].to,
					list[j].id, list[j].from, list[j].to)));
		}
	}

	// The claims, in a fixed order so the answer is the same twice: every
	// pool's live members, then every stamped binding, then the interfaces by
	// name. `pppoe/config.uc:1269-1272` names the order mattering - the claims
	// arriving in a fixed order is what made its old `break` hide live
	// collisions behind an idle one.
	for (let pool in pools) {
		for (let table in arrayOr(pool.tables))
			claim(byTable, number(table, 0), 'pool', text(pool.id), 'pool ' + text(pool.id));
	}

	for (let bind in arrayOr(one.bindings)) {
		let table = number(bind.table, 0);

		if (table > 0)
			claim(byTable, table, 'binding', text(bind.id),
				sprintf('one-to-one binding %s', text(bind.id)));
	}

	let ifaces = objectOr(one.ip4tables);

	for (let name in sort(keys(ifaces))) {
		let table = number(ifaces[name], 0);

		if (table > 0)
			claim(byTable, table, 'interface', name, name);
	}

	// One table, two writers. Every one of them: the reader this replaces
	// returned after the first (`bm/capfind.uc:425`) and so reported one
	// collision on a router that had six.
	let named = 0;
	let extra = 0;

	for (let key in tableKeys(byTable)) {
		let holders = byTable[key];

		if (length(holders) < 2)
			continue;

		if (named >= NAMED_MAX) {
			extra++;
			continue;
		}

		named++;
		push(out, finding('error', 'tables',
			sprintf('Routing table %s is claimed by %s', key, whoseAll(holders))));
	}

	if (extra > 0) {
		push(out, finding('error', 'tables',
			sprintf('and %d more table(s) are claimed twice', extra)));
	}

	// A claim inside a pool's reserved window, made by something that is not
	// that pool. An error only when a member the pool dials TODAY holds that
	// number too - which the duplicate check above has already said - so what
	// is left here is the reserved-but-unused case, and it is a warning.
	// Refusing it would make this release unable to edit the configuration the
	// last one wrote: a router upgraded from a binder that allocated at 10000
	// has one of these on every pool it owns (`pppoe/config.uc:1284-1289`).
	for (let key in tableKeys(byTable)) {
		let window = inWindow(list, int(key));

		if (window == null)
			continue;

		let outsiders = [];

		for (let held in byTable[key]) {
			if (held.kind != 'pool' || held.id != window.id)
				push(outsiders, held);
		}

		if (!length(outsiders) || length(byTable[key]) > length(outsiders))
			continue;

		push(out, finding('warning', 'tables',
			sprintf('Table %s is inside pool %s\'s window %d-%d and %s uses it',
				key, window.id, window.from, window.to, whoseAll(outsiders))));
	}

	// A number no rule may point at, whoever claimed it.
	for (let key in tableKeys(byTable)) {
		let refusal = tableRefusal(int(key));

		if (refusal === null)
			continue;

		push(out, finding('error', 'tables',
			sprintf('%s claims %s', whoseAll(byTable[key]), refusal)));
	}

	if (band.to > MAX_TABLE) {
		push(out, finding('error', 'wan_table_base',
			sprintf('wan_table_base %d cannot hold the thousand routing table numbers a WAN is given one out of; the highest is %d',
				band.from, MAX_TABLE)));
	}

	return { ok: !hasError(out), findings: out, byTable: byTable, band: band, windows: list };
};
