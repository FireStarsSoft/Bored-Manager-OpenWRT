// The half of the pool gate that reads routing table numbers.
//
// A pool reserves a window - its base plus every VLAN a member could carry -
// and inside that window each member owns one number. Three things can be
// wrong with that: the window can reach past what a table number may be, it
// can meet the band bm-wanbind allocates WAN tables out of, and a number a
// member uses today can already be stamped on something else.
//
// THE POOL OWNS ITS MEMBERS' NUMBERS AND THE BINDER OWNS ITS BAND. Each has to
// refuse the other's, or two writers put two sets of routes in one table and
// the second one wins. That is `memory: wanbind-two-writers`, proven on
// hardware, and it is why the two packages read one constant
// (`bm.model.tables`) rather than each carrying its own.
//
// WHAT IS TAKEN FROM `bm.model.tables` AND WHAT IS NOT. The window arithmetic
// is - `bandOf` is the one reader of `option wan_table_base`, and
// `POOL_TABLE_SPAN` is the one statement of how wide a pool reserves. The
// SENTENCES are not: `collisions()` answers the capacity report's question -
// every claim on this router, from every side, named once - and this file
// answers a different one, which is whether THIS change may be made. The two
// differ on the thing that matters most here, which is that an overlap already
// on disk is a warning and the same overlap arriving in this call is an error
// (`moving` below). Delegating the sentences would have made every later edit
// of a pool upgraded from 2.4.x impossible; the numbers are shared, the verdict
// is this file's.

import { number, text } from 'bm.lib.uci_values';
import { finding } from 'bm.model.findings';
import { POOL_TABLE_SPAN, bandOf } from 'bm.model.tables';
import { tableFor, vlanOfSection } from 'bm.model.pool_naming';

import { validPrefix } from 'bm.pppoe.model.record_values';

/** One row onto the shared list. */
function add(findings, level, label, detail) {
	push(findings, finding(level, label, detail ? detail : ''));
};

/** Every routing table a record's members would use, as `{ "10101": vlan }`. */
export function tablesOf(one) {
	let out = {};
	for (let member in one.members)
		out[sprintf('%d', tableFor(one.tableBase, member.vlan))] = member.vlan;
	return out;
};

/**
 * Every routing table something outside these pools has already stamped.
 *
 * `prefixes` is every pool prefix on the router, and a section whose name
 * parses as a member of one is skipped. By prefix rather than by member list,
 * because an edit is checked while the file still holds the members it is about
 * to remove - and reading those as somebody else's claim refused every edit
 * that dropped a slot. Pool against pool is a different check, made just below.
 *
 * `bindings` is bm_wanbind's `direct` sections and `ip4tables` is
 * /etc/config/network's interfaces, both in file order, both already read for
 * this call: the claims arrive in a fixed order, which is what makes the answer
 * the same twice.
 */
export function claims(prefixes, bindings, ip4tables) {
	let mine = (type(prefixes) == 'array') ? prefixes : [];

	let ourSection = function(name) {
		for (let prefix in mine) {
			if (vlanOfSection(prefix, name) !== null)
				return true;
		}

		return false;
	};

	// Keyed by table number, not a list. A bound WAN carries `option ip4table`
	// and the binding on it is stamped with the same number, so one table
	// produced two claims and often more - and a loop counting claims reported
	// "3 more table(s)" about one, filled its three-name budget with three names
	// for one number, and left a genuinely different collision unnamed.
	let seen = {};
	let out = [];

	let claim = function(table, whose, iface) {
		let key = sprintf('%d', table);

		if (exists(seen, key)) {
			// One table, one finding, every owner named on it. Which of them is
			// the one to move is the operator's decision and they need both.
			seen[key].whose = seen[key].whose + ' and ' + whose;
			return;
		}

		seen[key] = { table: table, whose: whose, iface: iface };
		push(out, seen[key]);
	};

	for (let row in (type(bindings) == 'array') ? bindings : []) {
		// A binding onto one of these pools' own sessions is *stamped with
		// that session's table*, by design and by the binder's own notice.
		// Counting it as a rival claim made the pool collide with itself:
		// bind one address to `fpt101` and from that moment every
		// `pool_set` on `fpt` was refused, so the pool could not be
		// renamed, re-zoned or grown until the binding was deleted.
		if (ourSection(text(row.wan)))
			continue;

		// `number()` rather than the `/^[0-9]+$/` this replaces, which is the
		// same answer for every string a cursor hands back and one more: a
		// caller holding the number as an int - a probe, or `pppoe/ctl` once
		// it reads through `api/uci` - is understood rather than silently
		// dropped, which is how a fixture can prove a claim the router would
		// have made.
		let table = number(row.table, 0);

		if (table > 0)
			claim(table, sprintf('one-to-one binding %s', text(row.id)), '');
	}

	for (let row in (type(ip4tables) == 'array') ? ip4tables : []) {
		let name = text(row.name);
		let table = number(row.table, 0);

		if (ourSection(name))
			continue;

		if (table < 1)
			continue;

		claim(table, name, name);
	}

	return out;
};

/** Every pool prefix on this router, the one being checked included. */
function prefixesOf(one, others) {
	let out = [];

	for (let pool in [ one, ...((type(others) == 'array') ? others : []) ]) {
		if (validPrefix(pool.prefix))
			push(out, pool.prefix);
	}

	return out;
};

/** The window this pool opens, against the band the binder allocates from. */
function againstBand(one, previous, facts, findings) {
	let band = bandOf(facts.wanTableBase);

	if (one.tableBase > band.to || (one.tableBase + POOL_TABLE_SPAN - 1) < band.from)
		return;

	// An error only when *this call* moves the base onto the band. Judged on
	// the value alone, an overlap already on disk refused every later edit of
	// the pool - a password, a label, one VLAN - over a number nobody had
	// touched. Not hypothetical: a router upgraded from 2.4.x carries
	// `option wan_table_base '10000'`, written out by the older Save whether
	// or not anybody chose it, and a pool at table_base 10000 beside it - so
	// every `pool_set` on that pool was refused for ever.
	//
	// The same distinction `settingsSet` draws at the other end of this pair,
	// in this same release and for this same reason: a gate on a stored value
	// is a gate on whoever opens the form next rather than on the change they
	// came to make. What is already there belongs to the capacity report, and
	// `bandOnPool` refuses the allocation that would actually collide.
	let moving = !previous || one.tableBase != previous.tableBase;

	add(findings, moving ? 'error' : 'warning',
		sprintf('Table base %d opens %d-%d, which overlaps bm-wanbind\'s WAN table band %d-%d',
			one.tableBase, one.tableBase, one.tableBase + POOL_TABLE_SPAN - 1,
			band.from, band.to),
		moving
			? 'A pool reserves its base plus every VLAN a member could carry, whether or not those members exist yet. Move one of the two bases so the windows do not meet.'
			: 'The pool was already here before this change, so this change is not refused for it. The two windows still meet: move one of the two bases, because a WAN given a table out of this pool\'s window is two writers in one routing table.');
};

/** What else already holds a number inside this pool's window. */
function againstClaims(one, others, facts, findings) {
	// Every claim, not the first one. The claims arrive in a fixed order -
	// every stamped binding, then the interfaces in file order - so a claim
	// nobody uses today came first on the reported router and the `break`
	// under it hid every live collision behind it. The gate written to stop
	// two writers sharing a table passed the router that had them.
	let ours = tablesOf(one);
	let collided = 0;
	let idle = null;

	for (let claim in claims(prefixesOf(one, others), facts.bindings, facts.ip4tables)) {
		let vlan = claim.table - one.tableBase;

		if (vlan < 0 || vlan > 4094)
			continue;

		// An error only when a member this pool actually dials would take that
		// number today. Anywhere else in the window it is a warning: the window
		// is reserved for members that may never exist, and a router upgraded
		// from a release whose binder allocated at 10000 has one of these on
		// every pool it owns. Refusing there would make this release unable to
		// edit the configuration the last one wrote.
		if (!exists(ours, sprintf('%d', claim.table))) {
			if (idle == null)
				idle = { table: claim.table, vlan: vlan, whose: claim.whose };

			continue;
		}

		collided = collided + 1;

		// Three named, then a count. A router where the whole band collides
		// would otherwise answer with a hundred findings saying one thing.
		if (collided > 3)
			continue;

		add(findings, 'error',
			sprintf('Table base %d puts VLAN %d on table %d, which %s already uses',
				one.tableBase, vlan, claim.table, claim.whose),
			'One table, two writers: whichever writes second replaces the other\'s routes.');
	}

	if (collided > 3) {
		add(findings, 'error',
			sprintf('and %d more table(s) in this window are already in use', collided - 3),
			'The first three are named above. Move this pool\'s table base, or free the numbers.');
	}

	// Only when nothing collided for real: a reserved-but-unused number is
	// worth saying once and is not worth saying instead of a collision.
	if (collided == 0 && idle != null) {
		add(findings, 'warning',
			sprintf('Table base %d puts VLAN %d on table %d, which %s already uses',
				one.tableBase, idle.vlan, idle.table, idle.whose),
			'No member of this pool uses that number today, so nothing is broken - but a member added on that VLAN later would take a table something else is already writing into. Move one of the two before it comes to that.');
	}
};

/** Pool against pool: each session owns its table. */
function againstPools(one, others, findings) {
	let mine = tablesOf(one);

	for (let other in others) {
		if (other.id == one.id)
			continue;

		let theirs = tablesOf(other);
		for (let table in mine) {
			if (exists(theirs, table)) {
				add(findings, 'error',
					sprintf('Routing table %s collides with pool %s', table, other.id),
					'Each session owns its table; two pools writing one table would swap each other\'s routes.');
				break;
			}
		}
	}
};

/**
 * The table range, in 2.5.0's order.
 *
 * A base outside 1-65535 is the end of it: every check below derives a number
 * from that base, and a base that is not a table number derives nothing worth
 * reporting. That `else` is 2.5.0's own shape (`pppoe/config.uc:1184-1311`),
 * where the indentation had drifted far enough to read as though the band and
 * claim checks ran unconditionally. They never did.
 */
export function check(one, previous, facts, findings) {
	let others = (type(facts.others) == 'array') ? facts.others : [];

	if (one.tableBase < 1 || one.tableBase > 65535) {
		add(findings, 'error', 'Table base has to be 1 to 65535');
		return;
	}

	for (let member in one.members) {
		if (member.vlan < 0)
			continue;

		let table = tableFor(one.tableBase, member.vlan);
		if (table < 1 || table > 65535) {
			add(findings, 'error',
				sprintf('VLAN %d would use routing table %d, which is beyond 65535', member.vlan, table),
				'Table = base + VLAN. Lower the base or the VLAN.');
		}
	}

	againstBand(one, previous, facts, findings);
	againstClaims(one, others, facts, findings);
	againstPools(one, others, findings);
};
