// `bm.pppoe.model.record`: the record read, merged, rendered and planned.
//
// WHERE THE VECTORS COME FROM. Every shape below is one the shipped daemon
// already produces and `packages/ci/probes/pool-lifecycle.uc` already asserts
// end to end - a pool created from a spec, edited by a partial one, read back
// through `info`, and written into /etc/config/bm_pppoe. That file still runs,
// now against shims onto this module, so the same behaviour is asked twice:
// once of the model directly, here, and once through the daemon that owned it.
//
// WHAT ONLY THIS FILE CAN ASK. `writePlan` is the half of `remember()` that is
// a rule rather than a cursor, and until T45 there was no way to see it except
// by running a write against a uci fake and reading back what landed. The order
// of the options is asserted here directly, because that order IS the file
// /etc/config/bm_pppoe becomes: a section rewritten whole reads in the order it
// was set, and an operator opening that file is entitled to the same layout
// every time.
//
// THE CLOCK IS AN ARGUMENT. `fromSpec(id, spec, now)` takes the time the caller
// read; a model reads no clock. The assertion that it is used verbatim is what
// stops a later change reaching for `time()` inside a layer that may not have
// one.

import {
	fromSection, fromSpec, membersByPool, mergeSpec, recordRefusal,
	staleMembers, toSpec, writePlan
} from 'bm.pppoe.model.record';

import { check, says, report } from 'probe';

/** The option names of a plan section, in the order they would be written. */
function optionOrder(plan) {
	let out = [];

	for (let name in plan.section.options)
		push(out, name);

	return join(',', out);
}

// ------------------------------------------------------------------ fromSpec

let spec = fromSpec('fpt1', {
	mode: 'multi', label: 'FPT', prefix: 'fpt', carrier: 'eth1',
	username: 'u@isp', password: 'pw', table_base: 10000,
	members: [ { vlan: 102 }, { vlan: 101 } ]
}, 1757000000);

check('a spec becomes a record with the id it was given', spec.id, 'fpt1');
check('the carrier mode defaults to vlan', spec.carrierMode, 'vlan');
check('the MAC mode defaults to auto', spec.macMode, 'auto');
check('the zone defaults to bmwanpool', spec.zone, 'bmwanpool');
check('the table base defaults to 10000', fromSpec('x', { mode: 'multi' }, 0).tableBase, 10000);
check('members are sorted by number, however they arrived', spec.members[0].vlan, 101);
check('and the second follows', spec.members[1].vlan, 102);
check('created is the clock the CALLER read, verbatim', spec.created, 1757000000);
check('and it is an int, not the double a JSON number arrives as',
	type(fromSpec('x', { mode: 'multi' }, 1757000000.0).created), 'int');

// ipv6 is a three-valued option and anything else is '0': netifd takes `auto`,
// `1` and `0`, and a fourth spelling would be written into a section and then
// silently ignored by the thing that reads it.
check('ipv6 auto survives', fromSpec('x', { ipv6: 'auto' }, 0).ipv6, 'auto');
check('ipv6 1 survives', fromSpec('x', { ipv6: '1' }, 0).ipv6, '1');
check('anything else is 0', fromSpec('x', { ipv6: 'yes' }, 0).ipv6, '0');

// A member row that is not an object is a row check() has to be able to NAME,
// which is what the -1 is for: dropping it would make the gate silent about it.
check('a junk member row survives as vlan -1',
	fromSpec('x', { members: [ 7 ] }, 0).members[0].vlan, -1);

// --------------------------------------------------------------------- toSpec

let flat = toSpec(spec);

check('a record renders as the flat spec every reader gets', flat.id, 'fpt1');
check('the carrier mode is spelled the UCI way in it', flat.carrier_mode, 'vlan');
check('THE PASSWORD IS NEVER IN IT', exists(flat, 'password'), false);
check('only whether one is set', flat.hasPassword, true);
check('a pool with no password says so', toSpec(fromSpec('x', {}, 0)).hasPassword, false);
check('the member list carries the VLAN', flat.memberList[0].vlan, 101);
check('and the username', flat.memberList[0].username, '');
check('but no member password either',
	exists(flat.memberList[0], 'password'), false);

// ------------------------------------------------------------------ mergeSpec

let merged = mergeSpec(spec, { label: 'FPT South' });

check('an absent key keeps the stored value', merged.carrier, 'eth1');
check('a present one replaces it', merged.label, 'FPT South');
check('the pool password is kept when absent', merged.password, 'pw');
check('and when it arrives empty', mergeSpec(spec, { password: '' }).password, 'pw');
check('created never moves', merged.created, 1757000000);
check('and the member list is kept when `members` is absent', length(merged.members), 2);

// The reason mergeSpec exists: editing a label must not mean retyping five
// hundred passwords.
let single = fromSpec('vnp1', {
	mode: 'single', prefix: 'vnp', carrier: 'eth1',
	members: [ { vlan: 10, user: 'a@x', pass: 'p1' }, { vlan: 11, user: 'b@x', pass: 'p2' } ]
}, 0);

let kept = mergeSpec(single, { members: [ { vlan: 10 }, { vlan: 11, user: 'b2@x' } ] });

check('a member that keeps its VLAN keeps its stored password', kept.members[0].password, 'p1');
check('and its stored username', kept.members[0].username, 'a@x');
check('a member may still be renamed', kept.members[1].username, 'b2@x');
check('and keeps the password it did not resend', kept.members[1].password, 'p2');

let grown = mergeSpec(single, { members: [ { vlan: 12, user: 'c@x' } ] });

check('a NEW member has nothing to keep', grown.members[0].password, '');
check('and replacing the list replaces the list', length(grown.members), 1);

// ------------------------------------------------------- fromSection / members

let sections = [
	{ pool: 'fpt1', vlan: '102', username: 'b@x', password: 'p2' },
	{ pool: 'fpt1', vlan: '101', username: 'a@x', password: 'p1' },
	{ pool: '', vlan: '7' },
	{ pool: 'fpt1', vlan: '9999' }
];

let grouped = membersByPool(sections);

check('member sections group under the pool they name', length(grouped.fpt1), 2);
check('and are sorted by VLAN, not by file order', grouped.fpt1[0].vlan, 101);
check('a section naming no pool is a member of nothing', exists(grouped, ''), false);
check('and a VLAN outside 0-4094 is not a member either',
	length(grouped.fpt1), 2);
check('a member list read from a file is ints, not the strings it holds',
	type(grouped.fpt1[0].vlan), 'int');

let stored = fromSection({
	'.name': 'fpt1', mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	carrier_mode: 'vlan', mac_mode: 'auto', username: 'u@isp', password: 'pw',
	table_base: '10000', zone: 'bmwanpool', ipv6: '0', created: '1757000000'
}, grouped.fpt1);

check('a stored section reads back as a record', stored.id, 'fpt1');
check('with its members attached', length(stored.members), 2);
check('the table base is an int', type(stored.tableBase), 'int');
check('a pool with no member sections reads as having none',
	length(fromSection({ '.name': 'x' }, null).members), 0);

// The defaults a missing option carries, which are not all the same: peerdns
// off, defaultroute on, masq on. A record read from a file where somebody
// deleted a line must still be the record the reconciler expects.
check('peerdns defaults off', stored.peerdns, false);
check('defaultroute defaults on', stored.defaultroute, true);
check('masq defaults on', stored.masq, true);
check('lan_forward defaults on', stored.lanForward, true);

// THE COERCIONS ARE THE SHARED ONES NOW (D206). `pppoe/config.uc` carried its
// own `flag()` - case-sensitive, untrimmed - so `option masq 'NO'` read as masq
// ON, which is the opposite of what whoever typed it meant. Every other reader
// of a UCI boolean in this tree already went through `bm.lib.uci_values.flag`,
// which lowercases and trims; the record now does too. It widens in one
// direction only: more spellings mean "off", and nothing that read as off
// before reads as on now.

check('a UCI boolean is read case-insensitively',
	fromSection({ '.name': 'x', masq: 'NO' }, null).masq, false);
check('and with whitespace round it',
	fromSection({ '.name': 'x', masq: ' 0 ' }, null).masq, false);
check('a spelling no negative list carries is "nothing said no"',
	fromSection({ '.name': 'x', masq: 'banana' }, null).masq, true);
check('an option that is not there at all is the default',
	fromSection({ '.name': 'x' }, null).masq, true);
check('and an option set to nothing is the default too',
	fromSection({ '.name': 'x', masq: '' }, null).masq, true);
check('which for peerdns is off',
	fromSection({ '.name': 'x', peerdns: '' }, null).peerdns, false);

// A number that arrived as text is read as one; a number that cannot be read is
// the fallback rather than whatever `int()` hands back.
//
// TWO GUARDS STAND BEHIND THE MIDDLE ONE, which is why the teeth case that
// reaches it plants over both. T45 wrote here that `int('ten thousand')` is 0
// and that no plant could therefore tell the rule from the builtin. That is
// wrong and was never checked against ucode: `int('ten thousand')` is NaN, and
// NaN's type is `double`, so `number()`'s closing `type(parsed) == 'int'`
// answers the fallback all by itself even with the digits-only test gone. A
// plant over one of the two guards leaves this assertion green; the case
// therefore plants over the whole tail of `number()`. The negative below needs
// only the digits-only test removed and has a case that names it.
check('a table base spelled as text is an int',
	fromSection({ '.name': 'x', table_base: ' 10000 ' }, null).tableBase, 10000);
check('and one spelled as nonsense is the fallback',
	fromSection({ '.name': 'x', table_base: 'ten thousand' }, null).tableBase, 0);
check('a negative is not a table base either',
	fromSection({ '.name': 'x', table_base: '-1' }, null).tableBase, 0);

// --------------------------------------------------------------- recordRefusal

check('a complete record is usable', recordRefusal(stored), null);
says('a record with no carrier is not',
	recordRefusal({ ...stored, carrier: '' }), /nothing to dial over/);
says('nor one whose mode is neither',
	recordRefusal({ ...stored, mode: 'many' }), /neither multi nor single/);
says('nor one whose window runs off the end of the table space',
	recordRefusal({ ...stored, tableBase: 62000 }), /cannot seat every VLAN/);
says('nor one with no members at all',
	recordRefusal({ ...stored, members: [] }), /no member sections/);

// ------------------------------------------------------------------ writePlan

let plan = writePlan(stored);

check('the plan names the pool section', plan.section.name, 'fpt1');
check('and its type', plan.section.type, 'pool');
check('a multi pool writes the shared account', plan.section.options.username, 'u@isp');
check('numbers are written as the strings UCI holds', plan.section.options.table_base, '10000');
check('and booleans as 0/1', plan.section.options.peerdns, '0');
check('defaultroute is on, spelled 1', plan.section.options.defaultroute, '1');

// The ORDER is the file. `remember()` deletes the section and sets it again, so
// what this list says is what `uci show bm_pppoe` reads as afterwards.
says('the plan opens with mode and the derivation fields',
	optionOrder(plan), /^mode,prefix,carrier,carrier_mode,mac_mode,username,password,table_base/);
says('and closes with the firewall fields and the timestamp',
	optionOrder(plan), /zone,masq,mtu_fix,lan_forward,created$/);

// An option that is not set is ABSENT, not empty: an empty `option label ''`
// survives a rewrite and reads as a label somebody chose.
check('an unset label is not written at all', exists(plan.section.options, 'label'), false);
check('nor an unset MTU', exists(plan.section.options, 'mtu'), false);
check('nor unset pppd options', exists(plan.section.options, 'pppd_options'), false);

check('one member section per member', length(plan.members), 2);
check('named by the rule, not by the file', plan.members[0].name, 'fpt1_101');
check('each pointing back at its pool', plan.members[0].options.pool, 'fpt1');
check('and carrying its VLAN as a string', plan.members[0].options.vlan, '101');
check('A MULTI POOL WRITES NO PER-MEMBER CREDENTIAL',
	exists(plan.members[0].options, 'password'), false);

let singlePlan = writePlan({ ...stored, mode: 'single' });

check('a single pool writes one account per member',
	singlePlan.members[0].options.username, 'a@x');
check('and its password', singlePlan.members[0].options.password, 'p1');
check('while the pool-level account is not written',
	exists(singlePlan.section.options, 'password'), false);

// ---------------------------------------------------------------- staleMembers

let rows = [
	{ name: 'fpt1_101', pool: 'fpt1' },
	{ name: 'vnp1_10', pool: 'vnp1' },
	{ name: 'renamed', pool: 'fpt1' },
	{ name: 'orphan', pool: '' }
];

check('a pool\'s member sections are found by the option, not the name',
	join(',', staleMembers(rows, 'fpt1')), 'fpt1_101,renamed');
check('another pool\'s are left alone', join(',', staleMembers(rows, 'vnp1')), 'vnp1_10');
check('a section naming no pool belongs to nobody',
	length(staleMembers(rows, '')), 0);
check('and a pool with no members has none to forget',
	length(staleMembers(rows, 'gone')), 0);
check('nothing read is nothing to delete - never everything',
	length(staleMembers(null, 'fpt1')), 0);

report();
