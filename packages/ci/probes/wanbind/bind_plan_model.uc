// One binding call, decided with no router underneath it.
//
// WHAT THIS ASKS THAT `wanbind-service.uc` DOES NOT. That probe drives
// `bindCtl.bind` and `bindCheckCtl.bindCheck` through a fake ubus, a fake netlink and
// a real UCI cursor over a seeded /etc/config - it is the parity witness, and
// every sentence it asserted before T56 it still asserts. This one imports
// `bm.wanbind.model.bind_plan` and hands it objects written out here, so it can
// see what the end-to-end road cannot:
//
//   THAT IT IS PURE. No fake, no bus, no cursor, no clock is attached in this
//   file. A reader that reached for one would raise here.
//   THAT ONE ANSWER SERVES BOTH HALVES. `ok`, `section`, `allocated` and
//   `findings` come out of one call; `bind` reads the first three and
//   `bind_check` renders the fourth. End to end the only way to ask whether the
//   two agree is to run both and compare, which is what `bind_agreement.uc`
//   does - here the question is whether there is anything left for them to
//   disagree ABOUT.
//   THAT THE ALLOCATOR ONLY CHOOSES. `allocated.writeTable` is the whole of what
//   this plan would do to /etc/config/network, and it is false on every refusal
//   - which is the behaviour change T56 made: the allocator used to run in the
//   middle of the plan, so a call refused a moment later for its LAN had already
//   committed a number and reloaded netifd for a binding that was never written.
//   THAT `moves` IS THE READER'S OWN ANSWER. A write that frees a priority or an
//   address brings a refused section back into force, and that section can then
//   take what it reclaims off a binding that is reading now. Answering it means
//   reading the file as it would be after the write - which this does through
//   the same `readOne`/`settle` the reader uses, not a second copy of them.

import * as plan from 'bm.wanbind.model.bind_plan';
import * as reader from 'bm.wanbind.model.config_bindings';

import { check, report, says } from 'probe';

/** One `config direct` section, as `bm.api.uci.snapshot` hands one over. */
function sectionOf(name, options) {
	return { type: 'direct', name: name, options: options };
}

function directOf(name, extra) {
	let options = {
		ip: '192.0.2.40',
		wan: 'WAN0',
		lan: 'lan',
		pref: '19000',
		table: '10000'
	};

	for (let key in extra)
		options[key] = extra[key];

	return sectionOf(name, options);
}

/** One classifier verdict, the shape `layout.classify` puts in `byName`. */
function verdictOf(name, role, cidr, extra) {
	let one = {
		name: name,
		role: role,
		cidr: cidr,
		device: name,
		zone: (role == 'lan') ? 'lan' : 'wan',
		zoneMasquerades: (role != 'lan'),
		lanEvidence: [ 'it hands out DHCP leases' ],
		uplinkEvidence: [ 'the default route leaves by it' ]
	};

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

let view = {
	byName: {
		lan: verdictOf('lan', 'lan', '192.0.2.0/24', {}),
		WAN0: verdictOf('WAN0', 'uplink', '203.0.113.0/24', {}),
		WAN1: verdictOf('WAN1', 'uplink', '203.0.113.128/25', {}),
		WAN3: verdictOf('WAN3', 'uplink', '203.0.113.192/26', {})
	}
};

let live = [
	{ name: 'lan', table: 0 },
	{ name: 'WAN0', table: 10000 },
	{ name: 'WAN1', table: 10001 },
	// Up, healthy, and with no routing table of its own.
	{ name: 'WAN3', table: 0 }
];

const INSTANCE = { id: 'office', rulePrefBase: 20000, catchAllTable: 30001 };

/**
 * A snapshot, built through the real reader rather than written out by hand -
 * so a question here cannot pass or fail for a reason that belongs to a fixture
 * disagreeing with the file format.
 */
function snapOf(sections) {
	let usable = [ INSTANCE ];
	let band = reader.bandFrom({ sections: sections, byName: {} }, usable);

	return {
		sections: sections,
		band: band,
		instances: usable,
		usable: usable,
		direct: reader.readDirect({ sections: sections },
			{ base: band.base, top: band.top, instances: usable })
	};
}

function ctxOf(snap, extra) {
	let one = {
		snap: snap,
		view: view,
		live: live,
		choice: { lan: 'lan', inferred: false, level: '', detail: '' },
		lease: null,
		member: null,
		windows: [],
		written: 0,
		tableBase: 9000,
		taken: {},
		blocked: null,
		ids: null,
		claimed: null,
		targets: null,
		shared: null
	};

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

/** The detail of the first finding on a field, or `''`. */
function on(answer, label) {
	for (let one in answer.findings) {
		if (one.label == label)
			return one.detail;
	}

	return '';
}

/** Every error sentence in one string, for asking whether something is refused. */
function errors(answer) {
	let all = '';

	for (let one in answer.findings) {
		if (one.level == 'error')
			all = all + ' ' + one.detail;
	}

	return all;
}

let empty = snapOf([]);

// =========================================================================
// The id, which is the section name - and, since T67 (O110), UCI's own rule for
// one, because a binding has no state file for a narrower rule to protect
// =========================================================================

check('a call with no id is refused',
	plan.plan({ ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})).ok, false);
says('naming what the section name is for',
	on(plan.plan({ ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})), 'id'),
	/its identity here, in the app, and in every log line/);

let shouty = plan.plan({ id: 'de-sk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {}));
check('a name outside the section grammar is refused', shouty.ok, false);
says('quoting what a section name may hold',
	on(shouty, 'id'), /letters, digits and underscores, up to 32 of them/);
check('a name the app generates is inside it',
	on(plan.plan({ id: 'bmd_ab12cd', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})), 'id'), '');
check('and so is an uppercase letter - D73 had closed both for bindings',
	on(plan.plan({ id: 'Desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})), 'id'), '');
check('an instance name takes uppercase as 2.5.0 did', match('Home_1', plan.INSTANCE_NAME) != null, true);
check('and the underscore the app puts in bmi_ is in', match('bmi_ab12cd', plan.INSTANCE_NAME) != null, true);
check('but a hyphen is still refused - UCI does not accept one in a section name', match('home-1', plan.INSTANCE_NAME) == null, true);

check('the settings section is not a binding',
	plan.plan({ id: 'main', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})).ok, false);

// A `config instance` by the same name would be turned into a binding by the
// write, which is a whole LAN's pool of WANs deleted by a call that was adding
// one address.
let clash = plan.plan({ id: 'office', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {}));
check('a name an instance already has is refused', clash.ok, false);
says('and says which it is', on(clash, 'id'), /already an instance/);

// =========================================================================
// The target: one address, or one device wherever its lease puts it
// =========================================================================

check('sending both an address and a device is refused',
	plan.plan({ id: 'desk', ip: '192.0.2.40', mac: 'aa:bb:cc:dd:ee:01', wan: 'WAN0' },
		ctxOf(empty, {})).ok, false);
check('and sending neither', plan.plan({ id: 'desk', wan: 'WAN0' }, ctxOf(empty, {})).ok, false);

// Tested only for presence, this answered `ok` for `192.168.1` - and the write
// then committed the section to flash, failed its own read-back and rolled it
// back. A check that says yes to a binding the write refuses is the one thing
// this verb exists not to do.
let partial = plan.plan({ id: 'desk', ip: '192.0.2', wan: 'WAN0' }, ctxOf(empty, {}));
check('an address that is not one is refused before the write', partial.ok, false);
says('in the words the read-back uses', on(partial, 'ip'), /0\.0\.0\.0 and 255\.255\.255\.255 included/);

check('a broadcast address is not one host',
	plan.plan({ id: 'desk', ip: '255.255.255.255', wan: 'WAN0' }, ctxOf(empty, {})).ok, false);
check('a MAC that is not one is refused',
	plan.plan({ id: 'desk', mac: 'aa:bb:cc', wan: 'WAN0' }, ctxOf(empty, {})).ok, false);

// Compared the way the reader compares: on the canonical label, and only
// against sections that actually claim anything.
let held = snapOf([ directOf('desk', {}) ]);

let twice = plan.plan({ id: 'other', ip: '192.0.2.40', wan: 'WAN0', pref: 19001 }, ctxOf(held, {}));
check('an address another binding already follows is refused', twice.ok, false);
says('naming which one', on(twice, 'target'), /binding desk already follows/);

// A MAC written with dashes is the same device as one written with colons. Raw
// text said they were different and the read-back said they were not.
let byMac = snapOf([ sectionOf('roam',
	{ mac: 'aa:bb:cc:dd:ee:01', wan: 'WAN0', lan: 'lan', pref: '19000', table: '10000' }) ]);

check('and a device already followed, whatever spelling it arrives in',
	plan.plan({ id: 'other', mac: 'AA-BB-CC-DD-EE-01', wan: 'WAN0', pref: 19001 },
		ctxOf(byMac, {})).ok, false);

// A section switched off or refused claims nothing - the reader skips both - so
// counting them here refused what the write accepts.
let offSection = snapOf([ directOf('desk', { enabled: '0' }) ]);
check('an address a switched-off binding names is free',
	plan.plan({ id: 'other', ip: '192.0.2.40', wan: 'WAN0', pref: 19001 },
		ctxOf(offSection, {})).ok, true);

// And the one in front of us is asked the same question. A binding created
// switched off, on an address another binding follows, was refused by the check
// and written by the write.
check('a binding being created switched off claims nothing either',
	plan.plan({ id: 'other', ip: '192.0.2.40', wan: 'WAN0', pref: 19001, enabled: false },
		ctxOf(held, {})).ok, true);

// =========================================================================
// when_down, which an edit carries forward
// =========================================================================

check('a third answer is refused',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', when_down: 'drop' },
		ctxOf(empty, {})).ok, false);

// A section can hold a word the reader refuses - a hand-edited `option when_down
// 'drop'` is exactly the section somebody opens to repair - so an edit that said
// nothing about the field was checked as though the field were empty, answered
// "nothing to refuse", and the write committed that word back to flash.
let dropping = snapOf([ directOf('desk', { when_down: 'drop' }) ]);
let carried = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(dropping, {}));
check('and so is one the section is already carrying', carried.ok, false);
says('naming the word', on(carried, 'when_down'), /when_down drop is neither hold nor fallback/);

check('absent on a new binding means hold',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})).section.whenDown, 'hold');
check('and an edit keeps what the section holds',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' },
		ctxOf(snapOf([ directOf('desk', { when_down: 'fallback' }) ]), {})).section.whenDown, 'fallback');

// =========================================================================
// The WAN
// =========================================================================

check('a call with no WAN is refused',
	plan.plan({ id: 'desk', ip: '192.0.2.40' }, ctxOf(empty, {})).ok, false);

let deviceName = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'eth1.101' }, ctxOf(empty, {}));
check('a device-shaped name is refused on its form alone', deviceName.ok, false);
says('before the router is consulted at all', on(deviceName, 'wan'), /not a UCI interface name/);

let unknown = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'wan9' }, ctxOf(empty, {}));
check('a name netifd does not know is refused', unknown.ok, false);
says('naming what it wants instead', on(unknown, 'wan'), /wan, wan2/);

// The refusal that exists because a router lost a whole subnet: `bind` took the
// name on trust, found no `option ip4table`, and wrote one - and the name was a
// LAN, whose connected route then moved out of main.
let ownLan = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'lan' }, ctxOf(empty, {}));
check('binding out through one of this router\'s own LANs is refused', ownLan.ok, false);
says('with the consequence named', on(ownLan, 'wan'), /cut it off from everything else on this router/);

// A router netifd did not answer for is weighed on its numbers only.
let silent = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 10000 },
	ctxOf(empty, { live: null, view: null }));
says('a silent netifd is said once, about the whole router',
	on(silent, 'router'), /only the numbers were checked/);
check('and the call is not refused for it', silent.ok, true);

// An interface this router cannot place either way is a warning and not a
// refusal: refusing on `unclear` breaks bindings on routers this has no
// argument with.
let unclear = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN1' }, ctxOf(empty, {
	view: { byName: {
		lan: view.byName.lan,
		WAN1: verdictOf('WAN1', 'unclear', '203.0.113.128/25', {})
	} }
}));
check('an interface the router cannot place is allowed', unclear.ok, true);
says('and said out loud', on(unclear, 'wan'), /cannot tell which side WAN1 is on/);

// =========================================================================
// The table: sent, the section's own, netifd's, the file's, the pool's, a band
// =========================================================================

check('a number sent is the number stamped',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 10009 }, ctxOf(empty, {})).section.table,
	10009);
check('and it is not written to /etc/config/network',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 10009 },
		ctxOf(empty, {})).allocated.writeTable, false);

// The stamped table belongs to the WAN it was allocated for. An edit that moves
// the binding to another line used to carry it across, so two WANs ended up
// putting their default routes in one table.
check('an edit that stays on its WAN keeps the section\'s number',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' },
		ctxOf(snapOf([ directOf('desk', { table: '10007' }) ]), {})).section.table, 10007);
check('and an edit that moves WAN does not carry it across',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN1' },
		ctxOf(snapOf([ directOf('desk', { table: '10007' }) ]), {})).section.table, 10001);

check('with nothing sent and nothing stamped, netifd answers',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {})).section.table, 10000);

// The file wins over the dump, because an option written and not yet reloaded is
// in the file and not in the dump - and a reader that asked only netifd would
// write a second number over somebody else's.
let inFile = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' },
	ctxOf(empty, { written: 10042 }));
check('a number already in /etc/config/network is the one used', inFile.section.table, 10042);
check('and nothing is written for it', inFile.allocated.writeTable, false);
says('the row says netifd has not read it yet', on(inFile, 'table'), /netifd has not read it yet/);

// The pool derives the number and the pool owns it: nothing is written here.
let member = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' },
	ctxOf(empty, { member: { table: 10120, vlan: 120, pool: { id: 'p1' } } }));
check('a pool member is stamped with the pool\'s own table', member.section.table, 10120);
check('and this write touches nothing', member.allocated.writeTable, false);
says('saying who owns the number', on(member, 'table'), /slot 120 of pool p1/);

// And the band, which is the one case that writes.
let fresh = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' }, ctxOf(empty, {}));
check('a WAN with no table anywhere is given one', fresh.section.table, 9000);
check('which is the one thing the write does to /etc/config/network',
	fresh.allocated.writeTable, true);
check('and the plan says where the number came from', fresh.allocated.tableSource, 'band');
says('promising exactly one netifd reload', on(fresh, 'table'), /with one netifd reload/);

// Everything already spoken for is skipped.
check('a number another interface is using is skipped',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' },
		ctxOf(empty, { taken: { '9000': true, '9001': true } })).section.table, 9002);
check('and so is one inside a PPPoE pool\'s window',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' },
		ctxOf(empty, { windows: [ { id: 'p1', from: 9000, to: 9003 } ] })).section.table, 9004);

// The band and a pool's window configured on top of each other. Sending
// somebody to hand-edit /etc/config/network when the band is sitting on a
// pool's window names a remedy whose obvious numbers put the WAN back on top
// of the pool.
let onPool = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' },
	ctxOf(empty, { blocked: 'wan_table_base 9000 opens 9000-9999, and every number in it is inside a PPPoE pool\'s table window' }));
check('a band sitting entirely on a pool refuses rather than naming a remedy', onPool.ok, false);
says('in the settings\' own words', on(onPool, 'table'), /inside a PPPoE pool's table window/);
check('and nothing is written', onPool.allocated.writeTable, false);

// A dump that failed is not a router with no routing tables.
let noDump = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' },
	ctxOf(empty, { live: null, view: null }));
check('with no dump and nothing in the file, the write refuses', noDump.ok, false);
says('rather than guessing a number', on(noDump, 'table'), /could be one another interface is already using/);

// The three numbers the reader refuses outright, which used to cost two flash
// writes each: the section went in, the read-back turned it away, and a second
// commit took it off again.
check('the router\'s own main table is refused',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 254 }, ctxOf(empty, {})).ok, false);
check('and the local table',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 255 }, ctxOf(empty, {})).ok, false);
check('and a number no routing table can have',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 70000 }, ctxOf(empty, {})).ok, false);

// `-1` is truthy, so every resolution branch above is skipped and none of the
// ceilings would test it unless the one below one did.
let negative = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: -1 }, ctxOf(empty, {}));
check('a negative table is refused', negative.ok, false);
says('as no table at all', on(negative, 'table'), /no table is set, or it is not a number/);

// A WAN's table is never an instance's catch-all, so this only ever fires on a
// typo - and the typo is expensive, because that table holds nothing but
// `unreachable default`.
let catchAll = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', table: 30001 }, ctxOf(empty, {}));
check('an instance\'s catch-all table is refused', catchAll.ok, false);
says('with what would happen named', on(catchAll, 'table'), /every packet from this address would be dropped/);

// =========================================================================
// The priority, which is how a hand-placed binding beats a pool
// =========================================================================

let allocated = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {}));
check('a new binding is given the lowest free number in the band',
	allocated.section.pref, 19000);
check('and the plan says it allocated it', allocated.allocated.prefSource, 'band');
says('promising it keeps the number', on(allocated, 'pref'), /keeps it for as long as the section exists/);

check('every configured binding holds its number, refused and disabled included',
	plan.plan({ id: 'other', ip: '192.0.2.41', wan: 'WAN0' },
		ctxOf(snapOf([ directOf('desk', { enabled: '0' }) ]), {})).section.pref, 19001);

// An edit keeps its priority for as long as the section exists and never
// reaches the allocator. Asked as a create, this named a free number the write
// would not use - and, on a full band, refused an edit `bind` accepts.
check('an edit keeps the number the section carries',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' },
		ctxOf(snapOf([ directOf('desk', { pref: '19500' }) ]), {})).section.pref, 19500);

// A priority somebody sent is written whatever the band says, because the
// reader tests the number and not the band.
let outside = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', pref: 18000 }, ctxOf(empty, {}));
check('a number outside the band is still written', outside.ok, true);
says('with a warning about what will not tidy it up', on(outside, 'pref'), /nothing will ever tidy it up/);

check('but a number the kernel will not take is refused',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', pref: 2147483648 }, ctxOf(empty, {})).ok, false);
check('and one below one',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', pref: -1 }, ctxOf(empty, {})).ok, false);

// The band is the only thing that keeps a binding's rule from being read by an
// instance as one of its own client assignments, found to have no lease behind
// it, and deleted.
let swallowed = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', pref: 20001 }, ctxOf(empty, {}));
check('a number at or above an instance\'s rule_pref_base is refused', swallowed.ok, false);
// Read out of every error rather than off the first finding on the field: a
// number above the band carries the band warning too, and the warning is the
// one `on` would hand back.
says('naming the instance that would eat it', errors(swallowed), /instance office's rule_pref_base 20000/);

let taken = plan.plan({ id: 'other', ip: '192.0.2.41', wan: 'WAN0', pref: 19000 }, ctxOf(held, {}));
check('a number another live binding holds is refused', taken.ok, false);
says('naming it', on(taken, 'pref'), /already binding desk's/);

// A refused section claims no priority, exactly as it claims no target.
let broken = snapOf([ directOf('desk', { table: '254' }) ]);
check('a number a REFUSED section carries is free to send',
	plan.plan({ id: 'other', ip: '192.0.2.41', wan: 'WAN0', pref: 19000 }, ctxOf(broken, {})).ok, true);
check('while the allocator still counts it as taken, because the section still carries it',
	plan.plan({ id: 'other', ip: '192.0.2.41', wan: 'WAN0' }, ctxOf(broken, {})).section.pref, 19001);

// =========================================================================
// The batch, which hands out numbers that are in nobody's file yet
// =========================================================================

let batch = { ids: {}, claimed: {}, targets: {}, shared: {} };

let one = plan.plan({ id: 'a', ip: '192.0.2.41', wan: 'WAN0' }, ctxOf(empty, batch));
let two = plan.plan({ id: 'b', ip: '192.0.2.42', wan: 'WAN0' }, ctxOf(empty, batch));

check('the first entry takes the lowest free priority', one.section.pref, 19000);
check('and the second does not take it again', two.section.pref, 19001);

check('two entries with one name are refused',
	plan.plan({ id: 'a', ip: '192.0.2.43', wan: 'WAN0' }, ctxOf(empty, batch)).ok, false);
check('and two entries following one address',
	plan.plan({ id: 'c', ip: '192.0.2.41', wan: 'WAN0' }, ctxOf(empty, batch)).ok, false);

// Keyed the way the reader keys it, not as it was typed.
let macBatch = { ids: {}, claimed: {}, targets: {}, shared: {} };
plan.plan({ id: 'a', mac: 'aa:bb:cc:dd:ee:01', wan: 'WAN0' }, ctxOf(empty, macBatch));
check('and one device written two ways is one device',
	plan.plan({ id: 'b', mac: 'AA-BB-CC-DD-EE-01', wan: 'WAN0' }, ctxOf(empty, macBatch)).ok, false);

// Two bindings onto two untabled WANs in one call must not be given one table.
let tableBatch = { ids: {}, claimed: {}, targets: {}, shared: {} };
let firstTable = plan.plan({ id: 'a', ip: '192.0.2.41', wan: 'WAN3' }, ctxOf(empty, tableBatch));
let secondTable = plan.plan({ id: 'b', ip: '192.0.2.42', wan: 'WAN3' }, ctxOf(empty, tableBatch));
check('the first untabled WAN in a batch takes a number', firstTable.section.table, 9000);
check('and the second does not take the same one', secondTable.section.table, 9001);

// =========================================================================
// The LAN, decided once and folded in here
// =========================================================================

let refusedLan = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {
	choice: { lan: 'br-lan', inferred: false, level: 'error', detail: 'lan br-lan is not a UCI interface name' }
}));
check('a LAN the decision refuses refuses the call', refusedLan.ok, false);
says('in the decision\'s own words', on(refusedLan, 'lan'), /not a UCI interface name/);

check('a warning about the LAN does not refuse the call',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {
		choice: { lan: 'lan', inferred: false, level: 'warning', detail: 'lan is in no firewall zone' }
	})).ok, true);

// A LAN nobody named is stamped on a NEW binding and left off an existing one:
// a section with no `option lan` is worked out from its address on every pass,
// and freezing that guess into the file on an unrelated edit stops it following.
check('a worked-out LAN is stamped on a new binding',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(empty, {
		choice: { lan: 'lan', inferred: true, level: 'info', detail: 'worked out' }
	})).section.lan, 'lan');
check('and left off an existing one',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' }, ctxOf(held, {
		choice: { lan: 'lan', inferred: true, level: 'info', detail: 'worked out' }
	})).section.lan, '');

// =========================================================================
// moves: the write that brings a refused section back into force
// =========================================================================
//
// In file order. `revb` is a section the reader throws out: it wants a priority
// `revc` holds, and it follows an address `revv` follows. Free the priority and
// `revb` comes alive, claims the address too, and takes it off `revv` - which
// has been reading all along.

let revived = snapOf([
	directOf('revc', { ip: '192.0.2.50', pref: '19940' }),
	directOf('revb', { ip: '192.0.2.51', pref: '19940' }),
	directOf('revv', { ip: '192.0.2.51', pref: '19941' })
]);

check('the section that lost the priority is refused', revived.direct[1].usable, false);
check('so it holds no address either, and the third binding reads', revived.direct[2].usable, true);

let moving = plan.plan({ id: 'revc', ip: '192.0.2.50', wan: 'WAN0', lan: 'lan', pref: 19942 },
	ctxOf(revived, {}));

check('a legal edit of the section that beat it is refused', moving.ok, false);
check('naming exactly one binding that would come off the router', length(moving.moves), 1);
check('which is the one that was reading', moving.moves[0].id, 'revv');
check('and the section that would take it back', moving.moves[0].blame, 'revb');
check('on the claim it would take', moving.moves[0].claim, 'target');
says('the sentence says what would be brought back', errors(moving), /would have brought revb back into force/);
says('and who it would take off the router', errors(moving), /takes binding revv off the router/);

// The other half of the same answer: a write that takes a claim off a
// neighbour DIRECTLY, where the blame names this very section.
let neighbour = snapOf([
	directOf('near', { ip: '192.0.2.60', pref: '19950' }),
	directOf('far', { ip: '192.0.2.61', pref: '19951' })
]);

let stealing = plan.plan({ id: 'near', ip: '192.0.2.60', wan: 'WAN0', lan: 'lan', pref: 19951 },
	ctxOf(neighbour, {}));
check('a write that takes a later section\'s priority is refused', stealing.ok, false);
// By the collision check above and not by the simulation, which is why the
// simulation never runs: a plan that already refuses splices nothing. The
// reader settles a contested priority by FILE ORDER, so this write would have
// TAKEN `far`'s number rather than losing to it - the direction `bind` used to
// answer only after committing to flash, reading the file back and rolling the
// write back, and the one `bind_check` had always refused outright.
says('naming the binding whose number it is', errors(stealing), /already binding far's/);
check('and it predicts no moves, because it never reaches the simulation',
	length(stealing.moves), 0);

// And an edit of that same section that frees NOTHING: it keeps the priority
// `revb` is refused for, so `revb` stays refused and nobody moves. This is the
// case that makes the splice positional - the reader awards a contested
// priority to the section it reaches FIRST, so a simulation that drops this
// section from its own place and appends it at the end lets `revb` reach 19940
// first, revive, and take `revv`'s address, and an ordinary rename is reported
// as a write that takes a binding off the router.
let renamed = plan.plan({ id: 'revc', ip: '192.0.2.50', wan: 'WAN0', lan: 'lan', pref: 19940, name: 'Desk' },
	ctxOf(revived, {}));
check('an edit that frees nothing revives nothing', length(renamed.moves), 0);
check('and that edit is allowed', renamed.ok, true);

// And the ordinary case, which has to stay ordinary: a write that displaces
// nobody predicts nothing.
check('an edit that displaces nobody has no moves',
	length(plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', lan: 'lan' },
		ctxOf(held, {})).moves), 0);
check('and is allowed', plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', lan: 'lan' },
	ctxOf(held, {})).ok, true);

// A section that was ALREADY refused before this write is not this write's
// bystander: it was holding nothing, and nothing this call did broke it.
let alreadyBroken = snapOf([
	directOf('good', { ip: '192.0.2.70', pref: '19960' }),
	directOf('bad', { ip: '192.0.2.71', pref: '19960' })
]);
check('a section refused before the call is not reported as broken by it',
	length(plan.plan({ id: 'good', ip: '192.0.2.70', wan: 'WAN0', lan: 'lan', pref: 19960 },
		ctxOf(alreadyBroken, {})).moves), 0);

// The simulation runs only on a plan that is otherwise good: a section the
// reader would turn away on its own fields would otherwise be spliced in and
// the neighbours it did not displace reported.
check('a refused plan predicts no moves at all',
	length(plan.plan({ id: 'revc', ip: '192.0.2', wan: 'WAN0' }, ctxOf(revived, {})).moves), 0);

// =========================================================================
// The shape of the answer
// =========================================================================

let good = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0', name: 'Front desk' }, ctxOf(empty, {}));

check('a good plan carries the section a write would put in the file', good.section.id, 'desk');
check('with the name it was given', good.section.name, 'Front desk');
check('and it is in force', good.section.enabled, true);
check('a refused plan carries no section at all',
	plan.plan({ id: 'desk', wan: 'WAN0' }, ctxOf(empty, {})).section, null);
check('and a reason, which is the first refusal',
	plan.plan({ id: 'desk', wan: 'WAN0' }, ctxOf(empty, {})).reason,
	'send ip or mac - there is nothing for this binding to follow');

// With several things wrong, the sentence a caller is handed is the FIRST of
// them. A check shows all of them at once on the fields they belong to; a write
// answers with one string, and the last one would send somebody to fix the
// third thing wrong with a call the first thing already turned away.
let several = plan.plan({ id: 'de-sk', wan: 'eth1.101' }, ctxOf(empty, {}));
check('a call with several things wrong shows all of them', length(several.findings) >= 3, true);
says('and the reason is the first of them, not the last',
	several.reason, /is not a name a binding can have here/);
check('a good plan has no reason', good.reason, '');
check('an edit keeps a name the section already has',
	plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN0' },
		ctxOf(snapOf([ directOf('desk', { name: 'Front desk' }) ]), {})).section.name, 'Front desk');

// And the one that matters for the write: a plan refused for ANYTHING writes no
// table. The allocator used to run in the middle, so a call refused a moment
// later for its LAN had already committed a number and reloaded netifd.
let refusedLate = plan.plan({ id: 'desk', ip: '192.0.2.40', wan: 'WAN3' }, ctxOf(empty, {
	choice: { lan: 'br-lan', inferred: false, level: 'error', detail: 'lan br-lan is not a UCI interface name' }
}));
check('a plan refused for its LAN chose a table', refusedLate.allocated.table, 9000);
check('and would write none of it', refusedLate.allocated.writeTable, false);

report();
