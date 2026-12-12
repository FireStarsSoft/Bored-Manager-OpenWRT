// The one WAN-table allocator, and the thing its reload does not tell anybody.
//
// `bm/wanbind/ctl/tables.uc` is the only place `option ip4table` is written
// since T59. Two files wrote it before - `prepare.ensureWanTable` for a batch
// and for an instance's pool, `service.writeWanTable` for `bind` - and they
// disagreed about a PPPoE pool's members, which is how two WANs end up in one
// routing table and one binding's traffic leaves by another's port.
//
// WHAT THIS FILE IS EVIDENCE FOR
//
//   1. The netifd read-back [N2]. The bus below applies a `network reload` the
//      way netifd applies a `reload_ip` - the effect happens and NOTHING is
//      notified - so a caller that only subscribed would wait for ever. The
//      allocator asks `network.interface.<wan> status` afterwards and folds the
//      answer into the facts list the pass is walking, and that is asserted by
//      reading the list, not by counting the call.
//   2. The refusals, in the order they are made: a LAN, then a section that is
//      not there, then a number somebody else chose.
//   3. The deferral: a batch writes, commits once, reloads once and reads back
//      once per stamped WAN - never once per binding.
//
// WHAT IT IS NOT EVIDENCE FOR
//
//   Nothing here proves netifd behaves this way. That `reload_ip` emits no
//   event is `netifd-src/interface.c:1364-1370, 1390-1397` read against
//   `interface.c:252, :763`, cited in the file's header; the bus below is
//   written to match that reading, so this probe proves the daemon copes with
//   it, not that it is true.

import * as fakeUci from 'uci';

import * as tableCtl from 'bm.wanbind.ctl.tables';
import * as wansModel from 'bm.wanbind.model.wans';
import * as tables from 'bm.model.tables';
import * as log from 'bm.lib.log';

import { check, report, says } from 'probe';

log.capture();

let seed = fakeUci.cursor();

// ------------------------------------------------------------ the router

seed.set('network', 'lan', 'interface');
seed.set('network', 'lan', 'proto', 'static');

seed.set('network', 'wan', 'interface');
seed.set('network', 'wan', 'proto', 'dhcp');
seed.set('network', 'wan', 'ip4table', '9000');

seed.set('network', 'wan2', 'interface');
seed.set('network', 'wan2', 'proto', 'dhcp');

seed.set('network', 'wan3', 'interface');
seed.set('network', 'wan3', 'proto', 'dhcp');

// A PPPoE pool, so the allocator's "a member takes the pool's number" road is
// reachable with a real /etc/config/bm_pppoe rather than a hand-made list.
seed.set('network', 'f0101', 'interface');
seed.set('network', 'f0101', 'proto', 'pppoe');

seed.set('bm_pppoe', 'f0', 'pool');
seed.set('bm_pppoe', 'f0', 'prefix', 'f0');
seed.set('bm_pppoe', 'f0', 'table_base', '10000');

seed.commit('network');
seed.commit('bm_pppoe');

// ------------------------------------------------------------- the bus
//
// netifd, as far as this file is concerned: it holds its own idea of each
// interface, a `network reload` re-reads /etc/config/network into it, and
// NOTHING is sent to anybody when that happens. `status` is the only way to
// find out.

let calls = { reload: 0, status: 0, other: 0 };
let known = { wan: 9000, wan2: null, wan3: null, f0101: null };
let statusAnswers = true;

let bus = {
	call: (object, method, args) => {
		if (object == 'network' && method == 'reload') {
			calls.reload++;

			// The silent re-apply. Every section's `option ip4table` becomes
			// netifd's view of that interface, and not one notify is sent.
			for (let name in keys(known)) {
				let said = seed.get('network', name, 'ip4table');
				known[name] = (said == null) ? null : int('' + said);
			}

			return {};
		}

		if (substr(object, 0, 18) == 'network.interface.' && method == 'status') {
			calls.status++;

			if (!statusAnswers)
				die('ubus call timed out');

			let name = substr(object, 18);

			return {
				up: true,
				proto: 'dhcp',
				device: 'eth-' + name,
				uptime: 600,
				ip4table: known[name],
				'ipv4-address': [ { address: '203.0.113.9', mask: 24 } ]
			};
		}

		calls.other++;
		return null;
	}
};

function facts() {
	return [
		wansModel.normalise({ up: true, proto: 'dhcp', device: 'eth-wan', uptime: 600,
			ip4table: 9000, 'ipv4-address': [ { address: '203.0.113.1', mask: 24 } ] }, 'wan'),
		wansModel.normalise({ up: true, proto: 'dhcp', device: 'eth-wan2', uptime: 600,
			'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ] }, 'wan2')
	];
}

function entry(list, name) {
	for (let one in list) {
		if (one.name == name)
			return one;
	}

	return null;
}

// ==========================================================================
// The reload nobody hears about.

let live = facts();

check('netifd has not been told about wan2 yet', entry(live, 'wan2').table, null);
check('so every reader calls it a warning, which is the row saying "no table"',
	wansModel.state(entry(live, 'wan2'), 60), 'warning');

calls = { reload: 0, status: 0, other: 0 };

let first = tableCtl.allocateWanTable('wan2', {
	uci: seed,
	stamped: 0,
	taken: { '9000': true },
	whose: 'this binding',
	bus: bus,
	facts: live
});

check('the WAN was given a table', first.ok, true);
check('and it is a new one', first.wrote, true);
check('from the band, above the number already taken', first.table, 9001);
check('the file says so', '' + seed.get('network', 'wan2', 'ip4table'), '9001');

check('netifd was asked to re-read the file exactly once', calls.reload, 1);
check('and asked about the one interface that changed', calls.status, 1);

// THE ASSERTION THIS FILE EXISTS FOR. Nothing notified anybody; the facts are
// right because they were read back.
check('the facts the pass is walking now carry the number that was stamped',
	entry(live, 'wan2').table, 9001);
check('so the same reader no longer calls it a warning',
	wansModel.state(entry(live, 'wan2'), 60), 'available');

// And the counter-vector: without the read-back the list is what it was. This
// is the same write with the fold suppressed, which is the state the daemon was
// in before T59 - the number is in the file and in netifd, and the pass cannot
// see it.
let blind = facts();
known.wan3 = null;

let unfolded = tableCtl.allocateWanTable('wan3', {
	uci: seed, stamped: 0, taken: { '9000': true, '9001': true },
	whose: 'this binding', bus: bus
});

check('a caller that hands in no facts still gets its table', unfolded.table, 9002);
check('and the list it did not hand in is untouched, which is the old behaviour',
	entry(blind, 'wan2').table, null);

// ==========================================================================
// A status call that does not come back leaves the facts alone.
//
// `read:false` is "nobody answered", and it is NOT "no table": the number is
// committed, and writing null over the facts would make every surface say the
// binding has nowhere to go on a router where it does.

seed.delete('network', 'wan2', 'ip4table');
seed.commit('network');
live = facts();
statusAnswers = false;
calls = { reload: 0, status: 0, other: 0 };

let quiet = tableCtl.allocateWanTable('wan2', {
	uci: seed, stamped: 0, taken: { '9000': true }, whose: 'this binding',
	bus: bus, facts: live
});

check('the write still happened', quiet.ok, true);
check('and the reload was still asked for', calls.reload, 1);
check('netifd was asked and did not answer', calls.status, 1);
check('the table in the facts is still the null it was', entry(live, 'wan2').table, null);
// And the entry is still the ENTRY. `table` being null proves nothing on its
// own here - it was null before the write too - so what is asserted is that the
// record netifd never answered about was left whole, rather than replaced by a
// stub the failed read invented.
check('and the facts were left exactly as they were, not written null over',
	sprintf('%s|%d', entry(live, 'wan2').device ?? '', entry(live, 'wan2').uptime ?? 0),
	'eth-wan2|600');

statusAnswers = true;

// ==========================================================================
// The three refusals, in the order the allocator makes them.

seed.delete('network', 'wan2', 'ip4table');
seed.commit('network');

let verdicts = {
	lan: { role: 'lan', zone: 'lan', cidr: '10.9.0.0/24', device: 'br-lan',
		lanEvidence: [ 'dnsmasq serves it' ] },
	wan2: { role: 'wan', zone: 'wan', cidr: '', device: 'eth-wan2', lanEvidence: [] }
};

calls = { reload: 0, status: 0, other: 0 };

let onLan = tableCtl.allocateWanTable('lan', {
	uci: seed, stamped: 0, taken: {}, whose: 'this binding',
	verdicts: verdicts, bus: bus, facts: live
});

check('a LAN is refused', onLan.ok, false);
says('and told why in the router own words', onLan.reason, /own LANs, because dnsmasq serves it/);
check('nothing was written', seed.get('network', 'lan', 'ip4table'), null);
check('and netifd was never asked to reload for it', calls.reload, 0);

// The guard is at the WRITE, so it refuses a caller that never made the check
// itself - which is what `prepareInstance` was until T59.
check('a verdict nobody handed in is not a refusal, because netifd being busy is not a verdict',
	tableCtl.allocateWanTable('wan2', {
		uci: seed, stamped: 0, taken: {}, whose: 'this binding', commit: false
	}).ok, true);

seed.revert('network');

let missing = tableCtl.allocateWanTable('nosuch', {
	uci: seed, stamped: 0, taken: {}, whose: 'this binding', verdicts: verdicts
});

check('a section that is not there is refused', missing.ok, false);
says('by name', missing.reason, /no section called nosuch/);

let clash = tableCtl.allocateWanTable('wan', {
	uci: seed, stamped: 7777, taken: {}, whose: 'binding desk1', verdicts: verdicts
});

check('a WAN already carrying somebody else number is refused', clash.ok, false);
check('and the number in the file is what is reported back', clash.table, 9000);
says('with both sides named', clash.reason, /already puts its routes in table 9000 and binding desk1 is stamped with 7777/);
check('and it is still 9000', '' + seed.get('network', 'wan', 'ip4table'), '9000');

check('a WAN that already has the right number is not a write',
	tableCtl.allocateWanTable('wan', {
		uci: seed, stamped: 9000, taken: {}, whose: 'this binding'
	}).wrote, false);

// ==========================================================================
// A pool member takes the pool's number, which is the disagreement T59 closes.

let pooled = tableCtl.allocateWanTable('f0101', {
	uci: seed, stamped: 0, taken: {}, whose: 'this binding', commit: false
});

check('a PPPoE pool member is numbered by its pool', pooled.table, 10101);
check('and not out of the WAN band', pooled.table != tables.WAN_TABLE_BASE_DEFAULT, true);

seed.revert('network');

// ==========================================================================
// The deferral: one reload and one read-back per BATCH, not per binding.

// Both WANs put back to having no table of their own. `seed.revert` is not
// enough and that is the fake's own deviation 1, written down in
// `probes/api/firewall.uc`: its store is shared and a `set` lands in it at
// once, so there are no delta records for a revert to throw away.
seed.delete('network', 'wan2', 'ip4table');
seed.delete('network', 'wan3', 'ip4table');
seed.commit('network');

check('wan2 starts this section with no table', seed.get('network', 'wan2', 'ip4table'), null);
check('and neither does wan3', seed.get('network', 'wan3', 'ip4table'), null);

live = facts();
calls = { reload: 0, status: 0, other: 0 };
let taken = { '9000': true };
let stamped = [];

for (let name in [ 'wan2', 'wan3' ]) {
	let one = tableCtl.allocateWanTable(name, {
		uci: seed, stamped: 0, taken: taken, whose: 'this binding',
		commit: false, bus: bus, facts: live
	});

	if (one.wrote)
		push(stamped, name);
}

check('both were stamped', length(stamped), 2);
check('and they were given different numbers', length(keys(taken)), 3);
check('nothing was reloaded while the batch was still writing', calls.reload, 0);
check('and nothing was read back either', calls.status, 0);

seed.commit('network');

let applied = tableCtl.applyTableWrites(stamped, { bus: bus, facts: live });

check('one reload for the batch', calls.reload, 1);
check('and one status call per WAN that was stamped', calls.status, 2);
check('both answered', applied.read, 2);
check('the second WAN is in the facts even though it was not in the list before',
	entry(live, 'wan3') != null, true);
check('carrying the number it was given', entry(live, 'wan3').table, 9002);

// A distinct store is not the canonical store status() already updated.
// Both its list and named allocator view must see the silent table readback.
let indexed = wansModel.store();
wansModel.setList(indexed, facts(), 'dump');
wansModel.setComplete(indexed, true);
check('distinct indexed facts start with the old absent table', wansModel.entry(indexed, 'wan2').table, null);
check('readback into a distinct store answers', tableCtl.readBackTable('wan2', { bus: bus, facts: indexed }).read, true);
check('readback replaces its named table too', wansModel.entry(indexed, 'wan2').table, 9001);
check('the list agrees with its named view', entry(indexed.list, 'wan2').table, 9001);
tableCtl.readBackTable('wan3', { bus: bus, facts: indexed });
check('readback inserts a previously absent name in the index', wansModel.entry(indexed, 'wan3').table, 9002);
check('and in the same list', entry(indexed.list, 'wan3').table, 9002);

// A settled router stamps nothing, and then this costs nothing at all.
calls = { reload: 0, status: 0, other: 0 };
let nothing = tableCtl.applyTableWrites([], { bus: bus, facts: live });

check('an empty batch still reloads, because the caller said a write landed',
	nothing.reloaded, true);
check('but asks netifd about nobody', calls.status, 0);

// ==========================================================================
// No bus is not a silent success.

let noBus = tableCtl.applyTableWrites([ 'wan2' ], { facts: live });

check('without a bus the reload is refused', noBus.ok, false);
says('and says the tables are not in force yet', noBus.reason, /not in force yet/);

// ==========================================================================
// The fold itself, which is `model/wans.foldInto` and is why it is in the model.

let list = facts();

check('folding a name that is there replaces it',
	wansModel.foldInto(list, wansModel.normalise({ up: true, ip4table: 4242 }, 'wan')), true);
check('and the list did not grow', length(list), 2);
check('while the entry carries the new number', entry(list, 'wan').table, 4242);

check('folding a name that is not there appends it',
	wansModel.foldInto(list, wansModel.normalise({ up: true, ip4table: 1 }, 'newcomer')), true);
check('so the list grew by one', length(list), 3);

check('a fold of nothing is refused rather than pushed', wansModel.foldInto(list, null), false);
check('and so is a fold of an entry with no name',
	wansModel.foldInto(list, { table: 5 }), false);
check('the list is still three', length(list), 3);

report();
