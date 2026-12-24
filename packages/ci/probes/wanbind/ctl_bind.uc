// The write path as three controllers, driven rather than read.
//
// `wanbind/ctl/bind.uc`, `ctl/bind_many.uc` and `ctl/bind_check.uc` are T61,
// and `probes/wanbind-service.uc` already drives every sentence the write path
// says through the ubus door. What this file is for is the four things T61
// CHANGED rather than moved:
//
//   the receipt      `ctl/bind.bind` answers what it WROTE - an id, and
//                    whether a pass is already due - and the row a caller reads
//                    is composed at the door. `bindings()` is a read verb that
//                    folds this daemon's own pass rows into what the file says;
//                    a write controller calling it would be reaching up a layer
//                    for a surface's answer.
//   one reading      `ctl/bind.context` is the single reading of the router
//                    that both the check and the write decide from. A check
//                    writes NOTHING - not a section, not a table, not a reload.
//   the rollback     `rawSection`/`putBack` restore what UCI held, not the
//                    record with the defaults filled in: an option the section
//                    did not have stays absent.
//   the guard        `bind`, `bind_many`, `unbind` and `unbind_many` reached no
//                    `guard_arm` at T61, because the deferred ubus request they
//                    needed lived in the method table. T63 resolved that (O109):
//                    they arm when asked, through the door, and never when told
//                    `off`. `probes/wanbind/ctl_flush.uc` holds the whole
//                    arming list; the block below holds these four.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';
import * as uciLib from 'uci';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as ubusView from 'bm.wanbind.view.ubus';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as bindManyCtl from 'bm.wanbind.ctl.bind_many';
import * as bindCheckCtl from 'bm.wanbind.ctl.bind_check';

import { check, report, says } from 'probe';

const methods = ubusView.table();

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// ----------------------------------------------------------------- the router

function lanEntry(name, device, addr, table) {
	let entry = {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 4000,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	return entry;
};

function wanEntry(name, device, addr, table) {
	let entry = {
		interface: name,
		proto: 'dhcp',
		device: device,
		l3_device: device,
		up: true,
		uptime: 900,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		entry.ip4table = sprintf('%d', table);

	return entry;
};

let router = [
	lanEntry('lan', 'eth1', '192.0.2.1', 10004),
	wanEntry('WAN0', 'eth2', '203.0.113.10', 10000),
	wanEntry('WAN1', 'eth3', '203.0.113.20', 10001),
	// Up, healthy, and with NO routing table of its own. It is what makes the
	// "a check writes nothing" block below say anything: a check against a WAN
	// that already has one never reaches the allocator, so the claim would be
	// true for a reason that has nothing to do with the check.
	wanEntry('WAN2', 'eth4', '203.0.113.30', 0)
];

// A ubus connection that counts what it was asked. `guardCalls` is the one
// that matters most here: it is how "no verb arms a guard" stops being a
// sentence in a header and becomes something that goes red.
let calls = { dump: 0, reload: 0, guard: 0, other: 0 };

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump') {
			calls.dump++;
			return { interface: router };
		}

		if (object == 'network' && method == 'reload') {
			calls.reload++;
			return {};
		}

		if (object == 'bm.agent' && method == 'guard_arm') {
			calls.guard++;
			return { ok: true };
		}

		calls.other++;
		return null;
	}
};

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'eth1');
uci.set('network', 'lan', 'ipaddr', '192.0.2.1');

for (let i = 0; i < 3; i++) {
	let name = sprintf('WAN%d', i);

	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'dhcp');
	uci.set('network', name, 'device', sprintf('eth%d', i + 2));

	// WAN2 is deliberately without one - see the router above.
	if (i < 2)
		uci.set('network', name, 'ip4table', sprintf('%d', 10000 + i));
}

uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'WAN0', 'WAN1', 'WAN2' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');
uci.set(PACKAGE, 'main', 'direct_pref_base', '19000');

seed('/tmp/dhcp.leases', '0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n');

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();

// =========================================================================
// THE CHECK WRITES NOTHING

// A surface puts Save behind this answer, so it has to be the answer `bind`
// would give - and it has to be free of consequences, because a page asks it on
// every keystroke. Before T56 there were two readings of the router for these
// two calls and they drifted; T61 is the shape that keeps them one, so what is
// asserted here is that the CHECK half of it touches nothing.
uciLib.resetCounters();
calls = { dump: 0, reload: 0, guard: 0, other: 0 };

// Against WAN2, which has NO routing table: the plan therefore chooses one,
// and choosing one is the step that would write `option ip4table` and reload
// netifd if this half of the pair ever did what the other half does.
let told = bindCheckCtl.bindCheck({ id: 'desk', ip: '192.0.2.40', wan: 'WAN2', lan: 'lan' });

check('a check answers', type(told.ok), 'bool');
check('and it passes on a binding this router can make', told.ok, true);
check('it commits nothing at all', uciLib.commitsAll(), 0);
check('and asks netifd for no reload', calls.reload, 0);
check('and arms no guard', calls.guard, 0);
check('the section it was asked about was not created',
	uci.get(PACKAGE, 'desk'), null);
check('and the WAN it named was not given a routing table either',
	uci.get('network', 'WAN2', 'ip4table'), null);

// The four writes are `(args, done, caller)` since T63. Driven here directly,
// they are handed what an in-process caller hands them - a `done` that keeps
// the answer and a synchronous caller over this bus - so a write that arms
// answers inline rather than into a callback nothing here is waiting on.
function direct(fn, args) {
	let held = null;

	fn(args, (answer) => {
		held = answer;
		return answer;
	}, (object, verb, sent, cb) => cb(bus.call(object, verb, sent)));

	return held;
};

// =========================================================================
// THE RECEIPT IS COMPOSED AT THE DOOR

// `ctl/bind` answers what it WROTE. The row a caller reads comes from
// `bindings()`, which folds this daemon's own pass rows into what the file
// says - a surface's question, and T63's file. A write controller that called
// it would be reaching up a layer for a receipt.
let wrote = direct(bindCtl.bind, { id: 'desk', ip: '192.0.2.40', wan: 'WAN0', lan: 'lan',
	name: 'Front desk' });

check('the controller wrote the binding', wrote.ok, true);
check('and says which one', wrote.id, 'desk');
check('and hands back no row - that is the door-s to compose',
	exists(wrote, 'binding'), false);

check('the section is in the file', uci.get(PACKAGE, 'desk', 'ip'), '192.0.2.40');
check('as a binding and not an instance', uci.get(PACKAGE, 'desk'), 'direct');
check('with a priority out of the band', uci.get(PACKAGE, 'desk', 'pref'), '19000');
check('and the table netifd named for that WAN', uci.get(PACKAGE, 'desk', 'table'), '10000');

// And the door, which composes the same reply it always did.
let reply = ubusView.call('bind', { id: 'desk2', ip: '192.0.2.42', wan: 'WAN1', lan: 'lan' });

check('the ubus door answers ok', reply.ok, true);
check('and carries the row a surface draws', type(reply.binding), 'object');
check('which names the binding', reply.binding.id, 'desk2');
check('and the WAN it leaves by', reply.binding.wan, 'WAN1');

// =========================================================================
// THE FOUR WRITES ARM WHEN ASKED - O109, resolved at T63

// T61 asserted the opposite here, and said the day it changed would be a red
// run rather than a silent one. It changed at T63: the method table hands the
// request down and every arming verb is `(args, done, caller)`. So: asked for a
// guard through the door, each of the four reaches `guard_arm` once; told `off`,
// none of them does.
calls = { dump: 0, reload: 0, guard: 0, other: 0 };

let armedBind = ubusView.call('bind', { id: 'guarded', ip: '192.0.2.43', wan: 'WAN0', lan: 'lan', guard: 'arm' });

check('bind asked for a guard through the door reaches guard_arm', calls.guard, 1);
check('and its reply carries the guard record', (type(armedBind.guard) == 'object') ? armedBind.guard.armed : null, true);

ubusView.call('bind_many', { bindings: [ { id: 'g2', ip: '192.0.2.44', wan: 'WAN0', lan: 'lan' } ], guard: 'arm' });
ubusView.call('unbind', { id: 'guarded', guard: 'arm' });
ubusView.call('unbind_many', { ids: [ 'g2' ], guard: 'arm' });

check('and so do bind_many, unbind and unbind_many', calls.guard, 4);

ubusView.call('bind', { id: 'quiet', ip: '192.0.2.45', wan: 'WAN0', lan: 'lan', guard: 'off' });
ubusView.call('unbind', { id: 'quiet', guard: 'off' });

check('none of the four write verbs reaches guard_arm when told off', calls.guard, 4);

// =========================================================================
// THE ROLLBACK PUTS BACK WHAT UCI HELD

// Raw options, not the record with the defaults filled in. A section restored
// from the record comes back carrying an `option when_down 'fallback'` this
// daemon invented on the way past - a section that reads the same today and
// differently the day a default moves.
uci.set(PACKAGE, 'byhand', 'direct');
uci.set(PACKAGE, 'byhand', 'ip', '192.0.2.50');
uci.set(PACKAGE, 'byhand', 'wan', 'WAN0');
uci.set(PACKAGE, 'byhand', 'lan', 'lan');
uci.set(PACKAGE, 'byhand', 'pref', '19005');
uci.set(PACKAGE, 'byhand', 'table', '10000');
uci.commit(PACKAGE);

check('the hand-written section has no when_down',
	uci.get(PACKAGE, 'byhand', 'when_down'), null);

let raw = bindCtl.rawSection('byhand');

check('the raw read answers the options that are there', raw.ip, '192.0.2.50');
check('and carries the section type, which is what putBack restores it as',
	raw['.type'], 'direct');
check('and does NOT carry a when_down the section never had',
	exists(raw, 'when_down'), false);

// An edit that adds a field, then the raw section put back.
let editor = bindCtl.rawSection('byhand');

uci.set(PACKAGE, 'byhand', 'when_down', 'hold');
uci.set(PACKAGE, 'byhand', 'name', 'Invented');
uci.commit(PACKAGE);

check('the edit is in the file', uci.get(PACKAGE, 'byhand', 'when_down'), 'hold');

bindCtl.restore('byhand', editor);

check('the restore took the option the edit added back out',
	uci.get(PACKAGE, 'byhand', 'when_down'), null);
check('and the one it invented', uci.get(PACKAGE, 'byhand', 'name'), null);
check('while the options the section really had are still there',
	uci.get(PACKAGE, 'byhand', 'ip'), '192.0.2.50');
check('and it is still a binding', uci.get(PACKAGE, 'byhand'), 'direct');

// The correct undo of a refused CREATE is the delete.
let made = bindCtl.rawSection('nosuch');

check('a section that is not there reads as nothing', made, null);

uci.set(PACKAGE, 'ghost', 'direct');
uci.set(PACKAGE, 'ghost', 'ip', '192.0.2.60');
uci.commit(PACKAGE);

bindCtl.restore('ghost', null);

check('restoring a create that was refused deletes the section',
	uci.get(PACKAGE, 'ghost'), null);

// =========================================================================
// A BATCH IS ONE COMMIT

// Five hundred sections as five hundred `bind` calls would be five hundred
// commits to flash and five hundred full passes over the same band.
uciLib.resetCounters();
calls = { dump: 0, reload: 0, guard: 0, other: 0 };

let batch = direct(bindManyCtl.bindMany, { bindings: [
	{ id: 'b1', ip: '192.0.2.71', wan: 'WAN0', lan: 'lan' },
	{ id: 'b2', ip: '192.0.2.72', wan: 'WAN0', lan: 'lan' },
	{ id: 'b3', ip: '192.0.2.73', wan: 'WAN1', lan: 'lan' },
	{ id: 'b4', ip: '192.0.2.74', wan: 'WAN1', lan: 'lan' }
] });

check('the batch was written', batch.ok, true);
check('all four of them', batch.written, 4);
check('and none refused', batch.refused, 0);
check('in ONE commit of bm_wanbind, not one per entry',
	uciLib.commits(PACKAGE), 1);

check('every section is in the file', uci.get(PACKAGE, 'b1', 'ip'), '192.0.2.71');
check('and the last one too', uci.get(PACKAGE, 'b4', 'ip'), '192.0.2.74');
check('each with a priority of its own',
	uci.get(PACKAGE, 'b1', 'pref') != uci.get(PACKAGE, 'b2', 'pref'), true);

// An entry the reader refuses is refused and the rest are still written - and
// the refusal is per entry rather than per batch, because a module handing over
// five hundred records must not lose four hundred and ninety-nine of them to
// one bad row.
let mixed = direct(bindManyCtl.bindMany, { bindings: [
	{ id: 'good', ip: '192.0.2.81', wan: 'WAN0', lan: 'lan' },
	{ id: 'BAD NAME', ip: '192.0.2.82', wan: 'WAN0', lan: 'lan' }
] });

check('a batch with one bad entry still writes the good one', mixed.written, 1);
check('and reports the other refused', mixed.refused, 1);
check('the good one is in the file', uci.get(PACKAGE, 'good', 'ip'), '192.0.2.81');

let refusedRow = null;

for (let one in mixed.results) {
	if (!one.ok)
		refusedRow = one;
}

check('the refusal is reported per entry', refusedRow != null, true);
check('with a sentence rather than a flag', length(refusedRow.reason) > 0, true);

// =========================================================================
// ONE READING, TWO ANSWERS

// The check and the write decide from `ctl/bind.context`, which is the single
// reading of the router. A refusal the check shows is the refusal the write
// gives - that is T56's promise and T61 is where the two halves became two
// files that share it.
let bad = { id: 'onlan', ip: '192.0.2.90', wan: 'lan', lan: 'lan' };

let checked = bindCheckCtl.bindCheck(bad);
let attempted = direct(bindCtl.bind, bad);

check('the check refuses a binding that leaves by a LAN', checked.ok, false);
check('and the write refuses it too', attempted.ok, false);
check('and wrote nothing', uci.get(PACKAGE, 'onlan'), null);

let said = '';

for (let one in checked.findings) {
	if (one.level == 'error')
		said = said + '\n' + one.detail;
}

check('the check had already shown the sentence the write gives',
	index(said, attempted.reason) >= 0, true);

report();
