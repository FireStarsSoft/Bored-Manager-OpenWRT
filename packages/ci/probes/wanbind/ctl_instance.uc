// The instance write path as two controllers, driven rather than read.
//
// `wanbind/ctl/instance_findings.uc` and `ctl/instance_set.uc` are T62, and
// `probes/wanbind-service.uc` already drives every finding sentence through the
// ubus door. What this file is for is the five things T62 has to keep TRUE
// rather than merely move:
//
//   one reading      `instance_check` and `instance_set` decide off ONE
//                    `context()`. A check writes nothing, and a spec the check
//                    refuses is a spec the write refuses with the same findings.
//   the eight steps  flush-if-moved BEFORE the write, read-back, rebuild,
//                    prepare, pass, verify - asserted at the moment the section
//                    is committed, which is the only moment the order shows.
//   restore in place a write the reader refuses is put back where it was and as
//                    UCI held it; a refused create is deleted.
//   whileRunning     an error about running is a warning on a section written
//                    switched off, and an error the reader itself would raise
//                    is not.
//   in-process       `instance_delete` needs no daemon [B15]: run with an empty
//                    registry it leaves the same kernel and the same files as
//                    the daemon's own delete.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';
import * as fakeUci from 'uci';

import * as cfg from 'bm.wanbind.ctl.config';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as ubusView from 'bm.wanbind.view.ubus';
import * as seats from 'bm.wanbind.ctl.seats';
import * as findingsCtl from 'bm.wanbind.ctl.instance_findings';
import * as setCtl from 'bm.wanbind.ctl.instance_set';

import { check, report, says } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// ----------------------------------------------------------------- the router

function entry(name, proto, device, addr, table, uptime) {
	let one = {
		interface: name,
		proto: proto,
		device: device,
		l3_device: device,
		up: true,
		uptime: uptime,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		one.ip4table = sprintf('%d', table);

	return one;
};

let router = [
	entry('lan', 'static', 'eth1', '192.0.2.1', 0, 4000),
	entry('guest', 'static', 'eth6', '198.18.20.1', 0, 4000),
	entry('lab', 'static', 'eth7', '198.51.100.1', 0, 4000),
	entry('wan', 'dhcp', 'eth2', '203.0.113.10', 0, 900),
	entry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101, 900),
	entry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102, 900),
	entry('g1', 'dhcp', 'eth5.201', '100.64.2.3', 10201, 900),
	entry('h1', 'dhcp', 'eth8.301', '100.64.3.3', 10301, 900)
];

// A connection that counts what a check must never cause: a netifd reload is a
// table written, and `bm.agent guard_arm` is a snapshot taken.
let calls = { reload: 0, guard: 0 };

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return { interface: router };

		if (object == 'network' && method == 'reload') {
			calls.reload++;
			return {};
		}

		if (object == 'bm.agent') {
			calls.guard++;
			return { ok: true };
		}

		return null;
	}
};

// The uplink: the main table's default leaves by eth2, which is what settles
// `wan` as a way out and every other interface here as a LAN or a pool WAN.
rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

for (let one in router) {
	uci.set('network', one.interface, 'interface');
	uci.set('network', one.interface, 'proto', one.proto);
	uci.set('network', one.interface, 'device', one.device);

	if (one.ip4table)
		uci.set('network', one.interface, 'ip4table', one.ip4table);
}

// THE GUARD POLICY, PINNED - see `packages/ci/probes/pppoe/ctl_pools.uc` for
// the same line and the same reason: from 3.0.0 an unset option means `auto`,
// and `instance_set` is on the arming list, so without this every write below
// would defer on a bus this fixture does not answer.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'off');

uci.set('network', 'wan', 'gateway', '203.0.113.1');

for (let name in [ 'lan', 'guest', 'lab' ]) {
	uci.set('dhcp', name, 'dhcp');
	uci.set('dhcp', name, 'interface', name);
	uci.set('dhcp', name, 'limit', '200');
}

uci.set('dhcp', 'dns', 'dnsmasq');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan', 'guest', 'lab' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'g1', 'h1' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');

// Two instances sharing `rule_pref_base` 20000 and catch-all table 253, which is
// the ordinary router - and the arrangement in which a flush that cannot tell
// one instance's rules from the other's takes the sibling's clients with it.
uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth4');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'home', 'catch_all_table', '253');

uci.set(PACKAGE, 'guests', 'instance');
uci.set(PACKAGE, 'guests', 'lan', 'guest');
uci.set(PACKAGE, 'guests', 'carrier', 'eth5');
uci.set(PACKAGE, 'guests', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'guests', 'catch_all_pref', '30001');
uci.set(PACKAGE, 'guests', 'catch_all_table', '253');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 one *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.51 two *\n' +
	'0 bb:bb:cc:dd:ee:01 198.18.20.50 visitor *\n');

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

// ----------------------------------------------------------------- witnesses

function rulesAt(pref) {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority == pref)
			n++;
	}

	return n;
};

function clientRules(prefix) {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority < 20000 || one.priority >= 30000)
			continue;

		if (substr('' + one.src, 0, length(prefix)) == prefix)
			n++;
	}

	return n;
};

/** A section's position in the file, which is what `readInstances` settles a
 * collision by - the one thing a delete-and-re-create restore would move. */
function indexOf(id) {
	// `get_all` and not `foreach(pkg, null, ...)`: the shared fake matches a
	// section type exactly, so a walk with no type walks nothing and every
	// section would read as "not in the file".
	let all = uci.get_all(PACKAGE);
	let one = (type(all) == 'object') ? all[id] : null;

	return (type(one) == 'object' && type(one['.index']) == 'int') ? one['.index'] : -1;
};

/** A section's options without UCI's bookkeeping, as one comparable string. */
function optionsOf(id) {
	let all = uci.get_all(PACKAGE, id);

	if (type(all) != 'object')
		return 'null';

	let out = {};

	for (let key in sort(keys(all))) {
		if (substr(key, 0, 1) != '.')
			out[key] = all[key];
	}

	return sprintf('%J', out);
};

function levelOf(findings, label) {
	for (let one in findings) {
		if (one.label == label)
			return one.level;
	}

	return '';
};

check('the router is set up: home has its catch-all on the router', rulesAt(30000), 1);
check('and a client of each of its two leases', clientRules('192.0.2.'), 2);
check('and guests, sharing the band, has its own', clientRules('198.18.20.'), 1);

// ------------------------------------------------ one reading, one decision
//
// Every spec below is asked twice - once as a check and once as a write - and
// the two answers have to be the same decision with the same sentences. The
// write is only allowed to go further than the check did, never to disagree
// with it. And the check, asked alone, must leave the router exactly as it
// found it: not a commit, not a reload, not a rule.

let specs = [
	{ id: 'Bad_Name', lan: 'lab', carrier: 'eth8' },
	{ id: 'nolan', carrier: 'eth8' },
	{ id: 'uplink', lan: 'wan', carrier: 'eth8' },
	{ id: 'twin', lan: 'lan', carrier: 'eth8' },
	{ id: 'twinoff', lan: 'lan', carrier: 'eth8', enabled: false },
	{ id: 'halfrange', lan: 'lab', carrier: 'eth8', range_from: '198.51.100.100' },
	{ id: 'narrow', lan: 'lab', carrier: 'eth8', rule_pref_base: 29990 }
];

let disagreed = [];
let sentencesDiffer = [];
let checkWrote = [];

for (let spec in specs) {
	let rulesBefore = sprintf('%J', rtnl.kernelRules());
	let commitsBefore = fakeUci.commitsAll();
	let reloadsBefore = calls.reload;

	let asked = findingsCtl.instanceCheck(spec);

	if (fakeUci.commitsAll() != commitsBefore || calls.reload != reloadsBefore ||
	    sprintf('%J', rtnl.kernelRules()) != rulesBefore)
		push(checkWrote, spec.id);

	let written = setCtl.instanceSet(spec);
	let refusedAsSpec = (written.ok !== true &&
		(written.reason == 'the spec did not pass validation' || written.reason == asked.reason));

	if (asked.ok !== (written.ok === true) || (!asked.ok && !refusedAsSpec))
		push(disagreed, spec.id);

	if (!asked.ok && sprintf('%J', asked.findings) != sprintf('%J', written.findings))
		push(sentencesDiffer, spec.id);

	// A spec both halves accepted is a section now; this block is about the
	// decision, so the file is put back for the next one.
	if (written.ok === true)
		setCtl.instanceDelete({ id: spec.id });
}

check('a check writes nothing - no commit, no netifd reload, no rule', sprintf('%J', checkWrote), '[ ]');
check('and every spec the check refused, the write refused, and every one it passed, the write took',
	sprintf('%J', disagreed), '[ ]');
check('with the same findings, word for word', sprintf('%J', sentencesDiffer), '[ ]');
check('and the accepted one really was accepted, so the agreement above is not "both refuse everything"',
	findingsCtl.instanceCheck({ id: 'twinoff', lan: 'lan', carrier: 'eth8', enabled: false }).ok, true);
check('nothing refused left a section behind', uci.get(PACKAGE, 'twin'), null);

// ------------------------------------------------------------- whileRunning
//
// An error about what an instance would DO out there is lowered on a section
// written switched off - the Stop that resends a section's own carrier must not
// be refused for it. An error the reader's own `refuse()` raises is not about
// running and is not lowered, or the check answers ok for a section the write
// then commits, fails to read back and rolls back.

let snapNow = cfg.snapshot();

check('pointed at an uplink while in force, the LAN is an error',
	levelOf(findingsCtl.context({ id: 'wr', lan: 'wan', carrier: 'eth8' }, snapNow).findings, 'lan'), 'error');
check('the same LAN on a section written switched off is a warning',
	levelOf(findingsCtl.context({ id: 'wr', lan: 'wan', carrier: 'eth8', enabled: false }, snapNow).findings, 'lan'), 'warning');
check('while an error the reader raises stays an error however the switch is set',
	levelOf(findingsCtl.context({ id: 'wr', lan: 'wan', carrier: '', enabled: false }, snapNow).findings, 'carrier'), 'error');

// ---------------------------------------------------------- the eight steps
//
// `home` moves its catch-all from 30000 to 30500. The rules on the router were
// written at 30000, so they have to come off BEFORE the section says 30500 -
// after it, nothing on the router says whose they were. The commit hook is the
// moment the section changes, so that is where the kernel is read.

let atCommit = null;

fakeUci.onCommit((pkg, text) => {
	if (pkg != PACKAGE || atCommit != null)
		return;

	atCommit = {
		oldFence: rulesAt(30000),
		newFence: rulesAt(30500),
		clients: clientRules('192.0.2.')
	};
});

let guestsFence = rulesAt(30001);
let guestsClients = clientRules('198.18.20.');

let moved = setCtl.instanceSet({ id: 'home', catch_all_pref: 30500 });

fakeUci.onCommit(null);

check('moving the catch-all is taken', moved.ok, true);
check('and says it took rules off first', (type(moved.flushed) == 'int' && moved.flushed >= 1), true);
check('the old fence was off the router when the section was committed',
	(atCommit != null) ? atCommit.oldFence : -1, 0);
check('and so were the clients seated under the old numbers',
	(atCommit != null) ? atCommit.clients : -1, 0);
check('and the new fence was not written yet - the file came first',
	(atCommit != null) ? atCommit.newFence : -1, 0);
check('by the time the call answered, the pass had put the new fence on the router', rulesAt(30500), 1);
check('and seated the clients again', clientRules('192.0.2.'), 2);
check('and nothing is left at the old number', rulesAt(30000), 0);
check('the pass row in the reply is this instance\'s',
	(type(moved.pass) == 'object' && moved.pass != null) ? moved.pass.instance : '', 'home');
check('and verify read the kernel back', moved.read, true);
check('finding every rule it decided on', (type(moved.verified) == 'int' && moved.verified >= 3), true);
check('and none missing', moved.unverified, 0);
check('the registry was rebuilt on the new numbers',
	(seats.get('home') != null) ? seats.get('home').instance.catchAllPref : 0, 30500);
check('a sibling sharing the band and the table kept its fence', rulesAt(30001), guestsFence);
check('and its clients', clientRules('198.18.20.'), guestsClients);

// ------------------------------------------------- stop takes rules off first
//
// `instance_set` with `enabled: false` reaches the flush through a different
// clause from a moved catch-all - `instanceMoves()`'s own `enabled` field,
// not the six fields above - so the same order has to be proved again here:
// the rules come off BEFORE the section says "off", not after. `home` is
// still enabled, at its post-move numbers (catch-all 30500), with its fence
// and clients seated.

let atCommitStop = null;

fakeUci.onCommit((pkg, text) => {
	if (pkg != PACKAGE || atCommitStop != null)
		return;

	atCommitStop = {
		fence: rulesAt(30500),
		clients: clientRules('192.0.2.')
	};
});

let guestsFenceAtStop = rulesAt(30001);
let guestsClientsAtStop = clientRules('198.18.20.');

let stopped = setCtl.instanceSet({ id: 'home', enabled: false });

fakeUci.onCommit(null);

check('stopping an instance is taken', stopped.ok, true);
check('its fence was off the router when the section was committed switched off',
	(type(atCommitStop) == 'object') ? atCommitStop.fence : -1, 0);
check('and so were its clients',
	(type(atCommitStop) == 'object') ? atCommitStop.clients : -1, 0);
check('and nothing of it is left on the router once the call answers',
	rulesAt(30500) + clientRules('192.0.2.'), 0);
check('a sibling sharing the band kept its fence', rulesAt(30001), guestsFenceAtStop);
check('and its clients', clientRules('198.18.20.'), guestsClientsAtStop);

// `home` is needed enabled and seated for the create's registry-order check
// below, the restore-in-place block's own edit of `home`, and the delete
// block's "home's fence is still on the router after both" - so the stop is
// undone here rather than left for whichever block downstream would break.
let restarted = setCtl.instanceSet({ id: 'home', enabled: true });

check('home is switched back on for the blocks below', restarted.ok, true);
check('its fence is back on the router', rulesAt(30500), 1);
check('and its clients are seated again', clientRules('192.0.2.'), 2);

// And a create takes its place in the registry in the file's order, which is
// the order the pass reports in and the position `instance_set` reads its own
// row out of that report by.
let created = setCtl.instanceSet({ id: 'lab', lan: 'lab', carrier: 'eth8' });

check('an instance on a third LAN is created', created.ok, true);
check('and the registry holds all three in the file\'s order', sprintf('%J', seats.ids()), '[ "home", "guests", "lab" ]');
check('its row in the pass report is its own',
	(type(created.pass) == 'object' && created.pass != null) ? created.pass.instance : '', 'lab');

// ------------------------------------------------------- restore in place
//
// A write the reader refuses on the read-back. The spec is fine and the file
// becomes something else between the commit and the read - the hook below
// stands in for any second writer - so the read-back refuses, and what comes
// back has to be the section as UCI held it, WHERE it was.

let homeIndex = indexOf('home');
let homeOptions = optionsOf('home');
let spoiled = false;

fakeUci.onCommit((pkg, text) => {
	if (pkg != PACKAGE || spoiled)
		return;

	spoiled = true;
	uci.set(PACKAGE, 'home', 'catch_all_table', '999999');
});

let refused = setCtl.instanceSet({ id: 'home', name: 'Home office' });

fakeUci.onCommit(null);

check('a write the reader refuses on the read-back is refused', refused.ok, false);
says('in the reader\'s own words', refused.reason, /catch_all_table/);
check('the section is put back where it was, not appended', indexOf('home'), homeIndex);
check('and as UCI held it - the refused rename is not in the file and every option is as it was', optionsOf('home'), homeOptions);

let spoiledCreate = false;

fakeUci.onCommit((pkg, text) => {
	if (pkg != PACKAGE || spoiledCreate)
		return;

	spoiledCreate = true;
	uci.set(PACKAGE, 'spare', 'catch_all_table', '999999');
});

let refusedCreate = setCtl.instanceSet({ id: 'spare', lan: 'lab', carrier: 'eth8', enabled: false });

fakeUci.onCommit(null);

check('a create the reader refuses is refused', refusedCreate.ok, false);
check('and the undo of a refused create is the delete', uci.get(PACKAGE, 'spare'), null);

// -------------------------------------------- the delete, with no daemon
//
// [B15]: `bmwan instance delete` has to be able to run this with the service
// stopped. The registry is emptied - which is what a fresh process has - and
// the delete runs; then the router is put back exactly as it was and the
// daemon's own delete runs with its registry in place. Both have to leave the
// same kernel and the same two files.

function packageOf(name) {
	let all = uci.get_all(name);
	let rows = [];

	for (let key in keys(all ?? {}))
		push(rows, all[key]);

	return sort(rows, (a, b) => a['.index'] - b['.index']);
};

function restorePackage(name, rows) {
	for (let key in keys(uci.get_all(name) ?? {}))
		uci.delete(name, key);

	for (let row in rows) {
		uci.set(name, row['.name'], row['.type']);

		for (let key in keys(row)) {
			if (substr(key, 0, 1) != '.')
				uci.set(name, row['.name'], key, row[key]);
		}
	}
};

function witness() {
	let fw = [];

	for (let row in packageOf('firewall'))
		push(fw, [ row['.name'], row['.type'] ]);

	return {
		rules: sprintf('%J', rtnl.kernelRules()),
		routes: sprintf('%J', rtnl.kernelRoutes()),
		sections: sprintf('%J', map(packageOf(PACKAGE), (row) => row['.name'])),
		firewall: sprintf('%J', fw)
	};
};

passCtl.pass();

check('guests has rules to lose', rulesAt(30001), 1);

let keptRules = rtnl.kernelRules();
let keptRoutes = rtnl.kernelRoutes();
let keptPackage = packageOf(PACKAGE);
let keptFirewall = packageOf('firewall');
let keptStates = seats.all();
let keptIds = seats.ids();

seats.replace({}, []);

let offline = setCtl.instanceDelete({ id: 'guests' });
let afterOffline = witness();

rtnl.setRules(keptRules);
rtnl.setRoutes(keptRoutes);
restorePackage(PACKAGE, keptPackage);
restorePackage('firewall', keptFirewall);
seats.replace(keptStates, keptIds);

check('the router is back as it was before the offline delete', rulesAt(30001), 1);

let online = ubusView.call('instance_delete', { id: 'guests' });
let afterOnline = witness();

check('the delete with no daemon state is taken', offline.ok, true);
check('and so is the daemon\'s', online.ok, true);
check('both took the same number of rules off', offline.removed, online.removed);
check('and actually took some', (type(online.removed) == 'int' && online.removed >= 2), true);
check('leaving the same kernel rules', afterOffline.rules, afterOnline.rules);
check('the same routes', afterOffline.routes, afterOnline.routes);
check('the same sections in /etc/config/bm_wanbind', afterOffline.sections, afterOnline.sections);
check('and the same /etc/config/firewall', afterOffline.firewall, afterOnline.firewall);
check('and home\'s fence is still on the router after both', rulesAt(30500), 1);
check('the registry no longer holds guests', seats.get('guests'), null);
check('and keeps the file\'s order for the rest', sprintf('%J', seats.ids()), '[ "home", "lab" ]');

check('no instance verb reached bm.agent under the shipped off policy', calls.guard, 0);

for (let i = 0; i < 501; i++) {
	uci.set('network', 'support' + i, 'interface');
	uci.set('network', 'support' + i, 'proto', 'dhcp');
}
uci.commit('network');
let supportChecked = findingsCtl.instanceCheck({ id: 'home' });
check('instance preflight reports the router-wide support warning',
	levelOf(supportChecked.findings, 'support'), 'warning');
check('instance preflight remains allowed above the support target', supportChecked.ok, true);

report();
