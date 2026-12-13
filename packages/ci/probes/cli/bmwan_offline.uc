// `bmwan` with no daemon ever on the bus - `check`, `flush` and `instance
// delete`, which are the three commands `apk del bm-wanbind` and `prerm`
// actually depend on (D333/D336). Nothing here ever publishes `bm.wanbind`;
// every write goes through `bm.wanbind.ctl.offline`, wired the way the real
// shim (`/usr/share/bm/bmwan.uc`) wires it:
// `bm.wanbind.ctl.offline.attach({ connect: () => fakeBus.connect(),
// runner: (c, t) => 0 })`.
//
// TWO FIXTURES, IN SEQUENCE, DELETED BETWEEN THEM. `check` is read against
// `packages/ci/probes/wanbind-config.uc`'s own sections (copied verbatim, so
// its refusal sentences need no re-deriving) - a bare configuration read with
// no netifd and no kernel at all. `flush`/`instance delete` need a router
// with real interfaces and real kernel rules, which is `packages/ci/probes/
// wanbind/ctl_flush.uc`'s stranded fixture. The two share the `bm_wanbind`
// package and `check`'s fixture names a section `home` too, so every one of
// its sections is deleted before the second fixture is built - otherwise a
// `pin`/`roam`/`off` direct binding the check fixture wrote for its OWN
// refusal tests would sit on `wan`/`wan2` and confuse the rule counts the
// flush assertions below read exactly.
//
// `check --json` RUNS BEFORE ANY BUS ATTACH ON PURPOSE. `bm.wanbind.ctl.
// offline.attach()` only STORES the shim's `connect` function - it never
// calls it - and `snapshot()` is a bare `bm.api.uci.snapshot`, so the first
// assertion below is that `check` really costs nothing: `fakeBus.callCount()`
// and the rtnl fake's `ruleDumps()` have not moved by the time it answers.
//
// `dumpNow()` NEVER CACHES - THAT IS WHAT LETS `netifdAnswers` BE A FLAG. Every
// named flush and every offline delete calls `bm.wanbind.ctl.wans.dumpNow()`
// fresh (`subscribed()` is false in this whole file - nothing here ever calls
// `wansCtl.begin()`, only `wansCtl.attach()` and `passCtl.pass()`, exactly as
// `packages/ci/probes/wanbind/ctl_flush.uc` does) - so toggling the
// hand-published `network.interface dump` handler's answer between two calls
// changes what THAT call sees, with no earlier successful dump left cached to
// paper over it.
//
// THE GUARD, ON THE OFFLINE ROAD. `bm_agent.main.guard` is set to `auto` only
// for the two `instance delete` scenarios at the end, and a `bm.agent` is
// published on the SAME connection `wire()` attaches to - which is what lets
// `ctl/offline.instanceDelete`'s `directCaller()` reach it, and what lets
// `settle()`'s `'offline'` road (`ctl/daemon.agentAnswers()`) be answered, or
// not, by the `agentInfoAnswers` flag below.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';
import * as rtnl from 'rtnl';

import * as apiFs from 'bm.api.fs';
import * as apiShell from 'bm.api.shell';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as cfg from 'bm.wanbind.ctl.config';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import { stranded as strandedIds } from 'bm.wanbind.ctl.flush';
import { attach as offlineAttach } from 'bm.wanbind.ctl.offline';
import { main } from 'bm.wanbind.view.cli';

import { check, report, says } from 'probe';

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);

function newIo() {
	let out = [];
	let err = [];

	return {
		out: function(chunk) { push(out, chunk); },
		err: function(chunk) { push(err, chunk); },
		outLines: out,
		errLines: err
	};
}

function run(argv) {
	let io = newIo();
	let code = main(argv, io);

	return {
		code: code,
		out: join('', io.outLines),
		err: join('', io.errLines),
		outCount: length(io.outLines),
		errCount: length(io.errLines)
	};
}

function parsed(text) {
	try {
		return json(text);
	}
	catch (e) {
		return null;
	}
}

// Wired once, exactly the way `/usr/share/bm/bmwan.uc` wires it - before any
// connection is ever opened.
check('the shim wiring attaches', offlineAttach({ connect: () => fakeBus.connect(), runner: (c, t) => 0 }), true);

// =========================================================== fixture one: check
//
// `packages/ci/probes/wanbind-config.uc`'s own sections, copied - read that
// file for why each one is refused.

let uci = cursor();

uci.set('bm_wanbind', 'home', 'instance');
uci.set('bm_wanbind', 'home', 'lan', 'lan');
uci.set('bm_wanbind', 'home', 'carrier', 'eth1');

uci.set('bm_wanbind', 'narrow', 'instance');
uci.set('bm_wanbind', 'narrow', 'lan', 'lan2');
uci.set('bm_wanbind', 'narrow', 'carrier', 'eth2');
uci.set('bm_wanbind', 'narrow', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'narrow', 'catch_all_pref', '20032');

uci.set('bm_wanbind', 'mainbl', 'instance');
uci.set('bm_wanbind', 'mainbl', 'lan', 'lan3');
uci.set('bm_wanbind', 'mainbl', 'carrier', 'eth3');
uci.set('bm_wanbind', 'mainbl', 'catch_all_table', '254');

uci.set('bm_wanbind', 'nowan', 'instance');
uci.set('bm_wanbind', 'nowan', 'lan', 'lan5');

uci.set('bm_wanbind', 'spare', 'instance');
uci.set('bm_wanbind', 'spare', 'lan', 'lan4');
uci.set('bm_wanbind', 'spare', 'carrier', 'eth4');
uci.set('bm_wanbind', 'spare', 'enabled', '0');

uci.set('bm_wanbind', 'pin', 'direct');
uci.set('bm_wanbind', 'pin', 'ip', '198.51.100.10');
uci.set('bm_wanbind', 'pin', 'wan', 'wan2');
uci.set('bm_wanbind', 'pin', 'lan', 'lan');
uci.set('bm_wanbind', 'pin', 'pref', '19000');
uci.set('bm_wanbind', 'pin', 'table', '10002');

uci.set('bm_wanbind', 'roam', 'direct');
uci.set('bm_wanbind', 'roam', 'name', 'Roaming laptop');
uci.set('bm_wanbind', 'roam', 'mac', 'A4-83-E7-11-22-33');
uci.set('bm_wanbind', 'roam', 'wan', 'wan');
uci.set('bm_wanbind', 'roam', 'when_down', 'fallback');
uci.set('bm_wanbind', 'roam', 'pref', '19001');
uci.set('bm_wanbind', 'roam', 'table', '10001');

uci.set('bm_wanbind', 'high', 'direct');
uci.set('bm_wanbind', 'high', 'ip', '10.0.0.5');
uci.set('bm_wanbind', 'high', 'wan', 'wan');
uci.set('bm_wanbind', 'high', 'pref', '20000');
uci.set('bm_wanbind', 'high', 'table', '10001');

uci.set('bm_wanbind', 'mainish', 'direct');
uci.set('bm_wanbind', 'mainish', 'ip', '10.0.0.6');
uci.set('bm_wanbind', 'mainish', 'wan', 'wan');
uci.set('bm_wanbind', 'mainish', 'pref', '19002');
uci.set('bm_wanbind', 'mainish', 'table', '254');

uci.set('bm_wanbind', 'blackhole', 'direct');
uci.set('bm_wanbind', 'blackhole', 'ip', '10.0.0.7');
uci.set('bm_wanbind', 'blackhole', 'wan', 'wan');
uci.set('bm_wanbind', 'blackhole', 'pref', '19003');
uci.set('bm_wanbind', 'blackhole', 'table', '253');

uci.set('bm_wanbind', 'notarget', 'direct');
uci.set('bm_wanbind', 'notarget', 'wan', 'wan');
uci.set('bm_wanbind', 'notarget', 'pref', '19004');
uci.set('bm_wanbind', 'notarget', 'table', '10001');

uci.set('bm_wanbind', 'both', 'direct');
uci.set('bm_wanbind', 'both', 'ip', '10.0.0.8');
uci.set('bm_wanbind', 'both', 'mac', 'a4:83:e7:44:55:66');
uci.set('bm_wanbind', 'both', 'wan', 'wan');
uci.set('bm_wanbind', 'both', 'pref', '19005');
uci.set('bm_wanbind', 'both', 'table', '10001');

uci.set('bm_wanbind', 'word', 'direct');
uci.set('bm_wanbind', 'word', 'ip', '10.0.0.9');
uci.set('bm_wanbind', 'word', 'wan', 'wan');
uci.set('bm_wanbind', 'word', 'when_down', 'drop');
uci.set('bm_wanbind', 'word', 'pref', '19006');
uci.set('bm_wanbind', 'word', 'table', '10001');

uci.set('bm_wanbind', 'device', 'direct');
uci.set('bm_wanbind', 'device', 'ip', '10.0.0.10');
uci.set('bm_wanbind', 'device', 'wan', 'eth1.101');
uci.set('bm_wanbind', 'device', 'pref', '19007');
uci.set('bm_wanbind', 'device', 'table', '10001');

uci.set('bm_wanbind', 'twin', 'direct');
uci.set('bm_wanbind', 'twin', 'ip', '198.51.100.10');
uci.set('bm_wanbind', 'twin', 'wan', 'wan');
uci.set('bm_wanbind', 'twin', 'pref', '19008');
uci.set('bm_wanbind', 'twin', 'table', '10001');

uci.set('bm_wanbind', 'off', 'direct');
uci.set('bm_wanbind', 'off', 'ip', '10.0.0.11');
uci.set('bm_wanbind', 'off', 'wan', 'wan');
uci.set('bm_wanbind', 'off', 'enabled', '0');
uci.set('bm_wanbind', 'off', 'pref', '19000');
uci.set('bm_wanbind', 'off', 'table', '10001');

uci.set('bm_wanbind', 'nopref', 'direct');
uci.set('bm_wanbind', 'nopref', 'ip', '10.0.0.12');
uci.set('bm_wanbind', 'nopref', 'wan', 'wan');
uci.set('bm_wanbind', 'nopref', 'table', '10001');

let busBefore = fakeBus.callCount();
let dumpsBefore = rtnl.ruleDumps();

let checked = run([ 'check', '--json' ]);

check('check --json exits 0', checked.code, 0);

let body = parsed(checked.out);

check('and prints one JSON object', type(body), 'object');
check('with exactly instances, direct and band', join(',', sort(keys(body))), 'band,direct,instances');

let expected = { instances: cfg.configured(), direct: cfg.directConfigured(), band: cfg.directBand() };

check('and it is byte for byte what bm.wanbind.config itself answers',
	sprintf('%J', body), sprintf('%J', expected));

check('touching no bus', fakeBus.callCount(), busBefore);
check('and no netlink either', rtnl.ruleDumps(), dumpsBefore);

let text = run([ 'check' ]);

check('check (text) exits 1 - this router has refused sections', text.code, 1);
says('naming narrow', text.out, /narrow +REFUSED +only 32 ip rule priorities/);
says('naming mainbl', text.out, /mainbl +REFUSED +.*main or local table/);
says('naming nowan', text.out, /nowan +REFUSED +.*no WANs to hand out/);
says('and a refused binding too', text.out, /high +REFUSED +.*rule_pref_base 20000/);
check('nothing on stderr - check answers on stdout even when it finds trouble', text.errCount, 0);

// -------------------------------------------------- clear the check fixture

for (let id in [
	'home', 'narrow', 'mainbl', 'nowan', 'spare',
	'pin', 'roam', 'high', 'mainish', 'blackhole', 'notarget',
	'both', 'word', 'device', 'twin', 'off', 'nopref'
])
	uci.delete('bm_wanbind', id);

// ========================================================== fixture two: flush
//
// `packages/ci/probes/wanbind/ctl_flush.uc`'s stranded fixture, with a third
// carrier (`eth6`/`h1`) added for the second `instance delete` scenario at the
// end - read that file for why `home`/`side` share a band and a table.

function entry(name, proto, device, addr, table) {
	let one = {
		interface: name, proto: proto, device: device, l3_device: device,
		up: true, uptime: 900, 'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		one.ip4table = sprintf('%d', table);

	return one;
}

let router = [
	entry('lan', 'static', 'eth1', '192.0.2.1', 0),
	entry('wan', 'dhcp', 'eth2', '203.0.113.10', 0),
	entry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101),
	entry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102),
	entry('g1', 'dhcp', 'eth5.201', '100.64.2.3', 10201),
	entry('g2', 'dhcp', 'eth5.202', '100.64.2.4', 10202),
	entry('h1', 'dhcp', 'eth6.301', '100.64.3.3', 10301)
];

let netifdAnswers = true;

for (let one in router) {
	uci.set('network', one.interface, 'interface');
	uci.set('network', one.interface, 'proto', one.proto);
	uci.set('network', one.interface, 'device', one.device);

	if (one.ip4table)
		uci.set('network', one.interface, 'ip4table', one.ip4table);
}

uci.set('network', 'wan', 'gateway', '203.0.113.1');
uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');
uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);
uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'g1', 'g2', 'h1' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set('bm_wanbind', 'main', 'wanbind');

uci.set('bm_wanbind', 'home', 'instance');
uci.set('bm_wanbind', 'home', 'lan', 'lan');
uci.set('bm_wanbind', 'home', 'carrier', 'eth4');
uci.set('bm_wanbind', 'home', 'range_from', '192.0.2.2');
uci.set('bm_wanbind', 'home', 'range_to', '192.0.2.99');
uci.set('bm_wanbind', 'home', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'home', 'catch_all_pref', '30000');
uci.set('bm_wanbind', 'home', 'catch_all_table', '253');

uci.set('bm_wanbind', 'side', 'instance');
uci.set('bm_wanbind', 'side', 'lan', 'lan');
uci.set('bm_wanbind', 'side', 'carrier', 'eth5');
uci.set('bm_wanbind', 'side', 'range_from', '192.0.2.100');
uci.set('bm_wanbind', 'side', 'range_to', '192.0.2.199');
uci.set('bm_wanbind', 'side', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'side', 'catch_all_pref', '30001');
uci.set('bm_wanbind', 'side', 'catch_all_table', '253');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 one *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.150 two *\n');

let conn = fakeBus.connect();

check('network.interface publishes on the real bus', (conn.publish('network.interface', {
	dump: { args: {}, call: function(request) { return netifdAnswers ? { interface: router } : null; } }
}) !== null), true);

check('network reload publishes too', (conn.publish('network', {
	reload: { args: {}, call: function(request) { return {}; } }
}) !== null), true);

wansCtl.attach(conn);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

function rulesAt(pref) {
	let n = 0;

	for (let one in rtnl.kernelRules()) {
		if (one.priority == pref)
			n++;
	}

	return n;
}

function ruleFor(src) {
	for (let one in rtnl.kernelRules()) {
		if (('' + one.src) == src)
			return one;
	}

	return null;
}

check('home fences its range', rulesAt(30000) >= 1, true);
check('side fences its own', rulesAt(30001) >= 1, true);
check('home seats its client', ruleFor('192.0.2.50/32') != null, true);
check('side seats its client', ruleFor('192.0.2.150/32') != null, true);

// -------------------------------------------------- named flush, netifd blind
//
// Run FIRST, while `home`'s fence and client are still on the router: a full
// flush later takes both off, and a named flush of an instance with nothing
// left in its band would take the empty-band road instead of this one.

netifdAnswers = false;

let blind = run([ 'flush', '--instance', 'home' ]);

check('a named flush with netifd not answering exits 1', blind.code, 1);
says('and says so on stderr', blind.err, /could not be read/);
check('nothing on stdout', blind.outCount, 0);
check('and home is untouched', ruleFor('192.0.2.50/32') != null, true);
check('its fence too', rulesAt(30000) >= 1, true);

netifdAnswers = true;

// --------------------------------------------------------- the stranded book

uci.delete('bm_wanbind', 'side');
rtnl.setRulesReadable(false);
reloadCtl.reloadConfig();
rtnl.setRulesReadable(true);

check('side is stranded - the reload could not take it off', sprintf('%J', strandedIds()), '[ "side" ]');

let planted = rtnl.kernelRules();

push(planted, { priority: 15000, src: '10.99.0.0/16', dst: '', table: 100, action: 1, family: 2 });
push(planted, { priority: 10000, src: '100.64.1.3/32', dst: '', table: 10101, action: 1, family: 2 });
push(planted, { priority: 90004, src: '', dst: '', table: 10101, action: 1, family: 2 });
rtnl.setRules(planted);

// ----------------------------------------------------- the full, no-state flush

let full = run([ 'flush' ]);

check('a full flush with no service exits 0', full.code, 0);
says('and says what it took', full.out,
	/removed [0-9]+ rule\(s\) this package wrote, and [0-9]+ rule\(s\) and [0-9]+ firewall forwarding\(s\) from bindings/);
check('nothing on stderr', full.errCount, 0);

check('the stranded catch-all is gone', rulesAt(30001), 0);
check('and its client, which nothing in the file names', ruleFor('192.0.2.150/32'), null);
check('and home, which the file does name', rulesAt(30000), 0);
check('a planted foreign rule is left exactly where it is', ruleFor('10.99.0.0/16') != null, true);
check('and netifd\'s source rule', ruleFor('100.64.1.3/32') != null, true);
check('and netifd\'s bare one', rulesAt(90004), 1);

// D336: this is the no-state flush - the one `bmwan flush` always runs, daemon
// stopped or not - and only the DAEMON's own full flush additionally clears
// its bookkeeping; this process only has a book at all because the fixture
// loaded the daemon in it, so the entry stays.
check('the no-state flush leaves daemon bookkeeping alone - it has no book to clear', sprintf('%J', strandedIds()), '[ "side" ]');

// ----------------------------------------------- instance delete, no daemon
//
// `guests` takes `side`'s old range, carrier and table - a fresh section over
// the address the full flush just freed - so its own fence and client exist
// for the delete to take off. `auto` is set here, not earlier: every write
// above ran under the shipped `off` default, and this is the only place the
// offline road's own guard/confirm dance is under test.

uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'auto');

let agentArms = 0;
let agentConfirms = 0;
let agentInfoAnswers = true;

check('a recording bm.agent joins the same connection wire() attaches to', (conn.publish('bm.agent', {
	info: {
		args: {},
		call: function(request) { return agentInfoAnswers ? { ok: true } : null; }
	},
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			agentArms++;

			return { ok: true, snapshot: 'guard-offline-' + request.args.reason, deadline: 120 };
		}
	},
	guard_confirm: {
		args: {},
		call: function(request) {
			agentConfirms++;

			return { ok: true };
		}
	}
}) !== null), true);

uci.set('bm_wanbind', 'guests', 'instance');
uci.set('bm_wanbind', 'guests', 'lan', 'lan');
uci.set('bm_wanbind', 'guests', 'carrier', 'eth5');
uci.set('bm_wanbind', 'guests', 'range_from', '192.0.2.100');
uci.set('bm_wanbind', 'guests', 'range_to', '192.0.2.199');
uci.set('bm_wanbind', 'guests', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'guests', 'catch_all_pref', '30001');
uci.set('bm_wanbind', 'guests', 'catch_all_table', '253');

// `pass()` alone walks only the instances the daemon already holds -
// `reloadConfig()` is what notices a section added since `load()` and puts it
// in that list; only the pass after THAT actually writes its rules.
reloadCtl.reloadConfig();
passCtl.pass();

check('guests seats the client the full flush freed', ruleFor('192.0.2.150/32') != null, true);
check('and fences its own band', rulesAt(30001) >= 1, true);

let deleted = run([ 'instance', 'delete', 'guests' ]);

check('instance delete with no daemon exits 0', deleted.code, 0);
check('and armed a guard under auto, through bm.agent', agentArms, 1);
check('and confirms through bm.agent on the offline road', agentConfirms, 1);
says('saying so on stdout', deleted.out, /confirmed: the change stands/);
says('and what it removed', deleted.out, /instance guests removed, with [1-9][0-9]* rule\(s\) and [0-9]+ firewall forwarding\(s\)/);
check('with nothing on stderr', deleted.errCount, 0);
check('the section is gone from /etc/config/bm_wanbind', uci.get('bm_wanbind', 'guests'), null);
check('its fence is gone from the kernel', rulesAt(30001), 0);
check('and its client', ruleFor('192.0.2.150/32'), null);

// --------------------------------------- the same delete, unanswered afterwards
//
// A THIRD carrier so this cannot collide with `guests`'/`home`'s own bands: a
// usable instance with no client at all still writes a catch-all fence, which
// is all this scenario needs to remove. The guard still ARMS - only the
// follow-up read (`bm.agent info`, since this is the `'offline'` road) is
// made to answer nothing, which is `settle()`'s own "applied but not
// confirmed" road and never reaches `confirm()` at all.

uci.set('bm_wanbind', 'ghost2', 'instance');
uci.set('bm_wanbind', 'ghost2', 'lan', 'lan');
uci.set('bm_wanbind', 'ghost2', 'carrier', 'eth6');
uci.set('bm_wanbind', 'ghost2', 'range_from', '192.0.2.200');
uci.set('bm_wanbind', 'ghost2', 'range_to', '192.0.2.219');
uci.set('bm_wanbind', 'ghost2', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'ghost2', 'catch_all_pref', '30002');
uci.set('bm_wanbind', 'ghost2', 'catch_all_table', '253');

// Same as `guests` above: a section added since the last `reloadConfig()`
// needs one before a `pass()` will write anything for it.
reloadCtl.reloadConfig();
passCtl.pass();

check('ghost2 fences its own band too', rulesAt(30002) >= 1, true);

agentInfoAnswers = false;

let notConfirmed = run([ 'instance', 'delete', 'ghost2' ]);

check('with the router not answering afterwards it exits 1', notConfirmed.code, 1);
says('and says the snapshot will be put back', notConfirmed.err,
	/the change was applied but not confirmed, so this router will put snapshot [^ ]+ back: nothing answered afterwards/);
check('and does not confirm when nothing answered afterwards', agentConfirms, 1);
check('yet the fence still came off - settle() runs after the write, not before it', rulesAt(30002), 0);

agentInfoAnswers = true;

report();
