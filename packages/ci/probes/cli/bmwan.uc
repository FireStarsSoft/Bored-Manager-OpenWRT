// `bmwan` end to end, against a real `bm.wanbind` published on the fake bus -
// T64's CLI split (`bm.wanbind.view.cli.main`, `cli_instance.uc`, `cli_bind.uc`,
// `cli_seats.uc`, `cli_rules.uc`, `cli_print.uc`, `ctl/daemon.uc`) driven the
// way a shell would, one router, start to finish.
//
// HARNESS PORTED FROM `packages/ci/probes/cli/bmpppoe.uc` (read in full): two
// capturing arrays rather than one, because 2.5.0's `bmwan.uc` writes every
// refusal a VERB ANSWERED to stdout and only `fail()`'s own sentences and the
// unknown-command road to stderr, and `main()` never calls `exit()` - it
// returns the code - so this file calls it directly.
//
// WHAT THIS FILE PROVES THAT `packages/ci/probes/view/wanbind_ubus.uc` CANNOT.
// That probe calls `bm.api.ubus.call` directly and proves the CONTRACT
// survives the trip through the generated table and the router. This file
// never touches the bus itself - every line goes through `bm.wanbind.view.
// cli.main(argv, io)`, the same door `/usr/share/bm/bmwan.uc` hands `ARGV` to -
// so what is under test here is the PARSER (`--guard`/`--no-guard`/`--guard-
// id`, the paging flags, `-i`, `--json`), `ctl/daemon.uc`'s reading of the bus
// reply, and `settle()`'s guard/confirm dance, none of which the ubus round-
// trip probe exercises at all.
//
// THE POLICY IS PINNED TO `off` FOR THE WHOLE OF THIS FILE, and from 3.0.0
// that is a line rather than a silence. Every guard scenario below types
// `--guard`, `--no-guard` or neither explicitly, and an explicit
// `guard:'arm'`/`guard:'off'` arms or does not arm under ANY policy
// (`bm/api/guard.uc`'s table) - so `auto` would only be testing what
// `packages/ci/probes/wanbind/ctl_flush.uc` and `packages/ci/probes/view/
// wanbind_ubus.uc` already prove, and pinning `off` keeps the OTHER twenty-
// two verbs (`list`, `wans`, `verify`, ...) from arming anything by accident.
// Until T84 this paragraph said the option was left UNSET, because unset WAS
// `off`; the 3.0.0 default is `auto`, so the same silence now puts every
// unflagged verb on the arming road and the file would be measuring the
// policy instead of the parser.
//
// `flush` AND `instance delete` ARE NOT HERE. Both are answered entirely out
// of `bm.wanbind.ctl.offline` regardless of whether the daemon is on the bus -
// `cli_rules.uc`'s own rule for `flush`, and the CLI's own choice of road for `instance
// delete` once `ctl.daemon.running()` reads false - so a router where `bm.
// wanbind` publishes cleanly is the wrong fixture to prove either one against.
// Both live in `packages/ci/probes/cli/bmwan_offline.uc`, on a router that
// never publishes `bm.wanbind` at all.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';
import * as rtnl from 'rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as seatsCtl from 'bm.wanbind.ctl.seats';
import { table as wanbindTable } from 'bm.wanbind.view.ubus';
import { main } from 'bm.wanbind.view.cli';

import { check, report, says } from 'probe';

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);

// ------------------------------------------------------------------- the io
//
// Two arrays, not one: see the header.

function newIo() {
	let out = [];
	let err = [];

	return {
		out: function(text) { push(out, text); },
		err: function(text) { push(err, text); },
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

// -------------------------------------------------------------- before boot
//
// `help` answers without touching the bus at all, which is what makes it the
// one verb that works on a router where nothing is running.

let helped = run([ 'help' ]);

check('help exits 0', helped.code, 0);
says('and prints the usage', helped.out, /usage: bmwan <command>/);
check('on stdout', helped.outCount > 0, true);
check('and writes nothing to stderr', helped.errCount, 0);
says('naming the new events command', helped.out, /events INSTANCE/);
says('and the new paging paragraph', helped.out, /--offset N, --limit N, --filter TEXT and --sort KEY/);

check('-h is the same road', run([ '-h' ]).code, 0);
check('and so is no command at all', run([]).code, 0);

let unknown = run([ 'not-a-real-verb' ]);

check('an unknown command exits 1', unknown.code, 1);
says('and names it', unknown.err, /unknown command "not-a-real-verb"/);
says('with the usage on the same stream', unknown.err, /usage: bmwan <command>/);
check('nothing on stdout', unknown.outCount, 0);

// Nothing is published yet, so every verb that needs the daemon says so - on
// stderr, because this is `fail()`'s road and not a verb's answer.
let noDaemon = run([ 'status' ]);

check('with no daemon on the bus, status exits 1', noDaemon.code, 1);
says('naming the init script', noDaemon.err, /is not answering. Is \/etc\/init\.d\/bm-wanbind running\?/);
check('on stderr, nothing on stdout', noDaemon.outCount, 0);

// ---------------------------------------------------------------- the router
//
// `lan`, a plain `wan` and `wan2` for one-to-one bindings, and `f1`/`f2`/`f3`
// as `home`'s pool - the same five plus one `packages/ci/probes/view/
// wanbind_ubus.uc` builds, with the extra uplink `bind`/`unbind` need.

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
	entry('wan2', 'dhcp', 'eth3', '203.0.113.20', 10050),
	entry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101),
	entry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102),
	entry('f3', 'dhcp', 'eth4.103', '100.64.1.5', 10103)
];

let uci = cursor();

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
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'wan2', 'f1', 'f2', 'f3' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

// See the header: `off` is now something this file has to say.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'off');

uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'home', 'instance');
uci.set('bm_wanbind', 'home', 'lan', 'lan');
uci.set('bm_wanbind', 'home', 'carrier', 'eth4');
uci.set('bm_wanbind', 'home', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'home', 'catch_all_pref', '30000');
uci.set('bm_wanbind', 'home', 'catch_all_table', '253');

seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 one *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.51 two *\n');

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

let conn = fakeBus.connect();

check('network.interface publishes on the real bus', (conn.publish('network.interface', {
	dump: { args: {}, call: function(request) { return { interface: router }; } }
}) !== null), true);

check('network reload publishes too', (conn.publish('network', {
	reload: { args: {}, call: function(request) { return {}; } }
}) !== null), true);

// A recording `bm.agent`: `guard_arm` and `guard_confirm` count their own
// calls so a write's arming and its `settle()` confirmation are both provable
// from the outside, exactly the way `packages/ci/probes/view/wanbind_ubus.uc`
// and `packages/ci/probes/wanbind/ctl_flush.uc` already do for the bus and
// the in-process doors respectively.
let armed = [];
let confirmed = 0;

check('a recording bm.agent is on the bus', (conn.publish('bm.agent', {
	info: {
		args: {},
		call: function(request) { return { ok: true }; }
	},
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			push(armed, request.args.reason);

			return { ok: true, snapshot: 'guard-' + request.args.reason, deadline: 120 };
		}
	},
	guard_confirm: {
		args: {},
		call: function(request) {
			confirmed++;

			return { ok: true };
		}
	}
}) !== null), true);

wansCtl.attach(conn);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

let served = apiUbus.serve('bm.wanbind', wanbindTable());

check('bm.wanbind publishes onto the bus', (served !== null), true);

// -------------------------------------------------------------------- status

let status = run([ 'status' ]);

check('status exits 0', status.code, 0);
says('and names the module API', status.out, /module API 4/);
check('with nothing on stderr', status.errCount, 0);

let statusJson = run([ 'status', '--json' ]);

check('status --json parses to an object', type(parsed(statusJson.out)), 'object');

// ----------------------------------------------------------------- instances

let instances = run([ 'instances' ]);

check('instances exits 0', instances.code, 0);
says('and names home', instances.out, /home/);

// ---------------------------------------------------------------------- list

let listed = run([ 'list' ]);

check('list exits 0', listed.code, 0);
says('with a row per seated client', listed.out, /aa:bb:cc:dd:ee:01/);
check('and no paging footer when nothing was typed', length(match(listed.out, /\nshowing/)) > 0, false);

let filteredJson = run([ 'list', '--filter', 'ee:01', '--json' ]);
let filteredBody = parsed(filteredJson.out);

check('the filter really narrows the rows', length(filteredBody.assignments), 1);

let filteredText = run([ 'list', '--filter', 'ee:01' ]);

check('list --filter exits 0', filteredText.code, 0);
says('and the footer counts the filtered total, not the router\'s whole', filteredText.out, /showing 1-1 of 1/);

// `list` is the CLI's own name for the `assignments` verb (`bm.wanbind.view.
// cli_seats.list` calls `ctx.call('assignments', ...)`) - there is no
// `bmwan assignments` command - so this is that door, one instance named
// explicitly and nothing typed that would page the reply.
//
// AND NOTHING TYPED THAT WOULD PAGE THE REPLY NO LONGER MEANS THE JSON HERE IS
// JUST `assignments`. `--json` prints the controller's raw reply
// (`cli_seats.uc`'s `list` calls `asJson(ctx.io, result)` before it ever looks
// at `ctx.pagingTyped()`), and `seats.assignments`'s own early return is gone
// at 3.0.0 (T84, D2, `bm/wanbind/ctl/seats.uc:223-228`) - so this reply now
// carries the full §6a envelope whether or not `-i home` counts as "typing
// something". `ctx.pagingTyped()` still gates the TEXT footer below
// (`--filter`/`--limit`/`--offset`/`--sort` only), which is why "no paging
// footer when nothing was typed" two blocks up is unaffected: that check is
// about the human-readable table, not the JSON door this one drives.
let assignmentsJson = run([ 'list', '-i', 'home', '--json' ]);
let assignmentsBody = parsed(assignmentsJson.out);

check('list -i home --json exits 0', assignmentsJson.code, 0);
check('and answers every client the fixture actually seated', length(assignmentsBody.assignments), 2);
check('with the key set the assignments contract publishes since 3.0.0',
	join(',', sort(keys(assignmentsBody))), 'assignments,capped,filteredCount,limit,offset,sort,total');

// ------------------------------------------------------------------- waiting

let waiting = run([ 'waiting' ]);

check('waiting exits 0', waiting.code, 0);
check('and nobody is - three WANs seat two clients with room to spare', waiting.out, 'nobody is waiting\n');

// `--reserved` and `--no-reasons` were in 2.5.0's usage text and refused by its
// parser as flags nothing declared, so neither command ever ran. They parse now.
let reserved = run([ 'waiting', '--reserved', '--json' ]);

check('waiting --reserved is a flag the parser knows', reserved.code, 0);
check('and nothing about it lands on stderr', reserved.errCount, 0);

let noReasons = run([ 'rules', '--no-reasons', '--json' ]);

check('rules --no-reasons is a flag the parser knows', noReasons.code, 0);
check('and it reaches the verb, which asks for no sentences', index(noReasons.out, '"reason"') < 0, true);

// Help answers whatever else was typed, a guard flag included.
check('help with a guard flag still prints the usage', run([ 'help', '--guard' ]).code, 0);

// --------------------------------------------------------------------- wans

let wans = run([ 'wans', '--limit', '1' ]);

check('wans --limit 1 exits 0', wans.code, 0);
says('and the footer shows one row of the whole router', wans.out, /showing 1-1 of [0-9]+/);

// ------------------------------------------------------------------- layout

let layout = run([ 'layout' ]);

check('layout exits 0', layout.code, 0);
says('and names the lan', layout.out, /lan +lan/);

// ----------------------------------------------------------------- bindings

let bindingsBefore = run([ 'bindings' ]);

check('bindings exits 0', bindingsBefore.code, 0);
says('and shows the seated pair by instance', bindingsBefore.out, /home/);

let noMatch = run([ 'bindings', '--filter', 'nomatch' ]);

check('bindings --filter nomatch exits 0', noMatch.code, 0);
says('and names the filter that matched nothing', noMatch.out, /no binding matched --filter nomatch/);

// --------------------------------------------------------------- bind/unbind
//
// Every id below is lowercase letters and digits only. That was D73's rule for
// a binding's id until T67 (O110) gave bindings UCI's own `[A-Za-z0-9_]` back;
// the ids stayed as they were, because both rules take them and `bind`'s
// derived ids below are still built out of that narrower alphabet.

// `bind`'s own default id, both shapes, proved by binding for real and
// reading the receipt back rather than assumed - `bind_check`'s reply never
// carries an id, so `--check` cannot show this. Unbound straight back off so
// neither address is standing when the rest of this section runs.
let addrDerived = run([ 'bind', '192.0.2.93', 'wan2', '--no-guard', '--json' ]);
let addrDerivedBody = parsed(addrDerived.out);

check('a bind with no --id derives one from the address', addrDerivedBody.binding.id, 'b192000002093');
check('and that id unbinds cleanly', run([ 'unbind', 'b192000002093' ]).code, 0);

let macDerived = run([ 'bind', 'aa-bb-cc-11-22-33', 'wan2', '--no-guard', '--json' ]);
let macDerivedBody = parsed(macDerived.out);

check('and a dash-spelled MAC derives one from its twelve hex digits', macDerivedBody.binding.id, 'bmaabbcc112233');
check('and that id unbinds cleanly too', run([ 'unbind', 'bmaabbcc112233' ]).code, 0);

let boundNoGuard = run([ 'bind', '192.0.2.90', 'wan2', '--id', 'manuala', '--no-guard', '--json' ]);
let noGuardBody = parsed(boundNoGuard.out);

check('bind --no-guard exits 0', boundNoGuard.code, 0);
check('a bind under --no-guard arms nothing', length(armed), 0);
check('and its reply says it ran unguarded',
	(type(noGuardBody.guard) == 'object') ? noGuardBody.guard.armed : null, false);

let dup = run([ 'bind', '192.0.2.90', 'wan2', '--id', 'manualdup' ]);

check('binding an address another section already follows is refused', dup.code, 1);
check('with the refusal on stdout, not stderr', dup.errCount, 0);
check('and something on stdout', dup.outCount > 0, true);

let boundGuard = run([ 'bind', '192.0.2.91', 'wan2', '--id', 'manualb', '--guard' ]);

check('bind --guard exits 0', boundGuard.code, 0);
check('and arms exactly once', length(armed), 1);
check('under its own name', armed[0], 'bind');
check('and confirms once the router still answers', confirmed, 1);
says('saying so on stdout', boundGuard.out, /confirmed: the change stands/);

let conflict = run([ 'bind', '192.0.2.92', 'wan2', '--guard', '--no-guard' ]);

check('--guard and --no-guard together exit 1', conflict.code, 1);
says('and say they are three different answers', conflict.err, /--guard, --guard-id and --no-guard are three different answers/);
check('nothing on stdout', conflict.outCount, 0);
check('and nothing more armed', length(armed), 1);

let pinGuard = run([ 'pin', 'aa:bb:cc:dd:ee:01', 'f1', '--guard' ]);

check('a guard flag on a verb that never arms one is refused', pinGuard.code, 1);
says('naming the writes that can arm one', pinGuard.err, /bind, unbind, instance add, set and delete, and settings key=value/);
check('nothing more armed after that refusal', length(armed), 1);

let dashedCheck = run([ 'bind', 'aa-bb-cc-dd-ee-ff', 'wan2', '--check' ]);

check('a dashed MAC is read as a MAC and the check finds nothing to refuse', dashedCheck.code, 0);
says('saying so', dashedCheck.out, /nothing to refuse; the same command without --check writes it\./);

let mainTable = run([ 'bind', '10.0.0.9', 'wan2', '--table', '254', '--check' ]);

check('a rule into the main table is refused', mainTable.code, 1);
says('and nothing would be written', mainTable.out, /nothing was written, and `bmwan bind` would refuse this too\./);

let unbound = run([ 'unbind', 'manuala' ]);

check('unbind exits 0', unbound.code, 0);
says('and says what it removed', unbound.out, /binding manuala removed/);

// ------------------------------------------------------------------ settings

let settingsBare = run([ 'settings' ]);

check('settings exits 0', settingsBare.code, 0);
says('and prints enabled as yes or no, never a dash', settingsBare.out, /enabled +(yes|no) +whether instance/);
says('and prints lan_local as yes or no, never a dash', settingsBare.out, /lan_local +(yes|no)/);

let settingsSet = run([ 'settings', 'lan_local=0' ]);

check('settings lan_local=0 exits 0', settingsSet.code, 0);
says('and shows it as no, not -', settingsSet.out, /lan_local +no/);

// -------------------------------------------------------------------- events

function wanOf(mac) {
	for (let one in seatsCtl.assignments('home').assignments) {
		if (one.mac == mac)
			return one.wan;
	}

	return '';
}

let was1 = wanOf('aa:bb:cc:dd:ee:01');
let was2 = wanOf('aa:bb:cc:dd:ee:02');
let freeWan = '';

for (let name in [ 'f1', 'f2', 'f3' ]) {
	if (name != was1 && name != was2)
		freeWan = name;
}

let pinned = run([ 'pin', 'aa:bb:cc:dd:ee:01', freeWan ]);

check('pin (unguarded) exits 0', pinned.code, 0);

let heldOut = run([ 'unassign', 'aa:bb:cc:dd:ee:02' ]);

check('unassign exits 0', heldOut.code, 0);

// `bmwan release <mac>` - the CLI routes `unassign`/`release` through the same
// `unassignOrRelease` (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/view/cli.uc:564`).
// `--json` first, while the client `unassign` above just
// held is still held, then the same client again for the plain-text reply,
// and a third client that was never held at all, to read what the controller
// answers for a refusal.
let releasedJson = run([ 'release', 'aa:bb:cc:dd:ee:02', '--json' ]);
let releasedJsonBody = parsed(releasedJson.out);

check('release --json exits 0 on a held client', releasedJson.code, 0);
check('and the reply carries what the controller answers',
	join(',', sort(keys(releasedJsonBody))), 'mac,ok,queued');

let heldAgain = run([ 'unassign', 'aa:bb:cc:dd:ee:02' ]);

check('held again for the text-output scenario', heldAgain.code, 0);

let releasedOut = run([ 'release', 'aa:bb:cc:dd:ee:02' ]);

check('release exits 0 on a held client', releasedOut.code, 0);
says('and prints the client back in the pool', releasedOut.out, /aa:bb:cc:dd:ee:02 is back in the pool/);

let notHeld = run([ 'release', 'aa:bb:cc:dd:ee:01' ]);

check('release of a client that was never held answers what the controller answers',
	notHeld.code, 1);
says('naming why', notHeld.out, /that client is not being held/);

let ev = run([ 'events', 'home' ]);

check('events home exits 0', ev.code, 0);
says('with the header on stdout', ev.out, /WHEN +KIND +MAC +IP +WAN +FROM/);
says('and at least one of the two transitions just made', ev.out, /(held|moved)/);

let evJson = run([ 'events', 'home', '--json' ]);
let evBody = parsed(evJson.out);

check('events --json carries exactly the contract\'s key set',
	join(',', sort(keys(evBody))), 'capped,events,instance,limit,offset,ok,total');

let noInstance = run([ 'events' ]);

check('events with no instance exits 1', noInstance.code, 1);
says('and asks which one', noInstance.err, /events for which instance\?/);
check('nothing on stdout', noInstance.outCount, 0);

// -------------------------------------------------------- the rest, plainly

let reconciled = run([ 'reconcile' ]);

check('reconcile exits 0', reconciled.code, 0);

let rulesFiltered = run([ 'rules', '--filter', 'catch-all' ]);

check('rules --filter catch-all exits 0', rulesFiltered.code, 0);
says('and shows a catch-all row', rulesFiltered.out, /catch-all/);
says('with the paging footer', rulesFiltered.out, /\nshowing [0-9]+-[0-9]+ of [0-9]+\n/);

let verified = run([ 'verify' ]);

check('verify exits 0 - nothing has drifted', verified.code, 0);
says('and says every rule checked is on the router', verified.out, /rule\(s\) checked, and every one of them is on the router/);

let stats = run([ 'stats' ]);

check('stats exits 0', stats.code, 0);
says('and names clients seated', stats.out, /clients seated/);

// --------------------------------------------------- a daemon that stopped

fakeBus.dropObject('bm.wanbind');

let stopped = run([ 'status' ]);

check('a daemon that went away mid-session exits 1', stopped.code, 1);
says('naming the init script', stopped.err, /is not answering. Is \/etc\/init\.d\/bm-wanbind running\?/);
check('on stderr, nothing on stdout', stopped.outCount, 0);

report();
