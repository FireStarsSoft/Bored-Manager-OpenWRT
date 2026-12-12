// `bmctl` end to end: `bm.agent.view.cli.main(argv, io)` driven with a
// capturing `io` against every fake the verbs it calls need, the same way
// `packages/ci/probes/agent/ctl_metrics.uc`, `ctl_readiness.uc` and
// `ctl_capacity.uc` wire theirs (their fixtures are reused below rather than
// re-invented). `main` never calls `exit()` - it returns the code - so this
// probe calls it directly instead of `loadfile()`-isolating a script the way
// `packages/ci/probes/contract/baseline_2_5_0_cli.uc` used to have to.
//
// THE SHIM'S OWN WIRING IS REPRODUCED HERE ON PURPOSE. `bmctl.uc` (the
// package's real entry point) attaches `netifd`, `procd` and `uci`'s bus
// before calling `main` - this probe attaches the same three fakes the same
// way, because a probe that only attached `netifd` would never have caught
// the defect the shim's own header names: `bmctl requirements` reading every
// service as "not asked" because nothing had told `bm.api.procd` which bus to
// use. The "a service state comes back" checks below are that regression
// test.
//
// WHAT THIS FILE DOES NOT PROVE. It is not a second `ctl_metrics.uc` or
// `ctl_capacity.uc` - those already pin the arithmetic behind `dashboard`,
// `devices`, `capacity` and `readiness`. What is new here is that `bmctl`'s
// OWN decode of its flags reaches the right controller with the right
// options and that the printer writes something a person or a script can
// read - so most fixtures below are the smallest one that exercises a road,
// not a router-shaped one.

import * as fsApi from 'bm.api.fs';
import * as uciApi from 'bm.api.uci';
import * as apiUbus from 'bm.api.ubus';
import * as netifdApi from 'bm.api.netifd';
import * as procdApi from 'bm.api.procd';
import * as shellApi from 'bm.api.shell';
import * as apiRtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as disk from 'fs';
import * as fakeUci from 'uci';
import * as fakeBus from 'ubus';
import * as fakeNetifd from 'netifd';
import * as fakeProcd from 'procd';
import * as fakeShell from 'shell';
import * as kernel from 'rtnl';

import * as dnsmasqFixture from 'dnsmasq';

import { main } from 'bm.agent.view.cli';
import { table as ubusTable } from 'bm.agent.view.ubus';

import { check, says, report } from 'probe';

log.capture();

check('the reads attach', fsApi.attach({ fs: disk }), true);
check('the uci fake attaches', uciApi.attach({ uci: fakeUci }), true);
fakeUci.cursor().set('dhcp', 'test_dns', 'dnsmasq');
check('the fake bus attaches to api/ubus', apiUbus.attach({ ubus: fakeBus }), true);
// The shim's own three doors, wired the same way `bmctl.uc` wires them -
// this is the wiring the shim's header documents, reproduced so a probe can
// prove it rather than assert it by reading the file.
check('api/netifd takes api/ubus, as the shim attaches it', netifdApi.attach({ bus: apiUbus }), true);
check('api/procd takes api/ubus, as the shim attaches it', procdApi.attach({ bus: apiUbus }), true);
check('api/uci takes api/ubus for its commit broadcast, as the shim attaches it',
	uciApi.attach({ bus: apiUbus }), true);
check('the shell recorder attaches', shellApi.attach(fakeShell), true);
check('the fake kernel attaches to netlink', apiRtnl.attach({ rtnl: kernel }), true);

let served = fakeBus.connect();

// Every tool `command -v` asks for, answering present - `packages/ci/probes/
// agent/ctl_readiness.uc`'s own `toolsAllPresent()`. Left unarmed, `bm.api.
// shell.run` logs "the shell answered null, which is not a status" once per
// tool `bm.agent.ctl.readiness.toolsPresent()` asks about (eleven of them,
// on every road below that reads readiness or capacity), and - more than
// noise - `readiness`'s own `dnsmasq` row reads `command -v dnsmasq` FIRST
// and only asks `services.dnsmasq` (procd's answer) once that tool check
// says present; unarmed, the row never reaches procd at all and reads
// `unknown` regardless of what the fake service table holds.
fakeShell.setRun(0);

/** A capturing `io`: `lines` is every write, `last` is the most recent one -
 * which is what a verb's single `%J` line ends up as, matching the way
 * `baseline_2_5_0_cli.uc` reads its own capture. */
function newIo() {
	let lines = [];
	let write = function(text) { push(lines, text); };

	return { out: write, err: write, lines: lines };
}

function lastLine(io) {
	return length(io.lines) ? io.lines[length(io.lines) - 1] : null;
}

function asJson(io) {
	let text = lastLine(io);

	if (type(text) != 'string')
		return null;

	try {
		return json(text);
	}
	catch (e) {
		return null;
	}
}

function run(argv) {
	let io = newIo();
	let code = main(argv, io);

	return { code: code, io: io, json: asJson(io), text: join('', io.lines) };
}

// ------------------------------------------------------------- version, help

let version = run([ 'version', '--json' ]);

check('version exits 0', version.code, 0);
check('version --json parses', type(version.json), 'object');

let unknown = run([ 'not-a-real-verb' ]);

check('an unknown verb exits 1', unknown.code, 1);
says('and names the verb it did not recognise', unknown.text, /not-a-real-verb/);

let guardId = run([ 'info', '--guard-id', 'g1' ]);

check('--guard-id is refused before any verb runs', guardId.code, 2);
says('with the apiVersion-4 sentence', guardId.text, /apiVersion 4/);

// -------------------------------------------------------------------- info

let infoStopped = run([ 'info', '--json' ]);

check('info with no daemon on the bus exits 0', infoStopped.code, 0);
check('and says the service is stopped', infoStopped.json.service, 'stopped');
check('with no started time invented for it', infoStopped.json.started, null);
check('and no uptime invented for it', infoStopped.json.uptime, null);

fakeBus.addObject('bm.agent', {
	info: { call: () => ({ name: 'bm-agent', started: 555, uptime: 10 }), args: {} },
	stats: { call: () => ({ rssKb: 4096, uptime: 10, served: 3 }), args: {} }
});

let infoRunning = run([ 'info', '--json' ]);

check('info with a daemon published on the bus exits 0', infoRunning.code, 0);
check('and says the service is running', infoRunning.json.service, 'running');
check('with the daemon\'s own uptime, not the CLI process\'s', infoRunning.json.uptime, 10);

let statsRunning = run([ 'stats', '--json' ]);

check('stats reads the same live daemon', statsRunning.code, 0);
check('and answers its counters', statsRunning.json.served, 3);

// `dropObject` is the fake bus's own un-publish (`packages/ci/fakes/ubus.uc`,
// `dropObject`/`removed`) - the same "nothing is listening any more" shape a
// stopped daemon leaves, which is what lets `stats`'s OTHER road (§6.2:
// "2.5.0 had two roads, both now read live") be proved in the same run as
// the "never started" one `infoStopped` already covered.
fakeBus.dropObject('bm.agent');

let statsStopped = run([ 'stats' ]);

check('stats once the daemon has gone exits 1', statsStopped.code, 1);
says('with the no-counters sentence', statsStopped.text, /no counters to report/);

fakeBus.addObject('bm.agent', {
	info: { call: () => ({ name: 'bm-agent', started: 555, uptime: 10 }), args: {} },
	stats: { call: () => ({ rssKb: 4096, uptime: 10, served: 3 }), args: {} }
});

// ---------------------------------------------------------- schema, migrate

let schema = run([ 'schema', '--json' ]);

check('schema exits 0 on a router with nothing stamped yet', schema.code, 0);
check('and says so', schema.json.fresh, true);

let migrateDry = run([ 'migrate', '--dry-run', '--json' ]);

check('migrate --dry-run exits 0 with nothing to do', migrateDry.code, 0);

// ------------------------------------------------------------- check-update

let checkUpdate = run([ 'check-update', '--json' ]);

check('check-update refuses with no update_url configured', checkUpdate.code, 1);
says('naming the missing option', checkUpdate.text, /update_url/);

// ------------------------------------------------------------------ update

let updateDry = run([ 'update', '--dry-run', '--json' ]);

check('update --dry-run refuses the same way (no update_url)', updateDry.code, 1);

// THE SAME FIXTURE, THROUGH THE UBUS HANDLER. Neither road has a signed
// manifest to fetch, so both take `apply()`'s earliest refusal - but that is
// still the comparison §6.3 asks for: `cli.uc` builds `{dryRun:true, guard,
// timeout}` by hand and `bm.agent.view.ubus`'s `update_apply` decoder builds
// the same object from `{dry_run:true}` over the bus, and a decode that drifted
// between the two doors would answer two different reasons for the same call.
let ubusUpdateApply = ubusTable().update_apply.call({ args: { dry_run: true } });

check('the CLI and the ubus decoder answer the same refusal for the same fixture',
	ubusUpdateApply.reason, updateDry.json.reason);

let rollbackNone = run([ 'rollback', '--json' ]);

check('rollback with no previous set refuses', rollbackNone.code, 1);
says('naming the missing rollback point', rollbackNone.text, /previous package set/);

// ------------------------------------------------------------- requirements
//
// THE REGRESSION THE ADDENDUM NAMED. `dnsmasq`'s row in `requirements` reads
// `bm.api.procd.running('dnsmasq')`, which answers `null` for every name when
// `api/procd` holds no bus - the exact shape `serviceState()` folds to `''`
// and the model reads as "not asked". Seeding the fake service table AND
// leaving `procdApi.attach` out would still pass every assertion that does
// not look at this one row, which is exactly how the defect shipped
// unnoticed in the T40 port; asserting the row's `ok` is not null is what
// would have caught it.

fakeProcd.seedService('dnsmasq', { dnsmasq: { running: true } });
fakeProcd.publish(served);

let requirements = run([ 'requirements', '--json' ]);

check('requirements exits 0', requirements.code, 0);

function reqRow(found, id) {
	for (let one in found.rows) {
		if (one.id == id)
			return one;
	}

	return {};
}

check('and reads dnsmasq\'s running state through the attached procd bus, not as "not asked"',
	reqRow(requirements.json, 'dnsmasq').ok !== null, true);

// -------------------------------------------------------- install-group, tune

let installGroupDry = run([ 'install-group', 'pppoe', '--dry-run', '--json' ]);

check('install-group --dry-run exits 0', installGroupDry.code, 0);
check('and names the group', installGroupDry.json.group, 'pppoe');
check('without running anything', installGroupDry.json.dryRun, true);

// There is no ubus decoder to compare against any more. `install_packages`
// left the published table at 3.0.0 (T84, D3) and `bmctl install-group` is
// now the only door onto `bm.agent.ctl.install.group` - so the two-door
// comparison that stood here, which is what made a drift between them
// visible, has nothing on its other side. The three assertions above are what
// is left of it, and they read the plan the controller actually built.

let installOneDry = run([ 'install', 'ppp', '--dry-run', '--json' ]);

check('install --dry-run exits 0', installOneDry.code, 0);
check('and answers the plan, not a ring entry', installOneDry.json.dryRun, true);

let tuneBare = run([ 'tune', '--json' ]);

check('tune with no arguments reads the current state', tuneBare.code, 0);

// ---------------------------------------------------------------- capacity

let capacity = run([ 'capacity', '--json' ]);

check('capacity answers on a router with nothing configured', type(capacity.json), 'object');
let supportText = run([ 'capacity' ]);
says('capacity CLI prints the separate router-wide support target', supportText.text, /support target 500 WAN \/ 1000 LAN IP/);
says('capacity CLI keeps an unread active WAN count unknown', supportText.text, /wan configured [^\n]+, active unknown/);

// ---------------------------------------------------------------- selftest

let selftest = run([ 'selftest', '--json' ]);

check('selftest answers a reply object', type(selftest.json), 'object');
check('with one row per READS entry, none raised or missing on the fakes',
	(selftest.json.raised == 0 && selftest.json.missing == 0), true);
check('so it exits 0 on a fully-wired process', selftest.code, 0);

// ---------------------------------------------------------------- contract

let contractMissing = run([ 'contract', 'bm.nonexistent' ]);

check('an object this router carries no contract for exits 1', contractMissing.code, 1);
says('naming the object', contractMissing.text, /bm\.nonexistent/);

// --------------------------------------------------------------- readiness

let readiness = run([ 'readiness', '--json' ]);

check('readiness answers a state', length(readiness.json.state) > 0, true);

// --------------------------------------------------------- dashboard, devices

let dashboard = run([ 'dashboard', '--json' ]);

check('dashboard exits 0 even with nothing sampled yet', dashboard.code, 0);

fakeNetifd.seed({ interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, autostart: true, uptime: 900, 'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ] });
fakeNetifd.publish(served);

let interfaces = run([ 'interfaces', '--json' ]);

check('interfaces exits 0 once netifd has answered a dump', interfaces.code, 0);
check('and lists the one interface seeded', interfaces.json.total, 1);

disk.seed(dnsmasqFixture.DEFAULT_LEASE_FILE,
	dnsmasqFixture.leaseFileText([ { expires: 2000000000, mac: 'aa:bb:cc:00:00:01', ip: '10.9.0.21', host: 'desk' } ]));

let devices = run([ 'devices', '--json' ]);

check('devices exits 0 once the lease file can be read', devices.code, 0);
check('and lists the one lease seeded', devices.json.total, 1);

// -------------------------------------------------------------------- stash

let stashBad = run([ 'stash', '/tmp/not-a-staging-dir' ]);

check('stash refuses a directory that is not a /tmp/bm-stage.XXXXXX name', stashBad.code, 1);

// ------------------------------------------------------------------- config

let configHelp = run([ 'config', 'help' ]);

check('config help exits 0', configHelp.code, 0);
says('and lists the config subcommands', configHelp.text, /snapshot/);

let configList = run([ 'config', 'list', '--json' ]);

check('config list on a router with no snapshots exits 0', configList.code, 0);
disk.unlink('/tmp/dhcp.leases');
let unknownLoad = run(['tune']);
check('tuning advice remains available with unread clients', unknownLoad.code, 0);
says('CLI names unknown clients rather than claiming zero', unknownLoad.text, /for unknown client\(s\)/);
says('CLI distinguishes fallback recommendations from observed load', unknownLoad.text, /Load is incomplete/);

report();
