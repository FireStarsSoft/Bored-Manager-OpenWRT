// `bmpppoe` end to end: `bm.pppoe.view.cli.main(argv, io)` driven with a
// capturing `io`, against a real `bm.pppoe` published on the fake bus - because
// unlike `bmctl`, this CLI answers nothing out of its own process. Every row it
// prints comes back over ubus from the daemon's own session tables, so the
// fixture below is a whole router: a pool, netifd, and the published view.
//
// `main` never calls `exit()` - it returns the code - so this probe calls it
// directly rather than isolating a script with `loadfile()`.
//
// THE TWO STREAMS ARE CAPTURED SEPARATELY, which is the thing a probe copied
// from `packages/ci/probes/cli/bmctl.uc` would lose: that one points `out` and
// `err` at one array. 2.5.0's `bmpppoe` writes every refusal a VERB ANSWERED to
// stdout and only `fail()`'s own sentences and the unknown-command road to
// stderr, and anything piping `bmpppoe list` into a file depends on the split.
// So `newIo()` here keeps two arrays and the assertions say which stream a
// sentence landed on.
//
// THE EXIT-CODE TABLE IS WRITTEN OUT ONE VERB AT A TIME, including the one
// asymmetry nothing else records: `carriers --json` exits 0 even when the verb
// REFUSED, because the JSON road answers before the `ok` test. That is 2.5.0's
// contract, a tidy port would "fix" it, and no key-based gate would notice.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeNetifd from 'netifd';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as live from 'bm.pppoe.ctl.live';
import { table as pppoeTable } from 'bm.pppoe.view.ubus';
import { main } from 'bm.pppoe.view.cli';

import { check, says, report } from 'probe';

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);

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

// ------------------------------------------------- help, before any daemon
//
// `help` answers without touching the bus at all, which is what makes it the
// one verb that works on a router where nothing is running.

let helped = run([ 'help' ]);

check('help exits 0', helped.code, 0);
says('and prints the usage', helped.out, /usage: bmpppoe <command>/);
check('on stdout', helped.outCount > 0, true);
check('and writes nothing to stderr', helped.errCount, 0);
says('listing the six console verbs the README promises',
	helped.out, /up SECTION\.\.\./);

check('-h is the same road', run([ '-h' ]).code, 0);
check('and so is no command at all', run([]).code, 0);

// ------------------------------------------ an unknown verb, and no daemon

let unknown = run([ 'not-a-real-verb' ]);

check('an unknown verb exits 1', unknown.code, 1);
says('and names it', unknown.err, /unknown command "not-a-real-verb"/);
check('ON STDERR, with stdout untouched', unknown.outCount, 0);

// Nothing is published yet, so every verb that needs the daemon says so - and
// says it on stderr, because this is `fail()`'s road and not a verb's answer.
let noDaemon = run([ 'status' ]);

check('with no bm.pppoe on the bus, status exits 1', noDaemon.code, 1);
says('with the sentence that names the init script', noDaemon.err, /is not answering. Is \/etc\/init.d\/bm-pppoe running\?/);
check('on stderr', noDaemon.outCount, 0);

// ---------------------------------------------------------------- the router

let uci = cursor();

uci.set('bm_pppoe', 'main', 'pppoe');
uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'proto', 'static');
uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
uci.set('firewall', 'defs', 'defaults');
uci.set('firewall', 'defs', 'flow_offloading', '1');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));
seed('/proc/self/status', 'VmRSS:' + chr(9) + '4096 kB' + chr(10));
seed('/etc/config/network', 'seeded so the daemon can stat it');

let conn = fakeBus.connect();

check('bm.pppoe publishes onto the bus', (apiUbus.serve('bm.pppoe', pppoeTable()) !== null), true);

// ------------------- the carriers asymmetry, before this router has any device
//
// Asked HERE because it is the only moment the fixture has no road to a device
// at all: `network.device` is not published yet and nothing is seeded under
// /sys/class/net, so `carriers` really refuses. Arranging it after the seeds -
// by dropping the bus object alone - leaves the sysfs road answering and the
// assertion below passes on a reply that never refused, which is what the first
// version of this file did.
let refused = run([ 'carriers' ]);

check('with no netifd and no sysfs, carriers exits 1', refused.code, 1);
says('through fail(), so the sentence is on stderr', refused.err, /neither netifd nor/);

let refusedJson = run([ 'carriers', '--json' ]);
let refusedBody = parsed(refusedJson.out);

// Read defensively: a plant that moves the `ok` test in front of the JSON road
// leaves nothing on stdout at all, and `parsed(...).ok` would take this probe
// down in the line below instead of reding at the assertion that names the
// claim - which teeth.mjs rightly refuses as a failure for the wrong reason.
check('carriers --json prints the refusal as an object',
	(type(refusedBody) == 'object') ? refusedBody.ok : null, false);
check('AND EXITS 0 EVEN THOUGH THE VERB REFUSED - 2.5.0-s asymmetry, kept on purpose',
	refusedJson.code, 0);

// NOW the router has a device, which is what everything below needs and what
// the carriers refusal above needed the absence of.
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));

const PREFIX = 'cli';

let made = pppoeTable().pool_add.call({ args: {
	id: PREFIX, mode: 'multi', prefix: PREFIX, carrier: 'eth1',
	username: 'user@isp', password: 'pw', table_base: 10000, zone: 'bmwanpool',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 } ]
} });

check('the pool the CLI will read was created', made.created, 3);

for (let vlan in [ 101, 102, 103 ]) {
	fakeNetifd.seed({
		interface: PREFIX + vlan, proto: 'pppoe', device: 'eth1.' + vlan,
		l3_device: 'pppoe-' + PREFIX + vlan, up: (vlan != 103), pending: false,
		available: true, autostart: true, uptime: 900, ip4table: 10000 + vlan,
		'ipv4-address': [ { address: '100.70.0.' + vlan, mask: 32 } ]
	});
}

fakeNetifd.publish(conn);

live.load();
live.begin(null);

// -------------------------------------------------------------- status

let status = run([ 'status' ]);

check('status exits 0', status.code, 0);
says('and names the package and the module API', status.out, /bm-pppoe-pool [0-9]+\.[0-9]+\.[0-9]+ \(module API 6\)/);
says('with the table header a person has learned to read',
	status.out, /POOL +MODE +CARRIER +MEMBERS +UP +DIAL +DOWN +ERROR +STOP +RX +TX/);
says('and the pool on a row of its own', status.out, /cli +multi +eth1/);
says('and the pass block, which is the second call it makes', status.out, /pass: config [0-9]+ ms/);
check('with nothing on stderr', status.errCount, 0);

let statusJson = run([ 'status', '--json' ]);

check('status --json exits 0', statusJson.code, 0);
check('and prints one JSON object', type(parsed(statusJson.out)), 'object');
check('which is the info reply, not the table', parsed(statusJson.out).name, 'bm-pppoe-pool');

// -------------------------------------------------------------- list

let listed = run([ 'list' ]);

check('list exits 0', listed.code, 0);
says('with its own header', listed.out, /SECTION +VLAN +DEVICE +STATE +ADDRESS +TABLE +ERROR/);
says('and a row per member', listed.out, /cli101 +101 +eth1\.101 +up/);
check('three of them plus the header', listed.outCount, 4);

check('--pool narrows to one pool and finds it', run([ 'list', '--pool', PREFIX ]).code, 0);
check('and a pool that does not exist prints the empty sentence',
	run([ 'list', '--pool', 'nosuch' ]).out, 'no members\n');

// The paired form of the same flag, which is its own branch in the parser.
says('--pool=ID is the same road', run([ 'list', '--pool=' + PREFIX ]).out, /cli101/);

check('list --json parses', type(parsed(run([ 'list', '--json' ]).out)), 'object');

// ------------------------------------- a member recorded but not written
//
// `printStatus` has five conditional blocks - the unwritten line, the legacy
// paragraph, the empty road, the flow-offload sentence and the `blind`
// sentence - and until T52 no probe in this tree reached ANY of them. Two of
// the five are named by `packages/docs/parity.md`'s own rows: row 7 cited this
// file for "the `unwritten` sentence `bmpppoe status` prints" while this file
// did not contain the word, and row 43's README half ("`bmpppoe status` must
// show it as legacy too") had no mirror at all. Both are asserted here now.
//
// The section is deleted UNDER the daemon, which is manual test 7's own
// method (`uci delete network.<prefix>101`), and `pass()` is what makes the
// store notice - the same pair `packages/ci/probes/pool-lifecycle.uc:349-350`
// uses. The row does not vanish: the RECORD still names the member, and a pool
// that quietly shrank because somebody edited /etc/config/network by hand is
// the failure this whole shape exists to prevent.
uci.delete('network', 'cli102');
live.pass();

let short = run([ 'status' ]);

check('status still exits 0 with a member missing from /etc/config/network', short.code, 0);
says('and says how many are recorded but not written, and what to do about it', short.out,
	/1 member\(s\) are recorded but not written - run `bmpppoe set cli --from FILE` or delete the pool/);

says('while list shows that member as unwritten', run([ 'list' ]).out, /cli102 +102 +[^ ]+ +unwritten/);

// -------------------------------------------------------------- carriers

let carriers = run([ 'carriers' ]);

check('carriers exits 0', carriers.code, 0);
says('with its header', carriers.out, /DEVICE +UP +MAC/);
says('and the carrier this router has', carriers.out, /eth1 +up +aa:bb:cc:dd:ee:ff/);

// -------------------------------------------------------------- stats

let stats = run([ 'stats' ]);

check('stats exits 0', stats.code, 0);
check('and prints JSON whether or not --json was asked for', type(parsed(stats.out)), 'object');
check('which carries the counters', parsed(stats.out).sessions > 0, true);

// ----------------------------------------------------------- reconcile

let reconciled = run([ 'reconcile' ]);

check('reconcile exits 0', reconciled.code, 0);
check('and says how many pools it read', reconciled.out, 'read 1 pool(s)\n');
check('reconcile --json is the reply instead', type(parsed(run([ 'reconcile', '--json' ]).out)), 'object');

// ------------------------------------------------------- the five actions

for (let verb in [ 'up', 'down', 'redial', 'enable', 'disable' ]) {
	let acted = run([ verb, PREFIX + '101' ]);

	check(verb + ' on a named section exits 0', acted.code, 0);
	check('and says how many members it touched', acted.out, verb + ': 1 member(s)\n');
}

// `slice(args, 1)` is what takes the VERB off the positional list, and this is
// the one road that can see it: with the verb left in, the list is not empty
// and the call goes to the daemon instead of being refused here.
let noNames = run([ 'up' ]);

check('an action naming no section exits 1', noNames.code, 1);
says('and says how to find one, which is the CLI refusing rather than the daemon',
	noNames.err, /which sections\? try `bmpppoe list`/);
check('on stderr, because that is fail()-s road', noNames.outCount, 0);
check('and nothing was printed to stdout, because the daemon was never asked',
	noNames.outCount, 0);

// A section this package does not own: the verb ANSWERS a refusal, so it goes
// to stdout and the exit code is 1 - a different road from `fail()` above, and
// the asymmetry is the thing worth pinning.
let foreign = run([ 'down', 'wan' ]);

check('an action on a foreign section exits 1', foreign.code, 1);
says('with the daemon-s own sentence', foreign.out, /none of those sections belong to a pool on this router/);
check('ON STDOUT, because the verb answered it rather than the CLI refusing',
	foreign.outCount > 0, true);
check('and nothing on stderr', foreign.errCount, 0);

// The controller's actual partial refusal must survive both CLI output modes.
check('the owned member can lose its RPC object', fakeBus.dropObject('network.interface.' + PREFIX + '101'), true);
for (let verb in [ 'up', 'down', 'redial', 'enable', 'disable' ]) {
    let plain = run([ verb, PREFIX + '101' ]);
    check('unacknowledged ' + verb + ' exits 1', plain.code, 1);
    says('unacknowledged ' + verb + ' is explained on stdout', plain.out, /did not acknowledge.*cli101/);
    let jsonReply = run([ verb, PREFIX + '101', '--json' ]);
    check('unacknowledged ' + verb + ' also exits 1 with JSON', jsonReply.code, 1);
    check('JSON does not turn unacknowledged ' + verb + ' into success', parsed(jsonReply.out).ok, false);
}
fakeNetifd.publish(conn);

// --------------------------------------------------------- check/create/set

let checkNoId = run([ 'check' ]);

check('check with no id exits 1', checkNoId.code, 1);
says('and shows the shape', checkNoId.err, /bmpppoe check fpt1 --from \/tmp\/spec.json/);

let checkNoFrom = run([ 'check', 'fpt1' ]);

check('check with no --from exits 1', checkNoFrom.code, 1);
says('and says where the file has to be', checkNoFrom.err, /the file has to be in \/tmp/);

check('create with no id exits 1', run([ 'create' ]).code, 1);
check('create with no --from exits 1', run([ 'create', 'x' ]).code, 1);
check('set with no id exits 1', run([ 'set' ]).code, 1);
check('set with no --from exits 1', run([ 'set', 'x' ]).code, 1);
check('delete with no id exits 1', run([ 'delete' ]).code, 1);

// A create whose payload file is not there: the daemon refuses, the CLI prints
// the daemon's sentence on stdout and exits 1.
let created = run([ 'create', 'newpool', '--from', '/tmp/nothing-here.json' ]);

check('create with an unreadable payload exits 1', created.code, 1);
check('with the refusal on stdout', created.outCount > 0, true);

// -------------------------------------------------------------- delete

let deleted = run([ 'delete', PREFIX ]);

check('delete exits 0', deleted.code, 0);
says('and says what it removed', deleted.out, /deleted cli: [0-9]+ interface\(s\) removed/);

let gone = run([ 'delete', PREFIX ]);

check('deleting it again exits 1', gone.code, 1);
check('with the refusal on stdout, not stderr', gone.errCount, 0);

// ------------------------------------ the empty road, and the legacy block
//
// Reached HERE because it is the only moment this router has no pool of either
// kind: the v2 pool has just been deleted and no legacy batch is seeded yet.
// The two are one branch in `printStatus` - the empty sentence is printed only
// when BOTH lists are empty - so asserting it before seeding the legacy pool is
// what makes the seeded case below a different road rather than the same one.
let bare = run([ 'status' ]);

check('a router with no pools of either kind still exits 0', bare.code, 0);
says('and says so rather than printing an empty table', bare.out, /No pools on this router yet\./);
says('naming all three ways to make one', bare.out, /bmpppoe create ID --from FILE/);

// A pool of the model 1.x wrote: a `pool` section carrying `seq_from`, which is
// the one key `records.legacyPools()` reads to tell the two models apart.
uci.set('bm_pppoe', 'oldbatch', 'pool');
uci.set('bm_pppoe', 'oldbatch', 'prefix', 'ppp');
uci.set('bm_pppoe', 'oldbatch', 'carrier', 'eth1');
uci.set('bm_pppoe', 'oldbatch', 'seq_from', '1');
uci.set('bm_pppoe', 'oldbatch', 'seq_to', '3');
live.load();

let old = run([ 'status' ]);

check('a router carrying only a legacy batch exits 0', old.code, 0);
says('and heads the block with what can be done to it', old.out,
	/Pools from the old model - only delete works on these:/);
says('naming the batch, its prefix, its carrier and how many sessions it has', old.out,
	/oldbatch +prefix ppp +carrier eth1 +sessions 3/);
check('and the empty sentence is NOT printed, because a legacy pool is still a pool',
	length(match(old.out, /No pools on this router yet\./)) > 0, false);

// -------------------------------------------------------------- settings

let settings = run([ 'settings' ]);

check('settings exits 0', settings.code, 0);
check('and prints the record as JSON', type(parsed(settings.out)), 'object');
check('with the four keys', parsed(settings.out).counter_interval, 5);

let set = run([ 'settings', '--set', 'counter_interval=9' ]);

check('settings --set exits 0', set.code, 0);
check('and prints the settings back', parsed(set.out).counter_interval, 9);
check('which really reached the daemon', parsed(run([ 'settings' ]).out).counter_interval, 9);

// `--set` accumulates, which is load-bearing: the verb loops the whole list.
let two = run([ 'settings', '--set', 'counter_interval=7', '--set', 'redial_batch=3' ]);

check('two --set flags both land', parsed(two.out).counter_interval + ':' + parsed(two.out).redial_batch, '7:3');

let badSet = run([ 'settings', '--set', 'nonsense=1' ]);

check('a --set key it does not know exits 1', badSet.code, 1);
says('and lists the four it does', badSet.err, /--set takes enabled=0\|1, counter_interval=N/);

let outOfRange = run([ 'settings', '--set', 'counter_interval=0' ]);

check('a value out of range exits 1', outOfRange.code, 1);
says('with the daemon-s own range sentence, on stdout', outOfRange.out, /counter_interval has to be 1 to 300 seconds/);

// --------------------------------------------------- a daemon that stopped
//
// Not the same road as the empty bus at the top of this file: there the object
// had never been published, here it goes away under a CLI that was working a
// moment ago - which is what `/etc/init.d/bm-pppoe stop` looks like from here.
//
// WHAT THIS CANNOT REACH, said rather than left as a gap: `bm.api.ubus.has`
// has a THIRD answer, `null`, for a bus that would not say - and the CLI treats
// only a true as yes for that reason. `packages/ci/fakes/ubus.uc`'s `lose()`
// does not reach `list()`, so this fake can answer true or false and never
// null; the `=== true` reading in `ctl/daemon.uc running()` is therefore not
// provable here and carries its own paragraph instead.

fakeBus.dropObject('bm.pppoe');

let stopped = run([ 'status' ]);

check('a daemon that went away mid-session exits 1', stopped.code, 1);
says('with the sentence that names the init script', stopped.err, /is not answering. Is \/etc\/init.d\/bm-pppoe running\?/);
check('on stderr, with nothing on stdout', stopped.outCount, 0);

report();
