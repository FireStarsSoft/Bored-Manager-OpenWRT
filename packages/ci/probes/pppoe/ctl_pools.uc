// `bm/pppoe/ctl/pools.uc` and `bm/pppoe/ctl/records.uc`: the five verbs, the
// order they write in, the firewall they derive, and the guard they run inside.
//
// WHAT THIS ASKS THAT `packages/ci/probes/pool-lifecycle.uc` DOES NOT. That one
// drives the daemon end to end through `bm.pppoe.service` and asserts the
// sections and options a pool produces - the derivations. This one asks the
// controller directly, with the api layer's own fakes underneath, so it can see
// the things a reply never shows:
//
//   THE GUARD. Four verbs arm; `pool_check` does not. The caller is injected,
//   so "no `guard_arm` reached the bus unless the call said `guard:'arm'`" is a
//   reading of what the bus was asked rather than a reading of a reply.
//   THE RELOADS. One network reload for a burst of edits, and the firewall
//   reload as an argv on `api/shell`'s recorder - which is also how the
//   injected `system()` runner `pppoed.uc` used to hand in stopped being
//   needed.
//   THE PAYLOAD DOOR. `api/fs.takePayload`'s eight refusals, each mapped to the
//   sentence a surface renders. Three of the eight are new at T47 and close a
//   way a world-writable /tmp turns `pool_create` into an arbitrary-file read
//   as root.
//   THE FIREWALL, ADOPTED. A zone LuCI wrote is `config zone 'cfg0492bc'` with
//   `option name 'wan'`; a pool joining it must edit THAT section and must not
//   rename it or write a second one. And every entry this package does not own
//   - an inverted one included - comes back in the order it was in.
//   THE COST. A create of N members is a bounded number of cursors, not one per
//   member: a count, never a duration, for the reason
//   `packages/ci/probes/pool-scale.uc` gives.
//
// NO CLOCK ASSERTION ANYWHERE. The coalescer's window is the fake uloop's
// virtual clock, wound by `advance()`; `created` timestamps are read back as
// whatever `time()` answered and never compared to a literal.

import { chmod, mkdir, seed, wipe } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fault from 'fs_faults';
import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';
import * as fakeLoop from 'uloop';

import * as apiFs from 'bm.api.fs';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProcd from 'bm.api.procd';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as apiLoop from 'bm.api.loop';
import * as clock from 'bm.lib.clock';
import * as log from 'bm.lib.log';

import * as network from 'bm.pppoe.ctl.network';
import * as pools from 'bm.pppoe.ctl.pools';
import * as records from 'bm.pppoe.ctl.records';
import { read as reloadConfiguration } from 'bm.pppoe.ctl.reload_config';

import { check, report, says } from 'probe';

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);
check('reload work attaches to the loop', apiLoop.attach({ uloop: fakeLoop }), true);
clock.attach({ millis: () => 1000 + fakeLoop.now() });

// ---------------------------------------------------------------- the router
//
// One carrier, a LAN, a stock firewall, and a kernel new enough for `mtu_fix` -
// which is not decoration: below 4.10 fw4 skips the WHOLE zone, so
// `api/firewall.ensureZone` refuses to write it, and a pool asks for `mtu_fix`
// by default.

let uci = cursor();

// THE GUARD POLICY, PINNED. This file is about what a pool write does to
// uci, netifd and the firewall, not about the countdown around it, and every
// scenario below names `guard` explicitly when it means to. Until 3.0.0 an
// unset option was already `off` and this line did not have to exist; the
// 3.0.0 default is `auto` (T84), which would send every write here down the
// arming road and leave the replies below waiting on a bus this fixture
// never answers.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'off');

uci.set('bm_pppoe', 'main', 'pppoe');

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'device', 'br-lan');

// The zone LuCI wrote, holding the LAN - and deliberately NOT called `lan`.
// Every stock OpenWrt calls it that, but the name is configuration like any
// other, and a forwarding whose `src` names a zone fw4 has never heard of is
// silently dropped: every session dials and not one packet crosses. The section
// name differs from `option name` too, which is the shape `ensureZone` cannot
// address and the reason `writeZoneShape` has a second road at all.
uci.set('firewall', 'cfg0492bc', 'zone');
uci.set('firewall', 'cfg0492bc', 'name', 'lanside');
uci.set('firewall', 'cfg0492bc', 'network', [ 'lan' ]);

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/meminfo', 'MemTotal:        2048000 kB' + chr(10) + 'MemAvailable:    1500000 kB' + chr(10));
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/sys/class/net/eth2/address', 'aa:bb:cc:dd:ee:01' + chr(10));
seed('/sys/class/net/eth2/operstate', 'up' + chr(10));
mkdir('/sys/module', 0o755);
mkdir('/sys/module/macvlan', 0o755);

// What the router answers on the bus. `network.device status` is netifd's own
// reading; `network reload` is the one the coalescer asks for, counted here.
let reloads = 0;

fakeBus.addObject('network', {
	reload: { call: function(req) { reloads++; return {}; }, args: {} }
});
// This fixture materializes committed configuration immediately. Queue timing
// and pending failures have their own probe; this one tests pool derivation.
fakeBus.addObject('network.interface', { dump: { args: {}, call: function() {
	let rows = [];
	for (let row in apiUci.snapshot('network').sections) {
		if (row.type == 'interface')
			push(rows, { interface: row.name, proto: row.options.proto,
				device: row.options.device, available: true, up: false, pending: false });
	}
	return { interface: rows };
} } });

fakeBus.addObject('network.device', {
	status: {
		call: function(req) {
			let devices = {
				eth1: { present: true, up: true, carrier: true, macaddr: 'AA:BB:CC:DD:EE:FF', type: 'ethernet' },
				eth2: { present: true, up: false, carrier: false, macaddr: 'aa:bb:cc:dd:ee:01', type: 'ethernet' },
				'br-lan': { present: true, up: true, carrier: true, type: 'bridge' }
			};
			return exists(req.args, 'name') ? (devices[req.args.name] ?? 2) : devices;
		},
		args: { name: '' }
	}
});

// Every `/etc/init.d/<service> <verb>` answers 0, and the recorder keeps the
// argv: this is the whole of what replaced `service.attachSystem`.
fakeShell.setRun(0, '');

// ------------------------------------------------------- what the router reads
//
// `deviceInfo` is two keys out of two very different readings. netifd answers
// `present/up/carrier/macaddr/type`; /sys/class/net answers `operstate` and an
// `address`. Both are narrowed to `{up, macaddr}` because that is all the gate
// asks, and the MAC is handed over in whatever case it was written in - `macFor`
// lowercases it itself, which is why `pool-lifecycle.uc` can assert the formula
// against an upper-case carrier.
let told = pools.deviceInfo();

check('netifd answers first', told.eth1.up, true);
check('and its macaddr comes through as written', told.eth1.macaddr, 'AA:BB:CC:DD:EE:FF');
check('a device that is down reads down', told.eth2.up, false);
check('the carrier MAC is lowercased for the formula', pools.carrierMacOf('eth1', null), 'aa:bb:cc:dd:ee:ff');
check('and is read off /sys for a device no reading named', pools.carrierMacOf('eth9', { eth9: { macaddr: '' } }), '');

fakeBus.addObject('network.device.empty', {});
fakeBus.dropObject('network.device');
fakeBus.addObject('network.device', {
	status: { call: function(req) { return {}; }, args: {} }
});

let emptyTable = pools.deviceInfo();

// Read defensively, so a reading that lost the fallback prints WRONG here
// rather than taking the probe down on a null one line later: a case that
// crashes proves nothing, because the assertion it was meant to red never ran.
check('NETIFD ANSWERING AN EMPTY TABLE IS NOT AN ANSWER - /sys answers instead',
	(type(emptyTable) == 'object' && type(emptyTable.eth1) == 'object') ? emptyTable.eth1.up : null, true);

fakeBus.dropObject('network.device');
let fallback = pools.deviceInfo();
check('with netifd gone, /sys/class/net answers instead', fallback.eth1.up, true);
check('and its address is already lower case there', fallback.eth1.macaddr, 'aa:bb:cc:dd:ee:ff');
check('a device /sys has but netifd did not name is there too', (fallback.eth2 !== null), true);
// COUNTED FROM HERE ON, because `gate()`'s cost is a count of router reads and
// no reply shows it. `pools.deviceInfo` caches nothing, so one `status` call
// here is one `gate()` - which is what makes "the pre-flight ran twice"
// something a probe can see at all.
let deviceReads = 0;

fakeBus.addObject('network.device', {
	status: {
		call: function(req) {
			deviceReads++;

			let devices = { eth1: { present: true, up: true, macaddr: 'aa:bb:cc:dd:ee:ff' },
				eth2: { present: true, up: true, macaddr: 'aa:bb:cc:dd:ee:01' } };
			return exists(req.args, 'name') ? (devices[req.args.name] ?? 2) : devices;
		},
		args: { name: '' }
	}
});

check('the macvlan module is loaded', pools.macvlanReady(), true);
check('every network section name is known', pools.networkSectionNames().lan, true);

let facts = pools.routerFacts();
check('the router facts carry what /proc said', facts.memTotalKb, 2048000);
check('and what fw4 says about offload', facts.flowOffload, false);
check('and how many members this router carries, which is none yet', facts.members, 0);

// ---------------------------------------------------------------- the guard
//
// The four verbs that arm, and the one that does not. `caller` is injected, so
// what reaches the bus is a reading rather than an inference.

let asked = [];
let held = null;

/** `api/ubus.callAsync`'s shape: the reply arrives through `cb`, later. */
function holding(object, method, args, cb) {
	push(asked, { object: object, method: method, args: args });
	held = cb;

	return { ok: true };
}

function armMethods() {
	let out = [];

	for (let one in asked)
		push(out, one.method);

	return join(',', out);
}

let spec = {
	id: 'fpt1', mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	username: 'u@isp', password: 'pw1', table_base: 10000,
	zone: 'bmwanpool', members: [ { vlan: 101 }, { vlan: 102 } ]
};

// pool_check writes nothing and is not on §5.2's arming list, so it takes no
// `done` and no caller at all.
asked = [];
let checked = pools.check(spec);

// Assert the reply contract before a later preflight dereferences its data.
// A guard-wrapped pool_check returns a non-verdict; that must fail here,
// rather than aborting at the capacity assertions below.
check('pool_check answers a verdict', (type(checked) == 'object') ? checked.ok : null, true);
check('and the router facts beside it',
	(type(checked) == 'object' && type(checked.router) == 'object'), true);
check('AND NOTHING WAS ASKED OF bm.agent', length(asked), 0);
check('AND ITS REPLY CARRIES NO GUARD RECORD AT ALL',
	(type(checked) == 'object') ? exists(checked, 'guard') : null, false);

// A real pool preflight projects its own new members into the router total.
// These are logical WAN sections, not extra pools that trip pool validation.
for (let i = 0; i < 500; i++) {
	uci.set('network', 'support' + i, 'interface');
	uci.set('network', 'support' + i, 'proto', 'dhcp');
}
uci.commit('network');
let supportChecked = pools.check(spec);
let supportFindings = type(supportChecked) == 'object' ? supportChecked.findings : null;
check('projected pool preflight returns a findings array', type(supportFindings), 'array');
let supportWarnings = filter(type(supportFindings) == 'array' ? supportFindings : [],
	(one) => one.label == 'support' && one.level == 'warning');
check('pool preflight warns about the projected router total', length(supportWarnings), 1);
check('pool preflight does not block a supported technical configuration for a warning',
	type(supportChecked) == 'object' ? supportChecked.ok : null, true);
for (let i = 0; i < 500; i++) uci.delete('network', 'support' + i);
uci.commit('network');

// `guard` absent, policy `off` (this file pins it - see the seed above): the
// work runs and the bus is not touched.
asked = [];
let replied = null;
pools.add(spec, (value) => { replied = value; return value; }, holding);

check('an unguarded create ran', replied.ok, true);
check('and says the guard was not armed', replied.guard.armed, false);
check('AND NO guard_arm REACHED THE BUS', armMethods(), '');
check('the pool exists', uci.get('bm_pppoe', 'fpt1', 'prefix'), 'fpt');
check('with one member section per VLAN', uci.get('bm_pppoe', 'fpt1_101', 'vlan'), '101');
check('and its interfaces', uci.get('network', 'fpt101', 'proto'), 'pppoe');

// `guard:'arm'`: `guard_arm` goes out, the work does NOT run, and nothing is
// replied - both or neither - until the agent answers.
asked = [];
held = null;
replied = null;

let armedSpec = {
	id: 'vnpt', mode: 'multi', prefix: 'vnp', carrier: 'eth1',
	username: 'a@vnpt', password: 'pv', table_base: 20000,
	zone: 'bmwanpool', members: [ { vlan: 201 } ], guard: 'arm'
};

pools.add(armedSpec, (value) => { replied = value; return value; }, holding);

check("guard:'arm' asks bm.agent to arm", armMethods(), 'guard_arm');
check('naming the verb as the reason', asked[0].args.reason, 'pool_add');
check('on the agent object', asked[0].object, 'bm.agent');
check('AND THE POOL IS NOT WRITTEN while the arm answer is outstanding',
	uci.get('bm_pppoe', 'vnpt'), null);
check('AND NOTHING HAS BEEN REPLIED', replied, null);

held({ ok: true, data: { ok: true, snapshot: 'guard-pool_add', deadline: 2200 } });

check('the arm answer arrives and the pool is written', uci.get('bm_pppoe', 'vnpt', 'prefix'), 'vnp');
check('and only then does the reply go out', replied.ok, true);
check('carrying the snapshot it runs under', replied.guard.snapshot, 'guard-pool_add');
check('and the armed flag', replied.guard.armed, true);

// A guard already armed is the ONE arm answer that refuses: layering a second
// unconfirmed change on the first is the state commit-confirm exists to prevent.
asked = [];
held = null;
replied = null;

pools.set({ id: 'fpt1', label: 'Front desk', guard: 'arm' },
	(value) => { replied = value; return value; }, holding);
// THE ARM HAS TO HAVE GONE OUT BEFORE THERE IS AN ANSWER TO HAND BACK, and
// since T52 that is a real condition rather than a certainty: `pool_set` now
// decides its cheap refusals BEFORE the wrapper (O102, the block below), so a
// call that is refused early never reaches `holding` and `held` stays null.
// Asserted, then guarded - a bare `held(...)` on a null raises "left-hand side
// is not a function" and takes the rest of this file with it, which is how a
// plant in `ctl/records.uc` reddening at a completely different assertion
// turned up as "red for the wrong reason" during T52's teeth run.
check('the edit asked bm.agent to arm before anything could answer', armMethods(), 'guard_arm');

if (type(held) == 'function')
	held({ ok: true, data: { ok: false, reason: 'a guard is already armed - confirm or cancel it first' } });

check('a live guard refuses the edit', replied.ok, false);
says('in the agent-s own words', replied.reason, /a guard is already armed/);
check('AND THE EDIT DID NOT HAPPEN', uci.get('bm_pppoe', 'fpt1', 'label'), null);

// `guard:'off'` runs unguarded and asks nothing, which is what `bmctl
// --no-guard` and the app's deliberate sites send.
asked = [];
replied = null;
pools.set({ id: 'fpt1', label: 'Front desk', guard: 'off' },
	(value) => { replied = value; return value; }, holding);

check("guard:'off' ran", replied.ok, true);
check('asked nothing of bm.agent', armMethods(), '');
check('and the edit landed', uci.get('bm_pppoe', 'fpt1', 'label'), 'Front desk');

// ----------------------------------------- O102: a refused write arms nothing
//
// The four pool verbs take the same road `settings_set` took at T52: the checks
// that write nothing run BEFORE `withGuardAsync`, so a call that was never
// going to succeed never costs `bm.agent` a snapshot or a countdown - and never
// locks the corrected call out behind `a guard is already armed`, which is the
// half that actually stopped operators (see
// `packages/ci/probes/pppoe/ctl_actions.uc`'s O102 block for the full reasoning
// and T49's own note asking for this number to move).
//
// `guard:'arm'` on BOTH calls, deliberately: on the `off` road nothing arms
// anyway, so a probe that sent `off` here would assert nothing at all. This is
// the shape that would have armed before T52.
asked = [];
replied = null;

pools.set({ id: 'fpt1', mode: 'single', guard: 'arm' },
	(value) => { replied = value; return value; }, holding);

// EVERY READ OF `replied` BELOW IS GUARDED, and that is not defensive style for
// its own sake. A plant that takes the early check away sends this call through
// `withGuardAsync`, which on the `arm` road replies NOTHING until `held(...)`
// answers - so `replied` is null, and `replied.ok` would raise and kill the
// probe before the assertion that names the claim. teeth.mjs rightly refuses a
// case that reds for the wrong reason, so the case would prove nothing.
check('AND NO guard_arm REACHED THE BUS, though the call asked for one (O102)',
	armMethods(), '');
check('a spec the gate refuses is refused',
	(type(replied) == 'object') ? replied.ok : null, false);
check('while the caller still gets the findings it needs to fix the spec',
	(type(replied) == 'object') ? type(replied.findings) : null, 'array');
check('and a guard record saying nothing was armed',
	(type(replied) == 'object' && type(replied.guard) == 'object') ? replied.guard.armed : null, false);
check('AND THE EDIT DID NOT HAPPEN', uci.get('bm_pppoe', 'fpt1', 'mode'), 'multi');

asked = [];
replied = null;

pools.remove({ id: 'nosuchpool', guard: 'arm' },
	(value) => { replied = value; return value; }, holding);

check('and a delete naming no pool armed nothing either', armMethods(), '');
check('while still being refused', (type(replied) == 'object') ? replied.ok : null, false);
says('by name', (type(replied) == 'object') ? replied.reason : '', /^no pool called nosuchpool$/);

// ------------------------- O102's other half: the road that arms nothing pays
//                           nothing, which is a COUNT and not a duration
//
// A pre-flight buys exactly one thing: a snapshot and a countdown `bm.agent`
// never has to spend. On `guard:'off'` - the shipped default on every router
// today, what `bmctl --no-guard` sends, and what all but two calls in this file
// send - there is nothing to buy, and on `pool_add`/`pool_set` there is a great
// deal to lose: `pools.gate()` dumps netifd, reads `/sys`, walks the whole of
// `/etc/config/network` and reads every pool record twice over. T52's first
// draft ran it out here unconditionally, so every ACCEPTED write did all of
// that TWICE - on the two verbs §7 already counts as expensive at 5000
// sessions. `writeRefusal` and `deleteRefusalEarly` now ask
// `bm.ctl.guarded.wouldArm` first and stand down where nothing would arm.
//
// ASSERTED ON AN ACCEPTED WRITE, DELIBERATELY, and this is the half that took a
// second reading to get right: on a REFUSED write the pre-flight answers and
// the verb body never runs, so the router is read once either way and the
// number proves nothing. The extra read only exists where the gate PASSES.
//
// TWO IS THE NUMBER `pool_set` HAS ALWAYS HAD, and both readings have a name:
// `gate()` takes one (`devices: deviceInfo()`, `bm/pppoe/ctl/pools.uc:417`) and the
// reconciler takes another for the carrier's MAC
// (`carrierMacOf(one.carrier, null)`, `bm/pppoe/ctl/pools.uc:923`, which passes `null`
// and so dumps netifd again for one address the gate had already read). The
// second one is older than this refactor and is left alone here; it is noted in
// T52's residue list rather than fixed from a verification task. THREE is the
// number T52's first draft produced, and the only thing this assertion is
// really watching: take the `wouldArm` line out of `writeRefusal` and it is 3.
asked = [];
replied = null;

let readsBefore = deviceReads;

pools.set({ id: 'fpt1', label: 'Reception', guard: 'off' },
	(value) => { replied = value; return value; }, holding);

check('an accepted edit on the off road lands', (type(replied) == 'object') ? replied.ok : null, true);
check('and the label is what it wrote', uci.get('bm_pppoe', 'fpt1', 'label'), 'Reception');
check('AND THE ROUTER WAS READ TWICE, NOT THREE TIMES - the O102 pre-flight stands down where no guard would arm',
	deviceReads - readsBefore, 2);

// ----------------------------------------------------------- the payload door
//
// `pool_create` takes a path, never a spec: a password that was an argument is a
// password in `/proc/<pid>/cmdline`. Eight refusals, each rendered as a sentence
// rather than as the api's slug - the three marked NEW close a way a
// world-writable /tmp turns this into an arbitrary-file read as root.

check('pool_create with no source at all is refused',
	pools.create({ id: 'tst1', source: '' }, (v) => v, holding).ok, false);
says('and says where inline specs go',
	pools.create({ id: 'tst1', source: '' }, (v) => v, holding).reason,
	/inline specs go to pool_add/);

says('a path outside /tmp is refused by name',
	pools.create({ id: 'tst1', source: '/etc/passwd' }, (v) => v, holding).reason,
	/^the payload has to be a plain file directly in \/tmp$/);
says('and so is a path in a subdirectory of it',
	pools.create({ id: 'tst1', source: '/tmp/sub/spec.json' }, (v) => v, holding).reason,
	/^the payload has to be a plain file directly in \/tmp$/);
says('a payload that is not there reads as consumed',
	pools.create({ id: 'tst1', source: '/tmp/gone.json' }, (v) => v, holding).reason,
	/may already have been consumed/);

seed('/tmp/open.json', '{}');
chmod('/tmp/open.json', 0o644);
says('NEW: a payload anybody could already have read is refused',
	pools.create({ id: 'tst1', source: '/tmp/open.json' }, (v) => v, holding).reason,
	/^the payload has to be mode 0600 - anybody could have read it already, so write it again with umask 077$/);
check('and that file is still there - a refusal consumes nothing',
	(disk.readfile('/tmp/open.json', null) !== null), true);

seed('/tmp/theirs.json', '{}');
chmod('/tmp/theirs.json', 0o600);
disk.seedOwner('/tmp/theirs.json', 1000);
says('NEW: a payload another user left there is refused',
	pools.create({ id: 'tst1', source: '/tmp/theirs.json' }, (v) => v, holding).reason,
	/^the payload has to be owned by root - write it as root, with umask 077$/);

seed('/etc/shadow', 'root:$6$secret');
chmod('/etc/shadow', 0o600);
disk.symlink('/etc/shadow', '/tmp/link.json');
says('NEW: a SYMLINK is refused by name, never followed',
	pools.create({ id: 'tst1', source: '/tmp/link.json' }, (v) => v, holding).reason,
	/^the payload has to be a regular file, not a symlink - write it again in \/tmp$/);
check('and the link is still there', (disk.lstat('/tmp/link.json').type == 'link'), true);

seed('/tmp/bad.json', 'not json at all');
chmod('/tmp/bad.json', 0o600);
says('a payload that will not parse is refused',
	pools.create({ id: 'tst1', source: '/tmp/bad.json' }, (v) => v, holding).reason,
	/^the payload is not valid JSON$/);
check('AND IS UNLINKED ANYWAY - it passed the ownership checks, so it was ours',
	disk.stat('/tmp/bad.json'), null);

seed('/tmp/array.json', '[1,2,3]');
chmod('/tmp/array.json', 0o600);
says('a payload that parses to something other than an object is refused',
	pools.create({ id: 'tst1', source: '/tmp/array.json' }, (v) => v, holding).reason,
	/^the payload is not a spec object$/);

seed('/tmp/spec.json', '{"mode":"multi","prefix":"tst","carrier":"eth1","username":"t@isp",' +
	'"password":"tp","table_base":30000,"zone":"bmwanpool","members":[{"vlan":50}]}');
chmod('/tmp/spec.json', 0o600);

let fromFile = pools.create({ id: 'tst1', source: '/tmp/spec.json' }, (v) => v, holding);

check('a 0600 root-owned payload creates the pool', fromFile.ok, true);
check('the payload is consumed', disk.stat('/tmp/spec.json'), null);
check('and the credential landed through uci, never through an argv',
	uci.get('network', 'tst50', 'username'), 't@isp');
// Every command this daemon has run, ever, is a firewall reload. The payload
// door reads and unlinks a file from inside the process and runs nothing - which
// is the whole point of it, and is why a password never reaches
// `/proc/<pid>/cmdline`.
let onlyReloads = true;

for (let one in fakeShell.runsAsked()) {
	if (join(' ', one.argv) != '/etc/init.d/firewall reload')
		onlyReloads = false;
}

check('and the only command this daemon has ever run is a firewall reload', onlyReloads, true);

// ----------------------------------------------------------- the two reloads
//
// Edits coalesce before the loop starts their generation. Network readback
// precedes firewall and the handler does not synchronously run either call.
fakeLoop.advance(10000);

let before = reloads;

check('a reload asked for when idle queues a new generation', pools.reloadSoon(), true);
check('the caller does not synchronously enter netifd', reloads, before);
check('a second before loop dispatch is folded', pools.reloadSoon(), false);
check('a third too', pools.reloadSoon(), false);
fakeLoop.advance(10000);
check('netifd was asked ONCE for the three', reloads, before + 1);
fakeLoop.advance(10000);
check('the settled burst does not repeat', reloads, before + 1);

fakeShell.resetLog();
fakeLoop.advance(10000);

check('the firewall reload queues when idle', pools.firewallSoon(), true);
check('and does not run inside its caller', length(fakeShell.runsAsked()), 0);
check('a burst behind it is folded', pools.firewallSoon(), false);
fakeLoop.advance(7000);
check('as an init script and not a ubus call',
	join(' ', fakeShell.runsAsked()[0].argv), '/etc/init.d/firewall reload');
check('with the 30 s ceiling pppoe/service.uc set', fakeShell.runsAsked()[0].timeoutMs, 30000);
check('and only one command ran', length(fakeShell.runsAsked()), 1);
fakeLoop.advance(10000);
check('settled firewall work does not repeat', length(fakeShell.runsAsked()), 1);

// ------------------------------------------------------------ the firewall
//
// The zone the pools name, shaped and kept; the zone LuCI wrote, adopted rather
// than renamed; and everything this package does not own, carried over in the
// order it was in.
let zoneOf = (name, option) => {
	let value = uci.get('firewall', name, option);

	if (type(value) == 'array')
		return join(',', value);

	return (type(value) == 'string') ? value : '';
};

check('the pool zone exists under its own name', uci.get('firewall', 'bmwanpool'), 'zone');
check('rejecting input', zoneOf('bmwanpool', 'input'), 'REJECT');
check('accepting output', zoneOf('bmwanpool', 'output'), 'ACCEPT');
check('masquerading', zoneOf('bmwanpool', 'masq'), '1');
check('fixing the MTU, because the kernel allows it', zoneOf('bmwanpool', 'mtu_fix'), '1');
check('and matching every session by one device pattern',
	zoneOf('bmwanpool', 'device'), 'pppoe-fpt+,pppoe-vnp+,pppoe-tst+');
check('no per-member network list at all', zoneOf('bmwanpool', 'network'), '');
check('THE LAN FORWARDING NAMES THE LAN ZONE BY ITS OWN NAME, not the stock one',
	zoneOf('bmfwd', 'src'), 'lanside');
check('and the pool zone as its destination', zoneOf('bmfwd', 'dest'), 'bmwanpool');
check('THE LAN ZONE KEPT ITS SECTION NAME', uci.get('firewall', 'cfg0492bc'), 'zone');
check('and its own name option', zoneOf('cfg0492bc', 'name'), 'lanside');
check('and nothing wrote a second zone under that name', uci.get('firewall', 'lanside'), null);

// A zone somebody else owns, with an inverted entry and a foreign device in it.
// A pool joining it may shape `masq`/`mtu_fix` and add its pattern, and must
// leave `input` and both lists otherwise exactly as they were.
uci.set('firewall', 'cfgshared', 'zone');
uci.set('firewall', 'cfgshared', 'name', 'shared');
uci.set('firewall', 'cfgshared', 'input', 'ACCEPT');
uci.set('firewall', 'cfgshared', 'network', [ 'guest', '!wan6' ]);
uci.set('firewall', 'cfgshared', 'device', [ '!eth9', 'tun0' ]);

let moved = pools.set({ id: 'tst1', zone: 'shared' }, (v) => v, holding);

check('a pool can be pointed at somebody else-s zone', moved.ok, true);
check("AND THE OPERATOR'S `input ACCEPT` SURVIVES", zoneOf('cfgshared', 'input'), 'ACCEPT');
check('while the two options a pool does own are written', zoneOf('cfgshared', 'masq'), '1');
check('on the section that was already there', zoneOf('cfgshared', 'mtu_fix'), '1');
check('the foreign network entries keep their order AND their inversion',
	zoneOf('cfgshared', 'network'), 'guest,!wan6');
check('the foreign devices keep theirs, with our pattern appended',
	zoneOf('cfgshared', 'device'), '!eth9,tun0,pppoe-tst+');
check('the pool that moved left its pattern behind',
	zoneOf('bmwanpool', 'device'), 'pppoe-fpt+,pppoe-vnp+');
check('and a second forwarding was written for the second zone',
	zoneOf('bmfwd_shared', 'dest'), 'shared');
check('AND NO SECOND ZONE CALLED SHARED WAS WRITTEN - the section somebody else made is the one edited',
	uci.get('firewall', 'shared'), null);

// ----------------------------------------------------- the zone that may go
//
// Empty in both lists, nothing of anybody else's on it, and no binder: the one
// zone this daemon made and can remove. `removeZone(section, [])` is the api's
// second gate on the same fact and it refuses a zone that still holds a
// stranger's entry.
log.capture();

pools.remove({ id: 'tst1' }, (v) => v, holding);

check('the shared zone is NOT removed - a stranger-s entries are still on it',
	uci.get('firewall', 'cfgshared'), 'zone');
check('our pattern is gone from it', zoneOf('cfgshared', 'device'), '!eth9,tun0');
check('and its forwarding went with the pool', uci.get('firewall', 'bmfwd_shared'), null);

pools.remove({ id: 'fpt1' }, (v) => v, holding);
pools.remove({ id: 'vnpt' }, (v) => v, holding);

check('the record of a deleted pool is forgotten', uci.get('bm_pppoe', 'fpt1'), null);
check('and so are its member sections', uci.get('bm_pppoe', 'fpt1_101'), null);
check('the last pool out takes the zone it made', uci.get('firewall', 'bmwanpool'), null);
says('and says so', log.find(/removed the empty firewall zone/),
	/^bm-agent: notice removed the empty firewall zone bmwanpool$/);
check('the forwarding goes too', uci.get('firewall', 'bmfwd'), null);

// With a binder on the router, the same empty zone stays: it is still the zone
// the binder's WANs masquerade through.
uci.set('bm_wanbind', 'pooled', 'instance');
uci.set('bm_wanbind', 'pooled', 'carrier', 'eth2');

let again = pools.add({
	id: 'keep', mode: 'multi', prefix: 'kep', carrier: 'eth1',
	username: 'k@isp', password: 'kp', table_base: 40000,
	zone: 'bmkeep', members: [ { vlan: 301 } ]
}, (v) => v, holding);

check('a pool is created while a binder exists', again.ok, true);
check('its zone is there', uci.get('firewall', 'bmkeep'), 'zone');

pools.remove({ id: 'keep' }, (v) => v, holding);

check('AND THE EMPTY ZONE STAYS, because the binder may be masquerading through it',
	uci.get('firewall', 'bmkeep'), 'zone');
check('with our pattern taken out of it', zoneOf('bmkeep', 'device'), '');

log.release();

// -------------------------------------------------------------- the records
//
// One snapshot per question instead of a cursor per question, and a write whose
// cost does not grow with the member count. A COUNT, never a duration: a timing
// assertion passes on a fast machine carrying the bug it exists to catch.
uci.delete('bm_wanbind', 'pooled');

let many = [];

for (let vlan = 101; vlan < 161; vlan++)
	push(many, { vlan: vlan });

fakeUci.resetCounters();

let big = pools.add({
	id: 'big1', mode: 'multi', prefix: 'big', carrier: 'eth1',
	username: 'b@isp', password: 'bp', table_base: 50000,
	zone: 'bmbig', members: many
}, (v) => v, holding);

check('a sixty-member pool is created', big.ok, true);
check('and every member has a record', uci.get('bm_pppoe', 'big1_160', 'vlan'), '160');

let cursorsForSixty = fakeUci.opened();

// The bound is a CONSTANT, not a multiple of the member count. Sixty members
// through `writeOptions` would be a hundred and twenty loads of a file that has
// sixty sections in it; `records.putMembers` writes them all on one cursor, for
// the reason §4.5's `open()` row gives ("one cursor per WRITE operation").
check('the record write cost does not grow with the member count',
	(cursorsForSixty < 60) ? true : false, true);

// The pool section keeps its PLACE: `writeOptions` is a diff, where the old
// delete-then-set moved the section to the end of the file on every edit.
let nameAt = (n) => {
	let seen = [];

	uci.foreach('bm_pppoe', 'pool', (section) => { push(seen, section['.name']); });

	return (length(seen) > n) ? seen[n] : '';
};

// A second pool behind it, so "where it was in the file" is a question with an
// answer: one pool is always first.
pools.add({
	id: 'big2', mode: 'multi', prefix: 'bg2', carrier: 'eth1',
	username: 'c@isp', password: 'cp', table_base: 60000,
	zone: 'bmbig', members: [ { vlan: 401 } ]
}, (v) => v, holding);

check('the first pool in the file is the one that was written first', nameAt(0), 'big1');
check('and the second is behind it', nameAt(1), 'big2');

pools.set({ id: 'big1', label: 'Named' }, (v) => v, holding);

check('AN EDIT LEAVES THE POOL SECTION WHERE IT WAS', nameAt(0), 'big1');
check('with the second still behind it', nameAt(1), 'big2');
check('and the label landed', uci.get('bm_pppoe', 'big1', 'label'), 'Named');

// An option the plan no longer writes is REMOVED, which is what the
// delete-then-set bought and the diff has to reproduce.
pools.set({ id: 'big1', label: '' }, (v) => v, holding);
check('AND CLEARED - the stale option is removed, not left behind',
	uci.get('bm_pppoe', 'big1', 'label'), null);

// The reads, through the store rather than through a verb.
check('every pool is listed', length(records.pools()), 2);
check('by id', records.pool('big1').prefix, 'big');
check('a pool nobody created is null', records.pool('nope'), null);
check('and both models answer the taken-id question', records.anyPool('big1'), true);
check('a legacy pool is not a v2 one', length(records.legacyPools()), 0);

uci.set('bm_pppoe', 'oldone', 'pool');
uci.set('bm_pppoe', 'oldone', 'prefix', 'ppp');
uci.set('bm_pppoe', 'oldone', 'seq_from', '1');
uci.set('bm_pppoe', 'oldone', 'seq_to', '4');

check('a sequence-range record is LEGACY and not listed as a pool', length(records.pools()), 2);
check('it is listed as a legacy pool', records.legacyPool('oldone').count, 4);
check('and its name is taken either way', records.anyPool('oldone'), true);

says('and every verb but delete refuses it',
	pools.check({ id: 'oldone' }).reason,
	/^this is a pool from the old model - delete it and create it again as a pool of VLANs$/);
says('including an edit', pools.set({ id: 'oldone', label: 'x' }, (v) => v, holding).reason,
	/delete it and create it again/);
says('and a create under the same name',
	pools.add({ id: 'oldone', mode: 'multi', prefix: 'ppp', carrier: 'eth1',
		username: 'u', password: 'p', table_base: 60000, members: [ { vlan: 1 } ] },
		(v) => v, holding).reason,
	/delete it and create it again/);

// --------------------------------------------------------------- the gates
//
// The same two refusals `packages/ci/probes/pppoe/ctl_gates.uc` asks of
// `ctl/gates.uc` directly, reached here through the verbs that apply them - and
// through `force`, which is the half a gate cannot answer for itself.
uci.delete('bm_pppoe', 'oldone');

// The two pools above go first: `held` dials VLAN 101 on eth1, and so does
// `big1` - the same number on the same carrier is a collision the create gate
// refuses, which is a different assertion from the ones below and is
// `pool-lifecycle.uc`'s.
pools.remove({ id: 'big1' }, (v) => v, holding);
pools.remove({ id: 'big2' }, (v) => v, holding);

// One per-interface object, so the ordering claim can be witnessed: a member
// leaving the pool is taken DOWN while its section still exists, because netifd
// will not tear down a session whose config has already been deleted out from
// under it.
let downWhileWritten = null;

fakeBus.addObject('network.interface.hld102', {
	down: {
		call: function(req) {
			downWhileWritten = (uci.get('network', 'hld102', 'proto') == 'pppoe');

			return {};
		},
		args: {}
	}
});

let held2 = pools.add({
	id: 'held', mode: 'multi', prefix: 'hld', carrier: 'eth1',
	username: 'h@isp', password: 'hp', table_base: 45000,
	zone: 'bmheld', members: [ { vlan: 101 }, { vlan: 102 } ]
}, (v) => v, holding);

check('a pool to hold the gates against', held2.ok, true);

uci.set('bm_wanbind', 'desk', 'direct');
uci.set('bm_wanbind', 'desk', 'wan', 'hld102');

let dropped = pools.set({ id: 'held', members: [ { vlan: 101 } ] }, (v) => v, holding);

check('an edit that drops a bound member is refused', dropped.ok, false);
says('and names the binding', dropped.reason, /one-to-one binding\(s\) desk leave by sessions this edit removes/);
check('AND NOTHING WAS WRITTEN', uci.get('network', 'hld102', 'proto'), 'pppoe');

let forced = pools.set({ id: 'held', members: [ { vlan: 101 } ], force: true }, (v) => v, holding);

check('force carries it through', forced.ok, true);
check('and the section is gone', uci.get('network', 'hld102'), null);
check('the member RECORD went with it', uci.get('bm_pppoe', 'held_102'), null);
check('and the one that stayed is still recorded', uci.get('bm_pppoe', 'held_101', 'vlan'), '101');
check('AND IT WAS TAKEN DOWN WHILE ITS CONFIG WAS STILL THERE', downWhileWritten, true);

uci.set('bm_wanbind', 'pooled', 'instance');
uci.set('bm_wanbind', 'pooled', 'carrier', 'eth1m3');

let onPort = pools.set({ id: 'held', carrier: 'eth2' }, (v) => v, holding);

check('MOVING THE CARRIER OUT FROM UNDER A SLOTTED INSTANCE IS REFUSED', onPort.ok, false);
says('and the instance is named', onPort.reason, /bm-wanbind instance pooled hands clients to WANs on eth1/);

let samePort = pools.set({ id: 'held', label: 'Upstairs' }, (v) => v, holding);

check('an edit that leaves the carrier alone is none of that gate-s business', samePort.ok, true);

let refusedDelete = pools.remove({ id: 'held' }, (v) => v, holding);

check('and the delete is refused for the same reason', refusedDelete.ok, false);
check('force deletes it', pools.remove({ id: 'held', force: true }, (v) => v, holding).ok, true);

check('a pool that is not there refuses by name',
	pools.remove({ id: 'nope' }, (v) => v, holding).ok, false);
says('saying which', pools.remove({ id: 'nope' }, (v) => v, holding).reason, /^no pool called nope$/);

// A large device inventory must never be requested as one ubus payload.
// Model actual named device replies, including code 2 for a missing device.
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff\n');
seed('/sys/class/net/eth1/operstate', 'up\n');
seed('/sys/class/net/eth2/address', 'aa:bb:cc:dd:ee:01\n');
seed('/sys/class/net/eth2/operstate', 'up\n');
for (let i=0; i<1000; i++) {
	seed('/sys/class/net/pppoe-r'+i+'/operstate', 'up\n');
	seed('/sys/class/net/eth1.'+(i+1)+'/operstate', 'up\n');
}
let bulkReads=0, scopedReads=0;
fakeBus.dropObject('network.device');
fakeBus.addObject('network.device', {status:{args:{name:''},call:function(req) {
	if (!exists(req.args,'name')) { bulkReads++; return null; }
	scopedReads++;
	if (req.args.name=='eth1') return {present:true,up:true,macaddr:'AA:BB:CC:DD:EE:FF'};
	if (req.args.name=='eth2') return {present:true,up:false,macaddr:'aa:bb:cc:dd:ee:01'};
	return 2;
}}});
let largeCarriers=pools.deviceInfo();
check('large inventory keeps the physical carrier MAC', largeCarriers?.eth1?.macaddr, 'AA:BB:CC:DD:EE:FF');
check('large inventory keeps the netifd down state', largeCarriers?.eth2?.up, false);
check('large inventory excludes session and VLAN devices before reading', length(keys(largeCarriers ?? {})), 2);
check('large inventory does not call aggregate device status', bulkReads, 0);
check('large inventory reads exactly its two carrier candidates', scopedReads, 2);
let priorScoped=scopedReads;
check('one carrier MAC uses a named lookup', pools.carrierMacOf('eth1',null), 'aa:bb:cc:dd:ee:ff');
check('one carrier MAC reads only that device', scopedReads-priorScoped, 1);
fakeBus.dropObject('network.device');
let largeFallback=pools.deviceInfo();
check('large inventory falls back to only the selected sysfs devices', length(keys(largeFallback ?? {})), 2);
check('selected sysfs fallback preserves its own up state', largeFallback?.eth2?.up, true);

// -------------------------------------------- a refused firewall, taken back
//
// A reconcile that is refused half way has already SAVED the edits before it,
// and `/tmp/.uci` belongs to nobody: the next commit of `firewall`, whoever
// makes it, writes what this daemon has just reported as not written.
//
// The shared fake cannot show that being undone - one store, and a `revert`
// that puts nothing back (its own deviation 1). So for this block `firewall`
// gets the two files a router has: `flash` is /etc/config/firewall as the last
// commit left it, and the delta file is one saved call per line, laid over
// `flash` by every cursor that opens. The calls themselves are still the shared
// fake's, and it is handed back at the end. The last block of this file adds
// `network` and `bm_pppoe` to `flash`, and from there they have the two as well.
const STAGED = '/tmp/.uci/';
const DELTA = STAGED + 'firewall';

let flash = {};
let written = null;

function overlaid() {
	let raw = fakeUci.cursor();

	for (let config in flash) {
		for (let name in keys(raw.get_all(config)))
			raw.delete(config, name);

		for (let name in flash[config]) {
			raw.set(config, name, flash[config][name]['.type']);

			for (let option in flash[config][name]) {
				if (substr(option, 0, 1) != '.')
					raw.set(config, name, option, flash[config][name][option]);
			}
		}

		for (let line in split(disk.readfile(STAGED + config) ?? '', '\n')) {
			if (length(line)) {
				let call = json(line);
				let rest = slice(call, 1);

				raw[call[0]](config, ...rest);
			}
		}
	}

	return raw;
}

function routerCursor() {
	let raw = overlaid();
	let calls = {};
	let call = (config, one) => {
		calls[config] = (calls[config] ?? '') + sprintf('%J\n', one);
	};

	return {
		...raw,
		set: (config, section, a, b) => {
			call(config, [ 'set', section, a, b ]);

			return raw.set(config, section, a, b);
		},
		delete: (config, section, option) => {
			call(config, [ 'delete', section, option ]);

			return raw.delete(config, section, option);
		},
		save: (config) => {
			if (exists(flash, config))
				seed(STAGED + config, (disk.readfile(STAGED + config) ?? '') + (calls[config] ?? ''));

			return raw.save(config);
		},
		commit: (config) => {
			let done = raw.commit(config);

			if (exists(flash, config) && done === true) {
				flash[config] = raw.get_all(config);
				seed(STAGED + config, '');
			}

			return done;
		},
		revert: (config) => {
			if (!exists(flash, config))
				return raw.revert(config);

			seed(STAGED + config, '');
			overlaid();

			return true;
		}
	};
}

/** `uci commit firewall` from anywhere that is not this daemon. */
function commitElsewhere() {
	let cur = routerCursor();

	cur.load('firewall');

	return cur.commit('firewall');
}

fakeUci.onCommit((name, text) => {
	if (name == 'firewall')
		written = text;
});

// No binder, so the zone a pool leaves empty is deleted and not only emptied.
// And a named rule of the operator's: its section name is what makes a pool's
// zone of the same name unwritable, with nothing wrong with uci at all.
uci.delete('bm_wanbind', 'pooled');
uci.delete('bm_wanbind', 'desk');
uci.set('firewall', 'guests', 'rule');
uci.set('firewall', 'guests', 'target', 'ACCEPT');
flash.firewall = uci.get_all('firewall');

check('the router with a delta file attaches', apiUci.attach({ uci: { cursor: routerCursor } }), true);
check('a pool in a zone of its own', pools.add({
	id: 'undo', mode: 'multi', prefix: 'und', carrier: 'eth1',
	username: 'n@isp', password: 'np', table_base: 46000,
	zone: 'bmundo', members: [ { vlan: 601 } ]
}, (v) => v, holding).ok, true);
says('is in the committed firewall', written, /list device 'pppoe-und\+'/);
check('and a second one beside it', pools.add({
	id: 'well', mode: 'multi', prefix: 'wel', carrier: 'eth1',
	username: 'w@isp', password: 'wp', table_base: 52000,
	zone: 'bmwell', members: [ { vlan: 701 } ]
}, (v) => v, holding).ok, true);

let sound = written;

log.capture();
check('moving it to a zone that cannot be written still answers', pools.set({ id: 'undo', zone: 'guests' }, (v) => v, holding).ok, true);
says('AND THE LOG SAYS THE ZONE WAS NOT WRITTEN, and that nothing is left of the attempt',
	log.find(/^bm-agent: error pool undo:/),
	/the firewall zone guests could not be written; the edits of this attempt were taken back$/);
log.release();

commitElsewhere();
check('A REFUSED FIREWALL LEAVES NOTHING FOR SOMEBODY ELSE-S COMMIT', written, sound);

// The same refusal with a `uci set` somebody made and has not committed yet:
// one on a section of their own, one on the zone this pool is being moved out of.
let theirs = routerCursor();

theirs.load('firewall');
theirs.set('firewall', 'guests', 'target', 'DROP');
theirs.set('firewall', 'bmundo', 'log', '1');
theirs.save('firewall');

let staged = disk.readfile(DELTA);
let second = pools.reconcile(records.pools(), null);

check('the second attempt is refused too', second.ok, false);
check('and says nothing changed, because nothing did', second.changed, false);
check('AN EDIT SOMEBODY ELSE STAGED IS STILL STAGED, byte for byte', disk.readfile(DELTA), staged);

commitElsewhere();
says('so their own commit still writes it', written, /option target 'DROP'/);
says('and on the zone the refused attempt had deleted', written, /option log '1'/);
says('which still matches the pool-s sessions', written, /list device 'pppoe-und\+'/);

// What cannot be put back is said, and nobody's edits are lost with it.
seed(DELTA, staged);
fault.arm('short', 0);
log.capture();

let stuck = pools.reconcile(records.pools(), null);

fault.arm('short', null);
log.release();
check('EDITS THAT COULD NOT BE TAKEN BACK ARE NOT REPORTED AS TAKEN BACK', stuck.changed, true);
says('and the reason says where to look', stuck.reason,
	/^the firewall zone guests could not be written; \/tmp\/\.uci\/firewall COULD NOT BE PUT BACK AS IT WAS - `uci changes firewall` shows what is staged now$/);
check('with what somebody else had staged still in front of them', index(disk.readfile(DELTA), staged), 0);

// A commit that does not land is the same promise: `api/uci.commit` throws the
// whole package's records away behind one, and only some of them were ours.
seed(DELTA, staged);
fakeUci.failCommit('firewall', true);
log.capture();

let unlanded = pools.reconcile([], null);

fakeUci.failCommit('firewall', false);
log.release();
check('a commit that does not land is refused', unlanded.ok, false);
says('in words that are true of it', unlanded.reason,
	/^the firewall configuration could not be committed; the edits of this attempt were taken back$/);
check('AND LEAVES WHAT SOMEBODY ELSE HAD STAGED WHERE IT WAS', disk.readfile(DELTA), staged);
check('in a file only root can read', disk.stat(DELTA).mode & 0o777, 0o600);
seed(DELTA, '');

// A delete during the refusal of ANOTHER pool's zone. The entry of this pool
// stays in the firewall, and the record is the one thing that recognises it. So
// the pool stays whole: a record whose interfaces are gone is not one
// `ctl/reload_config.uc` takes, and from then on no pool gets a reload.
let downs = 0;

fakeBus.addObject('network.interface.wel701', {
	down: { call: function(req) { downs++; return {}; }, args: {} }
});
log.capture();

let refused = pools.remove({ id: 'well' }, (v) => v, holding);

check('A DELETE THE FIREWALL REFUSED IS NOT ANSWERED AS DONE', refused.ok, false);
says('and says that nothing was changed, and why', refused.reason,
	/^the pool was not deleted, and nothing in \/etc\/config was changed: the firewall zone guests could not be written; the edits of this attempt were taken back$/);
check('with nothing counted as removed', refused.removed, 0);
says('the log says the same', log.find(/^bm-agent: error pool well:/), /: the pool was not deleted, /);
check('ITS SESSIONS WERE NOT TAKEN DOWN', downs, 0);
check('ITS INTERFACES ARE STILL THERE', uci.get('network', 'wel701', 'proto'), 'pppoe');
says('its entry is still in the firewall', written, /list device 'pppoe-wel\+'/);
check('SO ITS RECORD IS KEPT', records.pool('well')?.prefix, 'wel');
check('AND THE CONFIGURATION IS STILL ONE A RELOAD GOES OUT FOR', reloadConfiguration().read, true);

let issued = reloads;

fakeLoop.advance(10000);
check('SO THE EDITS MADE BEFORE IT REACH NETIFD', reloads, issued + 1);

// And a pool the firewall never took an entry of has nothing to wait for. Two
// pools in one refused zone would otherwise each keep the other for ever.
check('a second pool in the refused zone', pools.add({
	id: 'twin', mode: 'multi', prefix: 'twi', carrier: 'eth1',
	username: 't@isp', password: 'tp', table_base: 56000,
	zone: 'guests', members: [ { vlan: 801 } ]
}, (v) => v, holding).ok, true);
issued = reloads;
fakeLoop.advance(10000);
check('AND A POOL ADDED AFTER THE REFUSED DELETE GETS ITS RELOAD', reloads, issued + 1);
fault.arm('rename', true);
check('a refusal whose own edits are still staged deletes nothing',
	pools.remove({ id: 'twin' }, (v) => v, holding).ok, false);
fault.arm('rename', null);
seed(DELTA, '');
check('neither interface', uci.get('network', 'twi801', 'proto'), 'pppoe');
check('nor record', records.pool('twin')?.prefix, 'twi');

// Nothing of it was in the firewall, so there is nothing to have put back when
// its interfaces will not go either.
fakeUci.failCommit('network', true);
says('A POOL THE FIREWALL HELD NOTHING OF HAS LOST NOTHING THERE', pools.remove({ id: 'twin' }, (v) => v, holding).reason,
	/so the pool record is being kept; its sessions were taken down$/);
fakeUci.failCommit('network', false);
check('A POOL THE FIREWALL HOLDS NOTHING OF CAN BE DELETED DURING A REFUSAL',
	pools.remove({ id: 'twin' }, (v) => v, holding).ok, true);
check('and its interface goes with it', uci.get('network', 'twi801'), null);
check('and its record', records.pool('twin'), null);
// An entry in the old per-member spelling is the pool's as much as the pattern.
let perMember = routerCursor();

perMember.load('firewall');
perMember.delete('firewall', 'bmwell', 'device');
perMember.set('firewall', 'bmwell', 'network', [ 'wel701' ]);
perMember.commit('firewall');
check('AN ENTRY IN THE OLD PER-MEMBER SPELLING KEEPS THE RECORD TOO',
	pools.remove({ id: 'well' }, (v) => v, holding).ok, false);
check('so the pool can still be named', records.pool('well')?.prefix, 'wel');
log.release();

// With the name free again the same records land, so nothing remembered the
// refused attempt as if it had been written.
let freed = routerCursor();

freed.load('firewall');
freed.delete('firewall', 'guests');
freed.commit('firewall');

check('with the name free the same reconcile lands', pools.reconcile(records.pools(), null).ok, true);
says('in the zone that was asked for', written, /config zone 'guests'/);
check('and the zone it moved out of is gone', index(written, "config zone 'bmundo'"), -1);
check('the pool whose delete was refused still has its zone', index(written, "config zone 'bmwell'") >= 0, true);

// A network configuration that cannot be read is known before anything is
// touched: a zone that was removed and made anew has lost what was set on it.
check('a router whose network configuration will not load attaches', apiUci.attach({ uci: { cursor: () => {
	let raw = routerCursor();

	return {
		...raw,
		load: (config) => (config == 'network') ? null : raw.load(config),
		foreach: (config, kind, fn) => (config == 'network') ? null : raw.foreach(config, kind, fn),
		get_all: (config, section) => (config == 'network') ? null : raw.get_all(config, section)
	};
} } }), true);
downs = 0;
log.capture();

let wrote = fakeUci.commits('firewall');

says('A DELETE THAT COULD NOT READ THE NETWORK SAYS SO', pools.remove({ id: 'well' }, (v) => v, holding).reason,
	/^the pool was not deleted, and nothing in \/etc\/config was changed: cannot read \/etc\/config\/network$/);
check('AND HAS NOT WRITTEN THE FIREWALL', fakeUci.commits('firewall'), wrote);
check('nor taken a session down', downs, 0);
log.release();
check('the router with a delta file is back', apiUci.attach({ uci: { cursor: routerCursor } }), true);

// The interfaces go second, and /etc/config/network can refuse them after the
// firewall has let the pool go. The pool stays, so its zone has to come back.
let passes = [];
let seePass = (name, text) => {
	if (name == 'firewall') {
		written = text;
		push(passes, text);
	}
};

fakeLoop.advance(20000);
fakeShell.resetLog();
downs = 0;
fakeUci.onCommit(seePass);
fakeUci.failCommit('network', true);
log.capture();

let stays = pools.remove({ id: 'well' }, (v) => v, holding);

check('A DELETE WHOSE INTERFACES WOULD NOT GO IS NOT ANSWERED AS DONE', stays.ok, false);
says('and says why, and what became of the sessions', stays.reason,
	/^the network configuration could not be committed; the edits of this attempt were taken back, so the pool record is being kept; its sessions were taken down$/);
check('which is so', downs, 1);
check('NONE OF ITS INTERFACES IS COUNTED AS REMOVED', stays.removed, 0);
check('because it is still there', uci.get('network', 'wel701', 'proto'), 'pppoe');
check('with its record', records.pool('well')?.prefix, 'wel');
check('the firewall had let it go', index(passes[0], 'pppoe-wel+'), -1);
says('AND HAS TAKEN IT BACK', written, /list device 'pppoe-wel\+'/);
fakeLoop.advance(20000);
check('A FIREWALL WRITTEN TWICE IS RELOADED', length(fakeShell.runsAsked()), 1);

// And when the firewall refuses that second pass, the answer says so.
fakeShell.resetLog();
fakeUci.onCommit((name, text) => {
	seePass(name, text);

	if (name == 'firewall')
		fakeUci.failCommit('firewall', true);
});

let lost = pools.remove({ id: 'well' }, (v) => v, holding);

fakeUci.failCommit('firewall', false);
fakeUci.failCommit('network', false);
fakeUci.onCommit(seePass);
check('a delete that lost the firewall entries on the way is no more done', lost.ok, false);
says('AND SAYS THAT THEY ARE GONE', lost.reason,
	/; its sessions were taken down and its firewall entries could not be put back: the firewall configuration could not be committed; the edits of this attempt were taken back$/);
says('and so does the log', log.find(/^bm-agent: error pool well: .* could not be put back/), /could not be committed/);
log.release();
check('they are', index(written, 'pppoe-wel+'), -1);
fakeLoop.advance(20000);
check('THE RUNNING FIREWALL STILL HAS THEM, so it is not reloaded', length(fakeShell.runsAsked()), 0);
check('the record is kept', records.pool('well')?.prefix, 'wel');
check('AND OTHER POOLS STILL GET THEIR RELOADS', reloadConfiguration().read, true);
check('the next pass of any pool', pools.reconcile(records.pools(), null).ok, true);
says('writes the entry again', written, /list device 'pppoe-wel\+'/);
issued = reloads;
check('and can be deleted now', pools.remove({ id: 'well' }, (v) => v, holding).ok, true);
fakeLoop.advance(20000);
check('A DELETED POOL IS TAKEN TO NETIFD', reloads, issued + 1);
check('AND TO THE FIREWALL', length(fakeShell.runsAsked()), 1);
check('interface', uci.get('network', 'wel701'), null);
check('record', records.pool('well'), null);
check('AND FIREWALL ENTRY', index(written, 'pppoe-wel+'), -1);

// Two pools moved into a zone that cannot be written, each with its entry still
// in the zone it came from: each is refused for the other. The way out is to
// move one of them on, whatever has become of the name.
let taken = routerCursor();

taken.load('firewall');
taken.set('firewall', 'blocked', 'rule');
taken.commit('firewall');
log.capture();

for (let one in [ [ 'left', 'lef', 911, 36000 ], [ 'right', 'rig', 912, 37000 ] ]) {
	check('a pool of two', pools.add({
		id: one[0], mode: 'multi', prefix: one[1], carrier: 'eth1',
		username: one[0] + '@isp', password: 'xp', table_base: one[3],
		zone: 'bm' + one[0], members: [ { vlan: one[2] } ]
	}, (v) => v, holding).ok, true);
}

for (let id in [ 'left', 'right' ])
	check('is moved there', pools.set({ id: id, zone: 'blocked' }, (v) => v, holding).ok, true);

check('neither can be deleted', pools.remove({ id: 'left' }, (v) => v, holding).ok, false);
check('for the other', pools.remove({ id: 'right' }, (v) => v, holding).ok, false);
check('one is moved on', pools.set({ id: 'right', zone: 'bmright' }, (v) => v, holding).ok, true);
check('AND TWO POOLS IN A REFUSED ZONE DO NOT KEEP EACH OTHER', pools.remove({ id: 'left' }, (v) => v, holding).ok, true);
check('nor does the last one stay', pools.remove({ id: 'right' }, (v) => v, holding).ok, true);
check('with the entry of one', index(written, 'pppoe-lef+'), -1);
check('or the other', index(written, 'pppoe-rig+'), -1);
log.release();

// ------------------------------------- a zone name fw4 does not read as one
//
// fw4 refuses a name that starts with a digit, so `ensureZone` never writes it
// and the gate has to say so. A pool STORED with one, by a release whose gate
// took it, is another matter: it is one pool without a firewall, and the pass
// is about all of them.
let digit = {
	id: 'five', mode: 'multi', prefix: 'fiv', carrier: 'eth1',
	username: 'f@isp', password: 'fp', table_base: 48000,
	zone: '5g', members: [ { vlan: 901 } ]
};

check('a pool in a zone called 5g is refused by pool_check', pools.check(digit).ok, false);
check('AND BY pool_add', pools.add(digit, (v) => v, holding).ok, false);
check('with nothing recorded', records.pool('five'), null);

// What such a release left: the record, and a zone fw4 has never built.
check('the same pool under a name fw4 takes', pools.add({ ...digit, zone: 'bmfive' }, (v) => v, holding).ok, true);
uci.set('bm_pppoe', 'five', 'zone', '5g');

let earlier = routerCursor();

earlier.load('firewall');
earlier.delete('firewall', 'bmfive');
earlier.set('firewall', '5g', 'zone');
earlier.set('firewall', '5g', 'name', '5g');
earlier.set('firewall', '5g', 'device', [ 'pppoe-fiv+' ]);
earlier.commit('firewall');

log.capture();
check('a sound pool beside it is created', pools.add({
	id: 'fine', mode: 'multi', prefix: 'fin', carrier: 'eth1',
	username: 's@isp', password: 'sp', table_base: 35000,
	zone: 'bmfine', members: [ { vlan: 902 } ]
}, (v) => v, holding).ok, true);
says('AND GETS ITS ZONE, whatever zone the other pool names', written, /list device 'pppoe-fin\+'/);
says('and the LAN is let into it', written, /option dest 'bmfine'/);
says('THE LOG NAMES THE POOL THAT HAS NONE, and says why', log.find(/^bm-agent: error pool five:/),
	/: the firewall zone 5g was not written, because fw4 refuses a zone name that starts with a digit - move the pool to a zone with another name$/);
log.release();
check('what an earlier release wrote under that name goes, because fw4 never built it', index(written, "config zone '5g'"), -1);
check('THE STORED POOL IS STILL LISTED', records.pool('five')?.zone, '5g');

// Two pools stored in it, and one goes: nothing recognises its entry once the
// record is gone.
check('a second pool', pools.add({ ...digit, id: 'six', prefix: 'six', table_base: 20000, zone: 'bmsix', members: [ { vlan: 903 } ] }, (v) => v, holding).ok, true);
uci.set('bm_pppoe', 'six', 'zone', '5g');

let shared = routerCursor();

shared.load('firewall');
shared.delete('firewall', 'bmsix');
shared.set('firewall', '5g', 'zone');
shared.set('firewall', '5g', 'name', '5g');
shared.set('firewall', '5g', 'device', [ 'pppoe-fiv+', 'pppoe-six+' ]);
shared.commit('firewall');
check('one of two pools stored in 5g goes', pools.remove({ id: 'six' }, (v) => v, holding).ok, true);
check('AND TAKES ITS ENTRY WITH IT', index(written, 'pppoe-six+'), -1);

let relabel = pools.set({ id: 'five', label: 'Fifth' }, (v) => v, holding);

check('an edit that keeps the name is refused', relabel.ok, false);
says('with the reason among its findings', join('; ', map(relabel.findings ?? [], (one) => one.label)),
	/The firewall zone name cannot start with a digit/);
check('one that changes it is not', pools.check({ id: 'five', zone: 'bmfive' }).ok, true);
check('AND IT CAN BE DELETED', pools.remove({ id: 'five' }, (v) => v, holding).ok, true);
check('record and all', records.pool('five'), null);
check('with the zone that was written for it', index(written, "config zone '5g'"), -1);

fakeUci.onCommit(null);

// A pass refused before it staged anything: a pool that keeps the LAN out, on a
// router with no forwarding of ours. There may be no /tmp/.uci to write into
// yet, which is the rename that fails here, and there is nothing to take back.
let quiet = routerCursor();

quiet.load('firewall');
quiet.delete('firewall', 'bmfwd');
quiet.delete('firewall', 'bmfwd_bmfine');
quiet.set('firewall', 'guests', 'rule');
quiet.commit('firewall');
seed(DELTA, '');
fault.arm('rename', true);
log.capture();

let idle = pools.reconcile([ { ...records.pool('fine'), id: 'idle', prefix: 'idl', zone: 'guests', lanForward: false } ], null);

fault.arm('rename', null);
log.release();
check('a pass refused at its first write', idle.ok, false);
check('has staged nothing', disk.readfile(DELTA), '');
check('AND DOES NOT ANSWER THAT SOMETHING IS STILL STAGED', idle.changed, false);
says('AND DOES NOT SEND ANYBODY TO LOOK FOR IT', idle.reason,
	/^the firewall zone guests could not be written; the edits of this attempt were taken back$/);

// The same with an edit of somebody else staged. That one is still there, and it
// is not of this attempt.
let others = routerCursor();

others.load('firewall');
others.set('firewall', 'lan', 'theirs', '1');
others.save('firewall');
fault.arm('rename', true);
log.capture();
idle = pools.reconcile([ { ...records.pool('fine'), id: 'idle', prefix: 'idl', zone: 'guests', lanForward: false } ], null);
fault.arm('rename', null);
log.release();
check('NOR DOES IT TAKE AN EDIT OF SOMEBODY ELSE FOR ITS OWN', idle.changed, false);
seed(DELTA, '');

// A firewall that cannot be read, in its two kinds. A file that is there may
// hold an entry of the pool; a router that has none never got one.
check('a router whose firewall will not load attaches', apiUci.attach({ uci: { cursor: () => {
	let raw = fakeUci.cursor();

	return {
		...raw,
		load: (config) => (config == 'firewall') ? null : raw.load(config),
		get_all: (config, section) => (config == 'firewall') ? null : raw.get_all(config, section)
	};
} } }), true);
seed('/etc/config/firewall', 'config zone');
log.capture();
check('A DELETE THAT COULD NOT READ THE FIREWALL IS NOT ANSWERED AS DONE',
	pools.remove({ id: 'fine' }, (v) => v, holding).ok, false);
check('and keeps the interface', uci.get('network', 'fin902', 'proto'), 'pppoe');
check('and the record', records.pool('fine')?.prefix, 'fin');
disk.unlink('/etc/config/firewall');
check('A ROUTER WITH NO FIREWALL CONFIGURATION STILL LETS A POOL GO',
	pools.remove({ id: 'fine' }, (v) => v, holding).ok, true);
log.release();

// ------------------------------- a write that stops half way, taken back
//
// The record and /etc/config/network are two files and two commits, and
// `ctl/reload_config.uc` lets no reload go out, for any pool, while one record
// describes interfaces that are not there. So a write refused at the second
// file has to give the first one back, and edits others had staged stay.
let clear = routerCursor();

clear.load('firewall');
clear.delete('firewall', 'guests');
clear.commit('firewall');

for (let config in [ 'network', 'bm_pppoe' ]) {
	flash[config] = uci.get_all(config);
	seed(STAGED + config, '');
}

check('all three packages get their delta file', apiUci.attach({ uci: { cursor: routerCursor } }), true);

let half = {
	id: 'half', mode: 'multi', prefix: 'hal', carrier: 'eth1',
	username: 'h@isp', password: 'half-secret', table_base: 10000,
	zone: 'bmhalf', members: [ { vlan: 921 }, { vlan: 922 } ]
};

/** `uci set` by somebody who has not committed it: one edit in each file. */
function stageTheirs() {
	seed(STAGED + 'network', '');
	seed(STAGED + 'bm_pppoe', '');

	let theirs = routerCursor();

	theirs.load('network');
	theirs.set('network', 'lan', 'mtu', '1400');
	theirs.save('network');
	theirs.load('bm_pppoe');
	theirs.set('bm_pppoe', 'main', 'theirs', '1');
	theirs.save('bm_pppoe');
}

let stagedIn = (config) => disk.readfile(STAGED + config);

/** The sections of `half` that are in /etc/config/network. */
let ofHalf = () => sort(filter(keys(flash.network), (name) => index(name, 'hal') == 0 || index(name, 'bmd_half_') == 0));

/** One verb while `config` will not commit: at once, or after `lands` commits
 * of it that did. */
function whileRefused(refuse, verb, args) {
	let seen = {};

	fakeUci.onCommit((name, text) => {
		if (name == 'firewall')
			written = text;

		seen[name] = (seen[name] ?? 0) + 1;

		if (refuse[name] === seen[name])
			fakeUci.failCommit(name, true);
	});

	for (let config in refuse) {
		if (!refuse[config])
			fakeUci.failCommit(config, true);
	}

	let answer = verb(args, (v) => v, holding);

	for (let config in refuse)
		fakeUci.failCommit(config, false);

	return answer;
}

log.capture();
check('the files agree before', reloadConfiguration().read, true);

// 1. A create.
stageTheirs();

let ofNetwork = stagedIn('network');
let ofRecords = stagedIn('bm_pppoe');
let unmade = whileRefused({ network: 0 }, pools.add, half);

check('a create the network refused is refused', unmade.ok, false);
says('A CREATE THE NETWORK REFUSED SAYS THAT THERE IS NO POOL, and why', unmade.reason,
	/^the pool was not created: the network configuration could not be committed; the edits of this attempt were taken back$/);
says('and so does the log, for a create', log.find(/^bm-agent: error pool half: the pool was not created/), /could not be committed/);
check('IT LEAVES NO RECORD', records.pool('half'), null);
check('nor a member of one', length(filter(values(flash.bm_pppoe), (row) => row.pool == 'half')), 0);
check('SO THE OTHER POOLS STILL GET THEIR RELOADS', reloadConfiguration().read, true);
check('AND WHAT OTHERS HAD STAGED FOR THE NETWORK IS STILL STAGED', stagedIn('network'), ofNetwork);
check('what they had staged beside the record went in with it', flash.bm_pppoe.main?.theirs, '1');

// The same at the first half: a record that would not commit, or not be saved.
stageTheirs();
says('A RECORD THAT COULD NOT BE WRITTEN IS NO POOL EITHER', whileRefused({ bm_pppoe: 0 }, pools.add, half).reason,
	/^the pool was not created: the pool record could not be written; the edits of this attempt were taken back$/);
check('AND LEAVES THE EDITS OF OTHERS STAGED', stagedIn('bm_pppoe'), ofRecords);

let stops = (config, call) => apiUci.attach({ uci: { cursor: () => {
	let raw = routerCursor();
	let stop = (name, answer) => (name == config) ? null : answer();

	return {
		...raw,
		load: (name) => (call == 'read') ? stop(name, () => raw.load(name)) : raw.load(name),
		foreach: (name, kind, fn) => (call == 'read') ? stop(name, () => raw.foreach(name, kind, fn)) : raw.foreach(name, kind, fn),
		get_all: (name, section) => (call == 'read') ? stop(name, () => raw.get_all(name, section)) : raw.get_all(name, section),
		set: (name, section, a, b) => (call == 'member' && a == 'member') ? die('no room') : raw.set(name, section, a, b),
		save: (name) => {
			let done = raw.save(name);

			return (call == 'save' && name == config) ? null : done;
		}
	};
} } });

stops('bm_pppoe', 'member');
check('a record that stopped between the pool and its members', pools.add(half, (v) => v, holding).ok, false);
check('LEAVES NO HALF OF ONE FOR THE NEXT COMMIT', stagedIn('bm_pppoe'), ofRecords);
stops('network', 'save');
check('interfaces that could not be staged', pools.add(half, (v) => v, holding).ok, false);
check('LEAVE NONE OF THEM STAGED', stagedIn('network'), ofNetwork);
stops('network', 'read');

let stood = fakeUci.commits('bm_pppoe');

says('A NETWORK THAT CANNOT BE READ IS KNOWN BEFORE THE RECORD IS WRITTEN', pools.add(half, (v) => v, holding).reason,
	/^the pool was not created: cannot read \/etc\/config\/network$/);
check('which it then is not', fakeUci.commits('bm_pppoe'), stood);
check('the router is back', apiUci.attach({ uci: { cursor: routerCursor } }), true);

// What stood under the name before is not this attempt's to remove: a pool
// without members is one `pools()` does not list and a create may write over.
let broken = routerCursor();

broken.load('bm_pppoe');
broken.set('bm_pppoe', 'half', 'pool');
broken.set('bm_pppoe', 'half', 'prefix', 'old');
broken.set('bm_pppoe', 'half', 'note', 'by hand');
broken.set('bm_pppoe', 'stray', 'member');
broken.set('bm_pppoe', 'stray', 'pool', 'half');
broken.set('bm_pppoe', 'stray', 'vlan', '9999');
broken.commit('bm_pppoe');
check('a create over a record nobody can read', whileRefused({ network: 0 }, pools.add, half).ok, false);
check('LEAVES THAT RECORD AS IT WAS', flash.bm_pppoe.half?.note, 'by hand');
check('with its own values', flash.bm_pppoe.half?.prefix, 'old');
check('AND ITS MEMBER', flash.bm_pppoe.stray?.vlan, '9999');
check('and none of the new ones', length(filter(values(flash.bm_pppoe), (row) => row.pool == 'half')), 1);

// And when the record will not go back: the answer says so, and the way out.
let stuckAt = whileRefused({ network: 0, bm_pppoe: 1 }, pools.add, half);

says('A RECORD THAT COULD NOT BE TAKEN BACK IS SAID', stuckAt.reason,
	/^the pool was not created: .* were taken back; the pool record could not be put back; .* - until you delete the pool, the reloads of every pool may be held back$/);
says('in the log too', log.find(/^bm-agent: error pool half: .* until you delete the pool/), /could not be put back/);
check('which they are', reloadConfiguration().read, false);
check('the way out is open', pools.remove({ id: 'half' }, (v) => v, holding).ok, true);
check('and is one', reloadConfiguration().read, true);

// 2. A change. One member goes and one comes, so a session is taken down.
check('the pool itself', pools.add(half, (v) => v, holding).ok, true);

let sleeper = routerCursor();

sleeper.load('network');
sleeper.set('network', 'hal922', 'auto', '0');
sleeper.commit('network');
stageTheirs();
downs = 0;
fakeBus.addObject('network.interface.hal922', {
	down: { call: function(req) { downs++; return {}; }, args: {} }
});

let edit = { id: 'half', label: 'Edited', members: [ { vlan: 921 }, { vlan: 923 } ] };
let unchanged = whileRefused({ network: 0 }, pools.set, edit);

check('a change the network refused is refused', unchanged.ok, false);
says('A CHANGE THE NETWORK REFUSED SAYS THAT THE POOL IS AS IT WAS, and which sessions are not', unchanged.reason,
	/^the pool was not changed: the network configuration could not be committed; the edits of this attempt were taken back; 1 session\(s\) that were to leave it were taken down$/);
check('which one is', downs, 1);
check('THE RECORD NAMES THE MEMBERS THAT ARE THERE', join(' ', map(records.pool('half')?.members ?? [], (one) => one.vlan)), '921 922');
check('and has its old label', records.pool('half')?.label, '');
check('SO A FAILED CHANGE HOLDS NO RELOAD BACK', reloadConfiguration().read, true);
check('and the edits of others are staged as before', stagedIn('network'), ofNetwork);
stops('network', 'read');
says('A CHANGE ASKS FOR THE NETWORK FIRST TOO', pools.set(edit, (v) => v, holding).reason,
	/^the pool was not changed: cannot read \/etc\/config\/network$/);
check('the router is back again', apiUci.attach({ uci: { cursor: routerCursor } }), true);
says('A CHANGE THAT COULD NOT BE TAKEN BACK NAMES ITS OWN WAY OUT', whileRefused({ network: 0, bm_pppoe: 1 }, pools.set, edit).reason,
	/ - until you make the change again, the reloads of every pool may be held back; that leaves hal922 and any device section of their own in \/etc\/config\/network, to be deleted by hand$/);
check('they are held back', reloadConfiguration().read, false);
check('making it again', pools.set(edit, (v) => v, holding).ok, true);
check('lets them go', reloadConfiguration().read, true);
check('and leaves what the answer said', join(' ', filter(ofHalf(), (name) => index(name, '922') > 0)), 'bmd_half_922 hal922');

let hand = routerCursor();

hand.load('network');
hand.delete('network', 'hal922');
hand.delete('network', 'bmd_half_922');
hand.commit('network');

// 3. A delete whose record will not go. The interfaces are gone by then, so
// they come back, with the Disable somebody had pressed.
let paused = routerCursor();

paused.load('network');
paused.set('network', 'hal923', 'auto', '0');
paused.commit('network');
stageTheirs();

let undeleted = whileRefused({ bm_pppoe: 0 }, pools.remove, { id: 'half' });

check('A DELETE THAT KEPT THE RECORD IS NOT ANSWERED AS DONE', undeleted.ok, false);
says('and says that the pool is still there', undeleted.reason,
	/^the pool record could not be removed; the edits of this attempt were taken back, so the pool stays; its sessions were taken down$/);
check('with none of its interfaces counted as removed', undeleted.removed, 0);
check('THE INTERFACES ARE BACK', flash.network.hal921?.proto, 'pppoe');
check('with their devices', flash.network.bmd_half_921?.name, 'eth1.921');
check('A DISABLED ONE STAYS DISABLED', flash.network.hal923?.auto, '0');
says('and the firewall has its entry again', written, /list device 'pppoe-hal\+'/);
check('SO A FAILED DELETE HOLDS NO RELOAD BACK', reloadConfiguration().read, true);
check('and the edits of others beside the record are staged as before', stagedIn('bm_pppoe'), ofRecords);

let lacking = whileRefused({ bm_pppoe: 0, network: 1 }, pools.remove, { id: 'half' });

says('INTERFACES THAT WOULD NOT COME BACK ARE SAID', lacking.reason,
	/; its interfaces could not be put back; .* - until you delete the pool again, the reloads of every pool may be held back; its sessions were taken down$/);
check('AND COUNTED', lacking.removed, 2);
check('deleting it again', pools.remove({ id: 'half' }, (v) => v, holding).ok, true);
check('is the way out', reloadConfiguration().read, true);

// A pool of a 1.x release has no part in a reload, so nothing is put back. Its
// record is what a second delete finds it by.
let old = routerCursor();

old.load('bm_pppoe');
old.set('bm_pppoe', 'aged', 'pool');
old.set('bm_pppoe', 'aged', 'prefix', 'age');
old.set('bm_pppoe', 'aged', 'carrier', 'eth1');
old.set('bm_pppoe', 'aged', 'seq_from', '1');
old.set('bm_pppoe', 'aged', 'seq_to', '2');
old.commit('bm_pppoe');
says('A 1.x POOL WHOSE RECORD STAYED IS NOT ANSWERED AS DONE', whileRefused({ bm_pppoe: 0 }, pools.remove, { id: 'aged' }).reason,
	/^its interfaces are gone, but the pool record could not be removed; .*, so the pool stays - delete it again$/);
check('and goes when it is', pools.remove({ id: 'aged' }, (v) => v, holding).ok, true);

// 4. Edits that cannot be taken back either, which takes a second fault. They
// land with the next commit of anybody, so the other file has to match them.
let near = { ...half, id: 'near', prefix: 'nea', table_base: 12000, zone: 'bmnear', members: [ { vlan: 931 } ] };

/** One verb while the edits of `config` are staged and refused, and nothing can
 * be renamed into /tmp/.uci. */
function whileStuck(config, verb, args) {
	stageTheirs();
	stops(config, 'save');
	fault.arm('rename', true);

	let answer = verb(args, (v) => v, holding);

	fault.arm('rename', null);
	apiUci.attach({ uci: { cursor: routerCursor } });

	return answer;
}

says('A CREATE WHOSE INTERFACES STAY STAGED SAYS THAT ITS RECORD STAYS, and the way out', whileStuck('network', pools.add, half).reason,
	/^the pool was not created: .* COULD NOT BE PUT BACK AS IT WAS - .* shows what is staged now; the pool record is kept, because it names what is staged - until you delete the pool, the reloads of every pool may be held back$/);
check('the next pool write', pools.add(near, (v) => v, holding).ok, true);
check('lands them', flash.network.hal921?.proto, 'pppoe');
check('AND A RECORD NAMES THEM', records.pool('half')?.prefix, 'hal');
check('so the pool can be deleted', pools.remove({ id: 'half' }, (v) => v, holding).ok, true);
check('with all it had', join(' ', ofHalf()), '');

check('the pool once more, for a change', pools.add(half, (v) => v, holding).ok, true);
pools.remove({ id: 'near' }, (v) => v, holding);
says('A CHANGE WHOSE INTERFACES STAY STAGED SAYS IT TOO', whileStuck('network', pools.set, edit).reason,
	/^the pool was not changed: .*; the pool record is kept, because it names what is staged - until you make the change again, the reloads of every pool may be held back$/);
check('the next pool write lands those', pools.add(near, (v) => v, holding).ok, true);
check('AND THE RECORD AND THE NETWORK SAY THE SAME', reloadConfiguration().read, true);
check('making the change again is accepted', pools.set(edit, (v) => v, holding).ok, true);
check('with no member left behind', join(' ', ofHalf()), 'bmd_half_921 bmd_half_923 hal921 hal923');

pools.remove({ id: 'near' }, (v) => v, holding);

let going = whileStuck('bm_pppoe', pools.remove, { id: 'half' });

check('a delete whose record is still to go is not answered as done', going.ok, false);
says('A DELETE WHOSE RECORD IS STILL TO GO SAYS WHAT ENDS IT', going.reason,
	/^the pool record could not be removed; .* shows what is staged now; the pool is gone with the next pool write, or with `uci commit bm_pppoe`; its sessions were taken down$/);
check('AND COUNTS ITS INTERFACES AS REMOVED', going.removed, 2);
check('the next pool write ends it', pools.add(near, (v) => v, holding).ok, true);
check('without the record', flash.bm_pppoe.half, null);
check('AND WITHOUT INTERFACES NOTHING NAMES', join(' ', ofHalf()), '');

check('the pool for a delete the network refuses', pools.add(half, (v) => v, holding).ok, true);
says('A DELETE WHOSE INTERFACES ARE STILL TO GO NAMES THE WAY OUT', whileStuck('network', pools.remove, { id: 'half' }).reason,
	/, so the pool record is being kept - until you delete the pool again, the reloads of every pool may be held back; its sessions were taken down$/);
check('which works', pools.remove({ id: 'half' }, (v) => v, holding).ok, true);
check('and leaves nothing', join(' ', ofHalf()), '');

// A refused commit has emptied the delta file, so nothing of the attempt is
// staged, and only the edits of others are missing.
stageTheirs();
fault.arm('rename', true);

let emptied = whileRefused({ network: 0 }, pools.add, half);

fault.arm('rename', null);
says('a create that lost the edits of others says so', emptied.reason, /COULD NOT BE PUT BACK AS IT WAS/);
check('AND TAKES ITS RECORD BACK, because none of its own are staged', records.pool('half'), null);
stageTheirs();
check('the pool for the same at a delete', pools.add(half, (v) => v, holding).ok, true);
stageTheirs();
fault.arm('rename', true);
emptied = whileRefused({ bm_pppoe: 0 }, pools.remove, { id: 'half' });
fault.arm('rename', null);
says('a delete that lost them says that the pool stays', emptied.reason, /COULD NOT BE PUT BACK AS IT WAS.*, so the pool stays;/);
check('AND A POOL THAT STAYS HAS ITS INTERFACES', reloadConfiguration().read, true);

old = routerCursor();
old.load('bm_pppoe');
old.set('bm_pppoe', 'aged', 'pool');
old.set('bm_pppoe', 'aged', 'prefix', 'age');
old.set('bm_pppoe', 'aged', 'carrier', 'eth1');
old.set('bm_pppoe', 'aged', 'seq_from', '1');
old.set('bm_pppoe', 'aged', 'seq_to', '2');
old.commit('bm_pppoe');
says('A 1.x POOL THAT IS NO LONGER LISTED IS NOT TO BE DELETED AGAIN', whileStuck('bm_pppoe', pools.remove, { id: 'aged' }).reason,
	/ or with `uci commit bm_pppoe`$/);

// 5. The reload of another pool is reading back while a delete is refused at the
// record. The network file was written twice and says what it said, with its
// sections in other places, which that reload takes for a change.
pools.remove({ id: 'near' }, (v) => v, holding);
fakeLoop.advance(300000);
fakeShell.resetLog();
issued = reloads;
check('another pool', pools.add(near, (v) => v, holding).ok, true);
fakeLoop.advance(4000);
check('whose network reload is out', reloads, issued + 1);
check('and whose firewall reload is not', length(fakeShell.runsAsked()), 0);
check('a delete refused meanwhile', whileRefused({ bm_pppoe: 0 }, pools.remove, { id: 'half' }).ok, false);
fakeLoop.advance(30000);
check('DOES NOT KEEP THE OTHER POOL FROM ITS FIREWALL RELOAD', length(fakeShell.runsAsked()), 1);
check('both go', pools.remove({ id: 'half' }, (v) => v, holding).ok && pools.remove({ id: 'near' }, (v) => v, holding).ok, true);

// Disable and Enable write the same file the same way.
stageTheirs();
fakeUci.failCommit('network', true);
says('A DISABLE THE NETWORK REFUSED', network.setAutostart([ 'lan' ], false).reason, /^the network configuration could not be committed; the edits of this attempt were taken back$/);
fakeUci.failCommit('network', false);
check('LEAVES THE EDITS OF OTHERS STAGED TOO', stagedIn('network'), ofNetwork);

check('NONE OF IT PUT A PASSWORD IN THE LOG', log.find(/half-secret/), null);
log.release();
fakeUci.onCommit(null);
check('the shared uci fake is handed back', apiUci.attach({ uci: fakeUci }), true);

clock.attach(null);
report();
