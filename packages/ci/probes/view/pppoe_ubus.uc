// `bm/pppoe/view/ubus.uc`, served for real - `bm.api.ubus.serve('bm.pppoe',
// table())` on the fake bus, then every method called through
// `bm.api.ubus.call`, the way `luci-app-bm`, the app and `bmpppoe` all reach
// this object. T50's view half.
//
// WHY GOING THROUGH THE REAL BUS NEVER TOUCHES THE DEFERRED ROAD, said here
// before the fixtures look thin for it: `packages/ci/fakes/ubus.uc`'s `doCall`
// hands a published method's handler a bare `{args, info}` - NOT the
// ubus.request RESOURCE a real router hands one, which is where `.defer()` and
// `.reply()` live. So `bm.pppoe.ctl.router`'s `deferrable(request)` reads false
// for every call this file makes, and all five guarded verbs complete on the
// inline road. Proving the deferred road itself - the marker, the reply-once
// latch, a controller that raises reaching it - is
// `packages/ci/probes/pppoe/ctl_router.uc`'s job, against a hand-built request
// that carries `raw.defer`/`raw.reply`. What THIS file proves is the one thing
// that road cannot: that the CONTRACT survives the trip, through the generated
// table and the router, instead of `pppoe/service.uc`'s old `method(args, fn)`.
//
// TWO THINGS THIS FILE ASSERTS THAT A KEY-COUNTING GATE CANNOT.
//
//   `internal:true` ON EVERY VERB. A method with no `VERBS` entry, or one whose
//   controller `ctl/router.uc` does not bind, answers a well-formed object with
//   every other key missing - and `bm.api.ubus.call`'s own `ok` is the BUS's
//   verdict, not the controller's, so `full.ok` is TRUE for both. That single
//   assertion is the whole of what stands between a missing binding and a green
//   run.
//
//   THE GUARD, FROM THE BUS. Dropping `guard` in a decoder is invisible to every
//   key-based check: `bm/ctl/guarded.uc`'s `loose(null)` answers `{armed:false}`,
//   so an unguarded write carries the same `guard` key a guarded one does, and
//   the 2.5.0 anchor records no `guard` key for these verbs at all. So a real
//   `bm.agent` is published here with a recording `guard_arm`, the policy is set
//   to `auto`, and both directions are asserted: the five writes each arm
//   exactly once under their own reason, and the nine reads arm nothing.

import { table as pppoeTable, verbs } from 'bm.pppoe.view.ubus';
import { methods as GENERATED } from 'bm.pppoe.view.methods_gen';
import { names as boundNames } from 'bm.pppoe.ctl.router';
import { RELEASE, API_VERSION } from 'bm.pppoe.ctl.sessions';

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

import { check, says, recordReply, report } from 'probe';

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);
check('the fake bus attaches', apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);
check('netifd gets the bus', apiNetifd.attach({ bus: apiUbus }), true);
check('and so does procd', apiProcd.attach({ bus: apiUbus }), true);

// ---------------------------------------------------------------- the router

let uci = cursor();

uci.set('bm_pppoe', 'main', 'pppoe');

// The policy that makes "this verb did not arm" an assertion rather than a
// restatement of today's default.
uci.set('bm_agent', 'main', 'bm_agent');
uci.set('bm_agent', 'main', 'guard', 'auto');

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
seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff' + chr(10));
seed('/sys/class/net/eth1/operstate', 'up' + chr(10));
seed('/sys/class/net/eth2/address', 'aa:bb:cc:dd:ee:01' + chr(10));
seed('/sys/class/net/eth2/operstate', 'up' + chr(10));
seed('/etc/config/network', 'seeded so the daemon can stat it');

let conn = fakeBus.connect();
let armed = [];

check('a recording bm.agent is on the bus', (conn.publish('bm.agent', {
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			push(armed, request.args.reason);

			return { ok: true, snapshot: 'guard-' + request.args.reason, deadline: 2100 };
		}
	},

	guard_status: {
		args: {},
		call: function(request) {
			return { armed: false };
		}
	}
}) !== null), true);

// --------------------------------------------------------------- the object

let served = apiUbus.serve('bm.pppoe', pppoeTable());

check('the generated table publishes onto the bus', (served !== null), true);

// -------------------------------------------------------------- the contract

let expectedVerbs = sort(keys(GENERATED));

check('verbs() carries every method the generated contract does, and no more',
	join(',', verbs()), join(',', expectedVerbs));
check('which is fourteen at apiVersion 6', length(expectedVerbs), 14);
check('and reload is one of them', ('reload' in expectedVerbs), true);

// The OTHER half of the same question, and the one `verbs()` cannot answer:
// a decoder with no binding behind it answers `internal:true` at run time.
let wanted = [];

for (let name in expectedVerbs)
	push(wanted, GENERATED[name].controller);

check('ctl/router binds exactly the controllers the contract names',
	join(',', boundNames()), join(',', sort(wanted)));

/**
 * Call one method the way LuCI and the app both do, over the real bus - never
 * the bare handler.
 *
 * `full.ok` is the BUS's verdict and is true for a refusal as much as for a
 * success, so it is asserted and then set aside; what every caller below reads
 * is the CONTROLLER's answer inside `full.data`.
 */
function callPppoe(name, args) {
	let full = apiUbus.call('bm.pppoe', name, args, { timeoutSec: 2 });

	check('bm.pppoe ' + name + ' is answered over the bus', full.ok, true);

	let reply = (type(full) == 'object' && full.ok === true && type(full.data) == 'object')
		? full.data
		: {};

	check('and ' + name + ' never answers internal:true on this fixture',
		reply.internal === true, false);

	recordReply('bm.pppoe.' + name, reply);

	return reply;
}

// ------------------------------------------------------------- a pool exists
//
// Created THROUGH the bus, so the guarded road is the one under test from the
// first write onwards.

const PREFIX = 'vew';

let addArgs = {
	id: PREFIX, mode: 'multi', label: '', prefix: PREFIX, carrier: 'eth1',
	carrier_mode: '', mac_mode: '', username: 'user@isp', password: 'pw',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 } ], table_base: 10000,
	service: '', ac: '', ac_mac: '', mtu: 0, keepalive: '', ipv6: '',
	peerdns: false, dns: [], defaultroute: true, host_uniq: '', demand: 0,
	padi_attempts: 0, padi_timeout: 0, pppd_options: '', zone: 'bmwanpool',
	masq: true, mtu_fix: true, lan_forward: true
};

let created = callPppoe('pool_add', addArgs);

check('pool_add created the pool through the view', created.ok, true);
check('with three members', created.created, 3);
check('AND IT ARMED, because the policy is auto and the decoder carried `guard` through',
	length(armed), 1);
check('under the verb-s own name', armed[0], 'pool_add');
check('and the reply carries the guard record', created.guard.armed, true);

// The same verb with `guard: 'off'`, which is what `bmctl --no-guard` and the
// app's deliberate sites send - and the one road that proves the decoder reads
// the key rather than ignoring it in both directions.
let armsBefore = length(armed);
let second = callPppoe('pool_add', { ...addArgs, id: 'vew2', prefix: 'vw2',
	table_base: 11000, members: [ { vlan: 201 } ], guard: 'off' });

check('a second pool was created', second.ok, true);
check("AND guard:'off' ASKED bm.agent NOTHING", length(armed) - armsBefore, 0);
check('while still saying the guard was not armed', second.guard.armed, false);

// ------------------------------------------------------------- the router

for (let vlan in [ 101, 102, 103 ]) {
	fakeNetifd.seed({
		interface: PREFIX + vlan, proto: 'pppoe', device: 'eth1.' + vlan,
		l3_device: 'pppoe-' + PREFIX + vlan, up: (vlan != 102), pending: false,
		available: true, autostart: true, uptime: 900, ip4table: 10000 + vlan,
		'ipv4-address': [ { address: '100.70.0.' + vlan, mask: 32 } ]
	});
}

fakeNetifd.publish(conn);

live.load();
live.begin(null);

// ------------------------------------------------------------ the reads

let info = callPppoe('info', {});

check('info answers this package', info.name, 'bm-pppoe-pool');
check('at the release the controller carries', info.release, RELEASE);
check('and the apiVersion T50 moved', info.apiVersion, API_VERSION);
check('which is 6', info.apiVersion, 6);
check('it describes both pools', length(info.pools), 2);
check('with the member list, because members was not sent',
	type(info.pools[0].memberList), 'array');

check('members:false drops it, decoded off the same bus call',
	exists(callPppoe('info', { members: false }).pools[0], 'memberList'), false);

let stats = callPppoe('stats', {});

check('stats says how many calls this object has answered', stats.served > 0, true);
check('and carries the live sub-object T48 added', stats.live.source, 'dump');

// EVERY CALL SO FAR AROSE OVER THE BUS, so the counter has counted each one.
let servedBefore = stats.served;

callPppoe('settings_get', {});

check('one more call over the bus is one more served',
	callPppoe('stats', {}).served - servedBefore, 2);

// ------------------------------------------------ sessions, both roads

let legacy = callPppoe('sessions', { id: PREFIX, scope: '' });

check('a request with no limit answers every member of the pool',
	length(legacy.sessions), 3);
check('and says the cap it has always said', legacy.limit, 500);
check('with nothing held back', legacy.truncated, false);
check('and the three keys T48 added still on it',
	legacy.read + ':' + legacy.complete + ':' + (legacy.auditing === null), 'true:true:true');
check('and the filtered count beside the total, both the same with no filter',
	legacy.total + ':' + legacy.filtered, '3:3');

let windowed = callPppoe('sessions', { id: PREFIX, limit: 2 });

check('a limit windows the answer', length(windowed.sessions), 2);
check('and says so', windowed.limit, 2);
check('while the total still counts the router, not the page', windowed.total, 3);
check('and truncated says there is more', windowed.truncated, true);

let filtered = callPppoe('sessions', { id: PREFIX, filter: PREFIX + '102' });

check('a filter narrows to the rows that match', length(filtered.sessions), 1);
check('to the one it named', filtered.sessions[0].section, PREFIX + '102');
check('the total still counts every row before the filter', filtered.total, 3);
check('and `filtered` counts the ones that survived it', filtered.filtered, 1);

// A filter that matches NOTHING is the other half: a filterFields naming a key
// no row carries answers exactly this for every filter, so both are asserted.
let nothing = callPppoe('sessions', { id: PREFIX, filter: 'nosuchthing' });

check('a filter nothing matches answers no rows', length(nothing.sessions), 0);
check('and says the router still had three', nothing.total, 3);

let sorted = callPppoe('sessions', { id: PREFIX, sort: '-vlan' });

check('a sort key the contract lists is honoured', sorted.sessions[0].vlan, 103);
check('and echoed back', sorted.sort, '-vlan');

let ignored = callPppoe('sessions', { id: PREFIX, sort: 'nosuchkey' });

check('a sort key it does not list sorts nothing', ignored.sessions[0].vlan, 101);
check('and is echoed back as empty rather than as honoured', ignored.sort, '');

// ------------------------------------------------------------- carriers

let carriers = callPppoe('carriers', {});

check('carriers answers', carriers.ok, true);
check('with every device, because it windows nothing by default',
	length(carriers.carriers) >= 2, true);
check('and says how many that was', carriers.total, length(carriers.carriers));

let onecarrier = callPppoe('carriers', { limit: 1 });

check('a limit windows it too', length(onecarrier.carriers), 1);
check('and says there is more', onecarrier.truncated, true);

check('a filter on a carrier reads the fields a Carrier really has',
	length(callPppoe('carriers', { filter: 'eth2' }).carriers), 1);

// ------------------------------------------------------ the rest of the verbs

let acted = callPppoe('action', { action: 'down', id: PREFIX });

check('action runs over the bus', acted.ok, true);
check('on every section of the pool', length(acted.sections), 3);

let armsBeforeReads = length(armed);

check('reconcile answers', callPppoe('reconcile', {}).ok, true);
check('pool_check answers a verdict', callPppoe('pool_check', { ...addArgs, id: 'vew3', prefix: 'vw3' }).ok !== null, true);

let reloaded = callPppoe('reload', {});

check('reload answers ok', reloaded.ok, true);
check('naming how many pools it rebuilt', reloaded.pools, 2);
check('and whether the daemon is watching', reloaded.enabled, true);

check('AND NONE OF action, reconcile, pool_check OR reload ARMED ANYTHING',
	length(armed) - armsBeforeReads, 0);

let settings = callPppoe('settings_set', { counter_interval: 11, guard: 'arm' });

check('settings_set is the fifth arming verb', settings.ok, true);
check('and it armed', armed[length(armed) - 1], 'settings_set');
check('with the setting applied', callPppoe('settings_get', {}).counter_interval, 11);

let removed = callPppoe('pool_delete', { id: 'vew2', force: false });

check('pool_delete answers', removed.ok, true);
check('and armed too', armed[length(armed) - 1], 'pool_delete');

// The whole run, from the bus's own recorder: five arming verbs reached, and
// the reads are not among them.
check('every arm this run made was one of the five on the list',
	join(',', armed), 'pool_add,settings_set,pool_delete');

// ============================================================= the fixture
//
// O104, and the reason it was open. `check-contract.mjs`'s check 4 holds the
// contract to a RECORDING of what the router really answers, and the only
// recording `bm.pppoe` had was `packages/contract/baseline/2.5.0-replies.json`,
// which `probes/contract/baseline_2_5_0.uc` writes by calling `sessions` twice,
// both times `{id, scope, offset: 0}` - no `limit`, no `filter`, no `sort`. So
// every windowed road could answer any shape at all - rename `sessions` to
// `rows`, drop `blind`, `read`, `complete` or `auditing` - and no gate would
// see it. This file drives all of them by VALUE above; what it did not do was
// write down what came back.
//
// `recordReply` has been accumulating every one of those replies since the
// first call at the top (`callPppoe` records each one under
// `bm.pppoe.<method>`); this line is the whole of the change, and check 4c -
// which read only `replies-agent.json` until T52 - now reads this beside it.
// The direction is recording ⊆ contract.reply, the same one O85 chose for
// `bm.agent` and for the same reason: a key the router answers and the
// contract does not declare is the drift worth catching, and the other
// direction is check 4b's job against the 2.5.0 baseline.
printf('bm-fixture replies-pppoe %J\n', recordReply(null));

report();
