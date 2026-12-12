// T69-B. The design's M6 promise, driven end to end: "`guard_status.armed`
// stays false after every 2.5.0-fixture write". Until this file the claim was
// proved only at the wrapper level (`packages/ci/probes/api/guard.uc`, "row
// 1: off, nothing" - one verb, `bm.ctl.guarded.withGuard` called directly),
// and the two probes that drive the arming verbs through the REAL published
// tables (`packages/ci/probes/view/wanbind_ubus.uc`,
// `packages/ci/probes/view/pppoe_ubus.uc`) both set `bm_agent.main.guard` to
// `auto` on purpose, to prove arming HAPPENS - the opposite direction. Nobody
// had sent every write verb the way a 2.5.0 caller does (no `guard` key) under
// the DEFAULT policy and then asked `bm.agent guard_status`.
//
// WHY THE AGENT ON THE BUS IS A RECORDING FAKE AND NOT THE REAL bm.agent.
// `packages/ci/probes/agent/ctl_guard.uc`'s own header explains why its state
// machine is driven with the real `bm.agent.ctl.snapshot`/`.restore`
// underneath it rather than a stub: the claim IT has to check needs a real
// `take()` writing into a real store. This file's claim is the opposite one -
// "nothing armed" - and `packages/ci/probes/contract/baseline_2_5_0.uc`'s own
// header already answers whether a real arm is even reachable here: "`bm.api.
// fs_write.mkdirp` ... never answers a `stat()` with `{type:'directory'}` for
// anything ... So `bm.agent.ctl.snapshot.take()` can never succeed against
// `packages/ci/fakes/fs.uc` ... bm.guard's arm() dies at that same snapshot
// step". So the real `bm.agent` view table CANNOT arm on these fakes - there
// is no fixture that makes it able to - and a probe whose harness could never
// arm would pass every "nothing armed" assertion below for the wrong reason.
// The fix is the same one `packages/ci/probes/view/wanbind_ubus.uc` and
// `packages/ci/probes/view/pppoe_ubus.uc` already took: a recording `bm.agent`
// published on the bus, exactly their shape (`guard_arm`/`guard_status`, the
// same two methods, the same args templates) - except THIS one's
// `guard_status` answers from what `guard_arm` actually remembered, rather
// than a fixed `{armed:false}`, because deliverable 4 below needs to read an
// arm back through it. That is what makes the harness ABLE to arm, and the
// control at the end is the proof that it did.
//
// ONE FAKE BUS, LITERALLY ONE CONNECTION. `network.interface`/`network` (for
// `bm.wanbind`'s router reads), the recording `bm.agent`, `bm.wanbind` and
// `bm.pppoe` themselves are all published on the same `conn` from
// `fakeBus.connect()`, and `bm.wanbind.ctl.wans.attach(conn)` is what points
// the process-wide `bm.api.ubus` at it (see that file's own header) - so every
// write below, on either daemon, reaches the SAME recording agent through the
// SAME default caller (`bm.ctl.guarded`'s `busCall = bm.api.ubus.call`) a
// router uses. `bm.pppoe`'s own writes need no netifd fixture at all:
// `packages/ci/probes/contract/baseline_2_5_0.uc` creates, edits and deletes
// pools with no `bm.api.netifd` ever attached, and its carrier gate falls
// back to `/sys/class/net` the same way here - which is also why this file
// never publishes `network.device`/a second `network.interface` and never
// collides with `bm.wanbind`'s own copies of those names.
//
// bm.agent's OWN three arming verbs (`config_restore`, `update_apply`,
// `update_rollback`) do not reach the bus at all - the state machine is
// in-process for them - so they are driven the way `baseline_2_5_0.uc` drives
// them, against the REAL `bm.agent` table (`bm.agent.view.ubus.table()`),
// bypassing the bus and the recording fake entirely. See the comment above
// that section for which of the three can reach an arm on these fakes, and
// why none of them can.

import { seed, chmod, setPopen } from 'fs';
import { cursor } from 'uci';

import * as disk from 'fs';
import * as fakeBus from 'ubus';
import * as fakeShell from 'shell';
import * as fakeUci from 'uci';
import * as rtnl from 'rtnl';

import * as apiFs from 'bm.api.fs';
import * as apiShell from 'bm.api.shell';
import * as apiUbus from 'bm.api.ubus';
import * as apiUci from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import { table as wanbindTable } from 'bm.wanbind.view.ubus';

import { table as pppoeTable } from 'bm.pppoe.view.ubus';

import { table as agentTable } from 'bm.agent.view.ubus';

import { check, report } from 'probe';

log.capture();

check('the reads attach', apiFs.attach({ fs: disk }), true);
check('the shared uci fake attaches', apiUci.attach({ uci: fakeUci }), true);
check('the shell recorder attaches', apiShell.attach(fakeShell), true);

// --------------------------------------------------------------------------
// The recording bm.agent. `guard_arm` remembers the last thing it armed;
// `guard_status` answers from that memory instead of a fixed `{armed:false}`
// the way `packages/ci/probes/view/wanbind_ubus.uc:176-192` and
// `packages/ci/probes/view/pppoe_ubus.uc:105-121` do it - the one change this
// file needs from their shape, because the control at the end has to read an
// arm back through `guard_status`, not only count `guard_arm` calls.

let armCalls = 0;
let armReasons = [];
let armedState = { armed: false };

let conn = fakeBus.connect();

check('a recording bm.agent is on the bus', (conn.publish('bm.agent', {
	guard_arm: {
		args: { timeout: 0, reason: '' },
		call: function(request) {
			armCalls++;
			push(armReasons, request.args.reason);
			armedState = { armed: true, snapshot: 'guard-' + request.args.reason, deadline: 2100 };

			return { ok: true, snapshot: armedState.snapshot, deadline: armedState.deadline };
		}
	},

	guard_status: {
		args: {},
		call: function(request) {
			return { ...armedState };
		}
	}
}) !== null), true);

// --------------------------------------------------------------------------
// bm.wanbind's router: the same five interfaces
// `packages/ci/probes/view/wanbind_ubus.uc` builds, copied because that
// fixture is the known-good shape for the seven writes on this file - down to
// `bm_agent.main.guard`, which this file sets to `off` and that one sets to
// `auto`, the two halves of the same switch.

function wbEntry(name, proto, device, addr, table) {
	let one = {
		interface: name, proto: proto, device: device, l3_device: device,
		up: true, uptime: 900, 'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		one.ip4table = sprintf('%d', table);

	return one;
}

let wbRouter = [
	wbEntry('lan', 'static', 'eth1', '192.0.2.1', 0),
	wbEntry('wan', 'dhcp', 'eth2', '203.0.113.10', 0),
	wbEntry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101),
	wbEntry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102),
	wbEntry('f3', 'dhcp', 'eth4.103', '100.64.1.5', 10103)
];

let uci = cursor();

for (let one in wbRouter) {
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
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'f3' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set('bm_wanbind', 'main', 'wanbind');
uci.set('bm_wanbind', 'home', 'instance');
uci.set('bm_wanbind', 'home', 'lan', 'lan');
uci.set('bm_wanbind', 'home', 'carrier', 'eth4');
uci.set('bm_wanbind', 'home', 'rule_pref_base', '20000');
uci.set('bm_wanbind', 'home', 'catch_all_pref', '30000');
uci.set('bm_wanbind', 'home', 'catch_all_table', '253');

// A second, unprepared instance for `instance_delete` to remove.
uci.set('bm_wanbind', 'temp', 'instance');
uci.set('bm_wanbind', 'temp', 'enabled', '0');

// THE SHIPPED CONFFILE SHAPE, PLUS THE ONE LINE THAT NAMES THE POLICY. A
// `bm_agent main` section exists (the way
// `packages/bm-agent/files/etc/config/bm_agent:6` ships one), and it carries
// `option guard 'off'`.
//
// THAT LINE IS NEW AT 3.0.0 AND IT IS THE POINT OF IT. Until then the default
// was `off` and this fixture proved the claim by writing nothing at all; from
// 3.0.0 the code default is `auto` (T84), so the same empty section would put
// every write below on the ARMING road and the file would be proving the
// opposite of its own name. The claim it exists for is the design's, worded
// exactly: every 2.5.0-fixture write leaves `guard_status.armed == false`
// **under `off`** - so `off` is now something this fixture has to say.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'off');

seed('/tmp/dhcp.leases', '');

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

check('network.interface publishes on the real bus', (conn.publish('network.interface', {
	dump: { args: {}, call: function(request) { return { interface: wbRouter }; } }
}) !== null), true);

check('network reload publishes too', (conn.publish('network', {
	reload: { args: {}, call: function(request) { return {}; } }
}) !== null), true);

// Re-points the process-wide bm.api.ubus at `conn` (`bm.wanbind.ctl.wans`
// header, `attach()`), so every call below - including the ones
// `bm.ctl.guarded`'s default caller makes to reach `bm.agent` - rides this
// same connection.
check('bm.wanbind attaches to the fake bus', wansCtl.attach(conn), true);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

check('bm.wanbind publishes on the bus', (apiUbus.serve('bm.wanbind', wanbindTable()) !== null), true);

// bm.pppoe publishes on the SAME connection - no second `apiUbus.attach`, so
// there is only ever the one connection identity this file's header promises.
check('bm.pppoe publishes on the bus', (apiUbus.serve('bm.pppoe', pppoeTable()) !== null), true);

// --------------------------------------------------------------------------
// bm.pppoe's own fixture: one carrier device (`eth7`, deliberately not `eth1`
// - `bm.wanbind`'s own `lan` above already claims `eth1` as a uci device, and
// this file never established whether the pool carrier gate cross-checks
// that, so a device name neither fixture already uses sidesteps the question
// rather than assumes an answer), a stock `bm_pppoe` conffile shape and the
// kernel version `mtu_fix`'s zone write needs - the same three facts
// `packages/ci/probes/contract/baseline_2_5_0.uc`'s own pppoe section relies
// on, and nothing from `packages/ci/probes/view/pppoe_ubus.uc`'s fuller
// fixture (no `network.interface` object for pppoe, no netifd) precisely
// because that file's own pool_add already succeeds before it ever seeds
// netifd - see that file's own ordering.

uci.set('bm_pppoe', 'main', 'pppoe');

seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));
seed('/proc/self/status', 'VmRSS:' + chr(9) + '4096 kB' + chr(10));
seed('/sys/class/net/eth7/address', 'aa:bb:cc:dd:ee:77' + chr(10));
seed('/sys/class/net/eth7/operstate', 'up' + chr(10));

// --------------------------------------------------------------------------
// Helpers. Declared above every call, per the house style: a function must be
// declared above its first use.

/** Call one bm.wanbind method the way a 2.5.0 caller would - over the bus,
 * `guard` never among the keys sent - and hand back the controller reply. */
function callWanbind(name, args, label) {
	let full = apiUbus.call('bm.wanbind', name, args, { timeoutSec: 2 });

	check('bm.wanbind ' + (label ? label : name) + ' is answered over the bus', full ? full.ok : null, true);

	return (type(full) == 'object' && full.ok === true && type(full.data) == 'object') ? full.data : {};
}

/** The same for bm.pppoe. */
function callPppoe(name, args) {
	let full = apiUbus.call('bm.pppoe', name, args, { timeoutSec: 2 });

	check('bm.pppoe ' + name + ' is answered over the bus', full ? full.ok : null, true);

	return (type(full) == 'object' && full.ok === true && type(full.data) == 'object') ? full.data : {};
}

/**
 * The three-way proof that one write armed nothing: the reply says so, the
 * live bm.agent still answers not armed when asked directly, and the
 * recording guard_arm has not been reached at all - three separate roads to
 * the same fact, so a mutation that broke only one of them still reds here.
 * `label` names the verb, per this task's rule; every check below is
 * prefixed with it so the whole file's labels stay unique.
 */
function assertUnguarded(label, reply) {
	let guard = (type(reply) == 'object' && type(reply.guard) == 'object') ? reply.guard : null;

	check(label + ': the reply is unguarded', guard ? guard.armed : null, false);
	check(label + ': and carries no reason - this write was never meant to arm',
		guard ? exists(guard, 'reason') : null, false);

	let status = apiUbus.call('bm.agent', 'guard_status', {});

	check(label + ': bm.agent guard_status still answers not armed',
		(status && type(status.data) == 'object') ? status.data.armed : null, false);
	check(label + ': the recording guard_arm has not been called so far', armCalls, 0);
}

// --------------------------------------------------------------------------
// Deliverable 2, bm.wanbind's seven: every write on the arming list, sent the
// way a 2.5.0 caller sends it - no `guard` key anywhere in the arguments
// below - under the `off` policy this file seeds, each on a fixture that already
// lets it succeed (copied off `packages/ci/probes/view/wanbind_ubus.uc`'s own
// successful calls, ids renamed so this file owns its own router state).

let wbBind = callWanbind('bind', {
	id: 'q1', name: 'Guard check', ip: '192.0.2.65', wan: 'f1', pref: 0, table: 0, enabled: true
});

check('wanbind bind: the write itself succeeded', wbBind ? wbBind.ok : null, true);
assertUnguarded('wanbind bind', wbBind);

let wbUnbind = callWanbind('unbind', { id: 'q1' });

check('wanbind unbind: the write itself succeeded', wbUnbind ? wbUnbind.ok : null, true);
assertUnguarded('wanbind unbind', wbUnbind);

let wbBindMany = callWanbind('bind_many', {
	bindings: [ { id: 'q2', name: '', ip: '192.0.2.66', wan: 'f2', pref: 0, table: 0, enabled: true } ]
});

check('wanbind bind_many: the write itself succeeded', wbBindMany ? wbBindMany.ok : null, true);
assertUnguarded('wanbind bind_many', wbBindMany);

let wbUnbindMany = callWanbind('unbind_many', { ids: [ 'q2' ] });

check('wanbind unbind_many: the write itself succeeded', wbUnbindMany ? wbUnbindMany.ok : null, true);
assertUnguarded('wanbind unbind_many', wbUnbindMany);

let wbSettingsSet = callWanbind('settings_set', { interval: 50 });

check('wanbind settings_set: the write itself succeeded', wbSettingsSet ? wbSettingsSet.ok : null, true);
assertUnguarded('wanbind settings_set', wbSettingsSet);

let wbInstanceSet = callWanbind('instance_set', { id: 'home', sticky: true });

check('wanbind instance_set: the write itself succeeded', wbInstanceSet ? wbInstanceSet.ok : null, true);
assertUnguarded('wanbind instance_set', wbInstanceSet);

let wbInstanceDelete = callWanbind('instance_delete', { id: 'temp' });

check('wanbind instance_delete: the write itself succeeded', wbInstanceDelete ? wbInstanceDelete.ok : null, true);
assertUnguarded('wanbind instance_delete', wbInstanceDelete);

// --------------------------------------------------------------------------
// Deliverable 2, bm.pppoe's five: the same discipline, on the pool fixture
// above. `pool_create` reads its spec off a 0600 file, the way
// `packages/ci/probes/contract/baseline_2_5_0.uc` and
// `packages/ci/probes/view/pppoe_ubus.uc` both do it.

seed('/tmp/guard-pool1-spec.json',
	'{"mode":"multi","prefix":"gp1","carrier":"eth7","username":"g1@isp","password":"gp1",' +
	'"table_base":40000,"members":[{"vlan":301}],"zone":"bmwanpool"}');
chmod('/tmp/guard-pool1-spec.json', 0o600);

let ppCreate = callPppoe('pool_create', { id: 'pool1', source: '/tmp/guard-pool1-spec.json' });

check('pppoe pool_create: the write itself succeeded', ppCreate ? ppCreate.ok : null, true);
assertUnguarded('pppoe pool_create', ppCreate);

let ppAddArgs = {
	id: 'pool2', mode: 'multi', label: '', prefix: 'gp2', carrier: 'eth7',
	carrier_mode: '', mac_mode: '', username: 'g2@isp', password: 'gp2',
	members: [ { vlan: 302 } ], table_base: 40100, service: '', ac: '', ac_mac: '',
	mtu: 0, keepalive: '', ipv6: '', peerdns: false, dns: [], defaultroute: true,
	host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
	zone: 'bmwanpool', masq: true, mtu_fix: true, lan_forward: true
};

let ppAdd = callPppoe('pool_add', ppAddArgs);

check('pppoe pool_add: the write itself succeeded', ppAdd ? ppAdd.ok : null, true);
assertUnguarded('pppoe pool_add', ppAdd);

let ppSet = callPppoe('pool_set', {
	id: 'pool2', source: '', force: false, mode: 'multi', label: 'Guard pool',
	prefix: 'gp2', carrier: 'eth7', carrier_mode: '', mac_mode: '', username: 'g2@isp',
	password: '', members: [ { vlan: 302 } ], table_base: 40100, service: '', ac: '', ac_mac: '',
	mtu: 0, keepalive: '', ipv6: '', peerdns: false, dns: [], defaultroute: true,
	host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
	zone: 'bmwanpool', masq: true, mtu_fix: true, lan_forward: true
});

check('pppoe pool_set: the write itself succeeded', ppSet ? ppSet.ok : null, true);
assertUnguarded('pppoe pool_set', ppSet);

let ppDelete = callPppoe('pool_delete', { id: 'pool1', force: false });

check('pppoe pool_delete: the write itself succeeded', ppDelete ? ppDelete.ok : null, true);
assertUnguarded('pppoe pool_delete', ppDelete);

let ppSettingsSet = callPppoe('settings_set', { counter_interval: 15 });

check('pppoe settings_set: the write itself succeeded', ppSettingsSet ? ppSettingsSet.ok : null, true);
assertUnguarded('pppoe settings_set', ppSettingsSet);

// --------------------------------------------------------------------------
// Deliverable 3. bm.agent's own three do not go over the bus at all - the
// state machine is in-process for the daemon that owns it - so they are
// driven directly against the real table, `baseline_2_5_0.uc`'s own way
// (`agent.methods[name].call({args})`), never through the recording fake.
//
// WHICH OF THE THREE CAN REACH AN ARM ON THESE FAKES, AND WHY NONE CAN.
//
//   config_restore NEVER CAN, BY DESIGN, NOT BY FIXTURE. Its own controller
//   header says so: "this file imports neither bm.agent.ctl.guard nor bm.api.
//   guard - there is no name in scope through which a guard_arm could be
//   reached" (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/restore.uc:61-64`), and
//   `packages/bm-agent/files/usr/share/ucode/bm/agent/view/ubus.uc:113-116`'s
//   own decoder for it carries no `guard` key at all - only `id`/`dry_run`.
//
//   update_apply and update_rollback DO import the real guard module
//   (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/update.uc:159`) and DO take 2.5.0's
//   boolean `guard` (`agent/view/ubus.uc:138-155`), but neither ever reaches
//   the call that would arm it here: both refuse at their own first step,
//   which needs `check().ok` - a real network fetch and a real signature
//   verify neither fake provides - before it gets anywhere near guard.arm().
//   `baseline_2_5_0.uc`'s own `HAND_TRANSCRIBED` table says the same thing
//   about the very same two methods, for the very same reason.
const SNAP_DIR = '/etc/bm/snapshots';
const SNAP_ID = 'guard-off-probe-snap';

seed(SNAP_DIR + '/' + SNAP_ID, '');
seed(SNAP_DIR + '/' + SNAP_ID + '/meta.json',
	'{"id":"guard-off-probe-snap","at":1700000000,"reason":"probe","release":"2.5.0","schema":3,' +
	'"packages":["network"],"baseline":false}');
seed(SNAP_DIR + '/' + SNAP_ID + '/uci/network.uci',
	"package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.1'\n");

uci.set('bm_agent', 'main', 'update_url', 'https://updates.invalid/bm-packages.json');

let agent = { methods: agentTable() };

/** Call one published bm.agent method the way baseline_2_5_0.uc does - the
 * bare table, never the bus. */
function callAgent(name, args) {
	return agent.methods[name].call({ args: args });
}

let arReply = callAgent('config_restore', { id: SNAP_ID, dry_run: false });
let arStatus1 = callAgent('guard_status', {});

check('bm.agent config_restore: the write was answered', arReply ? true : false, true);
check('bm.agent config_restore: the real guard_status still answers not armed',
	arStatus1 ? arStatus1.armed : null, false);

let auApply = callAgent('update_apply', { dry_run: false, guard: true, timeout: 0 });
let arStatus2 = callAgent('guard_status', {});

check('bm.agent update_apply: the write was answered', auApply ? true : false, true);
check('bm.agent update_apply: refused before it ever reached guard.arm - guard_status still not armed',
	arStatus2 ? arStatus2.armed : null, false);

let auRollback = callAgent('update_rollback', { guard: true, timeout: 0 });
let arStatus3 = callAgent('guard_status', {});

check('bm.agent update_rollback: the write was answered', auRollback ? true : false, true);
check('bm.agent update_rollback: refused before it ever reached guard.arm - guard_status still not armed',
	arStatus3 ? arStatus3.armed : null, false);

// --------------------------------------------------------------------------
// Deliverable 4, the control. Without this, a harness that could never arm at
// all would pass every "nothing armed" assertion above for the wrong reason -
// this file's own header explains why that risk is real here (`take()` can
// never succeed against the fs fake) and why the fix was a recording agent
// rather than the real one. `bm_agent.main.guard` is moved from `off` to
// `auto` for the first and only time in this file, and ONE further bm.wanbind
// write - `bind` again, on the one WAN (`f3`) nothing above has touched - is
// sent the same way, still with no `guard` key: under `auto` that is the
// arming row, and from 3.0.0 it is also what an unset option would have
// given, which is why everything above had to name `off` out loud.

uci.set('bm_agent', 'main', 'guard', 'auto');

let ctrlBefore = armCalls;

let ctrlBind = callWanbind('bind', {
	id: 'ctrl_arm_check', name: 'Control', ip: '192.0.2.70', wan: 'f3', pref: 0, table: 0, enabled: true
}, 'bind (control)');

check('control: the write itself succeeded', ctrlBind ? ctrlBind.ok : null, true);
check('control: the same write now arms under the auto policy',
	(ctrlBind && type(ctrlBind.guard) == 'object') ? ctrlBind.guard.armed : null, true);
check('control: naming the reason the write armed for',
	(ctrlBind && type(ctrlBind.guard) == 'object') ? ctrlBind.guard.snapshot : null, 'guard-bind');
check('control: the recording guard_arm was called exactly once', armCalls - ctrlBefore, 1);
check('control: and remembered the verb itself as the reason it armed for',
	(length(armReasons) > ctrlBefore) ? armReasons[ctrlBefore] : null, 'bind');

let ctrlStatus = apiUbus.call('bm.agent', 'guard_status', {});

check('control: bm.agent guard_status now answers armed',
	(ctrlStatus && type(ctrlStatus.data) == 'object') ? ctrlStatus.data.armed : null, true);

report();
