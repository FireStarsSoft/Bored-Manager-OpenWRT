// The 2.5.0 reply-key baseline: what every published method actually answers,
// recorded by running it - not copied off the source by hand.
//
// T04 will diff every future reply against the file this probe writes, and
// fail the build the day a key vanishes from one. A key this probe never
// reached is a key that gate can never protect, so the discipline below is
// "call it again with fixture arguments that succeed" rather than "call it
// once and move on" - the union of a method's keys across every branch this
// harness can actually reach, per bm.agent/bm.wanbind/bm.pppoe's own
// methods table, called exactly the way ubus calls it: methods[name].call({
// args: {...} }), never the bare function underneath, so what is recorded is
// the published surface.
//
// Three things about today's fakes are worth saying once, here, rather than
// at each call site that runs into them:
//
//   `bm.api.fs_write.mkdirp` (T43: this used to be `bm.state`'s own `ensureDir`,
//   ported since) re-stats every component after `mkdir()` regardless of what
//   `mkdir()` answered, and the fake fs never answers a `stat()` with
//   { type: 'directory' } for anything - `mkdir()` is a bare `return true` with
//   no memory of its own. So `bm.agent.ctl.snapshot.take()` can never succeed
//   against packages/ci/fakes/fs.uc, and neither can anything that calls it:
//   config_snapshot, and through it config_list's non-empty case, config_show,
//   config_diff, config_export, config_restore and config_delete's
//   real-removal branch, and guard_arm's snapshot step (confirmed by running
//   it: "cannot take a snapshot to guard with: cannot create
//   /etc/bm/snapshots", `agent/ctl/snapshot.uc`'s own `take()`, named rather
//   than lined for the reason `api/fs_write.uc`'s own `mkdirp` docstring gives:
//   a line number is a copy of where something sits, and copies drift). This is
//   wider than the three methods the task that asked for this file named, and
//   every extra one is marked handTranscribed below with the source line the
//   missing keys were read off.
//
//   bm.guard's arm() dies at that same snapshot step before it ever reaches
//   service('start') - the one bare system() call in the reachable part of
//   this file's territory - so guard_arm, guard_confirm and guard_cancel
//   never execute a real command here at all, and neither does anything
//   this probe calls.
//
//   bm.requirements.install()'s apk path goes through fs.popen(), which
//   fakes/fs.uc can script (setPopen) - unlike bm.signature.verify()'s
//   usign call and bm.update.fetch()'s downloader, which go through the bare
//   system() builtin and are never seeded here on purpose, so update_check,
//   update_apply and update_rollback stay at their refusal branches. So
//   install_packages' real apk-add success, unlike the other two methods the
//   task named alongside it, IS reachable through today's fakes and is
//   recorded for real below rather than hand-listed.

import { chmod, seed, setPopen, unlink } from 'fs';
import { cursor } from 'uci';

import * as rtnl from 'rtnl';
import * as fakeShell from 'shell';

import * as apiShell from 'bm.api.shell';

import { table as agentTable } from 'bm.agent.view.ubus';
// `requirements` and `install_packages` left the published table at 3.0.0
// (T84, D3). The anchor below still has to record what they answered - it is
// a record of 2.5.0, and `check-contract.mjs`'s floors are counted off it -
// so the two are reached through their controllers, which is the one place
// in this file that does NOT call a method the way ubus calls it. That is
// deliberate and is the only road left: there is no published surface to
// call any more, and both functions are still exactly the ones `bmctl`
// runs.
import { requirements as ctlRequirements } from 'bm.agent.ctl.readiness';
import { group as ctlInstallGroup } from 'bm.agent.ctl.install';
import { write as writeAgentState } from 'bm.api.state';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as ubusView from 'bm.wanbind.view.ubus';
import { table as pppoeTable } from 'bm.pppoe.view.ubus';

import { check, recordReply, report } from 'probe';

// `bm.wanbind`'s published table, built once at import time exactly the way
// `bm/wanbind/service.uc`'s own `export const methods` was - see this file's
// header for why `agent` above is built the same way.
const wanbindMethods = ubusView.table();

let reached = {};

// T43 deleted `bm/agent.uc`, whose only remaining job (besides `info`/`stats`,
// which nothing here reads) was `export const methods = table();` - built once
// at import time from `bm.agent.view.ubus`, per that file's own header. `agent`
// below is that same shape, built the same way and at the same point relative
// to everything that follows, so `agent.methods[name].call(...)` keeps meaning
// exactly what it always did.
let agent = { methods: agentTable() };

/** Call one published method, exactly the way ubus would, and remember both
 * that it was reached and what it answered. */
function callAgent(name, args) {
	reached['bm.agent.' + name] = true;
	let reply = agent.methods[name].call({ args: args });
	recordReply('bm.agent.' + name, reply);
	return reply;
};

let uci = cursor();

// The shipped conffile, as a router that has this package installed holds it.
// `/etc/config/bm_pppoe` carries `config pppoe 'main'` and nothing else until a
// pool is created (`packages/bm-pppoe-pool/files/etc/config/bm_pppoe`), and the
// fixture has to say so since T47: `api/uci`'s writes LOAD the package before
// they touch it (`api/uci_edit.uc:61`), so a store that has never heard of
// `bm_pppoe` is a router with no conffile, which is not a router this package
// is installed on.
uci.set('bm_pppoe', 'main', 'pppoe');

// And the two the firewall half needs, for the same reason: a stock
// `/etc/config/firewall` with the `lan` zone every OpenWrt ships, so
// `api/firewall.zones()` has a package to read and `lanZone()` answers from a
// real zone rather than from the controller's fallback; and a `/proc/version`
// at or above 4.10, because `mtu_fix` below that makes fw4 skip the WHOLE zone
// and `api/firewall.ensureZone` refuses to write it (`firewall4-src/root/usr/share/ucode/fw4.uc:2039-2041`). A
// pool asks for `mtu_fix` by default, so a fixture without a kernel version is
// a fixture where no pool zone can be written at all.
uci.set('firewall', 'cfglan', 'zone');
uci.set('firewall', 'cfglan', 'name', 'lan');
uci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));


seed('/proc/self/status', 'VmRSS:\t4096 kB\n');

seed('/usr/share/bm/features/bm-wanbind.json',
	'{"name":"bm-wanbind","version":"1.4.0","ubus":"bm.wanbind","provides":["binding"]}');
seed('/usr/share/bm/features/bm-pppoe-pool.json',
	'{"name":"bm-pppoe-pool","version":"1.3.0","ubus":"bm.pppoe","provides":["pppoe"]}');

// ---------------------------------------------------------------- info/stats

let info = callAgent('info', {});
check('info answers this build', info.name, 'bm-agent');
check('with a router that has never been stamped', info.dataSchema, null);
check('and what else is installed', length(info.features), 2);

callAgent('stats', {});

// -------------------------------------------------------------------- tune

seed('/proc/sys/net/netfilter/nf_conntrack_max', '65536\n');
seed('/proc/sys/net/netfilter/nf_conntrack_count', '1234\n');
seed('/proc/sys/net/ipv4/neigh/default/gc_thresh1', '128\n');
seed('/proc/sys/net/ipv4/neigh/default/gc_thresh2', '512\n');
seed('/proc/sys/net/ipv4/neigh/default/gc_thresh3', '1024\n');

// flow_offload's write needs somewhere to write flow_offloading: fw4's own
// `config defaults` section, which the tune controller reads by TYPE rather
// than assuming a name for.
//
// COMMITTED, and the commit is not decoration. Since T39 that read is
// `api/firewall_forwardings` over `api/uci.snapshot`, which opens its own
// cursor and reads what is on disk; `bm/tune.uc`'s raw `cursor().foreach`
// saw this probe's uncommitted `set` and the snapshot does not. A router's
// `/etc/config/firewall` really does carry a committed `config defaults`, so
// the fixture was the thing that was wrong, not the reader.
uci.set('firewall', 'fwdefaults', 'defaults');
uci.commit('firewall');

let got = callAgent('tune_get', {});
check('tune_get reads the seeded kernel', got.values.conntrack_max, 65536);

let set = callAgent('tune_set', {
	conntrack_max: 262144, gc_thresh1: 2048, gc_thresh2: 4096, gc_thresh3: 16384,
	flow_offload: true
});
check('tune_set applies an in-bounds request', set.ok, true);

// The other half of the same method, and the only place `reason` comes from:
// apply() opens with refusal(wanted) and answers before it writes a byte
// (tune.uc:449-452). Scaling's error row in LuCI is that sentence, so the key
// it arrives in is part of the surface T04 protects.
let tuneRefused = callAgent('tune_set', {
	conntrack_max: 1024, gc_thresh1: 2048, gc_thresh2: 4096, gc_thresh3: 16384,
	flow_offload: false
});
check('tune_set refuses a value below the floor', tuneRefused.ok, false);

// -------------------------------------------------------------- config_*
//
// bm.snapshot.take() - the only path that CREATES a snapshot - is the one
// this whole file's header is about: it can never succeed here, so
// config_snapshot never gets past its own ensureDir refusal below. But every
// reader in this family (meta, exported, currentExport) is a plain
// readfile()/popen() - no ensureDir, no stat() - so a snapshot planted by
// seeding the files bm.snapshot itself would have written lets config_show,
// config_diff, config_export, config_restore's dry run and config_delete run
// for real against it. Only the write half of config_restore stays out of
// reach: it needs popen()'s handle to answer `.write()`, which the fake
// shell (fs.uc) does not implement (confirmed by running it - see
// scratch-test evidence in the session this probe was written in - so
// `setPopen(null)` here reaches its safe, real refusal rather than a thrown
// exception).
const SNAP_DIR = '/etc/bm/snapshots';
const SNAP_ID = 'probe-snap';

// A bare entry at the snapshot's own path, purely so stat() - which the fake
// fs answers straight from what was seeded, with no notion of a directory -
// finds something there for config_delete's existence check.
seed(SNAP_DIR + '/' + SNAP_ID, '');
seed(SNAP_DIR + '/' + SNAP_ID + '/meta.json',
	'{"id":"probe-snap","at":1700000000,"reason":"probe","release":"2.5.0","schema":3,"packages":["network"],"baseline":false}');
seed(SNAP_DIR + '/' + SNAP_ID + '/uci/network.uci',
	"package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.1'\n");

// The router's own copy of the same package, deliberately different from the
// snapshot's, so the diff this feeds config_diff and config_restore's dry
// run is a real one and not an empty no-op.
setPopen("package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.0.2.99'\n");

callAgent('config_list', {});
callAgent('config_show', { id: SNAP_ID });
callAgent('config_show', { id: 'nope' });
callAgent('config_diff', { id: SNAP_ID });
callAgent('config_diff', { id: 'nope' });
callAgent('config_export', { id: SNAP_ID });
callAgent('config_export', { id: 'nope' });
callAgent('config_restore', { id: SNAP_ID, dry_run: true });
callAgent('config_restore', { id: 'nope', dry_run: true });

setPopen();

callAgent('config_restore', { id: SNAP_ID, dry_run: false });
callAgent('config_delete', { id: 'nope' });
callAgent('config_delete', { id: SNAP_ID });

callAgent('config_snapshot', { reason: 'probe' });

// ------------------------------------------------------------------ guard_*
//
// arm() dies at the same take() this file's header describes before it ever
// writes /etc/bm/state/guard.json, so guard_status/guard_confirm/guard_cancel
// can never see an armed guard by calling guard_arm first. bm.state's own
// write() has no such problem - its ensureDir is the lenient one that trusts
// a bare mkdir() - so a guard record planted directly the way arm() itself
// would have written it puts every read of it, and confirm()/cancel()'s own
// early exits, within real reach. Only the two branches that need a snapshot
// to actually exist - what confirm() would have kept and what cancel()
// would have restored - stay hand-transcribed.
callAgent('guard_status', {});
callAgent('guard_arm', { timeout: 5, reason: 'probe' });
callAgent('guard_arm', { timeout: 120, reason: 'probe' });
callAgent('guard_confirm', {});
callAgent('guard_cancel', {});

writeAgentState('guard', { snapshot: SNAP_ID, reason: 'probe', armedAt: 1700000000, deadline: 1700000600 });
callAgent('guard_status', {});
callAgent('guard_arm', { timeout: 120, reason: 'probe' });

writeAgentState('guard', { snapshot: SNAP_ID, reason: 'probe', armedAt: 1700000000, deadline: 1700000600 });
callAgent('guard_confirm', {});

writeAgentState('guard', { snapshot: SNAP_ID, reason: 'probe', armedAt: 1700000000, deadline: 1700000600 });
callAgent('guard_cancel', {});

// -------------------------------------------------------------------- update
//
// update_check's deepest safe branch needs a working directory (fs.popen,
// scriptable) and a downloader fs.access() never finds (real, so no bare
// system() call ever runs) - reached below without touching apply()/rollback()
// past their own first refusal, which is as far as either goes without a real
// network fetch and a real usign verify.

callAgent('update_check', {});

uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'update_url', 'https://updates.invalid/bm-packages.json');
setPopen('/tmp/bm-update.abcdef');

callAgent('update_check', {});

setPopen();

callAgent('update_apply', { dry_run: false, guard: 'arm', timeout: 0 });
callAgent('update_rollback', { guard: 'arm', timeout: 0 });
callAgent('update_status', {});

// ------------------------------------------- requirements (retired at 3.0.0)

// Marked reached because they WERE called - see the note at the imports.
// `reached` answers "did this probe exercise the name", not "did it go over
// the bus", and for these two there is no bus road left to take.
reached['bm.agent.requirements'] = true;
reached['bm.agent.install_packages'] = true;

recordReply('bm.agent.requirements', ctlRequirements());

setPopen('plugin
kmod
macvlan
pppd
iprule
dnsmasq
pidof
dnsmasqrun
fw4
usign
key
cabundle
');
recordReply('bm.agent.requirements', ctlRequirements());
setPopen();

// -------------------------------------- install_packages (retired at 3.0.0)

recordReply('bm.agent.install_packages', ctlInstallGroup({ group: 'curl' }, {}));
recordReply('bm.agent.install_packages', ctlInstallGroup({ group: '../etc' }, {}));
recordReply('bm.agent.install_packages', ctlInstallGroup({ group: 'pppoe', dry_run: true }, {}));
recordReply('bm.agent.install_packages', ctlInstallGroup({ group: 'dnsmasq' }, {}));

// THE SUCCESSFUL apk ADD, ARMED AT THE DOOR IT NOW GOES THROUGH. Until T40
// this was `seed('/usr/bin/apk')` plus a `popen` body: `bm/requirements.uc`
// found the binary itself and read the exit status back out of the text it
// had just printed. `bm/agent/ctl/install.uc` runs an argv through
// `api/apk`, which captures through `api/shell` - so the arming is a
// capture recorder, and `detail`/`updateOk` are recorded off a real run of
// the new road rather than off a shape nothing produces any more.
check('the shell recorder attaches for the install', apiShell.attach(fakeShell), true);
fakeShell.setCapture(0, 'Installing dnsmasq (2.90-r1)
OK: 12 MiB in 34 packages
');
recordReply('bm.agent.install_packages', ctlInstallGroup({ group: 'dnsmasq' }, {}));
fakeShell.setCapture(null);

// --------------------------------------------------------------------- capacity

callAgent('capacity', { refresh: false });

// =========================================================================
// bm.wanbind - 28 methods
// =========================================================================
//
// The router below is the same shape wanbind-service.uc's probe already
// drives, kept only as large as this file's 28 calls need: two LANs, four
// WANs, one hand-placed binding's worth of a direct instance ('home') and
// one pooled instance over a PPPoE-style pool ('pooled', over 'f0') so that
// pin/reassign/unassign/release/waiting/assignments - the seat-picking half
// nothing but wanbind-service.uc had ever driven before - have somewhere
// real to seat a client.

let wbUci = cursor();

function lanEntry(name, device, addr, table) {
	let entry = {
		interface: name, proto: 'static', device: device, l3_device: device,
		up: true, uptime: 4000, 'ipv4-address': [ { address: addr, mask: 24 } ]
	};
	if (table)
		entry.ip4table = sprintf('%d', table);
	return entry;
};

function wanEntry(name, device, addr, table) {
	let entry = {
		interface: name, proto: 'dhcp', device: device, l3_device: device,
		up: true, uptime: 900, 'ipv4-address': [ { address: addr, mask: 24 } ]
	};
	if (table)
		entry.ip4table = sprintf('%d', table);
	return entry;
};

let router = [
	lanEntry('lan', 'eth1', '192.0.2.1', 10004),
	lanEntry('LAN_WIRED', 'eth0', '198.51.100.1', 0),
	wanEntry('WAN0', 'eth2', '203.0.113.10', 10000),
	wanEntry('WAN1', 'eth3', '203.0.113.20', 10001),
	wanEntry('WAN2', 'eth4', '203.0.113.30', 10002),
	wanEntry('WAN3', 'eth5', '203.0.113.40', 0),
	wanEntry('f0101', 'eth4m1', '100.64.1.3', 10101),
	wanEntry('f0102', 'eth4m2', '100.64.1.4', 10102)
];

let wbBus = {
	call: function(object, method, args) {
		if (object == 'network' && method == 'reload')
			return {};
		if (object != 'network.interface' || method != 'dump')
			return null;
		return { interface: router };
	}
};

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

wbUci.set('network', 'lan', 'interface');
wbUci.set('network', 'lan', 'proto', 'static');
wbUci.set('network', 'lan', 'device', 'eth1');
wbUci.set('network', 'lan', 'ipaddr', '192.0.2.1');

wbUci.set('network', 'LAN_WIRED', 'interface');
wbUci.set('network', 'LAN_WIRED', 'proto', 'static');
wbUci.set('network', 'LAN_WIRED', 'device', 'eth0');
wbUci.set('network', 'LAN_WIRED', 'ipaddr', '198.51.100.1');

for (let i = 0; i < 4; i++) {
	let name = sprintf('WAN%d', i);
	wbUci.set('network', name, 'interface');
	wbUci.set('network', name, 'proto', 'dhcp');
	wbUci.set('network', name, 'device', sprintf('eth%d', i + 2));
}
wbUci.set('network', 'WAN0', 'ip4table', '10000');
wbUci.set('network', 'WAN1', 'ip4table', '10001');
wbUci.set('network', 'WAN2', 'ip4table', '10002');

wbUci.set('network', 'f0101', 'interface');
wbUci.set('network', 'f0101', 'proto', 'pppoe');
wbUci.set('network', 'f0101', 'device', 'eth4m1');
wbUci.set('network', 'f0101', 'ip4table', '10101');
wbUci.set('network', 'f0102', 'interface');
wbUci.set('network', 'f0102', 'proto', 'pppoe');
wbUci.set('network', 'f0102', 'device', 'eth4m2');
wbUci.set('network', 'f0102', 'ip4table', '10102');

wbUci.set('dhcp', 'lan', 'dhcp');
wbUci.set('dhcp', 'lan', 'interface', 'lan');
wbUci.set('firewall', 'lanzone', 'zone');
wbUci.set('firewall', 'lanzone', 'name', 'lan');
wbUci.set('firewall', 'lanzone', 'network', [ 'lan', 'LAN_WIRED' ]);
wbUci.set('firewall', 'wanzone', 'zone');
wbUci.set('firewall', 'wanzone', 'name', 'wan');
wbUci.set('firewall', 'wanzone', 'network', [ 'WAN0', 'WAN1', 'WAN2', 'WAN3' ]);
wbUci.set('firewall', 'wanzone', 'masq', '1');

wbUci.set('bm_wanbind', 'main', 'wanbind');
wbUci.set('bm_wanbind', 'main', 'interval', '30');
wbUci.set('bm_wanbind', 'main', 'direct_pref_base', '19000');

wbUci.set('bm_wanbind', 'home', 'instance');
wbUci.set('bm_wanbind', 'home', 'lan', 'lan');
wbUci.set('bm_wanbind', 'home', 'carrier', 'eth9');
wbUci.set('bm_wanbind', 'home', 'rule_pref_base', '20000');
wbUci.set('bm_wanbind', 'home', 'catch_all_pref', '30000');
wbUci.set('bm_wanbind', 'home', 'catch_all_table', '253');

wbUci.set('bm_pppoe', 'f0', 'pool');
wbUci.set('bm_pppoe', 'f0', 'mode', 'multi');
wbUci.set('bm_pppoe', 'f0', 'prefix', 'f0');
wbUci.set('bm_pppoe', 'f0', 'carrier', 'eth4');
wbUci.set('bm_pppoe', 'f0', 'table_base', '10000');
wbUci.set('bm_pppoe', 'f0', 'carrier_mode', 'direct');
wbUci.set('bm_pppoe', 'f0', 'zone', 'bmwanpool');

// Two leases per LAN: one on `lan` for the direct instance's own MAC-targeted
// binding, two on LAN_WIRED for the pooled instance to seat and move around.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.41 laptop *\n' +
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 198.51.100.78 second *\n');

wansCtl.attach(wbBus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();

/** Call one published bm.wanbind method exactly the way ubus would. */
function callWanbind(name, args) {
	reached['bm.wanbind.' + name] = true;
	let reply = wanbindMethods[name].call({ args: args });
	recordReply('bm.wanbind.' + name, reply);
	return reply;
};

// -------------------------------------------------------------- read-only

callWanbind('info', {});
callWanbind('stats', {});

let wbLayout = callWanbind('layout', {});
check('layout reads the router', wbLayout.ok, true);

callWanbind('wans', {});
callWanbind('settings_get', {});

// ----------------------------------------------------------- the settings

callWanbind('settings_set', { interval: 45 });
callWanbind('settings_set', { direct_pref_base: 5 });

// --------------------------------------------------------- the hand-placed
// binding, its check, and a MAC-targeted one for `lease` to move.

let wbBind = callWanbind('bind', {
	id: 'desk', name: 'Front desk', ip: '192.0.2.40', wan: 'WAN0',
	lan: 'lan', when_down: 'fallback', pref: 0, table: 0, enabled: true
});
check('the binding is created', wbBind.ok, true);

callWanbind('bind', {
	id: 'nowhere', name: '', ip: '192.0.2.41', mac: '', wan: 'no-such-wan',
	lan: '', when_down: '', pref: 0, table: 0, enabled: true
});

callWanbind('bind_check', {
	id: 'desk2', name: '', ip: '192.0.2.42', mac: '', wan: 'WAN0', lan: '',
	when_down: '', pref: 0, table: 0, enabled: true
});
callWanbind('bind_check', { id: '', name: '', ip: 'not-an-ip', mac: '', wan: '', lan: '', when_down: '', pref: 0, table: 0, enabled: true });

let wbLaptop = callWanbind('bind', {
	id: 'laptop', name: 'Laptop', ip: '', mac: 'aa:bb:cc:dd:ee:01', wan: 'WAN1',
	lan: 'lan', when_down: 'hold', pref: 0, table: 0, enabled: true
});
check('the MAC-targeted binding is created', wbLaptop.ok, true);

let wbTemp = callWanbind('bind', {
	id: 'temp', name: 'Temp', ip: '192.0.2.43', mac: '', wan: 'WAN1', lan: 'lan',
	when_down: 'fallback', pref: 0, table: 0, enabled: true
});
check('a throwaway binding is created for unbind', wbTemp.ok, true);

callWanbind('bindings', { id: '', source: '' });
callWanbind('bindings', { id: 'desk', source: '' });

callWanbind('unbind', { id: 'temp' });
callWanbind('unbind', { id: 'no-such-binding' });

// -------------------------------------------------------------- the lease
// hook, over the MAC-targeted binding above.

callWanbind('lease', { action: 'add', mac: 'zz', ip: '', host: '' });
callWanbind('lease', { action: 'remove', mac: 'aa:bb:cc:dd:ee:01', ip: '', host: '' });
callWanbind('lease', { action: 'update', mac: 'aa:bb:cc:dd:ee:99', ip: '192.0.2.55', host: 'ghost' });

// --------------------------------------------------------------- the pool
// instance, and everything the seat picker needs.

let wbInstSet = callWanbind('instance_set', {
	id: 'pooled', name: '', enabled: true, lan: 'LAN_WIRED', carrier: 'eth4',
	sticky: true, remap: true, clients_per_wan: 0, range_from: '', range_to: '',
	rule_pref_base: 21000, catch_all_pref: 31000, catch_all_table: 240, wan_warn_uptime: 0,
	wan_error_grace: 0, release_grace: 0, raise_dhcp_limits: false
});
check('the pooled instance is created', wbInstSet.ok, true);

callWanbind('instance_check', {
	id: 'pooled', name: '', enabled: true, lan: 'LAN_WIRED', carrier: 'eth4',
	sticky: true, remap: true, clients_per_wan: 0, range_from: '', range_to: '',
	rule_pref_base: 21000, catch_all_pref: 31000, catch_all_table: 240, wan_warn_uptime: 0,
	wan_error_grace: 0, release_grace: 0, raise_dhcp_limits: false
});
callWanbind('instance_check', { id: 'nope', name: '', enabled: true, lan: '', carrier: '', sticky: true,
	remap: true, clients_per_wan: 0, range_from: '', range_to: '', rule_pref_base: 0, catch_all_pref: 0,
	catch_all_table: 0, wan_warn_uptime: 0, wan_error_grace: 0, release_grace: 0, raise_dhcp_limits: false });
callWanbind('instance_check', { id: '', name: '', enabled: true, lan: '', carrier: '', sticky: true,
	remap: true, clients_per_wan: 0, range_from: '', range_to: '', rule_pref_base: 0, catch_all_pref: 0,
	catch_all_table: 0, wan_warn_uptime: 0, wan_error_grace: 0, release_grace: 0, raise_dhcp_limits: false });

let wbSpare = callWanbind('instance_set', {
	id: 'spare', name: '', enabled: false, lan: 'lan', carrier: 'eth0',
	sticky: true, remap: true, clients_per_wan: 0, range_from: '', range_to: '',
	rule_pref_base: 22000, catch_all_pref: 32000, catch_all_table: 241,
	wan_warn_uptime: 0, wan_error_grace: 0, release_grace: 0, raise_dhcp_limits: false
});
check('a second, throwaway instance is created for instance_delete', wbSpare.ok, true);

callWanbind('instance_delete', { id: 'spare' });
callWanbind('instance_delete', { id: 'no-such-instance' });

let wbPin = callWanbind('pin', { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' });
check('the pin lands', wbPin.ok, true);

callWanbind('pin', { instance: 'pooled', mac: '00:00:00:00:00:00', wan: 'f0101' });

callWanbind('assignments', { instance: 'pooled' });
callWanbind('assignments', { instance: '' });

let wbHolder = callWanbind('pin', { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04', wan: 'f0102' });
check('a second client takes the other line', wbHolder.ok, true);

callWanbind('reassign', { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });
callWanbind('reassign', { instance: 'pooled', mac: '00:00:00:00:00:00' });

callWanbind('unassign', { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });
callWanbind('unassign', { instance: 'pooled', mac: 'zz' });

callWanbind('waiting', { instance: 'pooled', limit: 0, offset: 0, include_reserved: true });

callWanbind('release', { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' });
callWanbind('release', { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:05' });

// ------------------------------------------------------------ bind_many /
// unbind_many, the module's handover path.

let wbMany = callWanbind('bind_many', { bindings: [
	{ id: 'm1', name: 'M1', ip: '192.0.2.90', mac: '', wan: 'WAN2', lan: 'lan',
		when_down: 'fallback', pref: 0, table: 0, enabled: true }
] });
check('bind_many writes its row', wbMany.ok, true);

callWanbind('bind_many', { bindings: [] });

callWanbind('unbind_many', { ids: [ 'm1' ] });
callWanbind('unbind_many', { ids: [] });

// ---------------------------------------------------------- reload, reconcile

callWanbind('reload', {});
callWanbind('reconcile', { instance: '', wait: true });
callWanbind('reconcile', { instance: '', wait: false });
callWanbind('reconcile', { instance: 'no-such-instance', wait: true });

// `bind` answering "the rule is coming with the pass already due" instead of
// running a pass of its own - the pending/due pair, which exists only while
// one is outstanding (service.uc:3958-3971). The reconciles above left one:
// the fake loop holds a timer without ever firing it, so `state.soon` is
// still set here, which is why this call is placed after them and not with
// the other binds.
let wbLater = callWanbind('bind', {
	id: 'later', name: 'Later', ip: '192.0.2.91', mac: '', wan: 'WAN2',
	lan: 'lan', when_down: 'fallback', pref: 0, table: 0, enabled: true
});
check('a bind while a pass is due joins it rather than sweeping again', wbLater.pending, true);

// ------------------------------------------------------- rules and verify

let wbRules = callWanbind('rules', { limit: 0, offset: 0, reasons: true, collapse: true, bands_only: false });
check('rules reads the kernel', wbRules.ok, true);

let wbRulePref = length(wbRules.rules) ? wbRules.rules[0].pref : 0;

callWanbind('rule_explain', { pref: wbRulePref, cidr: '', dst: '', table: 0 });
callWanbind('rule_explain', { pref: 0, cidr: '', dst: '', table: 0 });

callWanbind('verify', { instance: 'pooled' });
callWanbind('verify', { instance: '' });

// ---------------------------------------------------------------- flush,
// last so it does not disturb any of the calls above.

callWanbind('flush', { instance: 'pooled' });
callWanbind('flush', { instance: '' });

// ------------------------------------------------------------ the blind half
//
// What `layout` answers when netifd will not: the refusal carries `reason`
// beside an empty `interfaces` so a reader can draw the table and the sentence
// together (service.uc:4416-4421). Every call above needs the dump, so this is
// the last thing this section does and the real bus goes straight back.
wansCtl.attach({ call: function(object, method, args) { return null; } });
let wbBlind = callWanbind('layout', {});
check('layout refuses when netifd will not answer', wbBlind.ok, false);
wansCtl.attach(wbBus);

// =========================================================================
// bm.pppoe - 14 methods since T50
// =========================================================================
//
// Its own router: one carrier (eth1) sysfs answers for directly, since this
// package falls back to /sys/class/net exactly like packages/ci/probes/
// pool-lifecycle.uc already proves, and no bus is attached - a pool's
// carrier and its sessions come off the same fallback, and `carriers` reads
// the ok:true branch off it too.

seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff\n');
seed('/sys/class/net/eth1/operstate', 'up\n');

/** Call one published bm.pppoe method exactly the way ubus would. */
function callPppoe(name, args) {
	reached['bm.pppoe.' + name] = true;
	let reply = pppoeTable()[name].call({ args: args });
	recordReply('bm.pppoe.' + name, reply);
	return reply;
};

let ppAdd = callPppoe('pool_add', {
	id: 'fpt1', mode: 'multi', label: '', prefix: 'fpt', carrier: 'eth1',
	carrier_mode: '', mac_mode: '', username: 'u@isp', password: 'pw1',
	members: [ { vlan: 101 }, { vlan: 102 } ], table_base: 20000,
	service: '', ac: '', ac_mac: '', mtu: 0, keepalive: '5 1', ipv6: '',
	peerdns: false, dns: [], defaultroute: true, host_uniq: '', demand: 0,
	padi_attempts: 0, padi_timeout: 0, pppd_options: '', zone: 'bmwanpool',
	masq: true, mtu_fix: true, lan_forward: true
});
check('pool_add creates the pool', ppAdd.ok, true);

// A shared prefix: the validation-failure shape, {ok:false, reason, findings}.
callPppoe('pool_add', {
	id: 'clash', mode: 'multi', label: '', prefix: 'fpt', carrier: 'eth1',
	carrier_mode: '', mac_mode: '', username: 'a@isp', password: 'a',
	members: [ { vlan: 999 } ], table_base: 20500, service: '', ac: '', ac_mac: '',
	mtu: 0, keepalive: '', ipv6: '', peerdns: false, dns: [], defaultroute: true,
	host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
	zone: '', masq: true, mtu_fix: true, lan_forward: true
});

callPppoe('pool_check', {
	id: 'fpt2', mode: 'multi', label: '', prefix: 'fpt', carrier: 'eth1',
	carrier_mode: '', mac_mode: '', username: 'x@isp', password: 'x',
	members: [ { vlan: 300 } ], table_base: 0, service: '', ac: '', ac_mac: '',
	mtu: 0, keepalive: '', ipv6: '', peerdns: false, dns: [], defaultroute: true,
	host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
	zone: '', masq: true, mtu_fix: true, lan_forward: true
});
// A `source` naming a file nothing wrote: the plain refusal shape, with
// neither `findings` nor `router` - a caller that reads only the validated
// shape would find this one missing keys it always assumed were there.
callPppoe('pool_check', { id: 'fpt2', source: '/tmp/does-not-exist.json', mode: '', label: '', prefix: '',
	carrier: '', carrier_mode: '', mac_mode: '', username: '', password: '', members: [], table_base: 0,
	service: '', ac: '', ac_mac: '', mtu: 0, keepalive: '', ipv6: '', peerdns: false, dns: [],
	defaultroute: true, host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
	zone: '', masq: true, mtu_fix: true, lan_forward: true });

// 0600 since T47: `pool_create`'s payload goes through `api/fs.takePayload`,
// which refuses a file anybody else could already have read.
seed('/tmp/fpt2-spec.json',
	'{"mode":"multi","prefix":"vnp","carrier":"eth1","username":"v@isp","password":"vp",' +
	'"table_base":20200,"members":[{"vlan":201}],"zone":"bmwanpool"}');
chmod('/tmp/fpt2-spec.json', 0o600);
let ppCreate = callPppoe('pool_create', { id: 'fpt2', source: '/tmp/fpt2-spec.json' });
check('pool_create reads its spec off a file', ppCreate.ok, true);
callPppoe('pool_create', { id: 'fpt3', source: '' });

// The same shared-prefix refusal as pool_add above, reached through the
// file half instead: createPool()'s validation-failure shape carries
// `findings`, which the empty-source refusal never does.
seed('/tmp/fpt3-spec.json',
	'{"mode":"multi","prefix":"fpt","carrier":"eth1","username":"b@isp","password":"b",' +
	'"table_base":20600,"members":[{"vlan":998}]}');
chmod('/tmp/fpt3-spec.json', 0o600);
callPppoe('pool_create', { id: 'fpt3', source: '/tmp/fpt3-spec.json' });

let ppSet = callPppoe('pool_set', {
	id: 'fpt1', source: '', force: false, mode: 'multi', label: 'Front desk pool',
	prefix: 'fpt', carrier: 'eth1', carrier_mode: '', mac_mode: '', username: 'u@isp',
	password: '', members: [ { vlan: 101 }, { vlan: 102 } ], table_base: 20000,
	service: '', ac: '', ac_mac: '', mtu: 0, keepalive: '5 1', ipv6: '', peerdns: false,
	dns: [], defaultroute: true, host_uniq: '', demand: 0, padi_attempts: 0,
	padi_timeout: 0, pppd_options: '', zone: 'bmwanpool', masq: true, mtu_fix: true,
	lan_forward: true
});
check('pool_set edits the pool, keeping the stored password', ppSet.ok, true);

callPppoe('pool_set', { id: 'no-such-pool', source: '', force: false, mode: '', label: '', prefix: '',
	carrier: '', carrier_mode: '', mac_mode: '', username: '', password: '', members: [], table_base: 0,
	service: '', ac: '', ac_mac: '', mtu: 0, keepalive: '', ipv6: '', peerdns: false, dns: [],
	defaultroute: true, host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
	zone: '', masq: true, mtu_fix: true, lan_forward: true });

// The edit that gets as far as validation and is refused there: the call above
// returns at "no pool called ..." before checkRecord ever runs, so `findings` -
// the list the pool editor renders its errors from - only appears on a pool
// that exists (service.uc:1052-1053). A carrier no device answers for is the
// smallest way to fail the gate without touching anything else in the fixture.
let ppRefused = callPppoe('pool_set', {
	id: 'fpt1', source: '', force: false, mode: 'multi', label: 'Front desk pool',
	prefix: 'fpt', carrier: 'no-such-dev', carrier_mode: '', mac_mode: '', username: 'u@isp',
	password: '', members: [ { vlan: 101 }, { vlan: 102 } ], table_base: 20000,
	service: '', ac: '', ac_mac: '', mtu: 0, keepalive: '5 1', ipv6: '', peerdns: false,
	dns: [], defaultroute: true, host_uniq: '', demand: 0, padi_attempts: 0,
	padi_timeout: 0, pppd_options: '', zone: 'bmwanpool', masq: true, mtu_fix: true,
	lan_forward: true
});
check('pool_set refuses a carrier no device answers for', ppRefused.ok, false);

callPppoe('info', { members: true });
callPppoe('info', { members: false });
callPppoe('stats', {});
callPppoe('sessions', { id: 'fpt1', scope: '', offset: 0 });
callPppoe('sessions', { id: '', scope: '', offset: 0 });
callPppoe('carriers', {});

callPppoe('action', { action: 'enable', sections: [], id: 'fpt1' });
callPppoe('action', { action: 'redial', sections: [], id: 'fpt1' });
callPppoe('action', { action: 'sideways', sections: [], id: '' });

callPppoe('settings_get', {});
callPppoe('settings_set', { enabled: true, counter_interval: 10, redial_after: 90, redial_batch: 10 });
callPppoe('settings_set', { enabled: true, counter_interval: 0, redial_after: 90, redial_batch: 10 });

callPppoe('reconcile', {});

callPppoe('pool_delete', { id: 'fpt2', force: false });
callPppoe('pool_delete', { id: 'no-such-pool', force: false });

// carriers' failure shape: neither netifd nor /sys/class/net can say what
// devices exist. Last, because everything above still wants eth1 there.
unlink('/sys/class/net/eth1/address');
unlink('/sys/class/net/eth1/operstate');
callPppoe('carriers', {});

// =========================================================================
// every method reached, the keys nothing above could reach for real, and
// the file this whole probe exists to write
// =========================================================================

const ALL_METHODS = [
	'bm.agent.info', 'bm.agent.stats', 'bm.agent.config_list', 'bm.agent.config_show',
	'bm.agent.config_diff', 'bm.agent.config_export', 'bm.agent.config_restore',
	'bm.agent.config_snapshot', 'bm.agent.config_delete', 'bm.agent.guard_status',
	'bm.agent.guard_arm', 'bm.agent.guard_confirm', 'bm.agent.guard_cancel',
	'bm.agent.update_check', 'bm.agent.update_apply', 'bm.agent.update_rollback',
	'bm.agent.update_status', 'bm.agent.requirements', 'bm.agent.install_packages',
	'bm.agent.capacity', 'bm.agent.tune_get', 'bm.agent.tune_set',

	'bm.wanbind.info', 'bm.wanbind.stats', 'bm.wanbind.lease', 'bm.wanbind.assignments',
	'bm.wanbind.waiting', 'bm.wanbind.pin', 'bm.wanbind.reassign', 'bm.wanbind.unassign',
	'bm.wanbind.release', 'bm.wanbind.bindings', 'bm.wanbind.bind', 'bm.wanbind.unbind',
	'bm.wanbind.bind_check', 'bm.wanbind.layout', 'bm.wanbind.wans', 'bm.wanbind.settings_get',
	'bm.wanbind.settings_set', 'bm.wanbind.instance_check', 'bm.wanbind.instance_set',
	'bm.wanbind.instance_delete', 'bm.wanbind.bind_many', 'bm.wanbind.unbind_many',
	'bm.wanbind.reload', 'bm.wanbind.reconcile', 'bm.wanbind.flush', 'bm.wanbind.rules',
	'bm.wanbind.rule_explain', 'bm.wanbind.verify',

	'bm.pppoe.info', 'bm.pppoe.stats', 'bm.pppoe.sessions', 'bm.pppoe.carriers',
	'bm.pppoe.pool_check', 'bm.pppoe.pool_create', 'bm.pppoe.pool_add', 'bm.pppoe.pool_set',
	'bm.pppoe.pool_delete', 'bm.pppoe.action', 'bm.pppoe.settings_get', 'bm.pppoe.settings_set',
	'bm.pppoe.reconcile'
];

// T42 added nine methods to `bm.agent` after this file's 2.5.0 anchor was
// recorded: `contract`, `readiness`, the install job pair (`install_package`,
// `install_status`), `dashboard`, `devices`, `interfaces`, `selftest` and
// `reload`. None of them existed when 2.5.0 shipped, so none of them belongs
// in THIS file's recording - what they answer is `packages/ci/probes/view/
// agent_ubus.uc`'s `replies-agent` fixture to keep, not this file's
// `replies-2.5.0` one, and this file calls none of them (unchanged from
// before T42). They are named here only so `unlisted` below still reds for a
// method NEITHER probe knows about - a tenth addition nobody wrote a probe
// for - instead of it reading every unknown future method as one of these
// nine.
const AGENT_T42_ADDITIONS = [
	'bm.agent.contract', 'bm.agent.dashboard', 'bm.agent.devices',
	'bm.agent.install_package', 'bm.agent.install_status', 'bm.agent.interfaces',
	'bm.agent.readiness', 'bm.agent.reload', 'bm.agent.selftest'
];

// And the one T50 added to `bm.pppoe`, for exactly the same reason: `reload`
// did not exist at 2.5.0, so what it answers belongs to
// `packages/ci/probes/view/pppoe_ubus.uc`'s recording rather than to this
// file's anchor, and this file does not call it. Named here only so `unlisted`
// still reds for a method NEITHER probe knows about.
const PPPOE_T50_ADDITIONS = [ 'bm.pppoe.reload' ];

// And the one T64 added to `bm.wanbind`, for exactly the same reason: `events`
// did not exist at 2.5.0, so what it answers belongs to `packages/ci/probes/
// view/wanbind_ubus.uc`'s recording rather than to this file's anchor, and
// this file does not call it. Named here only so `unlisted` still reds for a
// method NEITHER probe knows about.
const WANBIND_T64_ADDITIONS = [ 'bm.wanbind.events' ];

// The paged choice source is exercised through the bus in view/wanbind_ubus.uc.
// It is not part of the historical 2.5.0 reply recording.
const WANBIND_PAGING_ADDITIONS = [ 'bm.wanbind.options' ];

/**
 * What the three daemons publish, read off the tables themselves.
 *
 * The list above is a literal, and a literal compared against its own length
 * is a check that can only ever red when somebody edits the literal - which
 * is exactly the day it does not matter. So the tables are enumerated here
 * and compared with it both ways: a method added to a daemon and not to this
 * probe reds, a method removed reds, and so does a rename, which is a removal
 * and an addition at once. That property is the one T04 is being handed - a
 * baseline is only a gate over the surface it actually covers.
 */
function published() {
	let out = [];

	for (let name in sort(keys(agent.methods)))
		push(out, 'bm.agent.' + name);
	for (let name in sort(keys(wanbindMethods)))
		push(out, 'bm.wanbind.' + name);
	for (let name in sort(keys(pppoeTable())))
		push(out, 'bm.pppoe.' + name);

	return out;
};

let live = published();
let listed = {};
let publishes = {};

for (let name in ALL_METHODS)
	listed[name] = true;
for (let name in AGENT_T42_ADDITIONS)
	listed[name] = true;
for (let name in PPPOE_T50_ADDITIONS)
	listed[name] = true;
for (let name in WANBIND_T64_ADDITIONS)
	listed[name] = true;
for (let name in WANBIND_PAGING_ADDITIONS)
	listed[name] = true;
for (let name in live)
	publishes[name] = true;

// The difference by name rather than the two lists: check() prints what it
// compared, and two 3 KB strings side by side say "these differ somewhere"
// to somebody who then has to find where. join(), not the arrays, because
// check() compares with `!=` and that is a reference test on an array.
let unlisted = [];
for (let name in live) {
	if (!exists(listed, name))
		push(unlisted, name);
}

// Retired at the 3.0.0 cut-over (T84, D3): listed above because 2.5.0
// answered them and this file is the record of what 2.5.0 answered, and
// deliberately not published any more. Named here rather than deleted from
// `ALL_METHODS`, so the check below still fails for any OTHER name that
// stops being published.
const RETIRED = { 'bm.agent.requirements': true, 'bm.agent.install_packages': true };

let unpublished = [];
for (let name in ALL_METHODS) {
	if (!exists(publishes, name) && !exists(RETIRED, name))
		push(unpublished, name);
}

check('every published method is one this probe knows about', join(',', unlisted), '');
check('every method this probe lists is still published', join(',', unpublished), '');

check('the tables are 2.5.0\'s 22 bm.agent methods less two retired plus 9 additions, 28 wanbind plus events and options, and 13 pppoe plus reload',
	sprintf('%d/%d/%d', length(keys(agent.methods)), length(keys(wanbindMethods)),
		length(keys(pppoeTable()))),
	'29/30/14');

let missing = [];
for (let name in ALL_METHODS) {
	if (!reached[name])
		push(missing, name);
}
check('every one of them was actually called', join(',', missing), '');

/**
 * What running the handler could never reach on this harness, key by key,
 * with the source line each one was read off. Every entry here is a reply
 * key a real router answers with that no fixture in this file can produce,
 * for one of three reasons that recur through the whole table (see the file
 * header): bm.snapshot.take() can never succeed against the fake fs, arm()
 * dies at that same step before it ever runs a command, and
 * bm.signature.verify()/bm.update.fetch() go through the bare `system()`
 * builtin, which this probe deliberately never seeds a real target for.
 *
 * `install_packages` - one of the three methods the task that asked for
 * this file named as needing this - is NOT here: its apk-add success goes
 * through fs.popen(), which this harness can script, and is recorded for
 * real above instead.
 */
const HAND_TRANSCRIBED = {
	'bm.agent.config_snapshot': {
		keys: [ 'id', 'packages' ],
		why: 'take() success - agent/ctl/snapshot.uc:622 (T43: repointed off the retired flat ' +
			'bm/snapshot.uc, 84 lines today and never 298 of them)'
	},
	'bm.agent.config_restore': {
		keys: [ 'reloaded' ],
		why: 'the real (non-dry-run) restore succeeding all the way through - ' +
			'agent/ctl/restore.uc:793-799 (T43: repointed off the retired flat bm/restore.uc, ' +
			'58 lines today and never 280 of them)'
	},
	'bm.agent.guard_arm': {
		keys: [ 'snapshot', 'deadline', 'timeout' ],
		why: 'arm() success, which needs bm.snapshot.take() to succeed first - ' +
			'agent/ctl/guard.uc:305-311, :371 (T43: the old :243-245 citation was arm()\'s ' +
			'timeout handling, not its success reply)'
	},
	'bm.agent.guard_cancel': {
		keys: [ 'restored', 'why' ],
		why: 'cancel() actually restoring a snapshot that exists - agent/ctl/guard.uc:394-437, ' +
			'the shared finish() cancel() calls (T43: the old :351 citation was arm()\'s own ' +
			'boundary check, not cancel()\'s restore)'
	},
	'bm.agent.update_check': {
		keys: [ 'latest', 'newer', 'comparable', 'minAgentVersion', 'configSchema', 'packages',
			'notes', 'key', 'url', 'caBundle', 'manifestPath' ],
		why: 'check() success, which needs a real fetch through the bare system() builtin and a ' +
			'real signature verify - agent/ctl/update.uc:704-720 (T43: repointed off the ' +
			'retired flat bm/update.uc, 51 lines today and never 261-283 of them)'
	},
	'bm.agent.update_apply': {
		keys: [ 'current', 'latest', 'dryRun', 'packages', 'guard', 'from', 'to', 'verified',
			'running', 'migrated' ],
		why: 'every branch past the first refusal needs check().ok, which needs the same real ' +
			'fetch and signature verify as update_check - agent/ctl/update.uc:1102 (entry), ' +
			':1166 (the dry-run answer), :900-910 (the finished answer, off the continuation ' +
			'apply() and rollback() share)'
	},
	'bm.agent.update_rollback': {
		keys: [ 'guard', 'packages', 'migrated' ],
		why: 'a real `apk add` of a previous package set - agent/ctl/update.uc:1441 (entry), ' +
			':900-910 (the finished answer, off the same shared continuation apply() uses)'
	},
	'bm.wanbind.instance_delete': {
		keys: [ 'instance' ],
		why: 'the one branch that swaps `id`/`forwardings` for the full configured-instance ' +
			'record, fired only when flushScope() itself refuses - service.uc:5936-5937'
	},
	'bm.agent.capacity': {
		keys: [ 'stale', 'reason' ],
		why: 'the re-entrant branch, where a second report arrives while the first is still ' +
			'inside a nested loop waiting on a daemon - reachable only from a synchronous ' +
			'ubus call, never from one thread calling report() in order - ' +
			'agent/ctl/capacity.uc:753-761 (T43: this citation was into the retired flat ' +
			'bm/capacity.uc and had drifted past that file\'s own end even before it moved)'
	},
	'bm.agent.update_status': {
		keys: [ 'migrated' ],
		why: 'the record a finished update writes, which needs the real `apk add` and the real ' +
			'`bmctl migrate` this probe never runs; with no record the method answers its own ' +
			'four-key default - agent/ctl/update.uc:765-773 for the raw status, ' +
			'agent/view/ubus.uc:157-168 for the placeholder the view substitutes over it ' +
			'(T43: repointed off bm/agent.uc, which never carried this logic post-T42)'
	},
	'bm.pppoe.pool_delete': {
		keys: [ 'legacy' ],
		why: 'the v1 sequence-range pool shape this fixture never creates - service.uc:1148-1195'
	}
};

/**
 * The file this probe exists to write, in the shape packages/contract/README.md
 * documents: nested by object, every method an object carrying `keys`.
 *
 * The hand-listed keys are folded INTO `keys` rather than left beside it. That
 * is what keeps the README's invariant - every key in the baseline appears in
 * that method's `reply` map - checkable over one field by one code path, while
 * `handTranscribed` still names which of them are a reading of the source
 * rather than a recording of a call, so T04 can report those separately
 * without having to know that a second field also holds keys.
 */
let flat = recordReply(null);

for (let name in sort(keys(HAND_TRANSCRIBED))) {
	let extra = HAND_TRANSCRIBED[name];
	let union = {};

	for (let key in (exists(flat, name) ? flat[name] : []))
		union[key] = true;
	for (let key in extra.keys)
		union[key] = true;

	flat[name] = {
		keys: sort(keys(union)),
		handTranscribed: sort(extra.keys),
		source: extra.why
	};
}

let table = {};
let unsplittable = [];

// Sorted going in, because a ucode object keeps the order it was written in
// and that order is what `%J` prints. A recording has no natural order of its
// own, and an unsorted one would diff against the next recording line by line.
for (let name in sort(keys(flat))) {
	let part = split(name, '.');

	if (length(part) != 3) {
		push(unsplittable, name);
		continue;
	}

	let object = part[0] + '.' + part[1];
	let entry = flat[name];

	if (!exists(table, object))
		table[object] = {};

	table[object][part[2]] = (type(entry) == 'array') ? { keys: entry } : entry;
}

check('every recorded name is one object and one method', join(',', unsplittable), '');

printf('bm-fixture replies-2.5.0 %J\n', table);

report();
