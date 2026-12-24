// The O06 recording: one violating call per `when` condition against the
// LEGACY bm.wanbind and bm.pppoe daemons, written for check-contract.mjs's
// O06 check (packages/contract/README.md, gate-contract.json) to compare
// every contract `when` entry against - a condition with no call on file
// here is a condition nobody has ever actually seen the daemon refuse.
//
// Every line citation below was read off the CURRENT source, not copied from
// the design doc or a contract note - both drift, and the design doc's own
// row for this file cites bm/wanbind/service.uc:842-849 for the four `instance` rows
// and pppoe/config.uc:1140-1145 for both pppoe rows. Neither is where the
// refusal actually lives any more: `instanceFor` is bm/wanbind/service.uc:870-878, the
// four call sites that read its null are bm/wanbind/service.uc:1495-1496 (pin),
// :1668-1669 (reassign), :1754-1755 (unassign) and :1778-1779 (release), and
// pppoe/config.uc:1140-1145 is `mode single`'s per-member finding, not
// `mode multi`'s pool-level one at config.uc:1111-1112 (username) and
// :1114-1115 (password) - which is the pair `pool_add`'s own fixture below
// actually exercises. `bind`'s ip/mac exclusivity is bm/wanbind/service.uc:3585-3586.
//
// For every row: a call that violates the condition, recorded, and a second
// call - same shape, minus the violation - that is NOT refused for the same
// reason. Recording only the first would not tell a reader that the
// recorded refusal is the one the condition names rather than some other
// early exit the fixture happened to reach first; a baseline probe already
// learned that lesson the hard way (contract/baseline_2_5_0.uc's own header).
//
// The router below is copied, not imported, from contract/baseline_2_5_0.uc's
// own wanbind fixture (see that file's header for the topology: two LANs,
// four direct WANs, a pooled pair over PPPoE-style pool 'f0') - a probe is a
// script with no exports for another probe to import, and the layout is
// proven to work already. Extended by exactly one thing baseline never
// needed: a SECOND instance, `pooled` (set via `instance_set`, `home` from
// UCI is the first), because an empty `instance` argument only reads as
// ambiguous - the refusal every one of the four wanbind rows below is about
// - when the router actually has more than one.

import { seed } from 'fs';
import { cursor } from 'uci';
import * as rtnl from 'rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as ubusView from 'bm.wanbind.view.ubus';
import { table as pppoeTable } from 'bm.pppoe.view.ubus';

import { check, says, report } from 'probe';

// `bm.wanbind`'s published table, built once at import time exactly the way
// `bm/wanbind/service.uc`'s own `export const methods` was.
const wanbindMethods = ubusView.table();

// The one sentence four different call sites answer with (service.uc
// :1495-1496, :1668-1669, :1754-1755, :1778-1779) - held here once so a
// change to any of them is one line to update, not four.
const INSTANCE_REFUSAL = 'name which instance - this router has more than one';

// service.uc:3585-3586.
const BIND_EXCLUSIVE = 'send ip or mac, not both: a binding follows one thing, an address or a device wherever its lease puts it';

// ---------------------------------------------------------------------------
// bm.wanbind's router - copied from contract/baseline_2_5_0.uc.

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

let wbUci = cursor();

// The shipped conffile, as a router that has this package installed holds it.
// `/etc/config/bm_pppoe` carries `config pppoe 'main'` and nothing else until a
// pool is created (`packages/bm-pppoe-pool/files/etc/config/bm_pppoe`), and the
// fixture has to say so since T47: `api/uci`'s writes LOAD the package before
// they touch it (`api/uci_edit.uc:61`), so a store that has never heard of
// `bm_pppoe` is a router with no conffile, which is not a router this package
// is installed on.
wbUci.set('bm_pppoe', 'main', 'pppoe');

// And the two the firewall half needs, for the same reason: a stock
// `/etc/config/firewall` with the `lan` zone every OpenWrt ships, so
// `api/firewall.zones()` has a package to read and `lanZone()` answers from a
// real zone rather than from the controller's fallback; and a `/proc/version`
// at or above 4.10, because `mtu_fix` below that makes fw4 skip the WHOLE zone
// and `api/firewall.ensureZone` refuses to write it (`firewall4-src/root/usr/share/ucode/fw4.uc:2039-2041`). A
// pool asks for `mtu_fix` by default, so a fixture without a kernel version is
// a fixture where no pool zone can be written at all.
wbUci.set('firewall', 'cfglan', 'zone');
wbUci.set('firewall', 'cfglan', 'name', 'lan');
wbUci.set('firewall', 'cfglan', 'network', [ 'lan' ]);
seed('/proc/version', 'Linux version 6.6.73 (buildbot@builder) #0 SMP' + chr(10));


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

// `home`: the first of the two instances an empty `instance` argument below
// needs to be ambiguous. Its own LAN and carrier are never touched by any
// call in this file - it exists only to make `state.order` hold two.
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

// Two leases on LAN_WIRED: the second instance's own two clients, for
// pin/reassign/unassign/release to seat and move.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:02 198.51.100.77 roamer *\n' +
	'0 aa:bb:cc:dd:ee:04 198.51.100.78 second *\n');

wansCtl.attach(wbBus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();

let inst = wanbindMethods['instance_set'].call({ args: {
	id: 'pooled', name: '', enabled: true, lan: 'LAN_WIRED', carrier: 'eth4',
	sticky: true, remap: true, clients_per_wan: 0, range_from: '', range_to: '',
	rule_pref_base: 21000, catch_all_pref: 31000, catch_all_table: 240, wan_warn_uptime: 0,
	wan_error_grace: 0, release_grace: 0, raise_dhcp_limits: false
} });
check('a second instance exists so an empty instance argument is ambiguous', inst.ok, true);

// ---------------------------------------------------------------------------
// The recording this file exists to write: `{ args, reply }` per row, keyed
// "<object> <method> <arg>" exactly as check-contract.mjs's O06 check reads
// packages/ci/fixtures/contract-when.json.

let table = {};

/** File one row. Above its first caller, like every helper in this file. */
function record(key, args, reply) {
	table[key] = { args: args, reply: reply };
};

// ------------------------------------------------------------- bm.wanbind pin

let pinArgs = { mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' };
let pinReply = wanbindMethods['pin'].call({ args: pinArgs });
check('pin with two instances on the router and none named is refused', pinReply.ok, false);
check('pin names which instance is ambiguous, not a downstream refusal', pinReply.reason, INSTANCE_REFUSAL);
record('bm.wanbind pin instance', pinArgs, pinReply);

let pinClean = wanbindMethods['pin'].call({ args: { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:02', wan: 'f0101' } });
check('the same pin naming its instance actually seats the client', pinClean.ok, true);

// --------------------------------------------------------- bm.wanbind reassign

let seat = wanbindMethods['pin'].call({ args: { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04', wan: 'f0102' } });
check('the second client is seated first, so reassign has a WAN to move it off', seat.ok, true);

let reassignArgs = { mac: 'aa:bb:cc:dd:ee:04' };
let reassignReply = wanbindMethods['reassign'].call({ args: reassignArgs });
check('reassign with two instances on the router and none named is refused', reassignReply.ok, false);
check('reassign names which instance is ambiguous, not a downstream refusal', reassignReply.reason, INSTANCE_REFUSAL);
record('bm.wanbind reassign instance', reassignArgs, reassignReply);

let reassignClean = wanbindMethods['reassign'].call({ args: { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' } });
check('the same reassign naming its instance is not refused for the missing name', reassignClean.reason !== INSTANCE_REFUSAL, true);

// --------------------------------------------------------- bm.wanbind unassign

let unassignArgs = { mac: 'aa:bb:cc:dd:ee:04' };
let unassignReply = wanbindMethods['unassign'].call({ args: unassignArgs });
check('unassign with two instances on the router and none named is refused', unassignReply.ok, false);
check('unassign names which instance is ambiguous, not a downstream refusal', unassignReply.reason, INSTANCE_REFUSAL);
record('bm.wanbind unassign instance', unassignArgs, unassignReply);

let unassignClean = wanbindMethods['unassign'].call({ args: { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' } });
check('the same unassign naming its instance actually holds the client', unassignClean.ok, true);

// ---------------------------------------------------------- bm.wanbind release

let releaseArgs = { mac: 'aa:bb:cc:dd:ee:04' };
let releaseReply = wanbindMethods['release'].call({ args: releaseArgs });
check('release with two instances on the router and none named is refused', releaseReply.ok, false);
check('release names which instance is ambiguous, not a downstream refusal', releaseReply.reason, INSTANCE_REFUSAL);
record('bm.wanbind release instance', releaseArgs, releaseReply);

// Held by the clean unassign just above, so this is the one call in the
// whole file where naming the instance reaches release's OWN success path
// rather than merely clearing the instance refusal.
let releaseClean = wanbindMethods['release'].call({ args: { instance: 'pooled', mac: 'aa:bb:cc:dd:ee:04' } });
check('the same release naming its instance actually lets the client back in', releaseClean.ok, true);

// ------------------------------------------------------------- bm.wanbind bind

let bindArgs = { id: 'ipmac', wan: 'WAN0', ip: '192.0.2.50', mac: 'aa:bb:cc:dd:ee:10' };
let bindReply = wanbindMethods['bind'].call({ args: bindArgs });
check('bind with both an ip and a mac is refused', bindReply.ok, false);
check('bind names the exclusivity between ip and mac, not a downstream refusal', bindReply.reason, BIND_EXCLUSIVE);
record('bm.wanbind bind ip', bindArgs, bindReply);

let bindClean = wanbindMethods['bind'].call({ args: { id: 'ipmac', wan: 'WAN0', ip: '192.0.2.50' } });
check('the same bind with only an ip succeeds', bindClean.ok, true);

// ---------------------------------------------------------------------------
// bm.pppoe pool_add - one carrier, sysfs-only, exactly as
// contract/baseline_2_5_0.uc's own pppoe section falls back to it.

seed('/sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff\n');
seed('/sys/class/net/eth1/operstate', 'up\n');

/** A mode-multi pool_add call with every required field but the two
 * credentials, which the caller supplies (possibly empty). One vlan, one
 * table_base and one prefix per caller, so the username and password rows
 * below never collide with each other's pool. */
function poolAddArgs(id, prefix, tableBase, vlan, username, password) {
	return {
		id: id, mode: 'multi', label: '', prefix: prefix, carrier: 'eth1',
		carrier_mode: '', mac_mode: '', username: username, password: password,
		members: [ { vlan: vlan } ], table_base: tableBase, service: '', ac: '', ac_mac: '',
		mtu: 0, keepalive: '5 1', ipv6: '', peerdns: false, dns: [], defaultroute: true,
		host_uniq: '', demand: 0, padi_attempts: 0, padi_timeout: 0, pppd_options: '',
		zone: 'bmwanpool', masq: true, mtu_fix: true, lan_forward: true
	};
};

/** The gate's findings, joined into one string a regex can search - `says()`
 * wants text, and a findings array is not text. */
function findingText(findings) {
	let out = [];
	for (let one in findings)
		push(out, one.label);
	return join('; ', out);
};

// ------------------------------------------------------ bm.pppoe pool_add username
//
// The `ok:false` check just below is necessary but not sufficient proof of
// THIS rule: bm/pppoe/sections.uc:245-254 holds its own, independent pre-write gate
// - `safeValue('')` is false (safeValue refuses anything under 1 byte,
// control characters or not), so a mode-multi record with no username is
// refused there too, as "<section> has a username or password with a
// control character in it", once config.uc's own credential finding is
// disabled. Only the finding-text assertion below is specific to config.uc
// :1111-1112's rule; contract-when.json's teeth case for this row targets
// that one for exactly this reason.

let userArgs = poolAddArgs('probeuser', 'pru', 21000, 111, '', 'pw1');
let userReply = pppoeTable()['pool_add'].call({ args: userArgs });
check('pool_add with no username is refused', userReply.ok, false);
says('pool_add with no username names the credentials gate, not something else',
	findingText(userReply.findings), /needs the shared account username/);
record('bm.pppoe pool_add username', userArgs, userReply);

let userClean = pppoeTable()['pool_add'].call({ args: poolAddArgs('probeuser', 'pru', 21000, 111, 'u@isp', 'pw1') });
check('the same pool_add with a username supplied succeeds', userClean.ok, true);

// ------------------------------------------------------ bm.pppoe pool_add password
//
// Same shape as the username row above: bm/pppoe/sections.uc:245-254's safeValue('')
// gate refuses the record too once config.uc:1114-1115's own finding is
// disabled, so the finding-text assertion below is what the teeth case for
// this row targets, not the `ok:false` one.

let passArgs = poolAddArgs('probepass', 'prp', 22000, 112, 'u2@isp', '');
let passReply = pppoeTable()['pool_add'].call({ args: passArgs });
check('pool_add with no password is refused', passReply.ok, false);
says('pool_add with no password names the credentials gate, not something else',
	findingText(passReply.findings), /needs the shared account password/);
record('bm.pppoe pool_add password', passArgs, passReply);

let passClean = pppoeTable()['pool_add'].call({ args: poolAddArgs('probepass', 'prp', 22000, 112, 'u2@isp', 'pw2') });
check('the same pool_add with a password supplied succeeds', passClean.ok, true);

// ---------------------------------------------------------------------------

check('the recording holds exactly the seven O06 rows this file exists to write',
	join(',', sort(keys(table))),
	join(',', sort([
		'bm.wanbind pin instance', 'bm.wanbind reassign instance', 'bm.wanbind unassign instance',
		'bm.wanbind release instance', 'bm.pppoe pool_add username', 'bm.pppoe pool_add password',
		'bm.wanbind bind ip'
	])));

printf('bm-fixture contract-when %J\n', table);

report();
