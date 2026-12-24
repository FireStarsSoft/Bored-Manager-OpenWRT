import * as support from 'bm.model.support';
import { check, report } from 'probe';
import { intToIp } from 'bm.lib.ipv4';

function section(name, kind, opts) { return { name: name, type: kind, options: opts }; }
function snap(rows) { return { read: true, sections: rows }; }
function router(wans, ips) {
	let net = [ section('lan', 'interface', { proto: 'static', ipaddr: '10.0.0.1', netmask: '255.255.248.0' }),
		section('carrier', 'interface', { proto: 'none', device: 'eth2' }) ];
	let live = [], leases = [];
	for (let i = 0; i < wans; i++) {
		push(net, section('wan' + i, 'interface', { proto: 'pppoe', bm_pool: i % 2 ? 'a' : 'b' }));
		push(live, { name: 'wan' + i, up: true, ipv4: { addr: '172.16.0.2', mask: 32 } });
	}
	for (let i = 0; i < ips; i++) push(leases, { ip: intToIp(167772162 + i), mac: sprintf('00:00:00:%02x:%02x:01', i / 256, i % 256), expires: 500 });
	return { configs: {
		network: snap(net), firewall: snap([section('wan', 'zone', { masq: '1', network: [ 'carrier' ] })]),
		dhcp: snap([]), bm_wanbind: snap([section('a', 'instance', { lan: 'lan' }), section('b', 'instance', { lan: 'lan' })])
	}, ifaces: live, read: true, leases: leases, bindingsRead: true, boundIps: [], now: 100 };
}

let base = router(500, 1000), got = support.report(base);
check('500 WAN and 1000 actual clients are within the target', got.state, 'within');
check('duplicate use by pools/instances does not multiply logical WANs', got.wan.configured, 500);
check('the /21 and two scopes do not inflate client counts', got.lan.configured, 1000);
check('all unexpired clients are counted without a 500-row cap', got.lan.active, 1000);
check('active counts use complete interface facts', got.wan.active, 500);

check('501 WAN alone crosses the support target', support.report(router(501, 1000)).state, 'exceeded');
check('1001 IP alone crosses the support target', support.report(router(500, 1001)).state, 'exceeded');
let over = router(501, 1001);
got = support.report(over);
check('501 across pools and 1001 clients warn', got.state, 'exceeded');
check('over-target WANs are not truncated', got.wan.configured, 501);
check('over-target clients remain readable', got.lan.active, 1001);
check('exceeding the support target is never an error', support.findings(over, {})[0].level, 'warning');

let duplicate = router(1, 1);
push(duplicate.configs.bm_wanbind.sections, section('fixed', 'direct', { ip: '10.0.0.2', wan: 'wan0' }));
push(duplicate.configs.dhcp.sections, section('fixed', 'host', { ip: '10.0.0.2' }));
duplicate.boundIps = ['10.0.0.2', '10.0.0.2'];
check('lease/reservation/direct/assignment for one IP count once', support.report(duplicate).lan.configured, 1);
push(duplicate.configs.bm_wanbind.sections, section('static', 'direct', { ip: '192.0.2.7', wan: 'wan0' }));
check('static direct IP outside a DHCP scope is included', support.report(duplicate).lan.configured, 2);
check('a configured static IP is not automatically active', support.report(duplicate).lan.active, 1);
duplicate.leases[0].expires = 99;
duplicate.boundIps = [];
check('expired leases and inactive statics do not become active', support.report(duplicate).lan.active, 0);

let blind = router(500, 1000);
blind.read = false; blind.auditing = { done: 50, total: 502 };
got = support.report(blind);
check('incomplete audit never claims within support', got.state, 'unknown');
check('unread active counters are null, never zero', got.wan.active === null && got.lan.active === null, true);
check('audit progress is preserved', got.auditing.done, 50);
blind.leases = null;
check('missing leases are not an empty client population', support.report(blind).lan.configured === null, true);
blind.configs.network.read = false;
check('unread configuration is not zero WANs', support.report(blind).wan.configured === null, true);
over.read = false;
check('known excess still warns while other facts are incomplete', support.report(over).state, 'exceeded');

let before = sprintf('%J', base);
let add = { network: { extra: section('extra', 'interface', { proto: 'dhcp' }) } };
check('forecast adds an ordinary WAN to the total', support.report(support.project(base, add)).wan.configured, 501);
check('forecast uses the same warning policy', support.findings(base, add)[0].level, 'warning');
check('forecast cannot mutate the cached source snapshots', sprintf('%J', base) == before, true);
check('forecast removal replaces rather than increments totals', support.report(support.project(base, { network: { wan0: null } })).wan.configured, 499);
let ranged = router(1, 3);
ranged.configs.bm_wanbind.sections = [section('one', 'instance', { lan: 'lan', range_from: '10.0.0.3', range_to: '10.0.0.3' })];
check('scope filtering counts actual clients in the range', support.report(ranged).lan.configured, 1);
ranged.configs.network.sections[0].options.ipaddr = '10.0.0.1/21';
delete ranged.configs.network.sections[0].options.netmask;
check('CIDR and dotted-netmask configuration agree', support.report(ranged).lan.configured, 1);

let mixed = router(1, 1);
push(mixed.configs.network.sections, section('fixedwan', 'interface', { proto: 'static', device: 'uplink.20' }));
push(mixed.configs.network.sections, section('routedwan', 'interface', { proto: 'static', device: 'eth9' }));
push(mixed.configs.network.sections, section('defaultroute', 'route', { interface: 'routedwan', target: '0.0.0.0/0', gateway: '192.0.2.1' }));
mixed.wanDevices = [{kind:'prefix', value:'uplink.'}];
check('static WANs named by a device pattern or a configured default route count', support.report(mixed).wan.configured, 3);
push(mixed.ifaces, {name:'dynamic',proto:'pppoe',up:true,ipv4:{addr:'192.0.2.2',mask:32}});
push(mixed.ifaces, {name:'carrier',proto:'none',device:'uplink.1',up:true,ipv4:{addr:'192.0.2.3',mask:24}});
check('runtime logical WANs count while a matching underlay does not', support.report(mixed).wan.active, 2);
report();
