import * as support from 'bm.ctl.support';
import * as fast from 'bm.api.fast';
import { seed } from 'fs';
import { check, report } from 'probe';

// Pure input snapshots plus the shared fake filesystem exercise the collector;
// no fake capacity result substitutes for the controller/model being tested.
fast.attach({ bmfast: null });
function snap(rows) { return { read: true, sections: rows }; }
function sec(name, type, options) { return { name: name, type: type, options: options }; }
let live = { configs: {
	network: snap([sec('lan', 'interface', { proto: 'static', ipaddr: '10.0.0.1/24' })]),
	bm_wanbind: snap([sec('home', 'instance', { lan: 'lan' })]),
	firewall: snap([]),
	dhcp: snap([sec('first', 'dnsmasq', { leasefile: '/tmp/one.leases' }),
		sec('second', 'dnsmasq', { leasefile: '/tmp/two.leases' }),
		sec('same', 'dnsmasq', { leasefile: '/tmp/one.leases' })])
}, ifaces: [], read: true, bindingsRead: true, boundIps: [] };
seed('/tmp/one.leases', '0 aa:bb:cc:dd:ee:01 10.0.0.2 first *\n');
seed('/tmp/two.leases', '0 aa:bb:cc:dd:ee:01 10.0.0.2 same *\n0 aa:bb:cc:dd:ee:02 10.0.0.3 second *\n');
check('collector reads each distinct lease file once', length(support.collect(live).leases), 3);
check('router-wide clients include the second dnsmasq', support.report(live).lan.configured, 2);
check('same IP in two files is one active client', support.report(live).lan.active, 2);
push(live.configs.dhcp.sections, sec('missing', 'dnsmasq', { leasefile: '/tmp/missing.leases' }));
let partial = support.report(live);
check('one unread lease file makes the whole count unknown', partial.lan.configured, null);
check('readable files remain a reported lower bound', partial.lan.knownConfigured, 2);
check('a partial collector cannot report within target', partial.state, 'unknown');
live.configs.dhcp.sections = [sec('disabled', 'dnsmasq', {disabled:'1',leasefile:'/missing'})];
check('explicitly disabled DHCP needs no missing default lease file', support.report(live).lan.configured, 0);
push(live.configs.network.sections, sec('fixed', 'interface', {proto:'static',device:'uplink.20'}));
live.configs.firewall.sections = [sec('wan', 'zone', {name:'wan',masq:'1',device:['uplink.+','!lan+']})];
check('collector parses positive device patterns for static WAN accounting', support.report(live).wan.configured, 1);
live.configs.firewall.sections[0].options.disabled = '1';
live.configs.firewall.sections[0].options.enabled = '0';
check('a disabled zone makes no configured WAN claim', support.report(live).wan.configured, 0);
report();
