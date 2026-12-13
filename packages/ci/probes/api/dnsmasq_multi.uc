// Multiple DHCP instances must remain visible during daemon reconciliation.
// The real parser/controller run over shared UCI/fs doubles; fake bmfast only
// exercises the backend seam. Installed C and actual DHCP remain VM obligations.
import * as dnsmasq from 'bm.api.dnsmasq';
import { fromFiles } from 'bm.api.dnsmasq_leases';
import * as lan from 'bm.wanbind.ctl.lan';
import * as uci from 'bm.api.uci';
import * as fsApi from 'bm.api.fs';
import * as fast from 'bm.api.fast';
import * as bus from 'bm.api.ubus';
import * as fakeUci from 'uci';
import * as fakeFs from 'fs';
import * as fakeFast from 'bmfast';
import * as fakeBus from 'ubus';
import { check, report } from 'probe';

function countLeases() {
	let set = dnsmasq.leases();
	return set === null ? null : set.count();
}

uci.attach({uci:fakeUci});
fsApi.attach({fs:fakeFs});
let store = fakeUci.cursor();
for (let name in ['first', 'second']) {
	store.set('dhcp', name, 'dnsmasq');
	store.set('dhcp', name, 'leasefile', '/tmp/' + name + '.leases');
}
fakeFs.seed('/tmp/first.leases', '0 02:42:00:00:00:01 10.10.0.2 first *\n');
fakeFs.seed('/tmp/second.leases', '0 02:42:00:00:00:02 10.11.0.2 second *\n');
for (let native in [false, true]) {
	fast.attach({bmfast:native ? fakeFast : null});
	let tag = native ? 'native seam: ' : 'ucode: ';
	check(tag + 'runtime reads both configured files', countLeases(), 2);
	check(tag + 'binding map includes both LAN clients', length(keys(lan.leaseMap())), 2);
	check(tag + 'second file remains queryable by IP', dnsmasq.leases().byIp('10.11.0.2').mac, '02:42:00:00:00:02');
	fakeFs.unlink('/tmp/second.leases');
	check(tag + 'one missing source keeps the whole runtime unread', dnsmasq.leases(), null);
	check(tag + 'binding map does not turn partial data into empty data', lan.leaseMap(), null);
	fakeFs.seed('/tmp/second.leases', '0 02:42:00:00:00:02 10.11.0.2 second *\n');
}
fast.attach({bmfast:null});
store.set('dhcp', 'duplicate', 'dnsmasq');
store.set('dhcp', 'duplicate', 'leasefile', '/tmp/first.leases');
check('a repeated path is not a repeated client', countLeases(), 2);
fast.attach({bmfast:fakeFast});
fakeFast.reset();
dnsmasq.leases();
check('each distinct lease file is read only once', fakeFast.readCounts().lease, 2);
fast.attach({bmfast:null});
store.set('dhcp', 'second', 'disabled', '1');
fakeFs.unlink('/tmp/second.leases');
check('a disabled instance needs no lease file', countLeases(), 1);
store.set('dhcp', 'first', 'disabled', '1');
store.set('dhcp', 'duplicate', 'disabled', '1');
check('all instances explicitly disabled means a known empty inventory', countLeases(), 0);
fakeUci.fault('cursor', true);
check('unread UCI cannot claim a complete default-file inventory', dnsmasq.leases(), null);
fakeUci.fault('cursor', false);
check('a transient UCI failure is retried', countLeases(), 0);
store.set('dhcp', 'first', 'disabled', '0');

bus.attach({ubus:fakeBus});
bus.connect(2);
uci.attach({bus:bus});
let service = fakeBus.connect().publish('service', {});
check('cache starts from the enabled configured source', countLeases(), 1);
store.set('dhcp', 'first', 'leasefile', '/tmp/moved.leases');
fakeFs.seed('/tmp/moved.leases', '0 02:42:00:00:00:03 10.12.0.2 moved *\n');
service.notify('config.change', {config:'firewall'});
check('another package does not invalidate lease sources', dnsmasq.leases().get('02:42:00:00:00:01').ip, '10.10.0.2');
service.notify('config.change', {config:'dhcp'});
let moved = dnsmasq.leases().get('02:42:00:00:00:03');
check('DHCP change replaces cached source paths', moved === null ? null : moved.ip, '10.12.0.2');
check('the retired path is no longer included', dnsmasq.leases().get('02:42:00:00:00:01'), null);

fakeFs.seed('/tmp/a.leases', '100 02:42:00:00:00:02 10.10.0.2 old *\n0 02:42:00:00:00:01 10.10.0.1 fixed *\n');
fakeFs.seed('/tmp/b.leases', '200 02:42:00:00:00:02 10.11.0.2 new *\n500 02:42:00:00:00:01 10.11.0.1 timed *\n');
let merged = fromFiles(['/tmp/a.leases', '/tmp/b.leases', '/tmp/a.leases']);
check('distinct paths keep two unique MACs', merged.count(), 2);
check('newest expiry wins across files', merged.get('02:42:00:00:00:02').ip, '10.11.0.2');
check('never-expiring lease keeps its precedence', merged.get('02:42:00:00:00:01').ip, '10.10.0.1');
check('merged pagination remains in MAC order', merged.page(0, 1)[0].mac, '02:42:00:00:00:01');
check('merged second page has the remaining client', merged.page(1, 1)[0].mac, '02:42:00:00:00:02');
check('discarded old IP does not survive in byIp', merged.byIp('10.10.0.2'), null);
fakeFs.seed('/tmp/b.leases', '100 02:42:00:00:00:02 10.11.0.2 tied *\n');
check('equal expiry follows configured file order', fromFiles(['/tmp/a.leases', '/tmp/b.leases']).get('02:42:00:00:00:02').ip, '10.11.0.2');
check('reversing the file order reverses an equal-expiry tie', fromFiles(['/tmp/b.leases', '/tmp/a.leases']).get('02:42:00:00:00:02').ip, '10.10.0.2');
check('unknown source list is unread', fromFiles(null), null);
check('invalid source path is unread', fromFiles(['']), null);
check('no enabled source is a readable empty set', fromFiles([]).count(), 0);
for (let name in ['first','second','duplicate']) store.delete('dhcp', name);
service.notify('config.change', {config:'dhcp'});
fakeFs.seed('/tmp/dhcp.leases', '0 02:42:00:00:00:04 10.10.0.4 fallback *\n');
check('no dnsmasq section retains the default-file behavior', dnsmasq.leases().get('02:42:00:00:00:04').ip, '10.10.0.4');
report();
