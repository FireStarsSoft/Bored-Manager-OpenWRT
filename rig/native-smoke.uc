// Only run under an isolated Linux network namespace. This changes rules/routes.
import * as native from 'bmfast';
import { writefile, readfile, glob } from 'fs';
function check(label, actual, expected) {
	if (sprintf('%J', actual) != sprintf('%J', expected)) die(sprintf('%s: got %J expected %J\n', label, actual, expected));
	printf('ok %s\n', label);
}
check('ABI', native.version().abi, 1);
check('all advertised features exist', length(filter(native.features(), (key) => type(native[key]) == 'function')), 10);
check('kernel is readable', native.usable(), true);
let start = native.rules4();
check('initial rules retained', start.count() >= 3, true);
check('bad operation has one errno per item', native.apply([ [], ['bogus', 'src', 1, '1.1.1.1', 2] ]), [-1, -1]);
let wanted = [{pref:60000,cidr:'192.0.2.9/32',dst:'',table:10000}, {pref:60001,cidr:'',dst:'192.0.2.0/24',table:10000}];
check('source and destination writes', native.apply([['add','src',60000,'192.0.2.9/32',10000],['add','dst',60001,'192.0.2.0/24',10000]]), [0,0]);
let rules = native.rules4();
check('old snapshot is unchanged', start.find(60000), []);
check('source rule is read from kernel', rules.bySrc('192.0.2.9/32')[0].table, 10000);
check('band includes both endpoints', length(rules.band(60000,60001)), 2);
check('filtered page retains total beyond offset', rules.page(1,1,'192.0.2').total, 2);
check('filtered page is sorted', rules.page(1,1,'192.0.2').rows[0].pref, 60001);
check('verify the kernel, not a cached write', native.verifyPresent(wanted).present, wanted);
check('missing key and scoped extras', rules.diff(['60000|192.0.2.9/32||10000','99999|||1'],60000,60001),
	{missing:['99999|||1'],extra:['60001||192.0.2.0/24|10000']});
check('blackhole route install', native.routeReplace({table:10000,dst:'198.51.100.0/24',kind:6}), true);
let routes = native.routes4();
check('route read with its kernel type', routes.table(10000)[0].kind, 6);
check('route paging total survives empty page', routes.page(10000,5,1).total, 1);
check('real kernel rejects invalid gateway', native.routeReplace({table:10000,dst:'203.0.113.0/24',gateway:'192.0.2.123'}), false);
check('route delete', native.routeRemove({table:10000,dst:'198.51.100.0/24'}), true);
check('route delete missing', native.routeRemove({table:10000,dst:'198.51.100.0/24'}), false);
check('delete each rule', native.apply([['del','src',60000,'192.0.2.9/32',10000],['del','dst',60001,'192.0.2.0/24',10000]]), [0,0]);
check('kernel errno on missing rule', native.apply([['del','src',60000,'192.0.2.9/32',10000]]), [2]);
check('no deleted rule remains', native.verifyPresent(wanted).missing, wanted);
let addr = native.addrs4();
check('loopback addresses', length(addr.byDev('lo')) > 0, true);
check('numeric ifindex remains an explicit ABI refusal', addr.byIfindex(1).reason, 'no-ifindex');
check('byIp ignores the mask', addr.byIp('127.0.0.1/8')[0].dev, 'lo');
let links = native.links();
check('link names are bounded', length(links.names(0,1)), 1);
check('missing link remains null', links.get('absent'), null);
check('overlapping prefixes do not double count', links.sumByPrefix(['l','lo']).count, 1);
check('empty prefixes are refused', links.sumByPrefix([]).reason, 'bad-argument');
let file = getenv('BM_NATIVE_LEASES');
if (!file) die('BM_NATIVE_LEASES must name the runner temporary file');
check('lease fixture written', writefile(file, '100 AA-BB-CC-DD-EE-01 192.0.2.1 old *\n0 aa:bb:cc:dd:ee:01 192.0.2.2 new *\n200 aa:bb:cc:dd:ee:01 192.0.2.3 ignored *\n50 aa:bb:cc:dd:ee:02 192.0.2.4 * *\n30 invalid 192.0.2.5 bad *\n') > 0, true);
let leases = native.leases(file);
check('leases deduplicate by normalized MAC', leases.count(), 2);
check('infinite lease outranks earlier expiry', leases.get(' AA-BB-CC-DD-EE-01 ').ip, '192.0.2.2');
check('lease lookup trims IP', leases.byIp(' 192.0.2.4 ').host, '');
check('lease paging converts numeric strings', leases.page('1','1')[0].mac, 'aa:bb:cc:dd:ee:02');
check('missing file is unread, not empty', native.leases('/nonexistent-bm-native'), null);
let fdBefore = length(glob('/proc/self/fd/*'));
for (let n = 0; n < 300; n++) {
	native.rules4(); native.routes4(); native.addrs4(); native.links(); native.leases(file);
}
check('snapshots leave no open descriptor', length(glob('/proc/self/fd/*')), fdBefore);
