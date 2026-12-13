// Real OpenWrt/musl and kernel data. The native module is loaded from a private
// /tmp search path; no package, UCI option or daemon is changed by this probe.
import * as native from 'bmfast';
import * as rules from 'bm.api.rtnl_rules';
import * as routes from 'bm.api.rtnl_routes';
import * as addresses from 'bm.api.rtnl_links';
import * as proc from 'bm.api.proc';
import * as leases from 'bm.api.dnsmasq_leases';
import * as fast from 'bm.api.fast';
import { writefile } from 'fs';

let checks = [], failures = [], stages = [];
function now() { let t = clock(true); return t[0] * 1000.0 + t[1] / 1000000.0; }
let started = now();
function stage(name) {
	let row = { name:name, elapsedMs:now() - started, checks:length(checks) };
	push(stages, row);
	warn(sprintf('%J\n', row));
}
function canonical(value) {
	if (type(value) == 'array') return map(value, canonical);
	if (type(value) != 'object') return value;
	let out = {};
	for (let key in sort(keys(value))) out[key] = canonical(value[key]);
	return out;
}
function difference(actual, expected, path) {
	if (sprintf('%J', canonical(actual)) == sprintf('%J', canonical(expected))) return null;
	if (type(actual) != type(expected) || (type(actual) != 'array' && type(actual) != 'object'))
		return { path:path, actual:actual, expected:expected };
	if (type(actual) == 'array' && length(actual) != length(expected))
		return { path:path + '.length', actual:length(actual), expected:length(expected) };
	for (let key in type(actual) == 'array' ? map(actual, (v,k) => k) : sort(keys(actual))) {
		let found = difference(actual[key], expected[key], path + '.' + key);
		if (found !== null) return found;
	}
	return { path:path, actualKeys:keys(actual), expectedKeys:keys(expected) };
}
function check(name, actual, expected) {
	let okay = sprintf('%J', canonical(actual)) == sprintf('%J', canonical(expected));
	push(checks, { name: name, ok: okay });
	if (!okay) push(failures, { name: name, difference: difference(actual, expected, '') });
}
stage('begin');
let r = rules.rules4(), n = native.rules4();
stage('rule snapshots read');
check('rules full snapshot', n?.all(), r?.all());
for (let args in [ [0,2], [1,1], [-1,0], [100000,5], ['1','2'] ])
	check('rules page ' + sprintf('%J', args), n?.page(...args), r?.page(...args));
stage('rule snapshots compared');
let prefs = {}, selectors = {}, visited = 0;
for (let one in r?.all() ?? []) {
	if (!prefs[one.pref]) check('rule find ' + one.pref, n.find(one.pref), r.find(one.pref));
	if (!selectors[one.cidr]) check('rule selector ' + one.cidr, n.bySrc(one.cidr), r.bySrc(one.cidr));
	prefs[one.pref] = true; selectors[one.cidr] = true;
	check('rule bare ' + one.pref, n.hasBare(one.pref, one.table), r.hasBare(one.pref, one.table));
	if (++visited % 500 == 0) stage('rule accessors ' + visited);
}
check('rule diff', n?.diff(['not-there'],0,4294967295), r?.diff(['not-there'],0,4294967295));
check('rule band', n?.band(1), r?.band(1));
stage('rule accessors complete');
let rt = routes.routes4(), nt = native.routes4();
stage('route snapshots read');
check('routes full snapshot', nt?.all(), rt?.all());
check('route tables', nt?.tables(), rt?.tables());
for (let table in rt?.tables() ?? []) {
	check('route table ' + table, nt.table(table), rt.table(table));
	check('route page ' + table, nt.page(table,1,2), rt.page(table,1,2));
	check('route defaults ' + table, nt.defaultDevices(table), rt.defaultDevices(table));
}
stage('route accessors complete');
let a = addresses.addrs4(), na = native.addrs4();
check('addresses full snapshot', na?.all(), a?.all());
check('addresses by device', na?.byDev('lo'), a?.byDev('lo'));
check('addresses ifindex refusal', na?.byIfindex(1), a?.byIfindex(1));
check('addresses by IP and prefix', na?.byIp('127.0.0.1/8'), a?.byIp('127.0.0.1/8'));
stage('addresses complete');
let before = proc.links({ available:false }), middle = native.links(), after = proc.links({ available:false });
check('link count', middle?.count(), before?.count());
check('link names and pagination', middle?.names(2,500), before?.names(2,500));
let linkNames = [];
for (let offset = 0; offset < (before?.count() ?? 0); offset += 1000) {
	let page = before.names(offset,1000);
	check('link page ' + offset, middle?.names(offset,1000), page);
	for (let name in page ?? []) push(linkNames,name);
}
check('all link identities visited', length(linkNames), before?.count());
for (let name in linkNames) {
	let first = before.get(name), now = middle.get(name), last = after.get(name);
	for (let key in ['rx','tx','rxPackets','txPackets']) check('monotonic counter ' + name + '/' + key,
		first !== null && now !== null && last !== null && first[key] <= now[key] && now[key] <= last[key], true);
}
for (let prefixes in [ [], null, ['lo','l'], ['absent'] ]) {
	let result = middle.sumByPrefix(prefixes), expected = before.sumByPrefix(prefixes);
	// Live counters are bounded above; refusal shape and matched count are stable.
	check('prefix behavior ' + sprintf('%J', prefixes), result?.ok === false ? result : result?.count,
		expected?.ok === false ? expected : expected?.count);
}
stage('links complete');
let file = getenv('BM_NATIVE_LEASES');
if (type(file) != 'string' || !match(file, /^[/]tmp[/]bm-native-[A-Za-z0-9]+[/]leases$/)) die('private lease fixture required');
writefile(file, '100 AA-BB-CC-DD-EE-01 192.0.2.1 old *\n0 aa:bb:cc:dd:ee:01 192.0.2.2 never *\n200 aa:bb:cc:dd:ee:01 192.0.2.3 ignored *\n50 aa:bb:cc:dd:ee:02 192.0.2.4 * *\n20 aa:bb:cc:dd:ee:03 192.0.2.4 duplicate-ip *\n');
// Deliberately unavailable handshake only disables acceleration here. All lease
// bytes and kernel reads remain real, never a data fake.
fast.attach({ bmfast: {} });
let leaseUcode = leases.fromFile(file), leaseC = native.leases(file);
check('lease rows', leaseC?.page(0,500), leaseUcode?.page(0,500));
check('lease normalized MAC', leaseC?.get(' AA-BB-CC-DD-EE-01 '), leaseUcode?.get(' AA-BB-CC-DD-EE-01 '));
check('lease duplicate IP', leaseC?.byIp(' 192.0.2.4 '), leaseUcode?.byIp(' 192.0.2.4 '));
for (let offset in [ -1, '1', '010', '08', 1.5, '1.5', ' 1 ', null ])
	check('lease page conversion ' + sprintf('%J', offset), leaseC?.page(offset,2), leaseUcode?.page(offset,2));
fast.attach({ bmfast: native });
check('native ABI accepted', fast.load({native:true}).available, true);
check('explicit off falls back', fast.load({native:false}).available, false);
fast.attach({ bmfast: { version: function() { return {abi:999}; }, features: function() { return []; } } });
check('wrong ABI falls back', fast.load({native:true}).available, false);
stage('complete');
printf('%J\n', { schema:1, kernel:true, libc:'musl', checks:checks, failures:failures,
	stages:stages,
	ruleSnapshots: length(filter(failures, f => match(f.name, /^rule/))) ? { ucode:r?.all(), native:n?.all() } : null,
	ok:!length(failures) });
exit(length(failures) ? 1 : 0);
