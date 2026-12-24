// Component timings on real OpenWrt. The caller supplies private kernel/file
// fixtures and compares complete snapshots before accepting these samples.
// This does not measure daemon passes, connected PPPoE load or UI latency.
import * as native from 'bmfast';
import * as rules from 'bm.api.rtnl_rules';
import * as routes from 'bm.api.rtnl_routes';
import * as addresses from 'bm.api.rtnl_links';
import * as proc from 'bm.api.proc';
import * as leases from 'bm.api.dnsmasq_leases';
import * as fast from 'bm.api.fast';
import { readfile, glob } from 'fs';

let backend = getenv('BM_BENCH_BACKEND');
let file = getenv('BM_NATIVE_LEASES');
if (backend != 'ucode' && backend != 'native') die('explicit benchmark backend required');
if (!match(file ?? '', /^[/]tmp[/]bm-native-[A-Za-z0-9]+[/]leases$/)) die('private lease fixture required');
// Disable only the lease facade's native shortcut; neither data source is fake.
fast.attach({ bmfast: {} });
function now() { let t = clock(true); return t[0] * 1000.0 + t[1] / 1000000.0; }
function status() {
    let text = readfile('/proc/self/status');
    return { rssKiB: int(match(text, /VmRSS:\s+(\d+)\s+kB/)[1]),
        peakKiB: int(match(text, /VmHWM:\s+(\d+)\s+kB/)[1]),
        fdCount: length(glob('/proc/self/fd/*')), stat: readfile('/proc/self/stat') };
}
function allNames(handle) {
    let names = [], seen = {}, count = handle.count();
    while (length(names) < count) {
        let page = handle.names(length(names),1000);
        if (!length(page)) die('links: page walk stopped before count');
        for (let name in page) {
            if (seen[name]) die('links: duplicate name across pages');
            seen[name] = true;
            push(names,name);
        }
    }
    if (length(names) != count) die('links: page walk differs from count');
    return names;
}
let readers = backend == 'native' ? {
    rules: native.rules4, routes: native.routes4, addresses: native.addrs4,
    links: native.links, leases: () => native.leases(file)
} : {
    rules: rules.rules4, routes: routes.routes4, addresses: addresses.addrs4,
    links: () => proc.links({available:false}), leases: () => leases.fromFile(file)
};
let result = { schema:1, backend:backend, timing:'monotonic target milliseconds; interpreter startup excluded',
    calibrated:false, entry:status(), samples:[], snapshots:{} };
for (let name in sort(keys(readers))) {
    let handle = readers[name]();
    if (handle === null) die(name + ': unread warm-up');
    result.snapshots[name] = name == 'leases' ? handle.page(0,handle.count()) :
        name == 'links' ? allNames(handle) : handle.all();
    if (name == 'links') result.snapshots.fixtureCounters = map(
        filter(result.snapshots.links, name => match(name, /^bmbench[0-9]{4}$/)),
        name => ({name:name, counters:handle.get(name)}));
}
// rtnl opens its shared socket lazily. Leak checks begin after warm-up.
result.before = status();
for (let iteration = 0; iteration < 30; iteration++) {
    let sample = {};
    for (let name in sort(keys(readers))) {
        let started = now();
        let handle = readers[name]();
        let elapsed = now() - started;
        if (handle === null) die(name + ': unread sample');
        let count = name == 'leases' || name == 'links' ? handle.count() : length(handle.all());
        if (count != length(result.snapshots[name])) die(name + ': snapshot changed during measurement');
        sample[name] = {ms:elapsed, count:count};
    }
    push(result.samples, sample);
}
result.after = status();
result.ok = result.before.fdCount == result.after.fdCount;
printf('%J\n', result);
exit(result.ok ? 0 : 1);
