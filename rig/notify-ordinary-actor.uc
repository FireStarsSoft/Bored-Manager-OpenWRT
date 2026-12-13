// Fixed ordinary fixture; caller owns lease, bridge, collector and ordered undo.
import { connect } from 'ubus';
import { readfile, fdopen, lsdir } from 'fs';

let count = 5;
let phase = getenv('BM_NOTIFY_ACTOR_PHASE');
let pids = json(getenv('BM_NOTIFY_ACTOR_PIDS') ?? '{}');
if (
    !(phase in [ 'create', 'up', 'remove', 'status', 'cleanup', 'resources' ]) ||
    type(pids) != 'object' || length(keys(pids)) != 5) die('invalid fixture arguments');
for (let name in [ 'netifd', 'ubusd', 'bm-agent', 'bm-pppoe', 'bm-wanbind' ])
    if (!match('' + pids[name], /^[0-9]+$/)) die('missing daemon identity: ' + name);
let bus = connect(null, 5);
if (bus == null) die('fixture bus connection failed');
let output = fdopen(1, 'w');
if (output == null) die('fixture output unavailable');
function stamp() { let t = clock(true); return t[0] + t[1] / 1000000000.0; }
function emit(row) {
    let text = sprintf('%J\n', row);
    if (output.write(text) != length(text) || output.flush() !== true) die('fixture output failed');
}
let started = stamp(), attempted = 0, failures = 0;
function resources() {
    let mem = match(readfile('/proc/meminfo') ?? '', /MemAvailable:\s+([0-9]+)/);
    let available = mem ? int(mem[1]) : null;
    let process = {};
    for (let name, pid in pids) {
        let status = readfile('/proc/' + pid + '/status');
        let rss = match(status ?? '', /VmRSS:\s+([0-9]+)/);
        let descriptors = lsdir('/proc/' + pid + '/fd');
        let limit = match(readfile('/proc/' + pid + '/limits') ?? '', /Max open files\s+([0-9]+)\s+/);
        process[name] = { pid: pid, rssKiB: rss ? int(rss[1]) : null,
                          fds: type(descriptors) == 'array' ? length(descriptors) : null,
                          softLimit: limit ? int(limit[1]) : null,
                          procStat: readfile('/proc/' + pid + '/stat') };
    }
    let children = [];
    for (let pid in lsdir('/proc') ?? []) {
        if (!match(pid, /^[0-9]+$/)) continue;
        let stat = match(readfile('/proc/' + pid + '/stat') ?? '', /^([0-9]+) \((.*)\) ([A-Z]) ([0-9]+)/);
        if (stat && int(stat[4]) == int(pids.netifd))
            push(children, { pid: int(pid), command: readfile('/proc/' + pid + '/cmdline') });
    }
    let row = { kind: 'resources', phase: phase, monotonic: stamp(), attempted: attempted,
                memAvailableKiB: available, processes: process, netifdChildren: children,
                systemStat: readfile('/proc/stat') };
    emit(row);
    if (phase != 'cleanup') {
        if (available == null || available < 262144) die('RAM reserve below 256 MiB');
        for (let name, p in process)
            if (p.rssKiB == null || p.fds == null || p.softLimit == null || p.fds >= p.softLimit * 0.8)
                die('process identity or file descriptor reserve failed: ' + name);
    }
}
function request(object, method, args, name) {
    let before = stamp();
    let reply = bus.call(object, method, args);
    let status = bus.error(true);
    let result = { reply: reply, status: status, accepted: status == null || status === 0,
                   started: before, finished: stamp() };
    if (phase == 'cleanup' && status === 4) result.accepted = true;
    if (phase == 'status' && (type(reply) != 'object' || reply.up !== true)) result.accepted = false;
    attempted++;
    emit({ kind: 'request', phase: phase, interface: name, object: object, method: method,
           arguments: args, ...result });
    if (!result.accepted) {
        failures++;
        if (phase != 'cleanup') exit(1);
    }
    return result;
}
resources();
if (phase == 'resources') {
    emit({ kind: 'done', phase: phase, attempted: 0, failures: 0, monotonic: stamp() });
    exit(0);
}
for (let index = 1; index <= count; index++) {
    // The owner also supervises this direct child; measured up never extends 10s.
    if (stamp() - started > 10) die('fixture phase deadline reached');
    let name = sprintf('bmg%02d_%03d', int((index - 1) / 100) + 1, (index - 1) % 100 + 1);
    let object = 'network.interface.' + name;
    if (phase == 'create') {
        request('network', 'add_dynamic', { name: name, proto: 'none', auto: false,
                force_link: true, defaultroute: false, peerdns: false }, name);
        request(object, 'add_device', { name: 'bm-n1g', 'link-ext': true }, name);
    }
    else if (phase == 'status') {
        request(object, 'status', {}, name);
    }
    else {
        request(object, phase == 'up' ? 'up' : 'remove', {}, name);
    }
    if (index % 100 == 0) resources();
}
resources();
emit({ kind: 'done', phase: phase, attempted: attempted, failures: failures,
       monotonic: stamp(), elapsedSeconds: stamp() - started, clock: 'guest CLOCK_MONOTONIC' });
bus.disconnect();
exit(failures == 0 ? 0 : 1);
