// Read-only timings inside the target, excluding SSH and interpreter startup.
// Run separately for each repeat, after the requested load has settled.
import { connect } from 'ubus';
import { readfile, glob, lsdir } from 'fs';
import * as fast from 'bm.api.fast';
import * as proc from 'bm.api.proc';

let bus = connect();
if (bus == null) die('ubus unavailable');
function now() { let t = clock(true); return t[0] * 1000.0 + t[1] / 1000000.0; }
function ask(object, method, args) {
	let began = now();
	let value = null;
	let error = null;
	try { value = bus.call(object, method, args ?? {}); }
	catch (e) { error = '' + e; }
	let elapsed = now() - began;
	return { ms: elapsed, ok: value !== null, error: error,
		bytes: value === null ? null : length(sprintf('%J', value)), value: value };
}
function processRow(directory, cmd) {
	let fd = lsdir(directory + '/fd');
	return { path: directory, cmdline: cmd, status: readfile(directory + '/status'),
		stat: readfile(directory + '/stat'), limits: readfile(directory + '/limits'),
		fdCount: type(fd) == 'array' ? length(fd) : null };
}
function processes() {
	let out = [];
	for (let path in glob('/proc/[0-9]*/cmdline')) {
		let cmd = readfile(path);
		if (type(cmd) == 'string') cmd = join(' ', split(cmd, chr(0)));
		if (type(cmd) != 'string' || !match(cmd, /\/usr\/share\/bm\/(agentd|pppoed|wanbindd)\.uc/)) continue;
		let directory = replace(path, /\/cmdline$/, '');
		push(out, processRow(directory, cmd));
	}
	return out;
}
function platformLimits() {
	let out = {};
	for (let name in [ 'ubusd', 'netifd', 'odhcpd', 'dnsmasq' ])
		out[name] = { running: false, processes: [] };
	for (let path in glob('/proc/[0-9]*/comm')) {
		let name = trim(readfile(path) ?? '');
		if (!exists(out, name)) continue;
		let directory = replace(path, /\/comm$/, '');
		out[name].running = true;
		push(out[name].processes, processRow(directory, name));
	}
	return out;
}
function kernelLimits() {
	let paths = { conntrack_max: '/proc/sys/net/netfilter/nf_conntrack_max',
		gc_thresh1: '/proc/sys/net/ipv4/neigh/default/gc_thresh1',
		gc_thresh2: '/proc/sys/net/ipv4/neigh/default/gc_thresh2',
		gc_thresh3: '/proc/sys/net/ipv4/neigh/default/gc_thresh3' };
	let out = {};
	for (let key in keys(paths)) {
		let value = readfile(paths[key]);
		out[key] = type(value) == 'string' && match(trim(value), /^[0-9]+$/) ? int(trim(value)) : null;
	}
	return out;
}
let sampleText = getenv('BM_RIG_MEASURE_SAMPLES') ?? '20';
if (!match(sampleText, /^[0-9]+$/)) die('sample count must be 20..120');
let requestedSamples = int(sampleText);
if (requestedSamples < 20 || requestedSamples > 120) die('sample count must be 20..120');
let intervalText = getenv('BM_RIG_MEASURE_INTERVAL') ?? '5';
if (!match(intervalText, /^[0-9]+$/) || int(intervalText) < 1 || int(intervalText) > 60)
	die('sample interval must be 1..60 seconds');
let intervalSeconds = int(intervalText);
let assignmentScope = getenv('BM_RIG_MEASURE_ASSIGNMENTS') ?? 'rig_clients';
if (assignmentScope != 'rig_clients' && assignmentScope != '')
	die('assignment scope must be the reference instance or the whole private router');
let output = { schema: 4, at: time(), calibrated: false, timing: 'monotonic target milliseconds',
	assignmentScope: assignmentScope,
	requestedSamples: requestedSamples, intervalSeconds: intervalSeconds,
	board: ask('system', 'board').value, agent: ask('bm.agent', 'info').value,
	backend: fast.report(), cpuBefore: processes(), uptimeBefore: readfile('/proc/uptime'),
	cpuStatBefore: readfile('/proc/stat'), memoryBefore: readfile('/proc/meminfo'),
	platformLimitsBefore: platformLimits(), kernelLimitsBefore: kernelLimits(), samples: [] };
let measureDump = getenv('BM_RIG_MEASURE_DUMP') == '1';
output.missingMeasurements = measureDump ? [] : [ 'aggregate dump requires a separate disruptive measurement' ];
for (let i = 0; i < requestedSamples; i++) {
	let dump = measureDump ? ask('network.interface', 'dump') :
		{ ok: null, skipped: true, ms: null, bytes: null, reason: output.missingMeasurements[0] };
	dump.interfaces = dump.value?.interface ? length(dump.value.interface) : null;
	delete dump.value;
	let sessions = ask('bm.pppoe', 'sessions', { offset: 0, limit: 500 });
	let sample = { at: time(), dump: dump, sessions: sessions,
		assignments: ask('bm.wanbind', 'assignments', { instance: assignmentScope, offset: 0, limit: 500 }),
		wanInfo: ask('bm.wanbind', 'info'),
		agent: ask('bm.agent', 'stats'), pppoe: ask('bm.pppoe', 'stats'), binding: ask('bm.wanbind', 'stats') };
	let began = now();
	let links = proc.links(fast.load());
	sample.links = { ms: now() - began, count: links?.count(), ok: links !== null };
	// Reuse the three known PIDs, avoiding a full process scan at every poll.
	sample.processes = map(output.cpuBefore, row => processRow(row.path, row.cmdline));
	sample.platformProcesses = {};
	for (let name in keys(output.platformLimitsBefore))
		sample.platformProcesses[name] = map(output.platformLimitsBefore[name].processes,
			row => processRow(row.path, row.cmdline));
	sample.memory = readfile('/proc/meminfo');
	let cpuStat = readfile('/proc/stat');
	sample.cpuStat = type(cpuStat) == 'string'
		? join('\n', filter(split(cpuStat, '\n'), line => match(line, /^cpu/))) : null;
	// Separate from wall-clock `at`: executable bookends use this same clock.
	sample.resourceMonotonicMs = now();
	push(output.samples, sample);
	if (i + 1 < requestedSamples) sleep(intervalSeconds * 1000);
}
output.cpuAfter = processes();
output.uptimeAfter = readfile('/proc/uptime');
output.cpuStatAfter = readfile('/proc/stat');
output.memoryAfter = readfile('/proc/meminfo');
output.platformLimitsAfter = platformLimits();
output.kernelLimitsAfter = kernelLimits();
output.processesRead = length(output.cpuBefore) == 3 && length(output.cpuAfter) == 3;
printf('%J\n', output);
