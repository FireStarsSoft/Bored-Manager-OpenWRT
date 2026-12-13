// Diagnostic sampling only; no config writes, tracing or counter resets.
import { connect } from 'ubus';
import { readfile, open, glob, lsdir } from 'fs';
let stop = getenv('BM_RIG_OBSERVER_STOP');
let mode = getenv('BM_RIG_OBSERVER_MODE') ?? 'marker';
let requested = getenv('BM_RIG_OBSERVER_SECONDS');
if (mode != 'marker' && mode != 'setup') die('invalid observer mode');
if ((mode == 'setup' && requested != '120') || (mode == 'marker' && requested != null)) die('invalid scheduled request');
// Transition windows use /tmp; rebooting topology windows retain their kit in /root.
if (!match(stop ?? '', /^(\/tmp\/bm-rig-transition-|\/root\/bm-rig-topology-)[0-9]+\/observer-(setup-)?stop$/)
    || (mode == 'setup') != (index(stop, '/observer-setup-stop') >= 0)) die('invalid stop marker');
let bus = connect(), output = open('/dev/stdout', 'w');
if (bus == null || output == null) die('observer cannot connect');
function now() { let t = clock(true); return t[0] * 1000.0 + t[1] / 1000000.0; }
function emit(row) { output.write(sprintf('%J\n', row)); output.flush(); }
function ask(object) {
	let began = now(), value = null, error = null;
	try { value = bus.call(object, 'stats', {}); } catch (e) { error = '' + e; }
	return { ms: now() - began, value: value, error: error };
}
let paths = [], identities = [];
for (let path in glob('/proc/[0-9]*/cmdline')) {
	let cmd = readfile(path);
	if (type(cmd) != 'string') continue;
	let argv = split(cmd, chr(0));
	if (argv[0] != '/usr/bin/ucode' && argv[0] != 'ucode') continue;
	for (let name in [ 'agentd', 'pppoed', 'wanbindd' ])
		if (index(argv, '/usr/share/bm/' + name + '.uc') >= 0) {
			let dir = replace(path, /\/cmdline$/, '');
			push(paths, dir); push(identities, { name, path: dir, cmdline: join(' ', argv), stat: readfile(dir + '/stat') });
		}
}
if (length(paths) != 3) die('three module processes required');
let boot = trim(readfile('/proc/sys/kernel/random/boot_id'));
emit({ kind: 'header', schema: 1, boot: boot, at: time(), monotonicMs: now(), processes: paths,
	identities, mode, requestedSeconds: mode == 'setup' ? 120 : null,
	maxSeconds: 900, intervalMs: 1000, scope: 'diagnostic polling; not the main benchmark' });
let start = now(), index = 0;
while (readfile(stop) == null && now() - start < 900000 && index < 900 && (mode != 'setup' || now() - start < 120000)) {
	let began = now();
	let row = { kind: 'sample', index: index++, at: time(), monotonicMs: began,
		cpu: readfile('/proc/stat'), memory: readfile('/proc/meminfo'),
		pressure: readfile('/proc/pressure/cpu'), pppoe: ask('bm.pppoe'), binding: ask('bm.wanbind'), processes: [] };
	for (let path in paths) {
		let fd = lsdir(path + '/fd');
		push(row.processes, { path: path, stat: readfile(path + '/stat'), status: readfile(path + '/status'),
			fd: type(fd) == 'array' ? length(fd) : null });
	}
	row.observerMs = now() - began;
	emit(row);
	sleep(1000);
}
let closingIdentities = [];
for (let identity in identities) push(closingIdentities, { name: identity.name, path: identity.path,
    cmdline: join(' ', split(readfile(identity.path + '/cmdline') ?? '', chr(0))), stat: readfile(identity.path + '/stat') });
emit({ kind: 'footer', stopped: readfile(stop) != null, samples: index, boot: trim(readfile('/proc/sys/kernel/random/boot_id')), identities: closingIdentities,
	mode, requestedSeconds: mode == 'setup' ? 120 : null, startedMonotonicMs: start,
	scheduled: mode == 'setup' && readfile(stop) == null && now() - start >= 120000 && now() - start < 900000 && index < 900,
	at: time(), monotonicMs: now() });
bus.disconnect(); output.close();
