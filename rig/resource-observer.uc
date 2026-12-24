// Bounded /proc diagnostics. No RPC, tracing, config writes or counter resets.
import { readfile, open } from 'fs';
let stop = getenv('BM_RIG_RESOURCE_STOP');
if (!match(stop ?? '', /^\/tmp\/bm-rig-transition-[0-9]+\/resource-stop-[1-3]$/)) die('invalid stop marker');
let output = open('/dev/stdout', 'w');
if (output == null) die('observer output unavailable');
function now() { let t = clock(true); return t[0] * 1000.0 + t[1] / 1000000.0; }
function emit(row) { output.write(sprintf('%J\n', row)); output.flush(); }
let boot = trim(readfile('/proc/sys/kernel/random/boot_id'));
emit({ kind: 'header', schema: 1, boot: boot, maxSeconds: 120,
	intervalMs: 1000, scope: 'diagnostic observer overhead; not a benchmark' });
let began = now(), index = 0;
while (readfile(stop) == null && now() - began < 120000 && index < 120) {
	let start = now();
	let row = { kind: 'sample', index: index++, at: time(), monotonicMs: start,
		cpu: readfile('/proc/stat'), memory: readfile('/proc/meminfo'),
		softnet: readfile('/proc/net/softnet_stat'), netdev: readfile('/proc/net/dev'),
		pressure: { cpu: readfile('/proc/pressure/cpu'), memory: readfile('/proc/pressure/memory'),
			io: readfile('/proc/pressure/io') },
		conntrack: readfile('/proc/sys/net/netfilter/nf_conntrack_count') };
	row.observerMs = now() - start;
	emit(row);
	sleep(1000);
}
emit({ kind: 'footer', stopped: readfile(stop) != null, samples: index,
	boot: trim(readfile('/proc/sys/kernel/random/boot_id')), monotonicMs: now() });
output.close();
