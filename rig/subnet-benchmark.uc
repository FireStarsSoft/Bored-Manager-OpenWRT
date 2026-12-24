// This only reads model functions. It never writes configuration or kernel state.
import * as before from 'BASELINE_MODULE';
import * as after from 'CANDIDATE_MODULE';

let count = int(ARGV[0]), rounds = int(ARGV[1]);
if (count < 1 || count > 1001 || rounds < 3 || rounds > 10) die('bounded LAN count and rounds required');
function millis() { let t = clock(true); return t[0]*1000+t[1]/1000000; }
let addresses = [];
for (let i = 0; i < count; i++) push(addresses, sprintf('10.10.%d.%d', (i+100)/256, (i+100)%256));
let rows = [], mismatches = 0;
// Include preparation in each batch. Alternate order to expose warmup effects.
function sample(backend) {
	let started = millis(), accepted = 0;
	for (let repeat = 0; repeat < 20; repeat++) {
		let read = backend == 'prepared' ? after.subnetReader('10.10.0.0/21') : null;
		for (let ip in addresses)
			if (backend == 'prepared' ? read(ip) : before.contains('10.10.0.0/21', ip)) accepted++;
	}
	if (accepted != count*20) mismatches++;
	return {backend, ms:millis()-started, calls:count*20, accepted};
}
for (let round = 0; round < rounds; round++) {
	let order = round%2 ? ['prepared','original'] : ['original','prepared'];
	for (let backend in order) push(rows, {...sample(backend), round});
}
printf('%J\n', {complete:mismatches==0, acceptance:false, lan:count, rounds, rows});
