// A per-pass subnet predicate must preserve the raw parser's ownership decisions.
import * as net from 'bm.wanbind.model.wans_net';
import { check, report } from 'probe';

let vectors = [
	['10.0.0.0/24', '10.0.0.0', true], ['10.0.0.0/24', '10.0.0.255', true],
	['10.0.0.0/24', '10.0.1.0', false], ['10.0.0.1/24', '10.0.0.1', false],
	['10.0.0.0/24', ' 10.0.0.1', false], ['10.0.0.0/24', '10.0.0.1 ', false],
	[' 10.0.0.0/24', '10.0.0.1', false], ['10.0.0.0/024', '10.0.0.1', false],
	['010.0.0.0/24', '10.0.0.1', false], ['1.0.0.0/24', '0001.0.0.5', true],
	['0.0.0.0/0', '255.255.255.255', true], ['255.255.255.255/32', '255.255.255.255', true],
	['255.255.255.255/32', '255.255.255.254', false], ['0.0.0.0/0', '256.0.0.1', false],
	['0.0.0.0/0', '-1.0.0.1', false], ['0.0.0.0/0', '1.2.3', false],
	['0.0.0.0/33', '1.2.3.4', false], ['', '1.2.3.4', false],
];
for (let row in vectors) {
	check(sprintf('prepared raw subnet %J', row), net.subnetReader(row[0])(row[1]), row[2]);
	check(sprintf('legacy raw subnet %J', row), net.contains(row[0], row[1]), row[2]);
}
let differences = [];
check('prepared subnet excludes the next network', net.subnetReader('10.0.0.0/24')('10.0.1.0'), false);
check('prepared subnet refuses noncanonical CIDRs', net.subnetReader('10.0.0.1/24')('10.0.0.1'), false);
check('prepared subnet does not trim client addresses', net.subnetReader('10.0.0.0/24')(' 10.0.0.1'), false);
check('prepared subnet preserves high-bit addresses', net.subnetReader('128.0.0.0/1')('255.255.255.255'), true);
for (let prefix = 0; prefix <= 32; prefix++) {
	let cidr = net.network('172.31.199.201', prefix);
	let read = net.subnetReader(cidr);
	for (let value in [0, 1, 0x7fffffff, 0x80000000, 0xffffffff, net.ipToInt('172.31.199.201')]) {
		let address = net.intToIp(value);
		if (read(address) !== net.contains(cidr, address)) push(differences, [cidr, address]);
	}
}
check('all prefix widths preserve signed-boundary ownership', length(differences), 0);
let first = net.subnetReader('10.31.0.0/22');
let second = net.subnetReader('10.32.0.0/22');
check('two LAN readers retain independent subnets',
	first('10.31.1.1') && !second('10.31.1.1') && second('10.32.1.1'), true);
report();
