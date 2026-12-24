// Bulk classification must retain the direct reader's zone and evidence.
import * as layout from 'bm.wanbind.model.layout';
import { check, report } from 'probe';

function iface(name, device, l3) {
	return { name: name, proto: 'static', device: device, l3Device: l3,
		ipv4: { addr: '198.51.100.1', mask: 24 } };
}

let one = iface('client', 'eth2', 'pppoe-x9');
let sameWire = iface('other', 'eth2', 'pppoe-y1');

function said(zones) {
	return { read: true, zones: zones, masquerading: { first: true, second: false },
		anyMasquerade: true, dhcp: { client: 'serving' }, routeDevices: ['eth2'] };
}

function zone(zones, target) {
	let row = target || one;
	return layout.classify([row], said(zones)).byName[row.name].zone;
}

let deviceFirst = { name: 'first', networks: [], devices: ['eth2'] };
let networkSecond = { name: 'second', networks: ['client'], devices: [] };
check('bulk classification gives a named network priority over an earlier device zone',
	zone([deviceFirst, networkSecond]), 'second');
check('the first zone naming a network wins duplicate membership',
	zone([{name:'first',networks:['client'],devices:[]}, networkSecond]), 'first');
check('an empty first zone name still owns a named network',
	zone([{name:'',networks:['client'],devices:[]}, networkSecond]), '');
check('an empty network membership suppresses another device zone',
	zone([{name:'',networks:['client'],devices:[]}, deviceFirst]), '');

check('an earlier zone on l3 wins over a later zone on the physical device',
	zone([{name:'first',networks:[],devices:['pppoe-x+']},
		{name:'second',networks:[],devices:['eth2']}]), 'first');
check('an earlier zone on the physical device wins over a later l3 zone',
	zone([deviceFirst, {name:'second',networks:[],devices:['pppoe-x+']}]), 'first');
check('the first matching zone wins overlapping device prefixes',
	zone([{name:'first',networks:[],devices:['pppoe-x+']},
		{name:'second',networks:[],devices:['pppoe-+']}]), 'first');
check('a trailing plus claims the same devices in bulk classification',
	zone([{name:'first',networks:[],devices:['pppoe-x+']}]), 'first');
check('a trailing star claims the same devices in bulk classification',
	zone([{name:'first',networks:[],devices:['pppoe-x*']}]), 'first');
check('a prefix does not claim a device that only contains it',
	zone([{name:'first',networks:[],devices:['x9*']}]), '');
check('an exact device entry does not become a prefix',
	zone([{name:'first',networks:[],devices:['pppoe-x']}]), '');
check('bare wildcards and empty entries claim no device in bulk classification',
	zone([{name:'first',networks:[],devices:['*','+','']}]), '');
check('inverted entries claim no device even when the device has the same spelling',
	zone([{name:'first',networks:[],devices:['!eth2','!pppoe-x+']}], iface('odd','!eth2','!pppoe-x+')), '');
check('a matching empty device zone is not skipped for a later named zone',
	zone([{name:'',networks:[],devices:['eth2']}, deviceFirst]), '');
check('special object key spellings remain ordinary device names',
	zone([{name:'first',networks:[],devices:['constructor']}], iface('odd','__proto__','constructor')), 'first');

let reused = said([deviceFirst]);
let before = sprintf('%J', {said:reused,ifaces:[one,sameWire]});
let firstView = layout.classify([one, sameWire], reused);
check('classification does not alter caller interfaces or zone statements',
	sprintf('%J', {said:reused,ifaces:[one,sameWire]}), before);
check('a shared physical device retains its zone for both interfaces', firstView.byName.other.zone, 'first');
reused.zones[0].devices[0] = 'pppoe-y+';
let changed = layout.classify([one, sameWire], reused);
check('changing the same statements object removes an old device match', changed.byName.client.zone, '');
check('changing the same statements object finds the newly matching device', changed.byName.other.zone, 'first');
reused.zones = [networkSecond];
check('a later call uses its new network membership', layout.classify([one], reused).byName.client.zone, 'second');
check('an unrelated empty call cannot reuse an old device result', zone([]), '');

// The public one-interface path remains a linear independent oracle. Compare
// every field, including reasons, CIDR, role, and conflicting decisive facts.
let patterns = ['eth2','eth3','pppoe-x+','pppoe-y*','!eth2','+','*','', '__proto__','constructor'];
let targets = [one, sameWire, iface('constructor','__proto__','constructor'), iface('2','2','2')];
let compared = 0;
for (let a in patterns) {
	for (let b in patterns) {
		let raw = said([{name:'first',networks:['other'],devices:[a]},
			{name:'second',networks:['constructor'],devices:[b]}]);
		let bulk = layout.classify(targets, raw);
		for (let target in targets) {
			check(sprintf('full evidence matches the direct reader for patterns %J/%J and %s', a, b, target.name),
				sprintf('%J', bulk.byName[target.name]), sprintf('%J', layout.weigh(target, layout.stated(raw))));
			compared++;
		}
	}
}
check('all four hundred device-pattern comparisons were exercised', compared, 400);

let numericZone = said([{name:2,networks:['client'],devices:[]}]);
check('a numeric zone name retains the direct readers verdict',
	sprintf('%J', layout.classify([one], numericZone).byName.client),
	sprintf('%J', layout.weigh(one, layout.stated(numericZone))));

for (let zones in [
	[{name:'first',networks:[2],devices:[]}],
	[{name:'first',networks:[],devices:[2, 'eth2']}],
	[{name:2,networks:['client'],devices:[]}]
]) {
	let raw = said(zones);
	let bulk = layout.classify(targets, raw);
	for (let target in targets)
		check(sprintf('non-normalised zone input preserves the direct result for %J/%s', zones, target.name),
			sprintf('%J', bulk.byName[target.name]), sprintf('%J', layout.weigh(target, layout.stated(raw))));
}

report();
