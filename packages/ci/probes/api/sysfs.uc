// `bm.api.sysfs` driven against the fake store. §4.15.
//
// THE ASSERTION THIS FILE IS BUILT AROUND IS THE MISSING FILE. A switch port
// has no `speed` until it has a link, a bridge has no `device` symlink, a
// virtual device has no `phys_switch_id` - and a reader that dropped a device
// because one of its five files was absent would report a router with fewer
// ports than it has. So every device below is missing something different,
// and each one still appears in the answer with a null where the file was.
//
// The paths come from `packages/ci/fakes/proc.uc netDeviceFiles()` and are
// never spelled here: five file names read per device is five chances for a
// probe to agree with a reader that has one of them wrong, and putting them
// in one place is the only thing that makes the fixture worth anything. That
// file also records the one shape it cannot reproduce - `device` is a symlink
// into the bus tree on a router and a seeded file here, which the store's
// `access()` cannot tell apart and neither can `api/sysfs`.

import * as sysfs from 'bm.api.sysfs';
import * as fs from 'bm.api.fs';
import * as store from 'fs';
import * as fixture from 'proc';
import * as log from 'bm.lib.log';

import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

/** One key off whatever an api call answered, or null - so a road that
 * regressed to null reds AT the assertion that names it rather than raising
 * one line above it on `answer.key`. */
function keyOf(answer, key) {
	return (type(answer) == 'object' && exists(answer, key)) ? answer[key] : null;
}

check('the fake store is attached to api/fs, which is how api/sysfs reads', fs.attach({ fs: store }), true);

/** Seed one device's files, whichever of them the fixture built. */
function seedDevice(name, fields) {
	let files = fixture.netDeviceFiles(name, fields);

	for (let path in files)
		store.seed(path, files[path]);
}

/** The one entry of `netDevices()` whose name is `name`, or null. */
function deviceNamed(list, name) {
	for (let one in list) {
		if (one.name == name)
			return one;
	}

	return null;
}

// ---------------------------------------------------------- netDevices
//
// Four devices, four different sets of absent files:
//   eth0   a real NIC: every field answers
//   lan1   a switch port: phys_switch_id, no device link, NO SPEED FILE
//   br-lan a bridge this router made: operstate and address only
//   wan    a NIC whose link is down, so `speed` reads -1 rather than a speed

store.wipe();

seedDevice('eth0', {
	device: true, operstate: 'up', address: 'AA:BB:CC:DD:EE:01',
	speed: '1000', switchId: 'd8b0a1'
});
seedDevice('lan1', { operstate: 'down', address: 'aa:bb:cc:dd:ee:02', switchId: 'd8b0a1' });
seedDevice('br-lan', { operstate: 'up', address: 'aa:bb:cc:dd:ee:03' });
seedDevice('wan', { device: true, operstate: 'down', address: 'aa:bb:cc:dd:ee:04', speed: '-1' });

let list = sysfs.netDevices();
check('every device is listed, whatever it is missing', length(list), 4);

let eth0 = deviceNamed(list, 'eth0');
check('a device behind a bus says so', eth0.device, true);
check('its link state is read', eth0.operstate, 'up');
check('its MAC comes back lowercased, whatever the file said', eth0.address, 'aa:bb:cc:dd:ee:01');
check('its speed is an int', eth0.speed, 1000);
check('and its switch id is the phys_switch_id file', eth0.switchId, 'd8b0a1');

let lan1 = deviceNamed(list, 'lan1');
check('A SWITCH PORT WITH NO SPEED FILE IS STILL A DEVICE', lan1 !== null, true);
check('and the missing file is a null field, not a dropped row', lan1.speed, null);
check('it has no device link', lan1.device, false);
check('and it is a switch port', lan1.switchId, 'd8b0a1');

let bridge = deviceNamed(list, 'br-lan');
check('a bridge with neither file is still a device', bridge !== null, true);
check('with no device link', bridge.device, false);
check('and no switch id', bridge.switchId, null);
check('but the two fields it does have', bridge.operstate, 'up');

let wan = deviceNamed(list, 'wan');
check('a link that is down answers -1, which is not a speed', wan.speed, null);
check('and the device is still listed with everything else about it', wan.address, 'aa:bb:cc:dd:ee:04');

// AN ATTRIBUTE THAT IS THERE AND READS BACK AS NOTHING HAS NOT ANSWERED THE
// QUESTION. A third state, and not the absent one: the driver has the file
// and no value to put in it. `bm/facts.uc:215` answered `''` for this shape,
// which is a device whose link state and MAC print as blanks on a page, and
// the rule against it is stated three times across these two headers and was
// proved by nothing until the fake grew a way to seed an empty file.
seedDevice('empty0', { device: true, empty: [ 'operstate', 'address', 'speed', 'switchId' ] });

let blank = deviceNamed(sysfs.netDevices(), 'empty0');
check('a device whose attributes are all empty is STILL A DEVICE', blank !== null, true);
check('an empty operstate is null, never the empty string', blank.operstate, null);
check('an address file holding only whitespace is null, never a blank MAC', blank.address, null);
check('an empty speed is null, the same as an absent one', blank.speed, null);
check('an empty phys_switch_id is null, not a switch id of nothing', blank.switchId, null);
check('and the file that IS there is still read', blank.device, true);

store.wipe();

seedDevice('eth0', {
	device: true, operstate: 'up', address: 'AA:BB:CC:DD:EE:01',
	speed: '1000', switchId: 'd8b0a1'
});
seedDevice('lan1', { operstate: 'down', address: 'aa:bb:cc:dd:ee:02', switchId: 'd8b0a1' });
seedDevice('br-lan', { operstate: 'up', address: 'aa:bb:cc:dd:ee:03' });
seedDevice('wan', { device: true, operstate: 'down', address: 'aa:bb:cc:dd:ee:04', speed: '-1' });

// `lo` is listed too. Dropping it is a decision about what counts as a
// physical port (`bm/facts.uc:371-384` makes it), and a decision is not this
// layer's - the read is.
seedDevice('lo', { operstate: 'unknown', address: '00:00:00:00:00:00' });
check('loopback is listed rather than filtered - the filter is model work', length(sysfs.netDevices()), 5);

store.wipe();
check('a sysfs that will not list is null - never an empty device list', sysfs.netDevices(), null);
check('AND null AND NOT A REFUSAL - the caller passed nothing that produced this, so it is worth retrying',
	isRefusal(sysfs.netDevices()), false);
says('and it says which directory', log.find(/sysfs\.netDevices:/), /would not list/);

// THE POLICY REFUSAL, in `api/netifd.uc:372`'s shape so the two doors that
// can decline a large read decline it the same way: an object, never null,
// so a caller can tell "too many to walk" from "there is no sysfs".
store.wipe();

for (let i = 0; i < 513; i++)
	seedDevice('pppoe-fpt' + (100 + i), { operstate: 'up' });

let refused = sysfs.netDevices();
check('more devices than the ceiling is a refusal, not a truncated list', refused.ok, false);
check('and it says which refusal', refused.reason, 'too-large');
check('with the count it saw', refused.known, 513);
check('and the ceiling it was measured against', refused.max, 512);
let selected = sysfs.netDevices(['pppoe-fpt100', 'pppoe-fpt100', 'pppoe-fpt612', 'absent0']);
check('named sysfs read works above the total device ceiling', type(selected), 'array');
check('named sysfs read includes only existing unique requested devices', length(selected), 2);
check('named sysfs read preserves the first requested device', type(selected) == 'array' ? deviceNamed(selected, 'pppoe-fpt100')?.operstate : null, 'up');
check('named sysfs read preserves the last requested device', type(selected) == 'array' ? deviceNamed(selected, 'pppoe-fpt612')?.operstate : null, 'up');
check('named sysfs read rejects path traversal', sysfs.netDevices(['../eth0']).reason, 'not-a-device-name');
check('an empty named sysfs read does not become a full walk', length(sysfs.netDevices([])), 0);

// AND THE CEILING ITSELF IS A WALK. Driven at 513 and at 4 and at 5, the
// comparison could be `>=` and no assertion would notice - which would refuse
// a router with exactly DEVICE_MAX devices and tell it to use a dump it does
// not need.
store.wipe();

for (let i = 0; i < 512; i++)
	seedDevice('pppoe-fpt' + (100 + i), { operstate: 'up' });

let atCeiling = sysfs.netDevices();
check('EXACTLY DEVICE_MAX DEVICES IS A WALK, NOT A REFUSAL', type(atCeiling), 'array');
check('and every one of them is in it', length(atCeiling), 512);

// ---------------------------------------------------------- moduleLoaded
//
// FOUR ANSWERS, and the null is still the point: `bm/pppoe/service.uc:388-390`
// cannot tell a kernel without macvlan from a `/sys` it could not read, so it
// treats both as a warning. Separated, a caller can refuse on one and stay
// quiet on the other. `true` and `false` are the two the walk itself gives,
// `null` is a `/sys` that did not answer - and the fourth, at the bottom of
// this section, is the REFUSAL for a name no read here would take, which is
// the caller's to fix and is refused forever if retried.

store.wipe();
check('no /sys/module at all is null - nothing here can say what is loaded', sysfs.moduleLoaded('macvlan'), null);
check('AND null AND NOT A REFUSAL, because the NAME was fine and it is /sys that did not answer',
	isRefusal(sysfs.moduleLoaded('macvlan')), false);
says('and the line an operator finds says so', log.find(/sysfs\.moduleLoaded:/), /is not a directory/);

store.mkdir('/sys/module', 0o755);
check('a /sys/module with no such module is FALSE, which is not null', sysfs.moduleLoaded('macvlan'), false);

store.mkdir('/sys/module/macvlan', 0o755);
check('and a module that is there is true', sysfs.moduleLoaded('macvlan'), true);

// A DIRECTORY IS WHAT A LOADED MODULE IS, AND A FILE IS NOT ONE. The half of
// this the fake CAN prove: `api/sysfs.uc`'s own D47 note says the store only
// knows a directory it was told about, but nothing here ever asked it the
// other side - whether a plain file at the same path is refused.
store.seed('/sys/module/macvtap', '');
check('A FILE NAMED LIKE A MODULE IS NOT A LOADED MODULE', sysfs.moduleLoaded('macvtap'), false);

// THE FOURTH ANSWER THIS DOOR HAS, and it is not one of the three above: a
// name this layer will not build a path out of is a REFUSAL and never the
// null beside it, because `false` here would say "that module is not loaded"
// about a name nothing could ever load, and null would send a caller back to
// retry a call that is refused forever.
let asPath = sysfs.moduleLoaded('../../etc');
let asNull = sysfs.moduleLoaded(null);

check('a name that could become a path segment is refused', isRefusal(asPath), true);
says('as a bad argument, which is the call to change', reasonOf(asPath), /^bad-argument$/);
says('and the detail says what a module name is', keyOf(asPath, 'detail'), /is not a module name/);
check('and so is one that is not a string', isRefusal(asNull), true);
says('with the same reason', reasonOf(asNull), /^bad-argument$/);
check('AND NEITHER IS false, which would say the module is simply not loaded',
	(asPath === false || asNull === false), false);
check('nor null, which would say /sys did not answer', (asPath === null || asNull === null), false);

report();
