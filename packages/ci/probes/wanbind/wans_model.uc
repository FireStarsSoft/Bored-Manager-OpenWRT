// What netifd said, read with no netifd - and the store that knows how much of
// it has been read.
//
// WHAT THIS ASKS THAT THE OTHER WANBIND PROBES DO NOT. `wanbind-layout.uc`,
// `wanbind-pools.uc`, `wanbind-range.uc` and `wanbind-service.uc` all reach
// these five functions, and all of them reach them through a fake ubus: they
// are the parity witnesses, and every sentence they asserted before T54 they
// still assert. This one asks `bm.wanbind.model.wans` DIRECTLY, handing it a
// netifd reply written out here, so it can see what the end-to-end road cannot:
//
//   THAT IT IS PURE. No fake, no bus, no cursor, no clock is attached in this
//   file. A reader that reached for one would raise here.
//   THAT `state()` READS THE SHAPE `normalise` MAKES. `table === null` and
//   `errorCode` as '' are the two fields the whole status machine turns on, and
//   `api/netifd.uc:493,:486` produces `table: 0` and `errorCode: null` for the
//   same router. Both readings are asserted as values here so the day the two
//   shapes are made one (T60) has a probe that reds rather than a router that
//   quietly calls a table-less WAN 'available'.
//   THAT A HALF-READ STORE HANDS OUT NOTHING [F16]. The facts store is new at
//   T54 and its whole purpose is one refusal: a WAN that is up, addressed,
//   routed and old enough is still not usable while the store it came out of
//   has not been read whole, because an incomplete store cannot tell an
//   interface that is gone from one nothing has looked at yet.
//
// NO CLOCK ANYWHERE. `uptime` and `warnUptime` are numbers handed in; nothing
// here asks what time it is, which is what lets the same fixture answer the
// same way on the tenth run.

import * as wans from 'bm.wanbind.model.wans';

import { check, report } from 'probe';

/**
 * One entry of a `network.interface dump`, as netifd writes it - the keys
 * spelled the way the C source spells them, which is the half of this that
 * `normalise` exists to translate.
 */
function entryOf(name, extra) {
	let one = { interface: name };

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

/**
 * A normalised record, built here rather than through `normalise`, so that the
 * questions about `state`, `usable` and `pool` below cannot pass or fail for a
 * reason that belongs to the reader above them.
 */
function wanOf(name, extra) {
	let one = {
		name: name,
		proto: 'pppoe',
		device: name,
		l3Device: name,
		up: true,
		pending: false,
		ipv4: { addr: '10.0.0.2', mask: 24 },
		uptime: 600,
		errorCode: '',
		table: 100
	};

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

// =========================================================================
// normalise: one netifd entry, as everything in this package reads it
// =========================================================================

check('an entry that is not an object is not an interface', wans.normalise('eth1', 'wan'), null);
check('and neither is one with no name', wans.normalise({ proto: 'pppoe' }, ''), null);
check('nor one whose name is not a string', wans.normalise({ proto: 'pppoe' }, 7), null);

let plain = wans.normalise(entryOf('wan', {
	proto: 'pppoe',
	device: 'pppoe-wan',
	l3_device: 'pppoe-wan',
	up: true,
	uptime: 41,
	ip4table: 100,
	'ipv4-address': [ { address: '10.9.0.2', mask: 30 } ]
}), 'wan');

check('the name comes from the caller, not from the reply', plain.name, 'wan');
check('proto is read', plain.proto, 'pppoe');
check('and the netdev', plain.device, 'pppoe-wan');
check('and `l3_device` becomes `l3Device` - the key the rest of this package reads',
	plain.l3Device, 'pppoe-wan');
check('uptime is a number', plain.uptime, 41);
check('the address is picked out of the list', plain.ipv4.addr, '10.9.0.2');
check('with its mask', plain.ipv4.mask, 30);
check('and the routing table netifd is using NOW', plain.table, 100);

// `up` and `pending` are booleans and not truthiness: netifd omits a key it has
// nothing to say about, and an absent key in ucode reads null. A reader that
// tested `!!entry.up` would call an interface up on the string 'false'.
check('up is true only when netifd said true',
	wans.normalise(entryOf('wan', { up: 'true' }), 'wan').up, false);
check('and an absent key is not up', wans.normalise(entryOf('wan', {}), 'wan').up, false);
check('pending likewise', wans.normalise(entryOf('wan', { pending: 1 }), 'wan').pending, false);
check('and when netifd says it, it is said', wans.normalise(entryOf('wan', { pending: true }), 'wan').pending, true);

// THE TABLE. `null` and not 0, because `state()` below tests `=== null` and
// would call a WAN with no table 'available' on the other shape.
check('no ip4table at all is null, never zero',
	wans.normalise(entryOf('wan', {}), 'wan').table, null);
check('and an ip4table of 0 is null too',
	wans.normalise(entryOf('wan', { ip4table: 0 }), 'wan').table, null);
check('a table hiding under `data` is found - netifd puts it there on a reload',
	wans.normalise(entryOf('wan', { data: { ip4table: 220 } }), 'wan').table, 220);
check('and the top-level one wins over it',
	wans.normalise(entryOf('wan', { ip4table: 99, data: { ip4table: 220 } }), 'wan').table, 99);
check('a table written as text is still a number',
	wans.normalise(entryOf('wan', { ip4table: '140' }), 'wan').table, 140);

// THE ERROR. Last entry, not first: netifd appends, so the newest is the one
// that says why the interface is in the state it is in now.
check('the newest error is the one reported',
	wans.normalise(entryOf('wan', { errors: [ 'AUTH_FAILED', 'PEER_NO_RESPONSE' ] }), 'wan').errorCode,
	'PEER_NO_RESPONSE');
check('an error written as an object is read by its code',
	wans.normalise(entryOf('wan', { errors: [ { code: 'CONNECT_FAILED' } ] }), 'wan').errorCode,
	'CONNECT_FAILED');
check('and by its message when it has no code',
	wans.normalise(entryOf('wan', { errors: [ { message: 'no carrier' } ] }), 'wan').errorCode,
	'no carrier');
check('an empty error is not an error',
	wans.normalise(entryOf('wan', { errors: [ '   ' ] }), 'wan').errorCode, '');
check('and no errors key at all is the empty string rather than null - the value `state` tests the length of',
	wans.normalise(entryOf('wan', {}), 'wan').errorCode, '');

// An address list netifd filled with something unusable is not an address.
check('an address with an impossible mask is skipped',
	wans.normalise(entryOf('wan', { 'ipv4-address': [ { address: '10.0.0.2', mask: 33 } ] }), 'wan').ipv4,
	null);
check('and the first usable one in the list is taken',
	wans.normalise(entryOf('wan', {
		'ipv4-address': [ { address: '', mask: 24 }, { address: '10.0.0.9', mask: 24 } ]
	}), 'wan').ipv4.addr,
	'10.0.0.9');

// And the reply it was handed is not edited, which is what lets one dump be
// read by every instance in a pass.
let handed = entryOf('wan', { proto: 'dhcp' });
wans.normalise(handed, 'wan');
check('the entry it was handed is untouched - one dump is read by every instance in a pass',
	length(keys(handed)), 2);
check('with the two keys it arrived with', join(',', sort(keys(handed))), 'interface,proto');

// =========================================================================
// state: what a surface should call this WAN
// =========================================================================

check('a WAN that is up, addressed, routed and old enough is available',
	wans.state(wanOf('wan', {}), 30), 'available');
check('one that is dialling says so rather than reading as an error',
	wans.state(wanOf('wan', { pending: true }), 30), 'dialing');
check('and dialling is answered even while every other field is good',
	wans.state(wanOf('wan', { pending: true, up: true, uptime: 9000 }), 30), 'dialing');
check('a WAN that is down is an error', wans.state(wanOf('wan', { up: false }), 30), 'error');
check('and one carrying an error code is an error even while it is up',
	wans.state(wanOf('wan', { errorCode: 'PEER_NO_RESPONSE' }), 30), 'error');
check('no address is a warning, not an error', wans.state(wanOf('wan', { ipv4: null }), 30), 'warning');
check('NO ROUTING TABLE IS A WARNING - the reading `api/netifd`-s `table: 0` would lose',
	wans.state(wanOf('wan', { table: null }), 30), 'warning');
check('and a session younger than wan_warn_uptime is a warning',
	wans.state(wanOf('wan', { uptime: 4 }), 30), 'warning');
check('one exactly at the threshold is not', wans.state(wanOf('wan', { uptime: 30 }), 30), 'available');

// =========================================================================
// usable: whether this WAN may be handed to a client
// =========================================================================

check('an available WAN is usable', wans.usable(wanOf('wan', {}), 30), true);
check('a warning is not', wans.usable(wanOf('wan', { uptime: 4 }), 30), false);
check('an error is not', wans.usable(wanOf('wan', { up: false }), 30), false);
check('and one that is dialling is not', wans.usable(wanOf('wan', { pending: true }), 30), false);

// THE [F16] REFUSAL. The WAN below is available on every reading `state()` has;
// the only thing wrong with it is the store it came out of.
let half = wans.store();
wans.setList(half, [ wanOf('wan', {}) ], 'audit');
check('the WAN in a half-read store is available on its own reading',
	wans.state(half.list[0], 30), 'available');
check('AND IS STILL NOT USABLE, because nothing has read the store whole yet',
	wans.usable(half.list[0], 30, half), false);
wans.setComplete(half, true);
check('once the store has been read whole it is usable',
	wans.usable(half.list[0], 30, half), true);
wans.setComplete(half, false);
check('and a store that goes dark again refuses it again',
	wans.usable(half.list[0], 30, half), false);
check('a caller with no store to pass gets the one-WAN answer, which is every caller in 2.5.0',
	wans.usable(half.list[0], 30), true);
check('and something that is not a store is not a refusal either',
	wans.usable(half.list[0], 30, 'complete'), true);

// =========================================================================
// carrierMatches: eth4, eth4.101 and eth4m3 are one carrier
// =========================================================================

check('the carrier itself matches', wans.carrierMatches('eth4', 'eth4'), true);
check('a VLAN of it matches', wans.carrierMatches('eth4.101', 'eth4'), true);
check('a macvlan slot matches', wans.carrierMatches('eth4m3', 'eth4'), true);
check('however many slots there are', wans.carrierMatches('eth4m32', 'eth4'), true);
check('a word that merely starts the same does not', wans.carrierMatches('eth4mesh', 'eth4'), false);
check('nor a slot with no number', wans.carrierMatches('eth4m', 'eth4'), false);
check('nor another port', wans.carrierMatches('eth5m1', 'eth4'), false);

// =========================================================================
// pool: the WANs one instance owns, in netifd's order
// =========================================================================

let list = [
	wanOf('wan1', { device: 'eth4', l3Device: 'pppoe-wan1' }),
	wanOf('wan2', { device: 'eth4.101', l3Device: 'pppoe-wan2' }),
	wanOf('wan3', { device: 'eth4m7', l3Device: 'pppoe-wan3' }),
	wanOf('wan4', { device: 'eth5', l3Device: 'pppoe-wan4' }),
	wanOf('relay', { device: 'eth4', l3Device: 'eth4', proto: 'relay' }),
	wanOf('taken', { device: 'eth4', l3Device: 'eth4' })
];

let owned = wans.pool(list, { lan: 'lan', carrier: 'eth4' }, { taken: true });
let names = [];
for (let one in owned)
	push(names, one.name);

check('the instance owns the carrier, its VLAN and its macvlan slot, in netifd-s order',
	join(',', names), 'wan1,wan2,wan3');
check('a WAN on another port is not its', 'wan4' in names, false);
check('a protocol that cannot carry a client is not a WAN', 'relay' in names, false);
check('and a WAN a one-to-one binding has named is taken away', 'taken' in names, false);
check('the same list without the exclusion hands that one back',
	length(wans.pool(list, { lan: 'lan', carrier: 'eth4' }, {})), 4);
check('an exclusion that is not `true` excludes nothing',
	length(wans.pool(list, { lan: 'lan', carrier: 'eth4' }, { taken: 'yes' })), 4);

// The l3 device is matched too, which is what a PPPoE session is reached by.
check('a WAN whose netdev does not match but whose l3 device does is still owned',
	length(wans.pool([ wanOf('wan1', { device: 'br-lan', l3Device: 'eth4m1' }) ],
		{ lan: 'lan', carrier: 'eth4' }, {})),
	1);

// The instance's own LAN, and loopback, by NAME - not by anything about the
// wire. Both entries below match the carrier and carry a WAN protocol, so the
// only thing keeping them out is the name.
let byName = wans.pool([
	wanOf('lan', { device: 'lo', l3Device: 'lo', proto: 'static' }),
	wanOf('loopback', { device: 'lo', l3Device: 'lo', proto: 'static' }),
	wanOf('other', { device: 'lo', l3Device: 'lo', proto: 'static' })
], { lan: 'lan', carrier: 'lo' }, {});

check('the instance-s own LAN is never in its own pool', length(byName), 1);
check('and neither is loopback', byName[0].name, 'other');

check('a list that is not a list is an empty pool',
	length(wans.pool(null, { lan: 'lan', carrier: 'eth4' }, {})), 0);

// =========================================================================
// the facts store [F16]
// =========================================================================

let st = wans.store();

check('a fresh store has read nothing', length(st.list), 0);
check('and says so', st.complete, false);
check('nothing is sweeping', st.auditing, null);
check('no read has produced it', st.source, null);
check('and netifd has not been seen to go silent', st.blind, null);

wans.setList(st, [ wanOf('wan1', {}), wanOf('wan2', {}) ], 'dump');
check('a fill puts the interfaces in', length(st.list), 2);
check('the same fill indexes the current interface', wans.entry(st, 'wan2').name, 'wan2');
check('and records which read produced them', st.source, 'dump');
check('FILLING IS NOT COMPLETING - a bounded sweep fills every tick and finishes once',
	st.complete, false);

wans.setComplete(st, true);
wans.setList(st, [ wanOf('wan1', {}) ], 'audit');
check('and a later fill does not take completeness away either', st.complete, true);
check('while it does replace the list', length(st.list), 1);
check('replacement removes names absent from the new reading', wans.entry(st, 'wan2'), null);
check('a one-interface fold replaces both views', wans.fold(st, wanOf('wan1', { table: 777 })), true);
check('the index sees the replacement table', wans.entry(st, 'wan1').table, 777);
check('and the list sees the same replacement', st.list[0].table, 777);
check('a nameless fold changes neither view', wans.fold(st, { name: '' }), false);
check('and the source', st.source, 'audit');

let junk = wans.store();
wans.setList(junk, 'nothing', 'dump');
check('a list that is not a list empties the store rather than corrupting it', length(junk.list), 0);
wans.setList(junk, [], 7);
check('and a source that is not a string is no source at all', junk.source, null);

wans.setComplete(st, 'yes');
check('completeness is `true` and nothing else - a string does not set it', st.complete, false);

wans.setAuditing(st, { done: 40, total: 5000 });
check('a sweep under way says how far it has got', st.auditing.done, 40);
check('and out of how many', st.auditing.total, 5000);
wans.setAuditing(st, null);
check('and a sweep that is over is null, not an empty object', st.auditing, null);

wans.setBlind(st, { since: 4, reason: 'netifd did not answer' });
check('what the controller saw of netifd-s silence is carried, not interpreted',
	st.blind.reason, 'netifd did not answer');
wans.setBlind(st, false);
check('and cleared by anything falsy', st.blind, null);

wans.setComplete(st, true);
wans.setAuditing(st, { done: 5000, total: 5000 });
let told = wans.readState(st);
check('the envelope-s `read` is the store-s `complete`, in the word a caller reads',
	told.read, true);
check('and `complete` is said too, so no door has to translate', told.complete, true);
check('the sweep is reported', told.auditing.total, 5000);
check('and the source with it', told.source, 'audit');
wans.setComplete(st, false);
check('a store that has gone dark answers read:false', wans.readState(st).read, false);

// PURITY: asked twice with the same input, answered the same - nothing here
// remembers, and nothing here reads a clock.
let twice = entryOf('wan', { proto: 'pppoe', ip4table: 100, uptime: 7 });
check('normalise is a function of its arguments alone',
	sprintf('%J', wans.normalise(twice, 'wan')), sprintf('%J', wans.normalise(twice, 'wan')));
check('and so is pool', sprintf('%J', wans.pool(list, { lan: 'lan', carrier: 'eth4' }, {})),
	sprintf('%J', wans.pool(list, { lan: 'lan', carrier: 'eth4' }, {})));

check('the facts index is in memory only; readState keeps its existing envelope',
	join(',', sort(keys(wans.readState(wans.store())))), 'auditing,blind,complete,read,source');

report();
