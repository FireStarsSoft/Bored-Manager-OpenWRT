// Whose firewall section is whose, and which pair of zones is already covered.
//
// WHAT THIS ASKS THAT THE END-TO-END PROBES DO NOT. `wanbind-direct.uc` and
// `wanbind-service.uc` drive `prepare.uc` against a uci cursor and a fake bus
// and count what it wrote; they are the parity witnesses and they stay. But
// every one of them has to build a /etc/config/firewall to ask a question
// about a NAME, and a section this daemon may not touch is exactly the one a
// fixture is least likely to have in it. This file asks
// `bm.wanbind.model.forwardings` directly, which is pure: no cursor, no bus, no
// fake is attached anywhere below.
//
// THE FOUR KINDS OF NAME ARE THE POINT. `bmz_<n>` is a numbered pair, `bmd_<id>`
// one per binding, `bmw_<id>_<n>` an instance's - skipped outright, neither
// cover nor sweepable - and `bm[fd]<slot>_<n>` what a module older than 3.4.0
// wrote over SSH, which is NOT cover and is swept once one of ours takes over
// the pair. Getting any of those four wrong takes a forwarding off a router
// that needed it, or leaves a binding bound, verified and dropped by fw4. The
// near-misses are here too - `bmw_x` with no number, `bmd_` with no id,
// `bmd0_1` which is SSH-written and not ours - because a tidier `substr` test
// passes the happy cases and answers all three wrong.
//
// AND THE VERDICT FW4 MAKES IS NOT MADE HERE. `render` arrives on the row. A
// model may not import an api file, fw4's four gates are transcribed once in
// `packages/bm-agent/files/usr/share/ucode/bm/api/firewall_forwardings.uc:138-193`,
// and what is asserted below is that a section which does NOT render covers
// nothing - whatever the reason it does not.

import * as fwd from 'bm.wanbind.model.forwardings';

import { check, report, says } from 'probe';

/** One `config forwarding` as `covered()` is handed it. */
function sectionOf(name, src, dest, render) {
	return { section: name, src: src, dest: dest, render: render };
}

/** A cover's pair keys, sorted, as one string. */
function pairsOf(store) {
	let out = [];

	for (let key in sort(keys(store.pairs)))
		push(out, key + '=' + store.pairs[key].section);

	return join(' ', out);
}

/** The section covering a pair, or '' - never a raise, so that a plant which
 * stops `claim` recording the pair reds HERE rather than taking the probe out. */
function coveringSection(store, src, dest) {
	let one = fwd.coverFor(store, src, dest);

	return (type(one) == 'object') ? one.section : '';
}

/** The section names out of a row or entry list. */
function named(list) {
	let out = [];

	for (let one in list)
		push(out, one.section);

	return join(' ', out);
}

// --------------------------------------------------------------- the codecs

check('a slot is a section name', fwd.pairName(0), 'bmz_0');
check('and so is a big one', fwd.pairName(412), 'bmz_412');
check('and back', fwd.pairIndex('bmz_412'), 412);

// `int('007')` is 7 and not 7 octal - ucode reads a leading zero as decimal.
check('a padded slot is the same slot, which is why a router may not carry both',
	fwd.pairIndex('bmz_007'), 7);
check('the prefix alone claims nothing', fwd.pairIndex('bmz_'), -1);
check('nor does a number too long to be a slot', fwd.pairIndex('bmz_1234567'), -1);
check('nor a name that is not one at all', fwd.pairIndex('cfg01'), -1);
check('nor one of ours of a different kind', fwd.pairIndex('bmd_client7'), -1);
check('and a name shorter than the prefix does not walk off the end',
	fwd.pairIndex('bmz'), -1);
check('a non-string is not a slot either', fwd.pairIndex(412), -1);

check('a pair of zones is one key', fwd.pairKey('lan', 'wan'), 'lan|wan');
check('and two zones nobody named are still a key',
	fwd.pairKey(null, null), '|');

check('a binding section carries its id', fwd.forwardingId('bmd_client7'), 'client7');
check('the prefix alone carries none', fwd.forwardingId('bmd_'), '');
check('and neither does a numbered pair', fwd.forwardingId('bmz_3'), '');

check('an instance forwarding is named for its id and its number',
	fwd.instanceForwardingName('pool1', 0), 'bmw_pool1_0');
check('an id with an underscore of its own is legal',
	fwd.instanceForwardingName('guest_iot', 5), 'bmw_guest_iot_5');
check('an id with a dash in it is not - a section name is built out of this',
	fwd.instanceForwardingName('guest-iot', 0), '');
check('nor is an empty one', fwd.instanceForwardingName('', 0), '');
check('the number stops at the zone limit', fwd.instanceForwardingName('pool1', 32), '');
check('and does not go below zero', fwd.instanceForwardingName('pool1', -1), '');
check('and is an int or nothing', fwd.instanceForwardingName('pool1', '0'), '');

check('and back to the id', fwd.instanceForwardingId('bmw_pool1_0'), 'pool1');
check('splitting at the LAST underscore, because an id may hold one',
	fwd.instanceForwardingId('bmw_guest_iot_5'), 'guest_iot');
check('a name with no number after the id is not an instance section',
	fwd.instanceForwardingId('bmw_pool1'), '');
check('nor is the prefix alone', fwd.instanceForwardingId('bmw_'), '');
check('nor a name whose id is empty', fwd.instanceForwardingId('bmw__0'), '');

// ------------------------------------------------------------------- owns()

check('a numbered pair is ours', fwd.owns('bmz_3'), 'pair');
check('a per-binding section is ours too', fwd.owns('bmd_client7'), 'binding');
check('an instance section is its own kind', fwd.owns('bmw_pool1_0'), 'instance');
check('what the module wrote over SSH for an instance is legacy',
	fwd.owns('bmf0_1'), 'legacy');
check('and for a binding, which is the one a careless test reads as ours',
	fwd.owns('bmd0_1'), 'legacy');
check('a slot number too long is not legacy', fwd.owns('bmf12345_1'), 'foreign');
check('nor is a section number too long', fwd.owns('bmd0_123'), 'foreign');
check('a stock LuCI section is somebody else`s', fwd.owns('cfg01'), 'foreign');
check('and so is bm-pppoe-pool`s', fwd.owns('bmfwd'), 'foreign');
check('an instance prefix with no number reads as somebody else`s',
	fwd.owns('bmw_pool1'), 'foreign');
check('and so does our own prefix with no id', fwd.owns('bmd_'), 'foreign');
check('a name nobody passed is somebody else`s, not a raise', fwd.owns(null), 'foreign');

check('the api takes three words and ours is two of them', fwd.classify('bmz_3'), 'ours');
check('a per-binding section is ours there as well', fwd.classify('bmd_client7'), 'ours');
check('legacy keeps its own word', fwd.classify('bmf0_1'), 'legacy');
check('and an instance has no fourth word to be, so it is foreign there',
	fwd.classify('bmw_pool1_0'), 'foreign');
check('as is everything else', fwd.classify('cfg01'), 'foreign');

// ------------------------------------------------------------ the router

// One of every kind, plus the two that must not count.
let router = [
	sectionOf('cfg01', 'lan', 'wan', true),            // stock LuCI
	sectionOf('bmfwd', 'lan', 'pppoe_pool', true),     // bm-pppoe-pool
	sectionOf('bmz_0', 'lan', 'wan2', true),           // ours, numbered
	sectionOf('bmz_3', 'guest', 'wan2', false),        // ours, switched off by hand
	sectionOf('bmd_b7', 'iot', 'wan3', true),          // ours, per binding
	sectionOf('bmw_pool1_0', 'lan', 'wan4', true),     // an instance's
	sectionOf('bmf0_1', 'lan', 'wan5', true),          // SSH-written, for an instance
	sectionOf('bmd2_11', 'guest', 'wan5', false),      // SSH-written, for a binding
	sectionOf('cfg09', 'dmz', 'wan', false),           // somebody else's, not rendered
	sectionOf('cfg10', '', 'wan', true)                // somebody else's, half written
];

let seen = fwd.covered(router);

check('ours are the rows, and only ours', named(seen.rows), 'bmz_0 bmz_3 bmd_b7');
check('the next slot is past the highest one CLAIMED, rendered or not', seen.next, 4);
check('what the module wrote over SSH is kept apart', named(seen.legacy), 'bmf0_1 bmd2_11');
check('somebody else`s is kept apart too', named(seen.foreign), 'cfg01 bmfwd');

// The task's own sentence: `covered()` counts only rendered sections.
check('four pairs are covered and three are not', length(keys(seen.pairs)), 4);
check('and these are they', pairsOf(seen),
	'iot|wan3=bmd_b7 lan|pppoe_pool=bmfwd lan|wan=cfg01 lan|wan2=bmz_0');
check('one of ours switched off by hand covers nothing',
	exists(seen.pairs, 'guest|wan2'), false);
check('an instance`s section covers nothing either - it goes with the instance',
	exists(seen.pairs, 'lan|wan4'), false);
check('nor does what the module wrote over SSH, which is what makes it sweepable',
	exists(seen.pairs, 'lan|wan5'), false);
check('nor does a section fw4 would skip', exists(seen.pairs, 'dmz|wan'), false);

check('a pair one of ours covers is reported as ours', seen.pairs['lan|wan2'].ours, true);
check('and as a numbered one', seen.pairs['lan|wan2'].legacy, false);
check('a per-binding section is ours and the older shape',
	seen.pairs['iot|wan3'].legacy, true);
check('and still ours', seen.pairs['iot|wan3'].ours, true);
check('somebody else`s is not ours', seen.pairs['lan|wan'].ours, false);

check('a row keeps its slot', seen.rows[0].slot, 0);
check('and a per-binding row has none', seen.rows[2].slot, -1);
check('but it does carry its id', seen.rows[2].id, 'b7');
check('and every row carries fw4`s verdict', seen.rows[1].render, false);

// ---------------------------------------------------- the three-tier order

let both = fwd.covered([
	sectionOf('bmd_b7', 'lan', 'wan', true),
	sectionOf('cfg01', 'lan', 'wan', true),
	sectionOf('bmz_9', 'lan', 'wan', true)
]);

check('a pair covered by all three is reported as the numbered one - which is what makes the other two sweepable',
	both.pairs['lan|wan'].section, 'bmz_9');
check('and the slot is still claimed', both.next, 10);

let ourAndTheirs = fwd.covered([
	sectionOf('cfg01', 'lan', 'wan', true),
	sectionOf('bmd_b7', 'lan', 'wan', true)
]);

check('and with no numbered one, ours still wins over somebody else`s',
	ourAndTheirs.pairs['lan|wan'].section, 'bmd_b7');

let onlyTheirs = fwd.covered([
	sectionOf('cfg01', 'lan', 'wan', true),
	sectionOf('bmz_2', 'lan', 'wan', false)
]);

check('but one of ours that does not render loses to a stranger that does',
	onlyTheirs.pairs['lan|wan'].section, 'cfg01');
check('and the slot it holds is still not handed out again', onlyTheirs.next, 3);

// ------------------------------------------------------- what does not count

let halves = fwd.covered([
	sectionOf('cfg20', 'lan', '', true),
	sectionOf('cfg21', '', 'wan', true),
	sectionOf('bmf1_1', 'lan', '', true),
	sectionOf('bmf1_2', '', 'wan', true)
]);

check('a stranger with only one end named is not cover', length(halves.foreign), 0);
check('and half an SSH-written section is not swept either', length(halves.legacy), 0);

let nothing = fwd.covered([]);
check('an empty router covers nothing', length(keys(nothing.pairs)), 0);
check('and starts at slot zero', nothing.next, 0);

// A row that is not an object is DROPPED, and NEITHER SHAPE BELOW HAS A TEETH
// CASE - which is said here rather than left for somebody to find a green one
// and believe it. Remove the guard and an ARRAY row still changes nothing:
// `list.section` is null in ucode, so the row reads as an unnamed foreign
// section and the src/dest test drops it anyway. Remove it and a STRING row
// RAISES (`left-hand side expression is not an array or object`), and a probe
// that raises says nothing about which line was removed. Both are asserted
// because both are real - one must not be counted, the other must not take the
// daemon down - and both are honestly unplantable. D305.
let junk = fwd.covered([ [ 'bmz_1', 'lan', 'wan' ], 'bmz_1', sectionOf('bmz_1', 'lan', 'wan', true) ]);
check('a row that is not an object is dropped rather than read', length(junk.rows), 1);
check('and the one beside it is read', junk.next, 2);
check('and nothing that is not a section reaches the foreign list', length(junk.foreign), 0);

check('a list that is not one is an empty cover', length(fwd.covered(null).rows), 0);
check('and a string is not a list of sections', length(fwd.covered('bmz_1').rows), 0);

// A section of ours with neither zone named claims the empty key. Faithful to
// 2.5.0 and unreachable from `prepareMany`, which refuses a binding whose zones
// it could not name long before it asks about cover.
check('one of ours with no zones at all still claims a key',
	exists(fwd.covered([ sectionOf('bmz_1', '', '', true) ]).pairs, '|'), true);

// ------------------------------------------------------ coverFor and claim

let live = fwd.covered(router);

check('a covered pair is found', fwd.coverFor(live, 'lan', 'wan').section, 'cfg01');
check('an uncovered one is null', fwd.coverFor(live, 'guest', 'wan2'), null);
check('a cover that is not one answers null too', fwd.coverFor(null, 'lan', 'wan'), null);

check('claiming a pair takes the next slot', fwd.claim(live, 'guest', 'wan2'), 'bmz_4');
check('and the pair is covered from that moment', coveringSection(live, 'guest', 'wan2'), 'bmz_4');
check('by one of ours', fwd.coverFor(live, 'guest', 'wan2').ours, true);
check('numbered rather than the older shape', fwd.coverFor(live, 'guest', 'wan2').legacy, false);
check('and the slot after it is the next one', live.next, 5);
check('so a second pair in the same batch is a different section',
	fwd.claim(live, 'dmz', 'wan9'), 'bmz_5');

// The store is updated in place BECAUSE one walk of the firewall serves a whole
// batch: two bindings wanting one pair must write it once, and a copy per item
// would hand the second a cover that had never heard of the first.
let batch = fwd.covered([]);
fwd.claim(batch, 'lan', 'wan');
check('so the second binding across a pair finds it already covered',
	coveringSection(batch, 'lan', 'wan'), 'bmz_0');
check('and nothing writes a second section over the first', batch.next, 1);

// -------------------------------------------------- the caller`s list is safe

let caller = [ sectionOf('bmz_0', 'lan', 'wan', true) ];
let before = sprintf('%J', caller);
fwd.covered(caller);
check('reading a router does not rewrite the list it was handed',
	sprintf('%J', caller), before);

// ------------------------------------------------------ the three refusals

check('a binding that is not usable has nothing to prepare',
	fwd.usableRefusal({ id: 'b1', usable: false }).reason,
	'this binding is not usable, so there is nothing to prepare for it');
check('and the refusal names it', fwd.usableRefusal({ id: 'b1', usable: false }).id, 'b1');
check('usable has to be TRUE and not merely truthy',
	fwd.usableRefusal({ id: 'b1', usable: 1 }) !== null, true);
check('a usable one is not refused', fwd.usableRefusal({ id: 'b1', usable: true }), null);
check('and something that is not an item at all is refused without a name',
	fwd.usableRefusal('b1').id, '');

let view = {
	wan2: { role: 'wan', zone: 'wan' },
	lan: { role: 'lan', zone: 'lan', cidr: '10.0.0.0/24',
		lanEvidence: [ 'it serves DHCP', 'it has no gateway' ] },
	iot: { role: 'lan', zone: 'guest', cidr: '10.9.0.0/24', lanEvidence: [ 'it serves DHCP' ] },
	unzoned: { role: 'wan', zone: '' }
};

check('a binding whose wan is one of this router own LANs is refused',
	fwd.lanRoleRefusal({ id: 'b1', wan: 'lan', lan: 'iot' }, view).reason,
	'lan is one of this router own LANs, because it serves DHCP and it has no gateway - nothing will be written for a binding that leaves by the network it is already on');
check('and the refusal names the binding', fwd.lanRoleRefusal({ id: 'b1', wan: 'lan' }, view).id, 'b1');
check('a wan that is a wan is not refused',
	fwd.lanRoleRefusal({ id: 'b1', wan: 'wan2' }, view), null);
check('and a wan nothing has a verdict about is not refused here either',
	fwd.lanRoleRefusal({ id: 'b1', wan: 'wan9' }, view), null);
check('nor is one whose verdict is not a verdict',
	fwd.lanRoleRefusal({ id: 'b1', wan: 'wan2' }, { wan2: 'lan' }), null);

// ------------------------------------------------------------- the zone pair

check('a binding with no lan has no source zone',
	fwd.zonePair({ id: 'b1', wan: 'wan2', lan: '', label: '10.0.0.7' }, view).reason,
	'no lan is set on this binding and the router could not work one out from 10.0.0.7, so there is no source zone to write a forwarding from');
check('and it is a refusal', fwd.zonePair({ id: 'b1', wan: 'wan2', lan: '' }, view).ok, false);

check('a lan in no firewall zone is named as such',
	fwd.zonePair({ id: 'b1', wan: 'wan2', lan: 'nowhere' }, view).reason,
	'nowhere is in no firewall zone and wan2 is in zone wan, and a forwarding needs both');
check('and so is a wan in none',
	fwd.zonePair({ id: 'b1', wan: 'unzoned', lan: 'lan' }, view).reason,
	'lan is in zone lan and unzoned is in no firewall zone, and a forwarding needs both');
check('a zone that is empty text is no zone at all',
	fwd.zonePair({ id: 'b1', wan: 'unzoned', lan: 'lan' }, view).ok, false);

let pair = fwd.zonePair({ id: 'b1', wan: 'wan2', lan: 'lan' }, view);
check('both ends in a zone is a pair', pair.ok, true);
check('from the lan`s zone', pair.src, 'lan');
check('to the wan`s', pair.dest, 'wan');
check('and it is not the same zone twice', pair.same, false);

let inside = fwd.zonePair({ id: 'b2', wan: 'wan2', lan: 'lan' },
	{ wan2: { role: 'wan', zone: 'lan' }, lan: { role: 'lan', zone: 'lan' } });
check('both ends in ONE zone is ok with nothing to write - fw4 has no forwarding for it',
	inside.ok, true);
check('and says it is the same zone twice rather than a pair to write', inside.same, true);

check('a view that is not one refuses rather than raises',
	fwd.zonePair({ id: 'b1', wan: 'wan2', lan: 'lan' }, null).ok, false);
says('and names both ends as unzoned',
	fwd.zonePair({ id: 'b1', wan: 'wan2', lan: 'lan' }, null).reason,
	/lan is in no firewall zone and wan2 is in no firewall zone/);

report();
