// One pass over the one-to-one bindings, asked directly and with nothing
// attached.
//
// WHAT THIS ASKS THAT `wanbind-direct.uc` DOES NOT. That probe is the parity
// witness: it drives `bm.wanbind.direct.plan` through the flat file, which opens
// a UCI cursor at load and reaches netlink, netifd and the lease file, and every
// sentence it asserted before T56 it still asserts. This one imports
// `bm.wanbind.model.direct_plan` and `bm.wanbind.model.direct_resolve` and hands
// them objects written out here, so it can see what the end-to-end road cannot:
//
//   THAT THEY ARE PURE. No fake, no bus, no cursor, no clock, no netlink is
//   attached in this file. A reader that reached for one would raise here.
//   THAT `resolveAddress` FREEZES ON AN UNREADABLE LEASE FILE. `null` leases is
//   not an empty LAN: read that way, the release grace starts on every MAC
//   binding on the router because dnsmasq was restarting, and two minutes later
//   takes all of them off their WANs at once. Asserted as three separate clock
//   readings rather than as "something happened".
//   THAT `hold` WITH NO TABLE TO PARK IN FREEZES THE PRIORITY rather than
//   removing the rule. Removing it is `fallback` wearing the name of `hold`,
//   which is the exact substitution the feature exists to deny - and it is
//   invisible end to end, because both answers write nothing that pass.
//   THAT A GROUP THAT MATCHES EXACTLY IS LEFT ALONE. `ip rule add` stacks
//   rather than replaces, so the diff compares whole priority groups; a settled
//   router writing one delete and one add per pass is a held binding whose rule
//   is momentarily absent every cycle.
//
// NO CLOCK ANYWHERE. `now` is a number handed in, which is what lets the same
// fixture answer the same way on the tenth run.

import * as resolve from 'bm.wanbind.model.direct_resolve';
import * as planner from 'bm.wanbind.model.direct_plan';

import { check, report, says } from 'probe';

/** One `config direct` record, as `bm.wanbind.config` reads one out of the file. */
function bindingOf(id, extra) {
	let one = {
		id: id,
		name: id,
		enabled: true,
		ip: '192.0.2.40',
		mac: '',
		wan: 'WAN0',
		lan: 'lan',
		whenDown: 'hold',
		pref: 19000,
		table: 10000,
		reason: null,
		usable: true,
		blame: ''
	};

	for (let key in extra)
		one[key] = extra[key];

	one.targetKind = length(one.mac) ? 'mac' : 'ip';
	one.target = length(one.mac) ? { kind: 'mac', mac: one.mac } : { kind: 'ip', ip: one.ip };
	one.label = length(one.mac) ? one.mac : one.ip;

	return one;
}

/** One normalised interface, the shape `bm.wanbind.model.wans.normalise` makes. */
function wanOf(name, extra) {
	let one = {
		name: name,
		proto: 'dhcp',
		device: name,
		l3Device: name,
		up: true,
		pending: false,
		ipv4: { addr: '203.0.113.10', mask: 24 },
		uptime: 900,
		errorCode: '',
		table: 10000
	};

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

/** One classifier verdict. */
function verdictOf(name, role, cidr, extra) {
	let one = {
		name: name,
		role: role,
		cidr: cidr,
		device: name,
		zone: (role == 'lan') ? 'lan' : 'wan',
		zoneMasquerades: (role != 'lan'),
		lanEvidence: [],
		uplinkEvidence: []
	};

	for (let key in extra)
		one[key] = extra[key];

	return one;
}

let view = {
	byName: {
		lan: verdictOf('lan', 'lan', '192.0.2.0/24', { lanEvidence: [ 'it hands out DHCP leases' ] }),
		guest: verdictOf('guest', 'lan', '198.51.100.0/24', { zone: 'guest' }),
		WAN0: verdictOf('WAN0', 'uplink', '203.0.113.0/24',
			{ uplinkEvidence: [ 'the default route leaves by it' ] }),
		WAN1: verdictOf('WAN1', 'uplink', '203.0.113.128/25', { zone: 'wan' })
	}
};

const POLICY = { base: 19000, top: 19999, warnUptime: 5, releaseGrace: 120 };

function planOf(extra) {
	let input = {
		now: 1000,
		bindings: [ bindingOf('desk', {}) ],
		ifaces: [ wanOf('WAN0', {}) ],
		view: view,
		leases: {},
		rules: [],
		hold: { table: 253, reason: null, shared: false },
		forwardings: { pairs: { 'lan|wan': true } },
		memory: {},
		policy: POLICY
	};

	for (let key in extra)
		input[key] = extra[key];

	return planner.plan(input);
}

// =========================================================================
// resolveAddress: which address this pass writes the rule for
// =========================================================================

let ipTarget = bindingOf('desk', {});

check('an IP target is its own answer and is never missing',
	resolve.resolveAddress(ipTarget, {}, null, 1000, 120).ip, '192.0.2.40');
check('even when the lease file could not be read at all',
	resolve.resolveAddress(ipTarget, null, null, 1000, 120).ip, '192.0.2.40');

let macTarget = bindingOf('roam', { ip: '', mac: 'aa:bb:cc:dd:ee:01' });

check('a MAC target reads the address out of the leases',
	resolve.resolveAddress(macTarget, { 'aa:bb:cc:dd:ee:01': { ip: '192.0.2.55' } }, null, 1000, 120).ip,
	'192.0.2.55');
check('and a lease whose address is not one is no lease at all',
	resolve.resolveAddress(macTarget, { 'aa:bb:cc:dd:ee:01': { ip: '192.0.2' } }, null, 1000, 120).ip, '');

// The distinction with teeth: a lease file that could not be read is not an
// empty LAN. Read as "the device is gone", the grace starts on every MAC
// binding on the router at once because dnsmasq was restarting.
let remembered = { ip: '192.0.2.55', missingSince: 0 };

let unread = resolve.resolveAddress(macTarget, null, remembered, 5000, 120);
check('an unreadable lease file keeps the address it had', unread.ip, '192.0.2.55');
check('and does not start the clock', unread.missingSince, 0);

let gone = resolve.resolveAddress(macTarget, {}, remembered, 5000, 120);
check('an EMPTY lease table does start it', gone.missingSince, 5000);
check('while keeping the address for now', gone.ip, '192.0.2.55');

check('the address survives one second short of the grace',
	resolve.resolveAddress(macTarget, {}, { ip: '192.0.2.55', missingSince: 5000 }, 5119, 120).ip,
	'192.0.2.55');
check('and is given up at the grace exactly',
	resolve.resolveAddress(macTarget, {}, { ip: '192.0.2.55', missingSince: 5000 }, 5120, 120).ip, '');
check('a device that comes back before then clears the clock',
	resolve.resolveAddress(macTarget, { 'aa:bb:cc:dd:ee:01': { ip: '192.0.2.56' } },
		{ ip: '192.0.2.55', missingSince: 5000 }, 5100, 120).missingSince, 0);
check('at the address it came back on',
	resolve.resolveAddress(macTarget, { 'aa:bb:cc:dd:ee:01': { ip: '192.0.2.56' } },
		{ ip: '192.0.2.55', missingSince: 5000 }, 5100, 120).ip, '192.0.2.56');

// =========================================================================
// readWan: whether this binding's WAN can carry an address, and why not
// =========================================================================

let known = bindingOf('desk', {});

check('a WAN netifd knows nothing about carries nothing',
	resolve.readWan(known, null, null, 5).usable, false);
says('and says what to give it instead',
	resolve.readWan(known, null, null, 5).reason, /the name of a section in \/etc\/config\/network/);

// The interesting refusal: netifd reports it up, addressed and healthy, and a
// rule pointing into it would send the address back into the network it is
// already on while every row read `bound`.
let ownLan = resolve.readWan(bindingOf('desk', { wan: 'lan' }), wanOf('lan', {}),
	view.byName.lan, 5);
check('a WAN that is really one of this router\'s own LANs carries nothing', ownLan.usable, false);
says('named by the evidence that settled it', ownLan.reason, /it hands out DHCP leases/);

// And only a DECISIVE answer blocks. `unclear` means the router could not be
// read either way, and refusing on that breaks bindings on routers this file
// has no argument with.
check('an interface the router cannot place either way is not refused',
	resolve.readWan(bindingOf('desk', { wan: 'WAN1' }), wanOf('WAN1', {}),
		verdictOf('WAN1', 'unclear', '203.0.113.128/25', {}), 5).usable, true);

// The table comes from netifd and not from the section's stamped number: the
// stamped one is what netifd will use after the next reload, and a rule
// pointing at it falls through to main while the row reads bound.
check('the table is the one netifd is using now',
	resolve.readWan(known, wanOf('WAN0', { table: 10007 }), view.byName.WAN0, 5).table, 10007);
check('a WAN putting its routes in main carries nothing',
	resolve.readWan(known, wanOf('WAN0', { table: null }), view.byName.WAN0, 5).usable, false);
check('and that refusal reports no table at all',
	resolve.readWan(known, wanOf('WAN0', { table: null }), view.byName.WAN0, 5).table, 0);

let young = resolve.readWan(known, wanOf('WAN0', { uptime: 2 }), view.byName.WAN0, 5);
check('a session two seconds old is not aimed at yet', young.usable, false);
check('but its table is still reported, because the number is not what is wrong',
	young.table, 10000);

// =========================================================================
// desiredRuleFor: the rule a state asks for, and the two that ask for none
// =========================================================================

check('a binding with no address asks for no rule',
	resolve.desiredRuleFor(known, 'bound', '', 10000, 253), null);

let bound = resolve.desiredRuleFor(known, 'bound', '192.0.2.40', 10007, 253);
check('bound points at the table netifd is using', bound.table, 10007);
check('at the priority the section is stamped with', bound.pref, 19000);
check('for the address this pass resolved', bound.ip, '192.0.2.40');

check('held points at the hold table',
	resolve.desiredRuleFor(known, 'held', '192.0.2.40', 10000, 253).table, 253);

// `fallback` writes a rule rather than nothing at all, and that is the whole of
// the difference between it and a bug: no rule falls through to an instance's
// fail-closed catch-all, which never lifts a bound address back out.
let fell = resolve.desiredRuleFor(bindingOf('desk', { whenDown: 'fallback' }),
	'fallback', '192.0.2.40', 0, 253);
check('fallback writes a rule at the main table', fell.table, 254);
check('and says which of the three it is', fell.mode, 'fallback');

// Read through a guard rather than off the answer directly: a `stranded` that
// asks for NO rule is the failure this pair is here to catch, and dereferencing
// the null it would return raises instead of reddening - a probe that raises
// says nothing about which of its questions was wrong.
let strandedHold = resolve.desiredRuleFor(known, 'stranded', '192.0.2.40', 0, 253);
let strandedFall = resolve.desiredRuleFor(bindingOf('desk', { whenDown: 'fallback' }),
	'stranded', '192.0.2.40', 0, 253);

check('stranded takes its owner\'s answer for a WAN it cannot use - hold',
	strandedHold ? strandedHold.table : 0, 253);
check('and fallback', strandedFall ? strandedFall.table : 0, 254);

// A hold on a router with no table to park in. The caller freezes the priority
// rather than reading this null as "no rule wanted".
check('a hold with nowhere to park asks for no rule',
	resolve.desiredRuleFor(known, 'held', '192.0.2.40', 10000, null), null);

// `shadowed` is the one down state that genuinely writes nothing: another
// binding already holds the address at a lower priority, so a rule here would
// either be beaten by it or quietly steal the address from it.
check('shadowed writes nothing', resolve.desiredRuleFor(known, 'shadowed', '192.0.2.40', 10000, 253), null);
check('and so does waiting', resolve.desiredRuleFor(known, 'waiting', '192.0.2.40', 10000, 253), null);
check('and refused', resolve.desiredRuleFor(known, 'refused', '192.0.2.40', 10000, 253), null);
check('and disabled', resolve.desiredRuleFor(known, 'disabled', '192.0.2.40', 10000, 253), null);

// =========================================================================
// transitionEvents: what syslog says, and what it says nothing about
// =========================================================================

let entry = { state: 'bound', ip: '192.0.2.40', reason: '', shadowedBy: '' };

check('the first time a binding is seen, nothing is said',
	length(resolve.transitionEvents(known, null, entry, 253, 1000)), 0);
check('and a state that did not change says nothing either',
	length(resolve.transitionEvents(known, { state: 'bound', ip: '192.0.2.40' }, entry, 253, 1000)), 0);

let moved = resolve.transitionEvents(known, { state: 'bound', ip: '192.0.2.39' }, entry, 253, 1000);
check('an address that moved under a still-bound binding is one event', length(moved), 1);
check('stamped with the moment it was noticed', moved[0].t, 1000);
says('and reads as a follow', moved[0].text, /followed .* from 192\.0\.2\.39 to 192\.0\.2\.40/);

let held = resolve.transitionEvents(known, { state: 'bound' },
	{ state: 'held', ip: '192.0.2.40', reason: 'WAN0 is down', shadowedBy: '' }, 253, 1000);
says('a hold names the table it is parked on', held[0].text, /parked on table 253/);

let nowhere = resolve.transitionEvents(known, { state: 'bound' },
	{ state: 'held', ip: '192.0.2.40', reason: 'WAN0 is down', shadowedBy: '' }, null, 1000);
says('and a hold with nowhere to park says the rule was left as it was',
	nowhere[0].text, /left exactly as it was/);

// =========================================================================
// plan: the whole pass
// =========================================================================

let settled = planOf({});

check('a healthy binding is bound', settled.rows[0].state, 'bound');
check('with one rule wanted', length(settled.desired), 1);
check('at the table netifd is using', settled.desired[0].table, 10000);
check('and it is written, because the router carries none', length(settled.add), 1);
check('the wanted rule is written as a single host', settled.add[0].cidr, '192.0.2.40/32');
check('and nothing is removed', length(settled.remove), 0);
check('the row carries the LAN the section names', settled.rows[0].lan, 'lan');
check('and says nobody worked it out', settled.rows[0].lanInferred, false);
check('the forwarding pair is covered', settled.rows[0].forwarding, 'ok');
check('so nothing is owed', settled.rows[0].needsForwarding, false);

// A settled router writes nothing at all. The group that matches exactly is
// left alone - which is the whole reason the diff compares priority groups
// rather than single rules, because `ip rule add` stacks rather than replaces.
let quiet = planOf({ rules: [ { pref: 19000, cidr: '192.0.2.40/32', table: 10000 } ] });
check('a router already carrying the rule is written nothing', length(quiet.add), 0);
check('and nothing is taken off it', length(quiet.remove), 0);

// A group that differs at all is emptied before it is rewritten, both sides
// together, because two rules at one priority is a state the kernel allows and
// nothing here wants.
let stacked = planOf({ rules: [
	{ pref: 19000, cidr: '192.0.2.40/32', table: 10000 },
	{ pref: 19000, cidr: '192.0.2.40/32', table: 254 }
] });
check('a priority carrying two rules is emptied', length(stacked.remove), 2);
check('and rewritten', length(stacked.add), 1);

// The stamped half of the band. `desired` is built from each section's own
// number, which never moves; reading the router back from the live band alone
// meant that after any edit of `direct_pref_base` the two disagreed about every
// binding and each emitted a delete and an add on every pass for ever.
let moved2 = planOf({
	bindings: [ bindingOf('desk', { pref: 18500 }) ],
	rules: [ { pref: 18500, cidr: '192.0.2.40/32', table: 10000 } ]
});
check('a rule at a priority outside today\'s band but stamped on a section is recognised',
	length(moved2.remove), 0);
check('and not rewritten', length(moved2.add), 0);
check('the priority is claimed whatever the band says', moved2.stamped['18500'], true);

// A rule inside the band that no section claims is this pass's to remove: it is
// what a deleted binding leaves behind.
let orphan = planOf({ rules: [ { pref: 19500, cidr: '192.0.2.99/32', table: 10000 } ] });
check('a rule in the band that no section claims comes off', length(orphan.remove), 1);
check('at the priority it was found on', orphan.remove[0].pref, 19500);

// A rule outside the band and outside every stamped number belongs to the
// instance half, to another tool or to nobody, and this pass never deletes what
// it did not put there.
let foreign = planOf({ rules: [ { pref: 20500, cidr: '192.0.2.99/32', table: 10000 } ] });
check('a rule outside both is left alone', length(foreign.remove), 0);

// The hold with nowhere to park, which is invisible end to end because both
// answers write nothing this pass. Frozen out of BOTH sides of the diff: taking
// the rule away is the leak, and writing a new one has no table to point at.
let frozen = planOf({
	ifaces: [ wanOf('WAN0', { up: false }) ],
	hold: { table: null, reason: 'no hold table on this router', shared: false },
	rules: [ { pref: 19000, cidr: '192.0.2.40/32', table: 10000 } ]
});
check('the binding is held', frozen.rows[0].state, 'held');
check('the priority is frozen', frozen.frozen['19000'], true);
check('the rule already there is not taken off', length(frozen.remove), 0);
check('and no new one is written', length(frozen.add), 0);
check('the pass says a hold was wanted', frozen.holdWanted, true);

// The same binding on a router that HAS a hold table: re-pointed, not removed.
let parked = planOf({
	ifaces: [ wanOf('WAN0', { up: false }) ],
	rules: [ { pref: 19000, cidr: '192.0.2.40/32', table: 10000 } ]
});
check('with a hold table the rule is re-pointed', length(parked.add), 1);
check('at the unreachable table', parked.add[0].table, 253);
check('and the old one comes off first', length(parked.remove), 1);

// Two bindings following one address. The lower-numbered rule decides, so the
// higher one writes nothing at all rather than being beaten by it or - at a
// lower number still - quietly stealing the address.
let contested = planOf({ bindings: [
	bindingOf('second', { pref: 19100 }),
	bindingOf('first', { pref: 19000 })
] });
check('the lower priority keeps the address', contested.rows[0].state, 'bound');
check('and is read first whatever order the file had', contested.rows[0].id, 'first');
check('the other is shadowed', contested.rows[1].state, 'shadowed');
check('naming who holds it', contested.rows[1].shadowedBy, 'first');
check('and writes no rule', length(contested.desired), 1);

// A disabled binding claims no address - which is exactly what being switched
// off says about one.
let off = planOf({ bindings: [
	bindingOf('second', { pref: 19100 }),
	bindingOf('first', { pref: 19000, enabled: false })
] });
check('a switched-off binding claims nothing', off.rows[1].state, 'bound');
check('while it is itself disabled', off.rows[0].state, 'disabled');

// A device that moved off the LAN its section names. Asked ahead of the WAN's
// own health on purpose: either answer writes the same rule, so the ordering
// only decides which sentence somebody reads.
let strayed = planOf({ bindings: [ bindingOf('desk', { ip: '198.51.100.7' }) ] });
check('an address outside the LAN its section names is stranded', strayed.rows[0].state, 'stranded');
says('naming the subnet it is not in', strayed.rows[0].reason, /outside lan \(192\.0\.2\.0\/24\)/);

// A LAN with no CIDR this pass is not an answer. It may simply be missing from
// a short interface dump, and reading that absence as "the device has moved"
// would strand every binding on the router over one bad sample.
let blind = planOf({ view: { byName: { WAN0: view.byName.WAN0 } } });
check('a pass that cannot place the LAN does not strand anything', blind.rows[0].state, 'bound');

// A section with no `option lan` gets the LAN worked out here, every pass, from
// the address the rule is actually written for.
let worked = planOf({ bindings: [ bindingOf('desk', { lan: '' }) ] });
check('a binding with no LAN has one worked out from its address', worked.rows[0].lan, 'lan');
check('and the row says the router worked it out', worked.rows[0].lanInferred, true);

// Which is only ever done against a LAN the section does NOT name: a worked-out
// one holds the address by construction, so asking whether it strayed would be
// asking whether an answer equals itself.
let workedElsewhere = planOf({ bindings: [ bindingOf('desk', { lan: '', ip: '198.51.100.7' }) ] });
check('an address placed by the router is never stranded from the LAN that placed it',
	workedElsewhere.rows[0].state, 'bound');
check('on the LAN that actually holds it', workedElsewhere.rows[0].lan, 'guest');

// The two writes `prepare()` makes, asked as questions a surface can show.
let unpaired = planOf({ forwardings: { pairs: {} } });
check('a pair with no forwarding is missing', unpaired.rows[0].forwarding, 'missing');
check('and the row says one is owed', unpaired.rows[0].needsForwarding, true);

let written = planOf({ forwardings: { pairs: { 'lan|wan': true } }, firewallOwed: true });
check('a pair in the file with fw4 not reloaded since is its own answer',
	written.rows[0].forwarding, 'written');

let sameZone = planOf({
	bindings: [ bindingOf('desk', { wan: 'WAN1', lan: 'lan' }) ],
	ifaces: [ wanOf('WAN1', {}) ],
	view: { byName: {
		lan: verdictOf('lan', 'lan', '192.0.2.0/24', { zone: 'wan' }),
		WAN1: verdictOf('WAN1', 'uplink', '203.0.113.128/25', { zone: 'wan' })
	} }
});
check('both ends in one zone needs no forwarding at all', sameZone.rows[0].forwarding, 'same-zone');
check('and nothing is owed for it', sameZone.rows[0].needsForwarding, false);

// A WAN whose stamped table netifd has not read yet: the row says so, and the
// rule points at what netifd is doing NOW rather than at the number in UCI.
let untabled = planOf({ ifaces: [ wanOf('WAN0', { table: null }) ] });
check('a WAN with no table of its own cannot carry the binding', untabled.rows[0].state, 'held');
check('and the row asks for the option to be written', untabled.rows[0].needsTable, true);
check('while still reporting the number the section carries', untabled.rows[0].stampedTable, 10000);

// A refused section is still planned for, because its rule is exactly the one
// that has to come off - and its priority is still claimed, so the pass can see
// a rule written under a band the settings have since moved away from.
let refused = planOf({
	bindings: [ bindingOf('desk', { usable: false, reason: 'pref 19000 is already taken by binding other' }) ],
	rules: [ { pref: 19000, cidr: '192.0.2.40/32', table: 10000 } ]
});
check('a refused binding is refused', refused.rows[0].state, 'refused');
check('carrying the reader\'s own sentence', refused.rows[0].reason,
	'pref 19000 is already taken by binding other');
check('its priority is still claimed', refused.stamped['19000'], true);
check('and the rule under it comes off', length(refused.remove), 1);

// The memory a pass hands the next one. `since` is when the state was entered
// and not when it was last seen, which is what makes an error timer mean
// anything.
let first = planOf({ now: 1000 });
let later = planOf({ now: 4000, memory: first.memory });
check('a state that did not change keeps the moment it was entered',
	later.memory.desk.since, 1000);

let changed = planOf({ now: 4000, memory: first.memory, ifaces: [ wanOf('WAN0', { up: false }) ] });
check('and a state that did changes it', changed.memory.desk.since, 4000);
check('with one event to say so', length(changed.events), 1);

report();
