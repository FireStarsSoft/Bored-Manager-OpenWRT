// The pool gate, asked directly - no cursor, no router, no daemon.
//
// `record.check(spec, previous, facts)` is `pppoe/config.uc:905-1507` split by
// which fact each check reads. This file is the golden-vector probe for it:
// every sentence below is one `packages/ci/probes/pool-lifecycle.uc` already
// asserts of the shipped daemon end to end, asked here of the rules alone with
// the facts handed in as plain data.
//
// WHY BOTH. `pool-lifecycle.uc` proves the daemon still answers what it always
// answered; it cannot easily prove WHY, because every fact it sets has to be
// spelled as a uci write and read back through three layers. This file can put
// the router in a state no fixture could - a binding stamped with a number no
// interface carries, a carrier list that could not be read at all, a stored
// pool whose table base already overlapped the binder's band before this
// release existed - and read the answer straight out. Between them: the daemon
// still behaves, and the rule is the reason.
//
// THE ONE CASE THAT ONLY THIS FILE ASKS is `moving` (D-T45). A pool whose
// window ALREADY meets bm-wanbind's band is a warning; the same overlap
// arriving in this call is an error. Judged on the value alone - which is what
// a gate that cannot see `previous` would do - every later edit of a pool
// upgraded from 2.4.x was refused for ever, over a number nobody had touched.
// Both directions are asserted below.

import { fromSpec, check as gate } from 'bm.pppoe.model.record';
import { check, says, report } from 'probe';

/** A record out of the flat spec every surface sends. The clock is fixed: a
 * model reads none, and nothing here depends on when it ran. */
function rec(id, spec) {
	return fromSpec(id, spec, 1757000000);
}

/** The facts of a router that has nothing on it, with `extra` folded over. */
function facts(extra) {
	let out = {
		creating: false,
		taken: {},
		devices: null,
		sections: null,
		liveUp: {},
		others: [],
		macvlanReady: null,
		router: {},
		wanTableBase: null,
		bindings: [],
		ip4tables: []
	};

	for (let key in (type(extra) == 'object') ? extra : {})
		out[key] = extra[key];

	return out;
}

/** Whether any finding of that level carries the needle in its label. */
function hasFinding(answer, level, needle) {
	for (let one in answer.findings) {
		if (one.level == level && index(one.label, needle) >= 0)
			return true;
	}

	return false;
}

/** The first finding whose label carries the needle, or an empty row. */
function findingOf(answer, needle) {
	for (let one in answer.findings) {
		if (index(one.label, needle) >= 0)
			return one;
	}

	return { level: '', label: '', detail: '' };
}

/** How many findings carry the needle. */
function countOf(answer, needle) {
	let n = 0;

	for (let one in answer.findings) {
		if (index(one.label, needle) >= 0)
			n++;
	}

	return n;
}

// The pool already on this router, which every cross-pool case is judged
// against: prefix fpt on eth1, VLANs 101-103, tables 10101-10103.
let fpt1 = rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	username: 'u@isp', password: 'pw', table_base: 10000,
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 } ]
});

let onRouter = facts({ others: [ fpt1 ] });

// ------------------------------------------------------------------- identity

let free = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, facts({ creating: true, taken: { fpt1: true }, others: [ fpt1 ] }));

check('a name nothing holds is free', free.ok, true);

let held = gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, facts({ creating: true, taken: { fpt1: true }, others: [] }));

check('a name this router already has is not', held.ok, false);
says('and the refusal names it', findingOf(held, 'already has a pool').label, /called fpt1/);

// The id is only asked about when CREATING. `pool_set` on a stored pool passes
// its own id in, and a gate that refused it would refuse every edit there is.
let edited = gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	username: 'x@isp', password: 'x', table_base: 10000, members: [ { vlan: 101 } ]
}), fpt1, facts({ taken: { fpt1: true } }));

check('editing a stored pool is not refused for its own name', edited.ok, true);

says('a junk id is refused by shape', findingOf(gate(rec('Fpt 1', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x', password: 'x', members: [ { vlan: 1 } ]
}), null, facts()), 'Pool id').label, /1 to 31 lowercase/);

// --------------------------------------------------------------------- prefix

let clash = gate(rec('fpt2', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, onRouter);

check('a shared prefix is refused', clash.ok, false);
check('and names the pool holding it',
	hasFinding(clash, 'error', 'already uses the prefix fpt'), true);

// One prefix STARTING another derives names that could belong to either, and
// fw4 turns `pppoe-fpt+` into a wildcard that claims the longer prefix's
// sessions too. In one zone that is harmless and said once; across two zones it
// is a member of one pool masquerading through the other's.
let longer = gate(rec('fpt2', {
	mode: 'multi', prefix: 'fptx', carrier: 'eth1', zone: 'other',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, onRouter);

check('a prefix that starts another is refused across zones', longer.ok, false);
says('and the sentence names both prefixes',
	findingOf(longer, 'starts the prefix').label, /fpt starts the prefix fptx/);

let sameZone = gate(rec('fpt2', {
	mode: 'multi', prefix: 'fptx', carrier: 'eth1', zone: 'bmwanpool',
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, onRouter);

check('inside one zone the wildcards overlap harmlessly', sameZone.ok, true);
check('and it is said once, as information',
	findingOf(sameZone, 'starts the prefix').level, 'info');

// ----------------------------------------------------------------------- zone
//
// fw4 reads no name that starts with a digit, and `api/firewall.ensureZone`
// writes none. Accepted here, such a pool would dial and have no firewall zone.
function zoned(name) {
	return gate(rec('fpt9', {
		mode: 'multi', prefix: 'fpn', carrier: 'eth1', zone: name,
		username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
	}), null, facts());
}

check('A ZONE NAME THAT STARTS WITH A DIGIT IS REFUSED', zoned('5g').ok, false);
says('in words that say why', findingOf(zoned('5g'), 'firewall zone name').label, /cannot start with a digit$/);
check('a digit further on is fine', zoned('wan5g').ok, true);
check('a name of the wrong shape is refused', zoned('5-g').ok, false);
check('and gets the one finding about its shape', countOf(zoned('5-g'), 'firewall zone name'), 1);

// -------------------------------------------------------------------- members

let taken = gate(rec('vnpt', {
	mode: 'multi', prefix: 'vnp', carrier: 'eth1',
	username: 'x@isp', password: 'x', table_base: 20000, members: [ { vlan: 101 } ]
}), null, onRouter);

check('a taken (carrier, vlan) is refused', taken.ok, false);
check('and says which pool owns it',
	hasFinding(taken, 'error', 'already belongs to pool fpt1'), true);

// A vlan pool and a direct pool on one carrier never collide: one owns tagged
// devices, the other slots.
let otherMode = gate(rec('vnpt', {
	mode: 'multi', prefix: 'vnp', carrier: 'eth1', carrier_mode: 'direct',
	username: 'x@isp', password: 'x', table_base: 20000, members: [ { vlan: 101 } ]
}), null, onRouter);

check('the same number in the other carrier mode is not a collision',
	countOf(otherMode, 'already belongs to pool'), 0);

let twice = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', table_base: 20000,
	members: [ { vlan: 300 }, { vlan: 300 } ]
}), null, onRouter);

check('a duplicate vlan is refused', hasFinding(twice, 'error', 'listed twice'), true);

let twoBare = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1',
	username: 'x@isp', password: 'x', table_base: 20000,
	members: [ { vlan: 0 }, { vlan: 1 }, { vlan: 2 } ]
}), null, onRouter);

check('one untagged member is allowed', twoBare.ok, true);
says('a slot below 1 is refused in direct mode', findingOf(gate(rec('d', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	username: 'x', password: 'x', table_base: 20000, members: [ { vlan: 0 } ]
}), null, facts()), 'slot has to be').label, /1 to 4094/);

// ---------------------------------------------------------------- credentials

// Bare interfaces on an implicit parent can change device settings for every
// VLAN on that parent. Names and table numbers can be distinct and still flap.
let bareSpec = {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct', mac_mode: 'inherit',
	username: 'u', password: 'p', ipv6: '0', table_base: 20000, members: [ { vlan: 1 } ]
};
let barePool = rec('direct', bareSpec);
let sharedWarning = gate(barePool, null, onRouter);
check('bare direct sharing a tagged carrier stays allowed', sharedWarning.ok, true);
check('bare direct warns about other sessions on the shared carrier',
	hasFinding(sharedWarning, 'warning', 'Reloading shared carrier eth1'), true);
says('shared carrier warning explains settings and maintenance',
	findingOf(sharedWarning, 'Reloading shared carrier').detail, /IPv6 or MTU.*maintenance/);
check('an isolated bare carrier has no shared carrier warning',
	countOf(gate(barePool, null, facts()), 'Reloading shared carrier'), 0);
check('a pool record is not another pool sharing its own carrier',
	countOf(gate(barePool, barePool, facts({ others: [ barePool ] })), 'Reloading shared carrier'), 0);
let elsewhere = rec('elsewhere', { ...bareSpec, carrier: 'eth2' });
check('other carriers do not cause shared carrier warnings',
	countOf(gate(elsewhere, null, onRouter), 'Reloading shared carrier'), 0);
let macvlanPool = rec('direct', { ...bareSpec, mac_mode: 'auto' });
check('macvlan sessions do not apply settings directly to the carrier',
	countOf(gate(macvlanPool, null, onRouter), 'Reloading shared carrier'), 0);
let tagged = rec('tagged', { ...bareSpec, carrier_mode: 'vlan', members: [ { vlan: 300 } ] });
check('tagged sessions alone do not apply settings directly to the carrier',
	countOf(gate(tagged, null, onRouter), 'Reloading shared carrier'), 0);
let untagged = rec('tagged', { ...bareSpec, carrier_mode: 'vlan', mac_mode: 'auto', members: [ { vlan: 0 } ] });
check('VLAN zero warns even with automatic MAC mode',
	countOf(gate(untagged, null, onRouter), 'Reloading shared carrier'), 1);
let mixed = rec('tagged', { ...bareSpec, carrier_mode: 'vlan', members: [ { vlan: 0 }, { vlan: 300 } ] });
check('one pool can share its bare carrier with its own VLANs',
	countOf(gate(mixed, null, facts()), 'Reloading shared carrier'), 1);
for (let change in [ { ipv6: 'auto' }, { mtu: 1480 } ]) {
	let changed = rec('direct', { ...bareSpec, ...change });
	check('editing IPv6 or MTU retains one shared carrier warning ' + join(',', keys(change)),
		countOf(gate(changed, barePool, onRouter), 'Reloading shared carrier'), 1);
}
check('removing VLAN zero still warns about the old shared carrier',
	countOf(gate(tagged, untagged, onRouter), 'Reloading shared carrier'), 1);
check('moving a bare pool still warns about the old shared carrier',
	countOf(gate(rec('direct', { ...bareSpec, carrier: 'eth2' }), barePool, onRouter), 'Reloading shared carrier eth1'), 1);
check('moving from bare to macvlan still warns about the old shared carrier',
	countOf(gate(macvlanPool, barePool, onRouter), 'Reloading shared carrier'), 1);

let missing = gate(rec('fpt9', {
	mode: 'single', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
	members: [ { vlan: 300, user: 'a@x' } ]
}), null, onRouter);

check('single without a password is refused',
	hasFinding(missing, 'error', 'no password'), true);

let reused = gate(rec('fpt9', {
	mode: 'single', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
	members: [ { vlan: 300, user: 'a@x', pass: 'p' }, { vlan: 301, user: 'a@x', pass: 'p' } ]
}), null, onRouter);

check('two members on one account is a warning, not a refusal', reused.ok, true);
says('naming both VLANs', findingOf(reused, 'same username').label, /VLANs 300 and 301/);

// A credential with a control character in it would end a UCI line. The byte
// test is the one place that is refused, and it is refused for the pool account
// and the member accounts alike.
check('a username with a control byte is refused',
	hasFinding(gate(rec('fpt9', {
		mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
		username: 'a\tb', password: 'x', members: [ { vlan: 300 } ]
	}), null, facts()), 'error', 'shared account username'), true);

// ----------------------------------------------------------- names and fields

let squatted = gate(rec('wanp', {
	mode: 'multi', prefix: 'wan', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 6 } ]
}), null, facts({ sections: { wan6: true } }));

check('a derived name that already exists is refused', squatted.ok, false);
check('and names the section', hasFinding(squatted, 'error', 'wan6 already exists'), true);

// The same name, when it is THIS pool's own member, is not somebody else's.
let ownName = gate(rec('wanp', {
	mode: 'multi', prefix: 'wan', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 6 } ]
}), rec('wanp', {
	mode: 'multi', prefix: 'wan', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 6 } ]
}), facts({ sections: { wan6: true } }));

check('a section this pool already owns is not a squatter', ownName.ok, true);

check('junk keepalive is refused', hasFinding(gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', keepalive: 'abc', members: [ { vlan: 300 } ]
}), null, facts()), 'error', 'Keepalive'), true);

check('junk host_uniq is refused', hasFinding(gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', host_uniq: 'zz', members: [ { vlan: 300 } ]
}), null, facts()), 'error', 'Host-Uniq'), true);

check('a DNS entry that is not an address is refused',
	hasFinding(gate(rec('fpt9', {
		mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
		username: 'x@isp', password: 'x', dns: [ '1.2.3.4', 'nameserver' ],
		members: [ { vlan: 300 } ]
	}), null, facts()), 'error', 'not an IPv4 or IPv6'), true);

// ------------------------------------------------------------------- carrier

let noList = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, facts());

check('a device list nobody could read does not refuse the carrier', noList.ok, true);
check('but it says the carrier was not verified',
	hasFinding(noList, 'warning', 'could not be verified'), true);

let absent = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth9', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, facts({ devices: { eth1: { up: true, macaddr: 'aa:bb:cc:dd:ee:ff' } } }));

check('a carrier this router does not have is refused', absent.ok, false);
says('and names it', findingOf(absent, 'no device called').label, /eth9/);

let down = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
}), null, facts({ devices: { eth1: { up: false, macaddr: 'aa:bb:cc:dd:ee:ff' } } }));

check('a carrier that is down is a warning, not a refusal', down.ok, true);
check('and it says nothing will dial yet',
	hasFinding(down, 'warning', 'is down right now'), true);

// The refusals the app's carrier dropdown applies, by the same sentence.
function carrierOf(name) {
	return findingOf(gate(rec('fpt9', {
		mode: 'multi', prefix: 'fpn', carrier: name, table_base: 20000,
		username: 'x@isp', password: 'x', members: [ { vlan: 300 } ]
	}), null, facts()), 'Choose a valid carrier').label;
}

says('a bridge is not an uplink', carrierOf('br-lan'), /is a bridge, not an uplink/);
says('the loopback reaches no ISP', carrierOf('lo'), /reaches no ISP/);
says('a tagged device names its base instead',
	carrierOf('eth1.101'), /already a tagged VLAN device/);
says('a tunnel is never a carrier', carrierOf('wg0'), /never carriers/);
says('and a pool session is not a carrier for another pool',
	carrierOf('pppoe-fpt101'), /never carriers/);

// ---------------------------------------------------------------- MAC posture

let sharedMac = gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1', mac_mode: 'inherit',
	table_base: 20000, username: 'x@isp', password: 'x',
	members: [ { vlan: 300 }, { vlan: 301 } ]
}), null, onRouter);

check('multi inherit is a warning, not a refusal', sharedMac.ok, true);
check('and warns about the shared MAC',
	hasFinding(sharedMac, 'warning', 'Every VLAN presents the carrier MAC'), true);

let fanOut = [];
for (let i = 1; i <= 65; i++)
	push(fanOut, { vlan: i });

let wide = gate(rec('dir', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	table_base: 20000, username: 'x@isp', password: 'x', members: fanOut
}), null, facts());

check('one macvlan per slot does not scale past 64', wide.ok, false);
says('and the refusal offers the two ways out',
	findingOf(wide, 'does not scale past').detail, /VLAN carrier mode.*mac_mode inherit/);

let noModule = gate(rec('dir', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	table_base: 20000, username: 'x@isp', password: 'x', members: [ { vlan: 1 } ]
}), null, facts({ macvlanReady: false }));

check('a missing macvlan module is a warning', noModule.ok, true);
check('and it names the package', hasFinding(noModule, 'warning', 'macvlan kernel module'), true);

let unknownModule = gate(rec('dir', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	table_base: 20000, username: 'x@isp', password: 'x', members: [ { vlan: 1 } ]
}), null, facts({ macvlanReady: null }));

check('A MODULE LIST NOBODY READ SAYS NOTHING AT ALL',
	countOf(unknownModule, 'macvlan kernel module'), 0);

// Two pools on one carrier, both deriving MACs, would hand two interfaces one
// address. The derivation hashes the pool id, so this is only reachable when
// two ids hash together - the assertion is that the check runs at all.
let macs = gate(rec('fpt2', {
	mode: 'multi', prefix: 'fp2', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: [ { vlan: 101 } ]
}), null, facts({
	others: [ fpt1 ],
	devices: { eth1: { up: true, macaddr: 'aa:bb:cc:dd:ee:ff' } }
}));

check('two pools deriving different MACs do not collide',
	countOf(macs, 'Generated MAC'), 0);

// ------------------------------------------------------ what the router carries

let many = [];
for (let i = 1; i <= 100; i++)
	push(many, { vlan: i });

let noOffload = gate(rec('big', {
	mode: 'multi', prefix: 'big', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: many
}), null, facts({ router: { flowOffload: false } }));

check('a hundred sessions without flow offload is refused', noOffload.ok, false);
says('and the sentence says how to turn it on',
	findingOf(noOffload, 'flow offload, and it is off').detail, /bmctl tune flow_offload=1/);

let withOffload = gate(rec('big', {
	mode: 'multi', prefix: 'big', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: many
}), null, facts({ router: { flowOffload: true } }));

check('with it on, the same pool passes', withOffload.ok, true);
check('and the report says so', hasFinding(withOffload, 'pass', 'flow offload is on'), true);

let unreadOffload = gate(rec('big', {
	mode: 'multi', prefix: 'big', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: many
}), null, facts({ router: { flowOffload: null } }));

check('A SETTING NOBODY COULD READ DOES NOT REFUSE THE POOL', unreadOffload.ok, true);
check('it says it could not be read',
	hasFinding(unreadOffload, 'warning', 'Could not read whether'), true);

let tight = gate(rec('big', {
	mode: 'multi', prefix: 'big', carrier: 'eth1', table_base: 20000,
	username: 'x@isp', password: 'x', members: many
}), null, facts({ router: { flowOffload: true, memAvailableKb: 8192, members: 0 } }));

check('a router without the memory for them is refused', tight.ok, false);
says('and the sentence names the per-session cost',
	findingOf(tight, 'does not have the memory').detail, /150 KB/);

check('a memory reading nobody took refuses nothing',
	countOf(withOffload, 'have the memory for'), 0);

// ----------------------------------------------------------------- the tables

let onTop = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 8000, members: [ { vlan: 1 } ]
}), null, facts());

check('a table base that reaches the binder\'s band is refused', onTop.ok, false);
says('and the sentence names both windows',
	findingOf(onTop, 'overlaps').label, /8000-12094.*9000-9999/);

let onTheEdge = gate(rec('edge', {
	mode: 'multi', prefix: 'edg', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 9999, members: [ { vlan: 1 } ]
}), null, facts());

check('a window starting on the band\'s last table is refused', onTheEdge.ok, false);
says('and the sentence names the one table they share',
	findingOf(onTheEdge, 'overlaps').label, /9999-14093.*9000-9999/);

// The band is read off bm_wanbind, not assumed: moving `option wan_table_base`
// moves what this refuses.
let movedBand = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 8000, members: [ { vlan: 1 } ]
}), null, facts({ wanTableBase: '30000' }));

check('a band moved out of the way stops refusing', movedBand.ok, true);
says('and a band moved ONTO the window starts', findingOf(gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 30000, members: [ { vlan: 1 } ]
}), null, facts({ wanTableBase: '30000' })), 'overlaps').label, /30000-34094.*30000-30999/);

// THE `moving` RULE. A pool whose window already met the band keeps working;
// the change that moves it onto the band does not.
let stored = rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 8000, members: [ { vlan: 1 } ]
});

let untouched = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p2', table_base: 8000, members: [ { vlan: 1 } ]
}), stored, facts());

check('an overlap already on disk does not refuse an unrelated edit', untouched.ok, true);
check('it is still said, as a warning', findingOf(untouched, 'overlaps').level, 'warning');
says('and the warning says why it is not a refusal',
	findingOf(untouched, 'overlaps').detail, /already here before this change/);

let movedOn = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 8500, members: [ { vlan: 1 } ]
}), stored, facts());

check('but the edit that moves the base onto the band is refused', movedOn.ok, false);
check('as an error', findingOf(movedOn, 'overlaps').level, 'error');

// A number a one-to-one binding is already stamped with.
let claimed = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
}), null, facts({ bindings: [ { id: 'till', wan: 'WAN0', table: '40007' } ] }));

check('a table a binding is stamped with is refused', claimed.ok, false);
says('and the sentence names the binding', findingOf(claimed, 'already uses').label, /till/);
says('and the VLAN that would take it', findingOf(claimed, 'already uses').label, /VLAN 7/);

let reserved = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
}), null, facts({ bindings: [ { id: 'till', wan: 'WAN0', table: '40500' } ] }));

check('a number inside the window that no member uses is not a refusal', reserved.ok, true);
check('but it is still said out loud', findingOf(reserved, 'already uses').level, 'warning');
says('naming the VLAN that would take it', findingOf(reserved, 'already uses').label, /VLAN 500/);

let clear = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
}), null, facts());

check('a base clear of both is accepted', clear.ok, true);

// A binding onto one of THIS pool's own sessions is stamped with that session's
// table by design. Counted as a rival claim, the pool collided with itself and
// could not be edited at all until the binding was deleted.
let ownBinding = gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	username: 'u', password: 'p', members: [ { vlan: 101 } ]
}), fpt1, facts({ bindings: [ { id: 'desk', wan: 'fpt101', table: '10101' } ] }));

check('A POOL NEVER COLLIDES WITH A BINDING ONTO ITS OWN SESSION', ownBinding.ok, true);
check('and says nothing about it at all', countOf(ownBinding, 'already uses'), 0);

// A harmless claim ahead of a real one: the loop used to report the first it
// found and stop, so the collision behind it was never looked at.
let masked = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: [ { vlan: 7 } ]
}), null, facts({
	bindings: [
		{ id: 'idle', wan: 'WAN0', table: '40500' },
		{ id: 'live', wan: 'WAN1', table: '40007' }
	],
	ip4tables: [ { name: 'WAN7', table: '40007' } ]
}));

check('a collision behind a harmless claim is still refused', masked.ok, false);
check('and it is the error, not the warning that came first',
	findingOf(masked, 'already uses').level, 'error');
says('naming the member that would take the number',
	findingOf(masked, 'already uses').label, /VLAN 7/);
says('and every owner of that one number, on one line',
	findingOf(masked, 'already uses').label, /binding live and WAN7/);
check('so one table is one finding', countOf(masked, 'already uses'), 1);

// Three named, then a count: a router where the whole window collides would
// otherwise answer with a hundred findings saying one thing.
let members = [];
let claims = [];
for (let i = 1; i <= 6; i++) {
	push(members, { vlan: i });
	push(claims, { name: sprintf('WAN%d', i), table: sprintf('%d', 40000 + i) });
}

let many6 = gate(rec('clash', {
	mode: 'multi', prefix: 'cls', carrier: 'eth1',
	username: 'u', password: 'p', table_base: 40000, members: members
}), null, facts({ ip4tables: claims }));

check('six collisions name three', countOf(many6, 'puts VLAN'), 3);
says('and count the rest', findingOf(many6, 'more table(s)').label, /and 3 more table/);

// Pool against pool, which is a different question from a window overlapping:
// two pools whose members land on one number.
let sameTable = gate(rec('fpt2', {
	mode: 'multi', prefix: 'fp2', carrier: 'eth2', table_base: 10000,
	username: 'u', password: 'p', members: [ { vlan: 101 } ]
}), null, onRouter);

check('two pools on one routing table are refused', sameTable.ok, false);
says('and the sentence names the other pool',
	findingOf(sameTable, 'collides with pool').label, /pool fpt1/);

check('a table past 65535 is refused', hasFinding(gate(rec('fpt9', {
	mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 65000,
	username: 'x@isp', password: 'x', members: [ { vlan: 1000 } ]
}), null, facts()), 'error', 'beyond 65535'), true);

check('and a base that is not a table number at all stops there',
	countOf(gate(rec('fpt9', {
		mode: 'multi', prefix: 'fpn', carrier: 'eth1', table_base: 0,
		username: 'x@isp', password: 'x', members: [ { vlan: 1 } ]
	}), null, facts()), 'Table base has to be'), 1);

// ------------------------------------------------------------ high-risk edits

let moved = gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth2', table_base: 10000,
	username: 'u@isp', password: 'pw',
	members: [ { vlan: 101 }, { vlan: 102 }, { vlan: 103 } ]
}), fpt1, facts({ liveUp: { fpt101: true } }));

check('changing the carrier is allowed', moved.ok, true);
says('and says what it costs', findingOf(moved, 'Changing the carrier').detail, /All 3 member/);

let renamed = gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpu', carrier: 'eth1', table_base: 10000,
	username: 'u@isp', password: 'pw', members: [ { vlan: 101 } ]
}), fpt1, facts());

check('changing the prefix is not', renamed.ok, false);
check('because every interface is named by it',
	hasFinding(renamed, 'error', 'prefix of a pool cannot change'), true);

check('nor the mode', hasFinding(gate(rec('fpt1', {
	mode: 'single', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	members: [ { vlan: 101, user: 'a@x', pass: 'p' } ]
}), fpt1, facts()), 'error', 'mode of a pool cannot change'), true);

check('nor the carrier mode', hasFinding(gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', carrier_mode: 'direct',
	table_base: 10000, username: 'u@isp', password: 'pw', members: [ { vlan: 101 } ]
}), fpt1, facts()), 'error', 'carrier mode of a pool cannot change'), true);

let dropped = gate(rec('fpt1', {
	mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
	username: 'u@isp', password: 'pw', members: [ { vlan: 101 } ]
}), fpt1, facts({ liveUp: { fpt102: true, fpt103: true } }));

check('dropping members that are up is allowed', dropped.ok, true);
says('and says how many go down', findingOf(dropped, 'are up right now').label, /^2 of the removed/);

check('dropping members that are NOT up says nothing',
	countOf(gate(rec('fpt1', {
		mode: 'multi', prefix: 'fpt', carrier: 'eth1', table_base: 10000,
		username: 'u@isp', password: 'pw', members: [ { vlan: 101 } ]
	}), fpt1, facts()), 'are up right now'), 0);

// -------------------------------------------------------------- the report

check('every report ends with the standing note',
	clear.findings[length(clear.findings) - 1].label, 'Tagged and untagged');

let directNote = gate(rec('dir', {
	mode: 'multi', prefix: 'dir', carrier: 'eth1', carrier_mode: 'direct',
	table_base: 20000, username: 'x@isp', password: 'x', members: [ { vlan: 1 } ]
}), null, facts());

check('a direct pool ends with its own',
	directNote.findings[length(directNote.findings) - 1].label, 'Direct carrier mode');

check('ok is false when anything is an error', onTop.ok, false);
check('and true when the worst of it is a warning', reserved.ok, true);
check('every finding is a row with the three keys a surface renders',
	type(clear.findings[0].level) + ',' + type(clear.findings[0].label) + ',' + type(clear.findings[0].detail),
	'string,string,string');

report();
