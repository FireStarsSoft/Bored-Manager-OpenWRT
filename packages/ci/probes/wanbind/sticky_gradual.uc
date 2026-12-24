// Stable WAN facts and gradual DHCP discovery are a separate condition from
// a saved WAN which is genuinely young, down or full (sticky_facts.uc).
// Run the real reconciler/allocator over the existing scale I/O fakes: all
// saved choices are loaded before the first client appears, with two clients
// per WAN. Arrival order deliberately differs from both MAC and WAN order.
import { seed } from 'fs';
import * as rtnl from 'rtnl';
import * as rtnlApi from 'bm.api.rtnl';
import * as scale from 'scale';
import * as model from 'bm.wanbind.model.wans';
import * as engine from 'bm.wanbind.ctl.engine';
import * as reconcile from 'bm.wanbind.ctl.reconcile';
import { check, report } from 'probe';

const CLIENTS = 1000;
const WANS = 500;
const ASSIGNED_AT = 123;
let raw = scale.router(1, WANS);
// The scale helper normally has a /24 LAN. This fixture needs 1000 distinct
// addresses on one LAN, so widen only that fixture's subnet.
raw[0]['ipv4-address'][0].mask = 16;
let facts = model.store();
let list = [];
let sections = [];
let usable = 0;
for (let one in raw) {
	let wan = model.normalise(one, one.interface);
	push(list, wan);
	push(sections, { name: one.interface, type: 'interface', options: {
		proto: one.proto, device: one.device, ip4table: one.ip4table } });
};
model.setList(facts, list, 'dump');
model.setComplete(facts, true);
for (let wan in list)
	if (wan.proto == 'pppoe' && model.usable(wan, 5, facts)) usable++;
check('all 500 WAN facts are complete and usable before discovery', usable, WANS);

function address(index) {
	return sprintf('10.9.%d.%d', (index + 10) / 256, (index + 10) % 256);
};

// 137 is coprime to 500: each saved WAN appears exactly twice, without the
// saved choices matching the default free-pool traversal order.
function savedWan(index) {
	return scale.wanName(((index % WANS) * 137) % WANS + 1);
};

let sticky = {};
let assignedAt = {};
let savedCounts = {};
for (let i = 0; i < CLIENTS; i++) {
	let mac = scale.clientMac(i);
	let name = savedWan(i);
	sticky[mac] = name;
	assignedAt[mac] = ASSIGNED_AT;
	savedCounts[name] = (savedCounts[name] || 0) + 1;
};
seed('/etc/bm/state/wanbind-sticky_gradual.json', sprintf('%J', {
	schema: 1, sticky: sticky, assignedAt: assignedAt, held: {} }));
let st = engine.create({ id: 'sticky_gradual', lan: 'lan', carrier: 'eth1',
	enabled: true, sticky: true, remap: true, clientsPerWan: 2,
	wanWarnUptime: 5, wanErrorGrace: 20, releaseGrace: 120,
	rangeFrom: '', rangeTo: '', rulePrefBase: 20000,
	catchAllPref: 30000, catchAllTable: 253 });
let initialChoices = 0;
let savedPairs = 0;
for (let mac in sticky)
	if (st.sticky[mac] == sticky[mac] && st.assignedAt[mac] === ASSIGNED_AT) initialChoices++;
for (let name in savedCounts)
	if (savedCounts[name] === 2) savedPairs++;
check('all 1000 saved choices and assignment times load before clients', initialChoices, CLIENTS);
check('saved choices contain exactly two clients for each of 500 WANs', savedPairs, WANS);
check('loading saved choices does not invent live clients', length(st.devices), 0);

let foreign = [ ...scale.kernelRules(), ...scale.netifdRules(raw) ];
rtnl.setRules(foreign);
rtnl.setRulesReadable(true);
let leases = {};
let acquiredPrefs = {};

function pass(now) {
	// Adoption consumes the API's normalized pref/cidr shape, not the raw
	// fake kernel's priority/src shape. Retain every earlier client's rule.
	return reconcile.run(st, { facts: facts, present: rtnlApi.rules(),
		leases: leases, reserved: {}, reservedWans: {}, now: now,
		network: { read: true, sections: sections } });
};

let first = pass(1000);
check('the empty initial pass reads all 500 WANs', first.ok === true && first.read === true && first.wans === WANS, true);
check('the empty initial pass binds nobody', length(st.devices), 0);

// Check future choices as well as arrived clients. A partial lease map must
// not forget or rewrite the saved choice of a client who has yet to appear.
function mismatches() {
	let bad = 0;
	for (let mac in sticky) {
		if (st.sticky[mac] != sticky[mac] || st.assignedAt[mac] !== ASSIGNED_AT) bad++;
		if (leases[mac] != null) {
			let device = st.devices[mac];
			let table = model.tableOf(model.entry(facts, sticky[mac]));
			if (!device || device.wan != sticky[mac] || device.table !== table ||
			    device.ip != leases[mac].ip || device.pref !== acquiredPrefs[mac]) bad++;
		}
	}
	return bad;
};

let checkpoints = { '1': true, '7': true, '31': true, '125': true,
	'249': true, '500': true, '750': true, '974': true, '980': true,
	'999': true, '1000': true };
let arrivals = {};
let roomChecks = 0;
let exactBinds = 0;
let passChecks = 0;
let stableChecks = 0;
// 373 is coprime to 1000: visit every client once, gradually, including tail
// clients interspersed with early ones rather than seating MAC-sorted pairs.
for (let ordinal = 0; ordinal < CLIENTS; ordinal++) {
	let index = (ordinal * 373) % CLIENTS;
	let mac = scale.clientMac(index);
	let name = sticky[mac];
	let ip = address(index);
	arrivals[mac] = true;
	if (model.usable(model.entry(facts, name), 5, facts) &&
	    engine.wanRoom(st, name) && engine.wanLoad(st, name) < 2) roomChecks++;
	let result = reconcile.lease(st, { action: 'add', mac: mac, ip: ip,
		host: 'client' + index }, { now: 1001 + ordinal });
	if (result.ok === true && result.action == 'bound' && result.wan == name) exactBinds++;
	leases[mac] = { ip: ip, host: 'client' + index };
	acquiredPrefs[mac] = st.devices[mac] ? st.devices[mac].pref : null;
	if (checkpoints['' + (ordinal + 1)]) {
		let result = pass(1001 + ordinal);
		if (result.ok === true && result.read === true && result.wans === WANS &&
		    result.remapped === 0 && result.removedStrays === 0 &&
		    result.released === 0 && result.adopted === ordinal + 1) passChecks++;
		if (mismatches() === 0 && length(st.devices) === ordinal + 1) stableChecks++;
	}
};
check('gradual arrival visits all 1000 distinct clients exactly once', length(arrivals), CLIENTS);
check('every saved WAN is usable and has room at its client arrival', roomChecks, CLIENTS);
check('every gradual first binding selects its saved WAN', exactBinds, CLIENTS);
check('all 11 partial and full passes adopt without remap release or stray', passChecks, 11);
check('all 11 discovery checkpoints preserve current and future saved choices', stableChecks, 11);
check('all 1000 final assignments retain WAN table IP pref and sticky time', mismatches(), 0);
check('no client waits after all 1000 gradual arrivals', length(st.waiting), 0);
check('exactly 1000 first assignments occurred', st.assigns, CLIENTS);

let fullPairs = 0;
for (let name in savedCounts)
	if (engine.wanLoad(st, name) === 2 && !engine.wanRoom(st, name)) fullPairs++;
check('all 500 WANs finish with exactly two clients', fullPairs, WANS);

let clientRules = {};
let prefs = {};
let matchedRules = 0;
let retainedForeign = 0;
let present = rtnlApi.rules();
for (let one in present) {
	// netifd destination rules can legitimately share these preferences;
	// select the instance's LAN /32 source rules, not a preference band alone.
	if (one.pref >= 20000 && one.pref < 30000 && type(one.cidr) == 'string' &&
	    match(one.cidr, /^10\.9\.[0-9]+\.[0-9]+\/32$/)) {
		clientRules[one.cidr] = one;
		prefs['' + one.pref] = true;
	}
};
for (let mac in leases) {
	let one = clientRules[leases[mac].ip + '/32'];
	let table = model.tableOf(model.entry(facts, sticky[mac]));
	if (one && one.table === table && one.pref === acquiredPrefs[mac]) matchedRules++;
};
// Compare raw foreign records against raw records: no normalization shortcut
// may hide a changed selector, action or table on a rule this instance owns no part of.
let rawRules = rtnl.kernelRules();
for (let original in foreign)
	for (let one in rawRules)
		if (sprintf('%J', original) == sprintf('%J', one)) retainedForeign++;
check('1000 unique client kernel rules retain their saved tables and priorities', matchedRules, CLIENTS);
check('the client rule set has no extra address or duplicate priority', length(clientRules) === CLIENTS && length(prefs) === CLIENTS, true);
check('all preexisting kernel and netifd rule fields remain identical', retainedForeign, length(foreign));
report();
