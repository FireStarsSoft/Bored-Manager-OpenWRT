// A same-up audit may make a WAN usable before the next allocation pass.
// Drive the actual store, reconciler and allocator with the repository I/O
// fakes: saved sticky choices must use current facts, without a lease dump.
import { seed } from 'fs';
import { cursor } from 'uci';
import * as rtnl from 'rtnl';
import * as scale from 'scale';
import * as store from 'bm.wanbind.ctl.wans';
import * as engine from 'bm.wanbind.ctl.engine';
import * as reconcile from 'bm.wanbind.ctl.reconcile';
import * as leaseEvents from 'bm.wanbind.ctl.lease_events';
import * as seats from 'bm.wanbind.ctl.seats';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as model from 'bm.wanbind.model.wans';
import { check, report } from 'probe';

const A = 'aa:bb:cc:00:00:01';
const B = 'aa:bb:cc:00:00:02';
let uci = cursor();
let serial = 0;

function rawWan(name, index, uptime) {
	return { interface: name, proto: 'pppoe', device: 'eth1.' + index,
		l3_device: 'pppoe-' + name, up: true, pending: false, uptime: uptime,
		ip4table: '' + (10000 + index),
		'ipv4-address': [ { address: '203.0.113.' + index, mask: 32 } ] };
};

function router(uptime) {
	return [ { interface: 'lan', proto: 'static', device: 'br-lan',
		l3_device: 'br-lan', up: true, pending: false, uptime: 900,
		'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ] },
		rawWan('WAN1', 10, 900), rawWan('WAN2', 11, uptime) ];
};

function factsOf(uptime) {
	let facts = model.store();
	let list = [];
	for (let raw in router(uptime)) push(list, model.normalise(raw, raw.interface));
	model.setList(facts, list, 'dump');
	model.setComplete(facts, true);
	return facts;
};

function create(choice) {
	let id = 'stickyfacts' + (++serial);
	let sticky = {}; if (choice) sticky[A] = choice;
	seed('/etc/bm/state/wanbind-' + id + '.json', sprintf('%J', {
		schema: 1, sticky: sticky, assignedAt: {}, held: {} }));
	return engine.create({ id: id, lan: 'lan', carrier: 'eth1', enabled: true,
		sticky: true, remap: true, clientsPerWan: 1, wanWarnUptime: 5,
		wanErrorGrace: 20, releaseGrace: 120, rangeFrom: '', rangeTo: '',
		rulePrefBase: 20000, catchAllPref: 30000, catchAllTable: 253 });
};

function pass(st, facts, reserved, now) {
	rtnl.setRules([]); rtnl.setRulesReadable(true);
	return reconcile.run(st, { facts: facts, present: [], leases: {},
		reserved: {}, reservedWans: reserved || {}, now: now || 1000 });
};

function lease(st, mac, ip) {
	return reconcile.lease(st, { action: 'add', mac: mac, ip: ip, host: 'client' }, { now: 2000 });
};

function change(facts, name, extra) {
	let one = { ...model.entry(facts, name), ...extra };
	model.fold(facts, one);
};

for (let raw in router(0)) {
	uci.set('network', raw.interface, 'interface');
	uci.set('network', raw.interface, 'proto', raw.proto);
	uci.set('network', raw.interface, 'device', raw.device);
};
let bus = scale.busFor(router(0), {});
store.reset(); store.attach(bus); store.fill({ atStart: true });
let live = store.facts();
let stale = create('WAN2');
check('complete first pass succeeds', pass(stale, live).ok, true);
check('young sticky WAN is absent from the allocation cache', stale.freePos.WAN2, null);

let young = create('WAN2'); pass(young, live);
check('a genuinely young sticky WAN still falls back', lease(young, A, '10.9.0.11').wan, 'WAN1');

let completedAgain = 0;
store.onComplete(() => completedAgain++);
bus.set(router(20)); scale.resetBusCounts(); store.tick();
check('same-up audit makes sticky WAN usable in current facts', model.usable(store.entry('WAN2'), 5, live), true);
check('audit does not rebuild instance allocation cache', stale.freePos.WAN2, null);
check('same-up freshness is not another complete edge', completedAgain, 0);
scale.resetBusCounts(); rtnl.resetRuleDumps(); rtnl.setRules([]);
let restored = lease(stale, A, '10.9.0.11');
check('returning client keeps its currently usable sticky WAN', restored.wan, 'WAN2');
check('saved sticky choice survives', stale.sticky[A], 'WAN2');
check('the client rule uses that WAN table', rtnl.kernelRules()[0].table, 10011);
check('lease makes no netifd dump', scale.busCounts().dump, 0);
check('lease makes no netifd status call', scale.busCounts().status, 0);
check('lease makes no kernel rule dump', rtnl.ruleDumps(), 0);

let explicitFacts = factsOf(0);
let explicit = create('WAN1'); pass(explicit, explicitFacts);
change(explicitFacts, 'WAN2', { uptime: 20, table: 17777 });
engine.seen(explicit, A, '10.9.0.11', '', 1).prefer = 'WAN2';
check('explicit prefer outranks sticky even when absent from old pool', lease(explicit, A, '10.9.0.11').wan, 'WAN2');
check('named selection uses the current table', explicit.devices[A].table, 17777);

let fullFacts = factsOf(20);
let full = create('WAN2'); pass(full, fullFacts);
engine.seen(full, B, '10.9.0.12', '', 1).prefer = 'WAN2';
lease(full, B, '10.9.0.12');
check('a genuinely full sticky WAN still falls back', lease(full, A, '10.9.0.11').wan, 'WAN1');

// None of these current facts is permission to lazily admit the saved line.
let refused = [
	{ label: 'young', extra: { uptime: 0 } },
	{ label: 'pending', extra: { pending: true } },
	{ label: 'down', extra: { up: false } },
	{ label: 'error', extra: { errorCode: 'AUTH_FAILED' } },
	{ label: 'no address', extra: { ipv4: null } },
	{ label: 'no table', extra: { table: 0 } },
	{ label: 'wrong carrier', extra: { device: 'eth9.11', l3Device: 'pppoe-other' } },
	{ label: 'non WAN protocol', extra: { proto: 'relay' } }
];
for (let test in refused) {
	let facts = factsOf(20); let st = create('WAN2'); pass(st, facts);
	change(facts, 'WAN2', test.extra);
	check(test.label + ' sticky WAN still falls back', lease(st, A, '10.9.0.11').wan, 'WAN1');
};

let reservedFacts = factsOf(0);
let reserved = create('WAN2');
pass(reserved, reservedFacts, { WAN2: true });
change(reservedFacts, 'WAN2', { uptime: 20 });
engine.seen(reserved, A, '10.9.0.11', '', 1).prefer = 'WAN2';
check('an explicit choice cannot admit a reserved WAN', lease(reserved, A, '10.9.0.11').wan, 'WAN1');
let reservedAgain = create('WAN2'); pass(reservedAgain, reservedFacts);
pass(reservedAgain, reservedFacts, { WAN2: true });
check('a later pass updates reservation exclusions', lease(reservedAgain, A, '10.9.0.11').wan, 'WAN1');

let avoidFacts = factsOf(20); let avoiding = create(null); pass(avoiding, avoidFacts);
engine.seen(avoiding, A, '10.9.0.11', '', 1).avoid = 'WAN1';
check('avoid keeps choosing another free WAN when one exists', lease(avoiding, A, '10.9.0.11').wan, 'WAN2');
let single = create(null); pass(single, avoidFacts, { WAN2: true });
engine.seen(single, A, '10.9.0.11', '', 1).avoid = 'WAN1';
check('the existing single-WAN avoidance fallback remains', lease(single, A, '10.9.0.11').wan, 'WAN1');

let blockedFacts = factsOf(20); let blocked = create('WAN2'); pass(blocked, blockedFacts);
blocked.assignedAt[A] = 123;
model.setComplete(blockedFacts, false); rtnl.setRules([]);
check('incomplete current facts queue a new client', lease(blocked, A, '10.9.0.11').action, 'queued');
check('incomplete facts preserve sticky', blocked.sticky[A], 'WAN2');
check('incomplete facts write no client rule', length(rtnl.kernelRules()), 0);
model.setComplete(blockedFacts, true);
check('complete facts can seat that queued client', lease(blocked, A, '10.9.0.11').wan, 'WAN2');

// Stale fallback is deferred once, before consuming a priority or writing.
let fallbackFacts = factsOf(0); let fallback = create('WAN2'); pass(fallback, fallbackFacts);
fallback.assignedAt[A] = 123; change(fallbackFacts, 'WAN1', { pending: true });
rtnl.setRules([]); let priority = fallback.prefNext;
let deferred = lease(fallback, A, '10.9.0.11');
check('stale fallback queues instead of binding an unusable line', deferred.action, 'queued');
check('stale fallback asks for a pool refresh', deferred.refresh, true);
check('stale fallback does not consume a priority', fallback.prefNext, priority);
check('stale fallback writes no client rule', length(rtnl.kernelRules()), 0);
check('stale fallback preserves saved choice', fallback.sticky[A], 'WAN2');
check('stale fallback preserves assignment time', fallback.assignedAt[A], 123);
lease(fallback, B, '10.9.0.12');
check('the first waiting client retains its queue order', fallback.waitOrder[fallback.waitHead], A);
change(fallbackFacts, 'WAN1', { pending: false });
reconcile.run(fallback, { facts: fallbackFacts, present: [], leases: null, reserved: {}, reservedWans: {}, now: 2001 });
check('fresh pass seats the first waiting client', fallback.devices[A].wan, 'WAN1');
check('and leaves the next client waiting when the line is full', fallback.devices[B].wan, null);

let heldState = create('WAN2'); pass(heldState, factsOf(20)); heldState.held[A] = true;
rtnl.setRules([]);
check('a held client stays held even with a usable sticky WAN', lease(heldState, A, '10.9.0.11').action, 'held');
check('a held client writes no rule', length(rtnl.kernelRules()), 0);
let addressState = create('WAN2'); pass(addressState, factsOf(20)); addressState.reserved['10.9.0.11'] = 'binding';
check('a reserved address stays outside the instance', lease(addressState, A, '10.9.0.11').action, 'reserved');
let macState = create('WAN2'); pass(macState, factsOf(20)); macState.reserved[A] = 'binding';
check('a reserved MAC stays outside the instance', lease(macState, A, '10.9.0.11').action, 'reserved');
let exhausted = create('WAN2'); pass(exhausted, factsOf(0));
change(exhausted.facts, 'WAN2', { uptime: 20 }); exhausted.prefNext = exhausted.instance.catchAllPref;
rtnl.setRules([]);
check('lazy admission does not bypass the priority ceiling', lease(exhausted, A, '10.9.0.11').action, 'queued');
check('priority exhaustion writes no client rule', length(rtnl.kernelRules()), 0);
check('priority exhaustion keeps the sticky choice', exhausted.sticky[A], 'WAN2');

// The production event door requests a coalesced pass for stale fallbacks.
let eventState = create(null); pass(eventState, live);
change(live, 'WAN1', { pending: true }); change(live, 'WAN2', { pending: true });
seats.replace({ [eventState.instance.id]: eventState }, [ eventState.instance.id ]);
seats.setMain({ enabled: true, interval: 30 }); passCtl.reset();
leaseEvents.lease({ action: 'add', mac: A, ip: '10.9.0.11' });
let due = passCtl.pending();
check('stale fallback event asks for a pass', due > 0, true);
leaseEvents.lease({ action: 'add', mac: B, ip: '10.9.0.12' });
check('two stale fallback events share one pending pass', passCtl.pending(), due);
passCtl.reset();

// Fill replacement and reset affect the retained store, not an obsolete map.
let replaced = create('WAN2');
model.setList(live, factsOf(20).list, 'dump'); pass(replaced, live);
model.setList(live, [ live.byName.lan, live.byName.WAN1 ], 'dump');
check('a complete replacement removes a formerly free sticky WAN', lease(replaced, A, '10.9.0.11').wan, 'WAN1');
model.setList(live, factsOf(20).list, 'dump');
let dropped = create('WAN2'); pass(dropped, live);
let without = router(20); pop(without); bus.set(without); store.tick();
check('audit NOT_FOUND removes the old named index entry', store.entry('WAN2'), null);
check('a removed current WAN cannot return through cached freePos', lease(dropped, A, '10.9.0.11').wan, 'WAN1');
let resetState = create('WAN1'); pass(resetState, live);
store.lost(); rtnl.setRules([]);
check('lost store blocks allocation despite retained available rows', lease(resetState, A, '10.9.0.11').action, 'queued');
check('lost store keeps the saved choice', resetState.sticky[A], 'WAN1');
store.reset(); rtnl.setRules([]);
check('store reset invalidates facts retained by an instance', lease(resetState, A, '10.9.0.11').action, 'queued');
check('reset cannot bind through a retained old index', length(rtnl.kernelRules()), 0);
bus.set(router(20)); store.fill({ atStart: true });
check('refill updates the same retained store', lease(resetState, A, '10.9.0.11').wan, 'WAN1');

report();
