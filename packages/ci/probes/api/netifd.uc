// §4.8, wired the way a daemon wires it: `bm.api.ubus` is the bus, and on the
// far side of it `packages/ci/fakes/netifd.uc` has published netifd's own four
// objects on `fakes/ubus.uc`. Nothing below is a stub built in this file - a
// `netifd.status('wan')` here is a real `bm.api.ubus.call` into a real
// `bus.publish`ed method.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR (the D47 rule; `api/netifd.uc`'s header
// carries the same four):
//
//   1. THAT `reload()` EMITS NO NOTIFY. The fake's `reload` applies a pending
//      `ip4table` and stays silent because `netifd-src/interface.c:1369` into
//      `:1390-1405` says it does - no `interface_event()` on that branch, and
//      `IFEV_UPDATE` has only two call sites (`interface.c:252`, `:763`). What
//      is asserted below is that a caller who reads the effect back with
//      `status(name)` SEES IT and a caller who waited for a notify would wait
//      for ever. Netifd's silence is read, not run.
//   2. THAT THE DUMP HAS NO SIZE GUARD. `netifd_handle_dump`
//      (`netifd-src/ubus.c:955-975`) walks every interface and replies; the
//      `too-large` refusal is entirely this project's policy and nothing on
//      the router enforces it. The assertions are that the refusal is a
//      REFUSAL and not a null, and that no call was made.
//   3. THAT `up` ARRIVES AS A BOOLEAN. libubox is not vendored here, so which
//      blob type `blobmsg_add_u8` picks is unsettleable in this tree; the
//      fixture carries booleans and `api/netifd` reads both spellings through
//      `flag()`. The 1-and-0 spelling is asserted separately below.
//   4. THAT THE RULE SHAPE IS WHAT THE HEADER SAYS. No rule is read anywhere
//      here - that is `api/rtnl`'s - and the shape is sourced in the header of
//      the file under test, never run.
//   5. THAT `api/netifd.subscribe` PASSES A `patterns` LIST AT ALL. It does,
//      and §4.7 requires it, but this probe cannot show it and neither can any
//      other: `api/ubus.subscribe` substitutes `[ object ]` when the list is
//      empty or absent (`api/ubus.uc:1157`), and `api/netifd` subscribes to
//      `network.interface` with
//      the pattern `network.interface` - the same string - so a handle built
//      from `[]`, from `null` or from no fourth argument at all is byte for
//      byte the one built from the list this file passes. Measured: three
//      mutants that delete the argument in those three ways all survive every
//      assertion here. The assertion below therefore claims the HANDLE'S shape
//      and says so in its own label; the requirement itself is held by reading
//      `api/netifd.uc:subscribe`, which is what this note is for.

import * as netifd from 'bm.api.netifd';
import * as ubus from 'bm.api.ubus';
import * as uci from 'bm.api.uci';
import * as loop from 'bm.api.loop';
import * as log from 'bm.lib.log';

import * as fakeBus from 'ubus';
import * as fakeUci from 'uci';
import * as fakeLoop from 'uloop';
import * as fakeNetifd from 'netifd';

import { check, says, report } from 'probe';
import { isRefusal, reasonOf } from 'bm.lib.errors';

log.capture();

// ------------------------------------------------------------- the wiring

check('the bus module attaches to its own fake', ubus.attach({ ubus: fakeBus }), true);
check('and connects', ubus.connect(2), true);
check('the uci module attaches, because dump_max is a uci option', uci.attach({ uci: fakeUci }), true);
check('the loop attaches to the virtual clock', loop.attach({ uloop: fakeLoop }), true);

check('bm.api.ubus IS a bus by api/netifd.busUsable', netifd.busUsable(ubus), true);
check('and api/netifd takes it', netifd.attach({ bus: ubus }), true);
check('an object with no subscribe() is refused', netifd.attach({ bus: { call: () => null, has: () => true } }), false);
// THE OTHER HALF OF THE SAME TEST, and it is the half that decides where the
// failure lands: a candidate with `subscribe` and no `call` would attach, and
// then fail inside `callBus` on the first dump - a bus this file said yes to,
// answering null for every read, one layer away from the refusal that should
// have happened here.
check('and a bus with no call() is refused too', netifd.attach({ bus: { subscribe: () => null, has: () => true } }), false);
check('a bus without object lookup is refused', netifd.attach({ bus: { call: () => null, subscribe: () => null } }), false);
check('and so is a bare call', netifd.attach(null), false);
says('the refusal names the shape a bus has', log.find(/netifd.attach refused/),
	/call\(object, method, args\) and subscribe\(object, cb\)/);
check('the bus is put back after the two refusals', netifd.attach({ bus: ubus }), true);

// THERE IS NO events() EXPORT, and that is a requirement of T18 rather than an
// omission: `subscribe` is the only netifd event source in this design [F17],
// and the broadcast `network.interface` event carries `action` and `interface`
// alone (`netifd-src/ubus.c:1225-1231`) - a strict subset of the notify.
// (`type(null)` is itself null on this build, so the export is compared
// against null directly rather than its type name.)
check('THERE IS NO events() EXPORT', netifd.events, null);
check('while subscribe, the one that replaces it, is there', type(netifd.subscribe), 'function');

// --------------------------------------------------------------- normalise
//
// The field list is the specification. Each assertion below names the line in
// `netifd-src/ubus.c` it is pinned to; `api/netifd.uc`'s header carries the
// whole table.

let upEntry = {
	interface: 'wan',
	proto: 'pppoe',
	device: 'eth1.101',
	l3_device: 'pppoe-wan',
	up: true,
	pending: false,
	available: true,
	autostart: true,
	dynamic: false,
	uptime: 900,
	ip4table: 10009,
	'ipv4-address': [ { address: '100.70.1.1', mask: 32, ptpaddress: '100.70.1.2' } ],
	data: { zone: 'wan' }
};

let one = netifd.normalise(upEntry, null);

check('the dump entry names itself, so normalise needs no name (ubus.c:966)', one.name, 'wan');
check('proto is the handler name (ubus.c:826-827)', one.proto, 'pppoe');
check('device is the main device (ubus.c:829-832)', one.device, 'eth1.101');
check('l3Device is the layer-3 device (ubus.c:822-823)', one.l3Device, 'pppoe-wan');
check('up is the BOOLEAN true and not a 1 (ubus.c:813)', one.up, true);
check('pending is false (ubus.c:814)', one.pending, false);
check('available is true (ubus.c:815)', one.available, true);
check('autostart is true (ubus.c:816)', one.autostart, true);
check('uptime is an int (ubus.c:821)', one.uptime, 900);
check('ip4table is read from the TOP LEVEL (ubus.c:858-859)', one.table, 10009);
check('the address is the first ipv4-address entry (ubus.c:541-543)', one.ipv4.addr, '100.70.1.1');
check('with its mask (ubus.c:545)', one.ipv4.mask, 32);
check('AND ITS POINT-TO-POINT PEER, which for PPPoE is the gateway (ubus.c:547-551)',
	one.ipv4.ptp, '100.70.1.2');
check('the zone comes out of the data table (ubus.c:927-930)', one.zone, 'wan');
check('an interface with no errors carries an empty list, never null (ubus.c:936-937)',
	length(one.errors), 0);
check('and errorCode is null rather than an empty string', one.errorCode, null);
check('and errorLast is null the same way', one.errorLast, null);

// THE LEGACY SPELLING. A proto handler can put its table in the `data` blob
// through `notify_proto`, and 2.5.0 reads that spelling; both are read here,
// and the top-level one wins when both are present.
let legacy = netifd.normalise({
	interface: 'wan2',
	up: true,
	data: { ip4table: '10010' }
}, null);

check('THE LEGACY data.ip4table SPELLING IS STILL READ', legacy.table, 10010);

let both = netifd.normalise({
	interface: 'wan3',
	up: true,
	ip4table: 10011,
	data: { ip4table: 99999 }
}, null);

check('and the top-level one wins when a router carries both', both.table, 10011);

// AN INTERFACE THAT IS DOWN carries none of the IFS_UP fields - `uptime`,
// `l3_device`, `ip4table` and `ipv4-address` all sit inside
// `if (iface->state == IFS_UP)` (`ubus.c:819`, `:842`) - and it is where the
// errors are.
let downEntry = {
	interface: 'wan',
	proto: 'pppoe',
	device: 'eth1.101',
	up: false,
	pending: false,
	available: true,
	autostart: true,
	errors: [ { subsystem: 'pppoe', code: 'AUTH_FAILED', data: [ 'peer refused' ] } ]
};

let downed = netifd.normalise(downEntry, null);

check('a down interface has no table (ubus.c:858 sits inside the IFS_UP block)', downed.table, 0);
check('and no address', downed.ipv4, null);
check('and no l3 device', downed.l3Device, null);
check('and no uptime', downed.uptime, 0);
check('but it keeps its device, which is outside that block (ubus.c:829-832)', downed.device, 'eth1.101');
check('ERRORS BECOME errorCode', downed.errorCode, 'AUTH_FAILED');
check('ONE ERROR IS BOTH THE FIRST AND THE LAST', downed.errorLast, 'AUTH_FAILED');
check('with the subsystem beside it (ubus.c:503)', downed.errors[0].subsystem, 'pppoe');
check('and the optional data array (ubus.c:505-510)', downed.errors[0].data[0], 'peer refused');
check('an error with no code is dropped - code is the field a reader keys off',
	length(netifd.normalise({ interface: 'x', errors: [ { subsystem: 'pppoe' } ] }, null).errors), 0);

// MORE THAN ONE ERROR IS AN ORDINARY SHAPE, not an edge: netifd walks a list
// (`netifd_add_interface_errors`, `ubus.c:500` `list_for_each_entry(error,
// &iface->errors, list)`), so a session that failed twice carries two entries.
// Everything about `errorCode` above is written on one-entry fixtures, and one
// entry cannot tell "the first" from "the last" or from "the only one kept".
let twice = netifd.normalise({
	interface: 'wan',
	errors: [
		{ subsystem: 'pppoe', code: 'AUTH_FAILED' },
		{ subsystem: 'pppoe', code: 'PEER_DEAD', data: [ 'no echo reply' ] }
	]
}, null);

check('BOTH ERRORS ARE KEPT - errors is the whole list netifd sent', length(twice.errors), 2);
check('the first one first', twice.errors[0].code, 'AUTH_FAILED');
check('and the second after it, with its own data array', twice.errors[1].data[0], 'no echo reply');
check('AND errorCode IS THE FIRST, not the last', twice.errorCode, 'AUTH_FAILED');
// O101 (T77): the newest entry is why the interface is failing NOW - netifd
// appends, and clears the list only on the arm of `interface_set_up` that does
// the work (`interface.c:1148`). `errorCode` keeps its meaning for every caller
// that already reads it; `errorLast` is the one the agent's store shows.
check('AND errorLast IS THE LAST - the newest error, why it is failing now (O101)', twice.errorLast, 'PEER_DEAD');

// THE ADDRESS ARRAY IS A LIST TOO, and netifd builds it from two lists one
// after the other - `config_ip` then `proto_ip` (`ubus.c:867-870`, the calls at
// `:868` and `:869`) - so an interface with a configured address and a
// proto-assigned one carries both, in that order.
let twoAddrs = netifd.normalise({
	interface: 'wan',
	up: true,
	'ipv4-address': [
		{ address: '203.0.113.10', mask: 24 },
		{ address: '100.70.1.1', mask: 32, ptpaddress: '100.70.1.2' }
	]
}, null);

check('THE FIRST ENTRY WINS, which is the CONFIGURED address (ubus.c:868 before :869)',
	twoAddrs.ipv4.addr, '203.0.113.10');
check('with the first entry\'s mask and not the second\'s', twoAddrs.ipv4.mask, 24);
check('and no peer, because the entry that won carries none', twoAddrs.ipv4.ptp, null);

// An entry with no `address` is skipped rather than answered as a null address:
// the array carries whatever `interface_ip_dump_address_list` built, and a
// reader keying off `ipv4.addr` would get an empty string it cannot use.
let skipped = netifd.normalise({
	interface: 'wan',
	up: true,
	'ipv4-address': [ { mask: 24 }, { address: '10.9.0.1' } ]
}, null);

check('AN ENTRY WITH NO ADDRESS IS SKIPPED, not answered', skipped.ipv4.addr, '10.9.0.1');
check('and an entry with no mask is a host route, 32 (ubus.c:545)', skipped.ipv4.mask, 32);
check('an interface whose whole address list is unusable has no ipv4 at all',
	netifd.normalise({ interface: 'wan', up: true, 'ipv4-address': [ { mask: 24 } ] }, null).ipv4, null);

// The 1-and-0 spelling, in case a build hands the flags over as ints.
let ints = netifd.normalise({ interface: 'wan4', up: 1, pending: 0, available: 1, autostart: 0 }, null);

check('up given as a 1 is still the boolean true', ints.up, true);
check('and a 0 is still the boolean false', ints.pending, false);

check('normalise of something that is not an object is null', netifd.normalise('wan', null), null);
check('and so is an entry with no name at all', netifd.normalise({ up: true }, null), null);
check('a name given explicitly is used - this is the per-name status road',
	netifd.normalise({ up: true }, 'wan9').name, 'wan9');

// ------------------------------------------------------ the router on the bus

let served = fakeBus.connect();

fakeNetifd.seed(upEntry);
fakeNetifd.seed({ interface: 'lan', proto: 'static', device: 'br-lan', l3_device: 'br-lan',
	up: true, pending: false, available: true, autostart: true, uptime: 4000,
	'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ], data: {} });
fakeNetifd.seed({ interface: 'wan6', proto: 'dhcp', up: false, pending: false,
	available: true, autostart: true,
	errors: [ { subsystem: 'dhcp', code: 'NO_DEVICE' } ] });

let aggregate = fakeNetifd.publish(served);

check('the aggregate object is on the bus', type(aggregate), 'object');

// --------------------------------------------------------------------- dump

netifd.resetStats();

let d = netifd.dump();

check('dump answers ok', d.ok, true);
check('with every interface netifd knows about', length(d.ifaces), 3);
check('the first one is normalised, not raw', d.ifaces[0].name, 'wan');
check('and carries its table', d.ifaces[0].table, 10009);
check('bytes is a number, so a capacity model has something to read', type(d.bytes), 'int');
check('and it is not zero', (d.bytes > 0) ? true : false, true);
check('a healthy dump drops nothing, and says so with a number', d.dropped, 0);
check('one call was made', netifd.stats().dumps, 1);

// THE POLICY REFUSAL, and the half that matters is that no call was made.
let asked = fakeNetifd.routerCounts().dump;

let refused = netifd.dump({ known: 2000 });

check('dump ABOVE dump_max IS REFUSED BY POLICY', refused.ok, false);
check('in §4.8\'s own word', refused.reason, 'too-large');
check('carrying what it was told is known', refused.known, 2000);
check('and the ceiling it is above', refused.max, 1160);
check('A POLICY REFUSAL IS NEVER NULL - §4\'s second convention', (refused === null) ? true : false, false);
check('AND NETIFD WAS NOT ASKED, which is the half that matters',
	fakeNetifd.routerCounts().dump, asked);
says('the refusal says where the caller should go instead',
	log.find(/refused by policy/), /the audit is the road/);

// Boot/rejoin must not disconnect netifd by asking for a known oversized dump.
let atStart = netifd.dump({ known: 2000, atStart: true });

check('AT START AN OVERSIZED DUMP IS REFUSED BEFORE RPC', atStart.reason, 'too-large');
check('and netifd was not asked at boot either', fakeNetifd.routerCounts().dump, asked);

// No spelling of atStart bypasses the known-size guard.
check('A TRUTHY atStart DOES NOT BYPASS THE SIZE GUARD',
	netifd.dump({ known: 2000, atStart: 1 }).reason, 'too-large');
check('and neither is the string', netifd.dump({ known: 2000, atStart: 'yes' }).reason, 'too-large');

// dump_max is a uci option with a code default of 1160.
check('the code default is 1160 with nothing in uci', netifd.dumpMax(), 1160);

let seed = fakeUci.cursor();

// A cold caller knows zero, but UCI already describes the complete scope.
// Use a small override so this checks the policy without a huge fake fixture.
for (let name in [ 'cold_a', 'cold_b', 'cold_c' ])
	seed.set('network', name, 'interface');
asked = fakeNetifd.routerCounts().dump;
let cold = netifd.dump({ known: 0, max: 2, atStart: true });
check('COLD START COUNTS CONFIGURED INTERFACES BEFORE DUMP', cold.reason, 'too-large');
check('the configured count survives the refusal', cold.known, 3);
check('COLD START DOES NOT SEND AN OVERSIZED DUMP REQUEST', fakeNetifd.routerCounts().dump, asked);
for (let name in [ 'cold_a', 'cold_b', 'cold_c' ])
	seed.delete('network', name);

seed.set('bm_agent', 'main', 'main');
seed.set('bm_agent', 'main', 'dump_max', '2');

check('and bm_agent.main.dump_max overrides it', netifd.dumpMax(), 2);
check('so three interfaces are now above the ceiling', netifd.dump({ known: 3 }).max, 2);

// THE CEILING IS APPLIED TO THE ANSWER TOO, and this is the assertion that
// gives F16's start-up attempt a failure to have. The pre-flight test reads a
// count the CALLER passed, so at start - where nothing is known yet - it can
// never fire, and a store on its first fill would ingest a router of any size
// while `refusals` stayed at zero. Three interfaces are on this bus against a
// ceiling of two.
netifd.resetStats();

let big = netifd.dump({ atStart: true });

check('A DUMP WHOSE ANSWER IS ABOVE THE CEILING IS REFUSED, atStart INCLUDED', big.ok, false);
check('with the same word the pre-flight refusal uses', big.reason, 'too-large');
check('and known is now the count that CAME BACK, not one the caller passed', big.known, 3);
check('the ceiling it is above', big.max, 2);
check('AND IT COUNTS AS A REFUSAL, never as blind', netifd.stats().refusals, 1);
check('a refused dump is not counted as blind', netifd.stats().blind, 0);
says('the log line says which side of the call refused it',
	log.find(/interfaces answered/), /above dump_max 2/);

seed.set('bm_agent', 'main', 'dump_max', '0');
check('a nonsense ceiling is the code default and not "refuse everything"', netifd.dumpMax(), 1160);
seed.set('bm_agent', 'main', 'dump_max', '');
check('and so is an empty one', netifd.dumpMax(), 1160);

// O56/D86: THE CALLER'S CEILING BEATS UCI, and a call carrying one does not
// read uci at all. Written with a uci value in place that DIFFERS from the
// override, so the assertion can only pass if the override won - an override
// that were silently ignored would answer 7 here, not 4.
seed.set('bm_agent', 'main', 'dump_max', '7');

check('bm_agent.main.dump_max is 7 with nothing handed over', netifd.dumpMax(), 7);
check('A CEILING HANDED OVER BEATS UCI', netifd.dumpMax(4), 4);
check('and dump() passes opts.max down to it', netifd.dump({ known: 5, max: 4 }).max, 4);
check('so a count under the handed ceiling is not refused', netifd.dump({ known: 3, max: 4 }).max, null);

// AN UNUSABLE OVERRIDE IS NOT A CEILING OF ZERO - it falls through to uci, so
// the answer here is 7 and not 1160. `dumpMax` answers a number and has no
// refusal shape to return, so falling through is the only answer that cannot
// change a router's behaviour by accident; it says so on the log first.
netifd.resetStats();

check('a zero handed over falls through to uci', netifd.dumpMax(0), 7);
check('and so does a word', netifd.dumpMax('eleven'), 7);
says('an unusable ceiling is said out loud before it is dropped',
	log.find(/dumpMax/), /is not a count of one or more/);

seed.set('bm_agent', 'main', 'dump_max', '');
check('with uci empty too, an unusable override lands on the code default', netifd.dumpMax(0), 1160);

// NETIFD DID NOT ANSWER: null, never an empty list.
netifd.resetStats();
fakeNetifd.silence('dump', true);

check('A DUMP NETIFD DOES NOT ANSWER IS NULL, NOT AN EMPTY LIST', netifd.dump(), null);
check('and it counts towards blind', netifd.stats().blind, 1);
says('and it says nothing is changed', log.find(/network.interface dump was not answered/),
	/nothing is changed/);

fakeNetifd.silence('dump', false);

fakeBus.lose();
check('a lost bus is null too - the other road to "not read"', netifd.dump(), null);
fakeBus.restore();
check('and connects again', ubus.connect(2), true);
check('the dump works once the bus is back', netifd.dump().ok, true);

// A SHORT LIST AND A SHRINKING ROUTER ARE NOT THE SAME FACT, and a store that
// folds `ifaces` against a count it holds cannot tell them apart without a
// number for what was thrown away. Neither shape below comes off real netifd -
// `netifd_handle_dump` writes `interface` into every entry itself
// (`netifd-src/ubus.c:966`) and walks a vlist keyed by name - which is exactly
// why the fake cannot produce them either and a hand-built bus is the road.
check('a bus answering a half-formed dump is accepted for this block', netifd.attach({ bus: {
	call: () => ({ ok: true, data: { interface: [
		{ interface: 'wan', up: true, ip4table: 10009 },
		'not an interface at all',
		{ up: true },
		{ interface: 'wan', up: true, ip4table: 99999 },
		{ interface: 'lan', up: true }
	] } }),
	subscribe: () => null, has: () => true
} }), true);

let partial = netifd.dump();

check('the entries that normalise are kept', length(partial.ifaces), 2);
check('THE ENTRIES THAT DO NOT ARE COUNTED, not silently dropped', partial.dropped, 3);
check('a duplicate name is one of the three - the FIRST entry is the one kept',
	partial.ifaces[0].table, 10009);
check('and the second name is still there behind it', partial.ifaces[1].name, 'lan');
check('the answer is still ok:true - a partial read is the store\'s decision, not this file\'s',
	partial.ok, true);

check('the real bus comes back before anything else is read', netifd.attach({ bus: ubus }), true);

// ------------------------------------------------------------------- status

netifd.resetStats();

let s = netifd.status('wan');

check('status answers ok', s.ok, true);
check('with the ubus status', s.status, 0);
// Asserted before the name is read off it, and not only for tidiness: the
// per-name reply carries no `interface` key, so a `status` that forgot to pass
// the name would hand back a NULL iface - and reading `.name` off null raises
// on this build ("left-hand side expression is null"), which would end the
// probe rather than fail one line of it.
check('and the reply became an interface object', type(s.iface), 'object');
check('THE NAME IS PUT BACK BY THIS FILE - the per-name reply carries none (ubus.c:947-949)',
	s.iface.name, 'wan');
check('and the interface is normalised', s.iface.table, 10009);
check('one status call was made', netifd.stats().statuses, 1);

// The fixture, asserted before anything is asserted through it. If the fake's
// per-name reply carried `interface` the way the DUMP does (`ubus.c:966`), a
// `status` that forgot to pass the name would look perfectly correct here and
// hand back a null iface on the router.
let raw = ubus.call('network.interface.wan', 'status', {});

check('THE PER-NAME REPLY CARRIES NO interface KEY, so normalise really is given the name',
	exists(raw.data, 'interface'), false);
check('though it does carry the rest of netifd_dump_status', raw.data.ip4table, 10009);

let missing = netifd.status('nosuch');

check('an interface netifd has never heard of is not ok', missing.ok, false);
check('AND STATUS 4 IS "NO SUCH OBJECT"', missing.status, 4);
check('with no interface', missing.iface, null);
check('a name netifd does not know is NOT counted as blind - it is an answer',
	netifd.stats().blind, 0);

let askedStatus = fakeNetifd.routerCounts().status;
let bad = netifd.status('wan/../../etc');

check('a name that is not a section name is refused', bad.ok, false);
check('with INVALID_ARGUMENT rather than a bus status', bad.status, 2);
check('AND NO OBJECT PATH WAS EVER BUILT', fakeNetifd.routerCounts().status, askedStatus);
check('a name that is not a string is refused the same way', netifd.status(null).status, 2);

// A DOT IS THE CHARACTER THE CLASS EXISTS FOR, and the two hostile names above
// do not hold it: a slash and a semicolon are refused by almost any class a
// hand might write, while `[A-Za-z0-9_.]` looks harmless and is not. netifd
// names its per-name objects `"%s.interface.%s"` (`netifd-src/ubus.c:1250`),
// so `wan.lan` addresses `network.interface.wan.lan` - a different object
// from the one the caller meant, and on a router one that may well exist.
check('A NAME WITH A DOT IN IT IS REFUSED - it would address another object',
	netifd.status('wan.lan').status, 2);
check('and up() refuses it too, on the same character set', netifd.up('wan.lan'), false);

fakeNetifd.silence('status', true);
netifd.resetStats();

let quiet = netifd.status('wan');

check('a status netifd does not answer is not ok', quiet.ok, false);
check('and IS counted as blind, unlike a name it simply does not have',
	netifd.stats().blind, 1);

fakeNetifd.silence('status', false);

// ------------------------------------------------------------------ up, down

check('down(wan) is accepted', netifd.down('wan'), true);
check('and netifd really took it down', netifd.status('wan').iface.up, false);
check('up(wan) is accepted', netifd.up('wan'), true);
check('and it is up again - a redial is down then up', netifd.status('wan').iface.up, true);
check('down of an interface netifd does not have is false', netifd.down('nosuch'), false);

let askedUp = fakeNetifd.routerCounts().up;

check('up with a name that is not a section name is refused', netifd.up('wan; reboot'), false);
check('AND NOTHING WAS CALLED', fakeNetifd.routerCounts().up, askedUp);
// `false` alone does not separate "this file refused it" from "the bus could
// not resolve the object", and only the first is a guarantee about what was
// never put in an object path. The log line is what says which happened.
says('and it was THIS FILE that refused it, before any path was built',
	log.find(/netifd.up refused/), /is not a section name/);

// ------------------------------------- reload, and the read-back it requires
//
// THE HEADLINE OF THIS TASK [N2]. The fake applies the pending `ip4table` and
// sends no notify, because the `reload_ip` branch never calls
// `interface_event()` (`interface.c:1390-1405`, `IFEV_UPDATE` only at
// `interface.c:252` and `:763`). A caller that waited for a notify would wait
// for ever; the contract is that it reads the effect back with `status(name)`.

let seenEvents = [];
let watch = netifd.subscribe(function(ev) { push(seenEvents, ev); });

check('a subscriber is registered on the aggregate object', type(watch), 'object');
check('on the object every notify is sent to (ubus.c:1240)', watch.object, 'network.interface');
// THE HANDLE'S SHAPE, AND NOT THIS FILE'S ARGUMENT - see note 5 in this
// probe's header. `api/ubus.subscribe` substitutes `[ object ]` for an empty or
// absent pattern list (`api/ubus.uc:935`) and the object here IS the pattern,
// so nothing on this side of the call can tell a passed list from a defaulted
// one. What is asserted is that the handle a subscriber gets carries exactly
// one pattern and that it is the aggregate object.
check('the handle carries one pattern (which §4.7 requires be passed, unprovable here)',
	length(watch.patterns), 1);
check('and it is the aggregate object', watch.patterns[0], 'network.interface');

fakeNetifd.setPending('wan', 20009);

check('the table netifd is USING has not changed yet', fakeNetifd.tableOf('wan'), 10009);
check('and the caller still reads the old one', netifd.status('wan').iface.table, 10009);

let before = length(seenEvents);

check('reload is accepted', netifd.reload(), true);
check('AND IT EMITTED NO NOTIFY - a caller waiting for one would wait for ever',
	length(seenEvents), before);
check('THE EFFECT IS READ BACK WITH status(name), which is reload\'s whole contract',
	netifd.status('wan').iface.table, 20009);
check('and the dump agrees, so the read-back is not a fixture of one method',
	netifd.dump().ifaces[0].table, 20009);

// THE READ-BACK IS THE CALLER'S AND api/netifd PERFORMS NONE - `reload()` takes
// no name and has nothing to read back with. The three assertions above are
// this probe reading the effect the way §4.8 says a caller must; what they
// hold about the file under test is that `reload()` reaches `network reload`.
//
// WHICH LEAVES THE OTHER ROAD ENTIRELY UNTESTED, and it is the road that
// matters on a router: netifd refusing the call. `netifd_handle_reload` answers
// `UBUS_STATUS_NOT_FOUND` when `netifd_reload()` fails (`netifd-src/ubus.c:48`),
// and a `reload()` that answered true whatever came back would look perfectly
// correct everywhere above.
fakeNetifd.setPending('wan', 30009);
fakeNetifd.silence('reload', true);

check('A RELOAD NETIFD REFUSES IS FALSE, not a silent success', netifd.reload(), false);
says('and it says so, with the bus\'s own reason beside it',
	log.find(/netifd.reload was not accepted/), /the method answered nothing/);
check('AND NOTHING PENDING WAS APPLIED - the read-back still reads the old table',
	netifd.status('wan').iface.table, 20009);

fakeNetifd.silence('reload', false);
check('the reload works once netifd takes calls again', netifd.reload(), true);
check('and the table that was waiting is live now', netifd.status('wan').iface.table, 30009);

fakeNetifd.setPending('wan', 20009);
check('the fixture is put back for the notify block below', netifd.reload(), true);

// ---------------------------------------------------------------- subscribe

seenEvents = [];

fakeNetifd.notifyUpdate('wan');

check('an interface.update notify is delivered', length(seenEvents), 1);
check('as an update event', seenEvents[0].event, 'update');
check('carrying the normalised interface', seenEvents[0].iface.name, 'wan');
check('with the table the reload applied', seenEvents[0].iface.table, 20009);

fakeNetifd.notifyDown('wan6');

check('an interface.down notify is delivered too', length(seenEvents), 2);
check('as a down event', seenEvents[1].event, 'down');
check('and it is the interface that went down, not the one before it', seenEvents[1].iface.name, 'wan6');
check('EVERY NOTIFY IS INGESTED - filtering is the pass trigger\'s job, not this file\'s',
	seenEvents[1].iface.errorCode, 'NO_DEVICE');

fakeNetifd.notifyOther('wan', 'interface.renew');

check('a notify of another type is not delivered as an interface event',
	length(seenEvents), 2);

// A NOTIFY OF THE RIGHT TYPE CARRYING NO INTERFACE NAME. netifd names every
// notify itself (`ubus.c:1238`), so this is the bus answering something else -
// and the one thing it must not become is an event with a null `iface`, which
// a subscriber would read a property off on its next line.
fakeNetifd.notifyNameless('interface.update');

check('AN UPDATE NOTIFY WITH NO INTERFACE NAME IS DROPPED, not delivered half-built',
	length(seenEvents), 2);
says('and the drop is logged with the type that carried it',
	log.find(/carried no interface name/), /interface.update/);

// A SUBSCRIBER WITH NO CALLBACK IS A REFUSAL AND NOT A null, which is the one
// of `subscribe`'s three answers a caller can act on: the fix is at the call
// and no retry will change it. `null` now means the other thing alone -
// `api/ubus.subscribe` handed back no handle, the road worth retrying and the
// road no fixture here drives - so `handle === null` used to catch both and
// catches only the second now. `isRefusal()` is what separates them, and the
// slug is what a caller switches on.
let noCallback = netifd.subscribe(null);

check('a subscriber with no callback is refused', isRefusal(noCallback), true);
says('IN THE SLUG A CALLER SWITCHES ON, not in a null it would have to guess about',
	reasonOf(noCallback), /^no-callback$/);
says('and says what it wanted', log.find(/netifd.subscribe refused/), /needs a callback/);

// A SECOND subscribe disowns the first (O34's other door): this file holds one
// subscription, and a runtime re-subscribing after an `onRemove` must not leave
// the old registration firing on a bus that is still alive.
let second = [];

check('subscribing again hands back a handle', type(netifd.subscribe(function(ev) { push(second, ev); })), 'object');

fakeNetifd.notifyUpdate('wan');

check('the newest subscriber gets the notify', length(second), 1);
check('AND THE FIRST ONE NO LONGER DOES - a second subscribe disowns the first',
	length(seenEvents), 2);

// ----------------------------------------------------------------- devices

fakeNetifd.seedDevices({
	'eth0': { external: false, present: true, type: 'ethernet', up: true, carrier: true,
		auth_status: false, macaddr: '02:11:22:33:44:55' },
	'eth1': { external: false, present: true, type: 'ethernet', up: false, carrier: false,
		auth_status: false },
	'br-lan': { external: false, present: true, type: 'bridge', up: true, carrier: true,
		auth_status: false, macaddr: '02:aa:bb:cc:dd:ee' }
});

let devs = netifd.devices();

check('devices answers one entry per present device (device.c:1336-1345)', length(keys(devs)), 3);
check('present is true for every row - the walk skips the absent ones (device.c:1338-1339)',
	devs['eth0'].present, true);
check('type is unconditional (device.c:1350)', devs['eth0'].type, 'ethernet');
check('up comes from dev->active (device.c:1355)', devs['eth0'].up, true);
check('carrier from dev->link_active (device.c:1356)', devs['eth0'].carrier, true);
check('macaddr only when DEV_OPT_MACADDR is set (device.c:1380-1381)',
	devs['eth0'].macaddr, '02:11:22:33:44:55');
check('AND IT IS NULL WHEN IT IS NOT SET, never an empty string', devs['eth1'].macaddr, null);
check('a device that is down reads carrier false rather than null', devs['eth1'].carrier, false);
check('a bridge is a type like any other', devs['br-lan'].type, 'bridge');

netifd.resetStats();
fakeNetifd.silence('devices', true);

check('devices netifd does not answer is null - api/sysfs.netDevices is the T24 fallback',
	netifd.devices(), null);
check('and it counts as blind', netifd.stats().blind, 1);

fakeNetifd.silence('devices', false);

let beforeNamed = fakeNetifd.routerCounts().devices;
let named = netifd.devices(['eth0', 'eth0', 'absent0']);
check('named device reads return only present requested devices', type(named) == 'object' ? join(',', keys(named)) : null, 'eth0');
check('duplicate device names cost one request', fakeNetifd.routerCounts().devices-beforeNamed, 2);
check('named status preserves the actual MAC', named?.eth0?.macaddr, '02:11:22:33:44:55');
beforeNamed = fakeNetifd.routerCounts().devices;
check('an empty requested set stays empty', length(keys(netifd.devices([]))), 0);
check('an empty requested set makes no aggregate call', fakeNetifd.routerCounts().devices-beforeNamed, 0);
check('a path is refused before any device request', netifd.devices(['../eth0']).reason, 'not-a-device-name');
check('bad names do not reach the bus', fakeNetifd.routerCounts().devices-beforeNamed, 0);
fakeNetifd.silence('devices', true);
check('a failed named status is unread, not an absent device', netifd.devices(['eth0']), null);
fakeNetifd.silence('devices', false);
fakeNetifd.seedDevices({eth0:{present:true,up:true},bad0:{present:null},bad1:{present:true,up:null}});
check('a malformed presence flag invalidates the whole named snapshot', netifd.devices(['eth0','bad0']), null);
check('a missing up fact is unknown, not a down carrier', netifd.devices(['bad1']), null);
fakeNetifd.seedDevices(devs);

// ------------------------------------------------------------------- audit
//
// 120 names at a budget of 50, on the runtime's own `loop.rearming(1000)`
// timer, over three virtual seconds. `done == total` on the tick that finishes
// the sweep and on no other, and THEN IT KEEPS SWEEPING [N4, P15].

let names = [];

for (let i = 1; i <= 120; i++) {
	let name = sprintf('sess%03d', i);

	push(names, name);
	fakeNetifd.seed({ interface: name, proto: 'pppoe', up: true, pending: false,
		available: true, autostart: true, uptime: 60, ip4table: 30000 + i,
		l3_device: 'pppoe-' + name,
		'ipv4-address': [ { address: sprintf('100.71.0.%d', i), mask: 32 } ], data: {} });
}

let auditor = netifd.audit(names, 50);

check('the auditor starts at nothing done', auditor.report().done, 0);
check('knowing how many there are', auditor.report().total, 120);
check('and having swept none of them', auditor.report().sweep, 0);
check('with the budget it was given', auditor.budget(), 50);

let ticks = 0;
let last = null;

// THE TIMER IS THE RUNTIME'S, not api/netifd's - §4.8's audit row says every
// daemon re-arms it on a 1 s `loop.rearming`. This is that daemon.
let armed = loop.rearming(1000, function() {
	ticks++;
	last = auditor.tick();
});

check('the sweep timer is armed', type(armed), 'object');

fakeLoop.advance(1000);
check('after one virtual second, one tick has run', ticks, 1);
check('and 50 names are done', last.done, 50);
check('done is NOT total yet', (last.done == last.total) ? true : false, false);
check('and no sweep has finished', last.sweep, 0);
check('the tick hands back what it read', length(last.ifaces), 50);
check('the first of them normalised', last.ifaces[0].name, 'sess001');
check('with its table', last.ifaces[0].table, 30001);

fakeLoop.advance(1000);
check('after two seconds, 100 are done', last.done, 100);
check('still no sweep', last.sweep, 0);

fakeLoop.advance(1000);
check('AFTER THREE VIRTUAL SECONDS THE SWEEP IS COMPLETE', last.done, 120);
check('AND done EQUALS total ONLY NOW', (last.done == last.total) ? true : false, true);
check('one sweep has finished', last.sweep, 1);
check('the last tick read the remaining 20', length(last.ifaces), 20);

// IT IS A CONTINUOUS SWEEP, NOT ONLY THE INITIAL FILL.
fakeLoop.advance(1000);
check('THE FOURTH SECOND STARTS THE NEXT SWEEP RATHER THAN STOPPING', last.done, 50);
check('done is not total again', (last.done == last.total) ? true : false, false);
check('and the sweep count has not moved', last.sweep, 1);

fakeLoop.advance(2000);
check('and the second sweep completes two seconds later', last.sweep, 2);
check('with everything done again', last.done, 120);

armed.cancel();

// reset() restarts a sweep from the first name - what the runtime does after
// `onRemove`, when netifd has been restarted and the name list is stale.
auditor.tick();
check('a tick mid-sweep has done part of it', auditor.report().done, 50);
check('reset puts it back to the first name', auditor.reset().done, 0);
// AND IT PUTS THE SWEEP COUNT BACK TOO. `reset()`'s documented caller is the
// runtime after `onRemove` - netifd went away - and `sweep` is the evidence
// F16 has a store read `complete` from. Every reading behind those two sweeps
// was taken from a daemon that no longer exists, so carrying the count across
// would let a store read "complete" off a dead netifd.
check('AND THE SWEEP COUNT WITH IT - the readings behind it came off a netifd that is gone',
	auditor.report().sweep, 0);

let restarted = auditor.tick();

check('and the next tick starts at the first name again', restarted.ifaces[0].name, 'sess001');

// A name the auditor cannot read is reported as missing rather than dropped.
let mixed = netifd.audit([ 'wan', 'nosuch', 'lan' ], 3);
let mixedTick = mixed.tick();

check('a sweep over three names finishes in one tick', mixedTick.sweep, 1);
check('reading the two that are there', length(mixedTick.ifaces), 2);
check('AND NAMING THE ONE THAT IS NOT', mixedTick.missing[0], 'nosuch');
check('with nothing dark, because netifd answered every one of them',
	length(mixedTick.dark), 0);

// ------------------- "NETIFD SAYS GONE" AND "NOTHING ANSWERED" ARE NOT ONE
//
// §4's second convention, at the one place a store folds its whole world from.
// `status()` already separates the two - status 4 is netifd ANSWERING that
// there is no such object, anything else is netifd not answering - and an
// auditor that pushed both onto one list would hand a store the same shape for
// "these interfaces are gone" and "the bus was down for this tick". On a
// 5000-name router the first is a fault to act on and the second is a reason
// to change nothing at all.
//
// The silence is `netifd not answering` rather than `fakeBus.lose()` on
// purpose: losing the connection would also strip this file's live
// subscription of the handle it holds (`api/ubus.subscribe`'s `stale()`), and
// this block is about the sweep, not about O34.
let deadBus = netifd.audit([ 'wan', 'nosuch', 'lan' ], 3);

fakeNetifd.silence('status', true);

let darkTick = deadBus.tick();

check('a tick netifd will not answer reads nothing', length(darkTick.ifaces), 0);
check('THE TWO NAMES NETIFD WENT SILENT ON ARE DARK', length(darkTick.dark), 2);
check('and the dark list names them, so a store can say which it could not read',
	darkTick.dark[0], 'wan');
check('WHILE THE ONE NETIFD ANSWERED ABOUT IS STILL MISSING, in the same tick',
	darkTick.missing[0], 'nosuch');
check('which is the whole distinction - one list each, not one list', length(darkTick.missing), 1);
check('the tick still counts what it walked', darkTick.done, 3);
check('AND THE SWEEP DOES NOT COUNT - a sweep that could not read itself is not evidence',
	darkTick.sweep, 0);
check('so a store reading sweep still carries complete:false', deadBus.report().sweep, 0);

fakeNetifd.silence('status', false);

let litTick = deadBus.tick();

check('the next sweep reads the router again', length(litTick.ifaces), 2);
check('with the absent name still absent and nothing dark', length(litTick.dark), 0);
check('AND THAT ONE COUNTS, because every name in it was answered', litTick.sweep, 1);

// One dark name in a THREE-TICK sweep spoils the sweep the third tick
// finishes, not only the tick it happened on - which is why the latch is held
// across the ticks of a sweep rather than read off the last one.
let latched = netifd.audit([ 'wan', 'lan', 'wan6' ], 1);

check('the first tick of the sweep is clean', length(latched.tick().dark), 0);
fakeNetifd.silence('status', true);
check('the second goes dark', length(latched.tick().dark), 1);
fakeNetifd.silence('status', false);

let finishing = latched.tick();

check('the third tick reads its own name', length(finishing.ifaces), 1);
check('AND THE SWEEP IT FINISHES STILL DOES NOT COUNT - the latch is held across ticks',
	finishing.sweep, 0);
check('the sweep after it, read whole, does', latched.tick().sweep, 0);
check('and the one after that finishes it', latched.tick().sweep, 0);

let closing = latched.tick();

check('THREE CLEAN TICKS LATER THE SWEEP COUNTS', closing.sweep, 1);

// The defaults and the edges.
check('the budget defaults to 50 when none is given', netifd.audit(names, null).budget(), 50);
check('and a budget of zero is the default rather than a stalled sweep',
	netifd.audit(names, 0).budget(), 50);

// budget() ALONE PROVES NOTHING ABOUT THE SWEEP: a constant satisfies it. The
// difference between 50 a tick and 5 a tick on a 5000-interface router is the
// 100 seconds §4.8 promises against a quarter of an hour, so the default has
// to be driven and counted, not asked for.
check('AND THE DEFAULTED AUDITOR REALLY READS 50 NAMES A TICK',
	length(netifd.audit(names, null).tick().ifaces), 50);
check('while one given a budget reads that many', length(netifd.audit(names, 7).tick().ifaces), 7);

let none = netifd.audit([], 50);
let noneTick = none.tick();

check('a router with no interfaces sweeps in one tick', noneTick.sweep, 1);

// AND IN ONE TICK ONLY, however long it stays that way. The runtime ticks
// this once a second, so counting an empty list again on every tick put
// 86,400 a day on `sweeps` for the quietest router in the fleet and made the
// number unreadable as "passes over the list". Found by a T30 critic.
let stillNone = none.tick();

check('and a second tick over the same empty list adds none', stillNone.sweep, 1);
check('nor a tenth', none.tick() && none.tick() && none.tick().sweep, 1);
check('and is COMPLETE rather than for ever incomplete', noneTick.done, noneTick.total);

check('a name that is not a section name never reaches the sweep',
	netifd.audit([ 'wan', 'wan; reboot' ], 50).report().total, 1);

// ------------------------------- THE LIST HAS TO BE ABLE TO CHANGE [F16, N4]
//
// Above `dump_max` the dump is refused and the audit IS the fill, so a name
// that appears after start-up can only arrive from a notify. An auditor whose
// list was copied once at construction is frozen exactly where it matters -
// and rebuilding it instead would throw away the cursor and the sweep on every
// interface that dials, so on a churning router the sweep would never finish.
let churn = netifd.audit([ 'wan', 'lan' ], 1);

check('the auditor starts on the two it was given', churn.report().total, 2);
check('and a tick reads the first', churn.tick().ifaces[0].name, 'wan');

let retargeted = churn.names([ 'wan', 'wan6', 'lan' ]);

check('A NEW LIST IS INSTALLED', retargeted.total, 3);
check('AND THE CURSOR IS KEPT ON THE NAME IT WAS ON - lan is still next',
	churn.tick().ifaces[0].name, 'lan');
check('done starts again, because the sweep it counted no longer exists', retargeted.done, 0);
check('the wrap starts the next sweep at the first name', churn.tick().ifaces[0].name, 'wan');
check('AND THE NAME THAT ARRIVED AFTER START-UP IS SWEPT', churn.tick().ifaces[0].name, 'wan6');

// The cursor cannot be kept when the name it was on has gone; the sweep starts
// over rather than pointing at whatever moved into that slot.
let dropped2 = netifd.audit([ 'wan', 'lan', 'wan6' ], 1);

dropped2.tick();
dropped2.names([ 'wan6', 'wan' ]);

check('a cursor whose name has left the list goes back to the first',
	dropped2.tick().ifaces[0].name, 'wan6');
check('and a retargeted list is filtered the same way the first one was',
	netifd.audit([ 'wan' ], 1).names([ 'lan', 'lan; reboot' ]).total, 1);

// ---------------------------------------------------------- the subscription
//
// O34's shape: swapping the bus must DISOWN the old subscription, not drop the
// reference and leave it firing into the old callback for the life of the
// process. `api/ubus.subscribe`'s handle carries a real `remove()`.

// `second` and not `seenEvents`: the second `subscribe` above already disowned
// the first, so the subscription this file HOLDS is the one feeding `second`,
// and that is the one swapping the bus has to let go of.
second = [];
netifd.resetStats();

// The stub bus does two jobs: it is a DIFFERENT bus, which is what the swap
// needs, and it answers `{ok:true}` with a payload that is not an interface,
// which nothing on the real fake can produce - `fakes/ubus.uc`'s `doCall`
// turns a non-object return into UBUS_STATUS_NO_DATA. That is the one road to
// the branch below.
check('attaching a different bus is accepted', netifd.attach({ bus: {
	call: () => ({ ok: true, data: 'a string, not an interface' }),
	subscribe: () => null, has: () => true
} }), true);

fakeNetifd.notifyUpdate('wan');
check('AND THE OLD SUBSCRIPTION NO LONGER FIRES', length(second), 0);
check('the one disowned earlier is still silent too', length(seenEvents), 2);

let unusable = netifd.status('wan');

check('A REPLY THE BUS CARRIED IS NOT THE SAME AS AN INTERFACE', unusable.ok, false);
check('and the caller is handed null rather than a half-built interface', unusable.iface, null);
check('and it counts as blind, because netifd did not answer this either',
	netifd.stats().blind, 1);

check('the real bus goes back', netifd.attach({ bus: ubus }), true);

// -------------------------------------- onRemove and the netifd restart [N4]
//
// §4.8's recovery path, and until now the whole of it was untested: the object
// goes away, `onRemove` fires, the runtime subscribes again and resets the
// auditor. `onRemove` is passed straight through this file, so dropping it on
// the floor would be invisible everywhere else.

let removals = [];
let afterRestart = [];

let restartWatch = netifd.subscribe(function(ev) { push(afterRestart, ev); },
	function(id) { push(removals, id); });

check('a subscriber with an onRemove is registered', type(restartWatch), 'object');

fakeNetifd.notifyUpdate('wan');
check('and it is fed like any other', length(afterRestart), 1);

// What a netifd restart does: `network restart` is `interface_set_down(NULL)`
// and a re-exec a second later (`netifd-src/main.c:281-291`), and every
// `network.interface*` object it held is gone until it registers again.
fakeBus.dropObject('network.interface');

check('THE onRemove IS CALLED WHEN THE OBJECT GOES AWAY', length(removals), 1);
check('carrying the object id and nothing else (ucode-src/lib/ubus.c:2072-2090)',
	type(removals[0]), 'int');

fakeNetifd.publish(served);

let back = netifd.subscribe(function(ev) { push(afterRestart, ev); });

check('re-subscribing once netifd is back works', type(back), 'object');

fakeNetifd.notifyUpdate('wan');
check('AND THE NEW SUBSCRIPTION IS FED', length(afterRestart), 2);

// ----------------------------------------------------------------- stats
//
// `selftest` reads this table by name, so the key set is part of the contract
// and not an implementation detail; four of the six were never asserted at all.

netifd.resetStats();

let counters = netifd.stats();

check('stats carries six counters', length(keys(counters)), 6);
check('and they start at zero after resetStats', counters.notifies, 0);

fakeNetifd.notifyUpdate('wan');
fakeNetifd.notifyDown('wan6');
netifd.dump({ known: 5000 });
netifd.audit([ 'wan' ], 1).tick();

let after = netifd.stats();

check('NOTIFIES ARE COUNTED', after.notifies, 2);
check('REFUSALS ARE COUNTED, and separately from blind', after.refusals, 1);
check('and a refusal is still not blind', after.blind, 0);
check('SWEEPS ARE COUNTED', after.sweeps, 1);
check('the statuses the sweep made are counted too', after.statuses, 1);
check('and the refused dump made no call to count', after.dumps, 0);

// THE TABLE IS A COPY. Handing the live object back lets a caller - or a bug
// one layer up - move this file's own counters, and `selftest` would then be
// reporting whatever the last reader left behind.
after.notifies = 999;
check('STATS HANDS BACK A COPY, never the live counters', netifd.stats().notifies, 2);

let partialAudit = netifd.audit([ 'wan' ], 1);
check('the partial-publication scenario starts from a completed sweep', partialAudit.tick().sweep, 1);
fakeBus.dropObject('network');
fakeBus.dropObject('network.interface.wan');
let partialStatuses = netifd.stats().statuses;
let unavailable = partialAudit.tick();
check('PARTIAL NETIFD PUBLICATION CANNOT COMPLETE AN AUDIT', unavailable.sweep, 0);
check('partial publication does not delete an interface', length(unavailable.missing), 0);
check('partial publication does not ask per-name statuses', netifd.stats().statuses, partialStatuses);
check('even an empty scope stays unread during partial publication', netifd.audit([], 1).tick().available, false);
fakeNetifd.publish(served);
check('a whole new sweep completes once netifd has registered again', partialAudit.tick().sweep, 1);

// The new administrative path uses the same normalization and ceilings while
// leaving this daemon's ubus dispatch alive. A refused start cannot callback
// twice, including providers that callback before returning their refusal.
let asyncReplies = [];
let expectedDump = netifd.dump({ known: length(served) });
check('dumpAsync starts on the real API bus', netifd.dumpAsync({ known: length(served) },
	(v) => push(asyncReplies, v)).ok, true);
check('dumpAsync answers once', length(asyncReplies), 1);
check('dumpAsync preserves normalized dump fields', sprintf('%J', asyncReplies[0]), sprintf('%J', expectedDump));
let beforeAsync = fakeBus.callCount();
asyncReplies = [];
check('dumpAsync preserves preflight refusal', netifd.dumpAsync({ known: 5000 },
	(v) => push(asyncReplies, v)).ok, false);
check('async preflight refusal performs no bus call', fakeBus.callCount(), beforeAsync);
check('async preflight refusal answers exactly once', length(asyncReplies), 1);
check('async refusal preserves too-large reason', reasonOf(asyncReplies[0]), 'too-large');
asyncReplies = [];
check('reloadAsync starts on the real API bus', netifd.reloadAsync((v) => push(asyncReplies, v)).ok, true);
check('reloadAsync answers once', length(asyncReplies), 1);
check('reloadAsync reports acceptance without claiming settled state', asyncReplies[0].ok, true);
check('reloadAsync refuses a missing callback', netifd.reloadAsync(null).ok, false);
check('dumpAsync refuses a missing callback', netifd.dumpAsync({}, null).ok, false);
let asyncBus = { call: () => null, subscribe: () => null, has: () => true,
	callAsync: function(object, method, args, cb) {
		cb({ ok: false, status: 7, reason: 'timed out' });
		return { ok: false, status: 7, reason: 'timed out' };
	} };
netifd.attach({ bus: asyncBus }); asyncReplies = [];
check('reloadAsync retains failed start', netifd.reloadAsync((v) => push(asyncReplies, v)).ok, false);
check('inline answer plus refusal answers once', length(asyncReplies), 1);
check('reload timeout stays unresolved', asyncReplies[0].status, 7);
asyncReplies = [];
check('dumpAsync retains failed start', netifd.dumpAsync({}, (v) => push(asyncReplies, v)).ok, false);
check('unread asynchronous dump is not zero interfaces', asyncReplies[0], null);
check('unread dump answers once', length(asyncReplies), 1);
netifd.attach({ bus: { call: () => null, subscribe: () => null, has: () => true } });
asyncReplies = [];
check('legacy bus cannot silently run a synchronous reload', netifd.reloadAsync((v) => push(asyncReplies, v)).ok, false);
check('legacy bus refusal answers once', length(asyncReplies), 1);
netifd.attach({ bus: ubus });
report();
