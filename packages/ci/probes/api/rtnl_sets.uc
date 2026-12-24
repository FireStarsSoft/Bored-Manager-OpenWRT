// The three §4.9 snapshot handles - `rules4()`, `routes4()`, `addrs4()` - and
// the one thing all three get wrong in the same way if nobody is watching.
// Split from `./rtnl.uc` for the buffering reason that file's header gives.
//
// WHAT THIS FILE IS ABOUT: A SNAPSHOT MAY NOT LOSE A ROW THE DUMP CARRIED.
// Each constructor sorts an array of precomputed keys and then walks the keys
// back through a map to recover the records - and the key is a SORT key, not
// an identity. The kernel takes two rules at one priority, two nexthops to one
// destination out of one device, and the dumps carry fields no key reads. A
// `byKey[k] = one` map keyed on that kept the last record of each group and
// repeated it for the rest, so `all()` named a rule the router does not hold
// and hid one it does - while `count()` stayed right, which is what made it
// invisible from every direction downstream. Each key holds a queue now.
//
// WHAT IT IS NOT EVIDENCE FOR: there is no kernel. `packages/ci/fakes/rtnl.uc`
// holds what it is told and hands it back; whether a real `fib_rules` would
// ever produce two of these rows at once is not a question anything here can
// answer, and it is not the question either - a constructor that drops rows it
// was handed is wrong before the kernel is consulted.

import * as rtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';
import * as store from 'rtnl_links';

import { check, report } from 'probe';

log.capture();

const C = kernel.const;

check('the fake kernel is attached', rtnl.attach({ rtnl: kernel }), true);

// ------------------------------------------------------- RuleSet: three rules
//
// One priority, one table, one (absent) selector, three different fwmarks -
// which is one sort key three times over. `fwmark` is `FRA_FWMARK`
// (`ucode-src/lib/rtnl.c:1198`) and no key in this tree reads it.

kernel.setRules([
	{ priority: 32765, table: 254, fwmark: 256 },
	{ priority: 32765, table: 254, fwmark: 512 },
	{ priority: 32765, table: 254, fwmark: 1024 }
]);

let ruleSet = rtnl.rules4();

check('the snapshot counts all three', ruleSet.count(), 3);

let marks = [];

for (let one in ruleSet.all())
	push(marks, one.fwmark);

check('AND ALL THREE ARE STILL THERE AFTER THE SORT - one sort key held by three rules must not become one rule three times',
	sprintf('%J', sort(marks)), sprintf('%J', [ 256, 512, 1024 ]));

// ------------------------------------------------------ RouteSet: two nexthops

kernel.setRoutes([
	{ table: 201, dst: '', oif: 'wan', gateway: '10.0.0.1' },
	{ table: 201, dst: '', oif: 'wan', gateway: '10.0.0.2' }
]);

let both = rtnl.routes4().table(201);
let gateways = [];

for (let one in both)
	push(gateways, one.gateway);

check('TWO NEXTHOPS OUT OF ONE DEVICE SURVIVE THE SNAPSHOT - table, destination and device are not an identity',
	sprintf('%J', sort(gateways)), sprintf('%J', [ '10.0.0.1', '10.0.0.2' ]));

// ------------------------------------------- RouteSet: the key is zero-padded
//
// Tables of three different widths, because `default_cmp` compares two strings
// with `strcmp` (`ucode-src/lib.c:1427-1431`): an unpadded key orders 2000
// before 5 and reads perfectly right on any fixture whose numbers happen to
// have the same number of digits. `all()` is the only window on that order
// that crosses tables.

kernel.setRoutes([
	{ table: 2000, dst: '10.2.0.0/24', oif: 'wan' },
	{ table: 5, dst: '10.5.0.0/24', oif: 'wan' },
	{ table: 201, dst: '10.1.0.0/24', oif: 'wan' }
]);

let byTable = [];

for (let one in rtnl.routes4().all())
	push(byTable, one.table);

check('THE ROUTE SNAPSHOT IS ORDERED BY A ZERO-PADDED TABLE - the sort carries no comparator, so the padding is what puts 201 before 2000',
	sprintf('%J', byTable), sprintf('%J', [ 5, 201, 2000 ]));

// ------------------------------------------------------------ AddrSet: rows

store.setAddrs([
	store.addrEntry('wan', '198.51.100.9/32'),
	store.addrEntry('wan', '198.51.100.9/32', { scope: 253 }),
	store.addrEntry('br-lan', '10.0.0.1/24')
]);

let addrSet = rtnl.addrs4();

check('the AddrSet counts every row the dump carried', addrSet.count(), 3);
check('AND ANSWERS BOTH ROWS THAT SHARE A DEVICE AND AN ADDRESS - device plus address is the sort key, not the record',
	length(addrSet.byIp('198.51.100.9')), 2);
check('with the two scopes still told apart, which is the field no key reads',
	sprintf('%d,%d', addrSet.byIp('198.51.100.9')[0].scope, addrSet.byIp('198.51.100.9')[1].scope),
	'0,253');

// ------------------------------------------------------------- diff and band
//
// `extra` is what a reconcile pass would DELETE, so what it names is the whole
// question. The kernel's own local/main/default rules sit at 0, 32766 and
// 32767 and nobody asked for any of them.

kernel.setRules([
	{ priority: 0, table: 255 },
	{ priority: 32766, table: 254 },
	{ priority: 32767, table: 253 },
	{ priority: 100, src: '10.0.0.7/32', table: 201 }
]);

let banded = rtnl.rules4().diff([ '100|10.0.0.7/32||201' ], 100, 199);

check('nothing is missing - the rule the caller wants is on the router', length(banded.missing), 0);
check('AND NOTHING THE KERNEL PUT THERE IS CALLED extra - a delete loop fed an unbanded extra would take the router\'s routing off',
	length(banded.extra), 0);

let unbanded = rtnl.rules4().diff([ '100|10.0.0.7/32||201' ]);

check('without a band extra is router-wide, which is what §4.9\'s own spelling of the call answers',
	length(unbanded.extra), 3);
check('and a lower bound alone bands it the way band(lo) does - two spellings of a band in one file is how they drift',
	length(rtnl.rules4().diff([ ], 32766).extra), 2);

let all = rtnl.rules4();

check('band(lo) with no upper bound means from lo upwards, not the empty list a zero ceiling made of it',
	length(all.band(32766)), 2);
check('and a band that names both ends still holds only that band', length(all.band(0, 100)), 2);

// ------------------------------------------------- one keyOf, two readers
//
// `verifyPresent` and `diff` are the two questions a reconcile pass asks about
// the same rule, and they share `keyOf`. Sharing the key is not enough: they
// have to walk the same RECORD SHAPE too, and for a while they did not.
// `verifyPresent` read `rules()`, which drops every rule carrying no SOURCE
// selector, so a LAN-local escape written by `addDest()` came back missing on
// every pass for ever - and then EEXIST when the caller rewrote it - while
// `diff()`, off `allRules()`, found it. Both walk `allRules()` now.

kernel.setRules([ { priority: 30000, dst: '203.0.113.10/24', table: 202 } ]);

let dest = rtnl.verifyPresent([ { pref: 30000, dst: '203.0.113.10/24', table: 202 } ]);

check('A DESTINATION RULE THE KERNEL IS HOLDING IS VERIFIED PRESENT - the reader behind verifyPresent keeps both selectors',
	length(dest.present), 1);
check('with nothing called missing', length(dest.missing), 0);
check('AND diff() AGREES WITH IT ABOUT THE SAME RULE, off the same record shape',
	length(rtnl.rules4().diff([ '30000||203.0.113.10/24|202' ]).missing), 0);

// The same fault the other way round: a source rule called present against a
// kernel rule that also carries a destination, which is a different rule.
kernel.setRules([ { priority: 100, src: '10.0.0.7/32', dst: '198.51.100.0/24', table: 201 } ]);

check('A RULE CARRYING BOTH SELECTORS IS NOT THE SOURCE RULE AT THE SAME PRIORITY',
	length(rtnl.verifyPresent([ { pref: 100, cidr: '10.0.0.7/32', table: 201 } ]).present), 0);
check('and diff() says the same thing about it', length(rtnl.rules4().diff([ '100|10.0.0.7/32||201' ]).missing), 1);

report();
