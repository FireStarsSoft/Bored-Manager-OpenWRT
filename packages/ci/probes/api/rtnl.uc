// §4.9's attach, backend switch and reads, against `packages/ci/fakes/rtnl.uc`
// - a tiny kernel this file seeds by hand and then reads back, not a stand-in
// that stores nothing. The writes are `./rtnl_writes.uc`, the routes
// `./rtnl_routes.uc`, the listener `./rtnl_listen.uc` and the link/address
// dumps `./rtnl_links.uc`.
//
// WHY §4.9 IS FIVE PROBE FILES AND NOT ONE, which is a fact about this harness
// rather than about the code. ucode's stdout is block-buffered and
// `bm.lib.log`'s `warn()` is not, so on a run where the two are the same pipe
// (`scripts/check-ucode.sh:179`) an `err` line lands INSIDE whichever `ok`
// line the 4 KB flush boundary happens to fall in. `scripts/teeth.mjs` matches
// a case's `expect` against those lines (`namesExpectGreenUcode`,
// `teeth.mjs:932-935`), so an assertion unlucky enough to sit on the boundary
// cannot be proven red at all - it is refused as naming no assertion. Keeping
// each file's output well under one buffer is what keeps every assertion here
// quotable. The same corruption is visible today in `./loop.uc`'s output.
//
// WHAT THIS PROBE IS NOT EVIDENCE FOR: there is no socket and no kernel. The
// fake re-implements what a rule dump answers; `bm/api/rtnl_rules.uc`'s header
// lists the rest.
//
// OWN DOUBLE, NOT THE SHARED FAKE (rtnl): two half-modules exist to be REFUSED by attach, so what stays on the seam is the shared kernel attached above them
//
// Both are `{ error: kernel.error }` and `{ request: kernel.request }` - the
// shared fake with one half taken away, handed over so `attach` can turn them
// down (`:48-52`, which asserts the refusal says NOTHING was swapped). The
// gate counts them because a cut-down module IS a double by its rule
// (`packages/docs/layers.md#anchor:own-double`), and it cannot see that a refused attach
// never reached the seam. Declaring it is cheaper than teaching the gate to
// read a return value, and it is the true sentence either way.

import * as rtnl from 'bm.api.rtnl';
import * as fast from 'bm.api.fast';
import * as uciApi from 'bm.api.uci';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';
import * as fakeUci from 'uci';

import { check, says, report } from 'probe';

log.capture();

const C = kernel.const;

// ------------------------------------------------------------------- attach
//
// §4 convention 4, and the one way of getting it wrong that matters here: four
// files share one module, so a half-attached facade is a process reading one
// router for its rules and another for its routes.

check('the facade attaches all four files at once', rtnl.attach({ rtnl: kernel }), true);
check('a module with no request() is refused', rtnl.attach({ rtnl: { error: kernel.error } }), false);
check('and one with no error() is refused too - the write discipline needs both',
	rtnl.attach({ rtnl: { request: kernel.request } }), false);
says('the refusal names the shape an rtnl has and says nothing was swapped',
	log.find(/rtnl.attach refused/), /NOTHING was swapped/);

// ------------------------------------------------------- the backend switch

check('backend() answers the ucode string', rtnl.backend(), 'ucode');
check('because fast.load() finds no native module', fast.load().available, false);
says('and says which module it did not find', fast.load().reason, /no bmfast module/);

// The other road into `available:false`: the router has the module and does
// not want it. Written through a raw cursor and then invalidated, because the
// point is the flag and not `api/uci`'s write path.
let cur = fakeUci.cursor();
cur.set('bm_agent', 'main', 'main');
cur.set('bm_agent', 'main', 'native', '0');
cur.commit('bm_agent');
uciApi.invalidate('bm_agent');

says('bm_agent.main.native = 0 turns the native path off by name', fast.refresh().reason,
	/native is off/);

cur.set('bm_agent', 'main', 'native', '1');
cur.commit('bm_agent');
uciApi.invalidate('bm_agent');

check('and with the flag back on the answer is the missing module again, not the switch',
	fast.refresh().available, false);

// O56/D86: THE CALLER'S FLAG BEATS UCI, and a call carrying one reads no uci
// at all. `native '1'` is on disk throughout this block, so the only way the
// first assertion can pass is if the handed-over `false` won.
says('A NATIVE FLAG HANDED OVER BEATS UCI', fast.load({ native: false }).reason,
	/flag handed over is off/);
says('and the uci spelling is still the one uci gets', fast.load({ native: true }).reason,
	/no bmfast module/);
says('a uci-shaped string works as an override too', fast.load({ native: 'no' }).reason,
	/flag handed over is off/);

// AN OVERRIDDEN CALL DOES NOT POISON THE CACHE. The three api files that ask
// the plain question on the hot path must not inherit one caller's what-if.
check('the plain answer is still the missing module, not the handed-over flag',
	fast.load().available, false);
says('and its reason is the module one, not the switch one', fast.load().reason,
	/no bmfast module/);

// AN UNUSABLE FLAG FALLS THROUGH TO UCI rather than reading as "off" - which
// is what `uci.boolean` would have done with it, and is the one outcome this
// argument must not have.
says('an unusable flag falls through to the uci road', fast.load({ native: 'banana' }).reason,
	/no bmfast module/);
says('and says so before it drops it', log.find(/native flag handed over/),
	/bm_agent.main.native is read instead/);

// report() carries the same door, so `bm.agent info.native` can answer the
// what-if without writing to uci to find out.
says('report(opts) passes the flag through', fast.report({ native: false }).reason,
	/flag handed over is off/);
check('and still hands back no module handle', exists(fast.report({ native: false }), 'mod'), false);

// `report()` is what `bm.agent info.native` answers with, and it is the same
// answer WITHOUT the module handle - a bus reply is JSON and a resource is not.
let native = fast.report();

check('report() says the same thing about availability', native.available, false);
check('with the abi it could not read as 0, not null', native.abi, 0);
check('and features as a list a caller can iterate rather than a null', length(native.features), 0);
check('AND NO MODULE HANDLE ON IT - report() is a bus reply and a C resource is not JSON',
	exists(native, 'mod'), false);

// ---------------------------------------------------------------- the reads
//
// `rules()` drops a rule on TWO counts, not one, and the fixture below carries
// only the first: every rule in it that has a source has a table too. So the
// table half of the filter gets its own rule here, seeded and taken away
// again. Without it, deleting `|| type(one.table) != 'int'` left every probe
// in the tree green.

kernel.setRules([ { priority: 400, src: '10.0.0.4/32' } ]);

check('A RULE WITH A SOURCE AND NO TABLE IS NOT THE SHAPE THIS PACKAGE WRITES EITHER - the filter drops on both counts',
	length(rtnl.rules()), 0);
check('and allRules() still sees it, with the table it did not carry as 0',
	rtnl.allRules()[0].table, 0);

// Three rules of three different shapes, which is the whole of why this file
// has three readers rather than one.

// The third one is netifd's shape: no source, no destination, and an `iif`.
// netifd sends FRA_IFNAME for it (`netifd-src/system-linux.c:3653-3654`) and
// the module answers that under `iif` (`ucode-src/lib/rtnl.c:1200`), so
// "selector-less" here means the two SELECTORS and not "nothing readable" -
// which is what §4.8 and §4.9 say about this rule and is a design defect.
kernel.setRules([
	{ priority: 100, src: '10.0.0.7/32', table: 201 },
	{ priority: 30000, dst: '203.0.113.0/24', table: 202 },
	{ priority: 90003, table: 254, iif: 'lo' }
]);

check('rules() keeps only what carries a source and a table', length(rtnl.rules()), 1);
check('allRules() keeps every one, netifd\'s and the kernel\'s included',
	length(rtnl.allRules()), 3);
check('AND IT KEEPS THE iif THE BARE RULE CARRIES - netifd\'s own rule has no source and no destination, but it is not unreadable',
	rtnl.allRules()[2].iif, 'lo');
check('destRules() finds the LAN-local escape and nothing else', length(rtnl.destRules()), 1);
check('and the escape keeps the mask it was written with', rtnl.destRules()[0].dst, '203.0.113.0/24');

// ------------------------------------------------------- the RuleSet handle

rtnl.resetRuleDumps();

let set = rtnl.rules4();

check('one handle costs one dump', rtnl.ruleDumpsMade(), 1);
check('the snapshot holds every rule the router has', set.count(), 3);

set.band(0, 99999);
set.find(100);
set.bySrc('10.0.0.7/32');

check('and every further question off it costs no more', rtnl.ruleDumpsMade(), 1);

check('THE SELECTOR-LESS RULE IS VISIBLE ONLY THROUGH THE HANDLE - no source, no destination, and a table',
	set.hasBare(90003, 254), true);
check('a priority carrying a selector is not a bare rule', set.hasBare(100, 201), false);
check('band() takes the priorities a flush would sweep', length(set.band(30000, 90003)), 2);
check('find() answers a list, because two rules at one priority is a state the kernel allows',
	length(set.find(100)), 1);
check('bySrc() answers the rule this package writes', length(set.bySrc('10.0.0.7/32')), 1);

let page = set.page(1, 1, null);

check('page() answers one row from the offset it was given', length(page.rows), 1);
check('with the whole count beside it, so a caller can say one of N', page.total, 3);
check('and a filter narrows the count as well as the rows',
	set.page(0, 10, '203.0.113').total, 1);

let diff = set.diff([ '100|10.0.0.7/32||201', '900|10.0.0.9/32||201' ]);

check('diff() names what is not on the router yet', length(diff.missing), 1);
check('and what the router holds that nobody asked for', length(diff.extra), 2);

// The priorities are deliberately 100, 300 and 2000: `default_cmp` compares
// two strings with `strcmp` (`ucode-src/lib.c:1427-1431`), so an unpadded key
// would sort them "100", "2000", "300" and read perfectly right on any fixture
// whose numbers happen to have the same number of digits.
kernel.setRules([
	{ priority: 2000, src: '10.0.0.3/32', table: 1 },
	{ priority: 100, src: '10.0.0.1/32', table: 1 },
	{ priority: 300, src: '10.0.0.2/32', table: 1 }
]);

let ordered = rtnl.rules4().all();

check('THE SNAPSHOT IS ORDERED BY PRIORITY FROM A ZERO-PADDED KEY - the sort carries no comparator, so the padding is what makes 300 come before 2000',
	sprintf('%d,%d,%d', ordered[0].pref, ordered[1].pref, ordered[2].pref), '100,300,2000');

report();
