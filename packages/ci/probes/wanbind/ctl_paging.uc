// Paging on `bindings`, `assignments`, `waiting` and `events` - T64's §6a
// envelope, and the legacy road that keeps every caller written before it
// answered exactly as it always was.
//
// `bindings` AND `assignments` LEFT THAT ROAD AT 3.0.0 (T84, D2); `waiting`
// AND `events` DID NOT. `bindings()`'s and `assignments()`'s own `if
// (!pagingAsked(opts)) return reply;` early returns are gone
// (`bm/wanbind/ctl/bind.uc:1286-1291`, `bm/wanbind/ctl/seats.uc:223-228`), so
// a call naming none of the four paging keys now runs the same
// `pageOf`/`pageWindow`/`pageGuard` road a windowed call does and carries the
// full envelope either way - the "legacy answers exactly today's key set"
// checks below assert that key set, not the six/one-key shape it used to be.
// `waiting()` keeps its own separate early return exactly as it was (T84 never
// touched it), so its section here is unchanged.
//
// THE ROW COUNT ON THAT ABSENT-EVERYTHING ROAD IS A SEPARATE QUESTION FROM THE
// KEY SET, AND IT HAS NOT ACTUALLY MOVED. `bm.wanbind.ctl.bind.PAGE` still
// carries `legacy: 'unbounded'` (`bm/wanbind/ctl/bind.uc:1011`) and
// `bm.wanbind.ctl.seats.PAGE_ASSIGNMENTS` still carries `legacy: 'unbounded'`
// (`bm/wanbind/ctl/seats.uc:56`) - the one field `packages/contract/
// bm.wanbind.json` no longer states for either verb (`default: 500, max: 500`,
// no `legacy` - `packages/contract/README.md` records the field as retired at
// 3.0.0 in its own `paging` section). `bm.model.paging.normalize` reads that field before it reads
// `default`/`max` (`bm/model/paging.uc:159-181`), so a call naming NO paging
// key at all - not even `limit: 0` - still takes the unbounded branch and
// answers every row uncapped. `SCALE` below is where that shows: the 3,000-row
// legacy call still answers 3,000, not the 500-row default page the contract
// now promises. This file cannot fix that (`bm/wanbind` is out of scope here),
// and the check that names the number is pinned by `packages/ci/teeth/
// wanbind-ctl-paging.json`, so it is left exactly as it reads today rather
// than rewritten to assert a cap the code does not yet enforce - see the scale
// section below for the full account.
//
// THE RIG IS `ctl_seats.uc`'s, with two additions: fifteen `config direct`
// sections for the free-text filter and sort assertions `bindings` needs, and
// four more leases than `home` has WANs, so `waiting` has something in its
// queue to page through. Everything else - the router, the instance, the
// guard policy - is that file's fixture, verbatim, because a second copy of
// it that drifted would be a probe measuring its own fixture instead of the
// daemon.
//
// THE FIFTEEN NAME A WAN OF THEIR OWN, NOT ONE OF `home`'S THREE. A one-to-one
// binding takes its WAN out of the instance's pool for as long as it holds it
// (`bm.wanbind.ctl.pass.reservedWans`, verified by `wanbind-service.uc`'s
// "four WANs, one held, pool of three") - so fifteen of them round-robined
// across `f1`/`f2`/`f3` claim every WAN `home` has, and the seven leases below
// have nowhere left to be seated. `spare0` names no section in
// `/etc/config/network` at all, which a binding is allowed to point at
// (`bm.wanbind.model.direct_resolve.readWan` answers "not an interface netifd
// knows about" for it rather than raising) and which is not `home`'s LAN or
// carrier either, so it reserves nothing `home` needs.
//
// THE SCALE CASE RUNS FIRST, AND ALONE, on a cursor with nothing else on it.
// `bm.wanbind.ctl.bind.bindings` reads a fresh `bm.wanbind.config.snapshot()`
// on every call, so the fixture for "does a legacy read of 3,000 rows still
// answer all of them, and does a windowed one cap at 500 without being
// refused for size" is three thousand raw sections and nothing else - no
// instance, no pass, no netifd. Answering it with `home` and its bindings
// already on the router would mean the count this section asserts is not the
// count the fixture built. The sections are deleted again before the rig
// above is built, so the two fixtures never share a router.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as seatsCtl from 'bm.wanbind.ctl.seats';
import * as eventsCtl from 'bm.wanbind.ctl.events';

import { isRefusal } from 'bm.lib.errors';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

/**
 * Row `i` of a paged list, or null when the page holds no such row.
 *
 * Every section below reaches into a windowed reply by position to compare
 * two rows - "does an offset move the window", "does a sort order them" - and
 * a reply that came back short of what the fixture was built to produce is
 * itself a defect one of the `check()`s above already reports. Indexing
 * straight into `[0]`/`[1]` for the comparison turns that reported defect
 * into an unrelated `Reference error` that stops every check below it from
 * running at all, so this reads the row defensively and leaves the missing
 * row to fail its own, nameable check instead.
 */
function at(list, i) {
	return (type(list) == 'array' && i < length(list)) ? list[i] : null;
}

/** One field off `at(list, i)`, or null when there is no such row. */
function col(list, i, key) {
	let row = at(list, i);

	return (type(row) == 'object') ? row[key] : null;
}

// ============================================================================
// SCALE: 3,000 bindings, straight through the uci fake.

for (let i = 0; i < 3000; i++) {
	let id = sprintf('bmscale%04d', i);

	uci.set(PACKAGE, id, 'direct');
	uci.set(PACKAGE, id, 'enabled', '1');
	// Two octets carry the index (third 0-11, fourth 2-251), so every address
	// is distinct and neither a network nor a broadcast address.
	uci.set(PACKAGE, id, 'ip', sprintf('10.20.%d.%d', int(i / 250), (i % 250) + 2));
	uci.set(PACKAGE, id, 'wan', sprintf('scalewan%d', i % 40));
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'when_down', 'hold');
	uci.set(PACKAGE, id, 'pref', sprintf('%d', 1000 + i));
	uci.set(PACKAGE, id, 'table', sprintf('%d', 9000 + (i % 900)));
}

// A CALL NAMING NONE OF THE FOUR PAGING KEYS IS WINDOWED FROM 3.0.0, and this
// is the check that says so at scale. Until the cut-over it answered all three
// thousand: `bindings()` had an early return for an unasked-for page, and
// `PAGE.legacy` was `'unbounded'` so `bm.model.paging.normalize` answered
// `limit:0` even after that return was deleted. Both had to go, and the second
// is the one a reader will not think to look for - the spec is hand-written in
// `bm/wanbind/ctl/bind.uc` rather than read from the contract, and `normalize`
// reads `legacy` before `default`/`max`.
let scaled = bindCtl.bindings('', '');

check('a 3,000-binding read with no paging key answers one page of them', length(scaled.bindings), 500);
check('and says it was capped', scaled.capped, true);
check('and is not the page-too-large shape', isRefusal(scaled), false);

// `{ limit: 0 }` is SENT, not absent - `bm.model.paging.normalize` reads
// `limit: 0` as "the default page" (`sent(args,'limit')` is true, and
// `rows(args.limit,0) > 0` is false, so `page.limit` falls to `fallback`)
// rather than through the `legacy` branch above, so this road was already
// windowed at 500 before T84 and is untouched by it. It is the contrast that
// makes `scaled` above worth keeping: one call with nothing typed at all,
// still unbounded; one call that types the sentinel for "give me a page",
// already capped. Both are true of today's code at once.
let scaledPage = bindCtl.bindings('', '', { limit: 0 });

check('asked for a page, an unbounded verb windows at the module default of 500',
	length(scaledPage.bindings), 500);
check('capped, because there are 3,000 of them', scaledPage.capped, true);
check('and five hundred rows is not refused for size', isRefusal(scaledPage), false);

for (let i = 0; i < 3000; i++)
	uci.delete(PACKAGE, sprintf('bmscale%04d', i));

// ============================================================================
// THE RIG - `ctl_seats.uc`'s fixture.

function entry(name, proto, device, addr, table) {
	let one = {
		interface: name,
		proto: proto,
		device: device,
		l3_device: device,
		up: true,
		uptime: 900,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};

	if (table)
		one.ip4table = sprintf('%d', table);

	return one;
};

let router = [
	entry('lan', 'static', 'eth1', '192.0.2.1', 0),
	entry('wan', 'dhcp', 'eth2', '203.0.113.10', 0),
	entry('f1', 'dhcp', 'eth4.101', '100.64.1.3', 10101),
	entry('f2', 'dhcp', 'eth4.102', '100.64.1.4', 10102),
	entry('f3', 'dhcp', 'eth4.103', '100.64.1.5', 10103)
];

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return { interface: router };

		if (object == 'network' && method == 'reload')
			return {};

		return null;
	}
};

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth2', gateway: '203.0.113.1', table: 254 }
]);

for (let one in router) {
	uci.set('network', one.interface, 'interface');
	uci.set('network', one.interface, 'proto', one.proto);
	uci.set('network', one.interface, 'device', one.device);

	if (one.ip4table)
		uci.set('network', one.interface, 'ip4table', one.ip4table);
}

uci.set('network', 'wan', 'gateway', '203.0.113.1');
uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');
uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);
uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'wan', 'f1', 'f2', 'f3' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth4');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '30000');
uci.set(PACKAGE, 'home', 'catch_all_table', '253');

// The guard policy `ctl_seats.uc` runs the unarmed writes against - not one of
// the four verbs this file drives arms it either.
uci.set('bm_agent', 'main', 'agent');
uci.set('bm_agent', 'main', 'guard', 'off');

// Fifteen one-to-one bindings, for the free-text filter and sort assertions.
// Named `desk N` on purpose: filtering on `desk 1` matches "desk 1" and every
// "desk 1N" - six of the fifteen - which is what the filteredCount assertion
// below is measured against. All fifteen leave by `spare0` - see above for
// why none of them may be `f1`, `f2` or `f3`.
for (let i = 0; i < 15; i++) {
	let id = sprintf('bmp%02d', i);

	uci.set(PACKAGE, id, 'direct');
	uci.set(PACKAGE, id, 'name', sprintf('desk %d', i));
	uci.set(PACKAGE, id, 'enabled', '1');
	uci.set(PACKAGE, id, 'ip', sprintf('198.51.100.%d', 10 + i));
	uci.set(PACKAGE, id, 'wan', 'spare0');
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'when_down', 'hold');
	uci.set(PACKAGE, id, 'pref', sprintf('%d', 1000 + i));
	uci.set(PACKAGE, id, 'table', sprintf('%d', 9000 + i));
}

// Seven leases on three WANs: the first three take a WAN each, the other four
// queue - `wanbind-generator.uc`'s own arithmetic, one client per WAN by
// default. Hostnames are seven distinct words, none a substring of another,
// so a filter naming one of them matches exactly one row.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:01 192.0.2.50 alpha *\n' +
	'0 aa:bb:cc:dd:ee:02 192.0.2.51 bravo *\n' +
	'0 aa:bb:cc:dd:ee:03 192.0.2.52 charlie *\n' +
	'0 aa:bb:cc:dd:ee:04 192.0.2.53 delta *\n' +
	'0 aa:bb:cc:dd:ee:05 192.0.2.54 echo *\n' +
	'0 aa:bb:cc:dd:ee:06 192.0.2.55 foxtrot *\n' +
	'0 aa:bb:cc:dd:ee:07 192.0.2.56 golf *\n');

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
eventsCtl.reset();
passCtl.pass();

// ============================================================================
// BINDINGS - `bm/wanbind/ctl/bind.uc`.

// PINNED BY THE SAME TEETH FILE ("legacy bindings answers exactly today's key
// set"), but this one is not stuck: the mutation it guards
// (`if (!pagingAsked(opts)) { reply.total = length(shown); return reply; }`)
// targets the early return that `bind.uc:1286-1291` says ended at 3.0.0, and
// the title only ever promised "today's key set" - never a number of keys -
// so today's key set is simply the full envelope now, six names larger.
let legacy = bindCtl.bindings('', '');

check('legacy bindings answers exactly today\'s key set',
	sprintf('%J', sort(keys(legacy))),
	sprintf('%J', sort([ 'bindings', 'filtered', 'counts', 'instances', 'band', 'maintained',
		'total', 'filteredCount', 'offset', 'limit', 'capped', 'sort' ])));
check('fifteen by hand and three seated by home', length(legacy.bindings), 18);
check('the counts agree: fifteen manual', legacy.counts.manual, 15);
check('and three derived', legacy.counts.derived, 3);

let full = bindCtl.bindings('', '', { limit: 10000 });

check('a page with room for all of them gives the legacy road\'s own rows, in the same order',
	sprintf('%J', legacy.bindings), sprintf('%J', full.bindings));

let onePage = bindCtl.bindings('', '', { limit: 1 });

check('bindings: a page of one is one row', length(onePage.bindings), 1);
check('bindings: capped, because there are more', onePage.capped, true);
check('bindings: total counts the whole router', onePage.total, 18);
check('bindings: filteredCount equals total when nothing was filtered', onePage.filteredCount, 18);
check('bindings: offset defaults to nought', onePage.offset, 0);
check('bindings: limit is echoed', onePage.limit, 1);
check('bindings: sort is the empty string - nothing was asked for', onePage.sort, '');
check('bindings: filtered stays the bool it always was, on a windowed reply too', type(onePage.filtered), 'bool');
check('bindings: and it reads false - neither id nor source was named', onePage.filtered, false);

let secondPage = bindCtl.bindings('', '', { limit: 1, offset: 1 });

check('bindings: an offset moves the window',
	(col(secondPage.bindings, 0, 'id') != col(onePage.bindings, 0, 'id')), true);

let narrowed = bindCtl.bindings('', 'manual', { limit: 100 });

check('total counts the source-narrowed rows before the text filter: fifteen by hand',
	narrowed.total, 15);
check('and filtered reads true - a source was named', narrowed.filtered, true);

let named = bindCtl.bindings('', 'manual', { filter: 'desk 1', limit: 100 });

check('a text filter narrows further: "desk 1" matches six of the fifteen',
	named.filteredCount, 6);
check('which is fewer than the total it was drawn from', (named.filteredCount < named.total), true);

let byPrefAsc = bindCtl.bindings('', '', { sort: 'pref', limit: 100 });
let byPrefDesc = bindCtl.bindings('', '', { sort: '-pref', limit: 100 });

check('bindings: sorting by a listed key orders the rows',
	(col(byPrefAsc.bindings, 0, 'pref') <= col(byPrefAsc.bindings, 1, 'pref')), true);
check('bindings: and the echo names the key', byPrefAsc.sort, 'pref');
check('bindings: a leading minus reverses it',
	(col(byPrefDesc.bindings, 0, 'pref') >= col(byPrefDesc.bindings, 1, 'pref')), true);

let unlistedSort = bindCtl.bindings('', '', { sort: 'evidence', limit: 100 });

check('a sort key the contract does not list sorts nothing, and the echo says so',
	unlistedSort.sort, '');

let bindSample = at(legacy.bindings, 0);

for (let field in bindCtl.PAGE.filterFields)
	check('bindings filterField "' + field + '" is a key a real row carries', exists(bindSample, field), true);

// ============================================================================
// ASSIGNMENTS - `bm/wanbind/ctl/seats.uc`.

// NOT PINNED BY ANY TEETH CASE (`packages/ci/teeth/` has none naming this
// title), so unlike `bindings` above this one is free to say what changed:
// `assignments()`'s early return ended at 3.0.0 too (`bm/wanbind/ctl/
// seats.uc:223-228`, this file's header), so a call naming no paging key no
// longer answers one key - it answers the whole envelope.
let assignLegacy = seatsCtl.assignments('home');

check('legacy assignments answers exactly today\'s key set, not one key',
	sprintf('%J', sort(keys(assignLegacy))),
	sprintf('%J', sort([ 'assignments', 'total', 'filteredCount', 'offset', 'limit', 'capped', 'sort' ])));
check('three clients are seated, one per WAN', length(assignLegacy.assignments), 3);

let assignFull = seatsCtl.assignments('home', { limit: 100 });

check('a page with room for all of them gives the same rows',
	sprintf('%J', assignLegacy.assignments), sprintf('%J', assignFull.assignments));

let assignOne = seatsCtl.assignments('home', { limit: 1 });

check('assignments: a page of one is one row', length(assignOne.assignments), 1);
check('assignments: capped, because there are more', assignOne.capped, true);
check('assignments: total counts all three', assignOne.total, 3);
check('assignments: filteredCount equals total when nothing was filtered', assignOne.filteredCount, 3);
check('assignments: sort is empty - nothing was asked for', assignOne.sort, '');

let assignOffset = seatsCtl.assignments('home', { limit: 1, offset: 1 });

check('assignments: an offset moves the window',
	(col(assignOffset.assignments, 0, 'mac') != col(assignOne.assignments, 0, 'mac')), true);

let assignByWan = seatsCtl.assignments('home', { sort: 'wan', limit: 100 });
let assignByWanDesc = seatsCtl.assignments('home', { sort: '-wan', limit: 100 });

check('assignments: sorting by a listed key orders the rows',
	(col(assignByWan.assignments, 0, 'wan') <= col(assignByWan.assignments, 1, 'wan')), true);
check('assignments: and reverses with a leading minus',
	(col(assignByWanDesc.assignments, 0, 'wan') >= col(assignByWanDesc.assignments, 1, 'wan')), true);

let assignUnsorted = seatsCtl.assignments('home', { sort: 'table', limit: 100 });

check('assignments: an unlisted sort key echoes the empty string', assignUnsorted.sort, '');

let assignFiltered = seatsCtl.assignments('home', { filter: col(assignLegacy.assignments, 0, 'wan'), limit: 100 });

check('a filter on wan narrows to the rows that match',
	(assignFiltered.filteredCount < assignFiltered.total), true);
check('and finds at least the one it was drawn from', (assignFiltered.filteredCount >= 1), true);

let assignSample = at(assignLegacy.assignments, 0);

for (let field in seatsCtl.PAGE_ASSIGNMENTS.filterFields)
	check('assignments filterField "' + field + '" is a key a real row carries', exists(assignSample, field), true);

// More than a default page, without changing the seven-client waiting rig.
let savedHome = seatsCtl.get('home');
let manySeats = { instance: { id: 'home' }, devices: {}, assignedAt: {}, wanOwners: { scale: {} } };
for (let i = 0; i < 1201; i++) {
	let mac = sprintf('02:00:00:00:%02x:%02x', int(i / 256), i % 256);
	manySeats.wanOwners.scale[mac] = true;
	manySeats.devices[mac] = { ip: sprintf('10.44.%d.%d', int(i / 250), i % 250 + 1), host: sprintf('seat-%04d', i), pref: 1000 + i, table: 9000 };
	manySeats.assignedAt[mac] = i;
}
seatsCtl.put('home', manySeats);
let defaultSeats = seatsCtl.assignments('home');
check('1,201 assignments without a query returns only the default 500', length(defaultSeats.assignments), 500);
check('assignment total counts beyond the first page', defaultSeats.total, 1201);
check('the default assignment page is explicitly capped', defaultSeats.capped, true);
let seenSeats = {};
for (let offset = 0; offset < 1201; offset += 500) {
	let page = seatsCtl.assignments('home', { offset: offset, limit: 500, sort: 'mac' });
	check('assignment page reports the full total at ' + offset, page.total, 1201);
	check('assignment page capped is accurate at ' + offset, page.capped, offset < 1000);
	for (let row in page.assignments) seenSeats[row.mac] = true;
}
check('walking assignments loses no rows and duplicates none', length(keys(seenSeats)), 1201);
let filteredSeats = seatsCtl.assignments('home', { filter: 'seat-12', limit: 50 });
check('filter retains the pre-filter assignment total', filteredSeats.total, 1201);
check('filter reports the matching assignment count', filteredSeats.filteredCount, 1);
check('filter finds the row after the first thousand', filteredSeats.assignments[0].host, 'seat-1200');
seatsCtl.put('home', savedHome);

// ============================================================================
// WAITING - `bm/wanbind/ctl/seats.uc`.

let waitLegacy = seatsCtl.waiting('home', {});

check('legacy waiting answers exactly today\'s key set',
	sprintf('%J', sort(keys(waitLegacy))),
	sprintf('%J', sort([ 'waiting', 'total', 'counts', 'limit', 'offset', 'capped' ])));
check('four clients did not fit on three WANs', waitLegacy.total, 4);
check('all four come back under the 500 default', length(waitLegacy.waiting), 4);
check('and today\'s default limit is 500', waitLegacy.limit, 500);

let waitCapped = seatsCtl.waiting('home', { limit: 9000 });

check('a limit above the ceiling is capped at 2000', waitCapped.limit, 2000);

let waitOne = seatsCtl.waiting('home', { limit: 1 });

check('waiting: a page of one is one row', length(waitOne.waiting), 1);
check('waiting: capped, because there are more', waitOne.capped, true);
check('waiting: total counts the whole queue', waitOne.total, 4);
check('waiting: filteredCount equals total when nothing was filtered', waitOne.filteredCount, 4);
check('waiting: sort is empty - nothing was asked for', waitOne.sort, '');

let waitOffset = seatsCtl.waiting('home', { limit: 1, offset: 1 });

check('waiting: an offset moves the window',
	(col(waitOffset.waiting, 0, 'mac') != col(waitOne.waiting, 0, 'mac')), true);
check('waiting keeps its queue position on the second page', col(waitOffset.waiting, 0, 'position'), 2);

let waitHost = col(waitLegacy.waiting, 0, 'host');
let waitFiltered = seatsCtl.waiting('home', { filter: waitHost, limit: 100 });

check('a filter on host narrows to the one client named', waitFiltered.filteredCount, 1);
check('which is fewer than the whole queue', (waitFiltered.filteredCount < waitFiltered.total), true);
let lastWaiting = seatsCtl.waiting('home', { filter: 'golf', limit: 1 });
check('filtering does not renumber the queue', col(lastWaiting.waiting, 0, 'position'), 4);

let waitByMac = seatsCtl.waiting('home', { sort: 'mac', limit: 100 });
let waitByMacDesc = seatsCtl.waiting('home', { sort: '-mac', limit: 100 });

check('waiting: sorting by a listed key orders the rows',
	(col(waitByMac.waiting, 0, 'mac') <= col(waitByMac.waiting, 1, 'mac')), true);
check('waiting: and reverses with a leading minus',
	(col(waitByMacDesc.waiting, 0, 'mac') >= col(waitByMacDesc.waiting, 1, 'mac')), true);

let waitUnsorted = seatsCtl.waiting('home', { sort: 'reason', limit: 100 });

check('waiting: an unlisted sort key echoes the empty string', waitUnsorted.sort, '');

let waitSample = at(waitLegacy.waiting, 0);

for (let field in seatsCtl.PAGE_WAITING.filterFields)
	check('waiting filterField "' + field + '" is a key a real row carries', exists(waitSample, field), true);

// ============================================================================
// EVENTS - `bm/wanbind/ctl/events.uc`.
//
// A ring of its own, so the two hundred pushed here are not mixed with
// `home`'s handful of seat changes above.

for (let i = 0; i < 250; i++) {
	eventsCtl.record('ringtest', 'bound',
		{ mac: sprintf('02:00:00:00:%02x:%02x', i >> 8, i & 255), wan: 'f1' });
}

let evLegacy = eventsCtl.list('ringtest', {});

check('a ring keeps two hundred transitions', evLegacy.total, 200);
check('the default page is fifty', length(evLegacy.events), 50);
check('and the limit is echoed', evLegacy.limit, 50);
check('capped - fifty of two hundred came back', evLegacy.capped, true);

let evZero = eventsCtl.list('ringtest', { limit: 0 });

check('limit:0 is the default page, not every row, on events too', evZero.limit, 50);

let evBig = eventsCtl.list('ringtest', { limit: 500 });

check('a limit above the ring width is capped at 200, not at 500', evBig.limit, 200);
check('and every kept transition comes back, because 200 fit exactly',
	length(evBig.events), 200);
check('not capped - the whole ring is on this page', evBig.capped, false);

report();
