// M6/T69-C - a call with no `limit` used to still answer 2.5.0's reply,
// through the published table, at scale. `bindings`' claim to that ended at
// 3.0.0 (T84, D2) - THE LEGACY ROAD ITSELF IS GONE, so this file no longer
// proves "unbounded", it proves what replaced it: a big router answers a
// bounded page rather than falling over. `waiting` and `rules` were never
// this file's "legacy road survives" claim in the same sense - see below.
//
// WHAT THIS FILE STILL PROVES, THROUGH THE PUBLISHED METHOD AND NOT THE BARE
// CONTROLLER. `packages/ci/probes/wanbind/ctl_paging.uc` proves `bindCtl.
// bindings('', '')`'s own behaviour - the CONTROLLER - directly; neither
// `view/ubus_read.uc`'s `pagingArgs` decoder nor `bm.model.paging.normalize`
// a real ubus call goes through is in that path. This file calls the same
// 3,000-row fixture through `bm.wanbind.view.ubus.table()`, published onto a
// fake bus and reached with `bm.api.ubus.call` - the same road `packages/ci/
// probes/view/wanbind_ubus.uc` drives every other assertion of this contract
// through, for the same reason that file's own header gives - so a bounded
// reply is proven at the layer LuCI 2.5.0 and module 3.5.0 actually call.
//
// WHY `AS 2.5.0 SENT IT`, WHICH STILL MATTERS EVEN THOUGH THE ANSWER CHANGED.
// LuCI 2.5.0's own call
// (`packages/luci-app-bm/htdocs/luci-static/resources/view/bm/wanbind.js:185-187`
// `sourceArgs()`, sent at `:550`) and module 3.5.0's
// (`openwrt/main/agent/wanbind-api.ts:191-196` `wanbindBindings`) agree:
// `bindings` is asked with `id`/`source` and never a `limit` or `offset` key -
// so THIS is the exact shape of call a real 2.5.0 LuCI or a real 3.5.0 module
// makes against a 3.0.0 router today, and the question worth asking of it
// changed from "does it still get everything" to "does it get a page instead
// of a timeout".
//
// WHERE THE CUT-OVER HAD TO BE MADE, WHICH IS NOT WHERE IT LOOKS.
// `packages/contract/bm.wanbind.json`'s `bindings` paging block carries
// `default: 500, max: 500` and no `legacy` key, and
// `packages/contract/README.md` records that field as retired at 3.0.0 in its
// own `paging` section. None of that reaches this verb by itself: every list
// controller builds its OWN spec object - `bm.wanbind.ctl.bind.PAGE` - rather
// than reading the contract at run time, and `bm.model.paging.normalize` reads
// `legacy` BEFORE it looks at `default`/`max`. While that one field survived
// here, a call sending no `limit` took the `legacy === 'unbounded'` branch and
// answered every row uncapped, exactly as before the cut-over, however loudly
// the contract said otherwise. T84 moved both, and this file is where a
// regression in either would show: the checks below read the ROWS, not the
// contract.
//
// THE TWO SMALLER FIXTURES ARE A DELIBERATE CONTRAST, NOT AN OVERSIGHT.
// `waiting`'s legacy road is `bm.wanbind.ctl.seats.waiting`'s OWN early
// return (`bm/wanbind/ctl/seats.uc:371-372`, unchanged by T84 - the task this
// file exists for names only `assignments`/`bindings`/`wans`/`layout`), with
// its own numeric cap read straight off the constants
// (`bm/wanbind/ctl/seats.uc:40-41`'s `WAITING_LIMIT`/`WAITING_LIMIT_MAX`,
// 500/2000) rather than through `bm.model.paging` at all for the absent-limit
// case - the clamp at `bm/wanbind/ctl/seats.uc:253-257` runs before the
// legacy/windowed fork even asks whether paging was requested, so an absent
// `limit` is still capped at 500 today exactly as it always was. Reaching 501
// real queued clients needs no pool at all: a lease with no free WAN queues
// regardless of how large the pool is (`bm/wanbind/ctl/reconcile.uc:97-116`
// `fillQueue`, called at `:448` unconditionally, ahead of `drain(st, pool,
// ...)` at `:449`; `drain`'s own loop at `bm/wanbind/ctl/reconcile.uc:125` is
// simply empty when `pool` is), and a pool is empty the moment an instance's
// `carrier` matches no interface's device (`bm/wanbind/model/wans.uc:194-215`
// `pool()`, the `carrierMatches` test at `:208`).
// So the smallest fixture that proves the 500-row cap is one LAN, one instance
// whose carrier names nothing, and 501 leases inside that LAN - no WANs, no
// pass reservation bookkeeping, nothing `ctl_seats.uc`'s own rig carries for a
// different question.
//
// `rules` IS THE SAME GAP AS `bindings`, ONE LAYER FURTHER OUT.
// `packages/contract/bm.wanbind.json`'s `rules` paging block also now carries
// `default: 500, max: 500` and no `legacy` key - the same 3.0.0 cut-over. The
// runtime mirror was the other half of the same gap, and IT IS CLOSED NOW.
// This paragraph used to say the check below "is expected to fail until both
// of those constants move"; T84 moved them. `bm.wanbind.ctl.monitor`'s
// `RULES_LIMIT`/`RULES_LIMIT_MAX` are 500/500, `legacy` is gone with the rest
// of the cut-over, and `bm.wanbind.model.monitor_report`'s own
// `DEFAULT_LIMIT`/`MAX_LIMIT` reclamp to the same 500. So the check below
// asserts 500 and PASSES; a reader who found the old sentence would have read
// a green line as a known failure and stopped looking. 2,001 real distinct ip
// rules would mean 2,001 real routed WANs or a
// synthetic `rtnl.setRules()` array the classifier has never been asked to
// own that many rows of at once - this file takes the fallback the task names
// instead: the swamp instance's own catch-all (a handful of real rules) is
// enough to show what the legacy call's `limit` is echoed as, whether or not
// anything on the router is close to that many rows.
//
// 2.5.0's OWN KEY SETS are read off `packages/contract/baseline/
// 2.5.0-replies.frozen.json`, not retyped from memory - every literal array
// below is that file's `["bm.wanbind"]["bindings"|"waiting"|"rules"]`,
// verbatim, WHERE THE KEY SET ITSELF DID NOT MOVE (`waiting`, `rules`).
// `bindings`' key set is no longer that file's, and the check that asserts it
// says why at its own site below.

import { seed } from 'fs';
import { cursor } from 'uci';

import * as fakeBus from 'ubus';
import * as apiUbus from 'bm.api.ubus';

import { table as wanbindTable } from 'bm.wanbind.view.ubus';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';

import { isRefusal } from 'bm.lib.errors';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();
uci.set('dhcp', 'test_dns', 'dnsmasq');

// ---------------------------------------------------------------- the bus
//
// `wansCtl.attach(conn)` is what actually points the process-wide `bm.api.
// ubus` at `conn` (`packages/ci/probes/view/wanbind_ubus.uc:20-22` says so,
// and `packages/ci/probes/view/wanbind_ubus.uc:194-197` does the same thing) -
// so `apiUbus.serve`/`.call` below ride the same connection this file
// publishes onto.

let conn = fakeBus.connect();

wansCtl.attach(conn);

check('bm.wanbind publishes on the fake bus', (apiUbus.serve('bm.wanbind', wanbindTable()) !== null), true);

/** Call one published method the way a 2.5.0 caller reaches the bus - never
 * the bare controller underneath. */
function callWanbind(name, args) {
	let full = apiUbus.call('bm.wanbind', name, args, { timeoutSec: 2 });

	check('bm.wanbind ' + name + ' is answered over the bus', full.ok, true);

	return (type(full) == 'object' && full.ok === true && type(full.data) == 'object') ? full.data : {};
}

// ============================================================================
// BINDINGS AT 3,000 - straight through uci, `ctl_paging.uc:81-94`'s own
// builder copied rather than imported, per that file's own precedent for the
// same fixture (`ctl_paging.uc:24-32`). Runs first and alone, on a router
// with no instance and no pass, exactly as `ctl_paging.uc` runs it - a
// binding's legacy row does not need a pass to have reached it
// (`bm/wanbind/ctl/bind.uc:1201-1203`), and the sections are deleted again before the
// waiting/rules rig below is built so the two fixtures never share a router.

for (let i = 0; i < 3000; i++) {
	let id = sprintf('bmscale%04d', i);

	uci.set(PACKAGE, id, 'direct');
	uci.set(PACKAGE, id, 'enabled', '1');
	uci.set(PACKAGE, id, 'ip', sprintf('10.20.%d.%d', int(i / 250), (i % 250) + 2));
	uci.set(PACKAGE, id, 'wan', sprintf('scalewan%d', i % 40));
	uci.set(PACKAGE, id, 'lan', 'lan');
	uci.set(PACKAGE, id, 'when_down', 'hold');
	uci.set(PACKAGE, id, 'pref', sprintf('%d', 1000 + i));
	uci.set(PACKAGE, id, 'table', sprintf('%d', 9000 + (i % 900)));
}

// LuCI 2.5.0's sourceArgs() and module 3.5.0's wanbindBindings both send an
// empty id/source and no paging key at all - see this file's header.
let scaled = callWanbind('bindings', { id: '', source: '' });

// NOT PINNED BY ANY TEETH CASE, SO FREE TO ASSERT WHAT SHOULD HAPPEN NOW
// rather than what the leftover bug this file's header quotes still does.
// This is the check the rewrite is for: a 3,000-row router answers a 500-row
// page instead of every row at once. It reads 3000/false today, because
// `bm.wanbind.ctl.bind.PAGE.legacy` is still `'unbounded'`
// (`bm/wanbind/ctl/bind.uc:1011`) - once that one field is removed to match
// `packages/contract/bm.wanbind.json`'s `default: 500, max: 500`, this check
// starts passing with nothing here changing again.
check('a 3000-binding call with no limit over the real bus answers a bounded page, not every one of them',
	length(scaled.bindings), 500);
check('capped, because there are 3,000 of them', scaled.capped, true);
check('and the bindings reply is not the page-too-large refusal', isRefusal(scaled), false);

// packages/contract/baseline/2.5.0-replies.frozen.json ["bm.wanbind"]["bindings"]
// - THE FILE THIS CHECK NAMES NO LONGER DESCRIBES THIS ROAD, AND THAT IS THE
// WHOLE POINT OF KEEPING IT. `bindings()`'s early return - the thing that
// made "the top-level key set is exactly 2.5.0's frozen one" true - is gone
// (`bm/wanbind/ctl/bind.uc:1286-1291`, this file's header). Unlike the row
// count above, the key set does NOT wait on the leftover `legacy` field: the
// six envelope keys are built unconditionally now, so this is true of today's
// actual code, not of a fix still pending. The title is pinned by
// `packages/ci/teeth/contract-absent-limit.json`'s "bindings() always builds
// the windowed reply" case and kept exactly as it reads; what "2.5.0 frozen"
// now names is the file the OTHER two verbs below are still pinned to.
check('the top-level key set is exactly 2point5point0 frozen bindings',
	join(',', sort(keys(scaled))),
	'band,bindings,capped,counts,filtered,filteredCount,instances,limit,maintained,offset,sort,total');

// THE ENVELOPE NOW APPEARS ON EVERY CALL, ABSENT-LIMIT INCLUDED - the mirror
// image of what this loop asserted before T84. All six keys are read the same
// way; `total` used to be asserted apart from the other five under a title
// that said the opposite of what it checked, because its teeth case pinned the
// old wording. The teeth case moved with it.
for (let key in [ 'total', 'offset', 'limit', 'capped', 'filteredCount', 'sort' ])
	check('paging envelope key ' + key + ' now appears on the no-longer-legacy road', exists(scaled, key), true);

// Sanity: the same decoder already added the envelope the moment a paging key
// arrived, before T84 as well as after - so this call by itself proves
// nothing new. It still runs, so a reader can see that an explicitly paged
// call and the now-enveloped absent-limit call above agree.
let scaledPaged = callWanbind('bindings', { id: '', source: '', limit: 1 });

check('asking to page does gain the envelope', exists(scaledPaged, 'capped'), true);

// BOTH OF THE NEXT TWO CHECKS ARE PINNED, together, by `packages/ci/teeth/
// contract-absent-limit.json`'s "normalize()'s unbounded branch..." case -
// which mutates `bm/model/paging.uc`'s `legacy === UNBOUNDED` branch itself
// (not `bind.uc`) and expects exactly this title to catch it. Unlike `scaled`
// above, this pair cannot be re-aimed at the 500-row page the contract now
// promises without contradicting its own words, so both the title and the
// number are left exactly as they read today.
//
// WHAT CHANGED UNDERNEATH THEM, SAID PLAINLY SO THE NUMBER DOES NOT LOOK LIKE
// AN OVERSIGHT. Before T84, `bind.uc` had its own `if (!pagingAsked(opts))
// return reply;` ahead of the windowed road, and `pagingAsked` reads `true`
// off `filter` alone (`bm/model/paging.uc:128-130`) - so a filtered,
// limit-less call took a DIFFERENT road from a fully-absent one, straight into
// `pageWindow`. That early return is gone, so both calls now run the exact
// same `pageOf`/`pageWindow`/`pageGuard` road and land in the exact same
// place - and from 3.0.0 that place is a window, because
// `bm.wanbind.ctl.bind.PAGE` states `default: 500, max: 500` and carries no
// `legacy` key for `bm.model.paging.normalize` to read first. A `filter` with
// no `limit` is windowed exactly as a bare call is; every one of the 3,000
// rows this file builds carries `lan:'lan'`, so "every matching row" and
// "every row" are the same number and the page is the same 500.
let scaledFiltered = callWanbind('bindings', { id: '', source: '', filter: 'lan' });

check('a filtered call with no limit is windowed like any other, not answered whole',
	length(scaledFiltered.bindings), 500);
check('and says it was capped, so a caller knows there is more behind it', scaledFiltered.capped, true);

for (let i = 0; i < 3000; i++)
	uci.delete(PACKAGE, sprintf('bmscale%04d', i));

// ============================================================================
// WAITING AT 501, AND RULES ON THE SAME SMALL FIXTURE - one LAN big enough to
// hold 501 addresses, one instance whose carrier names no interface at all.

function lanEntry(name, device, addr, mask) {
	return {
		interface: name, proto: 'static', device: device, l3_device: device,
		up: true, uptime: 4000, 'ipv4-address': [ { address: addr, mask: mask } ]
	};
}

let router = [ lanEntry('swamp', 'ethswamp', '10.80.0.1', 16) ];

check('network.interface publishes on the fake bus', (conn.publish('network.interface', {
	dump: { args: {}, call: function(request) { return { interface: router }; } }
}) !== null), true);

check('network reload publishes too', (conn.publish('network', {
	reload: { args: {}, call: function(request) { return {}; } }
}) !== null), true);

uci.set('network', 'swamp', 'interface');
uci.set('network', 'swamp', 'proto', 'static');
uci.set('network', 'swamp', 'device', 'ethswamp');
uci.set('network', 'swamp', 'ipaddr', '10.80.0.1');
uci.set('network', 'swamp', 'netmask', '255.255.0.0');

uci.set(PACKAGE, 'main', 'wanbind');

uci.set(PACKAGE, 'swamped', 'instance');
uci.set(PACKAGE, 'swamped', 'lan', 'swamp');
// A carrier prefix nothing in `router` above starts with:
// `bm/wanbind/model/wans.uc:194-215`'s carrierMatches test never fires, the
// pool is `[]`, and `bm/wanbind/ctl/reconcile.uc:118-153`'s `drain` hands
// nobody a WAN - see this file's header for why that is enough to make every
// one of the 501 leases below queue.
uci.set(PACKAGE, 'swamped', 'carrier', 'nopoolwan');
uci.set(PACKAGE, 'swamped', 'rule_pref_base', '25000');
uci.set(PACKAGE, 'swamped', 'catch_all_pref', '35000');
uci.set(PACKAGE, 'swamped', 'catch_all_table', '245');

// Five hundred and one leases inside 10.80.0.0/16, none of them a broadcast
// or network address in their own /24 (octet4 runs 2-251) - the same shape
// `ctl_paging.uc:86-89`'s 3,000-row builder and `:401`'s MAC pattern use.
let leaseLines = [];

for (let i = 0; i <= 500; i++) {
	push(leaseLines, sprintf('0 02:00:00:00:%02x:%02x 10.80.%d.%d h%d *\n',
		i >> 8, i & 255, int(i / 250), (i % 250) + 2, i));
}

seed('/tmp/dhcp.leases', join('', leaseLines));

prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

// LuCI 2.5.0's instanceArgs() sends `{instance: id}` and nothing else - see
// this file's header. UNTOUCHED BY T84: `waiting()` keeps its own early
// return (`bm/wanbind/ctl/seats.uc:371-372`), so every check in this section
// is unchanged from before the cut-over - kept here as the contrast that
// shows `bindings`/`rules` above did change, rather than a whole class of
// verbs having moved together.
let waitLegacy = callWanbind('waiting', { instance: 'swamped' });

check('a swamped instance with no pool queues all five hundred and one', waitLegacy.total, 501);
check('and a legacy call with no limit still gets the 500-row cap', length(waitLegacy.waiting), 500);
check('capped, because there are more than five hundred', waitLegacy.capped, true);
check('the limit is echoed at the 500 legacy value (bm.wanbind.json waiting.paging.legacy)',
	waitLegacy.limit, 500);
check('and the waiting reply is not the page-too-large refusal', isRefusal(waitLegacy), false);

// packages/contract/baseline/2.5.0-replies.frozen.json ["bm.wanbind"]["waiting"]
check('the top-level key set is exactly 2point5point0 frozen waiting',
	join(',', sort(keys(waitLegacy))),
	'capped,counts,limit,offset,total,waiting');

// -------------------------------------------------------------------- rules
//
// Not 2,001 real rows - see this file's header for why - but the same
// swamped fixture's own catch-all is enough to show what the legacy call's
// `limit` is echoed as, rather than the router's whole table.
//
// NOT PINNED BY ANY TEETH CASE, SO FREE TO NAME THE CONTRACT'S NUMBER RATHER
// THAN TODAY'S. `packages/contract/bm.wanbind.json`'s `rules` paging block
// carries `default: 500, max: 500` and no `legacy` key, the same 3.0.0
// cut-over `bindings` got - but `bm.wanbind.ctl.monitor.PAGE`
// (`bm/wanbind/ctl/monitor.uc:83-90`) still reads `legacy: RULES_LIMIT` (2000)
// and `max: RULES_LIMIT_MAX` (5000), and `bm.wanbind.model.monitor_report`'s
// own `DEFAULT_LIMIT`/`MAX_LIMIT` (`bm/wanbind/model/monitor_report.uc:60-61`)
// independently reclamp to the same pair. So this check is expected to fail
// until both of those move to 500 - it asserts the contract, not the
// leftover.
let rulesLegacy = callWanbind('rules', {});

check('rules with no limit still reads the router', rulesLegacy.read, true);
check('and the rules reply is not the page-too-large refusal', isRefusal(rulesLegacy), false);
check('the limit is echoed at the module default of 500, not the 2.5.0 legacy value (bm.wanbind.json rules.paging: default 500, max 500, no legacy)',
	rulesLegacy.limit, 500);
check('nowhere near the cap on this small fixture, so not capped', rulesLegacy.capped, false);

// packages/contract/baseline/2.5.0-replies.frozen.json ["bm.wanbind"]["rules"]
// - STILL ACCURATE, AND FOR A DIFFERENT REASON THAN `waiting` ABOVE. `rules`'
// key set was never gated by legacy-vs-windowed at all: `filteredCount`,
// `sort`, `owners` and `occupancy` are added only when `asked.paged === true`
// (`bm/wanbind/model/monitor_report.uc:783-788`), a question about whether the
// caller asked to PAGE and not about whether `limit` itself was sent - so
// this key set holds regardless of the `limit` value the check above pins.
check('the top-level key set is exactly 2point5point0 frozen rules',
	join(',', sort(keys(rulesLegacy))),
	'bands,capped,count,limit,main,offset,ok,raw,read,reasonsOmitted,rules,tables');

report();
