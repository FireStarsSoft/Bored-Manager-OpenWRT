// Paging on `layout` and `wans` (`bm.wanbind.ctl.info`), and filter/sort on
// `rules` (`bm.wanbind.ctl.monitor`) - T64's three remaining paged verbs.
//
// THE RIG IS `ctl_pass.uc`'s one-instance router, trimmed to five WANs instead
// of sixteen: enough for a page of one to be capped and a page with room for
// all of them not to be, without paying for rows this file never looks at.
// One hand-placed binding and two leases inside the instance's range give
// `rulesReport` a manual rule, a client rule and the catch-all beneath both to
// filter and sort by - the same three shapes `wanbind/monitor_model.uc`
// exercises with arrays it writes by hand, produced here by a real pass
// through the real controllers instead.
//
// WHAT THIS ASKS THAT NEITHER OTHER PROBE DOES. `monitor_model.uc` drives
// `bm.wanbind.model.monitor_report.report` with a fixture nothing on a router
// ever built, which is the only way to prove the model is pure; `ctl_wans.uc`
// drives the facts store with no instance and no pass at all. This file is the
// one place `bm.wanbind.ctl.info.interfaces`/`wanList` and `bm.wanbind.ctl.
// monitor.rulesReport` are asked to page, filter and sort a router these
// controllers themselves built - which is the only way to know that
// `PAGE_INTERFACES`, `PAGE_WANLIST` and `ctl/monitor.uc`'s `PAGE` each name a
// column a REAL row carries, and not one a fixture author remembered to add.
//
// LAYOUT AND WANS ARE NO LONGER "LEGACY" ROADS AT 3.0.0 (T84, D2). Both used
// to answer a bare, unenveloped reply the moment a caller sent none of the
// four paging keys - the `interfaces()`/`wanList()` early returns that T84
// deleted from `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/info.uc`. From 3.0.0 both
// build the §6a envelope unconditionally, so the two key-set checks below grew
// six keys apiece even though nothing about what a caller has to SEND changed.
// `rules` keeps its own separate rule below (see that section): its key set
// was never legacy-vs-windowed in the first place.

import { cursor } from 'uci';
import { seed } from 'fs';

import * as rtnl from 'rtnl';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as wansModel from 'bm.wanbind.model.wans';
import * as prepareCtl from 'bm.wanbind.ctl.prepare';
import * as reloadCtl from 'bm.wanbind.ctl.reload';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as optionsCtl from 'bm.wanbind.ctl.options';
import * as monitorCtl from 'bm.wanbind.ctl.monitor';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// ----------------------------------------------------------------- the router

function lan(name, device, addr) {
	return {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 40000,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};
};

function wan(index) {
	return {
		interface: sprintf('w%02d', index),
		proto: 'dhcp',
		device: sprintf('eth1.%d', 10 + index),
		l3_device: sprintf('eth1.%d', 10 + index),
		up: true,
		uptime: 900,
		ip4table: sprintf('%d', 10000 + index),
		'ipv4-address': [ { address: sprintf('203.0.113.%d', index), mask: 24 } ]
	};
};

// Six interfaces: the LAN and five WANs. Neither `interfaces()` nor
// `wanList()` drops the LAN from its list - only `loopback` is skipped, by
// `bm.wanbind.model.layout.classify` - so this is the row count both verbs'
// legacy replies are checked against below.
let router = [ lan('lan', 'br-lan', '10.9.0.1') ];

for (let i = 1; i <= 5; i++)
	push(router, wan(i));

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return { interface: router };

		if (object == 'network' && method == 'reload')
			return {};

		return null;
	}
};

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

for (let i = 1; i <= 5; i++) {
	let name = sprintf('w%02d', i);

	uci.set('network', name, 'interface');
	uci.set('network', name, 'proto', 'dhcp');
	uci.set('network', name, 'device', sprintf('eth1.%d', 10 + i));
	uci.set('network', name, 'ip4table', sprintf('%d', 10000 + i));
}

uci.set('dhcp', 'lan', 'dhcp');
uci.set('dhcp', 'lan', 'interface', 'lan');

uci.set('firewall', 'lanzone', 'zone');
uci.set('firewall', 'lanzone', 'name', 'lan');
uci.set('firewall', 'lanzone', 'network', [ 'lan' ]);

uci.set('firewall', 'wanzone', 'zone');
uci.set('firewall', 'wanzone', 'name', 'wan');
uci.set('firewall', 'wanzone', 'network', [ 'w01', 'w02', 'w03', 'w04', 'w05' ]);
uci.set('firewall', 'wanzone', 'masq', '1');

rtnl.setRoutes([
	{ family: 2, type: 1, oif: 'eth1.11', gateway: '203.0.113.254', table: 254 }
]);
rtnl.setRules([]);

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');
uci.set(PACKAGE, 'main', 'direct_pref_base', '19000');

uci.set(PACKAGE, 'home', 'instance');
uci.set(PACKAGE, 'home', 'lan', 'lan');
uci.set(PACKAGE, 'home', 'carrier', 'eth1');
uci.set(PACKAGE, 'home', 'rule_pref_base', '20000');
uci.set(PACKAGE, 'home', 'catch_all_pref', '20900');
uci.set(PACKAGE, 'home', 'catch_all_table', '201');
uci.set(PACKAGE, 'home', 'range_from', '10.9.0.20');
uci.set(PACKAGE, 'home', 'range_to', '10.9.0.30');

// One hand-placed binding, so a pass writes a MANUAL rule beside the catch-all
// and the client rules the two leases below earn - three of the seven owners
// `ctl/monitor.uc`'s `PAGE.filterFields` can be searched by, without needing
// the whole classifier fixture `monitor_model.uc` writes by hand.
uci.set(PACKAGE, 'deskone', 'direct');
uci.set(PACKAGE, 'deskone', 'ip', '10.9.0.200');
uci.set(PACKAGE, 'deskone', 'wan', 'w01');
uci.set(PACKAGE, 'deskone', 'lan', 'lan');
uci.set(PACKAGE, 'deskone', 'pref', '19000');
uci.set(PACKAGE, 'deskone', 'table', '10001');

// Two leases inside `home`'s range, so the pass seats two clients and writes
// their rules alongside the catch-all that would otherwise be the only thing
// on the page.
seed('/tmp/dhcp.leases',
	'0 aa:bb:cc:dd:ee:21 10.9.0.21 alpha *\n' +
	'0 aa:bb:cc:dd:ee:22 10.9.0.22 bravo *\n');

wansCtl.attach(bus);
prepareCtl.attachSystem((command, timeout) => 0);
reloadCtl.load();
passCtl.pass();

check('ordinary info does not request the support scan', infoCtl.info().support, null);
let supported = infoCtl.info({ support: true }).support;
check('support counts every logical WAN in the real controller fixture', supported.wan.configured, 5);
check('support counts leases and the distinct static direct binding', supported.lan.configured, 3);
check('support active WANs come from the complete store', supported.wan.active, 5);

// ============================================================================
// LAYOUT - `bm.wanbind.ctl.info.interfaces`.

// THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2, `bm/wanbind/ctl/info.uc:463-468`).
// A call naming none of the four paging keys used to get back exactly
// `{interfaces, ok, stated}` - the bare pre-T64 shape - because `interfaces()`
// returned before it ever built the windowed envelope. That early return is
// gone: every call now runs the same `pageOf`/`pageWindow`/`pageGuard` road,
// so the key set below is the full §6a envelope even when nothing was typed.
// The title keeps saying "legacy" because it is still today's answer to a
// caller who asks for nothing - what changed is what that answer contains.
let ifaceLegacy = infoCtl.interfaces();

check('legacy layout answers exactly today\'s key set',
	sprintf('%J', sort(keys(ifaceLegacy))),
	'[ "auditing", "capped", "filteredCount", "interfaces", "limit", "offset", "ok", "read", "sort", "stated", "total" ]');
check('six interfaces: the LAN and five WANs', length(ifaceLegacy.interfaces), 6);

let ifaceFull = infoCtl.interfaces({ limit: 100 });

check('a page with room for all of them gives the legacy road\'s own rows, in the same order',
	sprintf('%J', ifaceLegacy.interfaces), sprintf('%J', ifaceFull.interfaces));

let ifaceOne = infoCtl.interfaces({ limit: 1 });

check('a page of one is one row', length(ifaceOne.interfaces), 1);
check('capped, because there are more', ifaceOne.capped, true);
check('total counts every interface', ifaceOne.total, 6);
check('filteredCount equals total when nothing was filtered', ifaceOne.filteredCount, 6);
check('offset defaults to nought', ifaceOne.offset, 0);
check('limit is echoed', ifaceOne.limit, 1);
check('layout: sort is the empty string - nothing was asked for', ifaceOne.sort, '');

let ifaceByName = infoCtl.interfaces({ sort: 'name', limit: 100 });
let ifaceByNameDesc = infoCtl.interfaces({ sort: '-name', limit: 100 });

check('layout: sorting by a listed key orders the rows',
	(ifaceByName.interfaces[0].name <= ifaceByName.interfaces[1].name), true);
check('and a leading minus reverses it',
	(ifaceByNameDesc.interfaces[0].name >= ifaceByNameDesc.interfaces[1].name), true);

let ifaceUnsorted = infoCtl.interfaces({ sort: 'cidr', limit: 100 });

check('layout: an unlisted sort key echoes the empty string', ifaceUnsorted.sort, '');

let ifaceFiltered = infoCtl.interfaces({ filter: 'lan' });

check('a filter narrows to the interface named', length(ifaceFiltered.interfaces), 1);
check('and it is the LAN', ifaceFiltered.interfaces[0].name, 'lan');
check('layout: filteredCount narrows with the filter', ifaceFiltered.filteredCount, 1);

let ifaceSample = ifaceLegacy.interfaces[0];

for (let field in infoCtl.PAGE_INTERFACES.filterFields)
	check('layout filterField "' + field + '" is a key a real row carries', exists(ifaceSample, field), true);

// ============================================================================
// WANS - `bm.wanbind.ctl.info.wanList`.

// THE LEGACY ROAD ENDED AT 3.0.0 (T84, D2, `bm/wanbind/ctl/info.uc:753-758`),
// the same as `layout` above: `wanList()`'s own early return is gone, so a
// call naming none of the four paging keys now carries the full envelope
// alongside `carriers`, which stays unwindowed (see the header).
let wanLegacy = infoCtl.wanList();

check('legacy wans answers exactly today\'s key set',
	sprintf('%J', sort(keys(wanLegacy))),
	'[ "auditing", "capped", "carriers", "filteredCount", "limit", "offset", "ok", "read", "reason", "sort", "total", "wans" ]');
check('six rows: the LAN and five WANs', length(wanLegacy.wans), 6);

let wanFull = infoCtl.wanList({ limit: 100 });

check('a page with room for all of them gives the legacy road\'s own rows, in the same order',
	sprintf('%J', wanLegacy.wans), sprintf('%J', wanFull.wans));
check('and carries the same carriers - never windowed',
	sprintf('%J', wanLegacy.carriers), sprintf('%J', wanFull.carriers));

let wanOne = infoCtl.wanList({ limit: 1 });

check('a page of one is one row', length(wanOne.wans), 1);
check('capped, because there are more', wanOne.capped, true);
check('total counts every row', wanOne.total, 6);
check('filteredCount equals total when nothing was filtered', wanOne.filteredCount, 6);
check('wans: sort is the empty string - nothing was asked for', wanOne.sort, '');
check('carriers is not cut down to the one page either',
	length(wanOne.carriers), length(wanLegacy.carriers));

let wanByName = infoCtl.wanList({ sort: 'name', limit: 100 });
let wanByNameDesc = infoCtl.wanList({ sort: '-name', limit: 100 });

check('wans: sorting by a listed key orders the rows',
	(wanByName.wans[0].name <= wanByName.wans[1].name), true);
check('and a leading minus reverses it',
	(wanByNameDesc.wans[0].name >= wanByNameDesc.wans[1].name), true);

let wanUnsorted = infoCtl.wanList({ sort: 'device', limit: 100 });

check('wans: an unlisted sort key echoes the empty string', wanUnsorted.sort, '');

let wanFiltered = infoCtl.wanList({ filter: 'w01' });

check('a filter narrows to the WAN named', length(wanFiltered.wans), 1);
check('and it is the one asked for', wanFiltered.wans[0].name, 'w01');
check('wans: filteredCount narrows with the filter', wanFiltered.filteredCount, 1);

let wanSample = wanLegacy.wans[0];

for (let field in infoCtl.PAGE_WANLIST.filterFields)
	check('wans filterField "' + field + '" is a key a real row carries', exists(wanSample, field), true);

// ============================================================================
// WHETHER THE ROUTER WAS READ WHOLE (T79, design §5.4) - on `info`, and on the
// windowed `wans`/`layout` replies. Their legacy key sets are held above,
// exactly as a 2.5.0 caller read them; this is what the windowed road gains.

let facts = infoCtl.info();

check('info says the WAN facts were read whole', facts.read, true);
check('in the store\'s own word as well', facts.complete, true);
check('and that nothing is being audited', facts.auditing, null);

check('a windowed wans reply says its list is the whole router', wanOne.read, true);
check('with no audit under way', wanOne.auditing, null);
check('a windowed layout reply says the same', ifaceOne.read, true);
check('with no audit under way either', ifaceOne.auditing, null);

// A store the audit has not finished, as it is above the dump ceiling: `info`
// hands its state on as the store holds it, and puts it back afterwards so
// the rules section below reads the router it has always read. The sweep's
// own arithmetic is `ctl_wans.uc`'s claim; this one is the wiring.
wansModel.setComplete(wansCtl.facts(), false);
wansModel.setAuditing(wansCtl.facts(), { done: 2, total: 6, sweep: 0 });

let halfRead = infoCtl.info();

check('info says so when the store is not read whole', halfRead.read, false);
check('and in the store\'s word', halfRead.complete, false);
check('with how far the audit has got', sprintf('%J', halfRead.auditing), '{ "done": 2, "total": 6, "sweep": 0 }');

wansModel.setAuditing(wansCtl.facts(), null);
wansModel.setComplete(wansCtl.facts(), true);

// ============================================================================
// RULES - `bm.wanbind.ctl.monitor.rulesReport`, filter and sort only. Paging
// itself (`offset`/`limit`/`capped`) is `ctl/pass.uc`'s and
// `wanbind-scale.uc`'s claim already; what T64 adds here is `filteredCount`,
// `sort`, and the fact that neither is on a reply nobody asked to page.
//
// UNLIKE LAYOUT AND WANS ABOVE, THIS KEY SET DID NOT GROW AT 3.0.0. `rules`
// never had a bare-vs-enveloped shape to begin with - `filteredCount`, `sort`,
// `owners` and `occupancy` have always been gated by `asked.paged === true`
// alone (`bm/wanbind/model/monitor_report.uc:783-788`), which is a fact about
// whether a caller asked to PAGE and not about whether `limit` itself was
// sent. So the twelve keys below are unchanged. `tables` is not asserted here
// either way - this call sends no `tables: true`, so it carries only the main
// table's row (`monitor_scale.uc` and `wanbind/monitor_model.uc` pin the
// switch itself).

let rulesLegacy = monitorCtl.rulesReport({});

check('legacy rules answers exactly today\'s key set', sprintf('%J', sort(keys(rulesLegacy))),
	'[ "bands", "capped", "count", "limit", "main", "offset", "ok", "raw", "read", "reasonsOmitted", "rules", "tables" ]');
check('the router was read', rulesLegacy.read, true);

let rulesPaged = monitorCtl.rulesReport({ limit: 500 });

check('asking to page gains filteredCount', exists(rulesPaged, 'filteredCount'), true);
check('equal to count - nothing was narrowed', rulesPaged.filteredCount, rulesPaged.count);
check('and gains sort, empty because none was asked for', rulesPaged.sort, '');
check('the row count is unaffected by asking to page', rulesPaged.count, rulesLegacy.count);

let rulesByPref = monitorCtl.rulesReport({ sort: 'pref', limit: 100 });
let rulesByPrefDesc = monitorCtl.rulesReport({ sort: '-pref', limit: 100 });

check('rules: sorting by a listed key orders the rows',
	(rulesByPref.rules[0].pref <= rulesByPref.rules[1].pref), true);
check('and a leading minus reverses it',
	(rulesByPrefDesc.rules[0].pref >= rulesByPrefDesc.rules[1].pref), true);

let rulesUnsorted = monitorCtl.rulesReport({ sort: 'action', limit: 100 });

check('rules: an unlisted sort key echoes the empty string', rulesUnsorted.sort, '');

// A catch-all is not always one rule: `home`'s range holds two leases, so the
// fence around them is written as one rule per unclaimed block rather than
// one rule for the whole range (see the fixture's own notice printed by
// `passCtl.pass()` above - four blocks for two holes in an eleven-address
// range). The expected count is read off the UNFILTERED report's own rows,
// the same way `bm.model.paging.window`'s substring match would find them,
// rather than assumed to be one.
let rulesCatchAllExpected = 0;

for (let row in rulesLegacy.rules) {
	for (let field in monitorCtl.PAGE.filterFields) {
		let value = row[field];
		let asText = (type(value) == 'string') ? value : ((value === null || type(value) == 'object') ? '' : '' + value);

		if (index(lc(asText), 'catch-all') >= 0) {
			rulesCatchAllExpected++;
			break;
		}
	}
}

let rulesCatchAll = monitorCtl.rulesReport({ filter: 'catch-all', limit: 100 });

check('a filter narrows to the rule it names: the catch-all', rulesCatchAll.filteredCount, rulesCatchAllExpected);
check('and it is the catch-all owner', rulesCatchAll.rules[0].owner, 'catch-all');
check('fewer than the whole table', (rulesCatchAll.filteredCount < rulesCatchAll.count), true);

let rulesSample = rulesLegacy.rules[0];

for (let field in monitorCtl.PAGE.filterFields)
	check('rules filterField "' + field + '" is a key a real row carries', exists(rulesSample, field), true);

let picks = optionsCtl.choices({ kind: 'binding-lans', limit: 1 });
check('picker counts automatic LAN before its window', picks.total, 7);
check('automatic LAN is a real first row', picks.options[0].value, '');
check('one choice is capped', picks.capped, true);
let pickLan = optionsCtl.choices({ kind: 'binding-lans', filter: '10.9.0.0/24', limit: 1 });
check('picker filters the projected label before its window', pickLan.options[0].value, 'lan');
check('picker matching count excludes automatic choice', pickLan.filteredCount, 1);
let pickWan = optionsCtl.choices({ kind: 'wan-ports', offset: 5, limit: 1, sort: 'value' });
check('picker can reach the last interface', pickWan.options[0].value, 'w05');
check('last picker page is not capped', pickWan.capped, false);
let pickCarrier = optionsCtl.choices({ kind: 'binding-carriers', limit: 1 });
check('carrier projection excludes the bare LAN bridge before paging', pickCarrier.options[0].value, 'eth1');
check('carrier total counts eligible choices only', pickCarrier.total, 1);
check('unknown picker is refused', optionsCtl.choices({ kind: 'invented' }).ok, false);
wansModel.setComplete(wansCtl.facts(), false);
wansModel.setAuditing(wansCtl.facts(), { done: 2, total: 6, sweep: 0 });
let unreadPicker = optionsCtl.choices({ kind: 'wan-ports' });
check('a fresh complete dump supersedes a previous incomplete audit', unreadPicker.read, true);
for (let i = 6; i <= 1200; i++) push(router, wan(i));
wansModel.setComplete(wansCtl.facts(), false);
wansModel.setAuditing(wansCtl.facts(), { done: 2, total: 1201, sweep: 0 });
let auditingPicker = optionsCtl.choices({ kind: 'wan-ports' });
check('a refused large dump preserves unread', auditingPicker.read, false);
check('a refused large dump preserves audit progress', auditingPicker.auditing.done, 2);
let partialSupport = infoCtl.info({ support: true }).support;
check('support active WANs remain unknown during audit', partialSupport.wan.active, null);
check('support active IPs remain unknown during audit', partialSupport.lan.active, null);
check('support preserves audit progress through info', partialSupport.auditing.done, 2);

report();
