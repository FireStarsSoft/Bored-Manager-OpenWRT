// §4.9's routes and the RouteSet handle, against `packages/ci/fakes/rtnl.uc`.
// Split from `./rtnl.uc` for the buffering reason that file's header gives.
//
// THE THREE TRAPS, all bought with hardware time: the device is `oif` and
// never `dev`; a default route is an empty `dst` and `dst_len` is not answered
// at all; and a delete sends `scope` = RT_SCOPE_NOWHERE (255), without which
// `fib_table_delete` compares scope zero against a link-scoped connected route
// and never matches it.
//
// WHAT IT IS NOT EVIDENCE FOR: the kernel's own matching is the fake's.
// `deleteMatches` (`packages/ci/fakes/rtnl.uc:290-302`) is a re-implementation
// of what `fib_table_delete` compares, so the scope-255 assertion is proved
// against a model of the bug rather than against the bug.

import * as rtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';

import { check, report } from 'probe';

log.capture();

const C = kernel.const;

check('the fake kernel is attached', rtnl.attach({ rtnl: kernel }), true);

kernel.setRoutes([
	{ table: 201, oif: 'wan', type: C.RTN_UNICAST, scope: 0 },
	{ table: 201, dst: '10.0.0.0/24', oif: 'br-lan', scope: 253 },
	{ table: 202, dst: '0.0.0.0/0', oif: 'wan2', scope: 0 }
]);

let seenRoutes = rtnl.routes();

check('a default route comes back with an empty dst - the kernel says nothing else to mark one',
	seenRoutes[0].dst, '');
check('THE DEVICE IS READ FROM oif - dev collects nothing at all, and an empty list looks like a router with no routes',
	seenRoutes[0].oif, 'wan');
check('the 0.0.0.0/0 spelling normalises to that same empty string, so one test downstream rather than two',
	seenRoutes[2].dst, '');
check('routeDestination sends a default back the way a write takes it',
	rtnl.routeDestination(seenRoutes[0]), '0.0.0.0/0');
check('and a real destination back unchanged',
	rtnl.routeDestination(seenRoutes[1]), '10.0.0.0/24');

let routeSet = rtnl.routes4();

check('the RouteSet lists each table once, ascending, without a comparator',
	sprintf('%d,%d', routeSet.tables()[0], routeSet.tables()[1]), '201,202');
check('and it lists each of them once, not once per route in it', length(routeSet.tables()), 2);
check('table() answers one table\'s routes', length(routeSet.table(201)), 2);
check('defaultDevices reads the default out of one table by its device',
	routeSet.defaultDevices(201)[0], 'wan');
check('and only the default - the connected route in the same table is not one',
	length(routeSet.defaultDevices(201)), 1);
check('a table with no default answers nothing rather than every device in it',
	length(routeSet.defaultDevices(999)), 0);
check('page() takes one table\'s rows from an offset', length(routeSet.page(201, 1, 5).rows), 1);
check('with that table\'s whole count beside it', routeSet.page(201, 1, 5).total, 2);

check('A LINK-SCOPED CONNECTED ROUTE IS REMOVED, which needs scope 255 on the delete',
	rtnl.routeRemove({ table: 201, dst: '10.0.0.0/24', oif: 'br-lan' }), true);
check('and the kernel no longer holds it', length(kernel.kernelRoutes()), 2);

check('a route is written where there was none', rtnl.routeReplace({
	table: 203, dst: '0.0.0.0/0', kind: C.RTN_UNREACHABLE
}), true);
check('and replacing it again is not a failure, which is what CREATE|REPLACE is for',
	rtnl.routeReplace({ table: 203, dst: '0.0.0.0/0', kind: C.RTN_UNREACHABLE }), true);
check('the handle taken before the write is a snapshot and does not see it',
	length(routeSet.table(203)), 0);
// The fresh handle IS the read-back for a route write: neither write in
// `api/rtnl_routes.uc` reads back itself, and there is no `verifyRoute`
// anywhere, so this is the road a caller has to take.
check('and a fresh handle holds one route in that table, not two',
	length(rtnl.routes4().table(203)), 1);

// ------------------------------------------- the device selector on a delete
//
// Two routes to one destination in one table, out of two devices. Without
// `oif` on the delete message the wrong one goes, and with only one such route
// in the fixture nothing could tell. THE ORDER IS THE POINT: the route the
// delete names is seeded SECOND, so a message that lost its `oif` matches the
// FIRST one instead (`fakes/rtnl.uc:330-334` takes the first route
// `deleteMatches` accepts). Seeded the other way round both roads remove the
// same route and the assertions below prove nothing.

kernel.setRoutes([
	{ table: 204, dst: '10.9.0.0/24', oif: 'wan2', scope: 253 },
	{ table: 204, dst: '10.9.0.0/24', oif: 'wan', scope: 253 }
]);

check('one of two routes to one destination is removed by its device',
	rtnl.routeRemove({ table: 204, dst: '10.9.0.0/24', oif: 'wan' }), true);
check('AND THE ONE ON THE OTHER DEVICE IS STILL THERE - a delete without oif takes whichever it met first',
	length(rtnl.routes4().table(204)), 1);
check('and it is the device the delete did not name', rtnl.routes4().table(204)[0].oif, 'wan2');

// -------------------------------------------------- the socket that refused
//
// `null`, never `[]`: "this router has no routes" is not a thing this package
// may conclude from a dump that did not answer, and a pass that read it that
// way would decide every table had been emptied. `setRoutesReadable` keeps the
// seeded routes while it is off, which is what tells a refused read apart from
// a table somebody wiped.

kernel.setRoutesReadable(false);

check('A ROUTE DUMP THAT DID NOT ANSWER IS null, NEVER AN EMPTY LIST', rtnl.routes(), null);
check('and the RouteSet is null rather than an empty handle', rtnl.routes4(), null);

kernel.setRoutesReadable(true);

check('with the socket back the routes are still there - a refused read took nothing away',
	length(rtnl.routes()), 1);

// --------------------------------------------- the socket cleared, for routes
//
// `api/rtnl_rules.uc`'s discipline, claimed by this file's header "in full" and
// held to it here for the first time: `rtnl.error()` is one-shot, so a
// complaint nobody read is what the NEXT write reports. Staged past the api so
// nothing consumes it - a delete of a route that is not there - then a good
// write.
kernel.request(C.RTM_DELROUTE, 0, { family: C.AF_INET, table: 250, dst: '10.99.0.0/24', scope: 255 });

check('A COMPLAINT NOBODY READ IS NOT THE NEXT ROUTE WRITE\'S FAILURE - a route write clears the socket before it sends',
	rtnl.routeReplace({ table: 205, dst: '0.0.0.0/0', kind: C.RTN_UNREACHABLE }), true);
check('and the route it reported really landed', length(rtnl.routes4().table(205)), 1);

report();
