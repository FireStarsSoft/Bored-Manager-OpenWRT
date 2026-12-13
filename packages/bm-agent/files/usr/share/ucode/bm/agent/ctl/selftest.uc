// The router's own selftest, walking T29's read list against the api layer
// that is actually loaded into this process - `bm.agent selftest`,
// `bmctl selftest --json` (`packages/docs/architecture.md`'s T42 block).
//
// THIS FILE OWNS NO READS OF ITS OWN. Every entry it drives is
// `bm.lib.selftest_list.READS` - the same `[api, fn, args]` triples
// `packages/ci/probes/api/selftest.uc` drives against the fakes - so a
// selftest run on a router and a selftest run under check-ucode.sh are the
// SAME list walked the SAME way, and the only thing that can differ between
// them is what each read actually finds on the box it runs on.
// `bm/lib/selftest_list.uc`'s own header explains why the list lives where it
// does and why neither reader may import the other's copy of it.
//
// A COMPUTED IMPORT DOES NOT EXIST IN ucode (§1.2), so `MODULES` below is the
// same static `api name -> module` table the probe carries, in the same
// shape, for the same reason: a name typed wrong in `selftest_list.uc`
// compiles clean in both readers and would otherwise raise on a router with
// nobody watching - precisely the defect class that put two unresolvable
// calls into 2.5.0. `run()` refuses an entry whose module or function does
// not resolve BEFORE calling anything, exactly as the probe does, so that one
// bad line reads as one `shape:'missing'` row rather than a verb that dies
// partway through its own report.
//
// NO WRITER IS REACHABLE FROM HERE, and that is `bm.lib.selftest_list`'s
// promise and not this file's to re-argue - see that file's header for what
// "every entry is a read" means and how the probe holds it to that.
//
// THE REPLY IS BOUNDED. §11 caps `bm.agent selftest` at 64 KB because it
// travels over the same bus every other verb does, and a router with enough
// installed packages to grow the read list past that ceiling should get a
// shorter, TRUNCATED report rather than a reply nobody downstream can parse.
// `truncated` says so out loud rather than silently dropping rows a caller
// would then miscount against `count`. The cut itself is the one
// `bm/agent/model/dashboard.uc:436-437` already makes on its own per-tick
// payload - pop the last row, remeasure, repeat - not a new idea invented
// here.
//
// `opts.budget` IS A TEST SEAM, NOT A ROUTER-FACING ARGUMENT. The contract's
// `selftest` decode is `[]` (§1.2), so the router always calls `run()` with
// nothing and always gets the 65536 below. The seam exists because the real
// read list is a few dozen short rows - nowhere near 64 KB on any router this
// tree can address today - so the only way a probe can drive the
// drop-from-the-end road for real, against real rows, is to hand it a smaller
// ceiling to overflow instead of waiting for a fleet big enough to do it on
// its own. Same shape as `options.runner` (`bm/agent/ctl/install.uc`) and
// `dumpMax`'s own `override` (`bm/api/netifd.uc`): an optional argument a
// caller with no opinion never has to pass.

import { READS } from 'bm.lib.selftest_list';
import { rejoin } from 'bm.agent.ctl.iface_store';
import { bytes } from 'bm.lib.size';

import * as apiApk from 'bm.api.apk';
import * as apiBmTree from 'bm.api.bm_tree';
import * as apiBoard from 'bm.api.board';
import * as apiDnsmasq from 'bm.api.dnsmasq';
import * as apiFast from 'bm.api.fast';
import * as apiFirewall from 'bm.api.firewall';
import * as apiFs from 'bm.api.fs';
import * as apiGuard from 'bm.api.guard';
import * as apiLogread from 'bm.api.logread';
import * as apiNetifd from 'bm.api.netifd';
import * as apiProc from 'bm.api.proc';
import * as apiProcd from 'bm.api.procd';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiState from 'bm.api.state';
import * as apiSysctl from 'bm.api.sysctl';
import * as apiSysfs from 'bm.api.sysfs';
import * as apiUci from 'bm.api.uci';

/** How large a reply this verb may answer, in the bytes `bm.lib.size.bytes`
 * measures. §11's own ceiling for `bm.agent selftest`. */
const BUDGET = 65536;

/**
 * The `api name -> module` table `bm.lib.selftest_list.READS` names entries
 * against. Seventeen modules, the same seventeen and the same shape
 * `packages/ci/probes/api/selftest.uc`'s own `MODULES` carries - two tables
 * naming one list, per that file's own header on why there are not three.
 */
const MODULES = {
	'bm.api.apk': apiApk,
	'bm.api.bm_tree': apiBmTree,
	'bm.api.board': apiBoard,
	'bm.api.dnsmasq': apiDnsmasq,
	'bm.api.fast': apiFast,
	'bm.api.firewall': apiFirewall,
	'bm.api.fs': apiFs,
	'bm.api.guard': apiGuard,
	'bm.api.logread': apiLogread,
	'bm.api.netifd': apiNetifd,
	'bm.api.proc': apiProc,
	'bm.api.procd': apiProcd,
	'bm.api.rtnl': apiRtnl,
	'bm.api.state': apiState,
	'bm.api.sysctl': apiSysctl,
	'bm.api.sysfs': apiSysfs,
	'bm.api.uci': apiUci
};

/**
 * One `READS` entry, driven. The refusal below is checked BEFORE any call is
 * made, against the same two conditions `packages/ci/probes/api/selftest.uc`
 * refuses on - an api name this table does not carry, or a function name that
 * does not resolve to a function on it - so a typo in the list reads as one
 * row rather than a raise this function never gets to catch.
 */
function walk(entry) {
	let api = entry[0];
	let fn = entry[1];
	let args = entry[2];

	if (!exists(MODULES, api) || type(MODULES[api][fn]) != 'function')
		return { api: api, function: fn, ok: false, shape: 'missing' };

	let answer = null;
	let ok = true;

	try {
		answer = call(MODULES[api][fn], MODULES[api], null, ...args);
	}
	catch (e) {
		ok = false;
	}

	// `type(null)` is null, not the string "null" - a shape field that went
	// missing for exactly the answers a fake, or a quiet router, gives most
	// often would make the reply lose its most common row.
	return { api: api, function: fn, ok: ok, shape: type(answer) ?? 'null' };
}

/**
 * The read list, walked and totalled - `bm.agent selftest`, `bmctl selftest`.
 *
 * `run()` takes no argument on the router - see this file's header for what
 * `opts.budget` is for and why it is never something a caller on the bus
 * supplies. `count` is the number of entries actually walked, taken BEFORE
 * the budget cut below: a truncated reply still says how much of the router
 * was read, even though `reads` itself may hold fewer rows than that by the
 * time it goes out.
 */
export function run(opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let budget = (type(options.budget) == 'int' && options.budget >= 1) ? options.budget : BUDGET;

	let rows = [];
	let raised = 0;
	let missing = 0;

	for (let entry in READS) {
		let row = walk(entry);

		if (row.shape == 'missing')
			missing++;
		else if (!row.ok)
			raised++;

		push(rows, row);
	}

	let out = {
		ok: true,
		count: length(rows),
		raised: raised,
		missing: missing,
		reads: rows,
		subscriber: rejoin(),
		truncated: false
	};

	// The cut: pop the last row, remeasure the WHOLE reply so far (never just
	// `reads` on its own - the envelope around it costs bytes too), repeat
	// until it fits. `bm/agent/model/dashboard.uc:436-437` makes the identical
	// cut on its own per-tick payload; `bm/lib/size.uc`'s header names this
	// file as one of the three callers that share one measurement rather than
	// three budgets measured three ways.
	while (length(out.reads) > 0 && bytes(out) > budget) {
		pop(out.reads);
		out.truncated = true;
	}

	// Measured LAST, once the shape above it has stopped moving - `bytes`
	// cannot measure its own contribution to the reply it is part of, so this
	// is the size of everything beside it, which is the same estimate every
	// other caller of `bm.lib.size.bytes` accepts for the same reason.
	out.bytes = bytes(out);

	return out;
};
