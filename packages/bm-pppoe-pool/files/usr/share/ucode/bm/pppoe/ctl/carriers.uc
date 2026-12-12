// Which devices on this router a pool may be dialled over.
//
// netifd first, `/sys/class/net` when netifd will not answer - both behind
// `bm.pppoe.ctl.pools.deviceInfo`, which is also what the validation gate
// reads, so a carrier this verb offers is a carrier `pool_check` accepts and
// the two can never drift into disagreeing about what exists.
//
// WHAT IS TAKEN OFF THE LIST, and why each. A tagged VLAN carries a dot in its
// name and `carrierRefusal` says no to it by name. The per-slot macvlans a
// `direct` pool builds have ordinary names and have to be LOOKED UP: they are
// children of a carrier, created by this package, and offering one as a carrier
// would mean a pool dialled over another pool's device. The bare carrier
// underneath a direct pool stays on the list - it is a real interface and
// another pool may legitimately use it.
//
// PAGED AT T50, UNBOUNDED BY DEFAULT UNTIL 3.0.0. A router has tens of
// devices, not thousands, so `PAGE.legacy` was `unbounded` with no `default`
// and no `max`: a request carrying no `limit` key got every device, exactly as
// every caller written against 2.5.0 expected. The cut-over (T84) states the
// window instead - and had to state it HERE, not only in the contract, because
// this spec is hand-written and `normalize` reads `legacy` first. `limit`/`offset`/`filter`/`sort`
// are there for a surface that wants a window, and only then is the reply
// weighed against the 512 KB ceiling.

import { normalize as pageOf, guard as pageGuard, window as pageWindow } from 'bm.model.paging';
import { memberDeviceFor } from 'bm.model.pool_naming';
import { carrierRefusal } from 'bm.pppoe.model.record_check_carrier';
import * as records from 'bm.pppoe.ctl.records';
import * as pools from 'bm.pppoe.ctl.pools';

/** The sysfs road, named in the refusal so a reader knows where to look. */
const SYS_NET = '/sys/class/net';

/**
 * The paging block of `packages/contract/bm.pppoe.json`'s `carriers`, carried
 * here because a controller cannot read the contract at run time; the two
 * copies are held to each other by `tests/unit/openwrt-paging-contract.test.ts`.
 *
 * `name`, `up` and `macaddr` are the whole of a Carrier row, which is why
 * `filterFields` and `sortKeys` name those and nothing else - a field no row
 * carries filters every row away in silence.
 */
export const PAGE = {
	rows: 'carriers',
	// The window the contract states for this verb
	// (`packages/contract/bm.pppoe.json`, `paging.default`/`paging.max`). It is
	// written out here because a controller builds its own spec object rather
	// than reading the contract file at run time - which is exactly how the
	// 3.0.0 cut-over nearly missed this verb: `legacy` left the contract and
	// stayed here, and `normalize` reads `legacy` before it reads these two.
	default: 500,
	max: 500,
	filterFields: [ 'name', 'macaddr' ],
	sortKeys: [ 'name', 'up' ]
};

/** `carriers`: `{ ok, carriers, … }`, or `{ ok:false, reason, carriers: [] }`
 * when neither netifd nor sysfs would say what exists. */
export function list(args) {
	let devices = pools.deviceInfo();

	if (devices === null)
		return { ok: false, reason: 'neither netifd nor ' + SYS_NET + ' would say what devices exist', carriers: [] };

	let derived = {};

	for (let one in records.pools()) {
		for (let member in one.members) {
			let child = memberDeviceFor(one, member.vlan);

			if (child != one.carrier)
				derived[child] = true;
		}
	}

	let out = [];

	for (let name in devices) {
		if (exists(derived, name) || carrierRefusal(name))
			continue;

		push(out, { name: name, up: devices[name].up, macaddr: devices[name].macaddr });
	}

	// By name unless the caller asked for another order: this is the order the
	// form has always drawn, and `paging.window` only reorders when a `sort` it
	// recognises was actually sent.
	sort(out, (a, b) => a.name < b.name ? -1 : (a.name > b.name ? 1 : 0));

	let page = pageOf(args, PAGE);
	let windowed = pageWindow(out, page, PAGE.filterFields);
	let reply = {
		ok: true,
		carriers: windowed.rows,
		total: windowed.total,
		filtered: windowed.filtered,
		offset: windowed.offset,
		limit: windowed.limit,
		capped: windowed.capped,
		truncated: windowed.truncated,
		sort: windowed.sort
	};

	let refused = pageGuard(reply, { windowed: page.windowed, rows: PAGE.rows });

	return (refused !== null) ? refused : reply;
};
