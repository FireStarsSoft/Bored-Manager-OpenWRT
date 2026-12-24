// Every number the capacity arithmetic rests on, with where each one came from.
//
// `source` is one of:
//   measured  - an empirical cost; `calibrated` says a rig has measured it.
//   derived   - arithmetic on a kernel structure or on another constant here.
//   ceiling   - a hard limit in code, with the file that holds it.
//   chosen    - a margin somebody picked, and could pick differently.
//   heuristic - a rule of thumb that has not been measured and may be wrong.
// `calibrated` never means merely chosen or fixed in code. Those rows remain
// false and their source distinguishes them from costs still needing a rig.
//
// Never adjusted at runtime. A report that tuned its own constants from the
// router it was describing would agree with that router about everything,
// including about being broken.
//
// Two of the rows carry a value rather than write one, because two packages
// need the same number and `bm.model.ceilings` is where a number two packages
// need lives: FLOW_OFFLOAD_THRESHOLD and MEMBER_MAX. The `calibrate` field of
// those two names that file rather than a rig procedure, which is the honest
// answer to "how would you check this" for a threshold somebody chose.
//
// DIRECT_PREF_SPAN is the same arrangement one layer over: the band is
// `bm.model.bands`'s and this table reports it. Before T32 the capacity reply
// said `bm/wanbind/config.uc` was its source while holding its own 1000, so a
// reader who went and looked found two numbers that happened to agree.

import * as bands from 'bm.model.bands';
import * as ceilings from 'bm.model.ceilings';

/**
 * How many bytes one conntrack entry costs, hash bucket included.
 *
 * Written here rather than in `tune_math.uc` although the tuning arithmetic is
 * the heavier reader of it: this file is the one whose job is to say where a
 * number came from, and `bm/tune.uc:70` and `bm/capacity.uc:69` each held their
 * own 320 with no way to tell which the reply meant.
 */
export const CONNTRACK_BYTES = 320;

/**
 * The whole capacity constants table: one row per number the module header
 * above describes, each carrying `name`, `value`, `unit`, `source`,
 * `calibrated` and `calibrate` (a rig procedure to run, or - for the two rows
 * that carry a value rather than own one - the file that owns the number
 * instead, `bm/model/bands.uc` or `bm/model/ceilings.uc`). `values()`,
 * `valueOf()` and `uncalibrated()` below all read this array and none of them
 * write it; `bm.agent.ctl.capacity` turns `values()`'s output into `ctx.K` for
 * the capacity report. `uncalibrated()` lists only empirical or derived costs
 * still needing evidence; chosen margins and code ceilings are not measurements.
 */
export const CONSTANTS = [
	{ name: 'KB_PER_SESSION', value: 320, unit: 'KB', source: 'measured', calibrated: false,
	  calibrate: 'MemAvailable at 0/100/250/500 dialled sessions, least squares' },
	{ name: 'KB_PER_BINDING', value: 8, unit: 'KB', source: 'measured', calibrated: false,
	  calibrate: 'MemAvailable at 0/250/500 bindings, 500 sessions held' },
	{ name: 'KB_PER_CLIENT', value: 6, unit: 'KB', source: 'measured', calibrated: false,
	  calibrate: 'MemAvailable over 500 leases on a bound LAN' },
	{ name: 'RESERVE_PERCENT', value: 15, unit: '% of RAM', source: 'chosen', calibrated: false,
	  calibrate: '' },
	{ name: 'RESERVE_MIN_KB', value: 65536, unit: 'KB', source: 'chosen', calibrated: false,
	  calibrate: '' },
	{ name: 'CONNTRACK_BYTES', value: CONNTRACK_BYTES, unit: 'B', source: 'derived', calibrated: false,
	  calibrate: 'nf_conntrack objsize in /proc/slabinfo, plus its hash bucket' },
	{ name: 'FLOWS_PER_SEAT', value: 128, unit: 'entries', source: 'heuristic', calibrated: false,
	  calibrate: 'nf_conntrack_count divided by leases plus sessions at steady load' },
	{ name: 'FLOW_OFFLOAD_THRESHOLD', value: ceilings.FLOW_OFFLOAD_THRESHOLD, unit: 'sessions',
	  source: 'heuristic', calibrated: false,
	  calibrate: 'throughput at 64 and 500 sessions, offload on and off' },
	{ name: 'DIRECT_PREF_SPAN', value: bands.DIRECT_PREF_SPAN, unit: 'priorities', source: 'ceiling',
	  calibrated: false, calibrate: 'bm/model/bands.uc' },
	{ name: 'MEMBER_MAX', value: ceilings.MEMBER_MAX, unit: 'members per pool', source: 'ceiling',
	  calibrated: false, calibrate: 'bm/model/ceilings.uc' },
	{ name: 'UBUS_MSG_MAX', value: 1048576, unit: 'B', source: 'ceiling', calibrated: false,
	  calibrate: 'libubus UBUS_MAX_MSGLEN' },
	{ name: 'DUMP_BYTES_PER_IFACE', value: 900, unit: 'B', source: 'measured', calibrated: false,
	  calibrate: 'ubus call network.interface dump, bytes, at 0/100/250/500 sessions' },
	{ name: 'DUMP_OVERHEAD_BYTES', value: 4096, unit: 'B', source: 'measured', calibrated: false,
	  calibrate: 'the same measurement, intercept' },
	{ name: 'FLASH_BASE_KB', value: 4096, unit: 'KB', source: 'chosen', calibrated: false,
	  calibrate: 'snapshot budget plus an update staging directory' },
	{ name: 'FLASH_KB_PER_SESSION', value: 1, unit: 'KB', source: 'measured', calibrated: false,
	  calibrate: 'wc -c /etc/config/network divided by members' },
	{ name: 'LEASE_HEADROOM', value: 16, unit: 'leases', source: 'chosen', calibrated: false,
	  calibrate: '' },
	{ name: 'PASS_BUDGET_MS', value: 3000, unit: 'ms', source: 'chosen', calibrated: false,
	  calibrate: '' }
];

/**
 * The table as a name-to-value lookup, freshly built.
 *
 * Fresh on every call on purpose. The arithmetic reads this a few hundred times
 * per report and never writes it, but it is handed on to `capacity_findings` as
 * `ctx.K` - and a shared object passed to a row builder is one `ctx.K.X = ...`
 * away from a report that tuned its own constants, which is the one thing the
 * header above says this file must never allow.
 */
export function values() {
	let out = {};

	for (let one in CONSTANTS)
		out[one.name] = one.value;

	return out;
};

/** One constant's value, or null for a name this table does not carry. */
export function valueOf(name) {
	for (let one in CONSTANTS) {
		if (one.name == name)
			return one.value;
	}

	return null;
};

/** The names of every constant a rig still has to measure. */
export function uncalibrated() {
	let out = [];

	for (let one in CONSTANTS) {
		if (one.source != 'chosen' && one.source != 'ceiling' && one.calibrated !== true)
			push(out, one.name);
	}

	return out;
};
