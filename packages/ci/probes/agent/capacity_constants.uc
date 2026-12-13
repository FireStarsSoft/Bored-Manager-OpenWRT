// `bm.agent.model.capacity_constants` as a table of golden vectors: every
// number the capacity arithmetic rests on, written out below as a literal, so a
// constant that moves has to move in two files before a report changes.
//
// The seventeen rows are not this probe's invention: they are the table
// `bm/capacity.uc` carried for the 2.5.0 daemon, which T36 lifted here rather
// than retyped. That file keeps no copy of its own any more - `capacity.uc:57`
// re-exports `model.CONSTANTS` so the reply's `constants` block stays the list
// it was - which means this probe is now the ONLY second copy of those
// seventeen numbers anywhere in the tree, and the literals below are the anchor
// rather than a cross-check against one. Written out one per line for that
// reason: a number that moves has to be moved here too, by somebody who has to
// look at what it was.
//
// What is still genuinely cross-checked is the three carried rows. 64 and 500
// are `bm.model.ceilings`'s and 1000 is `bm.model.bands`'s, and nothing else in
// this tree checks that the capacity table still reports them rather than
// keeping a fourth copy - which is what porting the table verbatim would have
// made it. The `calibrate` field of those three is asserted beside the value,
// because that is the half of the move a reader sees: 2.5.0 said
// DIRECT_PREF_SPAN came from `bm/wanbind/config.uc` while holding its own 1000,
// and MEMBER_MAX from `bm/pppoe/config.uc` while holding its own 500, so
// somebody who went and looked found two numbers that happened to agree rather
// than one number reported twice.
//
// One honest limit, because it decides what a teeth case can certify here: an
// identity assertion cannot tell a carry from a lucky literal. Rewrite
// `value: bands.DIRECT_PREF_SPAN` as `value: 1000` and both sides of
// `valueOf('DIRECT_PREF_SPAN') == DIRECT_PREF_SPAN` still read 1000, and this
// probe stays green - a `const` import cannot be moved at runtime to break the
// tie. Carrying the WRONG constant is caught (bands' base for its span, the
// offload threshold for the member ceiling), and so is a calibrate that drifts
// back to naming a daemon config; a silent decay to an equal literal is not,
// and wants the node side if it ever needs to be.
//
// `values()` answering a fresh object every call gets assertions of its own
// because it is a rule about correctness rather than about tidiness. The result
// is handed to `capacity_findings` as `ctx.K`, and one `ctx.K.X = ...` in a row
// builder is a report that tuned its own constants from the router it was
// describing - which would then agree with that router about everything,
// including about being broken.

import {
	CONNTRACK_BYTES, CONSTANTS, uncalibrated, valueOf, values
} from 'bm.agent.model.capacity_constants';

import { DIRECT_PREF_SPAN } from 'bm.model.bands';
import { FLOW_OFFLOAD_THRESHOLD, MEMBER_MAX } from 'bm.model.ceilings';

import { check, says, report } from 'probe';

// The five words the file header documents, and the only five a row may use.
const SOURCES = [ 'measured', 'derived', 'ceiling', 'chosen', 'heuristic' ];

/**
 * One row by name, or an empty row.
 *
 * Deliberately not `valueOf` with the whole row returned - this walk is the
 * probe's own, so a mutation to the module's lookup cannot quietly move both
 * sides of an assertion at once. The empty row is what lets a mutation be
 * MEASURED: a planted change that drops a row leaves `rowOf(...)` with nothing
 * to return, and `.unit` on a null ends the probe where it stands, which teeth
 * reports as "red, but not at" and which proves nothing at all.
 */
function rowOf(name) {
	for (let one in CONSTANTS) {
		if (type(one) == 'object' && one.name == name)
			return one;
	}

	return { name: '', value: null, unit: '', source: '', calibrated: false, calibrate: '' };
}

/** A name out of a list by position, or an empty string when it is short. */
function nth(list, at) {
	let one = (type(list) == 'array' && length(list) > at) ? list[at] : '';

	return (type(one) == 'string') ? one : '';
}

/** The names of any rows written twice - `values()` would lose one of them. */
function duplicateNames() {
	let seen = {};
	let out = [];

	for (let one in CONSTANTS) {
		if (exists(seen, one.name))
			push(out, one.name);

		seen[one.name] = true;
	}

	return out;
}

/** The names of any rows whose value is not a whole number. */
function nonIntValues() {
	let out = [];

	for (let one in CONSTANTS) {
		if (type(one.value) != 'int')
			push(out, one.name);
	}

	return out;
}

/**
 * The names of any rows whose `calibrated` is not a real bool.
 *
 * `uncalibrated()` tests `calibrated !== true`, and the strict compare is only
 * the same question as the loose one while every flag in the table is a bool: a
 * row written `calibrated: 1` would be waiting on a rig under `!==` and finished
 * under `!=`, and nothing about the row would look wrong to a reader. Asserted
 * across the whole table rather than on one row, because the row that acquires
 * a 1 is by definition the one nobody was watching.
 */
function nonBoolCalibrated() {
	let out = [];

	for (let one in CONSTANTS) {
		if (type(one.calibrated) != 'bool')
			push(out, one.name);
	}

	return out;
}

/** The names of any rows whose `source` is not one of the documented five. */
function strangeSources() {
	let out = [];

	for (let one in CONSTANTS) {
		if (!(one.source in SOURCES))
			push(out, one.name);
	}

	return out;
}

// ------------------------------------------------------------- the table

check('the table holds seventeen constants', length(CONSTANTS), 17);
check('and no name is written twice', length(duplicateNames()), 0);
check('every value is an int, not a string', length(nonIntValues()), 0);
check('every row names one of the five source words', length(strangeSources()), 0);

// -------------------------------------------------------- every row: value

check('a dialled session costs 320 KB of RAM', valueOf('KB_PER_SESSION'), 320);
check('a binding costs 8 KB', valueOf('KB_PER_BINDING'), 8);
check('a bound client costs 6 KB', valueOf('KB_PER_CLIENT'), 6);
check('fifteen percent of RAM is held back', valueOf('RESERVE_PERCENT'), 15);
check('and never less than 65536 KB of it', valueOf('RESERVE_MIN_KB'), 65536);
check('one conntrack entry costs 320 bytes', valueOf('CONNTRACK_BYTES'), 320);
check('a seat is reckoned at 128 flows', valueOf('FLOWS_PER_SEAT'), 128);
check('offload starts to matter at 64 sessions', valueOf('FLOW_OFFLOAD_THRESHOLD'), 64);
check('the binding band is 1000 priorities wide', valueOf('DIRECT_PREF_SPAN'), 1000);
check('a pool carries at most 500 members', valueOf('MEMBER_MAX'), 500);
check('ubus will not carry more than 1048576 bytes', valueOf('UBUS_MSG_MAX'), 1048576);
check('an interface adds 900 bytes to a dump', valueOf('DUMP_BYTES_PER_IFACE'), 900);
check('and a dump costs 4096 bytes before any', valueOf('DUMP_OVERHEAD_BYTES'), 4096);
check('the flash budget starts at 4096 KB', valueOf('FLASH_BASE_KB'), 4096);
check('and a session writes 1 KB more', valueOf('FLASH_KB_PER_SESSION'), 1);
check('sixteen leases are kept as headroom', valueOf('LEASE_HEADROOM'), 16);
check('a pass has 3000 ms to finish', valueOf('PASS_BUDGET_MS'), 3000);

// --------------------------------------------------------- every row: unit
//
// A number without its unit is the defect this whole table exists to stop: 320
// KB per session and 320 bytes per conntrack entry are both in here, and a
// reader who takes the second for the first is out by a factor of a thousand.

check('the session cost is counted in KB', rowOf('KB_PER_SESSION').unit, 'KB');
check('the binding cost is KB too', rowOf('KB_PER_BINDING').unit, 'KB');
check('and so is the client cost', rowOf('KB_PER_CLIENT').unit, 'KB');
check('the reserve is a percentage of RAM', rowOf('RESERVE_PERCENT').unit, '% of RAM');
check('the floor under the reserve is KB', rowOf('RESERVE_MIN_KB').unit, 'KB');
check('a conntrack entry is counted in bytes', rowOf('CONNTRACK_BYTES').unit, 'B');
check('flows per seat are entries', rowOf('FLOWS_PER_SEAT').unit, 'entries');
check('the offload threshold is in sessions', rowOf('FLOW_OFFLOAD_THRESHOLD').unit, 'sessions');
check('the binding band is in priorities', rowOf('DIRECT_PREF_SPAN').unit, 'priorities');
check('the pool ceiling is members per pool', rowOf('MEMBER_MAX').unit, 'members per pool');
check('the ubus ceiling is bytes', rowOf('UBUS_MSG_MAX').unit, 'B');
check('dump cost per interface is bytes', rowOf('DUMP_BYTES_PER_IFACE').unit, 'B');
check('and the dump intercept is bytes', rowOf('DUMP_OVERHEAD_BYTES').unit, 'B');
check('the flash base is KB', rowOf('FLASH_BASE_KB').unit, 'KB');
check('flash per session is KB', rowOf('FLASH_KB_PER_SESSION').unit, 'KB');
check('lease headroom is counted in leases', rowOf('LEASE_HEADROOM').unit, 'leases');
check('the pass budget is milliseconds', rowOf('PASS_BUDGET_MS').unit, 'ms');

// -------------------------------------------------------- every row: source
//
// One row for each of the five words, so a mutation that turns a guess into a
// measurement is caught by name rather than only by the membership count above.

check('the session cost was measured, not guessed', rowOf('KB_PER_SESSION').source, 'measured');
check('the reserve is a margin somebody chose', rowOf('RESERVE_PERCENT').source, 'chosen');
check('the conntrack size is derived arithmetic', rowOf('CONNTRACK_BYTES').source, 'derived');
check('flows per seat is a rule of thumb', rowOf('FLOWS_PER_SEAT').source, 'heuristic');
check('the ubus limit is a ceiling in code', rowOf('UBUS_MSG_MAX').source, 'ceiling');
check('the binding span is a ceiling too', rowOf('DIRECT_PREF_SPAN').source, 'ceiling');
check('the offload threshold is still a guess', rowOf('FLOW_OFFLOAD_THRESHOLD').source, 'heuristic');

// ------------------------------------------------- the three carried numbers

check('the offload threshold is the ceilings one',
	valueOf('FLOW_OFFLOAD_THRESHOLD'), FLOW_OFFLOAD_THRESHOLD);
check('and the ceilings model says 64', FLOW_OFFLOAD_THRESHOLD, 64);
check('the member ceiling is the ceilings one', valueOf('MEMBER_MAX'), MEMBER_MAX);
check('and the ceilings model says 500', MEMBER_MAX, 500);
check('the binding span is the bands one', valueOf('DIRECT_PREF_SPAN'), DIRECT_PREF_SPAN);
check('and the bands model says 1000', DIRECT_PREF_SPAN, 1000);

// ------------------------------------------------------- how to check a row

check('the binding span points at the bands model',
	rowOf('DIRECT_PREF_SPAN').calibrate, 'bm/model/bands.uc');
check('and no longer at the wanbind daemon config',
	(rowOf('DIRECT_PREF_SPAN').calibrate == 'bm/wanbind/config.uc'), false);
check('the member ceiling points at the ceilings model',
	rowOf('MEMBER_MAX').calibrate, 'bm/model/ceilings.uc');
check('and no longer at the pppoe daemon config',
	(rowOf('MEMBER_MAX').calibrate == 'bm/pppoe/config.uc'), false);
says('the offload threshold names a rig run instead',
	rowOf('FLOW_OFFLOAD_THRESHOLD').calibrate, /throughput at 64 and 500 sessions/);
says('the session cost names a least squares fit',
	rowOf('KB_PER_SESSION').calibrate, /least squares/);
check('a margin somebody chose has no rig procedure',
	rowOf('RESERVE_PERCENT').calibrate, '');

// ----------------------------------------------------------- CONNTRACK_BYTES
//
// Exported on its own because the tuning arithmetic reads the number and not
// the table, and the two used to be separate 320s with no way to tell which one
// a reply meant. `bm/tune.uc:74` now reads this export rather than keeping its
// own, so the literal below is the only place the number is written.

check('a conntrack entry is 320 bytes, hash included', CONNTRACK_BYTES, 320);
check('and it is an int, so the maths stays whole', type(CONNTRACK_BYTES), 'int');
check('the table reports that export, not a copy', valueOf('CONNTRACK_BYTES'), CONNTRACK_BYTES);

// ------------------------------------------------------------------ values()

let tuned = values();
let fresh = values();

check('values() has one key per row of the table', length(keys(tuned)), 17);
check('and a session cost a reader can look up', tuned.KB_PER_SESSION, 320);

tuned.KB_PER_SESSION = 1;

check('a report that edits what it read sees its edit', tuned.KB_PER_SESSION, 1);
check('but the next reader gets the shipped number', fresh.KB_PER_SESSION, 320);
check('and the table itself never moved', valueOf('KB_PER_SESSION'), 320);

// ------------------------------------------------------------------ valueOf()
//
// Null, never nought. A caller that read a zero here would divide by it, or
// report a router that can carry no sessions at all, and either way would be
// saying something about the router rather than about the missing row.

check('a name this table does not carry is null', valueOf('NO_SUCH_CONSTANT'), null);
check('the lookup is case-sensitive', valueOf('kb_per_session'), null);
check('an empty name carries nothing', valueOf(''), null);
check('and no name at all is null too', valueOf(null), null);

// ------------------------------------------------------------- uncalibrated()

let waiting = uncalibrated();

check('nine empirical or derived rows are still waiting on a rig', length(waiting), 9);
check('the session cost is one of them', ('KB_PER_SESSION' in waiting), true);
check('so is the binding cost', ('KB_PER_BINDING' in waiting), true);
check('and the client cost', ('KB_PER_CLIENT' in waiting), true);
check('and flows per seat', ('FLOWS_PER_SEAT' in waiting), true);
check('and the offload threshold', ('FLOW_OFFLOAD_THRESHOLD' in waiting), true);
check('and the dump cost per interface', ('DUMP_BYTES_PER_IFACE' in waiting), true);
check('and the dump intercept', ('DUMP_OVERHEAD_BYTES' in waiting), true);
check('and the flash cost of a session', ('FLASH_KB_PER_SESSION' in waiting), true);
check('and the conntrack structure cost has no device measurement yet', ('CONNTRACK_BYTES' in waiting), true);
check('but not the reserve, which was chosen', ('RESERVE_PERCENT' in waiting), false);
check('nor the ubus ceiling', ('UBUS_MSG_MAX' in waiting), false);
check('nor the binding span the bands model owns', ('DIRECT_PREF_SPAN' in waiting), false);
check('nor the flash staging budget, which was chosen', ('FLASH_BASE_KB' in waiting), false);
for (let one in CONSTANTS)
	check('no shipped constant claims rig evidence: ' + one.name, one.calibrated, false);
check('the first one waiting is the session cost', nth(waiting, 0), 'KB_PER_SESSION');
check('every calibrated flag is a bool, not a one', length(nonBoolCalibrated()), 0);

// The list is built afresh too, for the same reason `values()` is: a caller
// that walks it and appends its own note must not be writing the next one.
push(waiting, 'MADE_UP');

check('a caller that appends to the list', length(waiting), 10);
check('does not lengthen the next answer', length(uncalibrated()), 9);

report();
