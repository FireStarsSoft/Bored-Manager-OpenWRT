// What is wrong with an instance spec, weighed against this router - and the
// one reading of the router both halves of the instance write path decide from.
//
// T62, out of `service.uc`. `instance_check` and `instance_set` share
// everything up to the write: the name, the merge, the allocation and the
// findings. That sharing is the contract, and it was already true before this
// task - "a check that said yes and a write that then refused would be two
// opinions wearing one name" is written on both verbs - but it was true by
// each verb reading the router for itself in the same order, which is the
// arrangement T56 retired for the binding half after every release since 3.3.0
// found another field where two copies of it had drifted. So the reading is
// ONE function here, `context()`, the way `ctl/bind.context` is for a binding:
// `instanceCheck` answers off it and stops, `ctl/instance_set.instanceSet`
// answers off it and writes.
//
// `error` means nothing is written. `warning` means it will work and somebody
// should look; `info` is what the call is about to do to the router beyond the
// section itself. `whileRunning` marks the errors that are only about an
// instance that is in force - see the foot of `instanceFindings` for why they
// are lowered on a section written switched off, and why the lowering is at the
// push site rather than wholesale.
//
// NOT A MODEL, and that is not for want of trying. Three of the findings read
// the router while they are being decided - `option ip4table` out of a cursor
// on /etc/config/network, the PPPoE pools' own sections, and dnsmasq's lease
// ceilings out of /etc/config/dhcp - and each is a sentence about what the
// write would do next to a file this call is about to reload. Lifting them out
// as arguments would mean `context()` reading all three for every check whether
// or not the spec reaches the question, which is the cost `ctl/bind.context`
// was rewritten at T61 to stop paying on every keystroke.

import { finding, hasError } from 'bm.model.findings';
import * as bands from 'bm.model.bands';

import * as cfg from 'bm.wanbind.ctl.config';
import * as planModel from 'bm.wanbind.model.bind_plan';

// `pools` is `bm.wanbind.ctl.pools` and `pool` comes off `bm.wanbind.model.wans`
// as `wansModel`, both since job R1 (T65). `ipToInt`, `rangeCidrs` and
// `contains` stay on `bm.wanbind.model.wans_net` for the reason `ctl/rules.uc`
// gives about it: each answers differently from its `bm.lib.ipv4` twin on a
// four-digit octet, and every sentence below was written against these. R1
// only moved the arithmetic to its new home; whether it is swapped for
// `bm.lib.ipv4`'s corrected twins is still T66's decision.
import * as pools from 'bm.wanbind.ctl.pools';
import * as wans from 'bm.wanbind.model.wans_net';
import * as wansModel from 'bm.wanbind.model.wans';

import * as prep from 'bm.wanbind.ctl.prepare';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as settingsCtl from 'bm.wanbind.ctl.settings';
import * as supportCtl from 'bm.wanbind.ctl.support';
import { matchText as match } from 'bm.lib.pattern';

// Named here rather than spelled at each use, so the numbers a finding quotes
// are the numbers `settings_get` answers with.
const CATCH_ALL_SPAN = settingsCtl.CATCH_ALL_SPAN;
const MIN_PREF_SPAN = settingsCtl.MIN_PREF_SPAN;
const MAX_CLIENTS_PER_WAN = settingsCtl.MAX_CLIENTS_PER_WAN;
const MAX_TABLE = settingsCtl.MAX_TABLE;
const MAX_PREF = settingsCtl.MAX_PREF;
const MAX_GRACE = settingsCtl.MAX_GRACE;

// What this daemon accepts as a named section, said out loud. Anything else has
// to be refused before it reaches `uci.set`, because a section name goes into a
// file this router parses on every boot and a caller does not get to decide what
// is in it. 32 is UCI's own limit on a section name.
//
// UCI'S OWN ALPHABET AGAIN, ON THE USER'S DECISION (O47, D66, D73, O110, T69).
// UCI accepts `[A-Za-z0-9_]`, and a binding's name has again since T67
// (`bm.wanbind.model.bind_plan.SECTION_NAME`). An instance's name is not only
// a section name, though: `bm/wanbind/model/engine.uc`'s `stateName()` builds
// its state file name out of it as `'wanbind-' + id`. D73 held a name a
// caller CREATES to `^[a-z0-9]{1,32}$` because `bm/api/state.uc` then took
// only `^[a-z0-9-]{1,48}$`, and bm-wanbind kept reading and writing through
// the unfiltered `bm/state.uc` shim for the names it could not create. The
// app generates `bmi_` + six characters, so every `instance_set` it sent was
// refused; T67 (O110) widened `api/state`'s filter to `^[A-Za-z0-9_-]{1,48}$`
// and took the underscore back here, but left the uppercase closed - D73's own
// reason was already gone by then. M6 (T69) closed that gap on the user's
// decision (2026-09-16): a legacy `config instance 'Home_1'` already on a
// router keeps reading exactly as it did, and a caller can create one again.
//
// `-` is not in this class, because UCI does not accept it in a section name;
// the hyphen in the state file comes from the `wanbind-` prefix, and
// `8 + 32 = 40` fits inside `api/state`'s 48.
//
// WHAT THIS DOES NOT FIX. A router that already carries a name longer than
// forty characters keeps it - nothing here rewrites `/etc/config`, and every read
// path still reads it - but its state file is `api/state`'s refusal, so its
// sticky choices last only as long as the process. No caller can create such a
// name from here on.
// T56 moved the regex itself to `bm.wanbind.model.bind_plan`, because the
// binding half is a model now and a second copy of this rule is a router that
// refuses a name on one door and takes it on another. T62 moved this note and
// the instance half's one reader of the rule, `refuseInstanceId`, here from
// `service.uc`.
const INSTANCE_NAME = planModel.INSTANCE_NAME;

/**
 * The readers `service.uc`'s instance verbs were written against, kept as they
 * were - see `ctl/bind.uc`'s note on why these are not `bm.lib.uci_values`.
 */
function text(value) {
	return type(value) == 'string' ? value : '';
}

/**
 * A whole number with a real default behind it: `clients_per_wan 0` is a real
 * value meaning no limit, and an absent option comes back as the default.
 */
function numberOr(value, fallback) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(trim(value));

	return fallback;
}

/**
 * Whether the caller sent this key at all.
 *
 * The whole of "absent means unchanged" rests on this rather than on
 * truthiness, and the difference is not academic: `clients_per_wan 0` is no
 * limit, an empty `range_from` is the whole LAN, and `enabled false` is a
 * deliberate stop. Every one of those is falsy and every one of them is a real
 * instruction, so a merge written the obvious way would silently keep the old
 * value for exactly the three edits somebody most wanted to make.
 */
function given(args, key) {
	return (type(args) == 'object') && exists(args, key);
}

function pickText(args, key, fallback) {
	return given(args, key) ? trim(text(args[key])) : fallback;
}

function pickNumber(args, key, fallback) {
	return given(args, key) ? numberOr(args[key], fallback) : fallback;
}

/**
 * A flag out of whatever the caller sent.
 *
 * ubus type-checks an argument against the template and hands a real boolean
 * through, but the same functions are reached from a shell and from LuCI, where
 * the answer to a checkbox is the string UCI stores. Reading '0' as true would
 * switch an instance back on that somebody had just switched off, which is the
 * kind of mistake nobody goes looking for in a method that reported success.
 */
function pickFlag(args, key, fallback) {
	if (!given(args, key))
		return fallback;

	let value = args[key];

	if (type(value) == 'bool')
		return value;

	if (type(value) == 'int')
		return value != 0;

	if (type(value) == 'string')
		return !(trim(value) in [ '', '0', 'no', 'off', 'false', 'disabled' ]);

	return fallback;
}

/** A UCI cursor, or null - `bm.wanbind.ctl.prepare.openConfig`. */
function openConfig() {
	return prep.openConfig();
}

/**
 * netifd's interfaces as the instance verbs have always asked for them: null
 * when no bus is attached, which is what `service.attach(null)` means and what
 * every "netifd did not answer" sentence below is written against.
 */
export function liveList() {
	return wansCtl.bus() ? wansCtl.dumpNow() : null;
};

/**
 * What dnsmasq will hand out on this LAN, and where the two numbers live.
 *
 * Read here rather than in `bm.wanbind.prepare` because this is the half that
 * only looks. Raising the ceilings is opt-in, so the ordinary answer to one
 * that is too low is a sentence naming the exact `uci set` lines rather than a
 * write nobody asked for.
 *
 * The section-naming rule - a `config dhcp` with no `option interface` means
 * itself - is `prepare`'s spelling of it, and it is the one thing three
 * separate readers of /etc/config/dhcp have disagreed about before.
 */
export function dhcpCeilings(lan) {
	let out = { section: '', global: '', limit: 0, ceiling: 0 };
	let uci = openConfig();

	if (!uci || !length(lan))
		return out;

	try {
		uci.foreach('dhcp', 'dhcp', (one) => {
			let name = text(one['.name']);
			let iface = text(one.interface);

			if ((length(iface) ? iface : name) == lan)
				out.section = name;
		});

		uci.foreach('dhcp', 'dnsmasq', (one) => {
			if (!length(out.global))
				out.global = text(one['.name']);
		});
	}
	catch (e) {
		// No /etc/config/dhcp, or one that will not parse. Both mean this
		// router cannot be asked, which is not the same as an answer of zero -
		// the caller checks for the section names before it says anything.
		return out;
	}

	if (length(out.section))
		out.limit = numberOr(uci.get('dhcp', out.section, 'limit'), 0);

	if (length(out.global))
		out.ceiling = numberOr(uci.get('dhcp', out.global, 'dhcpleasemax'), 0);

	return out;
};

/**
 * How many clients this instance could ever seat.
 *
 * The pool times the per-WAN limit, which is the number every surface shows -
 * except when the limit is 0, which is no limit, and then the pool is not the
 * ceiling at all. What bounds it there is how many addresses the instance's
 * scope holds, because every one of them could arrive and every one of them
 * would be seated on the same line.
 *
 * Counted by multiplication for the reason `model/wans_net.uc` gives about its
 * own arithmetic: ucode's shifts are signed 64-bit, and a wide block shifted rather
 * than multiplied comes back negative.
 */
export function seatsFor(spec, pool, cidrs) {
	if (spec.clientsPerWan > 0)
		return length(pool) * spec.clientsPerWan;

	let addresses = 0;

	for (let cidr in (type(cidrs) == 'array') ? cidrs : []) {
		let parts = match(cidr, /^[0-9.]+\/([0-9]+)$/);
		if (!parts)
			continue;

		let size = 1;
		for (let i = 0; i < 32 - int(parts[1]); i++)
			size = size * 2;

		addresses = addresses + size;
	}

	return addresses;
};

/** The instance by that name as the file has it, refused ones included. */
export function configuredInstance(id, snap) {
	for (let one in cfg.configured(snap)) {
		if (one.id == id)
			return one;
	}

	return null;
};

/**
 * Why this name cannot be an instance, or null.
 *
 * The same three questions `bind` asks about a binding's name, pointed the
 * other way. The third is the one that matters: a `config direct` section of
 * the same name would be turned into an instance by the write below, which is
 * one address's hand-placed binding replaced by a whole LAN's pool - by a call
 * that was editing something else entirely.
 */
export function refuseInstanceId(id, snap) {
	if (!length(id))
		return 'name the instance: the section name is its identity here, in the app, and in every log line about it';

	if (!match(id, INSTANCE_NAME))
		return sprintf('%s is not a name an instance can have here; letters, digits and underscores, up to 32 of them - its state file is `wanbind-<name>` in /etc/bm/state', id);

	if (id == 'main')
		return 'main is this package\'s own settings section and is not an instance';

	for (let one in cfg.directConfigured(snap)) {
		if (one.id == id) {
			return sprintf('%s is already a one-to-one binding in /etc/config/bm_wanbind - one address nailed to one WAN port by hand. Give the instance another name', id);
		}
	}

	return null;
};

/**
 * The numbers a create is given when the caller named none.
 *
 * `rule_pref_base` follows the instances already on this router when there are
 * any, rather than the setting. Two instances numbering their clients from
 * different bases is legal and works; it is also one more thing for somebody
 * reading `ip -4 rule show` at three in the morning to hold in their head, and
 * nothing is bought by it. The setting is what a router with no instances uses.
 *
 * `catch_all_pref` is the lowest number from the base upwards that no section
 * in the file is using - disabled and refused ones included, because either may
 * have a rule at that priority on the router right now, and a second catch-all
 * written there would have the two rewriting each other on every pass. `slot`
 * is how far above the base it landed, which is the number a surface shows
 * instead of a five-digit priority nobody chose.
 *
 * `catch_all_table` is the setting unless something is actually routing through
 * it. Two instances sharing one is fine and ordinary - it holds nothing but
 * `unreachable default`, and both write the same route into it - so only real
 * traffic is in the way, and that means netifd's tables and the tables the
 * hand-placed bindings are stamped with.
 */
export function allocateInstance(id, settings, configured, list) {
	let out = {
		rule_pref_base: settings.rule_pref_base,
		catch_all_pref: 0,
		catch_all_table: 0,
		slot: -1
	};

	let takenPref = {};
	let followed = 0;

	for (let one in configured) {
		if (one.id == id)
			continue;

		takenPref[sprintf('%d', one.catchAllPref)] = true;

		if (!followed && one.rulePrefBase >= 1)
			followed = one.rulePrefBase;
	}

	if (followed)
		out.rule_pref_base = followed;

	for (let candidate = settings.catch_all_pref_base;
		candidate < settings.catch_all_pref_base + CATCH_ALL_SPAN; candidate++) {
		if (takenPref[sprintf('%d', candidate)] !== true) {
			out.catch_all_pref = candidate;
			out.slot = candidate - settings.catch_all_pref_base;
			break;
		}
	}

	// Only what is actually carrying traffic is in the way. Two instances
	// sharing one catch-all table is fine and ordinary - it holds nothing but
	// `unreachable default`, and both write the same route into it - so the
	// other instances' choices are not claimed here.
	let takenTable = bindCtl.routedTables(list);

	for (let candidate = settings.catch_all_table;
		candidate > settings.catch_all_table - 16 && candidate > 0; candidate--) {
		if (takenTable[sprintf('%d', candidate)] !== true) {
			out.catch_all_table = candidate;
			break;
		}
	}

	return out;
};

/**
 * One spec out of what the caller sent and what the section already says.
 *
 * Absent means unchanged, everywhere, and on a create it means "allocate" for
 * the four numbers `allocateInstance` picks and "the main section's default"
 * for the three timers. Both are read through `given()` rather than through
 * truthiness - see there for the three edits that would otherwise silently do
 * nothing.
 *
 * The result is the record shape `bm.wanbind.config` builds, not the snake_case
 * the arguments arrive in, so that it can be handed straight to `wansModel.pool`,
 * `rules.catchAllCidrs` and `prepare.prepareInstance` without a second
 * translation for any of them to disagree about.
 */
export function mergeInstance(id, args, live) {
	let previous = (type(live.previous) == 'object') ? live.previous : null;
	let settings = live.settings;

	let allocated = previous
		? {
			rule_pref_base: previous.rulePrefBase,
			catch_all_pref: previous.catchAllPref,
			catch_all_table: previous.catchAllTable,
			slot: (previous.catchAllPref >= settings.catch_all_pref_base)
				? previous.catchAllPref - settings.catch_all_pref_base : -1
		}
		: allocateInstance(id, settings, live.configured, live.list);

	let spec = {
		id: id,
		name: pickText(args, 'name', text(live.previousName)),
		enabled: pickFlag(args, 'enabled', previous ? previous.enabled : true),
		lan: pickText(args, 'lan', previous ? previous.lan : ''),
		carrier: pickText(args, 'carrier', previous ? previous.carrier : ''),
		sticky: pickFlag(args, 'sticky', previous ? previous.sticky : true),
		remap: pickFlag(args, 'remap', previous ? previous.remap : true),
		clientsPerWan: pickNumber(args, 'clients_per_wan', previous ? previous.clientsPerWan : 1),
		rangeFrom: pickText(args, 'range_from', previous ? previous.rangeFrom : ''),
		rangeTo: pickText(args, 'range_to', previous ? previous.rangeTo : ''),
		rulePrefBase: pickNumber(args, 'rule_pref_base', allocated.rule_pref_base),
		catchAllPref: pickNumber(args, 'catch_all_pref', allocated.catch_all_pref),
		catchAllTable: pickNumber(args, 'catch_all_table', allocated.catch_all_table),
		wanWarnUptime: pickNumber(args, 'wan_warn_uptime',
			previous ? previous.wanWarnUptime : settings.wan_warn_uptime),
		wanErrorGrace: pickNumber(args, 'wan_error_grace',
			previous ? previous.wanErrorGrace : settings.wan_error_grace),
		releaseGrace: pickNumber(args, 'release_grace',
			previous ? previous.releaseGrace : settings.release_grace),

		// Never written into the section. It is an instruction about this call -
		// go and raise somebody else's lease ceilings - rather than a fact about
		// the instance, and a router that had been asked once should not go on
		// raising them every time the instance is edited afterwards.
		raiseDhcpLimits: pickFlag(args, 'raise_dhcp_limits', false)
	};

	if (!length(spec.name))
		spec.name = id;

	return { spec: spec, allocated: allocated };
};

/**
 * Everything wrong with this spec, weighed against this router.
 *
 * Shared by `instance_check` and `instance_set` so that the sentence somebody
 * reads before pressing Save is the same sentence that would have refused the
 * write - a check that agreed and a write that then refused would be two
 * opinions with one name.
 *
 * `error` means nothing is written. `warning` means it will work and somebody
 * should look; `info` is what this call is about to do to the router beyond the
 * section itself. The classifier's own verdict is what decides the first of
 * those for the LAN, and the evidence is quoted rather than summarised: an
 * operator can check "it has a default route" against their own router where
 * they cannot check "it looks like an uplink".
 */
export function instanceFindings(spec, previous, live) {
	let out = [];
	let list = (type(live.list) == 'array') ? live.list : null;
	let verdicts = (type(live.view) == 'object' && type(live.view.byName) == 'object')
		? live.view.byName : {};
	let configured = (type(live.configured) == 'array') ? live.configured : [];
	let settings = live.settings;

	if (list === null) {
		push(out, finding('warning', 'router', 'netifd did not answer, so nothing here has been weighed against this router\'s own interfaces - only the numbers were checked. The LAN, the pool and the range are all being taken on trust'));
	}

	// --- which side of the router the LAN is on.
	if (!length(spec.lan)) {
		push(out, finding('error', 'lan', 'no LAN is set, so there is no subnet to bind clients from and nothing for the fail-closed catch-all to cover'));
	}
	else if (list !== null) {
		let verdict = verdicts[spec.lan];

		if (!verdict) {
			push(out, finding('warning', 'lan', sprintf('netifd knows no interface called %s. This wants the name of the section in /etc/config/network - lan, lan_guest - and not the bridge device underneath it, which is what br-lan is', spec.lan)));
		}
		else if (verdict.role == 'uplink') {
			let onUplink = finding('error', 'lan', sprintf('%s is one of this router\'s ways out, because %s. An instance binds the clients of a LAN; pointed at an uplink it would fence the addresses on the far side of the router and hand them WANs out of a pool they are already in',
				spec.lan, lanCtl.clauses(verdict.uplinkEvidence)));

			onUplink.whileRunning = true;
			push(out, onUplink);
		}
		else if (verdict.role == 'unclear') {
			push(out, finding('warning', 'lan', sprintf('this router cannot tell which side %s is on. It reads as a LAN because %s, and as a way out because %s. Check it before the catch-all fences a subnet nobody meant',
				spec.lan, lanCtl.clauses(verdict.lanEvidence), lanCtl.clauses(verdict.uplinkEvidence))));
		}
		else if (!length(text(verdict.zone))) {
			push(out, finding('warning', 'lan', sprintf('%s is in no firewall zone, so there is no source zone to forward its clients from and no forwarding will be written. Their rules would select them into a WAN\'s table and fw4 would drop the traffic, with nothing on any surface saying so', spec.lan)));
		}
	}

	// --- the pool.
	let pool = (list !== null) ? wansModel.pool(list, spec, passCtl.reservedWans()) : [];

	if (!length(spec.carrier)) {
		push(out, finding('error', 'carrier', 'no carrier is set, so there are no WANs to hand out'));
	}
	else if (list !== null && !length(pool)) {
		// Two ways to be empty, and one sentence used to cover both. Since the
		// WANs a one-to-one binding names are excluded, a carrier that is
		// perfectly right can hand out nothing - and being told "no interface
		// sits on eth1" while eth1 carries two is being sent to check the one
		// thing that is correct.
		let unreserved = wansModel.pool(list, spec, {});

		if (length(unreserved)) {
			let held = [];

			for (let one in unreserved)
				push(held, one.name);

			push(out, finding('warning', 'carrier', sprintf('every WAN on %s - %s - is bound one to one, so this pool is empty and every client would wait in the queue. A WAN a binding names is left out of every instance; re-point or delete those bindings on the WAN Binding side, or choose another carrier',
				spec.carrier, join(', ', held))));
		}
		else {
			push(out, finding('warning', 'carrier', sprintf('no interface on this router sits on %s, so the pool is empty and every client would wait in the queue. A carrier is the device the WANs are on - eth1 - and every VLAN of it, eth1.101 and eth1.102, is in the pool with it',
				spec.carrier)));
		}
	}

	// A LAN of this router in the pool, which every *binding* path refuses and
	// this one did not. `wansModel.pool` filters on the carrier, the protocol and the
	// instance's own LAN - never on what the router reads the interface as - so a
	// carrier device that also carries a second LAN handed that LAN to the
	// instance as a WAN. `prepareInstance` then gives it `option ip4table` and
	// reloads netifd, which takes its subnet out of the main table and cuts it
	// off from the router and from every other LAN: the incident this package's
	// changelog records for `bind`, reached through the instance form instead.
	//
	// An error while the instance is in force, and a warning while it is not -
	// `whileRunning` is what the pass at the foot of this function reads, and the
	// reason it is there is written with it.
	for (let one in pool) {
		let verdict = verdicts[one.name];

		if (verdict && verdict.role == 'lan') {
			let onLan = finding('error', 'carrier', sprintf('%s sits on %s and is one of this router\'s own LANs, because %s. Handing it to an instance gives it a routing table of its own, which takes that subnet out of the main table and cuts it off from this router and from every other LAN. Choose a carrier that carries only ways out',
				one.name, spec.carrier, lanCtl.clauses(verdict.lanEvidence)));

			onLan.whileRunning = true;
			push(out, onLan);
			break;
		}
	}

	// Every WAN in the pool, not only the ones netifd reports untabled.
	//
	// Four answers rather than one, three of them mirroring what `bindCheck` says
	// about this same question. `ensureWanTable` asks `pools.memberOf` before it
	// asks the band, and it leaves an `option ip4table` already in the file
	// exactly where it is - so a sentence that always interpolated
	// `wan_table_base` promised a number the write does not use, for every pool
	// member and for every WAN somebody had numbered by hand. The binding half of
	// that was repaired in this release; the instance half was left quoting the
	// setting.
	//
	// The fourth is the one hard failure `ensureWanTable` has, and no surface
	// said it before the write: netifd reporting one number and /etc/config
	// carrying another is two writers on one interface, and the preparation
	// refuses that pool member rather than choosing between them. Only the
	// untabled WANs were classified here, and that is exactly the set this case
	// is not in - so an instance whose preparation was going to stop dead read as
	// `info` on every surface, and the operator found out from syslog.
	if (length(pool)) {
		let cursorNow = openConfig();
		let known = pools.read();
		let base = (type(live.tableBase) == 'int' && live.tableBase >= 1)
			? live.tableBase : settings.wan_table_base;

		// Said once, at the top, rather than folded into each sentence below. A
		// switched-off instance is never handed to `prepareInstance`, so nothing
		// here is written and no netifd reload happens - and three sentences in
		// the future tense about a section that will do none of it read as a
		// promise rather than as a description.
		if (!spec.enabled) {
			push(out, finding('info', 'tables', 'this instance is switched off, so nothing below is written and netifd is not reloaded. These are the numbers its WANs would be given when it is switched on'));
		}

		let already = [];
		let seated = [];
		let fresh = [];
		let split = [];

		for (let one in pool) {
			let said = cursorNow ? cursorNow.get('network', one.name, 'ip4table') : null;
			let inFile = (said == null) ? '' : text('' + said);
			let stamped = length(inFile) ? numberOr(inFile, 0) : 0;

			if (one.table) {
				// Compared as text, the way `ensureWanTable` compares it. Read as a
				// number, `option ip4table 'wan_table'` - a name out of
				// /etc/iproute2/rt_tables, which netifd resolves and this does not -
				// came back as 0 and was skipped, and that is the one value the
				// preparation refuses outright.
				if (length(inFile) && inFile != sprintf('%d', one.table))
					push(split, sprintf('%s (netifd %d, the file %s)', one.name, one.table, inFile));

				continue;
			}

			if (stamped > 0) {
				push(already, sprintf('%s (%d)', one.name, stamped));
				continue;
			}

			let member = pools.memberOf(known, one.name);

			if (member != null) {
				push(seated, sprintf('%s (pool %s, table %d)', one.name, member.pool.id, member.table));
				continue;
			}

			push(fresh, one.name);
		}

		// A warning, not a refusal. It is not a property of the spec, no surface
		// here writes `option ip4table` into /etc/config/network, and the instance
		// form is not where that conflict is fixed - and the write itself already
		// treats it this way: `instanceSet`'s preparation step logs a table
		// failure and keeps the section. As an error it refused every edit of a
		// running instance - a rename, a checkbox - and refused `startInstance`
		// outright, so an instance could be stopped and never started again over
		// a number nothing on this page can reach.
		if (length(split)) {
			push(out, finding('warning', 'tables', sprintf('%d WAN(s) put their routes in one table according to netifd and another according to /etc/config/network - %s. Preparing this instance stops on the first of them rather than choosing between two writers, so those WANs get no table from here. One of the two numbers has to move, and then netifd has to be reloaded; which of them moves is not a decision this daemon gets to make',
				length(split), join(', ', split))));
		}

		if (length(already)) {
			push(out, finding('info', 'tables', sprintf('%d WAN(s) already have `option ip4table` in /etc/config/network and netifd has not read it yet - %s. Those are the numbers they keep, and nothing is written for them',
				length(already), join(', ', already))));
		}

		if (length(seated)) {
			push(out, finding('info', 'tables', sprintf('%d WAN(s) are slots of a PPPoE pool and take that pool\'s own table rather than one out of this band - %s. If a member section has lost its `option ip4table`, the next pass writes that same number back into it',
				length(seated), join(', ', seated))));
		}

		if (length(fresh)) {
			// The same question `bindCheck` asks before it promises a number, and
			// the same one the allocator asks before it hands one out: is there
			// anything left in the band at all? A router upgraded from 2.4.x
			// carries `option wan_table_base '10000'` beside a pool whose window
			// starts at 10000 - an overlap both gates deliberately let stand - and
			// every candidate in the band is inside that window. Unasked, this
			// promised a number and a netifd reload, the check answered ok, the
			// page said the router had prepared the instance, and the preparation
			// then stopped on the first WAN with nothing to give it.
			let blocked = (type(live.bandBlocked) == 'string' && length(live.bandBlocked))
				? live.bandBlocked : '';

			if (length(blocked)) {
				// About what it would do out there, like the other six: a section
				// written switched off allocates no table at all. Left unmarked, a
				// router whose stored band sits inside a pool's window could not
				// stop, start, rename or edit an instance whose pool held one
				// untabled WAN - over a number the instance form cannot reach.
				let nothingLeft = finding('error', 'tables', sprintf('%d WAN(s) in this pool have no routing table of their own - %s - and there is none to give them: %s',
					length(fresh), join(', ', fresh), blocked));

				nothingLeft.whileRunning = true;
				push(out, nothingLeft);
			}
			else {
				push(out, finding('info', 'tables', sprintf('%d WAN(s) in this pool have no routing table of their own - %s. Each is given one from %d upwards in /etc/config/network and netifd is reloaded once; a WAN without one is a client whose rule points at an empty table and falls through to the default connection',
					length(fresh), join(', ', fresh), base)));
			}
		}
	}

	// --- the addresses this instance would claim.
	let lanCidr = (list !== null && length(spec.lan)) ? wans.lanCidr(list, spec.lan) : null;
	let ranged = length(spec.rangeFrom) && length(spec.rangeTo);

	if (length(spec.rangeFrom) && !length(spec.rangeTo))
		push(out, finding('error', 'range_to', 'range_from is set without range_to, so there is no range. Set both, or neither for the whole LAN'));

	if (length(spec.rangeTo) && !length(spec.rangeFrom))
		push(out, finding('error', 'range_from', 'range_to is set without range_from, so there is no range. Set both, or neither for the whole LAN'));

	if (ranged) {
		let low = wans.ipToInt(spec.rangeFrom);
		let high = wans.ipToInt(spec.rangeTo);

		if (low === null) {
			push(out, finding('error', 'range_from', sprintf('range_from %s is not an IPv4 address', spec.rangeFrom)));
		}
		else if (high === null) {
			push(out, finding('error', 'range_to', sprintf('range_to %s is not an IPv4 address', spec.rangeTo)));
		}
		else if (low > high) {
			push(out, finding('error', 'range_from', sprintf('range_from %s is above range_to %s; a range runs upwards', spec.rangeFrom, spec.rangeTo)));
		}
		else if (!length(wans.rangeCidrs(spec.rangeFrom, spec.rangeTo))) {
			push(out, finding('error', 'range_from', sprintf('range %s-%s cannot be written as a set of address blocks, so there is no catch-all that would cover exactly it - and a fence with a hole in it is worse than none',
				spec.rangeFrom, spec.rangeTo)));
		}
		else if (lanCidr && (!wans.contains(lanCidr, spec.rangeFrom) || !wans.contains(lanCidr, spec.rangeTo))) {
			// Read off the router's live subnet, so renumbering the LAN under a
			// running instance makes this fire on an edit that changes nothing else -
			// including the one that switches it off.
			let outside = finding('error', 'range_from', sprintf('range %s-%s is not inside %s\'s subnet %s, so no lease could ever fall in it and this instance would bind nobody',
				spec.rangeFrom, spec.rangeTo, spec.lan, lanCidr));

			outside.whileRunning = true;
			push(out, outside);
		}
	}

	// What no section can see on its own: the other sections. `bm.wanbind.config`
	// makes the same test when it reads the file back, and refuses the *later*
	// section - which by then is this one, written. Saying it here is what keeps
	// the write from happening at all.
	let mineLow = ranged ? wans.ipToInt(spec.rangeFrom) : 0;
	let mineHigh = ranged ? wans.ipToInt(spec.rangeTo) : 4294967295;

	if (mineLow !== null && mineHigh !== null) {
		for (let one in configured) {
			if (one.id == spec.id || !one.enabled || one.reason || one.lan != spec.lan)
				continue;

			let whole = !(length(one.rangeFrom) && length(one.rangeTo));
			let theirLow = whole ? 0 : wans.ipToInt(one.rangeFrom);
			let theirHigh = whole ? 4294967295 : wans.ipToInt(one.rangeTo);

			if (theirLow === null || theirHigh === null)
				continue;

			if (mineLow > theirHigh || mineHigh < theirLow)
				continue;

			// The second of the two findings here that are only about running: two
			// instances cannot decide one address while both are seating clients, and
			// a section that is switched off is seating none.
			let overlap = finding('error', 'range_from', sprintf('instance %s already binds %s on %s, and two instances cannot decide the same address - each would read the other\'s rules as strays and delete them, once a pass, for ever. Give this one a range that does not overlap, or a different LAN',
				one.id, whole ? 'the whole of it' : sprintf('%s-%s', one.rangeFrom, one.rangeTo), spec.lan));

			overlap.whileRunning = true;
			push(out, overlap);
			break;
		}
	}

	// --- the numbers the rules are written at.
	if (spec.rulePrefBase < 1 || spec.rulePrefBase > MAX_PREF) {
		push(out, finding('error', 'rule_pref_base', sprintf('rule_pref_base %d is not an ip rule priority', spec.rulePrefBase)));
	}
	else if (spec.rulePrefBase <= settings.band.top) {
		push(out, finding('error', 'rule_pref_base', sprintf('rule_pref_base %d is inside the %d-%d band the hand-placed bindings are numbered in. The kernel takes the lowest matching rule, so down there a binding stops outranking this instance - and worse, this instance counts its own client priorities from here upwards, adopts that binding\'s rule as one of its assignments, finds no lease behind it and deletes it on the next pass',
			spec.rulePrefBase, settings.band.base, settings.band.top)));
	}

	if (spec.catchAllPref < 1) {
		push(out, finding('error', 'catch_all_pref', sprintf('every catch-all priority from %d to %d is already taken by an instance in this file, so there is none left to give a new one. Widen the band with `option catch_all_pref_base` on the main section, or delete an instance that is no longer wanted',
			settings.catch_all_pref_base, settings.catch_all_pref_base + CATCH_ALL_SPAN - 1)));
	}
	else if (spec.catchAllPref <= spec.rulePrefBase) {
		push(out, finding('error', 'catch_all_pref', sprintf('rule_pref_base %d is not below catch_all_pref %d, so there is no range to write client rules in',
			spec.rulePrefBase, spec.catchAllPref)));
	}
	else if (spec.catchAllPref - spec.rulePrefBase < MIN_PREF_SPAN) {
		push(out, finding('error', 'catch_all_pref', sprintf('only %d ip rule priorities between rule_pref_base %d and catch_all_pref %d; at least %d are needed, and that number is also the most clients this instance could ever seat',
			spec.catchAllPref - spec.rulePrefBase, spec.rulePrefBase, spec.catchAllPref, MIN_PREF_SPAN)));
	}

	for (let one in configured) {
		// A section the reader refused, or one switched off, claims nothing -
		// which is the rule `config.uc` applies to this very comparison and the
		// one `bindCheck` was taught for priorities in this same release. Counted
		// here, a dead section held its number against every write of a live
		// instance: an appended bare `config instance` takes the same shipped
		// default, is refused for it, and from then on every edit of the instance
		// that legitimately holds the number was refused too - the Stop included.
		if (one.id == spec.id || !one.enabled || one.reason)
			continue;

		if (one.catchAllPref == spec.catchAllPref && spec.catchAllPref >= 1) {
			let taken = finding('error', 'catch_all_pref', sprintf('catch_all_pref %d is already instance %s\'s. The whole priority group is compared as a set, so each of the two would find the other\'s blocks sitting there and replace them, on every pass, for ever',
				spec.catchAllPref, one.id));

			taken.whileRunning = true;
			push(out, taken);
			break;
		}
	}

	if (spec.catchAllTable < 1 || spec.catchAllTable > MAX_TABLE) {
		push(out, finding('error', 'catch_all_table', sprintf('catch_all_table %d is not a routing table number, and there was none free near %d to give this instance instead',
			spec.catchAllTable, settings.catch_all_table)));
	}
	else if (spec.catchAllTable == bands.TABLE_MAIN || spec.catchAllTable == bands.TABLE_LOCAL) {
		push(out, finding('error', 'catch_all_table', sprintf('catch_all_table %d is the router\'s own main or local table; putting an `unreachable default` in it would take the router off the network',
			spec.catchAllTable)));
	}
	else {
		for (let one in pool) {
			if (one.table == spec.catchAllTable) {
				let ownTable = finding('error', 'catch_all_table', sprintf('catch_all_table %d is %s\'s own routing table, and the catch-all writes `unreachable default` into it. Every client this instance seated on %s would be blocked while every row read bound',
					spec.catchAllTable, one.name, one.name));

				ownTable.whileRunning = true;
				push(out, ownTable);
				break;
			}
		}
	}

	if (spec.clientsPerWan < 0 || spec.clientsPerWan > MAX_CLIENTS_PER_WAN) {
		push(out, finding('error', 'clients_per_wan', sprintf('clients_per_wan %d is not a number of clients; 1 gives each WAN to one device, a larger number is how many may share one, and 0 means no limit',
			spec.clientsPerWan)));
	}

	for (let one in [ [ 'wan_warn_uptime', spec.wanWarnUptime ], [ 'wan_error_grace', spec.wanErrorGrace ], [ 'release_grace', spec.releaseGrace ] ]) {
		if (one[1] < 0 || one[1] > MAX_GRACE) {
			push(out, finding('error', one[0], sprintf('%s %d is not a number of seconds; 0 to %d',
				one[0], one[1], MAX_GRACE)));
		}
	}

	// --- what dnsmasq will actually hand out, which bounds all of the above.
	let cidrs = ruleset.catchAllCidrs(spec, lanCidr ? lanCidr : '');
	let seats = seatsFor(spec, pool, cidrs);
	let dhcp = dhcpCeilings(spec.lan);

	if (seats > 0 && length(dhcp.section) && length(dhcp.global)) {
		// Absent means dnsmasq's own default of 150 rather than no limit, which
		// is the mistake worth avoiding here: a router that has never been
		// touched reads as unlimited and is the one most likely to run out.
		let limit = (dhcp.limit > 0) ? dhcp.limit : 150;
		let ceiling = (dhcp.ceiling > 0) ? dhcp.ceiling : 150;

		if (limit < seats || ceiling < seats) {
			push(out, finding(spec.raiseDhcpLimits ? 'info' : 'warning', 'dhcp', sprintf('this pool could seat %d clients and dnsmasq stops at %d on %s, %d on the router. It does not say so when it stops - it simply answers no more leases, and a client with no lease is a client with no rule%s:  uci set dhcp.%s.limit=%d ; uci set dhcp.%s.dhcpleasemax=%d ; uci commit dhcp ; /etc/init.d/dnsmasq restart',
				seats, limit, spec.lan, ceiling,
				spec.raiseDhcpLimits ? '. This call raises both, which is these two lines' : '. Raise both',
				dhcp.section, seats, dhcp.global, seats)));
		}
	}

	// --- and what this call is about to do beyond the section.
	if (previous && previous.enabled && !spec.enabled) {
		push(out, finding('info', 'enabled', sprintf('%s is being switched off, so its rules come off the router first - the catch-all with them. Its clients go back to whatever routing this router would have given them',
			spec.id)));
	}

	// The findings that are only about running, lowered while it is not.
	//
	// A section written with `enabled` false has no pool, is never handed to
	// `prepareInstance` - `pass()` gates the whole loop on the section reading
	// enabled - stamps no `option ip4table` and installs no catch-all. So a
	// finding about what it would *do* out there says nothing about the write in
	// front of us, and refusing one made *Stop* impossible on precisely the
	// instance an operator most wants to stop: every path that stops one resends
	// the section it already has, so the refusal fires on the very call meant to
	// end it. This release found that twice, a round apart - a carrier that had
	// grown a LAN, and a range overlapping another instance.
	//
	// Marked at the push site rather than lowered wholesale. Lowered wholesale it
	// also took the errors that mirror `config.uc`'s own `refuse()`, which has no
	// `enabled` gate at all - so `instance_check` answered ok for a section that
	// can never be written, and `instance_set` committed it to flash, failed its
	// own read-back and committed a second time to undo itself. `bmwan instance
	// add home --lan lan --off` reached that with documented flags and no hand
	// editing.
	if (!spec.enabled) {
		for (let one in out) {
			if (one.level == 'error' && one.whileRunning === true)
				one.level = 'warning';
		}
	}

	return out;
};

/**
 * What the rules already on the router were written against and is now moving.
 *
 * Six fields, and every one of them decides either where a rule sits or which
 * addresses count as this instance's. Change one while the rules are in place
 * and the next pass looks for its own work at the new numbers, finds none, and
 * writes a second complete set beside the first - so a move here is exactly
 * what makes `instance_set` flush before it writes rather than after.
 *
 * `enabled` going false is in the list for the same reason turned around: a
 * section that is switched off is one the daemon never reads again, and its
 * rules would stay on the router with nothing left that knew whose they were.
 */
export function instanceMoves(spec, previous) {
	let out = [];

	if (!previous)
		return out;

	let pairs = [
		[ 'lan', previous.lan, spec.lan ],
		[ 'rule_pref_base', sprintf('%d', previous.rulePrefBase), sprintf('%d', spec.rulePrefBase) ],
		[ 'catch_all_pref', sprintf('%d', previous.catchAllPref), sprintf('%d', spec.catchAllPref) ],
		[ 'catch_all_table', sprintf('%d', previous.catchAllTable), sprintf('%d', spec.catchAllTable) ],
		[ 'range_from', previous.rangeFrom, spec.rangeFrom ],
		[ 'range_to', previous.rangeTo, spec.rangeTo ]
	];

	for (let one in pairs) {
		if (one[1] != one[2])
			push(out, { field: one[0], from: one[1], to: one[2] });
	}

	if (previous.enabled && !spec.enabled)
		push(out, { field: 'enabled', from: '1', to: '0' });

	return out;
};

/**
 * EVERYTHING ONE INSTANCE CALL READS OFF THE ROUTER, READ ONCE.
 *
 * `instance_check` and `instance_set` used to do this each for themselves, in
 * the same order and with the same eleven lines, which held only for as long as
 * nobody edited one of them. The order below is theirs and is kept, because the
 * allocator's cursor and the band's pool read are counted by probes that assert
 * what a check costs.
 *
 * `{ok:false, id, refusal}` for a name that cannot be an instance - refused
 * before anything is read, because a name that is already a binding is refused
 * without asking netifd anything.
 */
export function context(args, snap) {
	let id = trim(text(args.id));
	let refusal = refuseInstanceId(id, snap);

	if (refusal)
		return { ok: false, id: id, refusal: refusal };

	let settings = settingsCtl.read(snap);
	let configured = cfg.configured(snap);
	let list = liveList();
	let supportConfigs = { bm_wanbind: snap };

	// One reading of netifd for the whole answer. `layout.read()` would dump it
	// a second time, and two dumps a few milliseconds apart are two different
	// routers as far as anything comparing them is concerned.
	let view = (list === null)
		? { byName: {}, list: [], stated: false }
		: lanCtl.classify(list, lanCtl.statements(null, supportConfigs));

	let previous = configuredInstance(id, snap);
	let raw = previous ? bindCtl.rawSection(id) : null;

	let merged = mergeInstance(id, args, {
		previous: previous,
		previousName: raw ? text(raw.name) : '',
		settings: settings,
		configured: configured,
		list: list
	});

	let found = instanceFindings(merged.spec, previous, {
		list: list,
		view: view,
		settings: settings,
		configured: configured,
		tableBase: passCtl.tableBaseOf(snap),
		bandBlocked: bindCtl.bandOnPool(snap)
	});
	for (let one in supportCtl.forecast(merged.spec, 'instance', list, supportConfigs)) push(found, one);

	return {
		ok: true,
		id: id,
		refusal: null,
		settings: settings,
		configured: configured,
		list: list,
		view: view,
		previous: previous,
		raw: raw,
		merged: merged,
		spec: merged.spec,
		findings: found
	};
};

/**
 * What would happen, without anything happening.
 *
 * The same merge, the same findings and the same allocation `instance_set`
 * runs, stopped one step before the write. That is the whole contract: a check
 * that said yes and a write that then refused would be two opinions wearing one
 * name, and the surfaces are built to put Save behind this answer.
 */
export function instanceCheck(args) {
	let snap = cfg.snapshot();
	let ready = context(args, snap);

	if (!ready.ok) {
		return {
			ok: false,
			reason: ready.refusal,
			findings: [ finding('error', 'id', ready.refusal) ],
			allocated: null,
			effective: null,
			scope: null,
			pool: [],
			moves: []
		};
	}

	let list = ready.list;
	let spec = ready.spec;
	let lanCidr = (list !== null && length(spec.lan)) ? wans.lanCidr(list, spec.lan) : null;
	let names = [];

	for (let one in (list !== null) ? wansModel.pool(list, spec, passCtl.reservedWans()) : [])
		push(names, one.name);

	return {
		ok: !hasError(ready.findings),
		findings: ready.findings,
		allocated: ready.merged.allocated,
		effective: spec,

		// Null rather than an empty pair when the LAN has no address yet. The
		// blocks are what the catch-all is written as, and "we do not know"
		// must not be readable as "it fences nothing".
		scope: lanCidr ? { lanCidr: lanCidr, cidrs: ruleset.catchAllCidrs(spec, lanCidr) } : null,
		pool: names,

		// What the rules on the router were written against and would move, so
		// that a surface can say "this takes its rules off first" before
		// somebody presses the button rather than afterwards.
		moves: instanceMoves(spec, ready.previous)
	};
};
