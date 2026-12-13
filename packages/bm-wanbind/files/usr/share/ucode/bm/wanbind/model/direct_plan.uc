// One pass over every one-to-one binding on the router, decided with nothing
// read and nothing written.
//
// This is the file that says which ip rules a router should be carrying for its
// bindings, which ones it is carrying that it should not, what changed since the
// last pass and what every surface shows. `bm.wanbind.direct` used to hold it,
// three hundred lines below a UCI cursor - so the only way to ask it anything
// was to stand up a fake netifd, a fake netlink and a fake lease file and read
// what came out of `run()`. Every decision below was reachable only through the
// thing it decides for.
//
// Handed a moment, the sections, and what the router says it is doing, it
// answers the rules that would make the two agree. Nothing here reads a clock,
// a bus, a cursor or a socket: `ctl/direct.run` supplies all of them (T60), and
// today `bm.wanbind.direct.plan` is one line that calls this.
//
// The three counter-intuitive things `direct.uc`'s header names are all decided
// here, and each of them was a bug once:
//
//   * A rule whose table holds no matching route does not fail - the kernel
//     walks on to the next rule and out of main. So `hold` re-points at a table
//     holding `unreachable default`, `fallback` re-points at main, and neither
//     of them is "remove the rule".
//   * `ip rule add` stacks rather than replaces, so whole priority groups are
//     compared and rewritten rather than single rules.
//   * A MAC target keeps its rule at the last address it was seen at for a
//     release grace, so a laptop that sleeps for thirty seconds does not lose
//     and regain its WAN.

import * as bands from 'bm.model.bands';

import { contains } from 'bm.lib.ipv4';

import * as lan from 'bm.wanbind.model.layout_lan';
import * as resolve from 'bm.wanbind.model.direct_resolve';

/**
 * How long a WAN has to have been up before an address is aimed at it.
 *
 * The same five seconds an instance defaults to, and for the same reason: a
 * session that came up two seconds ago has an address and a route and still
 * drops the first packets through it, which looks exactly like a broken binding
 * to the person using it. There is no per-binding option for this because there
 * is nothing about one address that would make the answer different.
 *
 * Exported because `bm.wanbind.direct.run` puts it in the `policy` it hands
 * back down. Two copies of a default is two routers wearing one number.
 */
export const WAN_WARN_UPTIME = 5;

/**
 * How long a MAC target keeps its rule after its lease disappears.
 *
 * Two minutes, which is the instance half's `release_grace` default. A lease
 * going away is a laptop closing its lid far more often than it is somebody
 * leaving, and a binding that dropped its rule the moment dnsmasq forgot the
 * device would take the address off its WAN several times a day for people who
 * never did anything. Exported for the same reason as the one above it.
 */
export const RELEASE_GRACE = 120;

function text(value) {
	return type(value) == 'string' ? trim(value) : '';
}

function intOr(value, fallback) {
	return type(value) == 'int' ? value : fallback;
}

function arrayOr(value) {
	return type(value) == 'array' ? value : [];
}

function objectOr(value) {
	return type(value) == 'object' ? value : {};
}

/**
 * The whole decision, with nothing read and nothing written.
 *
 * `input` is:
 *   now           seconds, for the release grace and the state clock
 *   bindings      cfg.directConfigured() - refused ones included, on purpose
 *   ifaces        wans.dump() - netifd's normalised interface list
 *   view          layout.classify(...), or null when the router could not be read
 *   leases        leases.fromFile() - null means no information, not nobody
 *   rules         netlink.rules() - every IPv4 rule on the router
 *   hold          { table, reason, shared } from rules.holdTable()
 *   forwardings   forwardings() - the firewall sections this file owns
 *   memory        the previous pass's `memory`, id -> entry
 *   policy        { base, top, warnUptime, releaseGrace }
 */
export function plan(input) {
	let now = intOr(input.now, 0);
	let policy = objectOr(input.policy);
	let base = intOr(policy.base, bands.DIRECT_PREF_BASE);
	let top = intOr(policy.top, base + 999);
	let warnUptime = intOr(policy.warnUptime, WAN_WARN_UPTIME);
	let grace = intOr(policy.releaseGrace, RELEASE_GRACE);

	let byIface = {};
	for (let one in arrayOr(input.ifaces))
		byIface[one.name] = one;

	let verdicts = objectOr(objectOr(input.view).byName);
	let current = (input.leases !== null && type(input.leases) == 'object') ? input.leases : null;
	let before = objectOr(input.memory);
	let hold = objectOr(input.hold);
	let holdTable = intOr(hold.table, null);
	let present = objectOr(input.forwardings);

	// Lowest priority first, because that is the order the kernel reads them in
	// and therefore the order that settles who owns a contested address. The id
	// breaks a tie, so two bindings a configuration error left at one number are
	// still ordered the same way on every pass.
	let list = [];
	for (let one in arrayOr(input.bindings))
		push(list, one);

	sort(list, (a, b) => (a.pref != b.pref)
		? (a.pref - b.pref)
		: ((a.id < b.id) ? -1 : ((a.id > b.id) ? 1 : 0)));

	let desired = [];
	let memory = {};
	let events = [];
	let rows = [];
	let stamped = {};
	let frozen = {};
	let claimedBy = {};
	let holdWanted = false;

	for (let one in list) {
		let was = before[one.id];
		let iface = byIface[one.wan];
		let verdict = verdicts[one.wan];
		let lanVerdict = length(one.lan) ? verdicts[one.lan] : null;
		let lanCidr = lanVerdict ? text(lanVerdict.cidr) : '';
		let lanZone = lanVerdict ? text(lanVerdict.zone) : '';
		let wanZone = verdict ? text(verdict.zone) : '';

		// Every priority a section names is claimed, refused sections included.
		// A section refused because its priority collides with another's is
		// exactly the one whose rule has to come off, and a claim is also how
		// this pass gets to see a rule written under a band the settings have
		// since moved away from.
		if (one.pref >= 1)
			stamped[sprintf('%d', one.pref)] = true;

		let resolved = { ip: '', missingSince: 0 };
		let wan = { usable: false, table: 0, reason: '' };
		let state = 'refused';
		let reason = text(one.reason);
		let shadowedBy = '';

		if (one.usable) {
			resolved = resolve.resolveAddress(one, current, was, now, grace);
			wan = resolve.readWan(one, iface, verdict, warnUptime);

			// A disabled binding claims no address - which is exactly what being
			// switched off says about one - and a binding with no address has
			// none to claim, so both are asked before the collision is.
			let holder = (one.enabled && length(resolved.ip)) ? claimedBy[resolved.ip] : null;

			// `stranded` is asked ahead of the WAN's own health on purpose.
			// Either answer writes the same rule, so the ordering only decides
			// which sentence syslog and the row carry - and of the two, "the
			// device has moved somewhere this binding cannot reach it" is the
			// one nobody could have guessed from the table.
			//
			// A LAN with no CIDR this pass is not an answer. It may simply be
			// missing from a short interface dump, and reading that absence as
			// "the device has moved" would strand every binding on the router
			// over one bad sample.
			// A section with no `option lan` gets the LAN worked out here, every
			// pass, from the address the rule is actually written for.
			//
			// Not only for the sections written before `bind` learned to work it
			// out - which is every binding the app ever created - but for the
			// case that cannot be settled at create time at all: a MAC with no
			// lease has no address to place, so its LAN is unknowable until the
			// device appears.
			if (!lanVerdict && !length(one.lan) && length(resolved.ip)) {
				let placed = lan.lanFor(input.view, resolved.ip);

				if (placed.verdict != null) {
					lanVerdict = placed.verdict;
					lanCidr = text(lanVerdict.cidr);
					lanZone = text(lanVerdict.zone);
				}
			}

			// Only against a LAN the section names. A worked-out one holds the
			// address by construction - that is how it was chosen - so asking
			// would be asking whether an answer equals itself, and the honest
			// reading of "this device moved off its LAN" needs somebody to have
			// said which LAN it was on.
			let strayed = length(one.lan) && length(resolved.ip) && length(lanCidr) &&
				!contains(lanCidr, resolved.ip);

			if (!one.enabled) {
				state = 'disabled';
				reason = 'switched off in /etc/config/bm_wanbind';
			}
			else if (!length(resolved.ip)) {
				state = 'waiting';
				reason = (one.targetKind == 'mac')
					? sprintf('no lease on this router answers to %s', one.label)
					: '';
			}
			else if (holder) {
				state = 'shadowed';
				shadowedBy = holder;
				reason = sprintf('%s already follows %s at a lower rule priority', holder, resolved.ip);
			}
			else if (strayed) {
				state = 'stranded';
				reason = sprintf('%s answers to %s, which is outside %s (%s)',
					one.label, resolved.ip, one.lan, lanCidr);
			}
			else if (wan.usable) {
				state = 'bound';
				reason = '';
			}
			else {
				state = (one.whenDown == 'hold') ? 'held' : 'fallback';
				reason = wan.reason;
			}

			if (one.enabled && length(resolved.ip) && !holder)
				claimedBy[resolved.ip] = one.name;
		}

		let rule = resolve.desiredRuleFor(one, state, resolved.ip, wan.table, holdTable);

		if (rule)
			push(desired, rule);

		// A hold this router has nowhere to park. The rule already there stays
		// exactly as it is, which is why the priority is frozen out of both
		// sides of the diff below: taking it away would be the leak, and writing
		// a new one has no table to point at.
		let wantsHold = (state == 'held' || (state == 'stranded' && one.whenDown == 'hold'));
		if (wantsHold)
			holdWanted = true;

		if (wantsHold && holdTable === null && one.pref >= 1)
			frozen[sprintf('%d', one.pref)] = true;

		let entry = {
			id: one.id,
			ip: resolved.ip,
			missingSince: resolved.missingSince,
			state: state,
			since: (was && was.state == state) ? intOr(was.since, now) : now,
			reason: reason,
			shadowedBy: shadowedBy,
			pref: one.pref,
			table: rule ? rule.table : 0,
			wanTable: wan.table,
			wanUsable: wan.usable
		};

		memory[one.id] = entry;

		for (let event in resolve.transitionEvents(one, was, entry, holdTable, now))
			push(events, event);

		// The LAN this binding forwards from: the one it names, or the one the
		// pass worked out for it.
		let lanName = length(one.lan) ? one.lan : (lanVerdict ? text(lanVerdict.name) : '');
		let forwarding = one.usable
			? resolve.forwardingState(lanName, lanZone, wanZone, present, input.firewallOwed)
			: '';

		push(rows, {
			id: one.id,
			name: one.name,
			enabled: one.enabled,
			usable: one.usable,
			targetKind: one.targetKind,
			label: one.label,
			wan: one.wan,
			lan: lanName,
			// Whether the section said so or the pass worked it out. A surface
			// showing a LAN nobody typed has to be able to say which.
			lanInferred: (!length(one.lan) && lanVerdict != null),
			lanCidr: lanCidr,
			lanZone: lanZone,
			wanZone: wanZone,
			whenDown: one.whenDown,
			pref: one.pref,
			// What the rule actually points at right now, which is not always
			// the number the section carries - see readWan.
			table: entry.table,
			stampedTable: one.table,
			wanTable: wan.table,
			state: state,
			ip: resolved.ip,
			since: entry.since,
			reason: reason,
			shadowedBy: shadowedBy,
			forwarding: forwarding,
			// The two writes `prepare()` makes, asked as questions a surface can
			// show and a pass can act on.
			needsForwarding: (one.usable && one.enabled && forwarding == 'missing'),
			needsTable: (one.usable && one.enabled && iface != null && wan.table < 1 && one.table >= 1),
			evidence: verdict ? lan.clauses(verdict.lanEvidence) : ''
		});
	}

	// The band today's settings define, plus every priority a section is stamped
	// with. A rule outside both belongs to the instance half, to another tool or
	// to nobody, and this pass never deletes what it did not put there.
	//
	// The stamped half is what makes moving `direct_pref_base` survivable.
	// `desired` is built from each section's own number, which never moves;
	// reading the router back from the live band alone meant that after any edit
	// of that setting the two disagreed about every binding, so each emitted a
	// delete and an add on every pass for ever - and its rule was momentarily
	// absent each cycle, which for a held binding is the leak holding exists to
	// deny.
	let actual = [];
	for (let one in resolve.directOwned(arrayOr(input.rules), base, top, stamped)) {
		if (frozen[sprintf('%d', one.pref)] === true)
			continue;

		push(actual, one);
	}

	let wanted = [];
	for (let one in desired) {
		if (frozen[sprintf('%d', one.pref)] === true)
			continue;

		push(wanted, { pref: one.pref, cidr: one.ip + '/32', table: one.table });
	}

	// Whole priority groups are compared rather than single rules. `ip rule add`
	// stacks rather than replaces, so a group that differs at all is emptied
	// before it is rewritten - and a group that matches exactly is left alone,
	// which is what makes a settled router write nothing at all.
	let actualByPref = resolve.groupByPref(actual);
	let wantedByPref = resolve.groupByPref(wanted);

	let prefs = [];
	for (let key in actualByPref)
		push(prefs, int(key));
	for (let key in wantedByPref) {
		if (!(key in actualByPref))
			push(prefs, int(key));
	}
	sort(prefs, (a, b) => a - b);

	let remove = [];
	let add = [];

	for (let pref in prefs) {
		let key = sprintf('%d', pref);
		let old = (key in actualByPref) ? actualByPref[key] : [];
		let fresh = (key in wantedByPref) ? wantedByPref[key] : [];

		let oldKeys = [];
		for (let one in old)
			push(oldKeys, resolve.ruleKey(one.pref, one.cidr, one.table));

		let freshKeys = [];
		for (let one in fresh)
			push(freshKeys, resolve.ruleKey(one.pref, one.cidr, one.table));

		sort(oldKeys);
		sort(freshKeys);

		if (join('\n', oldKeys) == join('\n', freshKeys))
			continue;

		for (let one in old)
			push(remove, one);

		for (let one in fresh)
			push(add, one);
	}

	return {
		desired: desired,
		remove: remove,
		add: add,
		memory: memory,
		events: events,
		rows: rows,
		stamped: stamped,
		frozen: frozen,
		holdWanted: holdWanted
	};
};
