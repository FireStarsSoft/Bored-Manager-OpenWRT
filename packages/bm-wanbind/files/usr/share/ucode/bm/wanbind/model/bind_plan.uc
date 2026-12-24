// One decision about one binding, made once, and read by the check and by the
// write.
//
// `bind` and `bind_check` are two halves of one promise: the check says whether
// a write would go through, the write goes through. Until T56 they were two
// bodies of code that happened to be kept in step by hand - `bindPlan` at
// `bm/wanbind/service.uc:3557` decided what to write, `bindCheck` at `:6505` decided what
// to say, and neither called the other. Every release since 3.3.0 found another
// place they had drifted apart, and the shape of the fault never changed: the
// check said yes to a write the router then refused, so the Save button
// appeared, the section went to flash, the read-back turned it away and a second
// commit took it off again. Two flash writes for an answer the check already
// had. The list of those is in the comments `bindCheck` carried, one per defect,
// and they are the reason this file exists rather than a tidier `bindCheck`.
//
// What is here is arithmetic over plain objects. Nothing below opens a cursor,
// dumps netifd, reads a lease file or writes anything: `service.uc` gathers all
// of that once into `ctx` and both halves hand it the same one. The answer is:
//
//   findings    every sentence an operator should see, in field order, exactly
//               as `bind_check` has always rendered them
//   ok          whether any of them is an error - the check's answer AND the
//               write's, which is the whole point
//   section     the fields a write would put in /etc/config/bm_wanbind
//   allocated   the numbers this plan chose and whether /etc/config/network has
//               to gain an `option ip4table` for them. The CHOICE is here; the
//               write stays in the controller, so a plan that is refused for
//               something else no longer leaves a table allocated behind it
//   moves       the sections a write would bring back into force, and who they
//               would take a priority or an address from
//
// `moves` is the half that could not be answered before. `bind` answered it by
// writing, committing, reading the file back and rolling the write back when it
// did not like what it saw; `bind_check` could only warn, because answering it
// meant a second copy of the reader's collision pass - two readers of one file,
// the fault this package has already paid for twice (the binding resurrection regression). There
// is still no second copy: this splices the section a write would leave into the
// list `bm.wanbind.model.config_bindings` already read and hands it back to that
// same reader.

import * as bands from 'bm.model.bands';
import * as tables from 'bm.model.tables';

import { bindableIp } from 'bm.lib.ipv4';
import { bindableMac, normalizeMac } from 'bm.lib.mac';
import { matchText as match, replaceText as replace } from 'bm.lib.pattern';
import { number, text, uciName } from 'bm.lib.uci_values';

import * as reader from 'bm.wanbind.model.config_bindings';
import { clauses } from 'bm.wanbind.model.layout_lan';

/**
 * The names a `config direct` section may have: UCI's own rule for a section
 * name, capped at thirty-two - which is what 2.5.0 took.
 *
 * A BINDING HAS NO STATE FILE, so nothing narrower is owed here. D73 had
 * narrowed this to `^[a-z0-9]{1,32}$` because the same constant governed
 * instance names, whose state file `bm/api/state.uc` filtered; the app 3.x
 * generates `bmd_` + six characters for a binding (`openwrt/main/wanbind/
 * plan-bind.ts`, `BINDING_PREFIX`), so every `bind` and `bind_many` it sent was
 * refused, and a binding an older router already held under such a name could
 * not be re-saved. T67 (O110) split the two rules.
 *
 * Exported because `unbindMany`'s id filter reads it too, and a second
 * spelling of it is a router that refuses a name on one door and takes it on
 * another.
 */
export const SECTION_NAME = /^[A-Za-z0-9_]{1,32}$/;

/**
 * The names a `config instance` section may be created with.
 *
 * Same alphabet as `SECTION_NAME`: UCI's own section-name rule, and the one
 * 2.5.0 held both to. Kept as its own export because the instance half
 * answers for a state file - `bm/wanbind/model/engine.uc`'s `stateName()` is
 * `'wanbind-' + id`, and `8 + 32 = 40` fits inside `bm/api/state.uc`'s
 * `NAME`, which has taken upper and lower case since T67 (O110). D73 had
 * narrowed this for a reason T67 removed (see `ctl/instance_findings.uc`'s
 * note); M6 (T69) restored it on the user's decision. Here rather than in
 * `ctl/` because the rule and its sibling above are one decision.
 */
export const INSTANCE_NAME = /^[A-Za-z0-9_]{1,32}$/;

function arrayOr(value) {
	return type(value) == 'array' ? value : [];
}

function objectOr(value) {
	return type(value) == 'object' ? value : {};
}

/**
 * A number as the ubus layer hands it over, or 0.
 *
 * `bm/wanbind/service.uc:903`'s `count`, which takes an int as itself and a string of
 * digits as its value and everything else as nothing. A negative arrives
 * unchanged on purpose - `-1` is a number somebody sent and has to be refused
 * in its own words rather than read as "none sent", which is the reading that
 * skipped every ceiling below.
 */
function count(value) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'string' && match(trim(value), /^-?[0-9]+$/))
		return int(trim(value));

	return 0;
}

function finding(level, label, detail) {
	return { level: level, label: label, detail: detail };
}

/** Whether any finding refuses. The check's answer and the write's. */
export function hasError(findings) {
	for (let one in arrayOr(findings)) {
		if (one.level == 'error')
			return true;
	}

	return false;
};

/** The first refusal's sentence, which is what a write reports as its reason. */
export function firstError(findings) {
	for (let one in arrayOr(findings)) {
		if (one.level == 'error')
			return one.detail;
	}

	return '';
};

/**
 * The lowest ip rule priority in the band that nothing has claimed.
 *
 * `bm/wanbind/service.uc:2569` verbatim, over the list rather than over a snapshot. Every
 * configured binding is counted as holding its number, including the disabled
 * ones and the refused ones - which is wider than the collision check in the
 * reader, on purpose. That check asks which of two live rules decides and can
 * ignore a section writing no rule; this one is choosing a number to write a
 * *new* rule at, and a disabled binding is one `enabled '1'` away from being
 * live while a refused one may well have a rule on the router already from
 * before it was broken.
 *
 * `claimed` is the numbers handed out earlier in the same batch, which are in
 * nobody's file yet. Without them two hundred bindings written in one call would
 * every one of them be given the lowest free priority.
 */
export function freePref(band, list, claimed) {
	let taken = {};

	for (let one in arrayOr(list)) {
		if (one.pref >= 1)
			taken[sprintf('%d', one.pref)] = true;
	}

	for (let key in keys(objectOr(claimed)))
		taken[key] = true;

	for (let pref = band.base; pref <= band.top; pref++) {
		if (!(sprintf('%d', pref) in taken))
			return pref;
	}

	return 0;
};

/**
 * A routing table for a WAN that has none.
 *
 * One line, and that is the point of it. There were three copies of this scan
 * before T56 - `bm/wanbind/service.uc:3237`, `prepare.uc`'s own and `bm.model.tables` - each
 * with its own spelling of the same loop, and the middle one's comment said so
 * out loud. Two conventions for allocating a WAN's table is the state that puts
 * two WANs in one table and sends one binding's traffic out of another's port,
 * so there is a gate that greps for the second (`check-layering.mjs`).
 *
 * `shared` is the numbers this batch has already handed out and has not written
 * yet; the chosen number is added to it, so two bindings onto two untabled WANs
 * in one call cannot be given the same one.
 */
export function chooseWanTable(taken, base, windows, shared) {
	let claimed = {};

	for (let key in keys(objectOr(taken)))
		claimed[key] = true;

	for (let key in keys(objectOr(shared)))
		claimed[key] = true;

	let table = tables.freeTable(claimed, base, windows);

	if (table && type(shared) == 'object')
		shared[sprintf('%d', table)] = true;

	return table;
};

/**
 * The routing table this binding already has, without asking the router for
 * anything it is not already holding.
 *
 * Sent explicitly, then the number the section already carries, then the one
 * netifd is using. The three cheap answers, in the order `plan()` asks them -
 * and exported because `service.bindContext` asks the same question before it
 * decides whether to open /etc/config/network and read the pools at all. That
 * is a prefix of the resolution below rather than a copy of it: on a router
 * with five hundred bindings a check that read two more files per keystroke is
 * a cost somebody feels.
 *
 * The interface's own `status` used to be asked here by name (`bm/wanbind/service.uc:2533`)
 * before falling back to the dump. The dump is already in hand, and it carries
 * the same number, so that call is gone.
 */
export function knownTable(args, standing, live, wan) {
	let sent = count(args.table);

	if (sent)
		return { table: sent, source: 'sent' };

	if (standing && text(standing.wan) == wan) {
		let kept = count(standing.table);

		if (kept)
			return { table: kept, source: 'section' };
	}

	for (let one in arrayOr(live)) {
		if (one.name == wan && count(one.table))
			return { table: count(one.table), source: 'netifd' };
	}

	return { table: 0, source: '' };
};

/**
 * The `config direct` section a write would leave behind, as UCI would hold it.
 *
 * Key for key with `writeBindSection` (`bm/wanbind/service.uc:3793`), including the two it
 * deletes: an empty `name` or `lan` is an option that is not there, and an
 * absent key reads back as `''` through the reader's `text`, which is the same
 * answer. Nothing else in the section is modelled here because nothing else is
 * read: `bindingOf` looks at these nine options and at no others, so an option
 * somebody else's tooling left on the section cannot change what the reader
 * says about it.
 */
export function sectionFor(spec) {
	let options = {
		enabled: spec.enabled ? '1' : '0',
		wan: spec.wan,
		when_down: spec.whenDown,
		pref: sprintf('%d', spec.pref),
		table: sprintf('%d', spec.table)
	};

	if (length(spec.name) && spec.name != spec.id)
		options.name = spec.name;

	if (length(spec.ip))
		options.ip = spec.ip;
	else
		options.mac = spec.mac;

	if (length(spec.lan))
		options.lan = spec.lan;

	return { type: 'direct', name: spec.id, options: options };
};

/**
 * Who this write would break, worked out by the reader rather than by a copy of
 * it.
 *
 * `before` is which sections the reader refused when the snapshot was taken. A
 * section that is refused after the write and was clean before it is a bystander
 * this write broke; one that was already refused is not, and one that did not
 * exist before is either this write's own section or somebody else's edit racing
 * it, and neither is this call's to undo.
 *
 * `blame` empty is the case `bind` logs and carries on for: only the collision
 * pass fills it in, so an empty one is a section that stopped reading for
 * something that is not a collision at all - another writer between two reads,
 * or an instance whose `rule_pref_base` moved down under a stamped priority.
 * Not this write's doing.
 */
function bystanders(before, after, id) {
	let out = [];

	for (let one in after) {
		if (one.reason == null || one.id == id)
			continue;

		if (!exists(before, one.id) || length(before[one.id]))
			continue;

		if (!length(text(one.blame)))
			continue;

		push(out, {
			id: one.id,
			reason: one.reason,
			blame: text(one.blame),
			claim: text(one.claim)
		});
	}

	return out;
}

/**
 * The whole decision. `args` is the ubus call; `ctx` is the router, read once.
 *
 * `ctx` is:
 *   snap       cfg.snapshot() - the file, read and judged
 *   view       layout.classify(...) or null when netifd did not answer
 *   live       wans.dump() - the normalised interface list, or null
 *   choice     lanChoice(...) - the LAN decision, made once for both halves
 *   lease      { normalized, found } for a MAC target, or null
 *   member     pools.memberOf(...) for this WAN, or null
 *   windows    pools.windows(...) - the table ranges the pools have reserved
 *   written    the `option ip4table` /etc/config/network already gives this WAN
 *   tableBase  wan_table_base as this router has it
 *   taken      every routing table already spoken for
 *   blocked    bandOnPool(snap) - why no table can be handed out at all, or null
 *   ids        batch: the section names this call has already taken
 *   claimed    batch: the priorities it has handed out
 *   targets    batch: the addresses and devices it has already bound
 *   shared     batch: the WAN tables it has chosen and not written
 */
export function plan(args, ctx) {
	let snap = objectOr(ctx.snap);
	let out = [];
	let existing = arrayOr(snap.direct);

	// ------------------------------------------------------------------- id
	let id = trim(text(args.id));

	if (!length(id)) {
		push(out, finding('error', 'id', 'name the binding: the section name is its identity here, in the app, and in every log line about it'));
	}
	else if (!match(id, SECTION_NAME)) {
		push(out, finding('error', 'id', sprintf('%s is not a name a binding can have here; letters, digits and underscores, up to 32 of them - the name of a section in /etc/config/bm_wanbind', id)));
	}
	else if (id == 'main') {
		push(out, finding('error', 'id', 'main is this package\'s own settings section and is not a binding'));
	}
	else {
		// A `config instance` by the same name would be turned into a binding by
		// the write, which is a whole LAN's pool of WANs deleted by a call that
		// was adding one address.
		for (let one in arrayOr(snap.instances)) {
			if (one.id == id) {
				push(out, finding('error', 'id', sprintf('%s is already an instance in /etc/config/bm_wanbind - a whole LAN sharing a pool of WANs. Give the binding another name', id)));
				break;
			}
		}

		// Two entries in one batch naming the same section would be one section
		// written twice, and the caller would be told both succeeded.
		if (type(ctx.ids) == 'object') {
			if (ctx.ids[id] === true)
				push(out, finding('error', 'id', sprintf('two entries in this batch are both called %s', id)));
			else
				ctx.ids[id] = true;
		}
	}

	// --------------------------------------------------------------- target
	let ip = trim(text(args.ip));
	let mac = trim(text(args.mac));
	let wan = trim(text(args.wan));

	// The section as it stands, which every question below that has to know
	// what an edit is carrying forward reads.
	let standing = null;

	for (let one in existing) {
		if (one.id == id)
			standing = one;
	}

	// Whether this binding would be in force. The reader skips a switched-off
	// section when it looks for two bindings following one address - it claims
	// nothing, because it writes no rule - and this used to apply that rule to
	// every OTHER section while never asking it of the one in front of it.
	let enabled = type(args.enabled) == 'bool'
		? args.enabled
		: (standing ? standing.enabled : true);

	if (length(ip) && length(mac)) {
		push(out, finding('error', 'target', 'send ip or mac, not both: a binding follows one thing, an address or a device wherever its lease puts it'));
	}
	else if (!length(ip) && !length(mac)) {
		push(out, finding('error', 'target', 'send ip or mac - there is nothing for this binding to follow'));
	}
	else if (length(ip) && !bindableIp(ip)) {
		push(out, finding('error', 'ip', sprintf('%s is not one host\'s IPv4 address. This wants one machine - 192.168.1.40 - and the read-back refuses anything else, 0.0.0.0 and 255.255.255.255 included', ip)));
	}
	else if (length(mac) && !bindableMac(mac)) {
		push(out, finding('error', 'mac', sprintf('%s is not one device\'s address, so no lease will ever answer to it', mac)));
	}
	else {
		// Compared the way the reader compares: on the canonical label, and only
		// against sections that actually claim anything. A MAC written with
		// dashes is the same device as one written with colons.
		let following = length(ip) ? ip : lc(normalizeMac(replace(mac, /-/g, ':')));

		for (let one in existing) {
			if (!enabled)
				break;

			if (one.id == id || one.enabled !== true || one.reason != null)
				continue;

			if (lc(text(one.label)) == following) {
				push(out, finding('error', 'target', sprintf('binding %s already follows %s. The lower-numbered rule decides and the other is never reached, so one of these two would do nothing while its row said otherwise',
					one.id, following)));
				break;
			}
		}

		// And the entries this batch has already taken, which are in no file yet.
		if (type(ctx.targets) == 'object' && (length(ip) || length(mac))) {
			let key = length(ip) ? ('ip ' + ip) : ('mac ' + (length(following) ? following : mac));

			if (ctx.targets[key] === true)
				push(out, finding('error', 'target', sprintf('another entry in this batch already follows %s', length(ip) ? ip : mac)));
			else
				ctx.targets[key] = true;
		}
	}

	// ------------------------------------------------------------ when_down
	//
	// Resolved the way the write resolves it, not read only when the caller
	// sent one. An absent `when_down` keeps whatever the section holds, and a
	// section can hold a word the reader refuses - a hand-edited `option
	// when_down 'drop'` is exactly the section somebody opens to repair.
	let whenDown = lc(trim(text(args.when_down)));

	if (!length(whenDown) && standing)
		whenDown = lc(trim(text(standing.whenDown)));

	if (length(whenDown) && !(whenDown in [ 'hold', 'fallback' ])) {
		push(out, finding('error', 'when_down', sprintf('when_down %s is neither hold nor fallback. hold parks the address on the unreachable table, so while its WAN is down it has no way out at all; fallback re-points it at the main table, so it leaves over whatever connection the router would have used anyway. There is no third answer - taking the rule away is fallback with nothing to say so',
			whenDown)));
	}

	// ------------------------------------------------------------------ wan
	//
	// The reader's own test on the name, before the router is consulted at all.
	// The reader refuses a WAN that is not a UCI interface name for ever, and
	// the only WAN findings below sit behind a live netifd dump - so a
	// device-shaped name passed on a router whose netifd was silent.
	if (length(wan) && !uciName(wan)) {
		push(out, finding('error', 'wan', sprintf('wan %s is not a UCI interface name. This wants the section in /etc/config/network the WAN is, not the device underneath it',
			wan)));
	}

	let list = (type(ctx.live) == 'array') ? ctx.live : null;
	let verdicts = objectOr(objectOr(ctx.view).byName);

	if (list === null) {
		push(out, finding('warning', 'router', 'netifd did not answer, so the WAN and the LAN have not been weighed against this router\'s own interfaces - only the numbers were checked'));
	}

	if (!length(wan)) {
		push(out, finding('error', 'wan', 'name the WAN this binding leaves through'));
	}
	else if (list !== null) {
		let verdict = verdicts[wan];

		if (!verdict) {
			push(out, finding('error', 'wan', sprintf('netifd knows no interface called %s. This wants the name of the section in /etc/config/network - wan, wan2 - and not the device underneath it, which is what eth1.101 and pppoe-wan2 are', wan)));
		}
		else if (verdict.role == 'lan') {
			push(out, finding('error', 'wan', sprintf('%s is one of this router\'s own LANs, because %s. A binding that left by the network it is already on would send nothing anywhere - and giving it a routing table of its own, which is what preparing a WAN means, would take that subnet out of the router\'s main table and cut it off from everything else on this router',
				wan, clauses(verdict.lanEvidence))));
		}
		else if (verdict.role == 'unclear') {
			push(out, finding('warning', 'wan', sprintf('this router cannot tell which side %s is on. It reads as a way out because %s, and as a LAN because %s',
				wan, clauses(verdict.uplinkEvidence), clauses(verdict.lanEvidence))));
		}
	}

	// A name this router cannot bind through gets no table and no promise of
	// one: the allocator asks the same question before it asks about tables, so
	// a check that did not was describing a write that would never happen.
	let bindable = length(wan) && list !== null && verdicts[wan] && verdicts[wan].role != 'lan';

	// ---------------------------------------------------------------- table
	//
	// Sent explicitly, then the number the section already holds, then netifd,
	// then the file, then the pool, then the band. The write resolves it in this
	// order and so does this, which is the whole reason they are one function.
	//
	// The first three - sent, the section's own, netifd's - are `knownTable`,
	// which `service.bindContext` asks first so that a call whose table is
	// already settled reads neither /etc/config/network nor the pools.
	let settled = knownTable(args, standing, list, wan);
	let table = settled.table;
	let tableSource = settled.source;
	let writeTable = false;

	// What the file already says, read whether or not netifd answered - because
	// the allocator reads it first and returns it before it ever asks the dump.
	if (!table && length(wan) && count(ctx.written) > 0) {
		table = count(ctx.written);
		tableSource = 'file';

		if (bindable) {
			push(out, finding('info', 'table', sprintf('%s has table %d in /etc/config/network already and netifd has not read it yet, so that is the number this binding is stamped with and nothing is written',
				wan, table)));
		}
	}

	// And the one answer left when netifd never spoke. The allocator refuses
	// outright rather than guessing, because a number chosen against a dump that
	// failed is a number another interface may already be using.
	if (!table && length(wan) && list === null) {
		push(out, finding('error', 'table', sprintf('netifd did not answer, and /etc/config/network gives %s no `option ip4table`, so there is no routing table for this binding to point at and none can be chosen: a number picked against a dump that failed could be one another interface is already using. Try again once netifd is answering',
			wan)));
	}

	if (!table && bindable) {
		// The same questions the allocator asks, in the same order.
		if (ctx.member != null) {
			// The pool derives the number and the pool owns it: nothing is
			// written here. The preparation the next pass runs does write the
			// option if the member section has lost it, with that same number.
			table = ctx.member.table;
			tableSource = 'pool';

			push(out, finding('info', 'table', sprintf('%s is slot %d of pool %s, so the binding is stamped with that pool\'s own table %d rather than one out of this band. If the member section has lost its `option ip4table`, the next pass writes that same number back into it',
				wan, ctx.member.vlan, ctx.member.pool.id, ctx.member.table)));
		}
		else if (length(text(ctx.blocked))) {
			// The band and the pools' windows configured on top of each other.
			// Sending somebody to hand-edit /etc/config/network when the band is
			// sitting on a pool's window names a remedy whose obvious numbers put
			// the WAN back on top of the pool.
			push(out, finding('error', 'table', text(ctx.blocked)));
		}
		else {
			table = chooseWanTable(ctx.taken, ctx.tableBase, ctx.windows, ctx.shared);

			if (!table) {
				push(out, finding('error', 'table', sprintf('netifd reports no ip4table for %s, so there is no table for this binding to point at. Give that interface `option ip4table` in /etc/config/network - a WAN with no table of its own has no route this binding could send anything down', wan)));
			}
			else {
				tableSource = 'band';
				writeTable = true;

				push(out, finding('info', 'table', sprintf('%s has no routing table of its own, so it is given one from %d upwards - written into /etc/config/network as `option ip4table`, with one netifd reload. Nothing else on that interface is touched',
					wan, tables.tableBaseOf(ctx.tableBase))));
			}
		}
	}

	// The three numbers the reader refuses outright, in its own order, and the
	// one below them. They are the cheapest possible way to reach the failure
	// this whole verb exists to prevent: `bmwan bind 192.0.2.40 wan2 --table 254`
	// used to commit the section to flash, fail its own read-back on this very
	// test, and commit a second time to take it away again.
	//
	// A number below one is `count` handing a JSON `-1` through unchanged. Sent
	// that way it is truthy, so every resolution branch above is skipped and
	// none of the ceilings would test it unless this did.
	if (table < 0) {
		push(out, finding('error', 'table', 'no table is set, or it is not a number. This is the routing table the bound WAN puts its default route in - `option ip4table` on that interface in /etc/config/network'));
	}

	if (table > bands.MAX_TABLE) {
		push(out, finding('error', 'table', sprintf('table %d is not a routing table number; the highest is %d', table, bands.MAX_TABLE)));
	}
	else if (table == bands.TABLE_MAIN) {
		push(out, finding('error', 'table', 'table 254 is the router\'s own main table. A rule pointing there sends this address out over whichever connection the router would have picked anyway, while every row on every surface reads bound - which is when_down fallback wearing the name of a binding. Use the WAN\'s own ip4table'));
	}
	else if (table == bands.TABLE_LOCAL) {
		push(out, finding('error', 'table', 'table 255 is the local table, which holds the router\'s own addresses and no way off the router'));
	}

	// A WAN's table is never an instance's catch-all, so this only ever fires on
	// a typo - and the typo is expensive, because that table holds nothing but
	// `unreachable default`.
	for (let one in arrayOr(snap.instances)) {
		if (table && table == one.catchAllTable) {
			push(out, finding('error', 'table', sprintf('table %d is instance %s\'s catch_all_table, which holds nothing but `unreachable default`. The rule would be written, the row would read bound, and every packet from this address would be dropped',
				table, one.id)));
			break;
		}
	}

	// ----------------------------------------------------------------- pref
	let band = objectOr(snap.band);
	let pref = count(args.pref);
	let prefSource = pref ? 'sent' : '';
	let keptPref = !pref && standing && standing.pref >= 1;

	if (keptPref) {
		pref = standing.pref;
		prefSource = 'section';
	}

	if (!band.usable && !keptPref && !pref) {
		// Nothing is allocated at all while the band is unsafe. The band is the
		// only thing that keeps a binding's rule from being read by an instance
		// as one of its own client assignments, found to have no lease behind it,
		// and deleted.
		push(out, finding('error', 'pref', band.reason));
	}
	else if (pref) {
		if (pref < 1) {
			push(out, finding('error', 'pref', sprintf('no pref is set, or it is not a number. This is the ip rule priority this binding\'s rule is written at, and the daemon will not pick one: a number the app and the router had each chosen separately would be two rules for one address. Take a free one from %d-%d',
				band.base, band.top)));
		}
		else if (pref > bands.MAX_PREF) {
			push(out, finding('error', 'pref', sprintf('pref %d is above %d, which is the highest ip rule priority the kernel takes', pref, bands.MAX_PREF)));
		}
		else if (pref < band.base || pref > band.top) {
			push(out, finding('warning', 'pref', sprintf('pref %d is outside the %d-%d band this daemon sweeps. The rule is still written and still maintained - a binding keeps the number it was stamped with for ever - but nothing will ever tidy it up if the section is deleted while the daemon is not running',
				pref, band.base, band.top)));
		}

		for (let one in arrayOr(snap.instances)) {
			if (pref >= one.rulePrefBase) {
				push(out, finding('error', 'pref', sprintf('pref %d is not below instance %s\'s rule_pref_base %d. The lowest matching ip rule decides, so up there this binding no longer outranks the WAN that instance would assign - and worse, that instance adopts this rule as one of its own assignments, finds no lease behind it and removes it. Move it into %d-%d',
					pref, one.id, one.rulePrefBase, band.base, band.top)));
				break;
			}
		}

		for (let one in existing) {
			// Enabled and taken by the reader. A refused section claims no
			// priority, exactly as it claims no target, and a switched-off
			// binding of our own claims none either.
			if (!enabled)
				break;

			if (one.id != id && one.enabled && one.reason == null && one.pref == pref) {
				push(out, finding('error', 'pref', sprintf('pref %d is already binding %s\'s, and two ip rules at one priority is not an order anything can rely on',
					pref, one.id)));
				break;
			}
		}
	}
	else {
		pref = freePref(band, existing, ctx.claimed);

		if (!pref) {
			push(out, finding('error', 'pref', sprintf('every ip rule priority from %d to %d is already claimed by a binding. Widen the band with `option direct_pref_base` on the main section, or remove a binding that is no longer wanted',
				band.base, band.top)));
		}
		else {
			prefSource = 'band';

			push(out, finding('info', 'pref', sprintf('this binding is stamped with ip rule priority %d, and keeps it for as long as the section exists', pref)));
		}
	}

	if (pref >= 1 && type(ctx.claimed) == 'object')
		ctx.claimed[sprintf('%d', pref)] = true;

	// ------------------------------------------------------------------ mac
	//
	// The one thing here that is neither a refusal nor a warning: a MAC with no
	// lease is perfectly legal and simply has no rule until the device appears.
	// Silent when the router cannot read the address at all, because the `mac`
	// finding above already refuses every MAC this one could, on the same field.
	let lease = objectOr(ctx.lease);

	if (length(mac) && length(text(lease.normalized))) {
		if (lease.found) {
			push(out, finding('info', 'mac', sprintf('%s is on %s right now, so that is the address the rule is written for. It is re-read on every pass, so the binding follows the device if it comes back on a different one',
				text(lease.normalized), text(lease.found.ip))));
		}
		else {
			push(out, finding('info', 'mac', sprintf('no lease on this router is %s at the moment, so no rule is written until one is. The binding is still created and still in force - it is following a device rather than an address',
				text(lease.normalized))));
		}
	}

	// ------------------------------------------------------------------ lan
	//
	// Decided by `lanChoice`, which both halves have always shared, and folded
	// in here so that the decision and the sentence about it arrive together.
	let choice = objectOr(ctx.choice);

	if (length(text(choice.level)))
		push(out, finding(text(choice.level), 'lan', text(choice.detail)));

	// ------------------------------------------------------------- the spec
	//
	// Everything a caller does not send on an existing section is left as the
	// section has it. An edit that says only "this address leaves by wan3 now"
	// must not also be read as saying it has no name, sits behind no LAN, and
	// holds when its WAN goes down.
	let name = trim(text(args.name));
	if (!length(name) && standing && standing.name != standing.id)
		name = standing.name;

	// A LAN nobody named is stamped on a *new* binding and left off an existing
	// one. A section with no `option lan` is worked out from its address on
	// every pass, and freezing that guess into the file on an unrelated edit
	// stops it following.
	let lan = (choice.inferred === true && standing) ? '' : text(choice.lan);

	let section = {
		id: id,
		ip: ip,
		mac: mac,
		wan: wan,
		lan: lan,
		name: name,
		whenDown: length(whenDown) ? whenDown : 'hold',
		enabled: enabled,
		pref: pref,
		table: table
	};

	// ---------------------------------------------------------------- moves
	//
	// Only when the fields are good enough to write. A plan already refused for
	// a name or an address would otherwise splice a section the reader turns
	// away on its own fields and report the neighbours it did not displace.
	let moves = [];

	if (!hasError(out) && length(id)) {
		let live = {
			base: band.base,
			top: band.top,
			instances: arrayOr(snap.usable)
		};

		let before = {};
		for (let one in existing)
			before[one.id] = (one.reason == null) ? '' : one.reason;

		let after = [];
		let placed = false;

		for (let one in arrayOr(snap.sections)) {
			if (one.type != 'direct')
				continue;

			if (text(one.name) == id) {
				push(after, reader.readOne(sectionFor(section), live));
				placed = true;
				continue;
			}

			push(after, reader.readOne(one, live));
		}

		// libuci appends a section it is asked to create, and position is
		// semantics in this file: the reader awards a contested priority or
		// address to the section it reaches first.
		if (!placed)
			push(after, reader.readOne(sectionFor(section), live));

		moves = bystanders(before, reader.settle(after), id);

		for (let one in moves) {
			push(out, finding('error', (one.claim == 'pref') ? 'pref' : 'target',
				(one.blame == id)
					? sprintf('%s was not written: it would have taken binding %s off the router, and left it with no rule after the next pass. %s',
						id, one.id, one.reason)
					: sprintf('%s was not written: writing it would have brought %s back into force, which takes binding %s off the router and leaves it with no rule after the next pass. %s',
						id, one.blame, one.id, one.reason)));
		}
	}

	let ok = !hasError(out);

	return {
		ok: ok,
		reason: ok ? '' : firstError(out),
		findings: out,
		section: ok ? section : null,
		allocated: {
			pref: pref,
			prefSource: prefSource,
			table: table,
			tableSource: tableSource,
			// Whether /etc/config/network has to gain `option ip4table` for this
			// number. The controller writes it; a plan refused for something
			// else no longer leaves one allocated behind it.
			writeTable: (ok && writeTable)
		},
		moves: moves
	};
};
