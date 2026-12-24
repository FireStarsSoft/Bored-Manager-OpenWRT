// Whose rule is this, and what is that table to this router.
//
// The half of the monitor that decides rather than describes. `bm.wanbind.
// monitor` used to hold all of it - the ownership order, the sentences and the
// page - in one 1362-line file that read netlink for itself; this is the part
// that is only arithmetic over plain objects, and it is here so it can be asked
// a question without a router underneath it.
//
// THE OWNER ORDER IS THE DESIGN, and it is read top to bottom in `classify()`:
// kernel, then manual, then catch-all, then client, then local, then hold, then
// netifd, then foreign. Every step of it is a claim that can be trusted more
// than the one below: the kernel's own three are matched on the whole triple so
// an instance given `catch_all_pref 32767` cannot take the credit for one, an
// exact stamped priority beats a band, and the client band is asked last of the
// bands because it is the one claim that also has to be true of the address.
//
// `netifdShape` IS PINNED TO netifd's SOURCE, not to a priority. netifd writes
// three rules for every interface carrying `option ip4table`, and none of the
// three is this package's to recognise by number:
//
//   pref 10000    `from <addr>/32 lookup T` - a SOURCE selector.
//                 `set_ip_source_policy(..., src=true)`,
//                 `netifd-src/interface-ip.c:630-641`
//   pref 20000    `to <addr>/<the interface's own mask> lookup T` - a
//                 DESTINATION selector. `interface_add_addr_rules` passes
//                 `src=false` for IPRULE_PRIORITY_ADDR_MASK
//                 (`netifd-src/interface-ip.c:630-641`), so
//                 `set_ip_source_policy` builds IPRULE_DEST with
//                 `dest_addr = addr` unmasked and `dest_mask = mask`
//                 (`:128-152`). Over rtnl it comes back under `dst` as
//                 `100.70.1.1/32` for a PPPoE peer and `203.0.113.10/24` for
//                 an Ethernet uplink - NEVER the network address
//                 `203.0.113.0/24`, which is a stranger's rule
//   pref 90000+ifindex  `iif lo lookup T` and no other selector; the library
//                 25.12 ships drops the name (`netifd-src/interface-ip.c:170-185`;
//                 the priority constants are `netifd-src/iprule.h:20-23`)
//
// Reading the second one as a source rule reported every wired uplink's rule as
// a stranger's, and the first attempt at the fix matched the network address,
// which netifd does not write - so the fixture agreed with the reader and both
// were wrong. `packages/ci/probes/wanbind/monitor_model.uc` holds a golden
// vector for all three spellings, the network address among them.
//
// Nothing here reads a router. No netlink, no ubus, no cursor, no clock: the
// two dumps and the sections arrive as plain arrays, which is what lets one
// fixture answer the same way on the tenth run.

import * as bands from 'bm.model.bands';

import { contains, hostAddress, inRange, ipToInt, network } from 'bm.lib.ipv4';
import { matchText as match } from 'bm.lib.pattern';

// How many of the rules that outrank this daemon travel with the count.
//
// Three, because the number is the finding and the samples are only there so
// that somebody can recognise what they are looking at before opening the
// monitor. The lowest preferences are the ones that decide, and they are the
// three that are kept.
/** How many sample rules an outranking finding carries, in rules. Read only
 * by the outranking-count builder further down, which stops pushing onto
 * `out.rules` once it holds this many - `out.count` keeps growing past that
 * point, so a caller always learns the true total even though only the first
 * three sample rules are attached to explain it. */
export const OUTRANKING_SAMPLES = 3;

// The kernel's own table numbers, and the names `ip rule` prints for them.
//
// T32: 254 is `bm.model.bands.TABLE_MAIN`, not a literal here. The kernel's
// three reserved tables had six spellings across this package; the model has
// the one, and `check-packages.mjs`'s no-hoisting gate is why the import is
// read at the top rather than a `const` further down being reached from a
// function above it.
/** This file's own name for the kernel's `main` table, 254 - `bm.model.bands`'s
 * `TABLE_MAIN` carried under a local name so every comparison below reads
 * `MAIN_TABLE` rather than reaching back into `bands.` each time. Read by
 * `mainRulePref()`, `classify()` and `roleOf()` further down. */
export const MAIN_TABLE = bands.TABLE_MAIN;

/**
 * The three rules the kernel puts in every routing policy database.
 *
 * `ip rule` prints them on a router nobody has touched: priority 0 to the local
 * table, 32766 to main, 32767 to default, each with no selector at all. They
 * are matched on the whole triple rather than on the priority, because 253 is
 * also the table this package ships as its catch-all - a bare rule at 32767 to
 * table 253 is the kernel's, one at 30000 from a LAN to table 253 is an
 * instance fencing that LAN, and calling either of them the other is the
 * difference between "your router is normal" and "your LAN is fenced".
 */
export const BASELINE = { '255': 0, '254': 32766, '253': 32767 };

/**
 * FR_ACT_*, spelled out rather than read from `rtnl.const`.
 *
 * The argument rules.uc makes about its route types: this module never imports
 * rtnl - `bm.api.rtnl` is the one place that does - and these have not moved
 * since fib rules gained actions. A rule whose action is not a table lookup
 * answers the packet itself, which is a different sentence from every other one
 * here.
 */
export const TO_TABLE = 1;
/** FR_ACT_BLACKHOLE: a fib rule whose action drops the packet silently rather
 * than looking anything up in a table. Read by `printedRule()` further down,
 * which prints `<selector> blackhole` for it instead of `lookup <table>`. */
export const ACT_BLACKHOLE = 6;
/** FR_ACT_UNREACHABLE: a fib rule whose action answers the packet with
 * ENETUNREACH rather than looking anything up. Read by `printedRule()`
 * further down, which prints `<selector> unreachable` for it. */
export const ACT_UNREACHABLE = 7;
/** FR_ACT_PROHIBIT: a fib rule whose action answers the packet with EACCES
 * rather than looking anything up. Read by `printedRule()` further down,
 * which prints `<selector> prohibit` for it. */
export const ACT_PROHIBIT = 8;

// RTN_*, the two route types that mean "this lookup ends here, with nothing".
/** RTN_BLACKHOLE: a route entry whose type drops the packet silently -
 * "this lookup ends here, with nothing", as opposed to a route naming a real
 * device or gateway. Read by `routeFacts()` further down, which marks a
 * table's default route `unreachable` rather than `hasDefault` for it. */
export const RTN_BLACKHOLE = 6;
/** RTN_UNREACHABLE: a route entry whose type answers ENETUNREACH - the route
 * half of the same "ends here, with nothing" family `RTN_BLACKHOLE` above is.
 * Read by `routeFacts()` further down alongside `RTN_BLACKHOLE`, with the
 * same effect on a table's `unreachable` flag. */
export const RTN_UNREACHABLE = 7;

/** `value` if it is an array, otherwise `[]`. This file's own copy of the
 * guard every `for...in` below is wrapped in, so a caller handing `null` or a
 * malformed dump iterates zero times instead of raising. */
export function arrayOr(value) {
	return (type(value) == 'array') ? value : [];
};

/** `value` if it is an object, otherwise `{}`. Guards every property read
 * below against a `null` or wrongly-shaped argument raising instead of
 * answering `undefined`-shaped nothing. */
export function objectOr(value) {
	return (type(value) == 'object') ? value : {};
};

/** `value` if it is an int, otherwise `fallback`. Used throughout this file
 * to read a field that may be absent or the wrong type - `inBand()` above and
 * `mainRulePref()` and `classify()` further down all lean on
 * it rather than testing `type()` themselves. */
export function intOr(value, fallback) {
	return (type(value) == 'int') ? value : fallback;
};

/** `value` if it is a string, otherwise `''`. Used throughout this file to
 * read a field that may be absent or the wrong type without raising, the same
 * role `intOr()` above plays for numbers. */
export function text(value) {
	return (type(value) == 'string') ? value : '';
};

/** Object keys are labels or strings in ucode, never integers. */
export function key(value) {
	return sprintf('%d', value);
};

/** Whether a priority falls inside one of this daemon's bands. */
export function inBand(pref, band) {
	let base = intOr(band.base, 0);
	let top = intOr(band.top, 0);

	return (base >= 1 && pref >= base && pref <= top);
};

/** What `ip rule` calls the kernel's three reserved tables. */
export const TABLE_NAMES = { '255': 'local', '254': 'main', '253': 'default' };

/**
 * Whether this is the route everything with nowhere better to go takes.
 *
 * An empty destination is the answer, and it is worth saying why rather than
 * testing a prefix length: a route dump hands back `dst` already in CIDR form -
 * `198.51.100.0/24` - and says nothing at all for the default, with no separate
 * length field to read. Checked against a real router. The other spellings are
 * kept because a caller may hand this a route it built rather than read.
 */
export function isDefault(one) {
	let dst = text(one.dst);
	return !length(dst) || dst == 'default' || dst == '0.0.0.0' || dst == '0.0.0.0/0';
};

/**
 * Whether the rule sends the packet to a table at all.
 *
 * Action 0 with a table is read as a lookup, because that is what a dump
 * missing the attribute means to every caller here. An action this file does
 * not know is not treated as one: a rule that answers the packet itself has no
 * table clause to say anything about.
 */
export function looksUp(one) {
	return (one.action == TO_TABLE || one.action == 0) && one.table > 0;
};

/**
 * What the rule matches, in the words `ip rule` would use.
 *
 * The source alone when there is one, because that is what every rule this
 * package writes carries and what a person is looking for. The rest are joined
 * rather than picked between: a rule selecting on both an incoming interface
 * and a mark is one rule, and showing half of its selector would describe a
 * rule that matches far more traffic than it does.
 */
export function selectorOf(one) {
	if (length(one.cidr) && length(one.dst))
		return sprintf('from %s to %s', one.cidr, one.dst);

	if (length(one.cidr))
		return 'from ' + one.cidr;

	let parts = [];

	// A destination selector before the rest: netifd writes one per interface
	// with a routing table of its own, and a rule reported as selecting
	// "everything" when it selects one address is the kind of description that
	// sends somebody looking for a fault that is not there.
	if (length(one.dst))
		push(parts, 'to ' + one.dst);

	if (length(one.iif))
		push(parts, 'iif ' + one.iif);

	if (length(one.oif))
		push(parts, 'oif ' + one.oif);

	if (one.fwmark)
		push(parts, sprintf('fwmark %d', one.fwmark));

	return length(parts) ? join(' ', parts) : 'everything';
};

/**
 * What each routing table does with a packet handed to it.
 *
 * Only the default route of each table is kept, because that is the whole of
 * what "where does this address end up" turns on: a rule sends traffic to a
 * table, and unless that table can answer - which for anything on the internet
 * means its default route - the lookup finds nothing and the packet carries on
 * down the rule list as though the rule had never matched.
 *
 * `hasDefault` is deliberately about a default that goes somewhere. A table
 * whose default is `unreachable` has one and is still a dead end, and the two
 * are different dead ends: one was chosen, by this package or by somebody, to
 * park an address; the other is a table a rule points at that nobody ever
 * filled in. Reporting them as one fact would leave every surface unable to
 * tell a working hold from a rule that does nothing at all.
 */
export function routeFacts(routes) {
	let out = {};

	for (let one in arrayOr(routes)) {
		if (type(one) != 'object' || !isDefault(one))
			continue;

		let at = key(one.table);
		let facts = out[at];

		if (facts == null) {
			facts = { table: one.table, hasDefault: false, unreachable: false, device: '', gateway: '' };
			out[at] = facts;
		}

		if (one.kind == RTN_UNREACHABLE || one.kind == RTN_BLACKHOLE) {
			facts.unreachable = true;
			continue;
		}

		facts.hasDefault = true;

		// The first live default keeps its device. A load-balanced table has one
		// line per nexthop, and naming one of them is nearer the truth than
		// naming none of them.
		if (!length(facts.device))
			facts.device = one.oif;

		if (!length(facts.gateway))
			facts.gateway = one.gateway;
	}

	return out;
};

/**
 * The priority at which this router first consults its main table.
 *
 * 32766 on every stock router, and still read off the dump rather than assumed,
 * because "before the main table is consulted" is the clause that makes every
 * sentence below mean anything. `ip rule add table main pref 100` is a thing
 * people do, and against an assumed 32766 this file would tell an operator that
 * a rule wins where it actually loses. The rules are in priority order by the
 * time this is asked, so the first bare one is the one traffic reaches first.
 */
export function mainRulePref(ordered) {
	for (let one in ordered) {
		// `dst` among them, and it is the one that was missing. A LAN-local
		// escape is `to <LAN> lookup main` at 18000, so a reader that asked only
		// about `cidr` took the first escape for the main-table rule and told
		// every binding above 18000 that it was consulted after main - the exact
		// inversion of what those rules do.
		if (one.table != MAIN_TABLE || length(one.cidr) || length(one.dst) ||
			length(one.iif) || length(one.oif) || one.fwmark)
			continue;

		return one.pref;
	}

	return intOr(BASELINE[key(MAIN_TABLE)], 32766);
};

/**
 * Each instance, with the address blocks the router shows it is fencing.
 *
 * The scope is read off the catch-all rules in the dump rather than out of the
 * configuration, and that is what makes a client rule attributable at all:
 * `configured()` gives the LAN's *name*, and it is the LAN's subnet that says
 * whether an address is one this instance would ever seat. The catch-all this
 * daemon installs carries exactly those blocks - the subnet for a whole-LAN
 * instance, the range's blocks for a scoped one - so the router is already
 * holding the answer, and asking netifd for it again would be one more thing
 * that can be unavailable at the moment somebody needs the page.
 *
 * Usable instances come first, and the classifier takes the first that fits. An
 * instance the configuration has refused wrote nothing this pass; its rules are
 * left over from before it was refused, and where the two could both claim an
 * address the one still maintaining rules is the truer answer.
 */
export function instanceViews(instances, all) {
	let usable = [];
	let refused = [];

	for (let one in arrayOr(instances)) {
		let cidrs = [];

		for (let rule in all) {
			if (rule.pref == one.catchAllPref && rule.table == one.catchAllTable && length(rule.cidr))
				push(cidrs, rule.cidr);
		}

		let view = {
			one: one,
			cidrs: cidrs,
			ranged: length(text(one.rangeFrom)) > 0 && length(text(one.rangeTo)) > 0
		};

		push((one.usable === false) ? refused : usable, view);
	}

	return [ ...usable, ...refused ];
};

/**
 * Whether this instance would ever seat that address.
 *
 * Both readings have to agree wherever both exist. The range is what the
 * operator asked for and the catch-all blocks are what the router is actually
 * fencing, and an address inside one and outside the other is exactly what two
 * instances sharing a LAN produce - attributing it to the wrong one would print
 * another instance's client under this instance's name, in the one surface
 * anybody reads when they are already confused.
 *
 * With neither, the priority band is all there is, and that is a real router:
 * an instance whose catch-all has not been installed yet, on the first pass
 * after a restart. Refusing to attribute anything there would report every
 * client rule the daemon itself had just written as somebody else's.
 */
export function seats(view, host) {
	if (view.ranged && !inRange(view.one.rangeFrom, view.one.rangeTo, host))
		return false;

	if (!length(view.cidrs))
		return true;

	for (let cidr in view.cidrs) {
		if (contains(cidr, host))
			return true;
	}

	return false;
};

/**
 * Whether this is one of the three rules netifd writes for an `ip4table`.
 *
 * Their addresses are the interface's own, so the test is the selector shape
 * plus the table already being that interface's - which is what makes it a
 * statement about the router's plumbing rather than a guess from a number.
 */
export function netifdShape(one, iface) {
	// The third of the three: locally-generated traffic, written `from all iif
	// lo lookup <table>`.
	//
	// Read with the name and without it, because both libraries exist. The one
	// OpenWrt 25.12 ships drops `iif` and `oif`, so the rule comes back with
	// nothing but its priority, action and table; a corrected one says `lo`.
	// Any other name is somebody's own rule over this interface's table.
	//
	// Without the name such a rule cannot be told from netifd's and is taken
	// for it. That is a wrong label and never a write, because the rules of
	// neither owner are ever removed. The kernel's own three are settled before
	// this is reached.
	let bare = !length(one.cidr) && !length(one.dst) &&
		(!length(one.iif) || one.iif == 'lo') &&
		!length(one.oif) && !one.fwmark;

	if (bare)
		return true;

	if (!length(iface.address))
		return false;

	// `from <its own address>/32 lookup <table>`.
	let host = length(one.cidr) ? hostAddress(one.cidr) : null;

	if (host != null && host == iface.address)
		return true;

	// `from all to <its own address>/<its own mask> lookup <table>` - netifd's
	// second rule per address, IPRULE_PRIORITY_ADDR_MASK upstream.
	//
	// The address, carrying the interface's mask - not the network that address
	// is in. `set_ip_source_policy` copies `addr->addr` unmasked and sets
	// `dest_mask = addr->mask`, and `fib4_rule_configure` stores what it was
	// sent and `fib4_rule_fill` hands it back the same way. So a PPPoE peer
	// comes back `to 100.70.1.1/32` and an Ethernet WAN on 203.0.113.10/24
	// comes back `to 203.0.113.10/24`.
	//
	// This read the `/32` spelling only, so on every router with a wired uplink
	// that rule was reported as a stranger's. The first attempt at fixing it
	// matched `203.0.113.0/24` - the network - which is not a thing netifd
	// writes, and the fixture was written from the same guess, so it agreed and
	// the second version was as wrong as the first. Both ends are now read off
	// the source: what netifd sends, and what the kernel does with it.
	// The slash is always there, whatever `ip rule show` prints. iproute2 hides
	// `/32` - a router dialling thirty-two sessions shows thirty-two lines
	// reading `to 203.0.113.221 lookup 10009` with no prefix at all - but this
	// daemon never reads that output. `rtnl.c` renders `FRA_DST` with
	// `DF_STORE_MASK`, which appends `/%hhu` unconditionally, so what arrives
	// here is `203.0.113.221/32`. A reader written against the command's
	// output would match nothing on any router.
	if (!length(one.dst))
		return false;

	let parts = match(one.dst, /^([0-9.]+)\/([0-9]+)$/);

	if (!parts || parts[1] != iface.address)
		return false;

	return (int(parts[2]) == iface.mask);
};

/**
 * Whose rule this is, decided in the order the claims can be trusted.
 *
 * The kernel's own three are asked first, because a router where an instance
 * has been given `catch_all_pref 32767` would otherwise have the kernel's
 * default-table rule reported as that instance's catch-all. Exact priorities -
 * a binding's stamped number, an instance's catch-all - come before the bands,
 * because a band is a range of numbers while a stamped priority is a section
 * naming one rule as its own. Only then the client band, which is the one claim
 * that also has to be true of the address itself.
 */
export function classify(one, ctx) {
	let out = { owner: 'foreign', id: '', instance: '', wan: '' };
	let bare = !length(one.cidr) && !length(one.iif) && !length(one.oif) && !one.fwmark;

	if (bare && intOr(BASELINE[key(one.table)], -1) == one.pref) {
		out.owner = 'kernel';
		return out;
	}

	let host = length(one.cidr) ? hostAddress(one.cidr) : null;
	let stamped = ctx.bindingByPref[key(one.pref)];

	if (stamped != null || (ctx.band.base >= 1 && one.pref >= ctx.band.base && one.pref <= ctx.band.top)) {
		let named = (stamped != null) ? stamped : ((host != null) ? ctx.bindingByIp[host] : null);

		out.owner = 'manual';
		out.id = (named != null) ? text(named.id) : '';
		return out;
	}

	for (let view in ctx.views) {
		if (view.one.catchAllPref != one.pref)
			continue;

		out.owner = 'catch-all';
		out.instance = text(view.one.id);
		return out;
	}

	// An assignment is the strongest claim there is - the planner naming the
	// address, the priority and the WAN it seated, together - so it is asked
	// before the scope is inferred from anything.
	let seated = (host != null) ? ctx.seatedByKey[sprintf('%d|%s', one.pref, host)] : null;

	if (seated != null) {
		out.owner = 'client';
		out.instance = text(seated.instance);
		out.id = text(seated.mac);
		out.wan = text(seated.wan);
		return out;
	}

	if (host != null) {
		for (let view in ctx.views) {
			if (one.pref < view.one.rulePrefBase || one.pref >= view.one.catchAllPref)
				continue;

			if (!seats(view, host))
				continue;

			out.owner = 'client';
			out.instance = text(view.one.id);
			return out;
		}
	}

	// The LAN-local escapes: a destination, no source, straight to main. Asked
	// before netifd's own shape because netifd writes `to <its address> lookup
	// <its table>` rules that are the same shape from a distance - what tells
	// them apart is the table and the band, and both are exact here.
	if (!length(one.cidr) && length(one.dst) && one.table == MAIN_TABLE &&
		ctx.bands.local.base >= 1 && one.pref >= ctx.bands.local.base && one.pref <= ctx.bands.local.top) {
		out.owner = 'local';
		out.id = one.dst;
		return out;
	}

	let parked = ctx.parked[key(one.table)];

	if (parked != null) {
		out.owner = 'hold';
		out.instance = parked.instance;
		return out;
	}

	// netifd's own, and this is the reading a real router insisted on.
	//
	// Every interface carrying `option ip4table` gets three rules from netifd
	// without anybody asking: its address to its table, traffic *to* its address
	// to its table, and locally-generated traffic out of it. On a router running
	// thirty-two PPPoE sessions that is ninety-six rules, and calling every one
	// of them a stranger's - with a sentence about traffic going somewhere
	// nobody chose - buries the handful that are actually worth looking at under
	// a page of alarm about the router doing its job.
	//
	// They are recognised by what they are rather than by their priority:
	// netifd's numbers are netifd's to change, and the shape is not.
	let owned = ctx.tableOwner[key(one.table)];

	if (owned != null && netifdShape(one, owned)) {
		out.owner = 'netifd';
		// The interface, in the slot that answers "which named thing is this
		// rule about" for every other owner too - a binding's section, a
		// client's MAC. A reader scanning the column should not have to know
		// that one owner puts its subject somewhere else.
		out.id = owned.name;
		out.wan = owned.name;
		return out;
	}

	return out;
};

/** What one table is to this router, as far as the inputs can say. */
export function roleOf(table, ctx) {
	if (table == MAIN_TABLE)
		return 'main';

	let parked = ctx.parked[key(table)];

	if (parked != null)
		return parked.kind;

	if (length(text(ctx.tableWan[key(table)])))
		return 'wan';

	return '';
};

/**
 * The rule as `ip rule show` prints it.
 *
 * For a caller that has to put a rule in front of a person without asking this
 * daemon a second question: a readiness card names three of them beside a
 * count, and a page that showed netlink field names there would be describing
 * the router in a vocabulary nobody types.
 */
export function printedRule(one) {
	let head = selectorOf(one);

	if (head == 'everything')
		head = 'from all';
	else if (!length(one.cidr) && !length(one.dst))
		head = 'from all ' + head;

	if (one.action == ACT_BLACKHOLE)
		return head + ' blackhole';

	if (one.action == ACT_UNREACHABLE)
		return head + ' unreachable';

	if (one.action == ACT_PROHIBIT)
		return head + ' prohibit';

	if (!looksUp(one))
		return head;

	let name = text(TABLE_NAMES[key(one.table)]);

	return sprintf('%s lookup %s', head, length(name) ? name : sprintf('%d', one.table));
};

/**
 * Whether a verdict means "neither this daemon's nor the router's own".
 *
 * `hold` is in here with `foreign`, and for the reason the monitor words it as
 * a variant of it: nothing on the router claims the rule, and the only thing
 * known about it is that the table it names is one this daemon parks addresses
 * in. That is a stranger's rule with an unusually good clue attached, not a
 * rule of ours.
 */
export function competitor(owner) {
	return (owner == 'foreign' || owner == 'hold');
};

/**
 * Whether a rule could actually take traffic from one of the addresses this
 * daemon has placed.
 *
 * The question a preference alone cannot answer, and the reason this is not
 * arithmetic. "A binding shown as applied is not where the traffic goes" is a
 * heavy sentence: a `from 10.0.0.0/8 lookup vpn` on a router whose bindings all
 * live in 192.168.1.0/24 outranks nothing, and neither does an `iif wg0` rule
 * no LAN address will ever arrive on. So the selector is asked what it covers.
 *
 * `fwmark` is deliberately not narrowing. A marked packet from a bound client
 * is exactly the case the accusation is right about.
 */
export function sourceMatcher(managed) {
	// One numeric index per snapshot. Testing every rule against every dotted
	// address repeatedly parsed the entire client set: an offline flush has no
	// netifd ownership facts, so all of netifd's source rules pay that cost too.
	// Sorting a fresh array leaves the caller's data and rule order untouched.
	let addresses = [];
	for (let host in managed) {
		let value = ipToInt(host);
		if (value !== null) push(addresses, value);
	}
	sort(addresses);

	return function(one) {
		if (!length(one.cidr))
			return (!length(one.iif) && !length(one.oif));

		let parts = match(one.cidr, /^([0-9.]+)\/([0-9]+)$/);
		if (!parts) return false;
		let bits = int(parts[2]);
		// Preserve host-bit canonicalisation and invalid-prefix rejection.
		let block = network(parts[1], bits);
		if (block === null) return false;
		let first = ipToInt(split(block, '/')[0]);
		let size = 1;
		for (let bit = bits; bit < 32; bit++) size *= 2;
		let end = first + size;
		let low = 0, high = length(addresses);
		while (low < high) {
			let mid = (low + high) / 2;
			if (addresses[mid] < first) low = mid + 1;
			else high = mid;
		}
		return low < length(addresses) && addresses[low] < end;
	};
};

/** One-off selector check; whole-table callers reuse sourceMatcher instead. */
export function couldReach(one, managed) {
	return sourceMatcher(managed)(one);
};

/**
 * The rules read before every rule this daemon writes, which could take
 * traffic from an address it has placed.
 *
 * A different question from `bands.foreign`, and both are worth answering.
 * `foreign` is "somebody else wrote inside my numbers", which is a mistake to
 * go and fix. This is "somebody else's rule wins over mine", which is the fault
 * that leaves every surface looking correct: the bindings read as applied, the
 * dashboard is green, and the traffic leaves by another WAN.
 *
 * Counted over the whole table rather than the page, because a reader looking
 * for it in fifteen hundred rows will not find it.
 *
 * With nothing placed yet, preference alone decides for any rule not narrowed
 * to a wire. That is the pre-flight case - a readiness check on a router with
 * no bindings on it - and answering "nothing outranks you" there would be true
 * of the moment and useless as a warning.
 */
export function outrankingOf(placed, ctx) {
	let out = { count: 0, below: ctx.low, rules: [] };

	if (ctx.low < 1)
		return out;

	let managed = [];

	for (let entry in placed) {
		let owner = entry.verdict.owner;

		if (owner != 'manual' && owner != 'client')
			continue;

		let host = length(entry.rule.cidr) ? hostAddress(entry.rule.cidr) : null;

		if (host != null)
			push(managed, host);
	}

	let reachesSource = sourceMatcher(managed);
	for (let entry in placed) {
		let one = entry.rule;

		if (!competitor(entry.verdict.owner) || one.pref >= ctx.low)
			continue;

		let reaches = length(managed)
			? reachesSource(one)
			: (!length(one.iif) && !length(one.oif));

		if (!reaches)
			continue;

		out.count = out.count + 1;

		if (length(out.rules) < OUTRANKING_SAMPLES)
			push(out.rules, { pref: one.pref, text: printedRule(one) });
	}

	return out;
};
