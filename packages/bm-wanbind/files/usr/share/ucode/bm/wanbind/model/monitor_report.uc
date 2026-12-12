// The whole answer to the `rules` verb, over dumps somebody else has already
// read.
//
// The page: every rule on the router, classified, collapsed, sliced to what the
// caller asked for, and - only for the rows actually being drawn - explained.
// `bm.wanbind.monitor` reads the two netlink dumps and hands them in, which is
// the whole of what it still does; everything below is arithmetic over the
// arrays it hands over, so the same fixture answers the same way every run.
//
// `read` false is the one thing this function is careful about above every
// other. Both dumps come back null when the netlink socket cannot answer, and
// the difference between that and an empty router is the difference between
// "ask again in a moment" and "somebody has flushed every rule on this box" -
// which is the single most misleading thing this monitor could ever say. So a
// failed dump answers with nothing at all, and says so in the one field every
// surface has to read before it renders a word. Here that test is
// `type() != 'array'`: a caller that forgot the handles entirely and a socket
// that would not answer are the same answer, because neither of them read the
// router.
//
// NO SORT TAKES A COMPARATOR, anywhere in these three files, and the gate in
// `scripts/check-layering.mjs` refuses one. `sort(array)` with one argument
// compares numerically when both sides are numbers and by `strcmp` otherwise
// (`default_cmp`, `ucode-src/lib.c:1413-1437`), so a zero-padded key orders by
// priority and then by selector deterministically, without this file handing a
// closure to a C sort whose stability contract it cannot read - the argument
// `bm/api/rtnl_rules.uc:591-601` already makes for the four rtnl files, applied
// here to the one page on this router that can carry twenty thousand rows.
//
// T64 ADDS A SECOND NARROWING, OVER THE SAME `grouped` LIST, FOR A CALLER WHO
// ASKED TO PAGE. `bm.model.paging.window` is the one place `filter` and `sort`
// are read anywhere in this file, so a plain PROJECTION of `grouped` - the
// seven fields the contract's `rules` paging block filters and sorts by - is
// built for it, narrowed and reordered, and the original entries are read back
// off it in the new order. `count` stays the number of rows `grouped` held
// before this step; the number after it is `filteredCount`, and a caller that
// never asked to page never sees either name move, because the step does not
// run at all unless `filter` or `sortKey` is a real string.

import * as bands from 'bm.model.bands';
import { window as pageWindow } from 'bm.model.paging';

import * as classifier from 'bm.wanbind.model.monitor_classify';
import * as appProjection from 'bm.wanbind.model.monitor_projection';
// `prose`, not `reasons`: `report()` has a local `reasons` of its own - the
// caller's boolean - and a namespace import it shadows is not an error in
// ucode, it is a boolean being asked for a function at the moment somebody
// opened the page.
import * as prose from 'bm.wanbind.model.monitor_reasons';

const MAIN_TABLE = bands.TABLE_MAIN;

/**
 * How many rules one answer carries.
 *
 * A router with a thousand bound clients has a thousand rules, and the whole
 * point of the package is that this is ordinary - so the default is well above
 * anything a real table holds, and the ceiling exists only so that one ubus
 * reply cannot be asked to carry an unbounded one.
 */
const DEFAULT_LIMIT = 500;
const MAX_LIMIT = 500;

/**
 * How far `explain()`'s locating pass walks, which is NOT a page.
 *
 * It used to be `MAX_LIMIT`, and R14 broke that by bringing the page ceiling
 * down to 500: the pass stopped at the five hundredth rule and `rule_explain`
 * answered `found:false` for every rule past it - on exactly the routers this
 * package is built for. A page ceiling is about what one ubus reply may carry;
 * this is about how much of the table one lookup may read before giving up,
 * and nothing is sent back from it but a single row. The two were the same
 * number by accident and are separate now.
 *
 * 5000 is what the ceiling was before R14, so the reachable set is unchanged.
 */
const EXPLAIN_SCAN = 5000;

/**
 * How many rows one page may carry a sentence for.
 *
 * A reason is a paragraph. Two thousand of them is a megabyte, which is the
 * ubus message limit rather than a page, so a caller that asks for reasons on a
 * page bigger than this gets the page without them and is told so.
 *
 * FROM 3.0.0 IT CANNOT FIRE, and that is worth saying rather than leaving a
 * reader to work out why no fixture reaches it. R14 brought `MAX_LIMIT` down
 * to the same 500, so no window can be wider than this ceiling and
 * `reasonsOmitted` is always false. The clause below is kept because the two
 * numbers answer different questions - one is how many rows a page may carry,
 * the other how many paragraphs one reply may - and a later release that
 * raises either has to find this guard already standing rather than discover
 * it is missing.
 */
const REASONS_LIMIT = 500;

/**
 * The seven columns a `rules` row can be searched or ordered by, in the order
 * `packages/contract/bm.wanbind.json`'s `rules` paging block and
 * `bm.wanbind.ctl.monitor.PAGE` both carry them.
 *
 * Held here as a literal rather than imported, because the object `report()`
 * filters and sorts by is a PROJECTION built for that one call below and never
 * kept anywhere `ctl/monitor.uc` could hand this file its own copy - a model
 * may not import a ctl file (`packages/docs/layers.md#table:edges`) - so this
 * is the model's own statement of the same seven names, the way `PAGE`'s
 * `filterFields`/`sortKeys` in every paged ctl file already restate a paging
 * block the contract also carries.
 */
const FIELDS = [ 'owner', 'id', 'instance', 'cidr', 'dst', 'table', 'pref' ];

function arrayOr(value) {
	return (type(value) == 'array') ? value : [];
}

function objectOr(value) {
	return (type(value) == 'object') ? value : {};
}

function intOr(value, fallback) {
	return (type(value) == 'int') ? value : fallback;
}

function text(value) {
	return (type(value) == 'string') ? value : '';
}

/** Object keys are labels or strings in ucode, never integers. */
function key(value) {
	return sprintf('%d', value);
}

/**
 * One rule's place in the order, as a string that sorts itself.
 *
 * Priority first, because that is the order the kernel walks them in; then the
 * source selector, then the table - the three fields the comparator this
 * replaced compared, in that order. The widths are what make a string compare
 * answer the numeric question: ten digits covers every `pref` and every `table`
 * the kernel has (both u32), and eighteen covers the longest CIDR there is,
 * `255.255.255.255/32`.
 *
 * THE PADDING CHARACTER IS THE WHOLE OF WHY `%-18s` AND NOT `%s`. With a
 * separator the two keys diverge on, a rule with no source at all would sort
 * AFTER every rule that has one, because `|` is 0x7C and a digit is 0x31 - the
 * exact inversion of `a.cidr < b.cidr`, which puts the shorter string first.
 * Space is 0x20, below every byte a CIDR can hold, so a padded empty selector
 * still sorts first and the order is the one this file has always had.
 *
 * The index is last and it is padded too. It never decides between two rules
 * that differ in priority, selector or table; it decides between two that do
 * not, and an unpadded decimal would order the eleventh of them before the
 * second. The design text writes this field `%d`; it is `%010d` here so that
 * a tie is broken in the order the kernel handed the rules over rather than in
 * the lexicographic order of their decimal indices.
 */
function sortKey(one, at) {
	return sprintf('%010d|%-18s|%010d|%010d', intOr(one.pref, 0), text(one.cidr),
		intOr(one.table, 0), at);
}

/**
 * The rules in the order the kernel reads them, with no comparator.
 *
 * Sorted before anything is dropped, and by priority because that is the order
 * the kernel walks them in. A cap that kept an arbitrary slice would be a report
 * missing exactly the rules that win, which on a router with more rules than the
 * limit is the only part of the table worth having.
 *
 * A NEW ARRAY, where the comparator sorted in place. `sort()` hands back the
 * same array it was given, so the old code reordered netlink's own answer -
 * which was harmless while the only caller was the line above it that had just
 * dumped it, and is not something a pure function may do to an argument.
 *
 * A non-object in the array is dropped rather than reached into. The dump this
 * is built for never holds one; a caller writing its own fixture can, and
 * raising on it would be a page that cannot say what is wrong with itself.
 */
function ordering(all) {
	let keyed = [];
	let byKey = {};

	for (let at = 0; at < length(all); at++) {
		let one = all[at];

		if (type(one) != 'object')
			continue;

		let mark = sortKey(one, at);

		push(keyed, mark);
		byKey[mark] = one;
	}

	sort(keyed);

	let out = [];

	for (let mark in keyed)
		push(out, byKey[mark]);

	return out;
}

/**
 * The table numbers any rule named, in order, with no comparator either.
 *
 * The same trick and the same reason. The number is carried in a map rather
 * than parsed back out of its own key: a zero-padded decimal read through
 * `int()` is one dialect question this file does not need to have an opinion
 * about.
 */
function tableNumbers(seen) {
	let keyed = [];
	let byKey = {};

	for (let at in seen) {
		let number = int(at);
		let mark = sprintf('%010d', number);

		push(keyed, mark);
		byKey[mark] = number;
	}

	sort(keyed);

	let out = [];

	for (let mark in keyed)
		push(out, byKey[mark]);

	return out;
}

// -------------------------------------------------------------------------
// WHO WROTE HOW MUCH, AND HOW FULL EACH BAND IS (T80)
//
// Two counts over every rule the kernel holds, for the monitor page's two
// charts and for the count its "Remove every rule" names. Both are read off
// `placed` - every rule, classified, before netifd's three are collapsed into
// one row and before any filter - so they describe the router whatever page is
// being asked for, the way `bands.foreign` already does. Declared above
// `report()` because ucode resolves a name when the function using it is
// compiled: declared below, `report()` reads it as an undeclared global.

/** The eight owners, in the contract's order (`ruleOwner`), which is the order `owners` answers in. */
const OWNERS = [ 'manual', 'client', 'catch-all', 'hold', 'netifd', 'local', 'kernel', 'foreign' ];

/**
 * The owners that are this daemon's own rules when a band is measured - the
 * classifier's reading, in which `hold` is a stranger with a clue
 * (`classifier.competitor()`) and netifd's and the kernel's are the router
 * routing itself.
 */
const OURS = { 'manual': true, 'client': true, 'catch-all': true, 'local': true };

/**
 * Every rule the kernel holds, counted by the owner the classifier gave it.
 *
 * All eight owners, a zero included, so a chart has a stable set of bars and a
 * sum that is `raw`. `count` is everybody's rows after collapsing, and a page
 * that had only it could say how many rules the router holds but never how
 * many of them are this daemon's: the retired page's "Rules we wrote" tile was
 * a floor on any router with more rules than one page, and said so.
 */
function ownerCounts(placed) {
	let counts = {};

	for (let owner in OWNERS)
		counts[owner] = 0;

	for (let entry in placed) {
		let owner = entry.verdict.owner;

		if (exists(counts, owner))
			counts[owner] = counts[owner] + 1;
	}

	let out = [];

	for (let owner in OWNERS)
		push(out, { owner: owner, rules: counts[owner] });

	return out;
}

/**
 * Every band this daemon numbers in, shaped the way `bands` is - the
 * hand-placed bindings', the LAN-local escapes', and each instance's client
 * range in the order `bands.instances` lists them - with how many of its
 * priorities hold a rule of this daemon's and how many hold only somebody
 * else's.
 *
 * PRIORITIES, NOT RULES. An instance hands each client a priority of its own
 * (`engine_pool.prefTake`) and stops seating clients when its range runs out,
 * so what a band can tell a reader is how many numbers are left - and netifd
 * writes a destination rule for every interface it routes, several at one
 * priority, which counted as rules would fill a band past its own width. A
 * priority holding a rule of this daemon's is `ours` whatever else shares it;
 * one holding only other rules is `others`. A band with no usable range
 * answers a `span` of 0.
 */
function bandUse(placed, bands) {
	let list = [
		{ id: '', base: bands.direct.base, top: bands.direct.top },
		{ id: '', base: bands.local.base, top: bands.local.top }
	];

	for (let one in bands.instances)
		push(list, { id: one.id, base: one.base, top: one.top });

	let marks = [];

	for (let one in list)
		push(marks, {});

	for (let entry in placed) {
		let pref = entry.rule.pref;
		let mine = (OURS[entry.verdict.owner] === true);

		for (let i = 0; i < length(list); i++) {
			if (!classifier.inBand(pref, list[i]))
				continue;

			let at = key(pref);

			if (mine || marks[i][at] == null)
				marks[i][at] = mine ? 'ours' : 'others';
		}
	}

	let used = [];

	for (let i = 0; i < length(list); i++) {
		let one = list[i];
		let ours = 0;
		let others = 0;

		for (let at in marks[i]) {
			if (marks[i][at] == 'ours')
				ours++;
			else
				others++;
		}

		push(used, {
			id: one.id,
			base: one.base,
			top: one.top,
			span: (one.base >= 1 && one.top >= one.base) ? (one.top - one.base + 1) : 0,
			ours: ours,
			others: others
		});
	}

	return { direct: used[0], local: used[1], instances: slice(used, 2) };
}

/**
 * The whole answer to the `rules` verb.
 *
 * `read` false is the one thing this function is careful about above every
 * other. Both dumps come back null when the netlink socket cannot answer, and
 * the difference between that and an empty router is the difference between
 * "ask again in a moment" and "somebody has flushed every rule on this box" -
 * which is the single most misleading thing this monitor could ever say. So a
 * failed dump answers with nothing at all, and says so in the one field every
 * surface has to read before it renders a word.
 */
export function report(input) {
	let asked = objectOr(input);
	let limit = intOr(asked.limit, 0);

	// `scan` IS NOT REACHABLE FROM THE BUS, and that is what makes it safe.
	// `bm.wanbind.ctl.monitor.rulesReport` builds this input key by key from
	// the caller's arguments and never copies this one, so the only way in is
	// `explain()` below, in process. It means "this is a lookup over the
	// table, not a page": the row count that comes back is one, and clamping
	// the WALK to a page ceiling is what made `rule_explain` answer
	// `found:false` for every rule past the five hundredth when R14 brought
	// that ceiling down.
	let ceiling = (asked.scan === true) ? EXPLAIN_SCAN : MAX_LIMIT;

	if (limit < 1)
		limit = (asked.scan === true) ? EXPLAIN_SCAN : DEFAULT_LIMIT;

	if (limit > ceiling)
		limit = ceiling;

	let offset = intOr(asked.offset, 0);

	if (offset < 0)
		offset = 0;

	// Off by default, and that is the change this release is about. Every row
	// carried a paragraph explaining itself, written whether or not anybody was
	// going to read it: at fifteen hundred rules the sentences are most of the
	// reply, and a page that lists rules and shows the reason for the one you
	// click on was paying for all of them to draw any of them.
	let reasons = (asked.reasons === true);

	// And on by default: netifd writes three rules per interface with a routing
	// table of its own, so a router dialling five hundred sessions carries
	// fifteen hundred rules that are the router doing its job. Listed one by one
	// they bury the handful somebody opened the page to find.
	let collapse = (asked.collapse !== false);

	// Everything but the counts, for the caller that only wants them.
	//
	// `limit` slices the paged rows and nothing else. `tables` carries one entry
	// per routing table any rule on the router names - built from every rule
	// before any window, so it is the same array whatever page was asked for -
	// and on a router dialling five hundred sessions that is five hundred
	// entries whether the caller asked for one row or none.
	//
	// SO IT IS ASKED FOR FROM 3.0.0 AND NOT SENT BY DEFAULT (O120). It was
	// going out on every page of every walk: ten pages of a five-thousand
	// session router carried the same few thousand rows ten times, about half a
	// megabyte each, and past roughly nine thousand interfaces the reply
	// crosses ubus's own message limit and this verb stops working at all. The
	// panel changes far more slowly than the rules do, so the callers that draw
	// it ask on the first page and keep it.
	let bandsOnly = (asked.bands_only === true);
	let wantTables = (asked.tables === true);

	let band = objectOr(asked.band);
	let instances = arrayOr(asked.instances);
	let bindings = arrayOr(asked.bindings);
	let assignments = arrayOr(asked.assignments);

	let local = objectOr(asked.local);

	let bands = {
		direct: { base: intOr(band.base, 0), top: intOr(band.top, 0) },
		local: { base: intOr(local.base, 0), top: intOr(local.top, 0) },
		instances: []
	};

	for (let one in instances) {
		let pref = intOr(one.catchAllPref, 0);

		push(bands.instances, {
			id: text(one.id),
			base: intOr(one.rulePrefBase, 0),
			top: (pref > 0) ? (pref - 1) : 0,
			catchAllPref: pref,
			catchAllTable: intOr(one.catchAllTable, 0)
		});
	}

	// The two dumps, as somebody else read them. `bm.wanbind.monitor` is that
	// somebody today and `ctl/monitor.uc` will be after T63; neither of them is
	// this file's business, which is the point of taking them as arguments.
	let all = asked.rules;
	let routes = asked.routes;

	if (type(all) != 'array' || type(routes) != 'array') {
		return {
			ok: false,
			read: false,
			count: 0,
			raw: 0,
			offset: offset,
			capped: false,
			reasonsOmitted: false,
			limit: limit,
			rules: [],
			bands: bands,
			main: null,
			tables: []
		};
	}

	let ordered = ordering(all);

	let facts = classifier.routeFacts(routes);
	let mainFacts = facts[key(MAIN_TABLE)];
	let main = (mainFacts != null && mainFacts.hasDefault)
		? { device: mainFacts.device, gateway: mainFacts.gateway }
		: null;

	let bindingById = {};
	let bindingByPref = {};
	let bindingByIp = {};
	let tableWan = {};
	let parked = {};

	for (let one in bindings) {
		let id = text(one.id);

		if (length(id))
			bindingById[id] = one;

		if (intOr(one.pref, 0) > 0)
			bindingByPref[key(one.pref)] = one;

		if (length(text(one.ip)) && bindingByIp[one.ip] == null)
			bindingByIp[one.ip] = one;

		// Only a bound binding says anything about a table. A held one points at
		// the hold table, and reading a WAN's name off that would label the one
		// table on this router that deliberately goes nowhere with the name of
		// the connection the address is being kept off.
		if (one.state == 'bound' && intOr(one.table, 0) > 0 && length(text(one.wan)))
			tableWan[key(one.table)] = one.wan;

		if (one.state == 'held' && intOr(one.table, 0) > 0 && parked[key(one.table)] == null)
			parked[key(one.table)] = { instance: '', kind: 'hold' };
	}

	let seatedByKey = {};

	for (let one in assignments) {
		if (length(text(one.ip)) && intOr(one.pref, 0) > 0)
			seatedByKey[sprintf('%d|%s', one.pref, one.ip)] = one;

		if (intOr(one.table, 0) > 0 && length(text(one.wan)))
			tableWan[key(one.table)] = one.wan;
	}

	// An instance's catch-all table is written over a hold entry for the same
	// number on purpose: `rules.holdTable` parks bindings in an instance's table
	// whenever the router has one, and the instance is who maintains it.
	let low = bands.direct.base;
	let high = bands.direct.top;

	for (let one in instances) {
		parked[key(one.catchAllTable)] = { instance: text(one.id), kind: 'catch-all' };

		if (one.rulePrefBase >= 1 && (low < 1 || one.rulePrefBase < low))
			low = one.rulePrefBase;

		if (one.catchAllPref > high)
			high = one.catchAllPref;
	}

	// Which interface each routing table belongs to, as netifd reports it. The
	// classifier needs it to tell the router's own plumbing from a rule somebody
	// wrote, and nothing else here can supply it: a table number on its own says
	// nothing about whose it is.
	let tableOwner = {};

	// `asked`, not `input`: every other field on this function is read through
	// the coercion above and this one line was not, so `report(null)` reached an
	// index into null - on a router whose netlink was answering, which is every
	// router. It is NOT reachable through this door any more: the dumps arrive
	// as arguments now, so a caller that handed over nothing has already been
	// turned away by the `type() != 'array'` guard above before this line runs,
	// and no fixture can get here with a null `asked`. Corrected rather than
	// left, and said out loud rather than tested, because the one thing worse
	// than an unreachable line is an unreachable line that is also wrong.
	for (let one in arrayOr(asked.interfaces)) {
		if (type(one) != 'object' || !(one.table > 0))
			continue;

		let ipv4 = (type(one.ipv4) == 'object') ? one.ipv4 : {};
		let addr = (type(ipv4.addr) == 'string') ? ipv4.addr : '';

		tableOwner[key(one.table)] = {
			name: text(one.name),
			address: addr,

			// The mask the interface carries, for netifd's second rule: it puts
			// this interface's own address in the rule and this mask on it, so
			// a /32 peer and a /24 uplink are the same shape with two numbers.
			mask: (type(ipv4.mask) == 'int') ? ipv4.mask : -1
		};
	}

	let ctx = {
		band: bands.direct,
		bands: bands,
		tableOwner: tableOwner,
		views: classifier.instanceViews(instances, ordered),
		bindingById: bindingById,
		bindingByPref: bindingByPref,
		bindingByIp: bindingByIp,
		seatedByKey: seatedByKey,
		tableWan: tableWan,
		parked: parked,
		mainPref: classifier.mainRulePref(ordered),
		mainDevice: (main != null) ? main.device : '',
		low: low,
		high: high
	};

	// Classified first, and all of it. Classifying is arithmetic - a handful of
	// lookups per rule - where the sentences below are not, so every rule can be
	// placed for the cost of the page that will not show most of them.
	let placed = [];
	let seen = {};
	let foreignInBands = 0;

	for (let one in ordered) {
		let verdict = classifier.classify(one, ctx);

		push(placed, { rule: one, verdict: verdict });

		if (classifier.looksUp(one))
			seen[key(one.table)] = true;

		// A rule in this daemon's own priority bands that this daemon did not
		// write. It is the one thing on the page that is always worth knowing
		// about, and a reader looking for it in fifteen hundred rows will not
		// find it - so it is counted here, over the whole table, whatever page
		// is being asked for.
		if (verdict.owner != 'foreign')
			continue;

		if (classifier.inBand(one.pref, bands.direct) || classifier.inBand(one.pref, bands.local)) {
			foreignInBands++;
			continue;
		}

		for (let band in bands.instances) {
			if (classifier.inBand(one.pref, { base: band.base, top: band.top })) {
				foreignInBands++;
				break;
			}
		}
	}

	bands.foreign = foreignInBands;

	// Deliberately not set on the `read: false` reply above: a caller that
	// cannot tell "nothing outranks you" from "nobody could look" would
	// report a router with an unreadable rule table as a clean one.
	bands.outranking = classifier.outrankingOf(placed, ctx);
	let appSummary = asked.app_view === true ? appProjection.annotate(placed, facts, low) : null;

	// netifd's three rules per routing table become one row. They are the
	// router routing itself and there is nothing to decide about them
	// individually; what a reader wants to know is that an interface has them.
	let grouped = [];

	if (collapse) {
		let byIface = {};

		for (let entry in placed) {
			if (entry.verdict.owner != 'netifd') {
				push(grouped, entry);
				continue;
			}

			let name = entry.verdict.id;
			let at = byIface[name];

			if (at == null) {
				byIface[name] = length(grouped);
				entry.count = 1;
				entry.prefs = [ entry.rule.pref ];
				push(grouped, entry);
				continue;
			}

			grouped[at].count = grouped[at].count + 1;
			push(grouped[at].prefs, entry.rule.pref);
		}
	}
	else {
		grouped = placed;
	}

	if (asked.app_view === true) grouped = filter(grouped, (entry) => entry.verdict.owner != 'kernel');
	let count = length(grouped);
	let raw = length(ordered);

	// FILTER AND SORT [T64], NARROWING `grouped` RATHER THAN REPLACING IT.
	// `count` above is deliberately the collapsed row count BEFORE this step - a
	// caller paging through a filtered list still wants to know how many rules
	// the router actually holds, which `count` answers, beside how many survived
	// the filter, which `filteredCount` answers below. Neither can be
	// reconstructed from the other once the rows have been cut to a window.
	//
	// `offset:0, limit:0` ask `pageWindow` for the WHOLE narrowed list rather
	// than a slice of it: this function does its own slicing below, against the
	// narrowed list instead of `grouped`, because the real `offset`/`limit` were
	// already read off the caller's own request at the top of this function and
	// a second reading of them here would be the same two numbers spelled twice.
	let filterText = text(asked.filter);
	let sortField = text(asked.sortKey);
	let descending = (asked.descending === true);
	let sliced = grouped;
	let filteredLen = count;

	if (length(filterText) || length(sortField)) {
		let projection = [];

		for (let entry in grouped) {
			let verdict = entry.verdict;

			push(projection, {
				pref: entry.rule.pref,
				cidr: entry.rule.cidr,
				dst: entry.rule.dst,
				table: entry.rule.table,
				owner: verdict.owner,
				id: verdict.id,
				instance: verdict.instance,
				entry: entry
			});
		}

		let narrowed = pageWindow(projection, {
			offset: 0,
			limit: 0,
			filter: filterText,
			sortKey: sortField,
			descending: descending,
			sort: text(asked.sort)
		}, FIELDS);

		sliced = [];
		for (let one in narrowed.rows)
			push(sliced, one.entry);

		filteredLen = narrowed.filtered;
	}

	let from = (offset < filteredLen) ? offset : filteredLen;
	let to = ((from + limit) < filteredLen) ? (from + limit) : filteredLen;

	// The sentences, only for the page being drawn and only when asked for. A
	// caller asking for two thousand rows with reasons would be asking for a
	// megabyte of prose, which is the ubus message limit and not a page. Since
	// R14 no window is wider than `REASONS_LIMIT`, so this is true for every
	// page a caller can actually ask for - see that constant's own note.
	let withReasons = reasons && ((to - from) <= REASONS_LIMIT);
	let rows = [];

	for (let i = from; i < to; i++) {
		let entry = sliced[i];
		let one = entry.rule;
		let verdict = entry.verdict;
		let many = intOr(entry.count, 0);

		let row = {
			pref: one.pref,
			cidr: one.cidr,
			dst: one.dst,
			table: one.table,
			action: one.action,
			selector: (many > 1)
				? sprintf('%d rules for %s', many, verdict.id)
				: classifier.selectorOf(one),
			owner: verdict.owner,
			id: verdict.id,
			instance: verdict.instance
		};

		if (many > 1) {
			row.count = many;
			row.prefs = entry.prefs;
		}

		if (withReasons)
			row.reason = prose.reasonFor(one, verdict, ctx, facts);
		if (asked.app_view === true) row.outranksModule = entry.appOutranks === true;

		push(rows, row);
	}

	// The main table is always described, whether or not a listed rule names it.
	// Every sentence above measures itself against it, and a page that says an
	// address is "not on the router's default connection" without ever saying
	// what that connection is has answered half the question.
	seen[key(MAIN_TABLE)] = true;

	let numbers = tableNumbers(seen);
	// The app asks for the facts of this page. The separate router UI tables
	// panel continues to receive all tables when app_view is absent.
	if (asked.app_view === true) {
		let pageTables = { '254': true };
		for (let row in rows) if (row.table > 0) pageTables['' + row.table] = true;
		numbers = tableNumbers(pageTables);
	}

	let tables = [];

	// `bandsOnly` wants nothing here at all. A caller that did not ask for the
	// panel still gets the MAIN table's row, and only that one: every sentence
	// on the page measures itself against the router's default connection, and
	// a page that says an address is "not on the router's default connection"
	// without ever saying what that connection is has answered half the
	// question. One row is not what O120 is about - the thousands are.
	for (let table in (bandsOnly ? [] : (wantTables ? numbers : [ MAIN_TABLE ]))) {
		let held = facts[key(table)];

		push(tables, {
			table: table,
			wan: text(tableWan[key(table)]),
			role: classifier.roleOf(table, ctx),
			hasDefault: (held != null) && held.hasDefault,
			device: (held != null) ? held.device : '',
			gateway: (held != null) ? held.gateway : '',
			unreachable: (held != null) && held.unreachable
		});
	}

	let reply = {
		ok: true,
		read: true,

		// Rows after collapsing, which is what a caller pages through, and the
		// number of rules the kernel is actually holding. They are different
		// questions and a page that showed one as the other would be telling
		// somebody their router has a third of the rules it has.
		count: count,
		raw: raw,
		offset: offset,
		capped: (to < filteredLen),
		reasonsOmitted: (reasons && !withReasons),
		limit: limit,
		rules: bandsOnly ? [] : rows,
		bands: bands,
		main: bandsOnly ? null : main,
		tables: tables
	};

	// `filteredCount` and `sort` are the two keys the contract adds to this
	// verb's own envelope - never a `total`, which would collide with the
	// question `count` already answers - and only for a caller who actually
	// asked to page: `ctl/monitor.uc` sets `paged` from `bm.model.paging.asked`,
	// true the moment any of the four paging keys was sent, filter and sort
	// included. `owners` and `occupancy` (T80, the two counts above this
	// function) ride the same gate: the page that pages is the page that draws
	// them. A caller with none of the four keys - `bmwan rules`, the readiness
	// probe's `bands_only` - gets exactly today's reply, byte for byte, and this
	// is the one place in the function that reads `asked.paged`.
	if (asked.paged === true) {
		reply.filteredCount = filteredLen;
		reply.sort = text(asked.sort);
		reply.owners = ownerCounts(placed);
		reply.occupancy = bandUse(placed, bands);
	}
	if (appSummary !== null) reply.appSummary = appSummary;

	return reply;
};

/**
 * One rule, and why it is there.
 *
 * The page lists rules without their sentences now, so this is how the one
 * somebody clicked on gets explained. It costs the same two dumps a full report
 * does, which is why it is a call and not a field.
 */
export function explain(input) {
	let asked = objectOr(input);
	let want = {
		pref: intOr(asked.pref, 0),
		cidr: text(asked.cidr),
		dst: text(asked.dst),
		table: intOr(asked.table, 0)
	};

	// Found first, explained second. A whole table with a sentence on every row
	// is the thing this release stopped producing - it is a megabyte at five
	// hundred sessions - so the rule is located in a cheap pass and then one
	// row is asked for again with its reason.
	// ONE READING OF THE ROUTER FOR BOTH PASSES, which it was not before. This
	// ran `report()` twice and each call dumped netlink twice, so explaining one
	// rule cost four dumps - and the two passes could disagree, because the
	// second one saw a router the first had not. The handles come in now, so the
	// cheap pass and the explained row are two readings of one dump.
	let where = {
		scan: true,
		limit: EXPLAIN_SCAN,
		reasons: false,
		collapse: false,
		rules: asked.rules,
		routes: asked.routes,
		band: asked.band,
		local: asked.local,
		instances: asked.instances,
		bindings: asked.bindings,
		assignments: asked.assignments,
		interfaces: asked.interfaces
	};

	let full = report(where);

	if (!full.read)
		return { ok: false, read: false, found: false, rule: null };

	for (let i = 0; i < length(full.rules); i++) {
		let row = full.rules[i];

		if (row.pref != want.pref || row.table != want.table)
			continue;

		if (length(want.cidr) && row.cidr != want.cidr)
			continue;

		if (length(want.dst) && row.dst != want.dst)
			continue;

		where.limit = 1;
		where.offset = i;
		where.reasons = true;

		let just = report(where);

		if (!just.read || !length(just.rules))
			return { ok: true, read: true, found: true, rule: row };

		return { ok: true, read: true, found: true, rule: just.rules[0] };
	}

	return { ok: true, read: true, found: false, rule: null };
};
