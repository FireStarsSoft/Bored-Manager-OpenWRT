// Which firewall section is whose, and which pair of zones is already covered.
//
// A `config forwarding` says "traffic from this zone may go to that zone". It
// says nothing about which binding wanted it, and fw4 does not care how many
// times it is told: five hundred bindings whose LAN is `lan` and whose WANs are
// all in `wan` need exactly one. Everything in this file follows from that -
// the section names are slots rather than owners, and the question asked of the
// router is about a PAIR, never about a binding.
//
// ------------------------------------------------- what this file does NOT do
//
// IT NEVER DECIDES WHETHER FW4 WOULD RENDER A SECTION. That is four gates deep
// in fw4's own parser - `enabled`, the two zone references, `family`, and the
// family inferred from BOTH zones - and it is transcribed once, in
// `packages/bm-agent/files/usr/share/ucode/bm/api/firewall_forwardings.uc:138-193`,
// against `firewall4-src/root/usr/share/ucode/fw4.uc:2236-2290`. A model may
// not import an api file (`packages/docs/layers.md#table:edges`), and a second
// transcription of those gates is the defect this release exists to have
// removed wearing a new coat. So `covered()` below is handed rows that already
// carry fw4's verdict, the way `bm.wanbind.model.monitor_report` is handed the
// two netlink dumps: the caller reads, this file decides.
//
// T59 put that caller on the api. It is `bm/wanbind/ctl/prepare.uc:160-172`,
// which reads `bm.api.firewall_forwardings.forwardings(zones, classify)` and
// hands the rows here. What it replaced was a reader inside `prepare.uc` that
// looked at `enabled` and `family` and never at the zones - a weaker reading
// than fw4's: it could not see an IPv6-only zone, and it rendered a section
// naming a zone that does not exist. That was the reading this daemon shipped
// from 2.5.0 until T59, and T59 replaced the reader rather than the decision -
// nothing in this file moved with it.
//
// ----------------------------------------------------- the four kinds of name
//
// `owns()` is the whole ownership rule, and the ORDER of its four tests is the
// only thing separating a section this daemon may delete from one it may not:
//
//   - `bmz_<n>`   a numbered pair, which is what this file writes today;
//   - `bmd_<id>`  one per binding, which is what it wrote before 2.5.0 and
//                 still sweeps - ours, and cover;
//   - `bmw_<id>_<n>` an instance's, owned by `withdrawInstance` and by nothing
//                 here: SKIPPED OUTRIGHT, neither cover nor sweepable. Counted
//                 as cover, a binding across the same pair would write no path
//                 of its own, and deleting the instance would leave it with a
//                 rule and no forwarding - bound, verified, green, and dropped
//                 by fw4;
//   - `bm[fd]<slot>_<n>` what a Bored Manager module older than 3.4.0 wrote
//                 over SSH. NOT cover, deliberately: counted in `pairs` this
//                 daemon wrote no forwarding of its own for that pair, so the
//                 row a sweep waits for never appeared and nothing was ever
//                 removed. Kept apart, and swept once one of ours covers the
//                 same pair.
//
// Anything else is somebody else's and is cover if fw4 renders it - a stock
// `lan -> wan`, `bm-pppoe-pool`'s `bmfwd`, a rule from LuCI. Never written a
// second time and never swept, because it may be taken away by whoever put it
// there at any moment.
//
// `bmw_x` with no number after the id is NOT an instance section (there is no
// underscore to split on) and reads as somebody else's, which is what it has
// always done. `bmd_` with nothing after it is somebody else's for the same
// reason. Both are in the probe, because a tidier `substr` test would quietly
// take them off a router.
//
// Pure: no cursor, no netlink, no clock. T58.

import { arrayOr, objectOr, text } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';

import { clauses } from 'bm.wanbind.model.layout_lan';

/**
 * The firewall section a one-to-one binding's forwarding lives in.
 *
 * The prefix is what lets a sweep recognise its own work, and what stops it
 * touching a forwarding somebody wrote by hand.
 */
export const FORWARD_PREFIX = 'bmd_';

/**
 * And the one a *pair of zones* lives in, which is what a forwarding actually
 * is.
 *
 * Numbered rather than named after the zones, because a zone name may contain
 * characters a section name may not - `guest-iot` is a perfectly ordinary zone
 * and `bmz_guest-iot` is not a section anything can address. The number is a
 * slot; the pair is in the section's own `src` and `dest`, which is where a
 * reader has to look anyway.
 */
export const PAIR_PREFIX = 'bmz_';

/**
 * And the one an instance's forwardings live in, numbered per destination zone.
 *
 * A binding has one WAN and therefore one forwarding. An instance has a pool,
 * and the WANs in it may sit in different firewall zones - a PPPoE pool in one,
 * a spare DHCP uplink in another - so it needs one forwarding per distinct
 * destination zone and a number to tell them apart.
 *
 * Deliberately not `bmd` with a digit after it: `bmd0_1` does not start with
 * `bmd_`, so the two sweeps cannot see each other's sections, and the module's
 * own old sections match neither.
 */
export const INSTANCE_PREFIX = 'bmw_';

/**
 * What may be pasted into a UCI section name.
 *
 * Guarded rather than trusted even though a section name comes from UCI, which
 * has its own idea of a legal name: the value is concatenated into a section
 * name that a `uci delete` is later built from, and this is the only thing
 * between a hand-edited /etc/config and a token nobody meant.
 */
export const SAFE_ID = /^[A-Za-z0-9_]{1,48}$/;

/**
 * The firewall sections a Bored Manager module older than 3.4.0 wrote over SSH.
 *
 * `bmf<slot>_<n>` for an instance and `bmd<slot>_<n>` for a one-to-one binding,
 * thirty-two of each per slot. Once this daemon owns binding they permit traffic
 * something else already permits, and nothing left on the router will ever admit
 * to having written them - so they are swept once **anything** on this router
 * forwards the same pair of zones: one of ours, an instance's, or somebody
 * else's. Somebody else's counts, and has to: a stock OpenWrt ships a `lan ->
 * wan` forwarding, and this daemon writes no section for a pair already covered,
 * so on the routers these sections actually exist on there is never a section of
 * ours to wait for. That includes a router this daemon has written nothing on.
 */
export const LEGACY_SECTION = /^bm[fd][0-9]{1,4}_[0-9]{1,2}$/;

/** How many distinct destination zones one instance may forward to. */
export const MAX_INSTANCE_ZONES = 32;

/** The section a numbered zone pair lives in. */
export function pairName(n) {
	return sprintf('%s%d', PAIR_PREFIX, n);
};

/** The slot number behind one of them, or -1. */
export function pairIndex(name) {
	let one = text(name);

	if (substr(one, 0, length(PAIR_PREFIX)) != PAIR_PREFIX)
		return -1;

	let rest = substr(one, length(PAIR_PREFIX));

	// `int('007')` is 7 and not 7 octal - ucode reads a leading zero as
	// decimal - so `bmz_007` claims slot 7, the same slot `bmz_7` claims.
	// Written down because a router carrying both would hand the second one
	// out again over the first.
	return match(rest, /^[0-9]{1,6}$/) ? int(rest) : -1;
};

/** How a pair of zones is keyed everywhere in this feature. */
export function pairKey(src, dest) {
	return text(src) + '|' + text(dest);
};

/** The binding id behind one of our firewall sections, or ''. */
export function forwardingId(name) {
	let one = text(name);

	if (substr(one, 0, length(FORWARD_PREFIX)) != FORWARD_PREFIX)
		return '';

	return substr(one, length(FORWARD_PREFIX));
};

/** The firewall section one instance's nth forwarding lives in, or ''. */
export function instanceForwardingName(id, n) {
	let one = text(id);

	if (!match(one, SAFE_ID) || type(n) != 'int' || n < 0 || n >= MAX_INSTANCE_ZONES)
		return '';

	return sprintf('%s%s_%d', INSTANCE_PREFIX, one, n);
};

/** The instance id behind one of our instance sections, or ''. */
export function instanceForwardingId(name) {
	let one = text(name);

	if (substr(one, 0, length(INSTANCE_PREFIX)) != INSTANCE_PREFIX)
		return '';

	let rest = substr(one, length(INSTANCE_PREFIX));
	let cut = -1;

	// The last underscore separates the id from the number, because an id may
	// contain underscores of its own and the number never does.
	for (let i = 0; i < length(rest); i++) {
		if (substr(rest, i, 1) == '_')
			cut = i;
	}

	if (cut < 1)
		return '';

	return substr(rest, 0, cut);
};

/**
 * Whose section this is: `pair`, `binding`, `instance`, `legacy` or `foreign`.
 *
 * The header's four kinds plus the default. The order below is the order
 * `forwardings()` has read these names in since 2.5.0, and the three prefixes
 * are disjoint, so no name reaches two answers - but `bmd0_1` matches
 * `LEGACY_SECTION` and would ALSO pass a careless `bmd` test, which is why the
 * two are separated by the underscore and not by the letter.
 */
export function owns(name) {
	if (length(instanceForwardingId(name)))
		return 'instance';

	if (pairIndex(name) >= 0)
		return 'pair';

	if (length(forwardingId(name)))
		return 'binding';

	return match(text(name), LEGACY_SECTION) ? 'legacy' : 'foreign';
};

/**
 * The same verdict in the three words `api/firewall_forwardings.forwardings`
 * takes as its `classify` callback.
 *
 * `ours`, `legacy`, or anything else for foreign - and an instance's section is
 * `instance`, which that layer reads as foreign because it has no fourth word.
 * That is why `covered()` below re-reads `rows` through `owns()` rather than
 * trusting the `owner` the api stamped: the api's three words cannot say
 * "skip this one outright", and the difference between skipped and foreign is a
 * binding writing no forwarding for a pair whose only cover is about to be
 * deleted with its instance.
 */
export function classify(name) {
	let said = owns(name);

	if (said == 'pair' || said == 'binding')
		return 'ours';

	return (said == 'legacy') ? 'legacy' : 'foreign';
};

/**
 * The router's forwardings read as cover: `{pairs, rows, foreign, legacy,
 * next}`.
 *
 * `list` is every `config forwarding` in FILE ORDER as `{section, src, dest,
 * render}`, `render` being fw4's verdict - see the header for who makes it.
 *
 * `rows` is ours only (`bmz_<n>` and `bmd_<id>`), rendered or not, because a
 * slot a section claims stays claimed whatever fw4 does with it: handing its
 * number out again writes a second section over the first, and `sweep()` walks
 * only the rows, so a row dropped here could never be removed either.
 *
 * `pairs` holds only sections that RENDER, in three tiers and in this order:
 * our numbered ones, then our per-binding ones, then somebody else's. The order
 * is what makes the old per-binding section sweepable - a pair covered by both
 * is reported as covered by the numbered one - and what keeps somebody else's
 * section untouched.
 *
 * `legacy` is NOT in `pairs` at all, rendered or not. See the header.
 */
export function covered(list) {
	let rows = [];
	let foreign = [];
	let legacy = [];

	for (let section in arrayOr(list)) {
		if (type(section) != 'object')
			continue;

		let name = text(section.section);
		let src = text(section.src);
		let dest = text(section.dest);
		let said = owns(name);

		if (said == 'instance')
			continue;

		if (said == 'legacy') {
			if (length(src) && length(dest))
				push(legacy, { section: name, src: src, dest: dest });

			continue;
		}

		if (said == 'foreign') {
			// Somebody else's counts only while fw4 would actually render it. A
			// section it skips covers nothing, and counting it as cover is the
			// exact failure this release exists to remove, reached by a
			// different door: the binding writes no `bmz_N` of its own, its row
			// reads bound, `forwarding: ok`, verified - and fw4 lets no packet
			// through.
			if (length(src) && length(dest) && section.render === true)
				push(foreign, { section: name, src: src, dest: dest });

			continue;
		}

		push(rows, {
			section: name,
			slot: pairIndex(name),
			id: forwardingId(name),
			src: src,
			dest: dest,
			render: section.render === true
		});
	}

	let out = { pairs: {}, rows: rows, next: 0 };

	// Numbered sections first, so that a pair covered by both a numbered
	// section and one of the old per-binding ones is reported as covered by the
	// numbered one - which is what makes the old one sweepable.
	for (let one in rows) {
		if (one.slot < 0)
			continue;

		// The slot is claimed by a section that exists, rendered or not: handing
		// its number out again would write a second section over the first.
		if (one.slot >= out.next)
			out.next = one.slot + 1;

		if (one.render !== true)
			continue;

		let key = pairKey(one.src, one.dest);

		if (!exists(out.pairs, key))
			out.pairs[key] = { section: one.section, src: one.src, dest: one.dest, legacy: false, ours: true };
	}

	for (let one in rows) {
		if (one.slot >= 0 || one.render !== true)
			continue;

		let key = pairKey(one.src, one.dest);

		if (!exists(out.pairs, key))
			out.pairs[key] = { section: one.section, src: one.src, dest: one.dest, legacy: true, ours: true };
	}

	// Last, so a pair one of ours already covers stays reported as ours - which
	// is what keeps the sweep able to tidy its own sections.
	for (let one in foreign) {
		let key = pairKey(one.src, one.dest);

		if (!exists(out.pairs, key))
			out.pairs[key] = { section: one.section, src: one.src, dest: one.dest, legacy: false, ours: false };
	}

	out.foreign = foreign;
	out.legacy = legacy;

	return out;
};

/** The entry covering this pair, or null. */
export function coverFor(store, src, dest) {
	let pairs = objectOr(objectOr(store).pairs);
	let key = pairKey(src, dest);

	return exists(pairs, key) ? pairs[key] : null;
};

/**
 * Take the next slot for this pair and answer the section name to write.
 *
 * `store` IS the caller's cover, updated in place, and that is the point rather
 * than an oversight: one walk of /etc/config/firewall serves a whole batch, and
 * two bindings in it wanting the same pair must write it once. A copy per item
 * would hand the second one a cover that had never heard of the first.
 * `bm.wanbind.model.wans`'s store is passed around the same way.
 *
 * The caller writes the section; nothing here does. A caller whose write then
 * fails has a cover claiming a pair the router does not have - which is the
 * same state the pass before it would have been in, and which the next pass
 * reads off the router rather than off this object.
 */
export function claim(store, src, dest) {
	let section = pairName(store.next);

	store.pairs[pairKey(src, dest)] = {
		section: section,
		src: text(src),
		dest: text(dest),
		legacy: false,
		ours: true
	};

	store.next = store.next + 1;

	return section;
};

/**
 * Why there is nothing to prepare for this item, BEFORE its table is written.
 *
 * Null when nothing refuses it. Split from `zonePair()` below for one reason
 * and it is not tidiness: this refusal is cheaper than a UCI write and comes
 * first, while the two in `zonePair` are only knowable after `ensureWanTable`
 * has already stamped `option ip4table` and spent a write out of the pass
 * budget. Folding the four tests into one call would move two of them in front
 * of a write that happens today, and a binding whose table was allocated would
 * stop being allocated one.
 */
export function usableRefusal(one) {
	if (type(one) == 'object' && one.usable === true)
		return null;

	return {
		id: text(type(one) == 'object' ? one.id : ''),
		reason: 'this binding is not usable, so there is nothing to prepare for it'
	};
};

/**
 * And the one that comes between the budget and the table: the WAN is one of
 * this router's own LANs.
 *
 * Nothing is written for a binding that leaves by the network it is already on,
 * and the sentence names the evidence rather than the verdict, because somebody
 * reading it is being told their `wan` is a LAN and will not believe it without
 * the reason.
 */
export function lanRoleRefusal(one, verdicts) {
	let seen = objectOr(verdicts)[text(objectOr(one).wan)];

	if (type(seen) != 'object' || seen.role != 'lan')
		return null;

	return {
		id: text(objectOr(one).id),
		reason: sprintf('%s is one of this router own LANs, because %s - nothing will be written for a binding that leaves by the network it is already on',
			text(objectOr(one).wan), clauses(seen.lanEvidence))
	};
};

/**
 * The pair of zones one binding needs forwarded: `{ok, same, src, dest,
 * reason}`.
 *
 * `same` is both ends in one firewall zone, which fw4 has no forwarding for -
 * whether traffic crosses inside a zone is that zone's own `option forward`.
 * It is `ok` with nothing to write, not a failure: there is nothing wrong.
 *
 * Read AFTER the routing table has been written, which is why the two refusals
 * here cost a write that is not undone. That is today's order and it is kept:
 * a table stamped on a WAN is useful to the next pass even when this binding
 * never gets its forwarding, and taking it back would make the pass that writes
 * it the only pass that can.
 */
export function zonePair(one, verdicts) {
	let item = objectOr(one);
	let seen = objectOr(verdicts);

	if (!length(text(item.lan))) {
		return {
			ok: false,
			same: false,
			src: '',
			dest: '',
			reason: sprintf('no lan is set on this binding and the router could not work one out from %s, so there is no source zone to write a forwarding from',
				text(item.label))
		};
	}

	let lanSeen = seen[text(item.lan)];
	let wanSeen = seen[text(item.wan)];
	let lanZone = (type(lanSeen) == 'object') ? text(lanSeen.zone) : '';
	let wanZone = (type(wanSeen) == 'object') ? text(wanSeen.zone) : '';

	if (!length(lanZone) || !length(wanZone)) {
		return {
			ok: false,
			same: false,
			src: lanZone,
			dest: wanZone,
			reason: sprintf('%s is in %s and %s is in %s, and a forwarding needs both',
				text(item.lan), length(lanZone) ? ('zone ' + lanZone) : 'no firewall zone',
				text(item.wan), length(wanZone) ? ('zone ' + wanZone) : 'no firewall zone')
		};
	}

	return { ok: true, same: lanZone == wanZone, src: lanZone, dest: wanZone, reason: '' };
};
