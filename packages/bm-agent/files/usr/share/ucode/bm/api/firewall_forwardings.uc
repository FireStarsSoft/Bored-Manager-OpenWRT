// `config forwarding`, and fw4's answer to the only question about one that
// matters: DOES IT RENDER? §4.11's second half.
//
// A forwarding section that fw4 skips is a section that covers nothing, and
// counting it as cover is the exact failure `bm-wanbind` 2.5.0 exists to have
// removed: the binding writes no path of its own, its row reads bound and
// verified, and fw4 lets no packet through (`bm/wanbind/ctl/prepare.uc:34-51`).
// So `rendered()` below is not a convenience - it is the whole file, and
// everything else here is the reading and writing around it.
//
// --------------------------------------------- fw4's four gates, in its order
//
// `parse_forwarding` (`firewall4-src/root/usr/share/ucode/fw4.uc:2236-2290`,
// the option spec at `:2237-2245`) applies them in this order, and so does
// `rendered`:
//
//   1. `enabled: [ "bool", "1" ]` (`:2238`). ABSENT MEANS ON - the default is
//      the string `"1"`, which `parse_opt` substitutes at `:1616` before
//      `parse_bool` ever sees it. An UNPARSABLE value is not "off": it is NaN
//      (`:1629-1632`), which `parse_options` turns into `false` (`:877-878`)
//      and `parse_forwarding` answers with "skipped due to invalid options"
//      (`:2247-2250`). A parsed `false` is the separate "is disabled" road at
//      `:2251-2254`. Either way nothing renders, which is why one boolean
//      answer is enough here and the distinction is only in the reason.
//   2. `src` and `dest` are REQUIRED zone references (`:2243-2244`). Absent is
//      NaN and the section goes (`:1611-1614`). `parse_zone_ref` (`:1067-1084`)
//      answers `{any:true}` for `*`, the zone for a name it finds among
//      `state.zones`, and NULL for a name it does not - which is NaN again. So
//      A FORWARDING NAMING A ZONE THAT DOES NOT RENDER IS DROPPED, and
//      `state.zones` holds only the zones `parse_zone` pushed (`:2233`), never
//      the disabled or invalid ones.
//   3. `family: [ "family" ]` (`:2241`). Absent leaves the key off `rv`
//      entirely (`:885`, `if (res != null)`), so `fwd.family` is null; a value
//      goes through `parse_family` and an unparsable one drops the section.
//   4. AND THE FAMILY IS INFERRED FROM BOTH ZONES. `parse_forwarding` runs
//      `infer_family(fwd.family, [fwd.src?.zone, "source zone", fwd.dest?.zone,
//      "destination zone"])` (`:2277-2280`), and `infer_family` (`:365-390`)
//      walks those two: a zone carrying `option family ipv6` when the
//      forwarding said nothing RAISES the result to 6, and a second zone
//      disagreeing with an already-set result returns a STRING, which
//      `:2282-2285` answers by skipping the section.
//
// SO A FORWARDING WITH NO `family` BETWEEN AN IPv6-ONLY ZONE IS NOT IPv4
// COVER, and `option family 'any'` does not protect it either: `parse_family`
// answers 0 for `any` (`:1057-1058`) and `infer_family`'s `if (!res)` at
// `:377` is TRUE for 0, so the zone's family is taken exactly as if the option
// had been absent. That is the branch a tidy reimplementation gets wrong, and
// it is asserted in the probe.
//
// AND THE TEST AT THE END IS THE TEMPLATE'S, not `family_is_ipv4`'s. `:362`
// does read `(x) => (!x.family || x.family == 4)`, and it is the shape of the
// falsy-or-4 test this file makes - but it is never applied to a forwarding:
// its only two call sites filter icmp types (`:2525`, `:2531`).
// `parse_forwarding` calls `add_rule(family, fwd)` unconditionally (`:2287`),
// and what confines the rendered rule to one family is the nfproto match the
// template emits for a non-zero `rule.family`
// (`firewall4-src/root/usr/share/firewall4/templates/rule.uc:1-2`). So 0 or
// null renders into both families - IPv4 among them - and 6 does not render
// into IPv4 at all.
//
// ------------------------------------------------------------- what is OURS
//
// §4.11 says `forwardings()` answers `{rows, pairs, foreign, legacy}`, and
// three of those four words are ownership. Ownership is not a fact about the
// router: `bmfwd`, `bmz_<n>`, `bmw_<id>` and the module's old SSH-written
// sections are naming rules belonging to `bm-pppoe-pool` and `bm-wanbind`
// (`bm/wanbind/model/forwardings.uc:210-221`), and §1.2 puts a feature's naming rules in
// its controller. So `forwardings(zones, classify)` takes the classifier as an
// argument (**recorded deviation from §4.11's `forwardings()`**): `classify`
// is called with a section name and answers `'ours'`, `'legacy'` or anything
// else for foreign. With no classifier every section is foreign, which is the
// answer for a caller that owns nothing. The callback is fenced here - §4's
// first convention holds for a caller's function as much as for a C module's.
//
// ------------------------------------------- what the fakes cannot prove (D47)
//
//   1. NOTHING RENDERS ANYTHING. `rendered()` says what fw4 WOULD do with a
//      section; no nft ruleset is built anywhere in this repository, and the
//      only evidence for any line of it is `fw4.uc` itself.
//   2. `setFlowOffload`'s REVERT IS A DECISION ABOUT A RELOAD THAT DID NOT
//      HAPPEN. The probe arms `api/shell`'s recorder with a non-zero status;
//      that a real fw4 refuses a flowtable ruleset on a kernel without
//      `kmod-nft-offload` is `bm/tune.uc:410-433`'s experience, not something
//      asserted here.
//   3. A COMMIT THAT LANDS IN THE FAKE IS NOT A FILE. `api/uci`'s own probe
//      owns libuci's loaded-package semantics (D47); this file only checks
//      that its writes read back through a fresh cursor.
// `packages/docs/layers.md#anchor:api-answers`: `rendered`/`flowOffload`/`flowOffloadHw` answer a value or null; `forwardings` never answers null for a zone-list-that-is-one, only for one that is not; the writes are `{ok,...}` shapes, never null, per the write rule.

import * as uci from 'bm.api.uci';
import { commit as commitFirewall } from 'bm.api.firewall';
import { fw4Bool, fw4Family } from 'bm.api.firewall_fw4';
import { err, notice } from 'bm.lib.log';
import { text } from 'bm.lib.uci_values';

const PKG = 'firewall';

/** fw4's `flow_offloading` lives on `config defaults` and defaults to `"0"`
 * (`fw4.uc:1972`). `flow_offloading_hw` is the second one and is READ here and
 * never written: not every target honours it, and on the ones that do it is a
 * choice rather than a fix (`bm/tune.uc:123-126`). */
const OFFLOAD = 'flow_offloading';
const OFFLOAD_HW = 'flow_offloading_hw';

/** §4's second convention: a policy refusal is a shape, never null. */
function refuse(why) {
	return { ok: false, reason: why };
}

/**
 * `infer_family` (`fw4.uc:365-390`), transcribed.
 *
 * `objects` is the two zone records, in fw4's order - source then
 * destination. Answers an int, or a STRING for the conflict fw4 answers by
 * dropping the section. The string's wording is not fw4's (its own carries a
 * `by` that is `obj.desc`, a key a zone does not have, `:379` and `:383-385`);
 * only the FACT of a string is transcribed, because that is what `:2282` tests
 * with `type(family) == "string"`.
 */
function inferFamily(want, list) {
	let res = want;

	for (let one in list) {
		if (type(one) != 'object' || !one.family || one.family == res)
			continue;

		if (!res) {
			res = one.family;
			continue;
		}

		return 'references IPv' + one.family + ' only but is restricted to IPv' + res;
	}

	return res;
}

/**
 * Would fw4 render this forwarding into IPv4? The header's four gates, in
 * order.
 *
 * `section` is the uci section as `api/uci` hands it over - `getAll`'s object,
 * or a `snapshot` section's `.options`. `srcZone`/`destZone` are the zone
 * records `api/firewall.zones()` answered for the names in `src` and `dest`,
 * or NULL for "fw4 has no such zone", which is what a name that is absent,
 * disabled or invalid resolves to. `'*'` needs no zone and is passed as null
 * too, so the caller does not have to invent a record for it.
 *
 * FALSE FOR EVERY ROAD FW4 DOES NOT TAKE, without distinguishing them: a
 * section that is disabled, invalid, IPv6-only or in conflict all cover
 * nothing, and a caller that treats "disabled" differently from "dropped" is a
 * caller writing a second forwarding over a slot fw4 has already claimed.
 */
export function rendered(section, srcZone, destZone) {
	if (type(section) != 'object')
		return false;

	let on = exists(section, 'enabled') ? fw4Bool(section.enabled) : true;

	if (on !== true)
		return false;

	let src = text(section.src);
	let dest = text(section.dest);

	if (!length(src) || !length(dest))
		return false;

	if ((src != '*' && type(srcZone) != 'object') ||
	    (dest != '*' && type(destZone) != 'object'))
		return false;

	let want = exists(section, 'family') ? fw4Family(section.family) : null;

	if (exists(section, 'family') && want === null)
		return false;

	let family = inferFamily(want, [
		(src != '*') ? srcZone : null,
		(dest != '*') ? destZone : null
	]);

	// A STRING is the conflict, and it is the ONLY drop test fw4 makes here
	// (`fw4.uc:2282-2285`, `if (type(family) == "string")`). Null is not a
	// failure: it is "nobody said", which `family_is_ipv4` (`:362`) reads as
	// IPv4 through `!x.family`. Testing for an int instead - the tidy-looking
	// guard - refuses every forwarding on a stock router, where neither the
	// section nor either zone carries a family at all.
	if (type(family) == 'string')
		return false;

	return (!family || family == 4);
};

/** The zone record for one `src`/`dest` name, or null for `*` and for a name
 * fw4 would not find. Only zones that RENDER are looked at, which is
 * `parse_zone_ref` reading `state.zones` (`fw4.uc:1074-1080`). */
function zoneNamed(list, want) {
	if (want == '*' || type(list) != 'array')
		return null;

	for (let one in list) {
		if (type(one) == 'object' && one.renders === true && one.name == want)
			return one;
	}

	return null;
}

/** The caller's classifier, fenced. Anything but `'ours'` or `'legacy'` -
 * including a classifier that raises - is foreign, which is the answer that
 * never sweeps somebody else's section. */
function classOf(classify, name) {
	if (type(classify) != 'function')
		return 'foreign';

	let said = null;

	try {
		said = classify(name);
	}
	catch (e) {
		err('firewall_forwardings: the caller\'s classifier did not answer for ' +
			sprintf('%J', name) + ' and the section is read as foreign: ' + e);
	}

	return (said == 'ours' || said == 'legacy') ? said : 'foreign';
}

/**
 * Every `config forwarding`, with fw4's verdict on each. `{rows, pairs,
 * foreign, legacy}`, or null.
 *
 * NULL FOR A ZONE LIST THAT IS NOT ONE, as well as for a
 * `/etc/config/firewall` that would not load - §4's second convention, and
 * both are "not read" rather than "nothing is there". Every `render` verdict
 * except a `*`-to-`*` one needs the zone records, so a caller that passed null
 * because `zones()` answered null - the natural call
 * `forwardings(firewall.zones(), classify)` on an unloadable package - used to
 * be told that no pair was covered at all, and would then write a second
 * forwarding over one that already exists.
 *
 * `rows` is every section in FILE ORDER, rendered or not, because a slot a
 * section claims stays claimed whatever fw4 does with it - handing its number
 * out again writes a second section over the first
 * (`bm/wanbind/model/forwardings.uc:320-323`).
 *
 * `pairs` is keyed `src + '|' + dest` and holds only sections that RENDER,
 * because the question `pairs` answers is "is this pair already covered". Ours
 * wins over legacy and legacy over foreign, in that order and for that reason:
 * a pair covered by one of our own numbered sections is a pair whose older
 * section can be swept, and a pair covered by a stranger is one nothing here
 * may touch.
 *
 * THE KEY IS LITERAL, AND A `*` IS NOT FOLDED INTO IT. A stock `* -> wan`
 * forwarding really does cover `lan -> wan` - `parse_forwarding` puts a `*`
 * source's accept in the generic `forward` chain (`fw4.uc:2265`), which the
 * template emits BEFORE the per-zone jump rules
 * (`firewall4-src/root/usr/share/firewall4/templates/ruleset.uc:142-144` against `firewall4-src/root/usr/share/firewall4/templates/ruleset.uc:145-147`) - but it is filed here
 * under `*|wan` and nowhere else. Folding it in would mean this layer
 * enumerating zone names into keys whose rows do not carry them, so a caller
 * that must not write a duplicate reads `rows` for a `*` on either side. The
 * cost of not folding is a redundant forwarding, never a hole: an unfolded
 * `*` makes `pairs` claim LESS cover than fw4 gives, and this file never
 * claims cover that is not there.
 */
export function forwardings(list, classify) {
	let snap = uci.snapshot(PKG);

	if (snap.read !== true || type(list) != 'array')
		return null;

	let rows = [];
	let pairs = {};
	let foreign = [];
	let legacy = [];

	for (let one in snap.sections) {
		if (one.type != 'forwarding')
			continue;

		let options = one.options;
		let src = text(options.src);
		let dest = text(options.dest);
		let owner = classOf(classify, one.name);

		let row = {
			section: one.name,
			index: one.index,
			src: src,
			dest: dest,
			owner: owner,
			render: rendered(options, zoneNamed(list, src), zoneNamed(list, dest))
		};

		push(rows, row);

		if (owner == 'foreign')
			push(foreign, row);
		else if (owner == 'legacy')
			push(legacy, row);
	}

	for (let want in [ 'ours', 'legacy', 'foreign' ]) {
		for (let row in rows) {
			let key = row.src + '|' + row.dest;

			if (row.owner == want && row.render === true && !exists(pairs, key))
				pairs[key] = row;
		}
	}

	return { rows: rows, pairs: pairs, foreign: foreign, legacy: legacy };
};

/**
 * The forwarding exists and points at this pair. `{ok, created, changed,
 * readBack}`, not committed - `commit()` is the caller's, for the reason
 * `api/firewall.ensureZone` gives.
 *
 * `src` and `dest` are the only options this call owns, so a `family` or an
 * `enabled` somebody else put on the section is left exactly where it is -
 * and, being left there, still decides whether fw4 renders it. A caller that
 * has just written a section reads `rendered()` back rather than assuming.
 */
export function ensureForwarding(name, src, dest) {
	if (!length(text(src)) || !length(text(dest)))
		return refuse('a forwarding needs a src and a dest zone name');

	let made = uci.ensureSection(PKG, name, 'forwarding');

	if (made.ok !== true)
		return made;

	let written = uci.writeOptions(PKG, name, { src: src, dest: dest }, [ 'src', 'dest' ]);

	if (written.ok !== true)
		return written;

	let back = uci.readBack(PKG, name);

	if (back === null || text(back.src) != src || text(back.dest) != dest)
		return refuse('the forwarding was written and read back as ' + sprintf('%J', back));

	return {
		ok: true,
		created: (made.created === true),
		changed: written.changed,
		readBack: back
	};
};

/** The whole section, gone. Read back through a fresh cursor, which for a
 * delete means the section is not there. */
export function removeForwarding(name) {
	let gone = uci.del(PKG, name, null);

	if (gone.ok !== true)
		return gone;

	let back = uci.readBack(PKG, name);

	if (back !== null)
		return refuse('the forwarding was deleted and read back as ' + sprintf('%J', back));

	return { ok: true, removed: true };
};

/** The `config defaults` section's name, or null when there is none. fw4 warns
 * about and IGNORES a second one (`fw4.uc:1943-1946`), so the FIRST in file
 * order is the one that decides. */
function defaultsSection(snap) {
	for (let one in snap.sections) {
		if (one.type == 'defaults')
			return one;
	}

	return null;
}

/**
 * Is fw4's software flow offload on? `true`, `false`, or null for "not read".
 *
 * Absent is FALSE, and that is fw4's own default rather than a guess: the
 * spec is `flow_offloading: [ "bool", "0" ]` (`fw4.uc:1972`). An UNPARSABLE
 * value answers null, because on that road fw4 does not merely ignore the
 * option - `parse_options` answers `false` and `parse_defaults` immediately
 * reads `defs.synflood_protect` off it (`:1978`), which on this build is
 * `Reference error: left-hand side expression is not an array or object`
 * (measured against the pinned ucode). The whole ruleset then fails to render,
 * so "is offload on" has no true answer and null is the honest one.
 */
export function flowOffload() {
	let snap = uci.snapshot(PKG);

	if (snap.read !== true)
		return null;

	let defaults = defaultsSection(snap);

	if (defaults === null)
		return false;

	if (!exists(defaults.options, OFFLOAD))
		return false;

	return fw4Bool(defaults.options[OFFLOAD]);
};

/** The hardware flag, read on the same terms and never written here. */
export function flowOffloadHw() {
	let snap = uci.snapshot(PKG);

	if (snap.read !== true)
		return null;

	let defaults = defaultsSection(snap);

	if (defaults === null || !exists(defaults.options, OFFLOAD_HW))
		return false;

	return fw4Bool(defaults.options[OFFLOAD_HW]);
};


/**
 * Turn software flow offload on or off. `{ok, value, previous, section,
 * reloadRequired, reason}` - NEVER `{reverted, reloaded}`, which is the shape
 * this answered before D80 and the shape the paragraph below describes only
 * as history.
 *
 * `bm/tune.uc:410-433` is why a caller must still act on the answer: fw4 can
 * refuse a ruleset it cannot render, the option is already committed by then,
 * and on a kernel with no flowtable that leaves a firewall which fails to
 * load at the NEXT BOOT - a router with no firewall at all - unless
 * something reloads to find out and puts the value back when it does.
 *
 * THIS FILE NO LONGER RELOADS OR REVERTS (D80). It used to: write, commit,
 * reload, and on a refusal put the old value back, commit and reload again -
 * four roads out, `reverted`/`reloaded` on the answer. Deciding a rollback
 * policy on the strength of a reload it just ran is exactly the coordination
 * edge `packages/docs/layers.md#anchor:api-independence` puts in `ctl`, not
 * `api`; it also could not be composed - a controller changing four settings
 * in one pass wanted ONE reload, and every old call brought its own.
 *
 * SO THE CALLER GETS EVERYTHING THE OLD ROLLBACK USED, and does the rollback
 * itself if fw4 refuses: `reloadRequired` says nothing has rebuilt the
 * ruleset with this value yet; `previous` is what the option held before -
 * `null` when it was ABSENT, which is not `!on` and is the distinction a
 * naive put-back would lose; `section` is where to write it back, so the
 * caller need not look it up again. Putting it back is one more
 * `setFlowOffload(previous === '1')`; reloading is `procd.service('firewall',
 * 'reload')`. Both are the controller's now, and both are one line there.
 */
export function setFlowOffload(on) {
	if (type(on) != 'bool')
		return refuse('setFlowOffload takes a boolean');

	let snap = uci.snapshot(PKG);

	if (snap.read !== true)
		return refuse('/etc/config/firewall would not load, so flow offload was not written');

	let defaults = defaultsSection(snap);

	if (defaults === null)
		return refuse('there is no firewall defaults section, so flow offload has nowhere to go');

	let section = defaults.name;
	let was = exists(defaults.options, OFFLOAD) ? defaults.options[OFFLOAD] : null;
	let written = uci.writeOptions(PKG, section, { flow_offloading: on ? '1' : '0' }, [ OFFLOAD ]);

	if (written.ok !== true)
		return written;

	let saved = commitFirewall();

	if (saved.ok !== true)
		return refuse('the firewall configuration would not commit, so flow offload is unchanged on disk');

	// THE RELOAD, AND THE DECISION TO PUT THE VALUE BACK, LEFT THIS FILE.
	//
	// What used to be here was: reload fw4, and if fw4 refused the ruleset, write
	// the old value back and reload again. That is three OpenWrt subsystems in one
	// call with a rollback policy between them, and
	// `packages/docs/layers.md#anchor:api-independence` puts it in `ctl`: an api
	// file talks to its own primitive and says what remains. It also could not be
	// composed - a controller changing four settings wanted ONE reload, and every
	// call brought its own.
	//
	// So the caller gets everything the old rollback used, and does the rollback
	// itself if fw4 refuses:
	//   `reloadRequired`  nothing has rebuilt the ruleset with this value yet
	//   `previous`        what the option held before, read off the snapshot -
	//                     `null` when it was ABSENT, which is not the same as
	//                     `!on` and is the distinction the old put-back got right
	//   `section`         where to write it back, so the caller need not look
	//
	// Putting it back is one more `setFlowOffload(previous === '1')`, or a
	// `writeOptions` of `previous`; reloading is `procd.service('firewall',
	// 'reload')`. Both are the controller's, and both are one line there.
	return {
		ok: true,
		value: on,
		previous: was,
		section: section,
		reloadRequired: true,
		reason: null
	};
};

/** `/etc/config/firewall`, saved deltas and all, into the file - the same call
 * `api/firewall.commit()` makes, offered here so a caller writing forwardings
 * does not have to import both halves. */
export function commit() {
	return commitFirewall();
};

// `reload()` IS GONE (D80). It forwarded to `api/firewall.reload()`, which
// forwarded to `api/procd`; two files of hops to reach a primitive neither of
// them owns. A caller that has just written a forwarding reloads with
// `procd.service('firewall', 'reload')`, behind its own coalescer if it wants
// one - and it usually does, because a zone edit and a forwarding edit in one
// pass are one rebuild, which is a batching decision and therefore a
// controller's.
