// dnsmasq's own two lease roads: the file it writes, and the hotplug call it
// makes. §4.12's `leases`, `LeaseSet` and `leaseEvent`, `bm/wanbind/leases.uc`
// ported.
//
// WHY THIS IS NOT IN `api/dnsmasq.uc`. That file whole measured 321 code lines
// against an api ceiling of 300 after this round's repairs, and the seam it is
// cut along was already there: everything left in `dnsmasq.uc` is a reading of
// `/etc/config/dhcp` and `/var/etc`, and everything here is a reading of
// dnsmasq's own output. Nothing here touches uci or procd, and the only thing
// it needs from the other half is a PATH, handed in - which is why `leases()`
// stays over there (it is `fromFile(leaseFile())`) and this file has no idea
// where the lease file is. `api/proc_links.uc` was cut off `api/proc.uc` for
// the same reason and says so in `packages/docs/architecture.md`; §4.12's names are
// unchanged and `bm.api.dnsmasq` still exports every one of them (D50).
//
// THREE THINGS HERE ARE EASY TO GET WRONG.
//
// 1. AN UNREADABLE LEASE FILE IS `null`, NEVER AN EMPTY SET, and the promise
//    is exactly that and no more. §4's second convention exists for this row
//    above all others: dnsmasq truncates and rewrites its lease file, and it is
//    briefly absent across a restart. A caller handed `{}` unbinds every client
//    on the LAN because a file was missing for a tenth of a second
//    (`bm/wanbind/leases.uc:57-61` in its own words, carried through
//    unchanged). But a file caught MID-REWRITE - open, zero bytes so far, or
//    three of two hundred rows written - reads back as a string and answers a
//    PARTIAL LeaseSet, because there is nothing in the bytes to say the writer
//    had not finished: `fromFile` guards `type(raw) != 'string'` and every
//    other outcome builds a set. So a caller must not read "absent from this
//    set" as "this client has gone"; departure is the hook's `remove`
//    (`leaseEvent`), not a row's absence from one read. Closing that needs a
//    `stat` either side and a rule for what to do when the two disagree, and
//    that decision is §4.12's rather than this file's.
//
// 2. THE TIE RULE IS "THE LATER LINE WINS", and the original's own spelling
//    hides it. `leases.uc:90` is
//
//        if (previous && (rank < previousRank || (rank == previousRank && order < previous.order)))
//
//    where `order` is incremented only on an ACCEPTED row (`:101`), so at every
//    later line `order` is strictly greater than any `previous.order` and the
//    second clause is unreachable. Written as `rank < previousRank` alone the
//    behaviour is identical and the rule is legible.
//
//    AND THE ONE CASE THE TWO SPELLINGS DIFFER ON IS THE EXACT-EXPIRY TIE,
//    which is worth saying precisely because this comment used to claim more.
//    A naive `rank <= previousRank` does NOT invert a renewal: a renewal's rank
//    is strictly greater, so both spellings take the later row. What `<=`
//    changes is two rows for one MAC carrying the SAME expiry - dnsmasq
//    rewriting the file mid-renewal is how that arises - where `<` keeps the
//    later line and `<=` keeps the earlier one. The later line is the answer,
//    because the file is written top to bottom and the last thing written is
//    the most recent thing known.
//
// 3. THE MAC GRAMMAR WIDENED WITH [B3], which a reader diffing this against
//    `leases.uc` should not read as a bug. `leases.uc:23`, `:29-35` refuses
//    anything but `^[0-9a-f]{2}(:[0-9a-f]{2}){5}$` after `lc`+`trim`;
//    `bm/lib/mac.uc:62-69` replaces `-` with `:` first, so an upper-case or
//    dash-spelled MAC in a lease row is now accepted where it used to be
//    dropped. dnsmasq does not write either spelling, so nothing on a router
//    changes; it is a difference in what the two readers REFUSE, and the port
//    is otherwise behaviour-preserving.
//
// WHAT NO PROBE OF THIS FILE CAN PROVE (the D47 rule).
//
//   - THE NATIVE ARM IS DRIVEN, BUT AGAINST A UCODE TWIN. There is no `bmfast`
//     shared object in this repository and there will not be one before M10
//     (`api/fast.uc:46-54`), so what a probe reaches is
//     `packages/ci/fakes/bmfast.uc` handed over through `fast.attach({bmfast})`.
//     That proves the switch, the per-function guard and the four-method handle
//     check; it proves nothing about a real `.so` - that `dlopen` finds it, that
//     its `version()` answers a ucode object, or that its handles survive being
//     called ten thousand times.
//   - THE TWO ROADS OF THIS SEAM DO AGREE, and this paragraph used to say the
//     opposite. It reported, as OPEN, that `fakes/bmfast.uc`'s LeaseSet
//     satisfied section 4.12's four method names and answered something else at
//     all four - a `{rows, offset, total}` envelope from `page`, a `get` that
//     lower-cased without widening a dash-spelled MAC, a `byIp` that looked up
//     any string, and a `limit` of zero that limited nothing. **T22 reported it,
//     T20's file was repaired, and this header was not.** Checked by opening the
//     fake rather than by trusting either text: `page` answers
//     `slice(inOrder, from, from + count)` - the rows themselves - and `[]` for
//     a limit of zero or less, with a negative offset clamped to the start
//     (`packages/ci/fakes/bmfast.uc:1058-1066`); `get` reads its argument
//     through a `normalize` that widens a dash (`:1036-1040`, and `:887-891`
//     for the port of `bm/lib/mac.uc`); `byIp` refuses a string that is not an
//     address (`:1042-1050`). The fake's own header records the old shape in
//     the PAST tense. **Four citations in the version of this paragraph that
//     claimed otherwise had also slid off their subject** - `:783-793`,
//     `:805-815`, `:816-834` and `:827-828` all land in the fake's LinkSet, in
//     `links()` and `sumByPrefix`, not in its LeaseSet at all. Found by a T30
//     critic; `packages/docs/architecture.md` reported the same drift about this file from
//     the other side, and both are corrected together.
//
//     What is still true, and is the part worth keeping: `acceleratedSet` below
//     can only ask a handle whether a method EXISTS, never what it will return.
//     Agreement today is a fact about a fake that was read; it is not a
//     guarantee about a `.so` nobody has loaded.
//
// NO NETLINK, NO `/proc` AND NO uci HERE. The lease file is dnsmasq's own; the
// path it lives at is `api/dnsmasq.leaseFile()`'s uci read and is handed in.
// `packages/docs/layers.md#anchor:api-answers`: `fromFile`/`leaseEvent` answer a value or null - no refusal, there is nothing here to decline.

import { readText } from 'bm.api.fs';
import * as fast from 'bm.api.fast';
import { normalizeMac } from 'bm.lib.mac';
import { validIp } from 'bm.lib.ipv4';
import { matchText as match, splitText as split } from 'bm.lib.pattern';
import { number, text } from 'bm.lib.uci_values';
import { notice } from 'bm.lib.log';

const DIGITS = /^[0-9]+$/;

/** dnsmasq's own record of the name, cut where `leases.uc:96` cuts it. */
const HOST_MAX = 253;

/** What the CLIENT said its name was, cut where `leases.uc:133` cuts it - a
 * different number for a different provenance, and §4.12 names this one. */
const EVENT_HOST_MAX = 63;

/** `openwrt-src/package/network/services/dnsmasq/files/dhcp-script.sh:27-42` sends exactly these three (`add`, `del` -> `remove`,
 * `old` -> `update`); the `arp-add`/`arp-del` pair goes to the `neigh` object
 * and never reaches a dhcp hook. */
const ACTIONS = [ 'add', 'update', 'remove' ];

/** `0` in the expiry column is "never", which outranks every real expiry
 * rather than sorting below it: a static lease is the most current thing
 * there is. `leases.uc:85-87`. */
const NEVER = 0x7fffffff;
/** The comparable expiry: `leases.uc:87`'s `NEVER` for a static lease. */
function rankOf(expires) {
	return (expires == 0) ? NEVER : expires;
}

/**
 * The set §4.12 names, over rows this file has already decided.
 *
 * `page(offset, limit)` CLAMPS A NEGATIVE OFFSET TO ZERO rather than handing
 * it to `slice`, where a negative offset counts from the END of the array
 * (`ucode-src/lib.c:1690-1694`, `slice([1,2,3], -1) // [3]`). A caller that
 * arrived at `-1` by subtracting two counts would otherwise be handed the last
 * page and no indication that it had asked for something impossible.
 *
 * `byIp` IS BUILT SECOND AND WINS ON THE LATER MAC. Two live leases on one
 * address is not a state dnsmasq should produce and this file has no basis for
 * choosing between them; what it must not do is answer a row that is not in
 * the set. So the index is built from the winning rows only, in the set's own
 * order, and the tie is stated rather than left for a reader to work out.
 *
 * `byIp`'s `validIp` GUARD CANNOT CHANGE AN ANSWER and is kept for the reader
 * rather than for the lookup. Every row was filtered through `validIp` before
 * it reached `byAddr` (`leases()` below drops a row whose third column is not
 * an address), so no key in the index can fail the test and `exists()` alone
 * already answers null for a string that is not an address. Deleting the guard
 * is unobservable through this seam - stated so that nobody writes an assertion
 * that claims to hold it, which is what the probe used to do.
 */
function leaseSet(rows) {
	let byMac = {};
	let byAddr = {};

	for (let one in rows) {
		byMac[one.mac] = one;
		byAddr[one.ip] = one;
	}

	return {
		count: () => length(rows),

		get: (mac) => {
			let key = normalizeMac(mac);

			return (length(key) && exists(byMac, key)) ? byMac[key] : null;
		},

		byIp: (ip) => {
			let key = text(ip);

			return (validIp(key) && exists(byAddr, key)) ? byAddr[key] : null;
		},

		page: (offset, limit) => {
			let from = number(offset, 0);
			let count = number(limit, 0);

			if (from < 0)
				from = 0;

			return (count > 0) ? slice(rows, from, from + count) : [];
		}
	};
}

/**
 * `bmfast`'s own LeaseSet when there is one, null otherwise.
 *
 * The FUNCTION is asked for rather than the module, and then the handle is
 * asked for all four of its methods, because a `bmfast` of a different vintage
 * may answer some of the seam and not all of it - and half a backend is a
 * router this file cannot describe. `api/rtnl.native` applies the first half of
 * the same rule (`api/rtnl.uc:119-126`); the second is here because this seam
 * hands back an object with methods rather than plain data, so "it answered" is
 * not the same as "it answered something callable".
 */
function acceleratedSet(path) {
	let got = fast.load();

	if (got.available !== true || type(got.mod) != 'object' || type(got.mod.leases) != 'function')
		return null;

	let handle = null;

	try {
		handle = got.mod.leases(path);
	}
	catch (e) {
		notice('dnsmasq: bmfast.leases(' + path + ') raised, so the ucode reader is used: ' + e);

		return null;
	}

	if (type(handle) != 'object')
		return null;

	for (let name in [ 'count', 'get', 'byIp', 'page' ]) {
		if (type(handle[name]) != 'function') {
			notice('dnsmasq: bmfast.leases answered a handle with no ' + name + '(), so the ucode reader is used');

			return null;
		}
	}

	return handle;
}

/**
 * Every lease in `path`, newest wins per MAC - or null. §4.12's `leases` row,
 * `leases.uc:62-105` ported; `api/dnsmasq.leases()` merges the configured
 * files through `fromFiles()` below.
 *
 * NULL IS THE WHOLE POINT (header note 1): a file that would not read is "no
 * information", never "nobody is here" - and note 1 is also where the limit of
 * that promise is written down, because a file caught mid-rewrite reads and
 * answers a partial set.
 *
 * THE TIE RULE AND THE MAC GRAMMAR are header notes 2 and 3. Both are places
 * where this port and `leases.uc` can be read as disagreeing and do not.
 *
 * ROW ORDER IS THE MAC, ASCENDING, AND NOT FILE ORDER. dnsmasq rewrites its
 * lease file whole, so the position of a row in it is not a property of the
 * client at all - it moves on every renewal. Paging over file order would mean
 * `page(0, 50)` and `page(50, 50)`, read a second apart, could show one client
 * twice and miss another entirely. The MAC is the one key on this set that a
 * rewrite cannot move, so it is the one the pages are cut along.
 * `packages/ci/fakes/bmfast.uc:775-781` orders its own LeaseSet the same way -
 * the ROWS, and only the rows. That does NOT make the two roads swappable, and
 * an earlier draft of this sentence said it did in the same file whose header
 * lists four ways they differ; one shared ordering is the necessary half of a
 * seam, not the whole of one.
 */
export function fromFile(path) {
	let native = acceleratedSet(path);

	if (native !== null)
		return native;

	let raw = readText(path, null);

	if (type(raw) != 'string')
		return null;

	let held = {};

	for (let line in split(raw, '\n')) {
		let fields = split(trim(line), /[ \t]+/);

		if (length(fields) < 4)
			continue;

		let mac = normalizeMac(fields[1]);

		if (!length(mac) || !validIp(fields[2]) || !match(fields[0], DIGITS))
			continue;

		let expires = int(fields[0]);

		if (exists(held, mac) && rankOf(expires) < rankOf(held[mac].expires))
			continue;

		held[mac] = { mac: mac, ip: fields[2], expires: expires,
			host: (fields[3] == '*') ? '' : substr(fields[3], 0, HOST_MAX) };
	}

	let rows = [];

	for (let mac in sort(keys(held)))
		push(rows, held[mac]);

	return leaseSet(rows);
};

/**
 * One hook call, normalised, or null. §4.12's `leaseEvent` row,
 * `leases.uc:116-136` ported onto `bm.lib.mac`/`bm.lib.ipv4` [B3].
 *
 * `remove` carries no address worth keeping - dnsmasq sends the one being
 * released - so it comes through as a MAC and an action and nothing else. What
 * happens next is a controller's decision, not this file's.
 *
 * THE HOSTNAME IS WHATEVER THE CLIENT SAID IT WAS. `openwrt-src/package/network/services/dnsmasq/files/dhcp-script.sh:30` passes
 * `$4` through untouched, and `/etc/hotplug.d/dhcp/30-bm-wanbind` builds its
 * ubus call with jshn for exactly that reason. It is cut to 63 here and
 * nothing is ever decided from it; it is there so a person reading a table
 * knows whose laptop this is.
 */
export function leaseEvent(args) {
	if (type(args) != 'object')
		return null;

	let mac = normalizeMac(args.mac);

	if (!length(mac))
		return null;

	let action = text(args.action);

	if (!(action in ACTIONS))
		return null;

	return { action: action, mac: mac,
		ip: validIp(args.ip) ? text(args.ip) : '',
		host: substr(text(args.host), 0, EVENT_HOST_MAX) };
};

/** Read distinct paths in configuration order, retaining the single-file
 * native handle. Unknown paths or any unread source return null. Across files
 * the newest lease wins per MAC; equal expiry uses the later configured file,
 * matching the existing later-row tie rule. This does not change MAC identity. */
export function fromFiles(paths) {
	if (type(paths) != 'array') return null;
	let unique = [], seen = {};
	for (let path in paths) {
		if (type(path) != 'string' || !length(path)) return null;
		if (!exists(seen, path)) { push(unique, path); seen[path] = true; }
	}
	if (length(unique) == 1) return fromFile(unique[0]);
	let held = {};
	for (let path in unique) {
		let set = fromFile(path);
		if (set === null) return null;
		for (let one in set.page(0, set.count())) {
			if (!exists(held, one.mac) || rankOf(one.expires) >= rankOf(held[one.mac].expires))
				held[one.mac] = one;
		}
	}
	let rows = [];
	for (let mac in sort(keys(held))) push(rows, held[mac]);
	return leaseSet(rows);
};
