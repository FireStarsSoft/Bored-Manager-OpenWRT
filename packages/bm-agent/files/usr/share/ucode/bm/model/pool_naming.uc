// Everything a PPPoE pool's name decides, in one place.
//
// A pool is a prefix and a list of VLANs, and from those two the router
// derives a section name, a kernel device, a macvlan, a MAC, a Host-Uniq, a
// routing table and a member record - none of which is stored anywhere. That
// is deliberate and it is what makes this file load-bearing: nothing is
// written down, so every reader has to derive the same answer or it is
// looking at a different session.
//
// TWO PACKAGES DERIVED THEM SEPARATELY, and the header of the second one says
// why: `wanbind/pools.uc:15-18` - "ucode resolves imports at load, so this
// package may not import `bm.pppoe.*` at all: that would make bm-pppoe-pool a
// hard dependency of a daemon that works perfectly well without it. So the
// naming rules the pool owns are spelled again here". The reasoning was
// right and the conclusion is now avoidable: this file ships in **bm-agent**,
// which both daemons already depend on unconditionally
// (`packages/bm-wanbind/Makefile:36`, `packages/bm-pppoe-pool/Makefile:35`),
// so bm-wanbind can read the rule without gaining a dependency on the pool.
//
// WHAT THE RESPELLING COST, in the words of the file that found it
// (`wanbind/pools.uc`, named not lined - no surviving copy carries this passage): "Four digits go up to 9999 and a VLAN stops at
// 4094, so `f05500` was nobody's member to the pool daemon and pool f0's VLAN
// 5500 to this - and the table it derived, 15500, sits outside the window
// `windows()` reserves, so the two functions in this file disagreed about one
// interface: `memberOf` said it belonged to a pool and `inWindow` said its
// number was free for the next WAN." That is the whole argument for this
// file, made by the bug rather than by anybody's preference.
//
// ONE DIFFERENCE BETWEEN THE TWO SPELLINGS IS KEPT, and it is the safer half:
// `pppoe/config.uc:296-298` guards `type(name) != 'string'` and
// `wanbind/pools.uc:90` does not, so a null section name raised there and
// answered null here. Null wins.
//
// WHO STILL SPELLS IT SOMEWHERE ELSE. `pppoe/config.uc` and
// `wanbind/pools.uc` keep their exports, now as one-line shims onto this file
// - their callers and their probes are unchanged, and they retire at T51 and
// T66 [F31]. `wanbind/wans.uc carrierMatches` likewise, until T54.

import { text, number } from 'bm.lib.uci_values';
import { fnv1a } from 'bm.lib.mac';
import { matchText as match } from 'bm.lib.pattern';

/** The highest VLAN 802.1Q has, and the lowest a tag can be. VLAN 0 means
 * untagged, which is a member like any other here. */
const VLAN_MAX = 4094;

// One to four digits. ucode builds no regex at run time, so the naming rule is
// this constant plus the string arithmetic in `vlanOfSection`.
const TAIL = /^[0-9]{1,4}$/;

/**
 * The MAC a member dials with when the pool says `mac_mode auto`.
 *
 * `pppoe/config.uc:208-222`. `02:` is locally administered and unicast. The
 * next three octets hash the carrier's own MAC and the pool id, so two pools
 * on one carrier differ and one pool re-created after a reboot does not. The
 * last two are the VLAN, so every member of a pool differs. Deterministic, so
 * it is never stored: the reconciler recomputes it and always lands on the
 * same answer.
 *
 * The hash is `bm.lib.mac.fnv1a` and not a second copy of it (§5.1).
 */
export function macFor(carrierMac, poolId, vlan) {
	let hash = fnv1a(lc(text(carrierMac)) + '|' + poolId);
	let tag = number(vlan, 0);

	return sprintf('02:%02x:%02x:%02x:%02x:%02x',
		(hash >> 16) & 0xff, (hash >> 8) & 0xff, hash & 0xff,
		(tag >> 8) & 0xff, tag & 0xff);
};

/** Pool prefix + VLAN -> the interface section: `fpt` + 101 -> `fpt101`.
 * `pppoe/config.uc:224-227`. */
export function sectionFor(prefix, vlan) {
	return sprintf('%s%d', prefix, vlan);
};

/** The kernel device pppd creates for that section.
 * `pppoe/config.uc:229-232`. */
export function netdevFor(prefix, vlan) {
	return 'pppoe-' + sectionFor(prefix, vlan);
};

/** The `config device` section for a tagged member. VLAN 0 has none.
 * `pppoe/config.uc:234-237`. */
export function deviceSection(poolId, vlan) {
	return sprintf('bmd_%s_%d', poolId, vlan);
};

/** What the member dials over: `eth4.101`, or the bare carrier for VLAN 0.
 * `pppoe/config.uc:239-242`. */
export function deviceFor(carrier, vlan) {
	return (vlan >= 1 && vlan <= VLAN_MAX) ? sprintf('%s.%d', carrier, vlan) : carrier;
};

/** The macvlan a direct-mode member rides when the pool derives MACs.
 * `pppoe/config.uc:244-247`. */
export function directDeviceFor(carrier, slot) {
	return sprintf('%sm%d', carrier, slot);
};

/**
 * What a member dials over, whichever carrier mode the pool runs. The one
 * spelling both reconcilers, the session rows and the carrier list quote.
 * `pppoe/config.uc:249-262`.
 *
 * `vlan` mode: the tagged device, or the bare carrier for VLAN 0. `direct`
 * mode: one macvlan per slot when mac_mode derives MACs, the bare carrier
 * itself when the slots share the carrier's own MAC.
 */
export function memberDeviceFor(one, vlan) {
	if (one.carrierMode == 'direct')
		return one.macMode == 'auto' ? directDeviceFor(one.carrier, vlan) : one.carrier;

	return deviceFor(one.carrier, vlan);
};

/**
 * The Host-Uniq a direct-mode member dials with: hex, unique per slot.
 * `pppoe/config.uc:264-283`.
 *
 * Direct-mode sessions may share one MAC on one wire, and the Host-Uniq tag
 * is what lets each pppd pick its own PADO out of the broadcast replies. A
 * base the user set is kept and a two-byte slot suffix appended; an empty
 * base derives from the pool id. Deterministic, so it is never stored.
 */
export function hostUniqFor(base, poolId, slot) {
	let stem = lc(text(base));

	if (length(stem))
		return stem + sprintf('%04x', slot);

	let raw = sprintf('%s:%d', poolId, slot);
	let out = '';

	for (let i = 0; i < length(raw); i++)
		out += sprintf('%02x', ord(raw, i));

	return out;
};

/** The member record section in bm_pppoe: `<pool>_<vlan>`.
 * `pppoe/config.uc:285-288`. */
export function memberSection(poolId, vlan) {
	return sprintf('%s_%d', poolId, vlan);
};

/** Routing table and metric, one per member: base + VLAN.
 * `pppoe/config.uc:290-293`. */
export function tableFor(tableBase, vlan) {
	return tableBase + vlan;
};

/**
 * The VLAN a section name encodes for this prefix, or null when the name is
 * not one of ours. `pppoe/config.uc:295-320`, with `wanbind/pools.uc:89-107`'s
 * bound folded in - the two disagreed about `f05500` and this is the answer
 * both of them meant.
 *
 * String arithmetic rather than a built regex, because ucode compiles a regex
 * literal when the constant is built and has no way to make one at run time
 * out of a prefix somebody configured.
 */
export function vlanOfSection(prefix, name) {
	if (type(name) != 'string' || length(name) <= length(prefix))
		return null;

	if (substr(name, 0, length(prefix)) != prefix)
		return null;

	let tail = substr(name, length(prefix));

	if (!match(tail, TAIL))
		return null;

	// `fpt0101` is not VLAN 101: a leading zero would let two spellings name
	// one VLAN, and the writer never produces one.
	if (length(tail) > 1 && substr(tail, 0, 1) == '0')
		return null;

	let vlan = int(tail);

	return (vlan >= 0 && vlan <= VLAN_MAX) ? vlan : null;
};

/**
 * Which pool an interface section belongs to, or null.
 * `wanbind/pools.uc:94-101`.
 *
 * Longest prefix wins. Two pools may be configured as `f0` and `f01`, and
 * `f011` is a legal member name for either - VLAN 11 of the first or VLAN 1
 * of the second. The pool daemon refuses that arrangement, but a router can
 * be in it while somebody is halfway through fixing it, and answering
 * "whichever came first in the file" would put a WAN in the wrong pool's
 * window.
 *
 * Answers `{pool, vlan, table}`, the table being `tableFor(base, vlan)` - the
 * same arithmetic the pool itself uses, rather than a second copy of it.
 */
export function memberOf(pools, name) {
	let best = null;
	let bestVlan = 0;

	for (let one in (type(pools) == 'array') ? pools : []) {
		let vlan = vlanOfSection(one.prefix, text(name));

		if (vlan === null)
			continue;

		if (best == null || length(one.prefix) > length(best.prefix)) {
			best = one;
			bestVlan = vlan;
		}
	}

	if (best == null)
		return null;

	// `number(base, 0)` and not `tables.tableBaseOf`: that one defaults an
	// absent WAN band to 9000, which is right for the binder and wrong here -
	// a pool with no table base owns table 0 + vlan, not 9000 + vlan, and
	// silently moving it would be this file inventing a window.
	return { pool: best, vlan: bestVlan, table: tableFor(number(best.tableBase, 0), bestVlan) };
};

/**
 * `eth1` matches `eth1` and every VLAN of it - and every macvlan slot on it.
 * `wanbind/wans.uc:251-273`.
 *
 * The tagged form is the one everybody thinks of, and it was the only one
 * this knew. A PPPoE pool in direct carrier mode rides one macvlan per
 * member, named `eth4m1`, `eth4m2` and so on - so an instance configured with
 * `carrier eth4` on such a pool matched not one of its sessions and handed
 * out an empty pool, on a router where every WAN was up and dialled. The
 * suffix is checked for digits rather than accepted whole, or `eth4mesh`
 * would be a slot of `eth4`.
 */
export function carrierMatches(device, carrier) {
	if (device == carrier || substr(device, 0, length(carrier) + 1) == (carrier + '.'))
		return true;

	if (substr(device, 0, length(carrier) + 1) != (carrier + 'm'))
		return false;

	return (match(substr(device, length(carrier) + 1), /^[0-9]+$/) != null);
};
