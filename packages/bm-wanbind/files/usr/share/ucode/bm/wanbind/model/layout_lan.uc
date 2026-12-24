// Which of this router's own LANs an address is behind, and the sentence that
// says so.
//
// Split from the classifier next door because it asks a different question of
// the same answer. `model/layout.uc` decides what each interface IS; this
// decides where ONE ADDRESS SITS among them, and it is the half a binding's
// firewall path is written from. Keeping them apart also keeps each under the
// model ceiling, which the 755-line file they came out of was not.
//
// `prefixOf` is `bm.lib.ipv4.prefixOf` and is not copied here: T11 lifted this
// package's copy into the lib verbatim (`lib/ipv4.uc:186-190` cites
// `bm/wanbind/layout.uc:637-641`), so importing it is how the one that stayed behind stops
// being a second copy.
//
// `contains` is the lib's too, and unlike the rest of that arithmetic it is not
// a behaviour change here. The lib's trims both arguments where the old copy
// read them raw - but every `cidr` reaching this file is `sprintf` output from
// `weigh()` and every address has been through `text()` already, so the two
// answer the same on every input that gets this far. Said out loud because the
// same sentence would be FALSE about `network()` next door, where it is a
// change and is asserted as one.

import { arrayOr, objectOr, text } from 'bm.lib.uci_values';
import { contains, prefixOf } from 'bm.lib.ipv4';

/** "a", "a and b", "a, b and c" - evidence read as one sentence. */
export function clauses(parts) {
	let list = arrayOr(parts);

	if (length(list) < 2)
		return length(list) ? '' + list[0] : '';

	let head = [];
	for (let i = 0; i < length(list) - 1; i++)
		push(head, list[i]);

	return join(', ', head) + ' and ' + list[length(list) - 1];
};

/**
 * Which of this router's own LANs an address sits on, and how sure that is.
 *
 * A binding's firewall path is written from the zone of the LAN the address is
 * behind, so this is the question that decides whether a binding forwards at
 * all. It was asked of the operator - a field on a form, empty by default - and
 * every binding the app created left it empty, so every one of them got its rule
 * and no forwarding: bound, verified, green, and dropped by fw4 with nothing on
 * any surface saying so.
 *
 * `kind` is five answers rather than a name and a null, because the four ways
 * of not knowing call for four different sentences:
 *
 * - `lan` - one of this router's LANs carries the subnet. The ordinary case.
 * - `unclear` - only an interface the classifier could not place carries it.
 *   Usable, and worth saying out loud: if that interface is really a way out,
 *   the forwarding is written from the wrong zone.
 * - `ambiguous` - two LANs carry it with the same prefix length. Not guessed.
 *   A forwarding written from one LAN's zone when the device is on the other is
 *   a device with no path at all, which is the failure this exists to prevent.
 * - `uplink` - the only interface carrying it is one of this router's ways out.
 *   An address there is not behind the router.
 * - `none` - no interface on the router carries it.
 *
 * Longest prefix wins, the way the kernel would choose: a /25 carved out of a
 * /24 is the more specific statement about where that address lives.
 *
 * Pure, and takes the classified view rather than fetching one, so a probe can
 * hand it a router written down and check every branch.
 */
export function lanFor(view, ip) {
	let verdicts = objectOr(objectOr(view).byName);
	let out = { kind: 'none', verdict: null, matches: [], uplinks: [], lans: [] };
	let address = text(ip);

	if (!length(address))
		return out;

	let lans = [];
	let unclear = [];

	for (let name in sort(keys(verdicts))) {
		let one = verdicts[name];

		if (type(one) != 'object')
			continue;

		let cidr = text(one.cidr);

		// A LAN with no address is not a network anything can reach, but it is
		// still worth listing: the sentence about an address that fits nowhere
		// names the subnets that were looked in, and an operator reading it
		// needs to see the LAN that has none.
		if (one.role == 'lan')
			push(out.lans, one);

		if (!length(cidr) || !contains(cidr, address))
			continue;

		if (one.role == 'lan')
			push(lans, one);
		else if (one.role == 'unclear')
			push(unclear, one);
		else
			push(out.uplinks, one);
	}

	let pool = length(lans) ? lans : unclear;

	if (!length(pool)) {
		out.kind = length(out.uplinks) ? 'uplink' : 'none';
		return out;
	}

	out.matches = sort(pool, (a, b) => prefixOf(b.cidr) - prefixOf(a.cidr));

	// Two networks of the same width both holding the address. One of them is
	// wrong and nothing here can say which.
	if (length(out.matches) > 1 && prefixOf(out.matches[0].cidr) == prefixOf(out.matches[1].cidr)) {
		out.kind = 'ambiguous';
		return out;
	}

	out.verdict = out.matches[0];
	out.kind = out.verdict.role;

	return out;
};
