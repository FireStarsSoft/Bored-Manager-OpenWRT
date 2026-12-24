// Taking a forwarding away, which is the half that has to be careful.
//
// Writing one is idempotent - a pair that is already forwarded is left alone -
// and getting it wrong costs a duplicate section. Removing one is not: a
// section deleted while it is the only thing letting a pair of zones talk is
// traffic that stops, on a router where every row still reads bound. So every
// removal below is conditional on something ELSE still covering the pair, and
// the conditions are the whole of this file.
//
// ONE READ OF /etc/config/firewall FOR BOTH QUESTIONS. The binding half's cover
// and the instances' numbered sets are two readings of one file, and they used
// to be two walks of it - the second one taken only when there was a legacy
// section to weigh, which made the cost depend on what the router happened to
// hold. `ctl/prepare.sections()` is read once here and handed to both.

import { err } from 'bm.lib.log';
import { arrayOr, objectOr } from 'bm.lib.uci_values';

import * as fwd from 'bm.wanbind.model.forwardings';
import * as prep from 'bm.wanbind.ctl.prepare';
import * as inst from 'bm.wanbind.ctl.prepare_instance';

/**
 * Every forwarding this package owns that nothing needs any more.
 *
 * `wanted` is keyed by *pair of zones* - `fwd.pairKey(src, dest)` - and not by
 * binding id, because a forwarding is a pair and five hundred bindings across
 * one pair need one section. A pair is in it while any usable, switched-on row
 * of the pass still crosses it; a binding refused for a bad priority claims
 * nothing, and its pair is kept only if another binding also crosses it.
 *
 * Three kinds of section are reached, and the difference is the whole safety of
 * this function. A numbered `bmz_N` goes when its pair is unwanted, or when a
 * second one covers a pair the first already does. A `bmd_<id>` from before the
 * pairs were numbered goes when its pair is unwanted, or once a numbered section
 * has taken it over. And a `bm[fd]<slot>_<n>` written over SSH by a module older
 * than 3.4.0 goes once anything else on this router covers the same pair -
 * another of ours, an instance's, or somebody else's, because while that section
 * is there the traffic it permits is permitted and the duplicate changes
 * nothing. A forwarding this package did not write is never removed.
 *
 * One reload for however many are removed, and none at all when none are - a
 * sweep that reloaded fw4 on a settled router every thirty seconds would cost
 * more than everything else this daemon does put together.
 */
export function sweep(wanted) {
	let want = objectOr(wanted);
	let read = prep.sections();

	// Nothing is removed on a file that would not load. It would remove nothing
	// anyway - there are no rows to walk - but saying so is the difference
	// between a sweep that found nothing to do and one that could not look.
	if (read.read !== true) {
		err('/etc/config/firewall could not be read, so no forwarding was swept - what is on the router is unknown, and deleting on an unknown is how a pair of zones stops talking');
		return 0;
	}

	let present = prep.forwardings(read.rows);
	let removed = 0;

	let uci = prep.openConfig();

	if (!uci)
		return 0;

	// Only over `rows`, and that is the whole of what keeps somebody else's
	// forwarding safe. A section this package did not name never enters `rows`
	// at all - it is collected into `foreign` and folded into `pairs` so the
	// pair reads as covered - so nothing below has to ask whose a section is.
	// Guarding it here as well would be a condition that reads as load-bearing
	// and decides nothing.
	//
	// The pairs still covered by one of our own sections when this sweep is
	// over, which is what a legacy section is allowed to be removed against.
	// Built from the rows that survive rather than from `pairs`, because a pair
	// whose only row is being deleted here is not covered by anything a moment
	// later - and taking the old section away as well would be this sweep
	// closing a path with both hands.
	let covered = {};

	for (let one in present.rows) {
		let key = fwd.pairKey(one.src, one.dest);
		let chosen = present.pairs[key];
		let drop = false;

		if (one.slot >= 0) {
			// A numbered section for a pair nothing wants, or a second one for
			// a pair another section already covers - which is what a migration
			// interrupted half way through leaves behind.
			drop = (want[key] !== true) || (chosen && chosen.section != one.section);
		}
		else {
			// One of the old per-binding sections. It goes when nothing wants
			// the pair any more, or when a numbered section has taken it over -
			// and not before, because until then it is the only thing letting
			// that traffic through.
			drop = (want[key] !== true) || (chosen != null && chosen.legacy !== true);
		}

		if (!drop) {
			// Cover, not merely presence. An unrendered row of ours survives this
			// sweep - its pair is wanted and nothing rendered covers it - and
			// counted here it authorised deleting the legacy section that was the
			// only thing fw4 was actually rendering for that pair.
			if (one.render === true)
				covered[key] = true;

			continue;
		}

		uci.delete('firewall', one.section);
		removed++;
	}

	// And the sections a Bored Manager module older than 3.4.0 wrote over SSH,
	// once one of ours carries the same pair of zones.
	//
	// That test is the whole safety of it: while the two overlap, one of them
	// going changes nothing, and without it an upgrade that had not yet written
	// its own forwardings would take the traffic down between the two zones.
	// Done here rather than in a sweeper of its own - there was one, `sweepLegacy`,
	// which walked the wrong object, was never called from anywhere, and could
	// not have worked if it had been: it looked for a row of ours covering the
	// pair, and while the legacy section was read as cover this daemon never
	// wrote one. An instance's forwardings count as cover too, and are read off
	// the same walk of the file the rows came from.
	if (length(present.legacy)) {
		let mine = inst.instanceForwardings(read.rows);

		for (let id in mine) {
			for (let one in mine[id]) {
				if (one.render === true)
					covered[fwd.pairKey(one.src, one.dest)] = true;
			}
		}

		// And a pair somebody else forwards, which is the case that actually
		// happens. A stock OpenWrt router ships a `lan -> wan` forwarding, and the
		// module older than 3.4.0 wrote its `bmd<slot>_<n>` from the LAN's zone to
		// the WAN's zone without asking whether anything covered it - so the
		// legacy sections a real router carries are exactly the ones whose pair a
		// foreign section already covers, and this half writes no `bmz_N` for a
		// covered pair. Counting only our own rows, the sweep waited for a row
		// that is never written and removed nothing, ever: the same "read as
		// cover, so nothing of ours appears, so nothing is swept" chain this
		// release moved off the legacy branch and onto the foreign one.
		//
		// Safe for the same reason our own rows are: this sweep does not touch a
		// foreign section, so while it is there the traffic it permits is
		// permitted, and taking the duplicate away changes nothing.
		for (let one in arrayOr(present.foreign))
			covered[fwd.pairKey(one.src, one.dest)] = true;

		for (let one in present.legacy) {
			if (covered[fwd.pairKey(one.src, one.dest)] !== true)
				continue;

			uci.delete('firewall', one.section);
			removed++;
		}
	}

	if (!removed)
		return 0;

	if (!uci.commit('firewall')) {
		err('firewall forwardings this daemon no longer needs could not be removed');
		return 0;
	}

	if (!prep.reloadFirewall())
		err('firewall forwardings were removed and fw4 was not reloaded, so they are still in force');

	return removed;
};

/**
 * The same for instances, whose forwardings come in numbered sets.
 *
 * `keep` is the instance ids that still exist. Everything else this package
 * wrote a `bmw_<id>_<n>` for is withdrawn, in one reload rather than one apiece.
 *
 * NOTHING CALLS THIS TODAY, and that is stated rather than tidied away: the
 * instance half withdraws its own set when an instance is deleted
 * (`ctl/instance_set.uc` reaches `withdrawInstance` directly), so the only work left for
 * a sweeper is an id that vanished without going through that road - a
 * /etc/config/bm_wanbind restored from a backup, or a section removed by hand.
 * It is ported with the rest and given a probe here, because a verb with no
 * caller and no test is one nobody would notice had stopped answering.
 */
export function sweepInstances(keep) {
	let kept = objectOr(keep);
	let removed = 0;

	for (let id in inst.instanceForwardings()) {
		if (kept[id] !== true)
			removed = removed + inst.withdrawInstance(id, { defer: true });
	}

	if (removed)
		prep.reloadFirewall();

	return removed;
};
