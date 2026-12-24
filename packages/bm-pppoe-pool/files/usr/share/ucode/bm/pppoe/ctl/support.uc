import { readText, writeAtomic } from 'bm.api.fs';
import { commit, invalidate, open } from 'bm.api.uci';
import * as support from 'bm.ctl.support';
import { isRefusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { sectionFor } from 'bm.model.pool_naming';
import { interfaceOptions } from 'bm.pppoe.model.desired';

const STAGED = '/tmp/.uci/';

/** The delta file of one package as it stands. Read before the first write of
 * an attempt, it is what `abandon` puts back. */
export function staged(pkg) {
	return readText(STAGED + pkg) ?? '';
};

/**
 * A write that was refused, or whose commit was: the delta file goes back to
 * what it was before the first write.
 *
 * Every write before a commit is a saved delta record in `/tmp/.uci`. One left
 * there is written by the next commit of that package by anybody - this daemon,
 * bm-wanbind's forwardings, a CLI `uci commit` - after this one has said it was
 * not. `before` is the file as it stood before the first write, one per
 * package, so a `uci set` somebody has not committed is kept.
 *
 * NOT `api/uci.revert`: libuci answers OK for a delta file with a line it
 * cannot parse and empties nothing, and a restore behind a revert that did
 * work can still fail, with somebody else's edits already gone. One rename
 * does both or neither. After a commit that did not land it only puts back:
 * `api/uci.commit` has thrown the package's records away by then. A file that
 * stands as it did is left alone: a pass refused at its first write may find no
 * /tmp/.uci to write into, and has nothing to take back.
 *
 * What another process does between the two is not seen: an edit staged then
 * goes with ours, an edit committed then is staged again, and a commit made
 * then has already written ours to /etc/config.
 *
 * `changed` says that edits of this attempt are still staged. With nothing
 * staged at all none of them are: only the edits of others are missing then.
 */
export function abandon(pkg, before, why) {
	let undone = staged(pkg) == before || !isRefusal(writeAtomic(STAGED + pkg, before, 0o600));

	invalidate(pkg);

	return { ok: false, changed: !undone && length(staged(pkg)) > 0, reason: why + (undone
		? '; the edits of this attempt were taken back'
		: sprintf('; %s%s COULD NOT BE PUT BACK AS IT WAS - `uci changes %s` shows what is staged now', STAGED, pkg, pkg)) };
};

/**
 * The sections named in `gone` go and `rows` are written, in one commit. `rows`
 * are sections as `api/uci.snapshot` or a cursor's walk had them; without any
 * this only removes. `{ ok }`, or `abandon`'s refusal with `why` in it.
 */
export function rewrite(pkg, gone, rows, why) {
	let before = staged(pkg);
	let cur = open();

	if (cur === null)
		return abandon(pkg, before, why);

	try {
		for (let name in gone)
			cur.delete(pkg, name);

		for (let row in rows) {
			cur.set(pkg, row.name, row.type);

			for (let option in row.options) {
				if (substr(option, 0, 1) != '.')
					cur.set(pkg, row.name, option, row.options[option]);
			}
		}

		if (cur.save(pkg) === true && !isRefusal(commit(pkg)))
			return { ok: true };
	}
	catch (e) {
		err(why + ': ' + e);
	}

	return abandon(pkg, before, why);
};

/** The end of a reason that leaves a record and its interfaces saying different
 * things. `way` is what ends that. */
export function until(way) {
	return sprintf(' - until you %s, the reloads of every pool may be held back', way);
};

/** `rewrite` for what a refused step had taken or written over, answered as the
 * end of that step's reason: nothing when it is back, and `until` when not. */
export function putBack(pkg, gone, rows, what, way) {
	let back = rewrite(pkg, gone, rows, what + ' could not be put back');

	return back.ok ? '' : '; ' + back.reason + until(way);
};

/** Project the network sections a pool edit replaces and return support warnings. */
export function forecast(one, previous) {
	let changes = {};
	if (type(previous) == 'object') {
		for (let member in previous.members) changes[sectionFor(previous.prefix, member.vlan)] = null;
	}
	for (let member in one.members) {
		changes[sectionFor(one.prefix, member.vlan)] = {
			type: 'interface', options: interfaceOptions(one, member)
		};
	}
	return support.findings({ network: changes }, null);
};

/** Append warnings to an accepted pool check without changing admission. */
export function checked(verdict, one, previous) {
	if (verdict.ok)
		for (let row in forecast(one, previous)) push(verdict.findings, row);
	return verdict;
};
