// Two hundred bindings in one commit, and the same in reverse.
//
// T61, out of `service.uc`. Everything one entry does is `ctl/bind`'s - the
// plan, the write, the read-back, the collateral pass and the rollback are
// imported rather than repeated - and what is here is the BATCH: one cursor,
// one commit, one read of the file afterwards, and one pass at the end.
//
// WHY A BATCH AT ALL. The module used to write these sections itself over SSH;
// handing them over means five hundred sections that each need reading back,
// and five hundred separate `bind` calls would be five hundred commits to
// flash and five hundred full passes over the same band. Two hundred is the
// limit: one callback, one commit of about forty kilobytes, and one pass.
//
// THE RESTORE LOOP IS ROUND BY ROUND, AND THAT IS NOT AN OPTIMISATION. One
// restore changes the file the next judgement is made against: `putBack` edits
// in place, so a restored section keeps its position, and file order is what
// the reader settles a contested priority or address by. A batch that asked
// the question once would answer `ok:true` for an entry the file had already
// refused - which the module's handover takes as the router's own read-back.
//
// BOTH BATCHES ARM A GUARD SINCE T63 (O109), through `ctl/bind.guardFor` for the
// reason written there. What is refused before anything is armed is the shape of
// the call - an empty list, a list over the limit - and nothing per entry: a
// batch with one bad entry still writes the good ones, so no entry's refusal is
// a refusal of the call.

import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import { refusedBeforeGuard, withGuardAsync, wouldArm } from 'bm.ctl.guarded';

import * as cfg from 'bm.wanbind.ctl.config';
import * as planModel from 'bm.wanbind.model.bind_plan';

import * as prep from 'bm.wanbind.ctl.prepare';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as direct from 'bm.wanbind.ctl.direct';
import * as bindCtl from 'bm.wanbind.ctl.bind';

const PACKAGE = 'bm_wanbind';

/** What a UCI section may be called, as `bm.wanbind.model.bind_plan` settles
 * it - the one reading of the name, shared with `bind` and with the reader
 * that refuses a section this package could not address. */
const SECTION_NAME = planModel.SECTION_NAME;

/**
 * How many bindings one `bind_many` may carry.
 *
 * Not a ubus limit - the reply is nowhere near the message ceiling at this
 * size - but a limit on one synchronous callback: two hundred sections is a
 * commit of about forty kilobytes and a read-back of the whole file, and a
 * daemon inside that callback is answering nothing else. The module sends five
 * hundred bindings as three calls, which is three commits rather than five
 * hundred.
 */
const BIND_MANY_LIMIT = 200;

/** How long a request that asked for a pass "soon" waits for company, as the
 * sentences below quote it to a caller. The window itself is
 * `bm.wanbind.ctl.pass`'s. */
const PASS_COALESCE_MS = 2000;

/** See `ctl/bind.uc`: not `bm.lib.uci_values.text`, which trims. */
function text(value) {
	return type(value) == 'string' ? value : '';
}

/** A UCI cursor, or null. */
function openConfig() {
	return prep.openConfig();
}

/** Ask for a pass shortly, and fold this request into any already asked for. */
function passSoon(reason) {
	return passCtl.soon(reason);
}

/**
 * Two hundred bindings, one commit, one pass.
 *
 * What this is for is the module handing over the bindings it used to write
 * itself: five hundred sections that each need reading back, and five hundred
 * separate `bind` calls would be five hundred commits to flash and five hundred
 * full passes over the same band. Two hundred is the batch: one callback, one
 * commit of about forty kilobytes, and one pass at the end of it.
 */
function writeMany(args) {
	let list = (type(args.bindings) == 'array') ? args.bindings : [];

	if (!length(list))
		return { ok: false, reason: 'send bindings: a list of the same fields bind takes' };

	if (length(list) > BIND_MANY_LIMIT) {
		return {
			ok: false,
			reason: sprintf('bind_many takes at most %d bindings in one call and this one carries %d. Send it in batches: each batch is one commit and one pass',
				BIND_MANY_LIMIT, length(list))
		};
	}

	let snap = cfg.snapshot();
	let live = wansCtl.dumpNow();
	let ctx = {
		snap: snap,
		live: live,
		view: (live === null) ? null : lanCtl.classify(live, lanCtl.statements(null)),
		claimed: {},
		targets: {},
		ids: {},
		taken: {}
	};

	let uci = openConfig();

	if (!uci)
		return { ok: false, reason: 'nothing was written: /etc/config could not be opened' };

	// The same pre-write reading `bind` takes, for the same reason: after the
	// commit there is no way left to tell a section this batch broke from one
	// that arrived broken.
	let before = bindCtl.refusalsOf(snap);

	let specs = [];
	let results = [];

	for (let one in list) {
		let entry = (type(one) == 'object') ? one : {};
		let planned = bindCtl.bindPlan(entry, ctx);

		if (!planned.ok) {
			push(results, { id: trim(text(entry.id)), ok: false, pref: 0, table: 0, reason: planned.reason });
			continue;
		}

		bindCtl.writeBindSection(uci, planned.spec);
		push(specs, planned.spec);
		push(results, { id: planned.spec.id, ok: true, pref: planned.spec.pref, table: planned.spec.table, reason: '' });
	}

	if (length(specs) && uci.commit(PACKAGE) === null)
		return { ok: false, reason: 'the bindings would not commit to /etc/config/bm_wanbind; the file may be read-only or the overlay full' };

	// One read of the file for the whole batch, and every section in it put
	// through exactly the checks a section typed in by hand goes through. One
	// that does not survive them is put back the way it was found rather than
	// left half-written.
	snap = cfg.snapshot();

	// Which entry took which bystander off the router, worked out once for the
	// whole batch and before anything is put back. A section already in the file
	// can lose its priority or its address to an entry in here without that
	// entry's own read-back noticing a thing - `readDirect` puts the reason on
	// the later section - and a batch of five hundred is where that is least
	// likely to be spotted by hand.
	let mine = {};
	for (let spec in specs)
		mine[spec.id] = true;

	// One spec per id, so a victim's blame can be turned back into the entry that
	// has to be put back.
	let byId = {};
	for (let spec in specs)
		byId[spec.id] = spec;

	// Every entry to put back, and why - round by round, because one restore
	// changes the file the next judgement is made against.
	//
	// TWO questions, and they are asked in the SAME loop. `collateral` names
	// bystanders only: it skips every id in `mine`. But a restore refuses an entry
	// of this batch exactly as easily as it refuses a standing binding, because
	// `putBack` edits in place - a restored section keeps its position, and file
	// order is what `readDirect` settles a contested priority or address by, so a
	// section put back is earlier in the file than every section this batch
	// appended. Asked last instead of in the loop, the final wave of restores went
	// unjudged: an entry it had refused on disk was still answered `ok: true`,
	// which the module's handover takes as the router's own read-back - so it
	// counted the write, forgot the record, and left the binding inert on a router
	// nothing was going to write a rule for.
	//
	// `readDirect` also records only the FIRST collision it finds on a section and
	// tests the priority before the address, so when two entries of one batch each
	// break the same standing binding - one taking its number, one taking its
	// address - the reader blames only the first. Put that one back and the victim
	// is still refused, now for the other.
	//
	// Bounded, and provably: only an id of this batch is ever added to `undone`
	// (a victim's `blame` is queued only when it is one of ours), every round that
	// does not break adds at least one, and a round that adds nothing breaks. So at
	// most `length(specs)` rounds discover something, and one more commits the last
	// of them - which is exactly `round <= length(specs)`. Restoring cannot cycle:
	// every put-back returns a section to what it held before the call, and what
	// the router held before the call read clean, so the worst fixed point is the
	// whole batch undone.
	let undone = {};
	let queue = [];
	let restored = false;

	for (let round = 0; round <= length(specs); round++) {
		if (length(queue)) {
			let back = openConfig();

			if (!back) {
				err('bind_many: /etc/config could not be re-opened, so the refused sections were left exactly as they are; check /etc/config/bm_wanbind by hand');
				break;
			}

			for (let spec in queue) {
				if (!bindCtl.putBack(back, spec.id, spec.previousRaw)) {
					err('binding ' + spec.id + ': the section that was there had no type, so it could not be put back; check /etc/config/bm_wanbind by hand');
				}
			}

			if (back.commit(PACKAGE) === null) {
				err('bind_many: the refused writes could not be undone; check /etc/config/bm_wanbind by hand');
				break;
			}

			// And a section that has been put back is no longer one of this
			// batch's writes. It is the router's own binding, exactly as it stood
			// before the call - a bystander - so it comes out of the set
			// `collateral` is told to ignore.
			//
			// Both walks were blind to it while it stayed in. `putBack` restores
			// IN PLACE, so a restored section keeps its old position, which can be
			// LATER in the file than a sibling of this batch that is itself an
			// edit of an earlier section; `readDirect` awards the contested number
			// to the earlier one and refuses the restored one. The specs walk
			// skips it because it is in `undone`, and `collateral` skipped it
			// because it was in `mine` - so a binding that was working before the
			// call was left refused on disk, lost its rule at the next pass, and
			// the only sentence the caller got named the section that had
			// displaced it in the FIRST round, which by then had nothing to do
			// with it. Both single paths, `bind` and `bind_check`, refuse the very
			// same write.
			for (let spec in queue)
				delete mine[spec.id];

			restored = true;
			snap = cfg.snapshot();
		}

		queue = [];

		// A section that is not in this batch and stopped reading while this batch
		// was writing.
		for (let victim in bindCtl.collateral(before, snap, mine)) {
			// Nobody named: not a collision, so not this call's doing. Every
			// other shape below is.
			if (!length(victim.blame)) {
				err(sprintf('binding %s stopped reading while bind_many was writing, and not because of it: %s',
					victim.id, victim.reason));
				continue;
			}

			// Written by this call and not yet put back: put that one back.
			if (exists(mine, victim.blame)) {
				if (exists(undone, victim.blame))
					continue;

				undone[victim.blame] = sprintf('it would have taken binding %s off the router, and left it with no rule after the next pass. %s',
					victim.id, victim.reason);

				push(queue, byId[victim.blame]);
				continue;
			}

			// Named, and not one of the sections this call is still holding: the
			// claimant was REVIVED by this call. `readDirect` registers neither
			// claim for a section it refuses, so one that was already refused
			// before the call was holding nothing at all, and a third binding was
			// reading precisely because of that. Free the number or the address
			// it had lost - which an ordinary edit of the section that beat it
			// does - and it comes alive, takes the claim, and puts the third
			// binding out. Read as absolution, this branch logged "and not
			// because of it" about the one thing the call had just done, put
			// nothing back, and answered ok.
			//
			// Which of these writes freed that key is recorded nowhere, so the
			// call is put back rather than guessed at: that returns the file to a
			// state every section read in, it is what the single `bind` does with
			// the same fact, and it is the only answer here that does not end
			// with a working binding off the router under a receipt saying the
			// call succeeded.
			let swept = false;

			for (let spec in specs) {
				if (exists(undone, spec.id))
					continue;

				undone[spec.id] = sprintf('it was put back: this call would have brought %s back into force, which takes binding %s off the router and leaves it with no rule after the next pass. %s',
					victim.blame, victim.id, victim.reason);

				push(queue, spec);
				swept = true;
			}

			// Nothing left to put back and the section is still out. The file is
			// already back to what it held before the call, so this is not the
			// call's to undo any further - but it is not "not because of it"
			// either, and a person reading the log has to be able to tell those
			// apart.
			if (!swept) {
				err(sprintf('binding %s is refused and everything bind_many wrote has already been put back, so %s came back into force some other way; check /etc/config/bm_wanbind by hand: %s',
					victim.id, victim.blame, victim.reason));
			}
		}

		// And an entry of this batch that stopped reading - because its own write
		// was refused, or because a restore in an earlier round took the number or
		// the address back off it.
		for (let spec in specs) {
			if (exists(undone, spec.id))
				continue;

			let again = bindCtl.configuredBinding(spec.id, snap);

			if (again && !again.reason)
				continue;

			let why = again
				? again.reason
				: 'the binding was written but cannot be read back out of /etc/config/bm_wanbind';

			undone[spec.id] = restored
				? sprintf('%s. This was written, and then stopped reading when the refused entries in the same call were put back', why)
				: why;

			push(queue, spec);
		}

		if (!length(queue))
			break;
	}

	// What the router holds now: every entry the rounds above refused, whether the
	// reader blamed it for a bystander or a restore took its number back.
	for (let row in results) {
		if (row.ok && exists(undone, row.id)) {
			row.ok = false;
			row.reason = undone[row.id];
		}
	}

	let written = 0;

	for (let row in results) {
		if (row.ok)
			written++;
	}

	let due = passSoon('bind_many');

	notice(sprintf('%d binding(s) written in one call, %d refused; a pass is due in %ds',
		written, length(results) - written, PASS_COALESCE_MS / 1000));

	return {
		ok: true,
		written: written,
		refused: length(results) - written,
		pending: true,
		due: due,
		results: results
	};
}

/** The same in reverse: a list of names off the router in one commit. */
function removeMany(args) {
	let list = (type(args.ids) == 'array') ? args.ids : [];

	if (!length(list))
		return { ok: false, reason: 'send ids: the section names to remove' };

	if (length(list) > BIND_MANY_LIMIT) {
		return {
			ok: false,
			reason: sprintf('unbind_many takes at most %d ids in one call and this one carries %d. Send it in batches: each batch is one commit and one pass',
				BIND_MANY_LIMIT, length(list))
		};
	}

	let snap = cfg.snapshot();
	let uci = openConfig();

	if (!uci)
		return { ok: false, reason: 'nothing was removed: /etc/config could not be opened' };

	let results = [];
	let removed = 0;

	for (let one in list) {
		let id = trim(text(one));

		if (!length(id) || !match(id, SECTION_NAME)) {
			push(results, { id: id, ok: false, reason: 'that is not a section name' });
			continue;
		}

		if (bindCtl.configuredBinding(id, snap) == null) {
			push(results, { id: id, ok: false, reason: sprintf('no binding called %s in /etc/config/bm_wanbind', id) });
			continue;
		}

		uci.delete(PACKAGE, id);

		// Out of the index the DHCP hook reads before the pass rather than
		// after it, exactly as `unbind` does: between the two, a lease event
		// for one of these addresses would still find a binding to move.
		direct.forget(id);

		push(results, { id: id, ok: true, reason: '' });
		removed++;
	}

	if (removed && uci.commit(PACKAGE) === null)
		return { ok: false, reason: 'the sections would not be removed from /etc/config/bm_wanbind' };

	let due = passSoon('unbind_many');

	notice(sprintf('%d binding(s) removed in one call; the pass that takes their rules off is due in %ds',
		removed, PASS_COALESCE_MS / 1000));

	return { ok: true, removed: removed, pending: true, due: due, results: results };
}

/** Why a batch cannot be taken at all, from its shape alone - or null. */
function shapeRefusal(list, verb, noun) {
	if (!length(list))
		return (verb == 'bind_many')
			? 'send bindings: a list of the same fields bind takes'
			: 'send ids: the section names to remove';

	if (length(list) > BIND_MANY_LIMIT) {
		return sprintf('%s takes at most %d %s in one call and this one carries %d. Send it in batches: each batch is one commit and one pass',
			verb, BIND_MANY_LIMIT, noun, length(list));
	}

	return null;
}

/** `bind_many`, under the guard. */
export function bindMany(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};

	// The shape first and the policy after: a batch refused for its size is
	// refused having opened nothing at all, `/etc/config/bm_agent` included.
	let no = shapeRefusal((type(sent.bindings) == 'array') ? sent.bindings : [], 'bind_many', 'bindings');

	if (no)
		return refusedBeforeGuard(no, null, done);

	let arms = wouldArm(sent.guard);

	return withGuardAsync(bindCtl.guardFor(sent, arms), 'bind_many', () => writeMany(sent), caller, done);
};

/** `unbind_many`, under the guard. */
export function unbindMany(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};

	// The shape first and the policy after: a batch refused for its size is
	// refused having opened nothing at all, `/etc/config/bm_agent` included.
	let no = shapeRefusal((type(sent.ids) == 'array') ? sent.ids : [], 'unbind_many', 'ids');

	if (no)
		return refusedBeforeGuard(no, null, done);

	let arms = wouldArm(sent.guard);

	return withGuardAsync(bindCtl.guardFor(sent, arms), 'unbind_many', () => removeMany(sent), caller, done);
};

/**
 * Take a binding off the router: the section, and then a pass to clear up.
 *
 * The order is the opposite of `bmwan instance delete`, and the difference is
 * worth being explicit about because getting it wrong on the other half strands
 * rules. An instance's rules are found by the priority range written in its own
 * section, so deleting the section first loses the only description of what to
 * remove. A binding's rule is not: the pass owns the whole direct band, works
 * out what should be in it from the sections that are there, and removes
 * everything in it that nothing asked for. Deleting the section is therefore
 * how the rule is described as unwanted, and the pass immediately afterwards is
 * what carries it out - rule, firewall forwarding and all.
 *
 * The one gap is a binding whose priority was written outside the band by hand.
 * The pass does not sweep out there, so the rule stays; that is reported rather
 * than papered over, because the alternative is deleting a rule at a number
 * this daemon has no claim to.
 */
