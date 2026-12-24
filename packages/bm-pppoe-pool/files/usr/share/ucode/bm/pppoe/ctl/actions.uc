// up, down, redial, enable and disable, on the sections a pool owns.
//
// ONLY THE SECTIONS A POOL OWNS. A ubus call naming an arbitrary interface must
// not become a way to take this router's own WAN down, so every name is looked
// up in `ctl/live`'s section index before anything happens to it and one that
// is not a pool member is dropped on the floor. That is the whole security
// argument of this file, and it is one lookup rather than a walk of every
// pool's member list.
//
// A POOL BY NAME, WHICH IS WHAT EVERY SURFACE ACTUALLY ASKS FOR. `{ id: 'fpt' }`
// means "every section of that pool"; spelled as a list of five hundred section
// names, the list had to be complete and current or the answer was silently
// partial. A list given BESIDE an id is filtered by it, and the names that did
// not belong come back in `skipped` rather than being acted on quietly.
//
// THIS VERB NEVER ARMS A GUARD, and that is a requirement rather than an
// oversight (§11 T49, §5.2). `enable` and `disable` do write configuration -
// `option auto '0'` on a network section - but §5.2's arming list is closed and
// this is not on it: a countdown that rolled back "disable" would re-dial
// sessions somebody has just taken down, on a router they are standing in front
// of. `packages/ci/probes/pppoe/ctl_actions.uc` asserts the absence directly,
// by counting `guard_arm` calls on the fake bus across every action.
//
// WHAT ENABLE AND DISABLE DO BEYOND THE WRITE. Disable takes the session down
// now rather than at the reload; enable dials now rather than waiting for
// netifd to notice. Then a network reload is owed (coalesced by `ctl/pools`)
// and `ctl/live` re-reads `option auto` off the disk, so the row a page draws
// says `autostart: false` without waiting for the next config pass.

import { down as netifdDown, up as netifdUp } from 'bm.api.netifd';
import { text } from 'bm.lib.uci_values';
import * as ceilings from 'bm.model.ceilings';

import * as live from 'bm.pppoe.ctl.live';
import * as pools from 'bm.pppoe.ctl.pools';
import * as network from 'bm.pppoe.ctl.network';

/** The five words this verb takes, in the order the CLI prints them. */
const ACTIONS = [ 'up', 'down', 'redial', 'enable', 'disable' ];

// A pool holds at most `MEMBER_MAX` members, so "every section in one pool"
// always fits in one call - which is why the cap is that number and not one of
// its own. `pppoe/service.uc:196` read it off `ROW_LIMIT`, the same 500.
const SECTION_MAX = ceilings.MEMBER_MAX;

/** The named sections of one pool, or a refusal naming the pool. Sets `skipped`
 * to whatever was asked for and is not the pool's. */
function ofPool(poolId, names, skipped) {
	let st = live.poolState(poolId);

	if (!st)
		return { ok: false, reason: sprintf('no pool called %s', poolId) };

	if (!length(names)) {
		let all = [];

		for (let section in keys(st.written))
			push(all, section);

		return { ok: true, names: sort(all) };
	}

	let kept = [];

	for (let name in names) {
		if (exists(st.written, name))
			push(kept, name);
		else
			push(skipped, name);
	}

	if (!length(kept))
		return { ok: false, reason: sprintf('none of those sections belong to pool %s', poolId), skipped: skipped };

	return { ok: true, names: kept };
};

/** `sections` names the owned members attempted, including partial failures.
 * A timeout can mean a request ran but its acknowledgement was lost; it does
 * not justify either a success reply or an automatic retry. */
function answer(what, poolId, done, skipped, failed, persisted) {
	let reply = { ok: !length(failed), action: what, pool: poolId, sections: done, skipped: skipped };

	if (length(failed))
		reply.reason = (persisted ? 'configuration was saved and a network reload was requested. ' : '') +
			'the router did not acknowledge: ' + join(', ', failed) +
			'. Some requests may already have taken effect; refresh session status before retrying.';

	return reply;
};

/** `ok` confirms acknowledgement of every request, not an established PPP
 * session. Session status remains the source of the eventual state. */
export function run(args) {
	let what = text(args.action);

	if (!(what in ACTIONS))
		return { ok: false, reason: 'the action has to be up, down, redial, enable or disable' };

	let names = type(args.sections) == 'array' ? args.sections : [];
	let poolId = text(args.id);
	let skipped = [];

	if (length(poolId)) {
		let picked = ofPool(poolId, names, skipped);

		if (!picked.ok)
			return picked;

		names = picked.names;
	}

	if (!length(names))
		return { ok: false, reason: 'name at least one section, or a pool' };

	if (length(names) > SECTION_MAX)
		return { ok: false, reason: sprintf('at most %d sections in one call', SECTION_MAX) };

	let done = [];

	for (let name in names) {
		// One lookup rather than a walk of every pool's member list.
		if (!live.ownerOf(name))
			continue;

		push(done, name);
	}

	if (!length(done))
		return { ok: false, reason: 'none of those sections belong to a pool on this router' };

	let failed = [];

	if (what == 'enable' || what == 'disable') {
		let set = network.setAutostart(done, what == 'enable');

		if (!set.ok)
			return set;

		for (let name in done) {
			let accepted = what == 'enable' ? netifdUp(name) : netifdDown(name);

			if (!accepted)
				push(failed, name + (what == 'enable' ? ' (up)' : ' (down)'));
		}

		pools.reloadSoon();
		live.rescanWritten();

		return answer(what, poolId, done, skipped, failed, true);
	}

	for (let name in done) {
		if (what == 'down' || what == 'redial') {
			if (!netifdDown(name)) {
				push(failed, name + ' (down)');
				continue;
			}
		}
		if ((what == 'up' || what == 'redial') && !netifdUp(name))
			push(failed, name + ' (up)');
	}

	return answer(what, poolId, done, skipped, failed, false);
};
