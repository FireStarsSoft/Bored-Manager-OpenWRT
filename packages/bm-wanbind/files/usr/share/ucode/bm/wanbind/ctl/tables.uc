// The one place `option ip4table` is written, and the one place its effect is
// read back.
//
// There were two writers. `prepare.ensureWanTable` wrote it for a binding and
// for every WAN in an instance's pool; `service.writeWanTable` wrote it for
// `bind`. They did not agree: one read `pools.memberOf` first and the other did
// not, so the two halves of one package answered differently about one
// interface - `bind` said "f0102 takes table 10102 from pool f0" and wrote
// nothing, while an instance preparing the same session wrote 8000-something
// into a section the pool owns and reloaded netifd, which the pool's next pass
// overwrote and reloaded again. Two writers, two numbers, one interface.
//
// T56 had already taken the arithmetic away from both of them - which number to
// give a WAN is `bm.model.tables.freeTable`, and `check-layering.mjs` refuses a
// second copy of that scan. What was left was the WRITE, and the write is where
// the disagreement lived, because the write is what reads the file first and
// decides whether there is anything to do at all. So it is here, once.
//
// WHAT THE NOTIFY STREAM DOES NOT CARRY [N2]
//
// `network reload` after an `ip4table` change is `reload_ip`: netifd re-applies
// the addresses and the rules and emits NOTHING. `netifd-src/interface.c:1364-1370` is the
// `UPDATE(ip4table, reload_ip)` row; `:1390-1397` toggles
// `interface_ip_set_enabled()` and then goes straight to
// `interface_write_resolv_conf`/`interface_check_state`, never through
// `interface_event()`. `IFEV_UPDATE` is emitted only from `netifd-src/interface.c:252` and
// `:763`, and neither of those is on this road.
//
// So a subscriber waiting for the effect of this write waits for ever. Everything
// that then asks "which table is this WAN's" - `direct.plan`, `model/wans.usable`,
// `bind_check`, the monitor's `tableOwner` - reads `table: null` and says the
// binding has no table to point at, on a router where the number was committed a
// second earlier. On a large router that is minutes of every surface being wrong
// in the one way that looks exactly like the feature being broken.
//
// The answer is not a guess and not a sleep: after the reload this file asks
// `network.interface.<wan> status` about that one interface and folds the answer
// into the facts list the rest of the pass is walking. One question about one
// interface, and only about a WAN this pass actually stamped - on a settled
// router that is zero calls.
//
// THE DOOR THIS USES IS NOT `bm.api.netifd`, AND THAT IS T60'S
//
// `bm.wanbind.wans.status(bus, name)` takes the bus in its argument; the api's
// takes one argument and reads the bus its own `attach()` set. `ctl/wans.uc`
// writes that difference down and names T60 as where the arity moves, with the
// controller that owns the facts store. Swapping the door here would mean every
// probe and the daemon attaching `api/netifd` for one call, inside a task whose
// expected result is that the counters do not move.

import { debug, notice } from 'bm.lib.log';
import { arrayOr, intOr, objectOr, text } from 'bm.lib.uci_values';

import * as tables from 'bm.model.tables';
import * as wansModel from 'bm.wanbind.model.wans';
import { clauses } from 'bm.wanbind.model.layout_lan';

// `pools` reads /etc/config/bm_pppoe, named in the header above along with
// `wans`. Job R1 (T65) repointed both off the flat files they used to be:
// `pools` at `bm.wanbind.ctl.pools`, and the two ubus calls the header
// explains at `bm.wanbind.ctl.wans` - the controller that owns the facts
// store, which is where T60 always meant the arity to move to. Neither is a
// flat-file import any more.
import * as pools from 'bm.wanbind.ctl.pools';
import * as wansCtl from 'bm.wanbind.ctl.wans';

/** The facts a fold can be written into: a plain list, or a store holding one. */
function factsList(given) {
	if (type(given) == 'array')
		return given;

	if (type(given) == 'object' && type(given.list) == 'array')
		return given.list;

	return null;
}

/**
 * Why this interface must not be given a routing table of its own, or null.
 *
 * The guard `service.uc` was written for, at the line where the damage would be
 * done rather than at a door a caller may come in by. `bind` used to take a WAN
 * name on trust, find no `option ip4table` on it and write one - and the name it
 * had been given was a LAN. netifd reloaded, that LAN's connected route moved
 * out of `main` into a table of its own, and from that moment nothing else on
 * the router could reach the subnet: not the other LAN, not the router's own
 * services, not the person who had just typed the command. Thirty-five devices
 * re-ran DHCP, and nothing in the reply said anything had gone wrong.
 *
 * A MISSING VERDICT IS NOT A REFUSAL, which is `model/forwardings.
 * lanRoleRefusal`'s rule read once more here: netifd not answering is not a
 * statement that this name is a LAN, and refusing on it would refuse every WAN
 * on a router whose ubus was busy for a second.
 */
function lanRefusal(wan, verdicts) {
	let seen = objectOr(verdicts)[text(wan)];

	if (type(seen) != 'object' || seen.role != 'lan')
		return null;

	return sprintf('%s is one of this router own LANs, because %s. Giving it a routing table of its own would take that subnet out of the router main table and cut it off from everything else on this router',
		text(wan), clauses(seen.lanEvidence));
}

/**
 * Ask netifd what it did with the reload, and put the answer where the pass will
 * read it.
 *
 * `{read, table}`. `read:false` is "nobody answered", which is not "no table":
 * the caller has already committed the number, and a status call that did not
 * come back is a reason to leave the facts exactly as they are rather than to
 * write `null` over them.
 */
export function readBackTable(wan, opts) {
	let opt = objectOr(opts);
	let list = factsList(opt.facts);

	if (!opt.bus)
		return { read: false, table: null };

	wansCtl.attach(opt.bus);
	let seen = wansCtl.status(wan);

	if (seen.ok !== true || type(seen.iface) != 'object') {
		debug(sprintf('%s was stamped and netifd did not answer about it, so the facts still say what they said before the write', text(wan)));
		return { read: false, table: null };
	}

	if (list !== null) {
		// A one-shot caller may own a distinct store, not the canonical one
		// `status()` updated. Its named allocator view must change too.
		if (type(opt.facts) == 'object')
			wansModel.fold(opt.facts, seen.iface);
		else
			wansModel.foldInto(list, seen.iface);
	}

	return { read: true, table: seen.iface.table };
};

/**
 * The reload the stamped WANs are owed, and the read-back that follows it.
 *
 * ONE reload for however many were stamped - the write is a statement about a
 * file, and netifd re-reads the whole of it - and one status call per WAN this
 * pass actually wrote to. A settled router stamps nothing and makes neither
 * call.
 */
export function applyTableWrites(names, opts) {
	let opt = objectOr(opts);
	let wanted = arrayOr(names);
	let out = { ok: true, reloaded: false, read: 0, reason: '' };

	if (!opt.bus) {
		out.ok = false;
		out.reason = 'the routing tables were written and netifd could not be asked to re-read them, so they are not in force yet';
		return out;
	}

	try {
		opt.bus.call('network', 'reload', {});
		out.reloaded = true;
	}
	catch (e) {
		debug('network reload failed: ' + e);
		out.ok = false;
		out.reason = 'the routing tables were written and netifd would not re-read them, so they are not in force yet';
		return out;
	}

	// After the reload, never before it: the question is what netifd made of the
	// new file, and asking first answers with the old one.
	for (let one in wanted) {
		if (readBackTable(one, opt).read === true)
			out.read = out.read + 1;
	}

	return out;
};

/**
 * Give one WAN a routing table of its own, if it has none.
 *
 * `{ok, wrote, table, reason}`. `wrote:false` with `ok:true` is the ordinary
 * case on a router that is already prepared, and it is what keeps this from
 * being something a pass does every thirty seconds.
 *
 * `opts`:
 *   `uci`        the caller's cursor, so a batch is one cursor and one commit
 *   `stamped`    the number a section already names, or 0
 *   `taken`      every number spoken for, added to as this hands them out
 *   `whose`      who is asking, for the sentence a mismatch is answered with
 *   `verdicts`   the classified router, for the LAN guard above
 *   `commit`     false to leave the commit, the reload and the read-back to the
 *                caller, which is what a batch does
 *   `bus`        for the reload and the read-back when `commit` is not false
 *   `facts`      the list the read-back is folded into
 *   `tableBase`, `tablePools`, `tableWindows`  the band this router allocates from
 */
export function allocateWanTable(wan, opts) {
	// Read once, at the top, and never off the parameter again. The band and the
	// pool windows arrived here as a sixth argument once and one of the two
	// callers was left on the old five - so the first pool WAN with no
	// `option ip4table` took the daemon down inside a ubus handler that has no
	// try/catch around it. A guard further on knew the parameter could be
	// absent; the line that dereferenced it did not.
	let opt = objectOr(opts);
	let uci = opt.uci;
	let stamped = intOr(opt.stamped, 0);
	let taken = objectOr(opt.taken);
	let whose = text(opt.whose);

	if (!uci)
		return { ok: false, wrote: false, table: 0, reason: 'cannot open /etc/config' };

	let refused = lanRefusal(wan, opt.verdicts);

	if (refused)
		return { ok: false, wrote: false, table: 0, reason: refused };

	if (uci.get('network', wan) == null) {
		return {
			ok: false,
			wrote: false,
			table: 0,
			reason: sprintf('/etc/config/network has no section called %s', wan)
		};
	}

	let written = uci.get('network', wan, 'ip4table');
	let already = (written == null) ? '' : text('' + written);

	if (length(already)) {
		if (stamped > 0 && already != sprintf('%d', stamped)) {
			return {
				ok: false,
				wrote: false,
				table: int(already),
				reason: sprintf('%s already puts its routes in table %s and %s is stamped with %d. Nothing was changed - one of the two has to move, and which is not a decision this daemon gets to make',
					wan, already, whose, stamped)
			};
		}

		return { ok: true, wrote: false, table: int(already), reason: '' };
	}

	// A member of a PPPoE pool takes the pool's number, not one of ours. The
	// list is handed in by every caller that prepares more than one WAN: read
	// here per WAN, a router coming up with five hundred sessions opened five
	// hundred uci cursors to answer one question about a file that had not
	// changed - which `wanbind-scale.uc` counts, and refused.
	//
	// Inside the `if`, which it was not: the pool was read and `memberOf` asked
	// before anything looked at whether there was already a number to use, and
	// the answer was then thrown away on every road but one. `bind` arrives here
	// with the number its plan chose, so on that road the read bought nothing
	// and cost a cursor.
	let table = (stamped > 0) ? stamped : 0;

	if (!table) {
		let known = (type(opt.tablePools) == 'array') ? opt.tablePools : pools.read();
		let member = pools.memberOf(known, wan);

		if (member != null)
			table = member.table;
	}

	if (!table)
		table = tables.freeTable(taken, opt.tableBase, opt.tableWindows);

	if (!table) {
		return {
			ok: false,
			wrote: false,
			table: 0,
			reason: sprintf('there is no free routing table to give %s', wan)
		};
	}

	if (!uci.set('network', wan, 'ip4table', sprintf('%d', table))) {
		return {
			ok: false,
			wrote: false,
			table: 0,
			reason: sprintf('could not give %s routing table %d in /etc/config/network', wan, table)
		};
	}

	// A caller preparing several bindings commits once at the end. On a router
	// coming up with five hundred of them that is the difference between one
	// write to flash and five hundred.
	let commitNow = (opt.commit !== false);

	if (commitNow && !uci.commit('network')) {
		return {
			ok: false,
			wrote: false,
			table: 0,
			reason: sprintf('could not give %s routing table %d in /etc/config/network', wan, table)
		};
	}

	taken[sprintf('%d', table)] = true;

	// The caller that deferred the commit defers the reload with it, and takes
	// the read-back too: there is nothing for netifd to re-read until the file
	// has been written.
	if (commitNow) {
		applyTableWrites([ wan ], opt);
		notice(sprintf('%s had no routing table of its own; gave it table %d', wan, table));
	}

	return { ok: true, wrote: true, table: table, reason: '' };
};
