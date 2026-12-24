/**
 * What bm-pppoe-pool has configured, read off the file rather than asked for.
 *
 * This daemon and that one share a router and disagreed about two things on it:
 * which routing tables belong to whom, and whether a session still has a
 * one-to-one binding on it. Neither disagreement showed up anywhere - a pool
 * whose member was deleted left its binding held with no way out, and a WAN
 * given a table out of the pool's own window took the pool's routes.
 *
 * Read from `/etc/config/bm_pppoe` and not over ubus, deliberately. The pool
 * daemon is optional and may be stopped; its configuration is on disk either
 * way, and a check that only worked while the other daemon was running would be
 * absent at exactly the moment somebody was deleting something.
 *
 * ucode resolves imports at load, so this package may not import `bm.pppoe.*`
 * at all: that would make bm-pppoe-pool a hard dependency of a daemon that
 * works perfectly well without it. The naming rules the pool owns used to be
 * spelled again here for that reason; since T33 they are read from
 * `bm.model.pool_naming`, which ships in bm-agent - a package both daemons
 * already depend on unconditionally - so the rule is shared without the
 * dependency this file was avoiding. See the note under the imports.
 */
//
// Layer: ctl - this is `bm/wanbind/ctl/pools.uc`, the home T65 moved `read()`
// to; the flat `pools.uc` is now a re-export shim and T66 deletes it. `read()`
// no longer opens a `uci.cursor()` directly: it reads through
// `bm.api.uci.snapshot(PACKAGE)`, the same door `bm.wanbind.ctl.config` opens
// for `bm_wanbind`, and hands the answer to
// `bm.wanbind.model.pool_config.poolsFrom`, a pure function that turns a
// snapshot into the same records this file always returned - same order, same
// skip rules, same fields. `memberOf`/`windows`/`inWindow` are unchanged.

import { debug } from 'bm.lib.log';
import { snapshot } from 'bm.api.uci';
import { poolsFrom } from 'bm.wanbind.model.pool_config';

// T33/T32: the naming rule and the window arithmetic are no longer respelled
// here - they are read from `bm.model.*`, which ships in bm-agent. That keeps
// the reason the header above gives (this package must not import
// `bm.pppoe.*`) while removing the second spelling it produced: bm-agent is
// already an unconditional dependency (`packages/bm-wanbind/Makefile:36`), and
// the respelling is what let `f05500` be a pool member to one function here
// and a free table to the other. The four exports below stay until T66.
import * as naming from 'bm.model.pool_naming';
import * as tables from 'bm.model.tables';

const PACKAGE = 'bm_pppoe';

/**
 * Every pool the router has configured, read through `bm.api.uci.snapshot`
 * and turned into records by `bm.wanbind.model.pool_config.poolsFrom`.
 */
export function read() {
	let snap = snapshot(PACKAGE);

	if (snap.read !== true) {
		// No file means no pools, which is most routers. Anything else means
		// unknown, and unknown is treated the same way here: this file only ever
		// adds refusals and labels, so a router it cannot read gets the
		// behaviour it had before any of this existed.
		debug('cannot read ' + PACKAGE + ': ' + snap.reason);

		return [];
	}

	return poolsFrom(snap);
};

/**
 * Which pool an interface section belongs to, or null.
 *
 * Longest prefix wins. Two pools may be configured as `f0` and `f01`, and
 * `f011` is a legal member name for either - VLAN 11 of the first or VLAN 1 of
 * the second. The pool daemon refuses that arrangement, but a router can be in
 * it while somebody is halfway through fixing it, and answering "whichever came
 * first in the file" would put a WAN in the wrong pool's window.
 */
export function memberOf(pools, name) {
	return naming.memberOf(pools, name);
};

/** The routing tables each pool has reserved, whether or not they are in use. */
export function windows(pools) {
	return tables.windows(pools);
};

/** Which pool's window a table number falls in, or null. */
export function inWindow(list, table) {
	return tables.inWindow(list, table);
};
