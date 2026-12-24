// Which netifd notify is worth an early pass, now that nothing hotplug reads
// decides it.
//
// T66 deletes the shell hook this replaces -
// `packages/bm-wanbind/files/etc/hotplug.d/iface/20-bm-wanbind` - and moves its
// filter into the daemon: `ctl/wans.uc`'s subscriber folds every notify into
// the facts store regardless of which section named it [P6], and what used to
// decide whether that notify was also worth a `bm.wanbind reconcile` is this
// file, wired from the fold rather than from procd.
//
// TWO SOURCES, WIDER THAN THE HOOK'S OWN. The hook's `uci show | sed` caught
// every `wan=`/`lan=` value `/etc/config/bm_wanbind` names - one-to-one
// bindings and, incidentally, an instance's own `lan` - and said outright what
// it did not cover: "An instance's WANs are found by carrier at pass time and
// are named nowhere in the file, so those thirty-two sessions cost one grep
// each and nothing more" (`20-bm-wanbind:33-36`). `rebuild` keeps the first
// half and closes the second: every enabled instance's `carrier` is recorded
// too, so a pool WAN coming up or down is now worth the same early pass a
// binding's own WAN always was.
//
// A CONFIGURED BINDING, REFUSED OR NOT. `directConfigured(snap)` rather than
// `directBindings(snap)`: the shell hook's grep read the file as text and knew
// nothing of `refuseDirect`'s verdict, so a binding that is refused for its
// numbers still named a real WAN worth tracking - and a name dropped from the
// set the moment a binding is refused would stop reconciling the very
// interface an operator is staring at while they fix it.
//
// AN ENABLED INSTANCE, NOT A CONFIGURED ONE. Unlike a binding, an instance
// that is disabled or unusable seats nobody and writes nothing - `ctl/reload.uc`
// never builds it an engine state - so its carrier deciding a pass here would
// arm a coalescer for a LAN this daemon is not running.
//
// THE TRANSITION TEST IS THE HOOK'S OTHER HALF, kept for the reason its own
// comment gives: "ifupdate is netifd's running commentary - a new address, a
// route replaced, a renewal - and it arrives constantly on a router that
// dials, while up and down are the two events a binding's state actually
// turns on" (`20-bm-wanbind:26-29`). `before`/`after` are the facts store's
// entries either side of one fold - `model/wans.normalise`'s shape - and
// `shouldPass` reads an interface's `up` the same way: absent before is an
// arrival, absent after is a departure, and unchanged `up` between two
// present entries is exactly the counters-and-addresses noise the hook never
// forwarded.
//
// Layer: ctl, feature wanbind. `rebuild` is called from `ctl/reload.uc`'s
// `load()` and `reloadConfig()`, on the same snapshot each already read;
// `shouldPass` is called from `ctl/wans.uc`'s fold, through `onFold`.

import * as cfg from 'bm.wanbind.ctl.config';
import { carrierMatches } from 'bm.wanbind.model.wans';

let state = {
	// Every wan/lan a direct binding names, and every lan an enabled instance
	// sits on - a set, keyed by name, for a lookup with no arithmetic in it.
	names: {},

	// Every enabled instance's carrier, in file order. A list rather than a
	// set: `carrierMatches` is asked once per carrier and there are never
	// more than a handful configured on one router.
	carriers: []
};

/**
 * Rebuild the trigger set from a snapshot `ctl/reload.uc` already read.
 *
 * Two component sources, matching what `20-bm-wanbind` filtered on and the one
 * thing it could not: every wan/lan a `config direct` section names, refused
 * or not, and every lan and carrier of an instance this daemon is actually
 * running.
 */
export function rebuild(snap) {
	let names = {};
	let carriers = [];

	for (let one in cfg.directConfigured(snap)) {
		if (length(one.wan))
			names[one.wan] = true;

		if (length(one.lan))
			names[one.lan] = true;
	}

	for (let one in cfg.instances(snap)) {
		if (!one.enabled)
			continue;

		if (length(one.lan))
			names[one.lan] = true;

		if (length(one.carrier))
			push(carriers, one.carrier);
	}

	state.names = names;
	state.carriers = carriers;
};

/** Whether `before`/`after` - the facts store's entries either side of one
 * fold, `model/wans.normalise`'s shape or null - is the up/down/arrived/left
 * transition the hook fired on, rather than the running commentary it did
 * not. */
function transitioned(before, after) {
	if (before == null || after == null)
		return before != after;

	return before.up !== after.up;
}

/**
 * Whether this notify is worth an early pass.
 *
 * `name` alone decides it for a binding's wan/lan or an instance's own lan;
 * everything else is decided by carrier, read off whichever of `after`/
 * `before` is not null - a departed interface's last-known device is the one
 * this asks about, because `after` is null for exactly that notify.
 */
export function shouldPass(name, before, after) {
	if (!transitioned(before, after))
		return false;

	if (state.names[name] === true)
		return true;

	let one = (after != null) ? after : before;

	if (type(one) != 'object')
		return false;

	for (let carrier in state.carriers) {
		if (carrierMatches(one.device, carrier) || carrierMatches(one.l3Device, carrier))
			return true;
	}

	return false;
};

/** The name half of the set, sorted - for a probe, and for whatever surface
 * wants to say which interfaces this daemon is watching closely. */
export function names() {
	return sort(keys(state.names));
};
