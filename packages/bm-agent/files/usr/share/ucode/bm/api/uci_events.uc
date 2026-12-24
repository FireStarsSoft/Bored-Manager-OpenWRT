// What tells this process that what it remembers is wrong, and the bus it
// hears it on. §4.5's `onChange` row, and the `attach({bus})` half of §4.5's
// attach - the invalidating half of `bm/api/uci_state.uc`, in its own file
// because that one reached the api layer's 300-line ceiling (recorded as a
// split in the T14 report).
//
// ONE SUBJECT, NOT TWO. The bus is here rather than in the door because
// `commit()` telling the OTHER daemon to drop its entry is the same act as
// this process dropping its own: `api/uci_commit.commit` reads `attached()`
// from here and emits `bm.uci.commit`, and `onEvent` below is what the other
// daemon does with it.
//
// THEY ONLY INVALIDATE. `onChange` NEVER rebuilds an instance, reloads a
// service or re-reads a file - the `reload` verb does [F17]. A handler is told
// which package went and why, and that is the whole contract.
// `packages/docs/layers.md#anchor:api-answers`: `attached()`/`busUsable()` answer a value; `attachBus`/`onChange` answer a bare bool or a `{ok,...}` report rather than the refusal shape; `forgetHandlers` answers nothing - a probe-only reset.

import { err, notice } from 'bm.lib.log';
import { nameOk } from 'bm.api.uci_cursor';
import { invalidate, TTL } from 'bm.api.uci_state';

// The `api/ubus`-shaped object `attach({bus})` handed in, or null. Null is the
// supported state, not a failure: `bmctl` and rpcd's `ctl/status` run no loop
// and attach nothing, so `onChange` registers nothing there and `commit()`
// emits nothing (§4.5).
let bus = null;

// The handlers, and the two registrations that feed them. The registrations
// belong to the BUS - `onChange`'s contract is one subscription and one
// listener for the whole process however many times it is called - so they are
// dropped when the bus changes and only then.
let handlers = [];
let subscription = null;
let listener = null;

/** Whether this could be the bus: `api/ubus`'s three functions, all or none.
 * Split out of `attachBus` so `api/uci.attach` can ASK before it swaps
 * anything - §4.5's attach installs the uci and the bus together or neither,
 * and a predicate is the only way to say that without a second copy of this
 * shape in another file. `null` is usable: it is the explicit clear. */
export function busUsable(candidate) {
	if (candidate === null)
		return true;

	return (type(candidate) == 'object' && type(candidate.subscribe) == 'function' &&
	        type(candidate.listen) == 'function' && type(candidate.event) == 'function');
};

/**
 * The bus, or null to take it away. THE SHAPE IS `api/ubus`'s, NOT the C
 * module's: `subscribe(object, cb)`, `listen(pattern, cb)` and `event(type,
 * data)`, all three or none - the object `runtime/daemon.uc` hands in after
 * `ubus.connect()`, deliberately not a raw connection handle, because §4's
 * sixth convention puts the wrapping of a C-invoked callback (the subscriber
 * and listener paths it names) in `api/ubus`: a connection attached straight
 * here would be a subscriber registered outside `ubus.guard`. `api/ubus` is
 * T16, built since this file landed; nothing here imports it and nothing ever will
 * (§4.5, T05 gate), and a probe attaches those three functions built over
 * `packages/ci/fakes/ubus.uc`'s connection.
 */
export function attachBus(injected) {
	if (!busUsable(injected)) {
		err('uci.attach refused: a bus is an object with subscribe(object, cb), listen(pattern, cb) and event(type, data)');
		return false;
	}

	// A REGISTRATION BELONGS TO THE BUS IT WAS MADE ON. Keeping the old
	// subscription across a swap would leave `onChange` believing it is
	// registered on a connection that is gone; dropping it on a bus that has
	// not changed would register a SECOND subscriber for the same object on the
	// next `onChange`, and every notify would then invalidate and call every
	// handler twice.
	if (bus !== injected) {
		subscription = null;
		listener = null;
	}

	bus = injected;

	return true;
};

/** The attached bus, or null. Read by `onChange` below and by
 * `api/uci_commit.commit`; nothing else is entitled to it. */
export function attached() {
	return bus;
};

// ------------------------------------------------------- the change signals
//
// The two triggers from OUTSIDE this process, and so the two that make a
// cross-process write visible at once rather than within `TTL`.

/** Drop the entry, then tell whoever asked. The invalidation happens FIRST and
 * unconditionally: a handler that raises must not leave this process serving a
 * snapshot it has just been told is wrong. Each handler is wrapped on its own
 * so one bad one does not cost the others their notification - §4's sixth
 * convention puts the ubus-side wrapping in `api/ubus`, one layer below. */
function fire(pkg, why) {
	if (!nameOk(pkg))
		return false;

	invalidate(pkg);

	for (let cb in handlers) {
		try {
			cb(pkg, why);
		}
		catch (e) {
			err('uci.onChange handler raised on ' + why + ' for ' + pkg + ': ' + e);
		}
	}

	return true;
}

/** procd's object notify. The message is `{type, data, info}` verbatim
 * (`ucode-src/lib/ubus.c:2044-2069`); procd sends `config.change` carrying
 * `{config: pkg}` - `service_handle_event` matches the string and calls
 * `ubus_event_bcast("config.change", "config", <package>, …)`
 * (`procd-src/service/service.c:785-793`), whose body is
 * `ubus_notify(ctx, &main_object, type, b.head, -1)` on the `service` object
 * (`:748-760`). EVERY `service event` also produces an `event.trigger` notify
 * (`:783`), which is why the type is tested rather than assumed. */
function onNotify(msg) {
	if (type(msg) != 'object' || msg.type != 'config.change')
		return;

	fire(((type(msg.data) == 'object') ? msg.data : {}).config, 'config.change');
}

/** The bus event `api/uci_commit.commit` emits, seen by the OTHER daemon.
 * `cb(type, data)` is the listener arity (`ubus.c:1953-1970`). */
function onEvent(kind, data) {
	if (kind != 'bm.uci.commit')
		return;

	fire(((type(data) == 'object') ? data : {}).package, 'bm.uci.commit');
}

/**
 * Invalidate when somebody else writes /etc/config, and say so. One
 * subscription and one listener for the whole process however many times this
 * is called: the handlers are a list, the registrations are not.
 *
 * With no bus attached NOTHING IS REGISTERED and `{ok:false}` names which half
 * is missing - a fact about the process (`bmctl` and rpcd's `ctl/status` run
 * no loop and attach nothing) rather than a failure, reported rather than
 * answered `true` because a daemon that meant to attach a bus and did not
 * would otherwise never find out.
 */
export function onChange(cb) {
	if (type(cb) != 'function')
		return { ok: false, subscribed: false, listening: false, reason: 'onChange(cb) takes a function' };

	if (bus === null)
		return { ok: false, subscribed: false, listening: false, reason: 'no bus is attached, so nothing was registered; TTL=' + TTL + 's is the only bound left' };

	if (subscription === null) {
		try {
			subscription = bus.subscribe('service', onNotify);
		}
		catch (e) {
			err('uci.onChange: subscribing to service raised: ' + e);
			subscription = null;
		}
	}

	if (listener === null) {
		try {
			listener = bus.listen('bm.uci.commit', onEvent);
		}
		catch (e) {
			err('uci.onChange: listening for bm.uci.commit raised: ' + e);
			listener = null;
		}
	}

	push(handlers, cb);

	let subscribed = (subscription !== null);
	let listening = (listener !== null);

	if (!subscribed || !listening)
		notice('uci.onChange registered ' + (subscribed ? 'the config.change subscription' : 'no subscription') + ' and ' + (listening ? 'the bm.uci.commit listener' : 'no listener'));

	return {
		ok: (subscribed && listening),
		subscribed: subscribed,
		listening: listening,
		reason: (subscribed && listening) ? null : 'the bus refused a registration; see logread'
	};
};

/** Forget every handler - what a probe needs between blocks. THE
 * REGISTRATIONS ARE NOT TOUCHED, and neither are the cache entries: the
 * subscription and the listener belong to the attached bus and are dropped by
 * `attachBus` when that changes, so calling this and then `onChange` again
 * re-uses the one subscription rather than making a second one that would
 * double every notify. */
export function forgetHandlers() {
	handlers = [];
};
