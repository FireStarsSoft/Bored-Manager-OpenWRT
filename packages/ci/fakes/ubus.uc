// One process-wide ubusd, in memory, for the probes only. See ../README.md.
//
// Every daemon in this tree reaches ubus through exactly one `connect()`
// (`bm/agent/runtime/daemon.uc:111`, `bm/wanbind/runtime/daemon.uc:115`, `pppoed.uc` alike), and on a real router
// every one of those connections talks to the *same* ubusd - a name published
// by one process is a name `bmctl`'s own `connect()` can call. That sharing is
// the fact this file exists to model: `objects` below is module-level state,
// not per-connection, so two `connect()` calls in one probe see one bus, the
// way `agentd.uc`'s `bus.publish('bm.agent', …)` and `bmctl.uc`'s
// `conn.call('bm.agent', …)` do on the router.
//
// `connect()` returns an object shaped like `conn_fns` at `ucode-src/lib/ubus.c:2544-2554`
// (list/call/defer/publish/remove/listener/subscriber/event/error/disconnect).
// `uc_module_init` (`ucode-src/lib/ubus.c:2637-2638`) registers those same names at module
// scope too - `global_fns` and `conn_fns` both - so `import { call } from
// 'ubus'` does resolve on the router; what it cannot do is anything useful,
// because every one of those functions immediately needs a connection as
// `this` and a bare import has none (`_conn_get`, `ucode-src/lib/ubus.c:508-548`, falls back
// to auto-connecting only when called as `obj.method(...)`, never as a bare
// imported name). A caller reaches `bus.call(...)`, never `ubus.call(...)`,
// and this file follows that same shape for the same reason.
//
// `../stubs/ubus.uc` still answers every module-scope name a syntax check
// needs (`connect`, `open_channel`, `guard`, `error`, the `STATUS_*` table) and
// does nothing; this file answers the connection's own methods for real, which
// a stub - on the search path for every module load, including ones that must
// never touch a router - must not do.

// -------------------------------------------------------------- status table
//
// `ucode-src/lib/ubus.c` never spells these as decimal - `uc_ubus_object_call_args`
// returns the `enum ubus_msg_status` values from `libubus.h`, which is not
// vendored here - so the numbers are `../stubs/ubus.uc`'s own, carried forward
// unchanged: they are what a probe already asserts against as of T02's
// baselines, and a fake that disagreed with the stub about its own module's
// constants would be a worse fault than either alone.
export const STATUS_OK = 0;
export const STATUS_INVALID_COMMAND = 1;
export const STATUS_INVALID_ARGUMENT = 2;
export const STATUS_METHOD_NOT_FOUND = 3;
export const STATUS_NOT_FOUND = 4;
export const STATUS_NO_DATA = 5;
export const STATUS_PERMISSION_DENIED = 6;
export const STATUS_TIMEOUT = 7;
export const STATUS_NOT_SUPPORTED = 8;
export const STATUS_UNKNOWN_ERROR = 9;
export const STATUS_CONNECTION_FAILED = 10;

// `ucode-src/lib/ubus.c:2659-2663`: `STATUS_CONTINUE` is preprocessor-defined right beside the
// `ADD_CONST` that registers it - `-1`, a value this file does not have to
// guess at - for a streaming reply that is not finished yet. `SYSTEM_OBJECT_ACL`
// comes from `libubus.h`, which - as above - is not vendored in this tree, so
// this is the same carried-forward best guess the rest of this table already
// is, kept only so the name resolves rather than because anything here reads
// it: nothing in this package tree calls either constant today.
export const STATUS_CONTINUE = -1;
export const SYSTEM_OBJECT_ACL = 0;

// ----------------------------------------------------------------- the state

// name -> { id, methods: {mname: {call, args}}, subscribeCb, subscribers: [],
// removed }. `removed` rather than deleting the key: `publish()` after
// `dropObject()` and `publish()` after `remove()` are different situations - a
// dropped object may come back with the same name a moment later, the way
// netifd's does, and `objects[name]` staying around (just marked gone) is what
// lets `doPublish` tell "the name is free" from "nothing was ever here".
let objects = {};
let nextObjId = 1;

// Every `bus.subscriber(...)`, across every connection - so `dropObject`
// answers every one of them, not only the connection that happens to hold the
// handle a probe is looking at.
let allSubscribers = [];

// `bus.listener(pattern, cb)` registrations, for `bus.event(type, data)`.
let connListeners = [];

let lastError = { code: 0, msg: null };
let lost = false;
let calls = 0;
let guardFn = null;

function setErr(code, msg) {
	lastError = { code: (type(code) == 'int') ? code : 0, msg: (type(msg) == 'string') ? msg : null };
}

/** How many calls this bus has dispatched to a published method, ever. */
export function callCount() {
	return calls;
};

/**
 * `bus.error()`, and `error(numeric)` at module scope - one slot for both,
 * exactly as `last_error` is one C static shared by `uc_ubus_error` whichever
 * name calls it (`ubus.c:33-36, 197-231`). One-shot: reading it clears it, so a
 * caller that reads twice sees the failure once.
 */
export function error(numeric) {
	if (lastError.code == 0)
		return null;

	let code = lastError.code;
	let msg = lastError.msg;
	lastError = { code: 0, msg: null };

	if (numeric)
		return code;

	return msg ? sprintf('%d: %s', code, msg) : sprintf('ubus status %d', code);
};

/**
 * `uc_ubus_guard` (`ubus.c:2519-2533`) reads on `nargs`, not on the value of
 * the one argument it takes - `guard()` and `guard(null)` are different calls
 * on the router, the first reading back whatever is installed, the second
 * installing nothing (clearing it) - and ucode has no `arguments.length` to
 * tell them apart with, so this is written with a rest parameter, the same
 * way `type(value)` distinguishes `undefined`-shaped absence elsewhere in this
 * tree from an explicit `null`.
 *
 * `guard(fn)` with a callable `fn` installs it and answers `true`, not `fn` -
 * reading the handler back is `guard()`'s job alone. A truthy, non-callable
 * argument (`guard(42)`) is refused (`null`, nothing changed); a falsy one
 * (`guard(null)`, `guard(false)`) clears the handler and, like every other
 * successful call, answers `true`.
 */
export function guard(...args) {
	if (length(args) == 0)
		return guardFn;

	let arg = args[0];

	if (arg && type(arg) != 'function')
		return null;

	guardFn = arg;
	return true;
};

export function open_channel(fd, cb, disconnect_cb, timeout) { return null; };

// ------------------------------------------------------------ method tables
//
// Defined before the probe-control functions below: addObject's default
// methods table is built with buildMethods, and ucode resolves a global
// identifier when it compiles the function that mentions it - a name used
// before its own function declaration is reached in the source is a
// reference error the first time the caller runs, not a hoist.

function argFamily(value) {
	// `uc_ubus_object_method_register` maps the *template's* ucode type to a
	// blobmsg type (`ubus.c:1743-1791`): bool -> int8, array -> array, object ->
	// table, double -> double, anything else (including a plain int) -> the
	// int32/16/64/8 family, and everything not on that list -> string. `int`
	// and `double` collapse to one family here rather than two: ucode promotes
	// an integer to a double under ordinary arithmetic, and a template written
	// as `{ timeout: 0 }` refusing a value of `300.0` because a probe's own
	// arithmetic produced a double would be this fake catching itself, not the
	// caller. `uc_ubus_object_call_args` (`:1441-1501`) is stricter than this on
	// the router; what it shares with this fake, and what T07 was asked to
	// transcribe, is the branch every daemon here actually depends on: a name
	// the template does not have refuses the whole call.
	switch (type(value)) {
		case 'bool':
			return 'bool';
		case 'int':
		case 'double':
			return 'number';
		case 'array':
			return 'array';
		case 'object':
			return 'object';
		default:
			return 'string';
	}
}

/**
 * `uc_ubus_object_call_args`, `ubus.c:1441-1501`: every key the caller sent is
 * looked up in the method's own template; a key the template does not name, or
 * one whose value is not the template's family, refuses the **whole** call
 * with `INVALID_ARGUMENT` - there is no such thing as "the good half of the
 * arguments landed". `ubus_rpc_session`, which every method here declares
 * (`bm.agent`'s `method()` wrapper, `agent.uc:118-128`), is just another
 * template key from this function's point of view.
 */
function argsOk(template, given) {
	for (let key in given) {
		if (!exists(template, key))
			return false;

		if (argFamily(template[key]) != argFamily(given[key]))
			return false;
	}

	return true;
}

// The typehint families `uc_ubus_object_methods_validate` accepts
// (`ubus.c:1717-1732`): every other `type()` - `function`, a regexp, `null`
// nested inside `args` rather than `args` itself being absent - is
// `UBUS_STATUS_INVALID_ARGUMENT` on the router, "hint has unsupported type".
function typehintOk(value) {
	switch (type(value)) {
		case 'bool':
		case 'int':
		case 'double':
		case 'string':
		case 'array':
		case 'object':
			return true;

		default:
			return false;
	}
}

function methodsShapeOk(methods) {
	for (let name in methods) {
		let def = methods[name];

		if (type(def) != 'object' || type(def.call) != 'function')
			return false;

		if (def.args != null) {
			if (type(def.args) != 'object')
				return false;

			for (let argname in def.args) {
				if (!typehintOk(def.args[argname]))
					return false;
			}
		}
	}

	return true;
}

function buildMethods(methods) {
	let out = {};

	if (type(methods) != 'object')
		return out;

	for (let name in methods) {
		out[name] = {
			call: methods[name].call,
			args: (type(methods[name].args) == 'object') ? methods[name].args : {}
		};
	}

	return out;
}

// ------------------------------------------------------------- probe control

/**
 * Sever the bus. Every method on every live connection answers as ubusd
 * dropped the client - `STATUS_CONNECTION_FAILED` - until `restore()`.
 *
 * This is `onLost`'s half of the contract (`docs §4.7 "a lost connection…
 * reported to the runtime as onLost(cb)"`): a runtime probe drives the daemon
 * to a call, calls `lose()`, drives the next one, and asserts the daemon
 * reconnected rather than exited.
 */
export function lose() {
	lost = true;
};

export function restore() {
	lost = false;
};

/**
 * Take an object off the bus without removing its registration - what a
 * netifd restart does to `network.interface` (`network reload` re-execs after
 * one second, `netifd-src/main.c:281-291`, and every object it held is gone
 * until it re-registers). Every current subscriber's `removeCb`, if it has
 * one, is called with the object's id and nothing else - `onRemove(id)` at
 * `ucode-src/lib/ubus.c:2071-2091` carries no more than that - and its subscription to this
 * object is cleared, because that is what "the object is gone" means: the
 * runtime must call `.subscribe()` again once it is back, exactly as it would
 * against a real, newly re-registered object with a new internal id.
 */
export function dropObject(name) {
	let obj = exists(objects, name) ? objects[name] : null;
	if (!obj || obj.removed)
		return false;

	obj.removed = true;

	let id = obj.id;
	let subs = obj.subscribers;
	obj.subscribers = [];

	for (let sub in subs) {
		delete sub.subscribedTo[name];

		if (!sub.removed && type(sub.removeCb) == 'function')
			sub.removeCb(id);
	}

	return true;
};

/**
 * Put an object back - what netifd does a second after the restart, with a
 * fresh internal id and nobody subscribed to it yet (`HAVE_UBUS_NEW_OBJ_CB`'s
 * automatic re-attach is marked **not vendored** in the design doc; this fake
 * takes the pessimistic path every build must survive without it). `methods`
 * defaults to `{}` - enough to exist and be subscribed to, which is what a
 * bare `network.interface` fixture needs; a probe that also wants `dump`/
 * `status` answered passes a methods table, same shape `publish()` takes.
 */
export function addObject(name, methods) {
	objects[name] = {
		id: nextObjId++,
		methods: buildMethods(methods),
		subscribeCb: null,
		subscribers: [],
		removed: false
	};

	return true;
};

function callInfo(objname, obj, method) {
	let info = {
		acl: { user: '', group: '' },
		object: { id: obj.id, name: objname }
	};

	if (method != null)
		info.method = method;

	return info;
}

/**
 * `object` the way `uc_ubus_call` itself resolves it (`ubus.c:865-878`):
 * a string is looked up by name, an integer is an object id straight through
 * (`if (ucv_type(obj) == UC_INTEGER) { id = ucv_int64_get(obj); }`, no lookup
 * at all) - the id `addObject`/`doPublish` hand out and `callInfo` already
 * reports, so a probe replaying a netifd restart can call the id a stale
 * handle still remembers and see it miss the way the router would. Anything
 * else is not a valid object argument on the router either.
 */
function resolveObject(object) {
	if (type(object) == 'string')
		return exists(objects, object) ? objects[object] : null;

	if (type(object) == 'int') {
		for (let name in objects) {
			if (objects[name].id == object)
				return objects[name];
		}

		return null;
	}

	return null;
}

/**
 * One call, server-side dispatch and all - `object_call_args` then
 * `object_call_cb` (`ubus.c:1441-1502, 1645-1672`) on this fake's side of the
 * loopback every in-process `bus.call()` actually is.
 *
 * The return-value reading is `uc_ubus_handle_reply_common`'s
 * (`ubus.c:1576-1616`): a method whose `call` returns an object is that
 * object, verbatim, with the error slot cleared; one that returns an integer
 * in range is treated as a bare status code (`0` clears the error and answers
 * `null`, anything else *is* the error); anything else - a string, an array,
 * `null`, nothing at all - is `STATUS_NO_DATA`, which on the real client is
 * a failed call, not a successful empty one. No method in this tree returns
 * anything but an object, so this branch exists for the day one does not.
 *
 * `method`/`data` are validated the way `args_get_named` validates them
 * (`ubus.c:860-866`, `_args_get`, `:71-119`) - *before* the object is
 * resolved, matching `uc_ubus_call`'s own order (`args_get_named` runs before
 * `conn_get`/`ubus_lookup_id`): a non-string method or a `data` that was
 * given and is not an object refuses the whole call with
 * `INVALID_ARGUMENT`, the same as a key the method's own template does not
 * recognise does a few lines down. A `data` that was never passed at all is
 * `NULL` on the router (`arg` falsy in `_args_get`) exactly the way an
 * explicit `null` is - ucode has no third state to tell them apart with - so
 * both are treated here as "no arguments given" rather than a refusal.
 */
function doCall(object, method, args) {
	if (lost) {
		setErr(STATUS_CONNECTION_FAILED, 'Connection failed');
		return null;
	}

	if (type(method) != 'string') {
		setErr(STATUS_INVALID_ARGUMENT, 'Argument method is not a string value');
		return null;
	}

	if (args != null && type(args) != 'object') {
		setErr(STATUS_INVALID_ARGUMENT, 'Argument data is not an object value');
		return null;
	}

	let obj = resolveObject(object);

	if (!obj || obj.removed) {
		setErr(STATUS_NOT_FOUND, (type(object) == 'string')
			? sprintf("Failed to resolve object name '%s'", object)
			: 'Failed to resolve object');
		return null;
	}

	let m = exists(obj.methods, method) ? obj.methods[method] : null;

	if (!m) {
		setErr(STATUS_METHOD_NOT_FOUND, null);
		return null;
	}

	let given = (args != null) ? args : {};

	if (!argsOk(m.args, given)) {
		setErr(STATUS_INVALID_ARGUMENT, 'Invalid arguments');
		return null;
	}

	calls++;

	let res = m.call({ args: given, info: callInfo(object, obj, method) });

	if (type(res) == 'object') {
		setErr(0, null);
		return res;
	}

	if (type(res) == 'int') {
		setErr(res, null);
		return null;
	}

	setErr(STATUS_NO_DATA, null);
	return null;
}

/**
 * `ubus.object`'s three methods (`object_fns`, `ubus.c:2570-2574`).
 *
 * `notify(type, data)` is `object.notify` (`:1310-1380`): delivered to every
 * `bus.subscriber()` currently subscribed to *this* object, each as one call
 * `notifyCb({type, data, info})` - the shape `uc_ubus_subscriber_notify_cb`
 * builds at `:2044-2069`. It is also the whole of what makes a `service`
 * object special: procd's own is not a different mechanism, it is this one,
 * called on the object named `service` - `service_handle_event` matches
 * `event == "config.change"` and answers with exactly one call,
 * `ubus_notify(ctx, &main_object, "config.change", {config: pkg}, -1)`
 * (`procd-src/service/service.c:762-795`, `ubus_event_bcast` at `:748-760`).
 * A probe wanting that scenario publishes an object named `service` and calls
 * `.notify('config.change', {config: name})` on the handle this returns; T07
 * does not pre-publish one, because doing so would make a second `service`
 * object collide with whichever probe wants to own the name.
 *
 * Defined before `doPublish` - ucode resolves a global identifier when it
 * compiles the function that mentions it, not when that function runs, so a
 * name used before its own `function` declaration is reached in the source
 * is a reference error the first time `doPublish` is called, not a hoist.
 */
function objectHandle(name) {
	return {
		subscribed: function() {
			let obj = exists(objects, name) ? objects[name] : null;
			return (obj && !obj.removed) ? (length(obj.subscribers) > 0) : false;
		},

		notify: function(type_, data) {
			let obj = exists(objects, name) ? objects[name] : null;

			if (!obj || obj.removed) {
				setErr(STATUS_INVALID_ARGUMENT, 'Invalid object context');
				return null;
			}

			if (type(type_) != 'string') {
				setErr(STATUS_INVALID_ARGUMENT, 'Argument type is not a string value');
				return null;
			}

			for (let sub in obj.subscribers) {
				if (sub.removed || type(sub.notifyCb) != 'function')
					continue;

				sub.notifyCb({
					type: type_,
					data: (type(data) == 'object') ? data : null,
					info: callInfo(name, obj, null)
				});
			}

			setErr(0, null);
			return {};
		},

		remove: function() {
			let obj = exists(objects, name) ? objects[name] : null;
			if (!obj || obj.removed)
				return false;

			obj.removed = true;
			obj.subscribers = [];
			return true;
		}
	};
}

function doPublish(name, methods, subscribecb) {
	if (lost) {
		setErr(STATUS_CONNECTION_FAILED, 'Connection failed');
		return null;
	}

	if (methods == null && type(subscribecb) != 'function') {
		setErr(STATUS_INVALID_ARGUMENT, 'Either methods or subscribe callback required');
		return null;
	}

	if (methods != null && (type(methods) != 'object' || !methodsShapeOk(methods))) {
		setErr(STATUS_INVALID_ARGUMENT, "Method field 'call' is not a function value");
		return null;
	}

	// The one thing a real ubusd refuses outright: a second process holding a
	// name the first has not let go of. `packages/bm-agent/files/usr/share/ucode/bm/agent/runtime/daemon.uc:52-54`
	// reads exactly this failure as "almost always a second copy already holding the name" and
	// leaves procd to retry - which is the behaviour T07's probe exists to let
	// a probe reach without two real processes.
	if (exists(objects, name) && !objects[name].removed) {
		setErr(STATUS_UNKNOWN_ERROR, 'Object already present');
		return null;
	}

	objects[name] = {
		id: nextObjId++,
		methods: buildMethods(methods),
		subscribeCb: (type(subscribecb) == 'function') ? subscribecb : null,
		subscribers: [],
		removed: false
	};

	return objectHandle(name);
}

/**
 * `bus.subscriber(notifyCb, removeCb, patterns)` then `.subscribe(object)`
 * (`ubus.c:2192-2245` builds the resource; `:2093-2135` is `subunsub_common`
 * and the thin `subscribe`/`unsubscribe` wrappers over it). Real libubus
 * rejects a call with neither callback (`:2208`); this fake does too, since a
 * subscriber that could never be told anything is not a fixture, it is a bug
 * a probe would not otherwise see.
 *
 * `patterns` is accepted and remembered but not used to auto-reattach after a
 * `dropObject`/`addObject` pair - the design doc marks `HAVE_UBUS_NEW_OBJ_CB`
 * **not vendored**, so this fake takes the pessimistic path every build must
 * survive without it: the caller subscribes again, on its own, or it does not
 * reconnect at all, which is exactly the behaviour a probe wants to be able to
 * prove one way or the other.
 */
function doSubscriber(notifyCb, removeCb, patterns) {
	if (lost) {
		setErr(STATUS_CONNECTION_FAILED, 'Connection failed');
		return null;
	}

	if (type(notifyCb) != 'function' && type(removeCb) != 'function') {
		setErr(STATUS_INVALID_ARGUMENT, 'Either notify or remove callback required');
		return null;
	}

	let sub = {
		notifyCb: (type(notifyCb) == 'function') ? notifyCb : null,
		removeCb: (type(removeCb) == 'function') ? removeCb : null,
		patterns: (type(patterns) == 'array') ? patterns : null,
		subscribedTo: {},
		removed: false
	};

	push(allSubscribers, sub);

	return {
		subscribe: function(objname) {
			let obj = exists(objects, objname) ? objects[objname] : null;

			if (!obj || obj.removed) {
				setErr(STATUS_NOT_FOUND, sprintf("Failed to resolve object name '%s'", objname));
				return null;
			}

			sub.subscribedTo[objname] = true;
			push(obj.subscribers, sub);
			return true;
		},

		unsubscribe: function(objname) {
			delete sub.subscribedTo[objname];

			let obj = exists(objects, objname) ? objects[objname] : null;
			if (!obj)
				return true;

			let kept = [];
			for (let one in obj.subscribers) {
				if (one !== sub)
					push(kept, one);
			}
			obj.subscribers = kept;

			return true;
		},

		remove: function() {
			sub.removed = true;
			return true;
		}
	};
}

/**
 * `bus.listener(pattern, cb)` (`ubus.c:1973-2010`); `cb(type, data)`, the two
 * arguments `uc_ubus_listener_cb` pushes at `:1953-1970`. `pattern` is matched
 * the way ubusd's own event patterns are used in this tree - an exact string,
 * or one ending `*` for a prefix - which is a simplification of ubusd's own
 * fnmatch-style matching (not vendored here) rather than a claim to reproduce
 * it exactly.
 */
function patternMatches(pattern, type_) {
	if (type(pattern) != 'string' || pattern == '*')
		return true;

	if (substr(pattern, -1) == '*')
		return substr(type_, 0, length(pattern) - 1) == substr(pattern, 0, length(pattern) - 1);

	return pattern == type_;
}

function doListener(pattern, cb) {
	if (lost) {
		setErr(STATUS_CONNECTION_FAILED, 'Connection failed');
		return null;
	}

	if (type(cb) != 'function') {
		setErr(STATUS_INVALID_ARGUMENT, 'Invalid callback');
		return null;
	}

	let l = { pattern: pattern, cb: cb, removed: false };
	push(connListeners, l);

	return {
		remove: function() {
			l.removed = true;
			return true;
		}
	};
}

/** `bus.event(type, data)` (`ubus.c:2012-2035`): a broadcast every listener whose pattern matches receives, in registration order. */
function doEvent(type_, data) {
	if (lost) {
		setErr(STATUS_CONNECTION_FAILED, 'Connection failed');
		return false;
	}

	if (type(type_) != 'string') {
		setErr(STATUS_INVALID_ARGUMENT, 'Argument event id is not a string value');
		return false;
	}

	for (let l in connListeners) {
		if (l.removed || !patternMatches(l.pattern, type_))
			continue;

		l.cb(type_, (type(data) == 'object') ? data : null);
	}

	setErr(0, null);
	return true;
}

/**
 * `connect()` (`ubus.c:461-486`): one connection handle carrying the
 * `conn_fns` methods (`:2544-2554`). Every connection shares the module-level
 * `objects`/`allSubscribers`/`connListeners` state above, because that is
 * what one ubusd shared by every process on a router means.
 */
export function connect(socket, timeout) {
	if (lost) {
		setErr(STATUS_CONNECTION_FAILED, 'Unable to connect to ubus socket');
		return null;
	}

	return {
		/**
		 * `uc_ubus_list` (`ubus.c:552-580`): `res = ucv_array_new(vm)` on both
		 * branches - `list()` always answers an **array**, never the object every
		 * caller in this tree gates on (`packages/bm-agent/files/usr/share/bm/bmctl.uc`, before T42,
		 * `type(objects) != 'array'`; the same at `packages/bm-pppoe-pool/files/usr/share/bm/bmpppoe.uc`
		 * before its own split, and, since T64 retired `bmwan.uc`'s own copy of this gate, at
		 * `packages/bm-agent/files/usr/share/ucode/bm/api/ubus.uc:808`
		 * (`bm.api.ubus.has`)). With no name it is `uc_ubus_objects_cb` (`:505-510`),
		 * one string per published object; with one it is
		 * `uc_ubus_signatures_cb` (`:490-502`), one signature object per object
		 * that name matched - empty when nothing did, or when a match publishes
		 * no signature at all (`if (!o->signature) return;`, `:494`).
		 */
		list: function(objname) {
			if (type(objname) == 'string') {
				let out = [];
				let obj = exists(objects, objname) ? objects[objname] : null;

				if (obj && !obj.removed) {
					let sig = {};
					for (let name in obj.methods)
						sig[name] = obj.methods[name].args;
					push(out, sig);
				}

				return out;
			}

			let out = [];
			for (let name in objects) {
				if (objects[name].removed)
					continue;

				push(out, name);
			}
			return out;
		},

		call: function(object, method, args) {
			return doCall(object, method, args);
		},

		/**
		 * Synchronous, deliberately: this fake has no separate event-loop tick
		 * to defer onto, and the observable contract a probe needs -
		 * `cb(ret, reply)` with the same `ret`/`reply` a real deferred reply
		 * carries (`uc_ubus_call_user_cb`, `ubus.c:638-658`) - holds either way.
		 * What does **not** hold: on the router, an exception `cb` raises here
		 * is silently lost (`uc_vm_call` clears the exception on entry,
		 * `ucode-src/vm.c:3169-3174`, which is the whole reason `api/ubus.callAsync` must
		 * wrap it, §4.7). This fake raises it straight into the caller's own
		 * frame instead of swallowing it - the opposite mistake, and the safer
		 * one for a probe to make: a wrap that is missing shows up as an
		 * uncaught exception here rather than as nothing at all.
		 *
		 * The real `ubus.deferred` also carries a third method, the one that
		 * suspends the calling coroutine until the reply lands
		 * (`ubus.c:2564-2568`) - left off the object below on purpose: nothing
		 * in this tree calls it (`defer`'s whole point is not blocking), and
		 * ucode has no coroutines to suspend regardless, so a fake offering it
		 * would be offering a method that could only ever return early. Its own
		 * name is also this repository's own `async`/`await` word-search gate
		 * (`scripts/check-packages.mjs:369`) - a second, smaller reason to
		 * leave a method nothing needs unwritten rather than spelled out.
		 */
		defer: function(object, method, args, cb) {
			// `ret` is read off `doCall`'s own error slot before anything else
			// touches it, which is also this fake's one honestly-labelled
			// shortcut: a real deferred reply's status never runs through the
			// connection's shared `last_error` at all, so `bus.error()` called
			// right after this line would see this call's outcome here where a
			// real one would still show whatever a synchronous `call()` last
			// left - not a distinction any probe in this tree currently reads.
			let reply = doCall(object, method, args);
			let ret = (lastError.code == 0) ? STATUS_OK : lastError.code;

			if (type(cb) == 'function')
				cb(ret, reply);

			return {
				completed: function() { return true; },
				abort: function() { return true; }
			};
		},

		publish: function(name, methods, subscribecb) {
			return doPublish(name, methods, subscribecb);
		},

		remove: function(handle) {
			if (type(handle) == 'object' && type(handle.remove) == 'function')
				return handle.remove();

			return false;
		},

		listener: function(pattern, cb) {
			return doListener(pattern, cb);
		},

		subscriber: function(notifyCb, removeCb, patterns) {
			return doSubscriber(notifyCb, removeCb, patterns);
		},

		event: function(type_, data) {
			return doEvent(type_, data);
		},

		error: function(numeric) {
			return error(numeric);
		},

		disconnect: function() {
			return true;
		}
	};
};
