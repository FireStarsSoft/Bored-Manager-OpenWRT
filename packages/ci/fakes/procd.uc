// procd's `service list`, in memory, for the probes only.
//
// §4.13 of the design doc has `api/procd.running(name)` read the router's
// truth over the bus it already has - `bus.call('service', 'list', {name})`
// - never `pidof` ("absent on some BusyBox builds"). That call is plain ubus,
// already faked whole by `./ubus.uc`; what nothing else in this directory can
// answer is the *data* procd's own `service` object would hand back, because
// that data comes from procd's instance table, not from anything ucode's
// `ubus` module models. This file is that table: `seed`/`setRunning` write
// it, `list` reads it back in the exact shape `service_handle_list` walks
// (`procd-src/service/service.c:514-544`) over `service_dump`
// (`:482-512`) and `instance_dump` (`procd-src/service/instance.c:1668-1684`)
// - `{ <service>: { instances: { <instance>: { running, pid?, exit_code? } } } }`
// - filtered by `name` exactly the way the real handler is, so a probe
// wiring this into a published `service` object (`publish`, below) gets the
// one behaviour `api/procd.running` actually depends on: asking for one name
// does not hand back every service on the router.
//
// `instances` itself is left off a service entirely when it has none
// (`service_dump`, `:501-506`, `if (!avl_is_empty(&s->instances.avl))`) - a
// service declared with zero instances is `{}`, not `{ instances: {} }` - and
// `instance_dump` always adds `term_timeout` (`instance.c:1683`) and skips an
// invalid instance outright (`:1671-1673`, `if (!in->valid) return;`), neither
// of which this file models: nothing built on it yet reads either one.
//
// A service absent from this store answers `{}` from `list`, not an entry
// with `running: false` - the design doc is explicit that an unregistered
// name must stay distinguishable from a stopped one ("only services
// registered through `service set` appear… a name absent… answers `null`
// (unknown), never `false`"). Manufacturing a `false` here would make that
// distinction impossible for anything built on this fake to get right.

let services = {};
let askedNames = [];

function svc(name) {
	if (!exists(services, name))
		services[name] = { instances: {} };
	return services[name];
}

/**
 * Probe setup: declare a service with its instances, replacing whatever was
 * there. `instances` is `{name: {running, pid}}`; an instance not mentioned
 * defaults to stopped.
 */
export function seedService(name, instances) {
	let out = { instances: {} };

	for (let iname in (type(instances) == 'object') ? instances : {}) {
		let one = instances[iname];
		let running = (type(one) == 'object') ? (one.running === true) : false;

		out.instances[iname] = {
			running: running,
			pid: running ? ((type(one.pid) == 'int') ? one.pid : 1) : null,
			exitCode: running ? null : ((type(one) == 'object' && type(one.exitCode) == 'int') ? one.exitCode : 0)
		};
	}

	services[name] = out;
};

/** Flip one instance's running state, the way `instance_start`/exit would. */
export function setRunning(name, inst, running, pid) {
	let s = svc(name);

	s.instances[inst] = {
		running: running === true,
		pid: (running === true) ? ((type(pid) == 'int') ? pid : 1) : null,
		exitCode: (running === true) ? null : 0
	};
};

/** Take a service off the table entirely - `service delete`. */
export function removeService(name) {
	delete services[name];
};

export function reset() {
	services = {};
	askedNames = [];
};

/** Every `name` filter `list()` was asked with, `null` standing for "every service". */
export function listsAsked() {
	let out = [];
	for (let one in askedNames)
		push(out, one);
	return out;
};

/**
 * `service list [{name}]` - `service_handle_list`, `service.c:514-544`: every
 * service when `name` is omitted or `null`, one when it is given, and a name
 * matching nothing answers `{}` rather than an error (the real handler's loop
 * simply adds nothing).
 */
export function list(name) {
	push(askedNames, (type(name) == 'string' && length(name)) ? name : null);

	let out = {};

	for (let sname in services) {
		if (type(name) == 'string' && length(name) && sname != name)
			continue;

		let instances = {};
		let hasInstances = false;

		for (let iname in services[sname].instances) {
			hasInstances = true;

			let inst = services[sname].instances[iname];
			let entry = { running: inst.running };

			if (inst.running)
				entry.pid = inst.pid;
			else
				entry.exit_code = inst.exitCode;

			instances[iname] = entry;
		}

		out[sname] = hasInstances ? { instances: instances } : {};
	}

	return out;
};

/**
 * Convenience, not a requirement: publish a `service` object on `bus` (a
 * connection from `./ubus.uc`) whose `list` method answers from this store -
 * the wiring a future `api/procd.running()` probe needs, written once so it
 * is not retyped in every probe that wants it. `bus.publish`'s own duplicate-
 * name refusal applies unchanged, so publishing twice on one bus fails the
 * second time exactly as two real daemons racing for `service` would.
 */
export function publish(bus) {
	return bus.publish('service', {
		list: {
			call: function(req) {
				return list((type(req.args) == 'object' && type(req.args.name) == 'string') ? req.args.name : null);
			},
			args: { name: '', verbose: false }
		}
	});
};

/**
 * `service_handle_event`'s whole reaction to a `config.change` event, on the
 * router: one notify, `{config: pkg}`, on procd's own `service` object
 * (`procd-src/service/service.c:762-795`, `ubus_event_bcast` at `:748-760`).
 * `handle` is what `publish()` above returned - `ubus.uc`'s `objectHandle`
 * already carries the `notify(type, data)` this is built from - so a probe
 * reaching this scenario does not have to re-derive `.notify('config.change',
 * {config: name})` by hand each time it wants one.
 */
export function notifyConfigChange(handle, pkg) {
	return handle.notify('config.change', { config: pkg });
};

/** Controlled task delivery for procd.serviceAsync probes. No fork is made;
 * the probe can distinguish a result from a child finished without output. */
export function serviceTaskDouble() {
	let body = null;
	let output = null;
	let ended = false;
	let raising = false;
	let starts = 0;
	return {
		task: function(fn, cb) {
			starts++;
			body = fn;
			output = cb;
			return { finished: function() {
				if (raising) die('service task exit unread');
				return ended;
			} };
		},
		run: function() { output(body()); },
		answer: function(value) { output(value); },
		finish: function() { ended = true; },
		raiseFinished: function(value) { raising = value; },
		starts: function() { return starts; }
	};
};
