// A netifd carrying a pool of dialled sessions, for the probes only.
//
// The pool daemon's whole hot path is `network.interface dump` folded into its
// session tables, and the shape of that reply is what decides whether the fold
// is a lookup or a walk. At three members either is instant. At five hundred,
// on a router that also has five hundred interfaces of its own, one of them is
// a quarter of a million comparisons per pass.
//
// So this builds the reply at that size, with the fields the daemon reads and
// nothing else, and counts being asked for it.
//
// The per-entry shape is `netifd_dump_status` (`netifd-src/ubus.c:806-880`):
// `up`/`pending`/`available`/`autostart`/`dynamic` are unconditional
// (`:812-816`), but `uptime`, `l3_device`, `ip4table` and `ipv4-address` sit
// inside `if (iface->state == IFS_UP)` blocks (`:819`, `:838`) - real netifd
// does not carry a routing table or an l3 device for an interface that is
// down, so a fixture that did would make the `type(entry.ip4table) == 'int'`
// half of a session fold (`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/service.uc:647`) unreachable by
// any probe built on this file. `errors` is the array `netifd_add_interface_errors`
// builds (`netifd-src/ubus.c:499-504`) - `subsystem` beside `code`, `"pppoe"` because that is
// the proto handler's own name (`netifd-src/proto-shell.c:695`, `state->handler->proto.name`)
// for the one error this file manufactures, `AUTH_FAILED`.

let calls = { dump: 0, status: 0, other: 0 };

export function counts() {
	return { ...calls };
};

export function resetCounts() {
	calls = { dump: 0, status: 0, other: 0 };
};

/** One dialled session, as netifd reports it. */
export function dumpEntry(section, vlan, table, up) {
	let isUp = (up !== false);

	let entry = {
		interface: section,
		proto: 'pppoe',
		device: sprintf('eth1.%d', vlan),
		up: isUp,
		pending: false,
		available: true,
		autostart: true,
		dynamic: false
	};

	if (isUp) {
		entry.uptime = 900;
		entry.l3_device = 'pppoe-' + section;
		entry.ip4table = table;
		entry['ipv4-address'] = [ {
			address: sprintf('100.70.%d.%d', vlan / 256, vlan % 256),
			mask: 32
		} ];
	}
	else {
		entry.errors = [ { subsystem: 'pppoe', code: 'AUTH_FAILED' } ];
	}

	return entry;
};

/**
 * A whole pool, plus however many interfaces belong to somebody else.
 *
 * The foreign ones are the point of the fixture rather than decoration: a fold
 * that placed an interface by walking every pool's member list pays for them on
 * every pass, and a lookup does not.
 */
export function dumpOf(prefix, firstVlan, count, opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let out = [];

	push(out, {
		interface: 'lan',
		proto: 'static',
		device: 'br-lan',
		l3_device: 'br-lan',
		up: true,
		available: true,
		dynamic: false,
		'ipv4-address': [ { address: '10.9.0.1', mask: 24 } ]
	});

	for (let i = 0; i < count; i++) {
		let vlan = firstVlan + i;
		push(out, dumpEntry(sprintf('%s%d', prefix, vlan), vlan, 10000 + vlan, true));
	}

	let foreign = (type(options.foreign) == 'int') ? options.foreign : 0;

	for (let i = 0; i < foreign; i++) {
		push(out, {
			interface: sprintf('other%03d', i),
			proto: 'static',
			device: sprintf('eth2.%d', 100 + i),
			l3_device: sprintf('eth2.%d', 100 + i),
			up: true,
			available: true,
			dynamic: false,
			'ipv4-address': [ { address: sprintf('10.80.%d.1', i % 256), mask: 24 } ]
		});
	}

	return { interface: out };
};

/** Take a list of sections down in a dump that is already built. */
export function setDown(dump, names) {
	let wanted = {};

	for (let one in (type(names) == 'array') ? names : [])
		wanted[one] = true;

	for (let entry in dump.interface) {
		if (wanted[entry.interface] !== true)
			continue;

		entry.up = false;
		entry.errors = [ { subsystem: 'pppoe', code: 'AUTH_FAILED' } ];
		delete entry['ipv4-address'];
		delete entry.uptime;
		delete entry.l3_device;
		delete entry.ip4table;
	}

	return dump;
};

/** A bus that answers from one dump and counts being asked. */
export function bus(dump, opts) {
	let options = (type(opts) == 'object') ? opts : {};

	return {
		call: function(object, method, args) {
			if (object == 'network.interface' && method == 'dump') {
				calls.dump++;
				return options.dumpNull ? null : dump;
			}

			let prefix = 'network.interface.';

			if (substr(object, 0, length(prefix)) == prefix && method == 'status') {
				calls.status++;

				if (options.statusNull)
					return null;

				let name = substr(object, length(prefix));

				for (let entry in dump.interface) {
					if (entry.interface == name)
						return entry;
				}

				return null;
			}

			calls.other++;
			return null;
		},

		listener: function(event, cb) {
			return { remove: function() { return true; } };
		}
	};
};

// ====================================================== a netifd on the bus
//
// Everything above is a FIXTURE BUILDER - it hands back a dump and a hand
// written `bus` that answers from it. What `api/netifd` needs is the other
// thing: a netifd that is PUBLISHED on `./ubus.uc`'s bus, so a probe drives
// `bm.api.ubus.call` for real and this file is on the far side of it. Same
// role `./procd.uc`'s `publish(bus)` plays for `api/procd.running`.
//
// Four objects, and they are netifd's own (`netifd-src/ubus.c`):
//
//   `network`                    `reload` - `main_object` at `netifd-src/ubus.c:217-222`,
//                                `main_object_methods` at `:205-212`
//   `network.interface`          `dump` - `iface_object` at `:1116-1120`,
//                                methods at `:1098-1110`, and THE OBJECT EVERY
//                                NOTIFY IS SENT ON (`:1240`)
//   `network.interface.<name>`   `status`, `up`, `down` - one object per
//                                interface, named at `:1250`
//   `network.device`             `status` - `dev_object`, methods at `:396-402`
//
// THE ONE BEHAVIOUR THIS FILE EXISTS TO MODEL, and the reason a hand-written
// `bus` could not: `reload` APPLIES A PENDING `ip4table` AND SENDS NO NOTIFY.
// That is `interface_change_config`'s `reload_ip` branch - `UPDATE(ip4table,
// reload_ip)` (`netifd-src/interface.c:1369`) into `:1390-1398`, which toggles
// `interface_ip_set_enabled` and then writes resolv.conf and checks state
// (`:1403-1405`) without ever calling `interface_event()`. It is transcribed
// here, not proved here: a probe against this file is evidence that a caller
// READS THE EFFECT BACK, never that netifd is silent (`api/netifd.uc`'s
// header, D47).
//
// `silence()` is the other half - netifd not answering at all, which
// `api/netifd` has to read as `null` and never as "no interfaces".

// name -> the `netifd_dump_status` entry, plus `interface` the way the dump
// and the notify carry it (`ubus.c:966`, `:1238`).
let world = {};
let order = [];

// What has been written to /etc/config/network and not yet applied. `reload`
// is what moves one of these into `world`.
let waiting = {};

// `network.device status` with no name (`netifd-src/device.c:1336-1345`).
let devTable = {};

// Which methods answer nothing at all this instant.
let mute = {};

let asked = { dump: 0, status: 0, up: 0, down: 0, reload: 0, devices: 0, notified: 0 };

// The handle `doPublish` gave back for `network.interface`, which is what
// `notify()` is called on, and the bus itself so a name seeded after
// `publish()` still gets its own object.
let aggregate = null;
let onBus = null;

/** Every call the published objects have taken. */
export function routerCounts() {
	return { ...asked };
};

/** A fresh router: no interfaces, no devices, nothing pending, nothing muted.
 * The published objects are NOT withdrawn - `./ubus.uc` owns those. */
export function resetRouter() {
	world = {};
	order = [];
	waiting = {};
	devTable = {};
	mute = {};
	asked = { dump: 0, status: 0, up: 0, down: 0, reload: 0, devices: 0, notified: 0 };
};

/** Make one method answer nothing. `what` is `dump`, `status`, `devices` or
 * `reload`; a method that answers a non-object is `UBUS_STATUS_NO_DATA` on the
 * router and a failed call, not a successful empty one (`./ubus.uc`'s
 * `doCall`).
 *
 * `reload` is here for the one road `api/netifd.reload()` has that is not the
 * happy one: netifd refusing the call. Refusal is a shape the source really
 * has - `netifd_handle_reload` answers `UBUS_STATUS_NOT_FOUND` when
 * `netifd_reload()` fails (`netifd-src/ubus.c:42-51`, the return at `:48`) -
 * and without a fixture for it a `reload()` that answered true whatever came
 * back would be indistinguishable from one that read the answer. */
export function silence(what, on) {
	mute[what] = (on === true);
};

/** The per-name object for `name`, published on the remembered bus. */
function publishOne(name) {
	if (onBus == null)
		return null;

	return onBus.publish('network.interface.' + name, {
		// THE PER-NAME REPLY CARRIES NO `interface` KEY, and that is not an
		// omission. `netifd_handle_status` is `netifd_dump_status(iface)` and
		// nothing else (`ubus.c:947-949`); the dump adds the name itself
		// (`:966`) and so does the notify (`:1238`). Answering it here would
		// make `api/netifd.status` look right while it forgot to put the name
		// back, which is the one thing this method can prove.
		status: {
			call: function(req) {
				asked.status++;

				if (mute.status === true)
					return null;

				// Belt and braces: the object only exists because `seed()`
				// published it, so a miss here means the store lost the entry
				// after publishing. The ordinary "no such interface" road is
				// the object never being published at all, which `./ubus.uc`
				// answers with UBUS_STATUS_NOT_FOUND on its own.
				if (!exists(world, name))
					return 4;

				let reply = { ...world[name] };

				delete reply.interface;

				return reply;
			},
			args: {}
		},

		up: {
			call: function(req) {
				asked.up++;

				if (!exists(world, name))
					return 4;

				// `interface_set_up` returns at once unless the interface is
				// IFS_DOWN (`netifd-src/interface.c:1145-1146`), so `up` on a
				// live session changes nothing and still answers success.
				if (world[name].up !== true)
					world[name].up = true;

				return {};
			},
			args: {}
		},

		down: {
			call: function(req) {
				asked.down++;

				if (!exists(world, name))
					return 4;

				world[name].up = false;
				return {};
			},
			args: {}
		}
	});
}

/**
 * Put one interface on this router. `entry` is a `netifd_dump_status` shape -
 * `dumpEntry()` above builds one - and must carry `interface`.
 *
 * Seeding after `publish()` publishes the new per-name object too, which is
 * what lets a probe stand up 120 interfaces in a loop and then audit them.
 */
export function seed(entry) {
	if (type(entry) != 'object' || type(entry.interface) != 'string')
		return false;

	let name = entry.interface;

	if (!exists(world, name)) {
		push(order, name);
		publishOne(name);
	}

	world[name] = entry;

	return true;
};

/**
 * Every entry of a `dumpOf()` fixture, seeded into the published router.
 *
 * The fixture builder and the published router were two ways of describing the
 * same thing and a probe had to pick one; since T48 the pool daemon reads
 * netifd through `api/netifd`, so the fixture has to become a router. The entry
 * objects are seeded BY REFERENCE, which is what lets `setDown(dump, names)`
 * keep working afterwards: it edits the very objects the published `status` and
 * `dump` answer from.
 */
export function seedAll(dump) {
	let count = 0;

	for (let entry in ((type(dump) == 'object' && type(dump.interface) == 'array') ? dump.interface : [])) {
		if (seed(entry))
			count++;
	}

	return count;
};

/** What `network.device status` answers. */
export function seedDevices(table) {
	devTable = (type(table) == 'object') ? table : {};
};

/**
 * A written-but-not-applied `ip4table`, the state after a uci commit and
 * before `network reload`. `reload` moves it into the interface, silently.
 */
export function setPending(name, table) {
	waiting[name] = table;
};

/** What the interface carries right now, straight out of the store - so a
 * probe can say what the router holds without going through the bus. */
export function tableOf(name) {
	return (exists(world, name) && type(world[name].ip4table) == 'int') ? world[name].ip4table : null;
};

/**
 * `netifd_ubus_interface_notify` (`ubus.c:1233-1242`): the event name is
 * `interface.update` or `interface.down` (`:1236`), the payload is the
 * interface's name (`:1238`) plus the whole of `netifd_dump_status`
 * (`:1239`), and it goes to the AGGREGATE object (`:1240`) as well as the
 * per-name one (`:1241`). Only the aggregate is modelled: it is the one
 * `api/netifd.subscribe` registers on.
 */
function notifyOf(name, event) {
	if (aggregate == null || !exists(world, name))
		return null;

	asked.notified++;

	return aggregate.notify(event, { ...world[name] });
}

export function notifyUpdate(name) {
	return notifyOf(name, 'interface.update');
};

export function notifyDown(name) {
	return notifyOf(name, 'interface.down');
};

/**
 * A notify of a type `api/netifd` DOES take, carrying no `interface` key -
 * which real netifd never sends (`ubus.c:1238` writes the name into every one)
 * and is therefore the bus answering something else. The type filter passes it
 * and only the name check stops it, so it is the one road to that branch.
 */
export function notifyNameless(event) {
	if (aggregate == null)
		return null;

	asked.notified++;

	return aggregate.notify(event, { up: true, ip4table: 10009 });
};

/** A notify for a type nothing subscribes to, to prove the filter. */
export function notifyOther(name, event) {
	if (aggregate == null)
		return null;

	asked.notified++;

	return aggregate.notify(event, { interface: name });
};

/**
 * Stand the four objects up on `bus` (a connection from `./ubus.uc`) and
 * remember it. Answers the `network.interface` handle, which is what a probe
 * needs to drop the object and replay a netifd restart.
 */
export function publish(bus) {
	onBus = bus;

	bus.publish('network', {
		reload: {
			call: function(req) {
				asked.reload++;

				// Refused, and NOTHING PENDING IS APPLIED - which is what makes
				// the read-back after a refused reload read the OLD table.
				if (mute.reload === true)
					return null;

				// The whole point of this file. Every pending `ip4table` is
				// applied - and NOT ONE NOTIFY IS SENT.
				for (let name in waiting) {
					if (exists(world, name))
						world[name].ip4table = waiting[name];
				}

				waiting = {};

				return {};
			},
			args: {}
		}
	});

	aggregate = bus.publish('network.interface', {
		dump: {
			call: function(req) {
				asked.dump++;

				if (mute.dump === true)
					return null;

				let out = [];

				for (let name in order) {
					if (exists(world, name))
						push(out, world[name]);
				}

				return { interface: out };
			},
			args: {}
		}
	});

	bus.publish('network.device', {
		status: {
			call: function(req) {
				asked.devices++;

				if (mute.devices === true)
					return null;

				if (exists(req.args, 'name'))
					return devTable[req.args.name] ?? 2;

				return { ...devTable };
			},
			args: { name: '' }
		}
	});

	for (let name in order)
		publishOne(name);

	return aggregate;
};
