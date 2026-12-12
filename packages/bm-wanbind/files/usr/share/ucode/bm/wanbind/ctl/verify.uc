// What the last pass decided, held up against what the kernel is holding.
//
// T62 CREATED THIS FILE WITH THE READER, because `instance_set`'s eighth step
// is "and then what the kernel is actually holding" and that step is this
// function. T63 added the ubus `verify` verb over it, and `bmwan verify` reaches
// the same verb at T64 - which is why this is its own file rather than a helper
// inside `instance_set`: three doors ask one question, and a second copy of it
// would be the check that agreed with a router the other two could see was
// wrong. It never arms a guard (§5.2): it writes nothing.
//
// Reads and answers; writes nothing, deliberately. A pass that finds a rule
// missing writes it again, which is the right thing for a pass and the wrong
// thing for a question - somebody asking what the difference *is* has to be
// able to ask twice and get the same answer both times.

import * as rtnl from 'bm.api.rtnl';

import * as cfg from 'bm.wanbind.ctl.config';

import * as seats from 'bm.wanbind.ctl.seats';
import * as ruleset from 'bm.wanbind.ctl.rules';
import * as direct from 'bm.wanbind.ctl.direct';
import * as lanCtl from 'bm.wanbind.ctl.lan';
import * as wansCtl from 'bm.wanbind.ctl.wans';

function text(value) {
	return type(value) == 'string' ? value : '';
}

/**
 * `missing` is a rule this daemon believes it wrote and the kernel is not
 * holding. That is not hypothetical: a Bored Manager module older than 3.4.0
 * sweeps the whole binding band every two seconds while it is connected and
 * deletes every rule no record of its own describes, which on a router this
 * daemon is binding is all of them.
 *
 * `extra` is the other direction - a rule sitting inside one of this daemon's
 * own claims that nothing here wants. Anything outside every claim appears in
 * neither list and is never counted: it belongs to another tool or to whoever
 * administers the router, and this method has no opinion about it.
 */
export function rules(id, snap) {
	let present = rtnl.rules();

	if (present === null) {
		return {
			ok: false,
			read: false,
			checked: 0,
			present: 0,
			missing: [],
			extra: [],
			reason: 'the router\'s ip rules could not be read, so there was nothing to compare against'
		};
	}

	// Keyed on the destination as well as the source, because one of the things
	// this daemon writes has no source at all: a LAN-local escape is `to <that
	// LAN> lookup main`, and against a source-keyed table every one of them
	// looked like the same rule - so the whole band verified as one entry that
	// was never there.
	let held = {};

	for (let one in rtnl.destRules() ?? [])
		held[sprintf('%d||%s|%d', one.pref, one.dst, one.table)] = true;

	for (let one in present)
		held[sprintf('%d|%s||%d', one.pref, one.cidr, one.table)] = true;

	let wanted = {};
	let order = [];

	let want = function(pref, cidr, dst, table, who, source) {
		let key = sprintf('%d|%s|%s|%d', pref, cidr, dst, table);

		if (key in wanted)
			return;

		wanted[key] = { pref: pref, cidr: cidr, dst: dst, table: table, id: who, source: source };
		push(order, key);
	};

	for (let st in seats.each()) {
		if (length(id) && st.instance.id != id)
			continue;

		for (let mac in st.devices) {
			let device = st.devices[mac];

			if (!device.wan || type(device.pref) != 'int' || type(device.table) != 'int')
				continue;

			if (!length(text(device.ip)))
				continue;

			want(device.pref, device.ip + '/32', '', device.table, mac, st.instance.id);
		}

		// The blocks the fail-closed catch-all is written as, which is the one
		// rule group whose absence is not one client going astray but a whole
		// LAN leaking out of the router's default connection.
		for (let cidr in st.scope)
			want(st.instance.catchAllPref, cidr, '', st.instance.catchAllTable, 'catch-all', st.instance.id);
	}

	// The hand-placed bindings belong to no instance, so a call that named one
	// leaves them out - the same rule `reconcile` follows for the same reason.
	if (!length(id)) {
		for (let row in direct.bindings()) {
			if (!(row.state in [ 'bound', 'held', 'fallback' ]))
				continue;

			if (row.pref < 1 || row.table < 1 || !length(text(row.ip)))
				continue;

			want(row.pref, row.ip + '/32', '', row.table, row.id, 'manual');
		}

		// And the LAN-local escapes, which belong to no instance either. They
		// were written and never checked: a band removed by hand, or refused by
		// the kernel, left every bound address unable to reach its own network
		// with nothing anywhere saying so.
		let local = cfg.localBand(snap);

		if (local.usable && local.enabled) {
			let list = wansCtl.bus() ? wansCtl.dumpNow() : null;

			if (list !== null) {
				let cidrs = ruleset.localEscapeCidrs(lanCtl.classify(list, lanCtl.statements(null)));
				let n = 0;

				for (let cidr in cidrs) {
					if (local.base + n > local.top)
						break;

					want(local.base + n, '', cidr, 254, cidr, 'local');
					n++;
				}
			}
		}
	}

	let missing = [];
	let found = 0;

	for (let key in order) {
		if (held[key] === true)
			found++;
		else
			push(missing, wanted[key]);
	}

	let extra = [];
	let counted = {};

	let stray = function(one, source) {
		let key = sprintf('%d|%s||%d', one.pref, one.cidr, one.table);

		if (key in wanted || counted[key] === true)
			return;

		counted[key] = true;
		push(extra, { pref: one.pref, cidr: one.cidr, dst: '', table: one.table, id: '', source: source });
	};

	for (let st in seats.each()) {
		if (length(id) && st.instance.id != id)
			continue;

		for (let one in ruleset.ownedClientRules(present, st.instance, st.lanCidr))
			stray(one, st.instance.id);

		for (let one in present) {
			if (one.pref == st.instance.catchAllPref)
				stray(one, st.instance.id);
		}
	}

	if (!length(id)) {
		let band = cfg.directBand(snap);
		let stamped = {};

		for (let one in cfg.directConfigured(snap)) {
			if (one.pref >= 1)
				stamped[sprintf('%d', one.pref)] = true;
		}

		for (let one in ruleset.directOwned(present, band.base, band.top, stamped))
			stray(one, 'manual');
	}

	return {
		ok: (!length(missing) && !length(extra)),
		read: true,
		checked: length(order),
		present: found,
		missing: missing,
		extra: extra,
		reason: null
	};
};

/** `verify`: what the last pass decided, against what the kernel is holding.
 * Writes nothing. The reply is `rules()`'s, key for key. */
export function verify(args) {
	let out = rules(text((type(args) == 'object') ? args.instance : ''));

	return {
		ok: out.ok,
		read: out.read,
		checked: out.checked,
		present: out.present,
		missing: out.missing,
		extra: out.extra,
		reason: out.reason
	};
};
