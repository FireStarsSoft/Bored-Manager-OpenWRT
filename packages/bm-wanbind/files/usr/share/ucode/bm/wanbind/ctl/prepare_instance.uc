// The same two things, for an instance: a table per WAN in its pool, and a
// forwarding from its LAN to every zone that pool sits in.
//
// This is the half that used to be done by the app over SSH, and moving it into
// the daemon is the whole of what makes an instance work on a router nothing is
// connected to. The zones are collected from the pool rather than named in the
// configuration, because which zone a WAN is in is a fact about the router that
// can change without the instance changing at all.
//
// It is a separate file from `ctl/prepare.uc` rather than a separate function in
// it for the reason §11.0 gives: the flat file was seven hundred lines
// after the codecs and the readers left, and one controller may not hold it
// under the ceiling [U7]. The seam is the one the code already had - a batch of
// bindings walks a list and claims pairs out of a shared cover, while an
// instance writes a NUMBERED SET and deletes everything above its length, which
// is a different shape of write with a different failure.

import { err, notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';
import { arrayOr, objectOr, text } from 'bm.lib.uci_values';

import * as fwd from 'bm.wanbind.model.forwardings';
import * as prep from 'bm.wanbind.ctl.prepare';
import * as tableCtl from 'bm.wanbind.ctl.tables';

// /etc/config/bm_pppoe's table windows.
import * as pools from 'bm.wanbind.ctl.pools';

/**
 * The forwardings this package wrote for instances: id -> list of
 * `{section, src, dest, render}`.
 *
 * `rows` is `ctl/prepare.sections().rows` for a caller that has already read
 * them - `sweep` asks this and the binding half's question off one read. Read
 * here when it has not.
 *
 * `render` is fw4's own verdict and is carried for the two questions the
 * binding half asks with it: the section is present either way, and it is cover
 * only when it renders.
 */
export function instanceForwardings(rows) {
	let source = (type(rows) == 'array') ? rows : prep.sections().rows;
	let out = {};

	for (let one in arrayOr(source)) {
		if (type(one) != 'object')
			continue;

		let id = fwd.instanceForwardingId(one.section);

		if (!length(id))
			continue;

		if (!(id in out))
			out[id] = [];

		push(out[id], {
			section: text(one.section),
			src: text(one.src),
			dest: text(one.dest),
			render: one.render === true
		});
	}

	return out;
};

/**
 * Everything one instance needs written.
 *
 * Answers the same shape `prepare` does, so one caller can deal with both.
 */
export function prepareInstance(instance, pool, view, ctx) {
	let options = objectOr(ctx);
	let taken = objectOr(options.taken);
	let known = (type(options.tablePools) == 'array') ? options.tablePools : pools.read();
	let changed = [];
	let stamped = [];
	let owedNetwork = false;
	let out;

	let id = text(instance.id);
	if (!match(id, fwd.SAFE_ID))
		return prep.refusePrepare(sprintf('%s cannot be used as a firewall section name', id), changed);

	let verdicts = objectOr(objectOr(view).byName);
	let uci = prep.openConfig();

	if (!uci)
		return prep.refusePrepare('cannot open /etc/config', changed);

	// --- a routing table per WAN in the pool.
	//
	// Every one of them, not only the first: an instance hands each client a
	// different WAN, so a pool member without a table of its own is a client
	// whose rule points at an empty table and falls through to main - bound on
	// every surface, on the default connection in fact.
	//
	// Through the one allocator, which is what gives this road the LAN guard it
	// never had: `bind` refused a name netifd calls a LAN and this loop did not,
	// so an instance whose pool named one wrote `option ip4table` onto it and
	// took that subnet out of the router's main table (T59, and the reason the
	// guard now lives at the write rather than at each door).
	for (let wan in arrayOr(pool)) {
		let table = tableCtl.allocateWanTable(wan.name, {
			uci: uci,
			stamped: wan.table ? wan.table : 0,
			taken: taken,
			whose: sprintf('instance %s', id),
			verdicts: verdicts,
			tableBase: options.tableBase,
			tablePools: known,
			tableWindows: options.tableWindows,
			bus: options.bus,
			facts: options.facts
		});

		if (!table.ok) {
			out = { ok: false, changed: changed, network: owedNetwork, firewall: false, stamped: stamped, reason: table.reason };
			return (options.defer === true) ? out : prep.applyReloads(out, options.bus, options);
		}

		if (table.wrote) {
			push(changed, sprintf('%s now puts its routes in table %d', wan.name, table.table));
			push(stamped, wan.name);
			owedNetwork = true;
		}
	}

	// --- a forwarding from the LAN's zone to every zone the pool sits in.
	let lanVerdict = verdicts[instance.lan];
	let lanZone = lanVerdict ? text(lanVerdict.zone) : '';

	if (!length(lanZone)) {
		out = {
			ok: false,
			changed: changed,
			network: owedNetwork,
			firewall: false,
			stamped: stamped,
			reason: sprintf('%s is in no firewall zone, so there is no source zone to forward its clients from',
				instance.lan)
		};
		return (options.defer === true) ? out : prep.applyReloads(out, options.bus, options);
	}

	let zones = [];
	let seen = {};

	for (let wan in arrayOr(pool)) {
		let verdict = verdicts[wan.name];
		let zone = verdict ? text(verdict.zone) : '';

		if (!length(zone) || zone == lanZone || seen[zone] === true)
			continue;

		seen[zone] = true;
		push(zones, zone);
	}

	if (length(zones) > fwd.MAX_INSTANCE_ZONES) {
		out = {
			ok: false,
			changed: changed,
			network: owedNetwork,
			firewall: false,
			stamped: stamped,
			reason: sprintf('this pool sits in %d firewall zones and %d is the most one instance forwards to',
				length(zones), fwd.MAX_INSTANCE_ZONES)
		};
		return (options.defer === true) ? out : prep.applyReloads(out, options.bus, options);
	}

	// Written as a numbered set rather than one section per zone name, so that
	// a pool losing a zone leaves no section behind: the whole set is rewritten
	// from index 0 and everything above the new length is deleted.
	let owedFirewall = false;
	let existing = objectOr(instanceForwardings())[id];
	let held = {};

	for (let one in arrayOr(existing))
		held[one.section] = one;

	for (let i = 0; i < length(zones); i++) {
		let section = fwd.instanceForwardingName(id, i);
		let was = held[section];

		// Present, right, and rendered. A held section fw4 will not render lets
		// nothing through - `uci set firewall.bmw_home_0.enabled='0'` is what
		// somebody debugging writes, and a restored firewall backup is the other
		// way in - and nothing here ever rewrote one, so `prepared.forwardings`
		// counted it, `bmwan` printed "N firewall forwarding(s) let its LAN out
		// over the pool", and every client the instance seated was dropped.
		if (was && was.src == lanZone && was.dest == zones[i] && was.render === true)
			continue;

		uci.set('firewall', section, 'forwarding');
		uci.set('firewall', section, 'src', lanZone);
		uci.set('firewall', section, 'dest', zones[i]);
		// Cleared rather than left: `uci.set` of the section type leaves an
		// `option enabled '0'` or an `option family` exactly where it was, so
		// rewriting the pair alone would have written a section fw4 still skips.
		uci.delete('firewall', section, 'enabled');
		uci.delete('firewall', section, 'family');
		push(changed, sprintf('%s -> %s is forwarded', lanZone, zones[i]));
		owedFirewall = true;
	}

	for (let i = length(zones); i < fwd.MAX_INSTANCE_ZONES; i++) {
		let section = fwd.instanceForwardingName(id, i);

		if (!(section in held))
			continue;

		uci.delete('firewall', section);
		owedFirewall = true;
	}

	if (owedFirewall && !uci.commit('firewall')) {
		out = {
			ok: false,
			changed: changed,
			network: owedNetwork,
			firewall: false,
			stamped: stamped,
			reason: sprintf('could not write the firewall forwardings for instance %s', id)
		};
		return (options.defer === true) ? out : prep.applyReloads(out, options.bus, options);
	}

	out = { ok: true, changed: changed, network: owedNetwork, firewall: owedFirewall, stamped: stamped, reason: '' };
	return (options.defer === true) ? out : prep.applyReloads(out, options.bus, options);
};

/** Take an instance's numbered set of forwardings off the router. */
export function withdrawInstance(id, ctx) {
	let options = objectOr(ctx);
	let one = text(id);

	if (!match(one, fwd.SAFE_ID))
		return 0;

	let uci = prep.openConfig();

	if (!uci)
		return 0;

	let removed = 0;

	for (let i = 0; i < fwd.MAX_INSTANCE_ZONES; i++) {
		let section = fwd.instanceForwardingName(one, i);

		if (uci.get('firewall', section) == null)
			continue;

		uci.delete('firewall', section);
		removed++;
	}

	if (!removed)
		return 0;

	if (!uci.commit('firewall')) {
		err(sprintf('the firewall forwardings for instance %s could not be removed', one));
		return 0;
	}

	if (options.defer !== true && !prep.reloadFirewall())
		err(sprintf('the firewall forwardings for instance %s were removed and fw4 was not reloaded, so they are still in force', one));

	notice(sprintf('instance %s: %d firewall forwarding(s) removed', one, removed));
	return removed;
};
