// Reading /etc/config/bm_wanbind into the running process: once at start, and
// again without stopping.
//
// T63, out of `service.uc`. `load` builds one engine state per instance and
// hands the pass controller its suppliers; `reloadConfig` is what
// `reload_service` asks for over ubus - and therefore what `/sbin/reload_config`,
// a hand `uci commit bm_wanbind` and LuCI's Save & Apply all reach - and it keeps
// every instance whose section did not change.
//
// THE ORDER IN `reloadConfig` IS THE INVARIANT, and it is the one every door
// onto an instance has to keep: TAKE RULES OFF BEFORE THE CONFIG STOPS
// DESCRIBING THEM. An instance switched off, deleted, newly refused or moved to
// new numbers is flushed by its OLD state - the numbers and the subnet its rules
// were actually written against - BEFORE the registry is replaced, because after
// that nothing this package holds can name those rules. `instance_set` does the
// same for the one instance it edits (`ctl/instance_set.uc`, step four).
//
// A BARE `config.change` DOES NOTHING HERE [F17]. procd emits one whenever the
// file is committed, and this daemon does not subscribe to it: a reload is asked
// for explicitly - the init script's `reload_service` - so a Save that is still
// being made across several commits is not rebuilt half way through.

import { err, notice } from 'bm.lib.log';

import * as cfg from 'bm.wanbind.ctl.config';
import * as engine from 'bm.wanbind.ctl.engine';

import * as seats from 'bm.wanbind.ctl.seats';
import * as events from 'bm.wanbind.ctl.events';
import * as flushCtl from 'bm.wanbind.ctl.flush';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as leaseEvents from 'bm.wanbind.ctl.lease_events';
import * as triggers from 'bm.wanbind.ctl.triggers';

/**
 * Read the config and build one state per instance.
 *
 * Done once, at start - and by every one-shot caller before its verb: `bmwan`,
 * the offline verbs and every probe in this package. The re-read of a running
 * daemon is `reloadConfig` below, which keeps what did not change.
 */
export function load() {
	let snap = cfg.snapshot({ log: true });

	// The pass controller is handed the two things it cannot work out for
	// itself, and they are SUPPLIERS rather than values: a pass runs from a
	// timer armed minutes ago, and this function rebuilds both between two of
	// them.
	//
	// HERE AND NOT IN `start()`, because `load()` is what every caller runs.
	// `start()` is the daemon's alone - `bmwan`, the offline verbs and every
	// probe in this package call `load()` and then a verb - so an attach that
	// only happened in `start()` left the pass with no instances to walk and
	// `pass()` answering an empty list on every road but the daemon's.
	passCtl.attach({
		instances: seats.each,
		main: seats.main
	});

	// And the store is asked to say when it is read whole, so a lease that
	// arrives before then is held rather than spent [P15].
	leaseEvents.attach();

	seats.setMain(cfg.main(snap));

	let instances = {};
	let order = [];

	for (let one in cfg.instances(snap)) {
		if (!one.enabled) {
			notice('instance ' + one.id + ' is disabled; its rules will be removed');
			continue;
		}

		instances[one.id] = engine.create(one);
		push(order, one.id);
	}

	seats.replace(instances, order);
	triggers.rebuild(snap);

	notice(sprintf('loaded %d instance(s), reconciling every %ds', length(order), seats.main().interval));

	// The bindings are not loaded here - `bm.wanbind.config` re-reads them on
	// every pass, so a section added over ubus or by hand is in force at the
	// next one without anything having to be restarted. What is worth saying
	// once at start is how many there are and whether the band they are
	// numbered in is safe, because a band that is not is a refusal every future
	// `bind` will hit and this is the first place anybody would see it.
	let band = cfg.directBand(snap);

	if (band.reason)
		err('direct_pref_base: ' + band.reason);

	notice(sprintf('%d binding(s) in the file, numbered in %d-%d', length(cfg.directBindings(snap)), band.base, band.top));
};

/**
 * Re-read the configuration without stopping.
 *
 * What this replaces is a restart, and on a router carrying five hundred
 * bindings a restart is not a small thing: stopping runs `bmwan flush`, which
 * takes every rule off, and starting writes them all back. For the second or
 * two in between, every bound address falls back to the router's ordinary
 * routing - and `/sbin/reload_config`, or Save & Apply in LuCI, is enough to
 * cause it, because procd watches this package's file.
 *
 * An instance's pool and queue are this process's own memory, so an instance
 * whose section has changed is rebuilt and loses its sticky choices; one whose
 * section has not is left exactly as it is. The bindings need nothing: they are
 * re-read from the file on every pass.
 */
export function reloadConfig() {
	let snap = cfg.snapshot({ log: true });
	let before = seats.all();
	let wasEnabled = seats.main().enabled;

	seats.setMain(cfg.main(snap));

	// The same 1->0 edge `settingsSet` has, because this is the same switch
	// reached through the other door - `reload_service` over ubus, and so
	// `/sbin/reload_config`, a hand `uci commit bm_wanbind`, and LuCI's Save &
	// Apply. `settingsSet` takes every instance's rules off before the config
	// stops describing them; this kept every instance state verbatim and flushed
	// nothing.
	//
	// That was cosmetic while the fast path still seated and readdressed clients
	// through this door. It is not cosmetic now: `pass()` skips the instance half
	// while the switch is off and `lease()` refuses, so every client rule and the
	// fail-closed catch-all would stay on the router with nothing left to
	// maintain or remove them - a LAN fenced into a table nobody is filling.
	// Turning a feature off has to take its rules off whichever way it is reached.
	let taken = {};

	if (wasEnabled && !seats.main().enabled) {
		for (let one in cfg.configured(snap)) {
			if (!one.usable)
				continue;

			let out = flushCtl.flush({ instance: one.id });

			taken[one.id] = true;

			if (!out.ok) {
				err(sprintf('instance %s: the pools were switched off but its rules could not be taken off (%s); run `bmwan flush --instance %s` by hand, or the LAN stays pointed at a table nothing is filling',
					one.id, out.reason, one.id));
			}
		}
	}

	// And whatever the new file no longer runs, before the map that can still
	// name it is thrown away.
	//
	// The rebuild below drops an instance the new snapshot does not keep -
	// deleted, switched off, or newly refused - and removed nothing from the
	// router. After that nothing could: `pass()` walks the instances the daemon
	// holds, and even `flush({})` walks those plus the sections the file still
	// has. A section switched off kept its fail-closed catch-all, pointing that
	// whole LAN at a table holding an unreachable default; a section DELETED kept
	// it past every pass, past a full flush, and past `apk del`, with no way left
	// to name it but `ip rule del` by hand.
	//
	// Flushed here, through `flush`, so it goes by the OLD state - the numbers
	// and the subnet those rules were actually written against - and inherits the
	// scoping refusal rather than widening onto a sibling.
	let keeping = {};

	for (let one in cfg.instances(snap)) {
		if (one.enabled)
			keeping[one.id] = true;
	}

	for (let id in before) {
		if (keeping[id] || taken[id])
			continue;

		let held = before[id];
		let out = flushCtl.flush({ instance: id });

		taken[id] = true;

		if (!out.ok) {
			// Keep what it would take to try again. The rebuild below throws
			// the registry away, and with it the numbers and the subnet
			// these rules were written against - so without this the section
			// leaving the file makes them unnameable by anything this package
			// offers, for ever.
			flushCtl.strand(id, held.instance, held.lanCidr);

			err(sprintf('instance %s is no longer one this daemon runs, and its rules could not be taken off yet (%s); they are remembered and every later flush will try again - `bmwan flush --instance %s` once the LAN is back, or `bmwan flush` to take off every rule this package wrote',
				id, out.reason, id));
		}
		else {
			flushCtl.unstrand(id);
		}

		// Its history goes with it. A ring naming an instance the file no longer
		// runs is a page of seats nobody holds.
		events.forget(id);
	}

	// And an instance the file keeps but has MOVED. Its rules were written
	// against the old priority range and the old catch-all, so an engine rebuilt
	// on the new numbers cannot name them - the old catch-all would sit there
	// pointing a LAN at a table nothing fills, underneath the new one.
	//
	// `instanceSet` flushes by the previous section for exactly this reason. This
	// is the same edit through the other door, and it has to do the same thing.
	// Here rather than in the rebuild below, because the registry is replaced
	// there and `flush` would then go by the NEW numbers and take nothing off.
	// Compared inline: `instanceMoves` is declared below this function and ucode
	// has no hoisting.
	for (let one in cfg.instances(snap)) {
		if (!one.enabled || taken[one.id])
			continue;

		let had = before[one.id];

		if (had == null)
			continue;

		if (had.instance.lan == one.lan &&
		    had.instance.rulePrefBase == one.rulePrefBase &&
		    had.instance.catchAllPref == one.catchAllPref &&
		    had.instance.catchAllTable == one.catchAllTable &&
		    had.instance.rangeFrom == one.rangeFrom &&
		    had.instance.rangeTo == one.rangeTo)
			continue;

		let moved = flushCtl.flush({ instance: one.id });

		if (!moved.ok) {
			err(sprintf('instance %s was edited to different numbers, but the rules written against the old ones could not be taken off (%s); run `bmwan flush --instance %s` by hand',
				one.id, moved.reason, one.id));
		}
	}

	let instances = {};
	let order = [];

	let rebuilt = 0;
	let kept = 0;

	for (let one in cfg.instances(snap)) {
		if (!one.enabled) {
			notice('instance ' + one.id + ' is disabled; its rules are taken off below');
			continue;
		}

		let had = before[one.id];

		// Compared as the record the engine was built from, because that is
		// exactly what would be different about the state if it were rebuilt.
		// Anything else - a rename, a comment - is not worth a pool of sticky
		// choices being thrown away.
		if (had != null && sprintf('%J', had.instance) == sprintf('%J', one)) {
			instances[one.id] = had;
			kept++;
		}
		else {
			instances[one.id] = engine.create(one);
			rebuilt++;
		}

		push(order, one.id);
	}

	seats.replace(instances, order);
	triggers.rebuild(snap);

	let band = cfg.directBand(snap);

	if (band.reason)
		err('direct_pref_base: ' + band.reason);

	// The interval may have moved, and the timer is armed against the old one.
	passCtl.schedule();

	notice(sprintf('re-read /etc/config/bm_wanbind: %d instance(s) unchanged, %d rebuilt, %d binding(s) in the file',
		kept, rebuilt, length(cfg.directBindings(snap))));

	let due = passCtl.soon('reload');

	return {
		ok: true,
		instances: length(order),
		kept: kept,
		rebuilt: rebuilt,
		pending: true,
		due: due
	};
};
