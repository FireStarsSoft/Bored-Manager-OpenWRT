// /etc/config/bm_wanbind, read once per pass and validated on the way in.
//
// Everything downstream - the pool, the engine, the rules - is given a record
// out of this file and never touches UCI itself. That is what makes the engine
// testable and, more to the point, what makes a broken instance one refusal
// with a name in it rather than a daemon that half works.
//
// WHAT THIS FILE IS AFTER T53. The readers are gone from it. `config main` is
// `bm/wanbind/model/config_main.uc`, `config instance` is
// `model/config_instances.uc`, and the one-to-one bindings with their two
// priority bands are `model/config_bindings.uc` - three pure files that take
// plain data and answer plain data, with no cursor, no C module and no router
// under them. What is LEFT here is the one thing they cannot be: the single
// read of the file, and the accessors every caller already names.
//
// THE ONE READ, AND WHY IT IS STILL ONE. Every reader used to open its own
// cursor, and the readers call each other: `directConfigured()` needs the band,
// the band needs the instances, and the instances are a second walk of the same
// file. Answering `bindings` cost seven opens of /etc/config/bm_wanbind and
// answering `info` cost five. At four instances that is invisible. At five
// hundred bindings it is the pass. So the file is read once, into `snapshot()`,
// and the accessors below hand back pieces of it.
//
// THE READ IS NOW `bm.api.uci.snapshot`, WHICH IS WHERE THE CACHE QUESTION
// LIVES. This file used to say "nothing is cached between calls and that is
// deliberate: jffs2 stores one second of mtime resolution, and `bind` commits a
// section and then reads it back inside the same second to decide whether what
// it wrote is usable - a cache would answer that read with the file as it was
// before the write." That hazard is real and `api/uci` was built knowing it:
// `api/uci_state.settled()` refuses to remember - and refuses to serve - any
// file whose mtime is within two seconds of now, so the read-back `bind` does
// inside its own second cannot be served from a cache, because nothing was ever
// put in one. What IS cached is a file nobody has touched for two seconds,
// which is every read on an idle router and none of the reads this comment was
// written about. The invariant is unchanged and now has a gate behind it
// (`packages/ci/probes/api/uci.uc`) instead of an absence of code.
//
// Two section types live here. `config instance` is a whole LAN sharing a pool
// of WANs, and `config direct` is one address nailed to one port by hand. This
// file no longer knows what either of them means.
//
// Layer: ctl - this is `bm/wanbind/ctl/config.uc`, the home T65 moved this
// body to; the flat `config.uc` is now a re-export shim and T66 deletes it. It
// is a caller of `api/uci` and a reader of the models like any other.
//
// T65 dropped four dead exports on the move: `uciName`, `bindableIp`,
// `bindableMac` and `instance` had zero callers repo-wide, so none of the four
// came with the rest.

import { debug, err } from 'bm.lib.log';

// The one door to /etc/config/*. The readers below take what it answers.
import { snapshot as readPackage } from 'bm.api.uci';

import * as mainModel from 'bm.wanbind.model.config_main';
import * as instanceModel from 'bm.wanbind.model.config_instances';
import * as bindingModel from 'bm.wanbind.model.config_bindings';

const PACKAGE = 'bm_wanbind';

/**
 * The whole configuration, from one read.
 *
 * `log` is what the reconcile pass sets and nothing else does. Refusals are
 * sentences somebody has to act on, and they were once written to syslog by the
 * reader that found them - which is once per ubus call, per refused section, on
 * a router that answers a call every five seconds. They are collected here and
 * written once a pass.
 *
 * THE ORDER OF THE FOUR READS IS THE DEPENDENCY, not a preference: the band is
 * refused against the usable instances, the LAN-local band is refused against
 * the band AND the instances, and a binding is refused against the band and the
 * instances both. Reading them in any other order would mean refusing a binding
 * against a band that had not been decided yet.
 */
export function snapshot(opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let snap = readPackage(PACKAGE);

	if (snap.read !== true) {
		// No config file at all, or one that would not load. The models answer
		// the shipped defaults and empty lists for exactly this, so a router
		// that lost /etc/config/bm_wanbind still answers questions and still
		// reconciles - it simply has no instances to reconcile.
		debug('cannot read ' + PACKAGE + ': ' + (type(snap.reason) == 'string' ? snap.reason : 'no reason given'));
	}

	let mainRecord = mainModel.readMain(snap);
	let instances = instanceModel.readInstances(snap);
	let refusals = [];

	if (mainRecord.reason)
		push(refusals, mainRecord.reason);

	let usable = [];

	for (let one in instances) {
		if (one.reason) {
			push(refusals, 'instance ' + one.id + ': ' + one.reason);
			continue;
		}

		push(usable, one);
	}

	let band = bindingModel.bandFrom(snap, usable);

	if (band.fallbackReason)
		push(refusals, band.fallbackReason);

	let local = bindingModel.localFrom(snap, band, usable);

	if (local.reason)
		push(refusals, local.reason);

	let all = bindingModel.readDirect(snap, { base: band.base, top: band.top, instances: usable });
	let bindings = [];

	for (let one in all) {
		if (one.reason) {
			push(refusals, 'binding ' + one.id + ': ' + one.reason);
			continue;
		}

		push(bindings, one);
	}

	// By name, because every ubus call that edits one thing looks it up by name
	// and a linear scan of five hundred bindings per call is the same waste in
	// a different place.
	let instanceById = {};
	let directById = {};

	for (let one in instances)
		instanceById[one.id] = one;

	for (let one in all)
		directById[one.id] = one;

	if (options.log) {
		for (let one in refusals)
			err(one);
	}

	return {
		read: (snap.read === true),
		// The file as `bm.api.uci.snapshot` handed it over, carried rather than
		// re-read. `bm.wanbind.model.bind_plan` splices the section a write
		// would put there into this list and reads the result back through the
		// same reader that produced `direct` below - which is how `bind_check`
		// and `bind` came to give one answer about a write that revives a
		// refused section (T56). Nothing else reads it.
		sections: (type(snap.sections) == 'array') ? snap.sections : [],
		main: mainRecord,
		instances: instances,
		usable: usable,
		band: band,
		local: local,
		direct: all,
		bindings: bindings,
		instanceById: instanceById,
		directById: directById,
		refusals: refusals
	};
};

/**
 * Whichever snapshot the caller already has, or a fresh one.
 *
 * The readers below all take an optional snapshot for the same reason: a verb
 * that answers one question takes one and threads it through everything it
 * calls, and a caller that has no reason to care still gets the file read
 * correctly. The wrappers are what keeps the second kind working.
 */
function given(snap) {
	return (type(snap) == 'object' && type(snap.main) == 'object') ? snap : snapshot();
}

/** The global section: whether the daemon runs, and how often it reconciles. */
export function main(snap) {
	return given(snap).main;
};

/**
 * Every instance in the file, refused ones included, in file order.
 *
 * `id` is the UCI section name, which is what every other surface names an
 * instance by - so a section written as `config instance 'home'` is `home`
 * everywhere, and an anonymous section gets the name UCI gave it.
 *
 * `reason` is null when the instance is usable and the refusal sentence when it
 * is not. Every surface that shows somebody their configuration reads this one
 * rather than `instances()`, because an instance that has simply disappeared
 * from every list is the hardest kind of mistake to find: nothing is broken,
 * nothing is red, and the row that should be there is not. The sentence here is
 * the same sentence syslog gets.
 */
export function configured(snap) {
	return given(snap).instances;
};

/** Every usable instance, in file order. What the engine runs on. */
export function instances(snap) {
	return given(snap).usable;
};

/** Where a one-to-one binding's priorities may sit, and whether they may. */
export function directBand(snap) {
	return given(snap).band;
};

/**
 * The LAN-local escape band: whether it is wanted, where it sits, and whether
 * it may sit there.
 */
export function localBand(snap) {
	return given(snap).local;
};

/** Every binding in the file, refused ones included, in file order. */
export function directConfigured(snap) {
	return given(snap).direct;
};

/** Every usable binding, in file order. What the reconcile writes rules for. */
export function directBindings(snap) {
	return given(snap).bindings;
};

/** One binding by name, or null - refused ones are not findable. */
export function directBinding(id, snap) {
	let one = given(snap).directById[id];

	return (one != null && one.reason == null) ? one : null;
};
