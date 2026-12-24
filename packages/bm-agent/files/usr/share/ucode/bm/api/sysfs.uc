// What `/sys` says about this router's network devices and its kernel
// modules. §4.15.
//
// `/sys/class/net` is the only place that answers three questions at once
// about a netdev that has not been configured: whether it is behind a real
// bus, whether it is a port of the SoC's switch, and what MAC and link state
// the kernel currently has for it. netifd answers the first two for nothing
// and the third for interfaces it knows about; this file is what
// `bm/pppoe/service.uc:350-362` falls back to when netifd does not answer,
// and what `bm/facts.uc:362-406` counts physical ports with.
//
// A MISSING FILE IS A MISSING FIELD AND NEVER A MISSING DEVICE, which is the
// whole discipline of `netDevices()` and is not defensive programming. A
// switch port has no `speed` until it has a link and answers `-EINVAL` to the
// read when it does not (`bm/facts.uc:386-388`'s comment records exactly
// that); a bridge has no `device` symlink; a virtual device has no
// `phys_switch_id`. A reader that dropped a device because one of its five
// files was absent would report a router with fewer ports than it has, and
// `facts.uc:359-360, 369` names that as the failure it guards `nicsKnown` against.
//
// `device` IS A YES-OR-NO HERE, NOT A PATH, and that is a deliberate
// narrowing. On a router `/sys/class/net/<n>/device` is a symlink into the
// bus tree, and what every caller in this tree asks of it is whether it is
// there at all (`facts.uc:378-381` uses `access()` and nothing else); reading
// where it points would need `readlink`, which `api/fs` does not offer, and
// `packages/ci/fakes/fs.uc:385`'s `realpath` answers its own argument, so a
// path field would be a field no probe could tell right from wrong.
//
// WHAT THE FAKE CANNOT PROVE ABOUT THIS FILE (the D47 rule):
//   - `/sys` in a probe is `packages/ci/fakes/fs.uc`'s in-memory store, seeded
//     by hand. No line here has been run against a router's own sysfs in this
//     repository; the FILE NAMES are transcribed from the two parsers this
//     file replaces and the CONTENT shapes from `packages/ci/fakes/proc.uc`.
//   - that store's `stat()` answers `type:'directory'` only for a path some
//     probe called `mkdir` on (`fakes/fs.uc:111-113, 311-323`), where a
//     router's `/sys/module/<name>` is a directory the kernel made. So
//     `moduleLoaded`'s three answers are proved against a store that was told
//     what a directory is, never against a kernel.
//   - nothing here is proved against a device whose `speed` file exists and
//     answers `-EINVAL`, because the fake has no way to fail a read of a file
//     that is present. `digits()` refuses `-1` and any other non-digit body,
//     which is the same answer, reached one step earlier.

// WHAT EACH FUNCTION HERE ANSWERS (`packages/docs/layers.md#anchor:api-answers`):
//   a VALUE     the walk, or `true`/`false` from `moduleLoaded()`. False is an
//               ANSWER - the kernel has no module by that name - and is the
//               one shape §4's `false` clause allows.
//   a REFUSAL   `{ok:false, reason, detail, ...}` from `bm.lib.errors.refusal`
//               (`bm/lib/errors.uc:65`, `isRefusal` at `:102`). Two roads: a
//               `/sys/class/net` holding more than `DEVICE_MAX` devices, and a
//               name `moduleLoaded()` will not join onto a path. Both are the
//               caller's to fix and both refuse forever if retried.
//   `null`      `/sys` did not answer - the directory would not list, or
//               `/sys/module` is not a directory - so nothing here can say.
//               Retry, fall back, or tell an operator.
// The second and third are DIFFERENT VALUES because they call for opposite
// responses, and `moduleLoaded()`'s refusals used to be null like its "could
// not tell", which left a caller one value for both.

import { exists as pathExists, isDir, listDir, readText } from 'bm.api.fs';
import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

const SYS_NET = '/sys/class/net';
const SYS_MODULE = '/sys/module';

// One `operstate`, `address`, `speed` or `phys_switch_id` is a word, a MAC, a
// number or a short hex string. The ceiling is a refusal rather than a trim
// (`api/board.uc`'s `capped()` writes out why): a truncated MAC still parses
// as a MAC.
const FIELD_BYTES = 256;

// How many entries `netDevices()` will describe before it refuses. Each one
// costs five reads, so a 5,000-session PPPoE router would be 25,000 file
// opens in one call - and the answer to "what are this router's devices" on
// that box is netifd's dump (`api/netifd.dump`, which refuses above its own
// `dump_max` in exactly this shape), not a sysfs walk. The refusal is a
// POLICY refusal and therefore an object rather than a null, per §4's second
// convention: a caller can tell "too many to walk" from "there is no sysfs".
const DEVICE_MAX = 512;

const DIGITS = /^[0-9]+$/;

// A kernel module name, which is what `/sys/module` holds. The check is here
// because the name becomes a PATH SEGMENT below - the one place in this file
// where a caller's string is joined onto a path.
const MODULE_NAME = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * One POLICY REFUSAL, said twice: a sentence an operator finds in `logread`,
 * and the `{ok:false, reason}` the caller gets back.
 *
 * `slug` is what a view renders off (`bm/lib/errors.uc:59-63`), `why` is the
 * sentence, and `extra`'s keys - `known` and `max` for the ceiling - are what
 * lets that view say anything useful about it. The log wording is unchanged
 * from when this answered null, because `packages/ci/probes` reads some of
 * these sentences by hand.
 */
function refuse(what, slug, why, extra) {
	let out = (type(extra) == 'object') ? extra : {};

	out.detail = why;

	err('sysfs.' + what + ' refused: ' + why);

	return refusal(slug, out);
}

/** One thing `/sys` DID NOT SAY: null, plus a line an operator can find. A
 * separate function from `refuse()` because the two mean opposite things to
 * whoever gets them - this one is worth retrying and worth reporting, and a
 * refusal is worth neither. */
function unread(what, why) {
	err('sysfs.' + what + ': ' + why);

	return null;
}

/** A `/sys` attribute as a trimmed string, or null for absent AND for empty -
 * an attribute that reads back as nothing has not answered the question. */
function attribute(path) {
	let body = readText(path, FIELD_BYTES);

	if (type(body) != 'string')
		return null;

	let one = trim(body);

	return length(one) ? one : null;
}

/**
 * A `/sys` attribute as a positive int, or null.
 *
 * `speed` is the reason for the "positive" part: a netdev with no carrier
 * answers `-1` or fails the read outright with `-EINVAL`
 * (`bm/facts.uc:386-388`), and -1 is not a speed. Through a digit match
 * rather than `int()`, because `int('-1')` is a number and `int('')` is NaN,
 * and neither is an answer.
 */
function attributeInt(path) {
	let one = attribute(path);

	if (one === null || !match(one, DIGITS))
		return null;

	let value = int(one);

	return (value > 0) ? value : null;
}

/**
 * `[{name, device, operstate, address, speed, switchId}]`, or `null` when
 * `/sys/class/net` would not list at all, or `{ok:false, reason:'too-large',
 * known, max}` when it holds more devices than `DEVICE_MAX`. An optional name
 * list reads only existing members of that set, deduplicated, and applies the
 * same ceiling to attribute reads rather than to the router's whole inventory.
 *
 * THREE ANSWERS AND A CALLER MUST TELL THEM APART: `type(answer) == 'array'`
 * is the walk; `null` is "sysfs did not answer, change nothing"; the object
 * is "this api declined to walk it". `facts.uc:359-360, 369` carries the same
 * distinction as a `nicsKnown` flag beside a count, so that a zero is never
 * read as "this router has no network"; the refusal shape is
 * `api/netifd.uc:372`'s, so that the two doors that can decline a large read
 * decline it in one spelling.
 *
 * IT IS BUILT BY `bm.lib.errors.refusal` NOW rather than written out as an
 * object literal here, so `isRefusal()` is what a caller tests with and the
 * keys cannot drift from `api/netifd`'s. `known`, `max` and `reason` are what
 * they were; `detail` is new and carries the sentence that goes to `logread`.
 *
 * EVERY DEVICE IS LISTED, `lo` INCLUDED. `facts.nics()` drops `lo` and keeps
 * only devices with a `device` or a `phys_switch_id` (`:371-384`) - but that
 * is a decision about what counts as a physical port, and a decision is
 * `model`'s work, not this layer's (`packages/docs/layers.md#table:layers`).
 * What is here is the read; the five fields are exactly what a classifier
 * needs to make that call without coming back to `/sys` for a sixth.
 *
 * THE ORDER IS WHATEVER `listDir` ANSWERED and nothing here imposes one - a
 * caller that needs an order sorts. `api/proc.links().names()` next door DOES
 * sort, which is the reason to say so: two neighbouring readers of the same
 * router differ here, and only one of them used to write it down.
 */
export function netDevices(wanted) {
	let selected = null;
	if (wanted != null) {
		if (type(wanted) != 'array' || length(wanted) > DEVICE_MAX)
			return refuse('netDevices', 'device-window', 'a named read needs at most 512 device names');
		selected = {};
		for (let name in wanted) {
			if (type(name) != 'string' || !match(name, /^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}$/))
				return refuse('netDevices', 'not-a-device-name', 'a named read needs valid device names');
			selected[name] = true;
		}
	}
	let names = listDir(SYS_NET);

	if (type(names) != 'array')
		return unread('netDevices', SYS_NET + ' would not list');
	// Listing names is cheap; the ceiling bounds attribute opens. Keep absence
	// distinct from an unread directory, and never read an unlisted path.
	if (selected !== null) names = filter(names, (name) => selected[name] === true);

	if (length(names) > DEVICE_MAX) {
		return refuse('netDevices', 'too-large',
			SYS_NET + ' holds ' + length(names) + ' devices, above the ' + DEVICE_MAX + ' this will walk - the netifd dump is the road on a router this size',
			{ known: length(names), max: DEVICE_MAX });
	}

	let out = [];

	for (let name in names) {
		let base = SYS_NET + '/' + name;
		let mac = attribute(base + '/address');

		push(out, {
			name: name,
			device: pathExists(base + '/device'),
			operstate: attribute(base + '/operstate'),
			address: (mac !== null) ? lc(mac) : null,
			speed: attributeInt(base + '/speed'),
			switchId: attribute(base + '/phys_switch_id')
		});
	}

	return out;
};

/**
 * Whether a kernel module is loaded: `true`, `false`, a REFUSAL for a name
 * this door will not join onto a path, or `null` for "could not tell".
 *
 * THE NULL IS THE POINT. `bm/pppoe/service.uc:388-390` answers this question
 * with `type(lsdir('/sys/module/macvlan')) == 'array'` and treats a false as a
 * warning rather than a refusal, precisely because it cannot tell a kernel
 * that has no `macvlan` from a `/sys` it could not read; with the two
 * separated, a caller can refuse on the first and stay quiet on the second.
 *
 * AND THE BAD NAME IS NOW A FOURTH VALUE, not a third. `moduleLoaded(null)`
 * used to answer `null`, the same value as "there is no `/sys/module` here" -
 * one answer for "fix your call" and for "the router did not say", which are
 * opposite instructions (`packages/docs/layers.md#anchor:api-answers`). It is
 * `{ok:false, reason:'bad-argument', detail}` now.
 *
 * **THE TRAP THAT CREATES.** A refusal is an OBJECT and objects are truthy, so
 * `if (moduleLoaded(name))` reads a refused call as "yes, it is loaded" where
 * it used to read as no. A caller tests `=== true`, `=== false` and
 * `isRefusal()`, or tests nothing.
 *
 * THIS AND `api/proc.modulesLoaded()` ANSWER DIFFERENT QUESTIONS, and the
 * shape of the difference is the one claim here with no `file:line` behind
 * it. `/proc/modules` lists what was INSERTED; `/sys/module` is understood to
 * carry directories for built-in modules as well - conditionally, for the
 * ones that expose parameters - so a kernel with the module compiled in can
 * answer false there and true here. NO KERNEL IS VENDORED IN THIS TREE, so
 * that sentence gets the same honest treatment `api/proc.uc`'s `COMM_MAX`
 * gets: it is what this file was written against, not something a reader can
 * check from here, and the two answers are not asserted against each other
 * anywhere in CI.
 *
 * `bm/agent/ctl/hardware.uc:363-386 flowOffloadKernel()` is what the pair replaces (moved there at T66), and it
 * reads NEITHER of them twice: its three sources are `/proc/modules` (`agent/ctl/hardware.uc:364`,
 * matched at `agent/ctl/hardware.uc:366`), `/lib/modules/<release>/nft_flow_offload.ko` (`agent/ctl/hardware.uc:376`)
 * and `/lib/modules/<release>/modules.builtin` (`agent/ctl/hardware.uc:379`). `/sys/module` is not
 * one of them; a controller wanting that whole answer joins this door,
 * `api/proc.modulesLoaded()` and a `/lib/modules` read of its own.
 */
export function moduleLoaded(name) {
	if (type(name) != 'string' || !match(name, MODULE_NAME))
		return refuse('moduleLoaded', 'bad-argument', sprintf('%J', name) + ' is not a module name - letters, digits, underscores and dashes, 1 to 64 of them, and nothing that could become a second path segment');

	if (!isDir(SYS_MODULE))
		return unread('moduleLoaded', SYS_MODULE + ' is not a directory, so nothing here can say what is loaded');

	return isDir(SYS_MODULE + '/' + name);
};
