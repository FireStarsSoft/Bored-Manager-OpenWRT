// The four numbers everything else quotes, and the comparison that orders them.
//
// FOUR NUMBERS, FOUR REASONS, and the whole point is that no two of them move
// together. Each says something a different reader has to be able to trust,
// and collapsing any pair would make one reader refuse over a change it
// cannot see:
//
//   RELEASE        what was installed. Has to match PKG_VERSION in the
//                  Makefile and packages/version.json; `npm run
//                  packages:check` fails the build when they disagree
//                  (`scripts/check-packages.mjs:324` reads this file at this
//                  exact path, which is why it does not move into `bm/lib/`)
//   API_VERSION    the contract with the module. It moves only when the shape
//                  of a call changes in a way an older module cannot cope
//                  with. Installing a newer agent must not, on its own, take a
//                  working router away from an older app - and from module
//                  3.7.0 that is load-bearing rather than polite: the module
//                  has no shell road left to fall back to, so an agent whose
//                  API version is newer than the module knows is driven with a
//                  row saying the module is the thing to update, never refused
//   CONFIG_SCHEMA  the shape of the data on disk - what a downgrade is
//                  refused on and what the migration chain counts up to
//   BMFAST_ABI     the boundary between this agent and a shared object
//                  loaded INTO it (§4.9's seam, §4.10's door). Added by T20,
//                  the first task that imports it; `bm/api/fast.uc` checks it
//                  for EXACT equality and takes the ucode road on anything
//                  else. Each of the three above is visible to somebody
//                  outside this process - the module, /etc, a package
//                  manager - and this one is visible to none of them, which
//                  is the whole reason it is a fourth number. Each has its
//                  own argument on its own declaration below
//
// This file is layer `lib` and not `model`, at a path outside `bm/lib/`:
// `packages/docs/layers.md#table:paths` carries it as a named exception, for
// the gate and for `bm/agent/runtime/daemon.uc:44`, which imports it as `bm.version`.
//
// `parse`/`compare`/`isNewer` are the only code here. They are asserted by
// `packages/ci/probes/model/version.uc` (T34) - before that they had no probe
// at all, which for the three functions a downgrade check turns on is the one
// gap in this file worth naming [F32].

import { matchText as match } from 'bm.lib.pattern';

export const RELEASE = '3.0.0';

// 4 is the 3.0.0 cut-over (T84): `requirements` and `install_packages` are
// gone from the table, `guard` on `update_apply`/`update_rollback` is a string
// where it was a bool, and `config_restore` and `tune_set` take the same key.
// Every one of those is a change an older module cannot cope with by reading
// the reply, which is what this number is for.
export const API_VERSION = 4;

// The shape of the data on disk - configuration and the agent's own state.
// A third number rather than a reuse of one above, because it moves for a
// third reason: a release that only fixes a bug touches neither, a release
// that adds a ubus call touches API_VERSION, and only a release that changes
// what is written to /etc touches this. It is what a downgrade is refused on,
// and what the migration chain counts up to.
//
// 2 is the pool-of-members shape of /etc/config/bm_pppoe: pools carry a mode
// and per-VLAN member sections instead of a sequence range. Old pool sections
// are left in place for delete-only handling; the step to 2 stamps and moves
// nothing, but it has to exist so the chain is unbroken.
//
// 3 is the scoped instance in /etc/config/bm_wanbind: `config instance` may
// carry `range_from`/`range_to` and `clients_per_wan`. Nothing is moved by the
// step - every section written before it means the whole LAN and one client per
// WAN, which is what an absent option already reads as. It moves because the
// gate has to run the other way: a 2.3.0 build reading a section with a range
// would bind the whole LAN behind a whole-LAN catch-all and blackhole every
// address outside the range, silently, on a router somebody had deliberately
// scoped. Refusing to start is the only honest answer to that.
export const CONFIG_SCHEMA = 3;

// The C accelerator's ABI, and a fourth number for a fourth reason.
//
// `bmfast` is a shared object that answers the same handle interfaces
// `bm/api/rtnl*.uc` answers in ucode (§4.9's seam, §4.10's door). Nothing
// ships one before M10; this number is what says whether the one a router HAS
// speaks the shape this agent was built against. `bm/api/fast.uc` asks the
// module `version()` and refuses it - `{available:false, reason}`, never a
// null - when `version().abi` is not exactly this.
//
// WHY IT IS NOT `API_VERSION` AND NOT `RELEASE`. The three numbers above move
// when something a DIFFERENT program can see changes: the module's contract,
// the shape on disk, the package. This one moves when the boundary between
// this agent and a shared object loaded INTO it changes - a handle gaining a
// method, a record gaining a field, a page() answering a different shape - and
// none of those is visible to the module, to /etc, or to a package manager.
// Reusing API_VERSION would mean a release that added one ubus method also
// refused every accelerator on every router, which is the opposite of what a
// version check is for.
//
// EXACT EQUALITY, NOT "AT LEAST". A shared object is loaded into this
// process's own address space and its handles are called on the hot path of
// every rule pass; a mismatch is not a feature that degrades, it is a
// structure read at the wrong offset. Anything but the number this agent was
// written against takes the ucode road, which is always there.
//
// 1 is the first: `rules4`, `routes4`, `addrs4`, `apply`, `routeReplace`,
// `routeRemove`, `verifyPresent`, `usable`, plus `links` and `leases` for
// `api/proc` and `api/dnsmasq` - the handle list §4.9 spells out.
export const BMFAST_ABI = 1;

// `1.2.10` -> [1, 2, 10]. Anything that is not three dotted numbers - a build
// somebody hand-edited, an empty string from a file that was not there - comes
// back null, and every caller treats null as "cannot be compared" rather than
// as zero. Reading an unparseable version as 0.0.0 would make it older than
// everything, which is the exact wrong answer for a downgrade check.
export function parse(text) {
	if (type(text) != 'string')
		return null;

	let parts = match(trim(text), /^([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	return parts ? [ int(parts[1]), int(parts[2]), int(parts[3]) ] : null;
};

// -1, 0 or 1, or null when either side could not be parsed. Null is deliberate:
// a caller deciding whether an update is a downgrade has to be able to tell
// "older" from "no idea", and refuse on the second rather than proceed.
export function compare(left, right) {
	let a = parse(left);
	let b = parse(right);

	if (!a || !b)
		return null;

	for (let i = 0; i < 3; i++) {
		if (a[i] != b[i])
			return (a[i] < b[i]) ? -1 : 1;
	}

	return 0;
};

// True when `candidate` is strictly newer than `current`. Unknown on either
// side is not newer: an update the agent cannot reason about is one it does not
// take.
export function isNewer(candidate, current) {
	return compare(candidate, current) === 1;
};
