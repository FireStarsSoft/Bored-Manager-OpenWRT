// The api-layer selftest, as DATA: which read to make, on which api file, with
// which arguments. §11's T29.
//
// WHY THIS IS A `lib/` FILE AND NOT A PROBE. Two readers need this list and
// they live on opposite sides of the install boundary. `packages/ci/probes` is
// shipped by no package at all, and `scripts/check-packages.mjs:1034-1041` reds
// any non-C import that resolves to no file under some package's
// `usr/share/ucode` - so a controller importing a list out of `ci/probes`
// would not build, and `ctl -> probes` is not an edge
// `packages/docs/layers.md#table:edges` allows in any case. Put here, the list
// is installed by the `bm/lib/*.uc` pair `packages/bm-agent/Makefile:126-127`
// already carries, the reverse install gate stays green with no Makefile edit,
// and both readers import the SAME bytes:
//
//   `packages/ci/probes/api/selftest.uc` (this task) runs it against the fakes
//   `agent/ctl/selftest.uc` (T42) runs it on a router, behind `bm.agent selftest`
//
// Two copies of this list would be two answers to "what does the selftest
// read", and the one nobody ran would be the one that rotted.
//
// IT IMPORTS NOTHING, and that is a requirement rather than a happy accident.
// A `lib/` file may not reach `api/` (`layers.md#table:edges`), and this one
// must be readable by a controller, a probe, and a person, without dragging a
// bus or a filesystem behind it. So the api file is named by a STRING and each
// reader maps that string to a module through its own static table - a table,
// not a computed import, because §1.2 has no computed import and ucode has no
// way to spell one that `check-packages.mjs` could follow.
//
// A READ, AND ONE OF THEM LOADS CODE. `bm.api.bm_tree migrations` (below) is a
// read of what migration files exist and what each one declares, and reaching
// the declaration means LOADING the file: `migrations()` runs
// `loadfile(path, {raw_mode:true})()` on every candidate, so everything a
// migration does at MODULE level runs when this list is driven - on a router,
// under `bmctl selftest`, with nobody watching. It stays on the list, because a
// selftest that skipped it would not be reading what the daemon reads. The
// other half of the bargain is a rule on migration authors - declare at module
// level, do nothing there - and the warning a person meets before running the
// verb is in `packages/docs/runbook.md#anchor:hardware-checklist`. Recorded as
// O61; the migration-authoring section that states the rule in full is O88.
//
// EVERY ENTRY IS A READ. That is the invariant the probe asserts rather than
// trusts: it drives the whole list with the recorder fake attached and then
// checks the recorder saw NO write, no `uci.commit`, no service verb, no
// netlink write. A writer that reached this list would be a `bm.agent selftest`
// that changed the router it was asked to describe - on hardware, once, with
// nobody watching. The refusal has to be mechanical.
//
// WHAT AN ENTRY IS. `[api, fn, args]`:
//   api   the module's dotted name, exactly as an importer spells it
//   fn    the exported function's name, exactly as `api/<file>.uc` exports it
//   args  the argument array, spread by the caller; `[]` for a no-argument read
//
// The names are not checked by anything at write time - ucode resolves a name
// when it compiles the function that mentions it, and neither reader mentions
// these, they look them up. So a typo here compiles clean everywhere and fails
// at run time, which is exactly the defect class that put two unresolvable
// calls into 2.5.0. The probe is what catches it: it refuses an entry whose
// module is not in its table, and refuses one whose `fn` is not a function on
// that module, before it calls anything.
//
// WHAT THE ARGUMENTS ARE. Where a read takes one, it is a value this router is
// expected to have or plainly not have - `'lan'`, `'bm-agent'`, `/etc/bm` -
// because the point of a selftest read is that BOTH answers are informative: a
// null from `leaseLimits('lan')` on a router with no `lan` is a fact about that
// router, not a failure of this list.

/**
 * The reads, in the order a report should carry them: `[api, fn, args]` per
 * entry, grouped by the §4 section that owns the api file.
 *
 * Sixty-five entries covering seventeen api modules. It is not every read the
 * layer has - `packages/ci/fixtures/api-coverage.json` is the table about coverage, and
 * this is a selftest - it is the set whose ANSWER, either way, tells an
 * operator something about the router in front of them.
 *
 * Nothing validates these names at write time, and nothing can: ucode resolves
 * a name when it compiles the function that mentions it, and both readers look
 * these up in a table rather than mentioning them. `packages/ci/probes/api/selftest.uc`
 * is what closes that - it refuses an entry whose module is not in its table,
 * and one whose `fn` is not a function on that module, before it calls
 * anything, and `packages/ci/teeth/api-selftest.json` freezes both refusals.
 */
export const READS = [
	// §4.17 - the board, as ubus and /etc/os-release describe it.
	[ 'bm.api.board', 'board', [] ],
	[ 'bm.api.board', 'info', [] ],
	[ 'bm.api.board', 'release', [] ],
	[ 'bm.api.board', 'boardJson', [] ],
	[ 'bm.api.board', 'uid', [] ],

	// §4.14 - /proc. `links` takes an optional accelerated handle; null asks
	// for the ucode reader, which is the only one that exists before M10.
	[ 'bm.api.proc', 'meminfo', [] ],
	[ 'bm.api.proc', 'cpuinfo', [] ],
	[ 'bm.api.proc', 'cpusOnline', [] ],
	[ 'bm.api.proc', 'cpus', [] ],
	[ 'bm.api.proc', 'loadavg', [] ],
	[ 'bm.api.proc', 'osrelease', [] ],
	[ 'bm.api.proc', 'modulesLoaded', [] ],
	[ 'bm.api.proc', 'netdev', [] ],
	[ 'bm.api.proc', 'links', [ null ] ],
	[ 'bm.api.proc', 'uid', [] ],
	[ 'bm.api.proc', 'selfRss', [] ],
	[ 'bm.api.proc', 'processRunning', [ 'mwan3track' ] ],

	// §4.15 - /sys. `macvlan` because the pppoe half needs it and its absence
	// is a finding rather than an error.
	[ 'bm.api.sysfs', 'netDevices', [] ],
	[ 'bm.api.sysfs', 'moduleLoaded', [ 'macvlan' ] ],

	// §4.16 - sysctl, read side only. `set` is a write and is not here.
	[ 'bm.api.sysctl', 'tunables', [] ],
	// The KEY, not the dotted sysctl name. `api/sysctl.uc:114-139` keys its
	// allowlist on `nf_conntrack_max` and `gc_thresh1/2/3`; the dotted spelling is
	// the `sysctl:` FIELD of each entry, and passing it here is a read the door
	// refuses - which would have made this row answer "refused" on every router
	// and looked like a finding about the router.
	[ 'bm.api.sysctl', 'get', [ 'nf_conntrack_max' ] ],
	[ 'bm.api.sysctl', 'conntrack', [] ],

	// §4.12 - dnsmasq. `raiseLimits` and `reload` are writes and are not here.
	[ 'bm.api.dnsmasq', 'leaseFile', [] ],
	[ 'bm.api.dnsmasq', 'leaseLimits', [ 'lan' ] ],
	[ 'bm.api.dnsmasq', 'leases', [] ],
	[ 'bm.api.dnsmasq', 'hookArmed', [] ],

	// §4.11 - firewall. `loaded` takes an options object; `{}` is the default
	// read. `ensureZone`, `commit` and `reload` are writes and are not here.
	[ 'bm.api.firewall', 'zones', [] ],
	[ 'bm.api.firewall', 'lanZone', [ null ] ],
	[ 'bm.api.firewall', 'state', [] ],
	[ 'bm.api.firewall', 'loaded', [ {} ] ],

	// §4.8 - netifd. `up`, `down` and `reload` are writes and are not here.
	[ 'bm.api.netifd', 'dumpMax', [] ],
	[ 'bm.api.netifd', 'dump', [ {} ] ],
	[ 'bm.api.netifd', 'status', [ 'lan' ] ],
	[ 'bm.api.netifd', 'devices', [] ],
	[ 'bm.api.netifd', 'stats', [] ],

	// §4.9 - rtnl, reads only. Every `add`/`remove`/`apply` is a write.
	[ 'bm.api.rtnl', 'backend', [] ],
	[ 'bm.api.rtnl', 'usable', [] ],
	[ 'bm.api.rtnl', 'rules', [] ],
	[ 'bm.api.rtnl', 'allRules', [] ],
	[ 'bm.api.rtnl', 'destRules', [] ],
	[ 'bm.api.rtnl', 'routes', [] ],
	[ 'bm.api.rtnl', 'dumpLinks', [] ],
	[ 'bm.api.rtnl', 'dumpAddrs', [] ],
	[ 'bm.api.rtnl', 'ruleDumpsMade', [] ],

	// §4.10 - the native seam. Both of these answer `available:false` on every
	// router that ships before M10, and saying so is the point.
	[ 'bm.api.fast', 'load', [] ],
	[ 'bm.api.fast', 'report', [] ],

	// §4.19 - apk. `installed` names this package because a router that cannot
	// answer for its own agent is a router whose package database is unreadable.
	[ 'bm.api.apk', 'installed', [ 'bm-agent' ] ],
	[ 'bm.api.apk', 'freeKb', [ {} ] ],

	// §4.5 - uci, read side. Every write path lives behind `commit`.
	[ 'bm.api.uci', 'snapshot', [ 'bm_agent', {} ] ],
	[ 'bm.api.uci', 'get', [ 'bm_agent', 'main', 'guard' ] ],
	[ 'bm.api.uci', 'sectionsOf', [ 'bm_agent', 'main' ] ],
	[ 'bm.api.uci', 'stats', [] ],

	// §4.18 - the one log read, with a pattern from its own closed allowlist.
	[ 'bm.api.logread', 'tail', [ 300, 'pppd' ] ],

	// §4.2 and §4.3 - the tree this agent keeps for itself.
	[ 'bm.api.fs', 'exists', [ '/etc/bm' ] ],
	[ 'bm.api.fs', 'isDir', [ '/etc/bm' ] ],
	[ 'bm.api.fs', 'stat', [ '/etc/bm' ] ],
	[ 'bm.api.fs', 'procSelfStatus', [] ],
	[ 'bm.api.state', 'list', [] ],

	// §4.4 - what is in that tree, by directory.
	[ 'bm.api.bm_tree', 'features', [] ],
	[ 'bm.api.bm_tree', 'keys', [] ],
	[ 'bm.api.bm_tree', 'migrations', [] ],
	[ 'bm.api.bm_tree', 'stashDirs', [] ],

	// §4.13 - procd. `service` and `deferRestart` are writes and are not here.
	[ 'bm.api.procd', 'running', [ 'bm-agent' ] ],
	// Whether a service that may not be installed answers "not installed"
	// differently from "installed, not running" is R8 row 4's question.
	[ 'bm.api.procd', 'running', [ 'mwan3' ] ],

	// §4.21 - the guard policy, which every daemon reads and none of them writes.
	[ 'bm.api.guard', 'policy', [] ]
];
