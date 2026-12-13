// A working uci, in memory, for the probes only - and, since F02, one that
// models WHICH PACKAGES A CURSOR HAS LOADED, because that is the difference
// between a write that reaches /etc/config and a write that does nothing.
//
// Deliberately not in ../stubs: that directory is on the search path for
// every module load the check does, and a module that started writing
// configuration during a syntax check would be a worse problem than the one the
// stubs solve. This file is put on the path only by the probe runner, which
// wants the writes to actually happen so it can read them back.
//
// ---------------------------------------------------------------------------
// WHAT THIS FILE TRANSCRIBES, and where each line of it comes from
//
// `set` with three arguments creates a section of that type, with four sets an
// option (`uc_uci_set`, `ucode-src/lib/uci.c:1014`) - and a fourth argument of
// the empty string DELETES the option instead: "A value of `""` (empty string)
// can be used to delete an existing option" (`:964-965`, demonstrated
// `:1010-1011`). `get` with two arguments answers the section's TYPE
// (`:639-642`) and with three the option (`:632-636`). `get_all(pkg, sec)` is
// `section_to_uval(vm, ptr.s, -1)` (`:623`), so it carries `.name`, `.type`,
// `.anonymous` and NO `.index` (`:551-556`); `get_all(pkg)` is
// `package_to_uval` (`:629`, `:567-583`), which numbers every section `i++` in
// file order and hangs that on `.index` (`:578`). `foreach` counts EVERY
// section and hands the callback `i - 1` (`:1973-1980`), skips another type
// before it builds anything (`:1976-1977`), stops when a callback answers
// exactly `false` (`:1990-1994`), and answers false when nothing matched at all
// (`:1988`, `:1998`). `delete` is `:1163`, `rename` with three arguments
// renames the section and leaves it where it is (`:1384`, `:1435`), `reorder`
// is `:1509`.
//
// THE LOADED LIST, WHICH IS THE WHOLE OF F02. Every read and every write loads
// the package into the cursor "if not already present" - the same sentence on
// `get` (`:654-655`), `get_all` (`:701-702`), `get_first` (`:746-747`), `set`
// (`:970-971`), `delete` (`:1127-1128`), `rename` (`:1344-1345`) and `reorder`
// (`:1449-1450`), and in code on `foreach`, which walks the cursor's own root
// list first and calls `uci_load` ONLY when that walk found nothing
// (`:1961-1970`). `commit`, `save` and `revert` do NOT: all three route through
// `uc_uci_pkg_command`, which resolves the name with `uci_lookup_package` over
// the ALREADY-LOADED list and `err_return(UCI_ERR_NOTFOUND)`s when it is not
// there (`:1585-1586`). A FRESH CURSOR HAS LOADED NOTHING, so
// `cursor().commit(pkg)` answers null and /etc/config is left exactly as it
// was. That is D47: `api/uci`'s every write path begins with
// `loadInto(cur, pkg)` for this reason, and against the eight-method cursor
// this file used to define - no `load`, no `unload` - every one of those writes
// refused, silently, in every probe that used the shared fake.
//
// `changes` is the one call in that family that DOES load: `changes_to_uval`
// walks the root list, calls `uci_load` itself when the walk found nothing, and
// unloads again afterwards when it was the one that loaded (`:1789-1803`,
// `:1825-1826`). Modelled that way here rather than lumped in with `commit`,
// because the difference is exactly why `api/uci_commit.changes()` is the one
// function in that file with no `loadInto` in front of it.
//
// `load()` DISCARDS FIRST. "By invoking `load()` explicitly, a potentially
// loaded stale configuration is discarded and reloaded from the file system"
// (`:397-401`) - and in code, not only in the doc-comment: `uc_uci_load`
// unloads any copy already in the root list and then loads (`:431-436`). That
// is the F06 line, and the only thing in the whole module that undoes a stale
// cursor. `unload()` answers true when the package was loaded and FALSE when it
// was not - not null - and null only for an argument that is not a string
// (`:451-453`, `:474-475`, `:477-485`).
//
// ---------------------------------------------------------------------------
// WHAT THIS FILE DOES NOT MODEL, and therefore what a probe against it cannot
// prove. Four deliberate deviations, each with the reason it is one:
//
//   1. ONE STORE, SHARED BY EVERY CURSOR, and a write is visible to every other
//      cursor the moment it is made. On a router a write sits in the writing
//      cursor until `save()` or `commit()`. The arrangement is what the write
//      paths need rather than a convenience: `service.bind` opens a cursor,
//      writes a section, commits, and then asks `bm.wanbind.config` - which
//      opens a cursor of its own - to read it back and say whether it is a
//      binding this router can act on. So NOTHING HERE CAN PROVE that an
//      uncommitted write is invisible to another process.
//   2. A CURSOR IS NOT STALE UNLESS A PROBE ASKS FOR IT (`staleCursors(true)`).
//      With it off, a kept cursor sees every later write - which is the
//      opposite of the router, where a cursor answers from the copy it loaded
//      until `load()` discards it. It is off by default because most probes in
//      this tree hold ONE cursor for a whole file to seed a fixture with, and
//      read it back after the daemon under test has written through cursors of
//      its own; with staleness on, every one of those read-backs would answer
//      from a copy taken before the daemon ran. So: any assertion about a
//      cursor's LIFETIME - F06, `load()` discarding, `open()` handing a caller
//      a cursor that goes stale - must turn it on first, and an assertion that
//      a kept cursor saw a later write with it off is asserting this fake, not
//      the router.
//   3. A PACKAGE IS CREATED BY THE FIRST `set()`. On a router a `set` on a
//      package with no `/etc/config/<pkg>` fails, because the implicit load
//      does; here it makes the package, because that is how every probe in this
//      tree seeds a fixture. Everything else refuses a package nothing created,
//      the way `lookup_ptr` does (`:615-616`) - `get`, `get_all`, `foreach` and
//      `changes` all answer null for one.
//   4. THAT A COMMIT LEAVES THE PACKAGE LOADED is libuci's - `uci_commit(ctx,
//      &pkg, false)` (`:1556`) reloads it through the pointer it was handed -
//      and libuci is NOT vendored in this tree. rpcd depends on the same fact
//      (`rpcd-src/uci.c:1448-1450` loads, commits, unloads), which is as far as
//      a citation reaches from inside this repository. Marked rather than
//      dressed up: a second `commit()` on one cursor answers true here, and if
//      that is wrong on the hardware the probes that rest on it are wrong too.
//
// ---------------------------------------------------------------------------
// WHAT IT COUNTS. What the code under test DID to get at the store, rather than
// what it wrote.
//
// The writes are already visible - the store is right there to read back. What
// was not visible is the COST: `info()` opening five cursors to answer one
// question, or a pass committing the firewall once per binding, are both
// perfectly correct and both fall over at five hundred. A probe cannot see
// either without being told, so cursors, commits, walks, conversions,
// whole-package reads, loads and reverts are all counted. Reset between blocks,
// never between calls: the number a scale assertion wants is "how many did that
// one call cost", and the only honest way to get it is to zero the counters
// immediately before the call.

let store = {};

let opens = 0;
let commitCounts = {};
let walkCounts = {};
let conversionCount = 0;
let packageReadCount = 0;
let packageReadsBy = {};
let loadCount = 0;
let revertCount = 0;
let lastFlagsSeen = null;
let staleOn = false;
let commitHook = null;

// Faults, armed by name. `cursor` makes `cursor()` answer null (a /etc/config
// that will not open at all), `load` makes `load()` answer null (a package that
// will not parse), `write` makes `set` and `delete` answer false, `save` makes
// `save()` answer false. Every one of them is a branch of `api/uci` that no
// correct uci can reach, and the alternative to arming them here is a hand-made
// cursor in the probe - which is the thing F02 exists to stop.
let faults = {};

// Packages whose commit answers null, which is the one router failure a probe
// cannot otherwise reach: a full overlay, a read-only /etc, a flash that has
// stopped taking writes. Several of the daemons' quietest paths are on the far
// side of one - what is said about it, and what is tried again - and the only
// other way to reach them is a router somebody has broken by hand.
//
// The package as it stood when the failure was armed rides along, because a
// commit that fails leaves /etc/config exactly as it was and the whole question
// on the other side of one is what the NEXT pass reads. Kept, the writes would
// let a probe watch a retry that had already been made unnecessary.
let failing = {};
let frozen = {};

/** Whether anything ever created this package. A package nothing created is a
 * `/etc/config/<pkg>` that is not there, and every read refuses it. */
function known(name) {
	return exists(store, name);
}

function pkg(name) {
	if (!known(name))
		store[name] = { order: [], sections: {} };

	return store[name];
}

function copySection(one) {
	let out = {};

	for (let key in one) {
		let value = one[key];

		// Lists are values here too - `option network` on a zone is one - and a
		// copy sharing the array would be no copy at all.
		if (type(value) == 'array') {
			let list = [];

			for (let item in value)
				push(list, item);

			out[key] = list;
		}
		else {
			out[key] = value;
		}
	}

	return out;
}

function copyPackage(p) {
	let out = { order: [], sections: {} };

	for (let name in p.order)
		push(out.order, name);

	for (let name in p.sections)
		out.sections[name] = copySection(p.sections[name]);

	return out;
}

function without(list, drop) {
	let out = [];

	for (let one in list) {
		if (one != drop)
			push(out, one);
	}

	return out;
}

/**
 * One section, turned into the object ucode hands a caller - which is the thing
 * being counted.
 *
 * `.anonymous`, `.type` and `.name` always; `.index` only when the caller asked
 * for a form that numbers them, which is `if (index >= 0)` (`uci.c:555-556`).
 * A conversion is counted here and nowhere else, so a walk that skipped a
 * section of another type costs nothing at all - the whole of [K3].
 */
function convert(one, index) {
	conversionCount++;

	let out = { '.anonymous': false, '.type': one['.type'], '.name': one['.name'] };

	if (index >= 0)
		out['.index'] = index;

	for (let key in one) {
		if (substr(key, 0, 1) != '.')
			out[key] = one[key];
	}

	return out;
}

/** What `/etc/config/<pkg>` would hold. Handed to the `onCommit` hook so a
 * probe can put the file where the cache watches for it; only its LENGTH and
 * the fact that it moved ever matter, since nothing reads the bytes back. */
export function render(name) {
	let text = '';

	if (!known(name))
		return text;

	let p = store[name];

	for (let section in p.order) {
		let one = p.sections[section];

		if (!one)
			continue;

		text += 'config ' + one['.type'] + " '" + section + "'\n";

		for (let key in one) {
			if (substr(key, 0, 1) == '.')
				continue;

			if (type(one[key]) == 'array') {
				for (let item in one[key])
					text += "\tlist " + key + " '" + item + "'\n";
			}
			else {
				text += "\toption " + key + " '" + one[key] + "'\n";
			}
		}
	}

	return text;
};

/**
 * One cursor, with a loaded list of its own.
 *
 * `held` is `(*c)->root`: the packages THIS cursor has loaded. Every read and
 * every write puts one there; `unload` takes it out; `commit`, `save` and
 * `revert` refuse a package that is not in it. `view` is the copy it is
 * answering from, and exists only when `staleCursors(true)` asked for one.
 */
function makeCursor() {
	let held = {};
	let view = {};

	// The package as this cursor sees it, and the implicit load that gets it
	// there. null is a package that would not load, which is every read's
	// `err_return(UCI_ERR_NOTFOUND)`.
	function seen(name) {
		if (type(name) != 'string' || !known(name))
			return null;

		held[name] = true;

		if (!staleOn)
			return store[name];

		if (!exists(view, name))
			view[name] = copyPackage(store[name]);

		return view[name];
	}

	// A write goes to the shared store, so this cursor's own frozen copy is out
	// of date the moment it lands - the same discard `load()` makes.
	function touched(name) {
		held[name] = true;

		delete view[name];
	}

	function doDelete(config, section, option) {
		// A refused write is `false` - what a runner that will not write looks
		// like - and a package that would not load is null, which is what
		// `uc_uci_delete`'s own lookup answers (`uci.c:1163`, `:615-616`).
		if (exists(faults, 'write'))
			return false;

		if (!known(config))
			return null;

		let p = store[config];

		if (option == null) {
			delete p.sections[section];
			p.order = without(p.order, section);
			touched(config);

			return true;
		}

		if (p.sections[section])
			delete p.sections[section][option];

		touched(config);

		return true;
	}

	function doSet(config, section, a, b) {
		if (exists(faults, 'write'))
			return false;

		// The empty string is a delete, not a value (`uci.c:964-965`). This
		// fake used to store it, so every assertion about a write that refuses
		// one was blind in the one direction it existed to watch.
		if (b === '')
			return doDelete(config, section, a);

		let p = pkg(config);

		if (!exists(p.sections, section)) {
			p.sections[section] = { '.name': section, '.type': '' };
			p.order = without(p.order, section);
			push(p.order, section);
		}

		if (b == null)
			p.sections[section]['.type'] = a;
		else
			p.sections[section][a] = b;

		touched(config);

		return true;
	}

	return {
		/** Discard whatever this cursor holds and read it again - the F06 line
		 * (`uci.c:397-401`, in code at `:431-436`). null for a package that
		 * would not load. */
		load: function(config) {
			if (exists(faults, 'load') || type(config) != 'string' || !known(config))
				return null;

			loadCount++;

			delete view[config];
			held[config] = true;

			return true;
		},

		/** true when it was loaded, false when it was not, null for an argument
		 * that is not a string (`uci.c:451-453`, `:474-475`, `:477-485`). */
		unload: function(config) {
			if (type(config) != 'string')
				return null;

			let was = exists(held, config);

			delete view[config];
			delete held[config];

			return was;
		},

		get: function(config, section, option) {
			let p = seen(config);

			if (p === null)
				return null;

			let one = p.sections[section];

			if (!one)
				return null;

			// Two arguments is a question about the section itself, and the
			// real module answers it with the section's TYPE - `direct`,
			// `instance`, `forwarding` (`uci.c:639-642`). Handing back the
			// section object instead read the same as "yes, it is there" at
			// every call site that only tests it against null, and told a probe
			// nothing about what had been written: a call that turned
			// `config instance 'home'` into `config direct 'home'` - a whole
			// LAN's pool deleted by a call that was adding one address - would
			// have passed either way. `get_all` below is the object.
			if (option == null)
				return one['.type'];

			return (option in one) ? one[option] : null;
		},

		/**
		 * The whole package with two arguments, one section with three, null
		 * for a package that would not load.
		 *
		 * A converted COPY either way, and that is the point rather than
		 * tidiness. A probe asserting that an edit left a field alone has to
		 * hold the section as it was before the write and compare it with the
		 * section after, and one that was handed the stored object twice would
		 * be comparing one object with itself - so the fields the write had
		 * quietly cleared would agree, and the assertion would pass on exactly
		 * the fault it was written to catch.
		 */
		get_all: function(config, section) {
			let p = seen(config);

			if (p === null)
				return null;

			if (section == null) {
				packageReadCount++;
				packageReadsBy[config] = (exists(packageReadsBy, config) ? packageReadsBy[config] : 0) + 1;

				let all = {};

				for (let i = 0; i < length(p.order); i++)
					all[p.order[i]] = convert(p.sections[p.order[i]], i);

				return all;
			}

			let one = p.sections[section];

			return one ? convert(one, -1) : null;
		},

		set: doSet,

		delete: doDelete,

		/**
		 * Every section of one type, in file order.
		 *
		 * The type test happens BEFORE anything is built (`ucode-src/lib/uci.c:1976-1977`,
		 * three lines above the only `section_to_uval` call at `:1980`), the
		 * index handed over counts every section and not only the matching ones
		 * (`i++` at `:1974`, `i - 1` at `:1980`), a callback that answers
		 * exactly `false` stops the walk (`:1990-1994`), and the answer is
		 * whether ANY section matched - false when none did (`:1988`, `:1998`).
		 */
		foreach: function(config, kind, fn) {
			let p = seen(config);

			if (p === null)
				return null;

			let key = config + '|' + kind;

			walkCounts[key] = (exists(walkCounts, key) ? walkCounts[key] : 0) + 1;

			let ran = false;

			for (let i = 0; i < length(p.order); i++) {
				let one = p.sections[p.order[i]];

				if (!one || one['.type'] != kind)
					continue;

				ran = true;

				if (fn(convert(one, i)) === false)
					break;
			}

			return ran;
		},

		/** Three arguments renames the SECTION and leaves it where it is
		 * (`uci.c:1384`, `:1435`); the position is this file's `order`, which
		 * is what makes "renaming did not move it" a thing a probe can see. */
		rename: function(config, section, name) {
			let p = seen(config);

			if (p === null || !p.sections[section])
				return null;

			let one = copySection(store[config].sections[section]);

			one['.name'] = name;

			let live = store[config];
			let out = [];

			for (let each in live.order)
				push(out, (each == section) ? name : each);

			delete live.sections[section];
			live.sections[name] = one;
			live.order = out;

			touched(config);

			return true;
		},

		/** The section moves to that position and everything after it shifts
		 * down (`uci.c:1509`). */
		reorder: function(config, section, index) {
			let p = seen(config);

			if (p === null || !p.sections[section])
				return null;

			let rest = without(store[config].order, section);
			let out = [];

			for (let i = 0; i < length(rest); i++) {
				if (i == index)
					push(out, section);

				push(out, rest[i]);
			}

			if (length(out) == length(rest))
				push(out, section);

			store[config].order = out;

			touched(config);

			return true;
		},

		/** Delta records, which never touch /etc/config (`uci.c:1626-1628`) -
		 * and which resolve their package the way `commit` does, so a cursor
		 * that has loaded nothing saves nothing. */
		save: function(config) {
			if (exists(faults, 'save'))
				return false;

			return exists(held, config) ? true : null;
		},

		// The real one returns null on failure and the daemons test for exactly
		// that, so returning true here is what "it committed" looks like.
		//
		// Counted because a commit is the expensive one: on a router this is a
		// write to flash, and the difference between a pass that commits once
		// and a pass that commits per binding is the difference between a
		// daemon that can hold five hundred bindings and a daemon that wears
		// the flash out. A commit that resolved no package never reached the
		// flash at all, so it is not counted.
		commit: function(config) {
			if (!exists(held, config))
				return null;

			commitCounts[config] = (exists(commitCounts, config) ? commitCounts[config] : 0) + 1;

			if (exists(failing, config)) {
				store[config] = copyPackage(frozen[config]);

				delete view[config];

				return null;
			}

			delete view[config];

			if (type(commitHook) == 'function')
				commitHook(config, render(config));

			return true;
		},

		revert: function(config) {
			if (!exists(held, config))
				return null;

			revertCount++;

			delete view[config];

			return true;
		},

		/** The one call in the `commit` family that loads the package itself
		 * when the lookup found nothing, and unloads it again when it was the
		 * one that loaded (`ucode-src/lib/uci.c:1789-1803`, `:1825-1826`). `{}` is nothing
		 * pending; null is a package that would not load. */
		changes: function(config) {
			if (type(config) != 'string' || !known(config))
				return null;

			return {};
		}
	};
}

/** How many cursors were opened since the counters were last reset. */
export function opened() {
	return opens;
};

/** How many times one package was committed. */
export function commits(config) {
	return exists(commitCounts, config) ? commitCounts[config] : 0;
};

/**
 * How many commits landed on EVERY package, not one.
 *
 * `commits(config)` above answers about a single name, and a probe asserting
 * "nothing was committed" with it is asserting that about one package and
 * saying it about all of them - which is what `packages/ci/probes/api/selftest.uc`
 * did until a T30 critic counted the packages its read list touches (`dhcp`,
 * `firewall`, `network`, `bm_wanbind`, `bm_pppoe` and more) and found only
 * `bm_agent` was being checked. This is the accessor that assertion needed, and
 * it grows with the list rather than with whoever remembers to add a name.
 */
export function commitsAll() {
	let n = 0;

	for (let config in commitCounts)
		n += commitCounts[config];

	return n;
};

/**
 * How many times one package's sections of a type were walked.
 *
 * The reader that re-parses `/etc/config/network` on every tick and the one
 * that reads it when the file changes are the same code from the outside, and
 * this is the only thing that tells them apart.
 */
export function foreachCount(config, kind) {
	let key = config + '|' + kind;

	return exists(walkCounts, key) ? walkCounts[key] : 0;
};

/** How many SECTIONS were turned into ucode objects. A different number from
 * `foreachCount`: one walk of a package with ten thousand `direct` sections and
 * one walk of a package with none both count as one walk, and as ten thousand
 * conversions or as none. */
export function conversions() {
	return conversionCount;
};

/** How many `get_all(pkg)` whole-package reads were made - the C pass a
 * snapshot is built out of, and the one a filtered walk must never cost. */
export function packageReads() {
	return packageReadCount;
};

/**
 * How many `get_all(pkg)` whole-package reads were made OF ONE PACKAGE.
 *
 * The same number as `packageReads()` narrowed to one file, and the reason it
 * exists is T53. "The pass reads /etc/config/bm_wanbind exactly once" used to
 * be asserted as `foreachCount('bm_wanbind', 'instance')`, because the readers
 * walked the file with `uci.foreach`; they read `api/uci.snapshot` now, which
 * is one `get_all` and no `foreach` at all, so that counter answers 0 and the
 * claim it was carrying would have gone green-and-vacuous. It cannot be
 * `opened()` or `packageReads()` either: one pass legitimately reads
 * /etc/config/network, /etc/config/firewall and /etc/config/dhcp, and none of
 * them is what the snapshot holds.
 */
export function packageReadsOf(config) {
	return exists(packageReadsBy, config) ? packageReadsBy[config] : 0;
};

/** How many explicit `load()` calls landed. */
export function loads() {
	return loadCount;
};

/** How many `revert()`s landed. */
export function reverts() {
	return revertCount;
};

/** The parser flags the last `cursor()` was given - its FOURTH argument
 * (`uci.c:177`, the `flag_spec` table at `:225-226`). `strict` is on by default
 * (`:127`), so an `open()` that always sent a flags object would quietly turn
 * it off for the whole tree; recorded here so that is a thing a probe can see
 * rather than a sentence in a comment. */
export function lastFlags() {
	return lastFlagsSeen;
};

export function resetCounters() {
	opens = 0;
	commitCounts = {};
	walkCounts = {};
	conversionCount = 0;
	packageReadCount = 0;
	packageReadsBy = {};
	loadCount = 0;
	revertCount = 0;
};

/**
 * Make every cursor answer from the copy it loaded, the way a router's does -
 * see deviation 2 in the header before turning this on.
 *
 * Off by default. On, a cursor freezes a package the first time it touches it
 * and goes on answering from that copy until something discards it: `load()`,
 * `unload()`, or a write, a commit or a revert made through that same cursor.
 */
export function staleCursors(on) {
	staleOn = (on === true);

	return staleOn;
};

/** Called with `(pkg, text)` after a commit that landed, so a probe can put
 * `/etc/config/<pkg>` where the cache watches for it - a commit is the only
 * thing on a router that moves that file's mtime. Anything that is not a
 * function takes it off again. */
export function onCommit(fn) {
	commitHook = (type(fn) == 'function') ? fn : null;

	return true;
};

/**
 * Arm one call to fail: `cursor` (nothing opens /etc/config at all), `load` (a
 * package that will not parse), `write` (`set` and `delete` answer false),
 * `save` (delta records that will not be written). `false` disarms it.
 *
 * These are the refusal branches of `api/uci` that no correct uci can reach.
 * They live here rather than in a hand-made cursor inside a probe for F02's
 * reason: a double a probe builds for itself is a double nobody maintains, and
 * this fake has already rotted twice underneath one.
 */
export function fault(call, on) {
	if (on === false)
		delete faults[call];
	else
		faults[call] = true;

	return true;
};

/**
 * Make `commit(config)` answer null the way the real one does when the write
 * does not land, and leave the package as it is now. `false` puts it back.
 */
export function failCommit(config, on) {
	if (on === false) {
		delete failing[config];
		delete frozen[config];
	}
	else {
		failing[config] = true;
		frozen[config] = copyPackage(pkg(config));
	}

	return true;
};

export function cursor(config_dir, save_dir, override_dir, flags) {
	opens++;
	lastFlagsSeen = flags;

	if (exists(faults, 'cursor'))
		return null;

	return makeCursor();
};

export function error() { return null; };
