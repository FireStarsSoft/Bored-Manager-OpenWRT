// Putting a snapshot back, and saying what that would change first. §5.2's
// `config_diff` and `config_restore`, ported from `bm/restore.uc` onto the api
// layer.
//
// WHAT THIS FILE IS NOT. It does not read or write a snapshot directory - that
// is `bm.agent.ctl.snapshot`, and every byte here arrives through its
// `exported()` / `currentExport()`. It does not decide retention, it does not
// arm a guard (see the paragraph on `flush` below), and it does not reload
// anything for a package it did not put back.
//
// `uci import` REPLACES A PACKAGE WHOLESALE, which is the behaviour this wants:
// a restore has to remove the sections the change added, not merely correct the
// ones it edited (`restore.uc:3-7`). Each package goes back on its own, so a
// failure part way leaves the packages that already went back in place rather
// than a router half described by two different configurations. The `-m` that
// would turn that into a merge has no spelling here: `bm.api.uci_text`'s import
// is built by `api/shell_argv.uciImport`, which cannot write one
// (`api/uci_text.uc:494-501`).
//
// RELOADING IS WHAT ACTUALLY APPLIES IT, and the order is one order for one
// reason (`restore.uc:9-13`): netifd brings the interfaces up, fw4 builds its
// ruleset from the interfaces that exist, and dnsmasq serves the bridges netifd
// made. Reloading the firewall first would build a ruleset against the
// interfaces that are on their way out.
//
// READ EVERY PACKAGE'S TEXT BEFORE WRITING ANY OF IT. This is the one ordering
// in the file that looks like nothing and is load-bearing, and
// `restore.uc:151-168` is the whole account of why: `take()` prunes, and the
// only thing it will not delete is the baseline - so restoring the oldest
// snapshot in a full store made the before-restore copy the eleventh, the
// pruner removed the very files the next loop was about to read, every package
// read back null, and the call answered "nothing could be read back" having
// changed nothing. It is worst exactly where it matters most: the guard
// restores through here after removing its own record, so a countdown that
// fired against a pruned snapshot left the change standing with nothing left to
// undo it. Holding a few kilobytes of text in memory first makes the order
// irrelevant.
//
// IMPORT AND COMMIT ARE ONE CALL NOW, and that is the largest change from the
// file this ports. `restore.uc:205-231` was a `popen('uci import <name>', 'w')`
// followed by a shelled `uci commit <name>`; both are
// `bm.api.uci_text.importPackage(pkg, text)`, which imports, commits through
// `api/uci` - so the snapshot cache is dropped and `bm.uci.commit` is emitted,
// which a shelled commit is invisible to (`api/uci_text.uc:555-562`) - and then
// re-exports to check what landed. It brings a refusal vocabulary the two shell
// calls did not have; `restoreOne()` below says what each slug means to this
// file, and `committed` is the one that changes control flow.
//
// A REFUSAL RAISED PAST THE COMMIT CARRIES `committed: true`
// (`api/uci_text.uc:249-257`, `:545-553`) AND THIS FILE COUNTS THAT PACKAGE AS
// RESTORED. `read-back-failed` and `section-count` both mean
// `/etc/config/<pkg>` HAS been rewritten and only the check of it failed;
// reporting such a package as un-restored would tell a caller the router was
// untouched when it is not, and would leave the daemon that owns it reading a
// file nobody told it about - which is the exact failure `SERVICE_FOR`'s own
// comment was written for (`restore.uc:25-36`). So it goes into `restored[]`,
// its service is reloaded, AND its name goes into `unverified[]`, which is
// where the honesty lives: `restored` means "this text was committed", never
// "this text was verified".
//
// NOTHING HERE ARMS A GUARD. `flush` is on §5.2's never-arming list, and this
// file imports neither `bm.agent.ctl.guard` nor `bm.api.guard` - there is no
// name in scope through which a `guard_arm` could be reached, which is a
// stronger statement than a call that happens not to be written.
//
// EVERY `bm/<name>.uc:NN` BELOW NAMES A LINE OF THE 2.5.0 BODY, NOT OF WHAT IS
// AT THAT PATH NOW. `bm/restore.uc` and the other flat files this one was
// ported from became SHIMS in the same task - a few dozen lines of re-export - so those
// line numbers resolve to nothing, or worse, to a line of the shim that says
// something else entirely. They are kept because a reader comparing the port
// against the release it came from needs to know WHERE in that file each
// decision sat, and `git show` is where the file itself is.
//
// No gate can see this: `check-docs.mjs` reads `packages/docs/` and nothing
// else, so a `file:line` in a `.uc` header is checked by nobody. It is said
// here once rather than left to be discovered - and it is the reason a
// citation into a file that is still LIVE was audited line by line at T37,
// while these were not.

import { arrayOr } from 'bm.lib.uci_values';
import { isOk, ok, reasonOf, refusal } from 'bm.lib.errors';
import { debug, err, notice } from 'bm.lib.log';
import { exists as fileExists } from 'bm.api.fs';
import { STATUS_NOT_FOUND, call as busCall } from 'bm.api.ubus';
import { run as shellRun } from 'bm.api.shell';
import { bmwan } from 'bm.api.shell_argv';
import { importPackage } from 'bm.api.uci_text';
import { service } from 'bm.api.procd';
import { currentExport, exported, known, meta, take } from 'bm.agent.ctl.snapshot';

// The daemons come after the stack they sit on: netifd owns the interfaces, fw4
// builds against the interfaces that exist, dnsmasq serves the bridges netifd
// made - and `bm-wanbind` writes rules about all three. `restore.uc:20-23`,
// unchanged.
//
// ALL FIVE CARRY `reload` IN `api/procd`'s TABLE, checked rather than assumed:
// `firewall: [reload]`, `dnsmasq: [reload, restart]`, `network: [reload]` and
// the full six-verb set for `bm-pppoe` and `bm-wanbind`
// (`api/procd.uc:139-148`). A name that fell out of that table would answer
// `{ok:false, code:null, reason:'verb not allowed for service'}` here rather
// than fail silently, and `reloadAll()` below carries that `code:null` through.
const RELOAD_ORDER = [ 'network', 'firewall', 'dnsmasq', 'bm-wanbind', 'bm-pppoe' ];

// Which init script a restored UCI package needs run. `restore.uc:37-43`.
//
// `bm_wanbind` and `bm_pppoe` are here rather than "read on demand" because
// they are not. `uci commit` emits no procd trigger - `api/uci.commit` does not
// either, by design (`api/uci_text.uc:564-566`) - and both daemons read their
// configuration once at start, so a restore that put a section back without
// this committed a file the daemon never looked at again, and `bm-wanbind` went
// on re-asserting the rules of an instance the snapshot had just removed, every
// thirty seconds, while the restore reported success (`restore.uc:25-36`).
//
// `bm_agent` HAS NO ROW, and the omission is kept deliberately: the process
// that would be reloaded is the one running this restore, and the reply to
// `config_restore` would go with it. A caller that needs the agent to re-read
// its own configuration has `api/procd.deferRestart` (`api/procd.uc:534-559`),
// which exists for exactly that caller.
const SERVICE_FOR = {
	network: 'network',
	firewall: 'firewall',
	dhcp: 'dnsmasq',
	bm_wanbind: 'bm-wanbind',
	bm_pppoe: 'bm-pppoe'
};

// The daemon door and the binary door for the same flush, in that order. See
// `flushRules()` for why that order, and for the reading it overrides.
const WANBIND_OBJECT = 'bm.wanbind';
const BMWAN_PATH = '/usr/sbin/bmwan';

// A FLUSH IS NOT A 2-SECOND CALL, so this call names its own bus timeout rather
// than riding `api/ubus`'s default of 2 s (`api/ubus.uc:453`). A `bm.wanbind
// flush` on a router with thousands of instances walks the rule table and the
// route tables; timing out at 2 s would hand every large router to the fallback
// binary and quietly invert §5.2's bus-first rule while looking like it obeyed
// it. The cost is one extra ubus connection out of the four `api/ubus` will
// hold, and a fifth distinct timeout anywhere in the process is served on the
// main connection with a log line rather than refused (`api/ubus.uc:612-613`).
const FLUSH_SEC = 30;

// The same ceiling for the fallback binary, and it is `api/procd`'s `VERB_MS`
// kept (`api/procd.uc:155-157`) for that constant's own reason: it is a ceiling
// on a pathological run and NOT a bound this process can rely on, because
// `system()`'s timeout is defeated by any other child of this process exiting
// inside the window (`api/shell.uc:35-49`, measured there).
const FLUSH_MS = 30000;

/** Non-blank lines, trimmed. `restore.uc:55-67`. */
function lines(text) {
	if (type(text) != 'string')
		return [];

	let out = [];

	for (let line in split(text, '\n')) {
		let trimmed = trim(line);

		if (length(trimmed))
			push(out, trimmed);
	}

	return out;
}

/**
 * A multiset of lines: the line text as the key, how many times it occurs as
 * the value. `restore.uc:69-74`, unchanged.
 *
 * A UCI LINE CAN BE ANY TEXT AT ALL AND THAT IS STILL SAFE HERE, which is worth
 * settling rather than leaving as a worry, because keying an object on
 * uncontrolled text is a real trap in the language this looks like. A fresh
 * `{}` in ucode has NO PROTOTYPE - `ucv_object_new` zeroes the object through
 * `xalloc` and never assigns `proto` (`ucode-src/types.c:971-995`;
 * `xalloc` is `xcalloc(1, size)`, `ucode-src/include/ucode/util.h:66-68`) - and
 * `ucv_key_get` walks a prototype chain that is therefore empty
 * (`ucode-src/types.c:2445-2459`). So no line can collide with an inherited
 * name: a line reading `toString`, `constructor` or `length` is a key like any
 * other, absent until this loop puts it there.
 *
 * AND `||` IS EXACT HERE, so `exists()` would buy nothing at `:72`, `:96` or
 * `:102` of the file this ports. The only values this table ever holds are ints
 * of 1 or more, so the sole falsy answer `out[line]` can give is the `null` of
 * a key that was never written - which is precisely the case the `|| 0` is for.
 * `exists()` would be needed the moment a count of 0 could be stored, and
 * nothing here can store one; if that ever changes, this comment is the note
 * saying which three sites move together.
 */
function counted(list) {
	let out = {};

	for (let line in list)
		out[line] = (out[line] || 0) + 1;

	return out;
}

/**
 * What one package would gain and lose, as lines.
 *
 * A line-level comparison rather than a structural one, because a UCI export is
 * already one fact per line - `network.lan.ipaddr='192.168.1.1'` - and the
 * question somebody asks of a diff before pressing Restore is "which settings
 * move", which those lines answer directly. It is order-insensitive on purpose:
 * uci does not promise to export sections in the order it read them, and a diff
 * that reported a reshuffle as a hundred changes would be unreadable.
 * `restore.uc:76-107`.
 *
 * `stored` AND `current` ARE NEW, and they are the refute rule applied to a
 * function that broke it. Two texts that could not be read count as two empty
 * multisets, which subtract to nothing, which renders as "this package will not
 * change" - an unknown reading as a pass, in the one screen a person looks at
 * before deciding whether to press Restore. The counts are left as arrays
 * because the shape is pinned; the fact lives in these two booleans instead.
 *
 * THEY ARE TWO FACTS AND NOT ONE, because the two nulls do not mean the same
 * thing. A null from `exported()` is the snapshot's own copy being unreadable,
 * and `restore()` SKIPS that package - it is the dangerous one. A null from
 * `currentExport()` is most often a package this router does not have at all
 * (`bm_pppoe` does not exist until the first pool is created), which is a
 * restore that will CREATE it; `api/uci_text.uc:159-164` records that an absent
 * package and an unread one are one value there and why closing that is a §4.6
 * decision. The view that renders these is T42's.
 */
export function diffPackage(id, name) {
	let stored = exported(id, name);
	let live = currentExport(name);

	let before = counted(lines(stored));
	let after = counted(lines(live));

	let removed = [];
	let added = [];

	// Lines the snapshot has that the router no longer does: restoring puts
	// these back.
	for (let line in before) {
		let extra = before[line] - (after[line] || 0);

		for (let i = 0; i < extra; i++)
			push(removed, line);
	}

	for (let line in after) {
		let extra = after[line] - (before[line] || 0);

		for (let i = 0; i < extra; i++)
			push(added, line);
	}

	return {
		package: name,
		restores: sort(removed),
		discards: sort(added),
		stored: (type(stored) == 'string'),
		current: (type(live) == 'string')
	};
};

/**
 * What restoring the whole snapshot would change. `restore.uc:110-126`.
 *
 * `reason` IN THE SUCCESSFUL ANSWER IS THE SNAPSHOT'S OWN REASON, not a refusal
 * slug - the one place in this file where the word carries two meanings. The
 * shape is pinned, so it stays; the refusal below is `{ok:false, reason:<slug>}`
 * as everything else in this layer is.
 *
 * `unread` IS NEW: the packages the snapshot names whose stored text could not
 * be read, which are exactly the packages `restore()` will skip. Without it the
 * preview and the restore disagree in silence - the preview says nothing about
 * `network` and the restore leaves `network` alone, and both look like "no
 * change to network".
 */
export function diff(id) {
	let entry = meta(id);

	if (type(entry) != 'object') {
		err('config_diff: there is no snapshot called ' + sprintf('%J', id));

		return refusal('no-snapshot', { id: id, detail: 'no snapshot called ' + sprintf('%J', id) });
	}

	let out = [];
	let unread = [];
	let changes = 0;

	for (let name in arrayOr(entry.packages)) {
		let one = diffPackage(id, name);

		if (one.stored !== true) {
			// A PACKAGE WHOSE STORED COPY WILL NOT READ COUNTS NOTHING, and
			// it used to count everything. With `exported()` null and the
			// router's own export readable, `diffPackage` answers `restores:
			// []` and `discards: [every live line]` - a true statement about
			// two texts and a false one about this restore, because
			// `restore()` SKIPS such a package outright. The preview a person
			// reads before pressing Restore said "4 lines will be discarded"
			// for a package the restore then left exactly as it was.
			//
			// The row still travels, in `unread`, and that is the honest
			// half: "this snapshot has nothing readable for `network`" is a
			// fact worth showing. What must not travel is a NUMBER built out
			// of it. Found at T37 by the probe agent; `changes` and the row
			// list are what a surface renders, `unread` is what it must show
			// beside them.
			push(unread, name);

			continue;
		}

		changes += length(one.restores) + length(one.discards);

		if (length(one.restores) || length(one.discards))
			push(out, one);
	}

	return ok({
		id: id,
		at: entry.at,
		reason: entry.reason,
		changes: changes,
		packages: out,
		unread: unread
	});
};

/**
 * Take this project's rules and routes off the kernel, best effort.
 *
 * WHY AT ALL: a snapshot is a copy of `/etc/config`, and the thing most likely
 * to have taken the router off its network is not in there. An `ip rule` and
 * the table it points at are written straight to the kernel, by this router's
 * own daemon or by the module over SSH. Importing the configuration that
 * predates them leaves every one of them exactly where it was, and the restore
 * then reports success on a router that is still unreachable
 * (`restore.uc:241-248`). It runs BEFORE the reloads so the daemon rebuilds
 * from what was just restored rather than racing what is being taken away.
 *
 * THE BUS FIRST, AND THE FILE THIS PORTS ARGUES THE OTHER WAY. Both readings,
 * because a disagreement that is resolved in silence is one the next reader
 * re-opens from scratch:
 *
 *   `restore.uc:249-254` chose the BINARY - "it reads the configuration and the
 *   router rather than asking a process that may not be answering, which is the
 *   same reason `service_stopped` calls it". On a router whose `bm-wanbind` is
 *   wedged, a bus call waits and then fails, and the binary would have done the
 *   work.
 *
 *   §5.2 chose the BUS, and this file implements §5.2. The daemon's flush
 *   scopes by bookkeeping a fresh `bmwan` process does not have - `stranded`
 *   instances, `tableStillFenced`, `claimedPrefs` - so a stranded instance's
 *   fail-closed catch-all comes off through the bus and does not come off
 *   through today's offline flush. The daemon also KNOWS it flushed, instead of
 *   re-asserting thirty seconds later what a foreign process just removed.
 *
 * So the bus is asked first and the binary is the fallback, which is the union
 * of the two arguments rather than a choice between them: the daemon's reading
 * when there is a daemon, the binary's when there is not.
 *
 * A TIMED-OUT BUS CALL FALLS BACK TOO, and that is a second flush against a
 * daemon that may still be running its first. It is survivable because a flush
 * only removes: removing a rule that is already gone costs a syscall and
 * changes nothing. It is named here rather than left to be discovered.
 *
 * NEVER FATAL. A router without `bm-wanbind` has no rules of ours to flush, and
 * a flush that fails must not stop the configuration going back
 * (`restore.uc:256-257`). Every road out is a record of what was tried, and
 * `restore()` puts it in the answer rather than acting on it.
 *
 * NOTHING IN HERE ARMS ANYTHING. `flush` is on §5.2's never-arming list; the
 * guard is not imported by this file at all.
 */
function flushRules() {
	let answer = busCall(WANBIND_OBJECT, 'flush', {}, { timeoutSec: FLUSH_SEC });

	if (isOk(answer))
		return { via: 'ubus', ok: true, status: 0, code: null, reason: null };

	// A refusal from `api/ubus` always carries an int status
	// (`api/ubus.uc:696-723`); it is read defensively anyway, because a null
	// status must read as "the bus did not say", never as status 0.
	let status = (type(answer) == 'object' && type(answer.status) == 'int') ? answer.status : null;

	// Status 4 is nobody answering to that name (`api/ubus.uc:313`), which is
	// what a stopped or uninstalled `bm-wanbind` looks like. That is an ABSENCE
	// and not a failure, so it is not an `err` line: a router that never
	// installed WAN binding would otherwise log an error on every restore.
	if (status == STATUS_NOT_FOUND)
		debug('bm.wanbind is not on the bus, so the restore falls back to ' + BMWAN_PATH + ' flush');
	else
		err('bm.wanbind flush over ubus failed before restoring (' +
			((type(answer) == 'object') ? reasonOf(answer) : 'no answer') + '); falling back to ' + BMWAN_PATH);

	if (!fileExists(BMWAN_PATH))
		return { via: null, ok: false, status: status, code: null, reason: 'no-bmwan' };

	// The argv comes from the builder or `api/shell.run` refuses it with
	// `no-builder`; `BMWAN_VERB` is `flush` and nothing else
	// (`api/shell_argv.uc:94`, `:364-369`).
	let argv = bmwan([ 'flush' ]);

	// A refusal is an OBJECT and every object is truthy, so the test is on the
	// type and never on the value (`api/shell.uc:198-200`).
	if (type(argv) != 'array') {
		err('the bmwan flush argv was refused: ' + reasonOf(argv));

		return { via: 'bmwan', ok: false, status: status, code: null, reason: reasonOf(argv) };
	}

	let code = shellRun(argv, FLUSH_MS);

	// Three answers and no fourth (`api/shell.uc:185-201`): an int status, a
	// refusal object, or null for a shell that did not answer. A refusal is
	// TRUTHY, so the type test comes first and `code` stays null for both of
	// the non-int roads - the flush was not run, which is not the same fact as
	// a flush that ran and failed.
	if (type(code) != 'int') {
		err(BMWAN_PATH + ' flush was not run before restoring: ' +
			(length(reasonOf(code)) ? reasonOf(code) : 'the shell did not answer with a status'));

		return { via: 'bmwan', ok: false, status: status, code: null, reason: 'not-run' };
	}

	if (code != 0)
		err(BMWAN_PATH + ' flush exited ' + code + ' before restoring; the configuration is going back anyway');

	return { via: 'bmwan', ok: (code == 0), status: status, code: code, reason: (code == 0) ? null : 'flush-failed' };
}

/**
 * Did the preview say this package moves - or that it could not be read?
 *
 * TWO YESES AND ONE NO. A package in `planned.packages` has lines going back
 * or coming off, so its service is reloaded. A package in `planned.unread`
 * could not be compared at all, and "could not be compared" is not "did not
 * change" - the refute rule of this layer, applied to a reload. Everything
 * else is a package whose stored text already equals the router's, and
 * reloading its service moves nothing while bouncing a daemon that may be
 * carrying the connection this restore arrived on.
 *
 * A `planned` THAT IS NOT A REPORT ANSWERS YES. `diff()` is called before any
 * of this and its refusal roads return early, so the shape is always a report
 * by the time this runs; if a later edit makes it reachable with something
 * else, the safe answer is to reload, not to skip.
 */
function changedIn(planned, name) {
	if (type(planned) != 'object')
		return true;

	for (let one in arrayOr(planned.unread)) {
		if (one == name)
			return true;
	}

	for (let one in arrayOr(planned.packages)) {
		if (type(one) == 'object' && one.package == name)
			return true;
	}

	return false;
}

/**
 * Reload the services the restored packages belong to, in RELOAD_ORDER.
 *
 * `reload` rather than `restart`: it is what netifd and fw4 are designed for,
 * and it does not drop every interface on the way through - which matters when
 * the connection being used to run this is one of them (`restore.uc:269-271`).
 *
 * THE ROW GAINS `code` AND `reason` AND KEEPS `service` AND `ok`
 * (`restore.uc:273`). The new keys carry a distinction the old pair could not:
 * `api/procd.service` answers `code: null` when it DECLINED to run the verb -
 * a pair outside its table, or an argv its builder refused - and a real exit
 * status when it ran (`api/procd.uc:280-307`). "This tree would not ask" and
 * "the router said no" are different findings, and `ok:false` alone is both.
 *
 * NOT BOUNDED INSIDE A DAEMON, and no caller may claim otherwise: `service()`
 * runs through `api/shell.run`, whose timeout any other child of this process
 * can defeat (`api/procd.uc:120-127`).
 */
function reloadAll(want) {
	let out = [];

	for (let name in RELOAD_ORDER) {
		if (want[name] !== true)
			continue;

		let answer = service(name, 'reload');
		let good = (type(answer) == 'object' && answer.ok === true);
		let code = (type(answer) == 'object' && type(answer.code) == 'int') ? answer.code : null;
		let why = (type(answer) == 'object' && type(answer.reason) == 'string') ? answer.reason : null;

		push(out, { service: name, ok: good, code: code, reason: good ? null : why });

		if (!good)
			err('/etc/init.d/' + name + ' reload failed after the restore: ' + ((why === null) ? 'no reason given' : why));
	}

	return out;
}

/**
 * One package back into `/etc/config`, through the one door that does it.
 *
 * `{ok:true, package, sections}` or a refusal from `bm.api.uci_text`
 * (`api/uci_text.uc:568-629`). The slugs, and what each one now prevents that
 * the two shell calls at `restore.uc:205-231` allowed:
 *
 *   `not-allowed`      a name outside the six-package allowlist. `known()` is
 *                      checked on the line that builds the call as well
 *                      (`restore.uc:171-179`), so this is the second of two.
 *   `empty-body`       unreachable from here: a body with no non-blank text is
 *                      treated as a missing export in `restore()`'s read phase
 *                      and never offered. The old code would have imported it
 *                      and EMPTIED the package.
 *   `wrong-package`    NEW SAFETY. The body declares a different package, so
 *                      importing it would rewrite that one instead. A
 *                      hand-edited snapshot file, or two concatenated, used to
 *                      restore `bm_wanbind` over `network` - the allowlist
 *                      permits both names, so the allowlist could not catch it
 *                      (`api/uci_text.uc:357-372`).
 *   `pending-changes`  NEW SAFETY. Somebody else has uncommitted edits for this
 *                      package in the shared `/tmp/.uci`, and a commit loads
 *                      them - so an abandoned LuCI Apply or an aborted `bmctl`
 *                      write would have been committed as PART OF this restore,
 *                      under this restore's name, and the section-count check
 *                      cannot see it because an edited option changes no count
 *                      (`api/uci_text.uc:533-543`).
 *   `import-refused`   the write into the child did not complete. A SHORT write
 *                      means part of the body reached it.
 *   `import-failed`    `uci import` exited non-zero; whatever it managed is
 *                      left in `/tmp/.uci`, which the `pending-changes` test
 *                      above turns into a named refusal next time rather than a
 *                      silent fold-in.
 *   `commit-failed`    the commit did not land, and `api/uci_commit` reverted
 *                      the deltas - the one refusal from the commit onwards
 *                      that leaves the router unchanged.
 *   past the commit    `read-back-failed` and `section-count` carry
 *                      `committed: true`: the file HAS been rewritten and only
 *                      the check of it failed (`api/uci_text.uc:545-553`).
 */
function restoreOne(name, text) {
	let landed = importPackage(name, text);

	if (isOk(landed))
		return { done: true, verified: true, reason: null };

	// `committed` is read off a refusal, so the type test comes first: reaching
	// into a null raises, and `importPackage` is another module's answer.
	let committed = (type(landed) == 'object' && landed.committed === true);

	err('restoring ' + name + ' was refused: ' + reasonOf(landed) +
		(committed
			? ' - AFTER the commit landed, so /etc/config/' + name + ' has been rewritten and only the check of it failed'
			: ' - nothing of it was committed'));

	return { done: committed, verified: false, reason: reasonOf(landed) };
}

/**
 * Put a snapshot back.
 *
 * `options.dryRun` reports without touching anything. `options.snapshotFirst`
 * defaults to true: a restore is itself a change, and being unable to undo the
 * undo is how somebody ends up worse off than before they started. It is left
 * on even when the router is in a bad way - capturing the broken state is
 * exactly what makes the fault diagnosable afterwards - and a snapshot that
 * fails is logged and does NOT stop the restore, because the restore is the
 * part that matters (`restore.uc:128-138`, `:193-197`, unchanged).
 *
 * A FAILURE PART WAY STILL ANSWERS `{ok:false, reason, restored:[...]}` and
 * that is deliberate (`restore.uc:210`, `:217-221`, `:226-230`): the packages
 * that already went back stay back, and the answer names them. `reason` is a
 * slug now rather than a sentence, because `bm/lib/errors.uc:59-63` is this
 * layer's rule and a view switches on it; the sentence is in `logread` beside
 * it.
 *
 * ONE DELIBERATE CHANGE OF BEHAVIOUR: THE FLUSH AND THE RELOADS RUN FOR
 * WHATEVER LANDED, EVEN WHEN THE RESTORE THEN FAILS. `restore.uc:210`,
 * `:217-221` and `:226-230` return before either, so a restore that put
 * `network` back and was then refused on `firewall` left a rewritten
 * `/etc/config/network` that netifd had never been told about. That is the same
 * defect `SERVICE_FOR`'s comment is about (`restore.uc:25-36`) - a committed
 * file the daemon never looked at again - and it is worse than the partial
 * reload it avoids, because the change is not cancelled by not reloading: the
 * next `network reload` by anybody, or the next reboot, applies it hours later
 * with nobody watching. A restore exists for the case where nobody is left to
 * notice, so it applies what it committed and says `ok:false` about the rest.
 */
export function restore(id, options) {
	let entry = meta(id);

	if (type(entry) != 'object') {
		err('config_restore: there is no snapshot called ' + sprintf('%J', id));

		return refusal('no-snapshot', { id: id, restored: [],
			detail: 'no snapshot called ' + sprintf('%J', id) });
	}

	let opts = (type(options) == 'object') ? options : {};
	let planned = diff(id);

	// `diff` reads `meta` a second time, so this can only fire if the snapshot
	// was deleted between the two reads. The file this ports carried
	// `planned.changes` through untouched (`restore.uc:147-149`), which handed
	// a dry run `changes: null` and a caller no way to tell that from "nothing
	// would change".
	if (!isOk(planned)) {
		err('config_restore: snapshot ' + id + ' went away between reading its meta and diffing it');

		return refusal('no-snapshot', { id: id, restored: [],
			detail: 'no snapshot called ' + sprintf('%J', id) });
	}

	if (opts.dryRun === true) {
		return ok({
			dryRun: true,
			id: id,
			changes: planned.changes,
			packages: planned.packages,
			unread: planned.unread
		});
	}

	// Read before anything is written, because taking a snapshot can delete
	// this one. The file header has the whole account; it is the ordering, not
	// the loop, that matters.
	let texts = {};
	let missing = [];

	for (let name in arrayOr(entry.packages)) {
		// The names in meta.json were written by the snapshot controller from
		// its own list, so this can only fire on a file somebody edited or a
		// write that was cut short. It is checked because the name later
		// reaches a command: an allowlist two files away is not a guarantee,
		// and one on the line that needs it is (`restore.uc:171-179`).
		// `api/uci_text.importPackage` checks it again for the same reason.
		if (!known(name)) {
			err('snapshot ' + id + ' names a UCI package this agent does not manage: ' + name);
			push(missing, name);
			continue;
		}

		let text = exported(id, name);

		// A body with no non-blank text is treated as missing rather than
		// offered to the import. `importPackage` would refuse it `empty-body`
		// and stop the whole restore; the old code would have imported it and
		// left the package empty. Skipping it is what `restore.uc:181-185` does
		// with an unreadable one, and an empty export file is the same finding:
		// a snapshot with nothing in it for this package.
		if (type(text) != 'string' || !length(trim(text))) {
			err('snapshot ' + id + ' is missing its ' + name + ' export; skipping it');
			push(missing, name);
			continue;
		}

		texts[name] = text;
	}

	if (!length(texts)) {
		err('nothing in snapshot ' + id + ' could be read back, so there is nothing to restore');

		return refusal('nothing-readable', { id: id, restored: [], missing: missing,
			detail: 'nothing in snapshot ' + id + ' could be read back' });
	}

	if (opts.snapshotFirst !== false) {
		// `isOk` rather than `before.ok`: `take` is another controller's answer
		// and reaching into a null raises. Logged and never fatal
		// (`restore.uc:193-197`). The id is `before-restore-<id>`, which
		// `snapshot_meta` deliberately keeps OUT of the guard retention class
		// (`agent/model/snapshot_meta.uc:42-46`).
		let before = take('before-restore-' + id);

		if (!isOk(before))
			err('could not snapshot before restoring ' + id + ': ' + reasonOf(before));
	}

	let restored = [];
	let unverified = [];
	let services = {};
	let failed = null;

	for (let name in texts) {
		let answer = restoreOne(name, texts[name]);

		if (answer.done) {
			push(restored, name);

			if (!answer.verified)
				push(unverified, name);

			// Every value in the table is a non-empty service name, so this is
			// exact; a package with no row - `bm_agent` - reloads nothing.
			//
			// AND A PACKAGE THAT DID NOT CHANGE RELOADS NOTHING EITHER, which
			// is §5.2's rule and was not what this did. `services` was built
			// from everything that was written, so a snapshot whose
			// `network.uci` was byte-identical to the router's export still
			// ran `/etc/init.d/network reload` - bouncing netifd on a router
			// where not one line moved, and possibly the interface the
			// restore is arriving over. `planned` has been in hand since
			// `restore.uc:601`; `changedIn` asks it.
			//
			// AN UNREADABLE PREVIEW STILL RELOADS. `planned.unread` names a
			// package this restore could not compare, and "could not compare"
			// is not "did not change" - the refute rule of this layer applied
			// to a reload rather than to a reply. Found at T37 by the probe
			// agent, which also disagreed with the weaker promise this file's
			// header used to make.
			if (SERVICE_FOR[name] && changedIn(planned, name))
				services[SERVICE_FOR[name]] = true;
		}

		if (answer.verified)
			continue;

		// The first refusal ends the loop either way. A `committed` one has
		// already been counted as restored above, because the file is on disk
		// whatever this function answers.
		// `detail` IS CARRIED, NOT DROPPED, and the two refusals below hand it
		// on. `bm/snapshot.uc` and `bm/restore.uc`'s shims move a `detail` back
		// into `reason` so a 2.5.0 caller keeps reading the English it has
		// always read (their headers say why); a refusal that reaches them with
		// no `detail` therefore arrives on the wire as a bare slug, where
		// `bm/restore.uc:217-221` used to send a sentence naming the package
		// and uci's exit status. `api/uci_text` builds that sentence already -
		// it is the `err()` line beside every one of its refusals - and this is
		// the one place it can be picked up.
		failed = {
			package: name,
			reason: answer.reason,
			detail: (type(answer.detail) == 'string')
				? answer.detail
				: ('uci import ' + name + ' was refused: ' + answer.reason)
		};
		break;
	}

	// `restore.uc:238-239`, kept in its place and kept whole.
	//
	// UNREACHABLE BY CONSTRUCTION, and it was already unreachable in the file
	// this ports: the guard above proves `texts` is non-empty, and the loop
	// either pushes every one of its keys into `restored` or stops at a
	// refusal, which the `failed` clause here hands to the answer below. It is
	// kept because it is one edit away from being reachable - the day somebody
	// turns a per-package refusal into a `continue`, this is the line that
	// stops `restore()` answering `ok:true` with an empty `restored[]`, which
	// is the shape a caller reads as success.
	if (failed === null && !length(restored)) {
		err('nothing in snapshot ' + id + ' could be read back, so there is nothing to restore');

		return refusal('nothing-readable', { id: id, restored: [], missing: missing,
			detail: 'nothing in snapshot ' + id + ' could be read back' });
	}

	// Nothing was committed, so there is nothing to apply and nothing to flush.
	if (!length(restored)) {
		return refusal(failed.reason, {
			id: id,
			detail: failed.detail,
			package: failed.package,
			restored: [],
			unverified: unverified,
			missing: missing
		});
	}

	let flushed = flushRules();
	let reloaded = reloadAll(services);

	if (failed !== null) {
		notice('snapshot ' + id + ' restored as far as ' + join(', ', restored) +
			' before ' + failed.package + ' was refused; what was committed has been reloaded');

		return refusal(failed.reason, {
			id: id,
			detail: failed.detail,
			package: failed.package,
			restored: restored,
			unverified: unverified,
			missing: missing,
			reloaded: reloaded,
			flush: flushed
		});
	}

	notice('restored snapshot ' + id + ': ' + join(', ', restored) +
		(length(unverified) ? ('; unverified after the commit: ' + join(', ', unverified)) : '') +
		(length(missing) ? ('; skipped with no readable export: ' + join(', ', missing)) : ''));

	return ok({
		id: id,
		restored: restored,
		unverified: unverified,
		missing: missing,
		reloaded: reloaded,
		flush: flushed,
		changes: planned.changes
	});
};
