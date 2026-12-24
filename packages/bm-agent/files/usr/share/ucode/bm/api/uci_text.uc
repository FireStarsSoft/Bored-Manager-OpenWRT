// A whole uci package as TEXT: out through `uci export`, back in through
// `uci import`. §4.6.
//
// WHY TEXT AT ALL, when `api/uci` next door reads and writes the same file
// through libuci. Because a snapshot is not a read: it is a copy somebody
// restores months later, on a router whose schema has moved, possibly from a
// browser download onto a DIFFERENT router (manual test 49,
// `openwrt/README.md#Manual verification`). `uci export` text is what `uci import`
// accepts on any OpenWrt box with no help from this project, and no structure
// this tree invents is. So the snapshot store keeps text, `api/uci` keeps
// sections, and this file is the one door between them.
//
// THE SIX-PACKAGE ALLOWLIST IS THE WHOLE OF IT (§4.6). `network`, `firewall`,
// `dhcp`, `bm_agent`, `bm_pppoe`, `bm_wanbind` - everything this project
// writes to, plus the three of the router's own that it changes. It is the list
// `snapshot.uc:34` holds today, and it is here so that the snapshot controller
// this milestone's port produces can READ it rather than keep a second copy -
// two allowlists are two answers waiting to disagree. Until that port lands
// there are two, and `snapshot.uc`'s is the one still in service; nothing above
// `bm/api/` imports this one yet. The reason for the list at all is at
// `snapshot.uc:25-33` - "a restore that also put back a wireless password would
// be a surprise nobody asked for".
//
// READ THROUGH `packages()`, NOT AS AN ARRAY, and that is the difference
// between a list and a claim about a list. ucode has no `freeze` - naming it is
// `Reference error: access to undeclared variable freeze` under the `-S` every
// check here runs with, which `api/shell_argv.uc:13-16` proves in this tree -
// and `const` binds the NAME, not the array. An exported array is therefore an
// allowlist any module in the process can grow: `push(uciText.PACKAGES,
// 'wireless')` made `known('wireless')` true and `exportPackage('wireless')`
// reach the shell, proven against this file before the repair. So the array is
// private and `packages()` hands back a copy; growing the copy changes nothing.
//
// THE ARRAY ITSELF IS NO LONGER HERE. It moved to `bm/lib/uci_packages.uc` at
// T38 because `bm/agent/model/snapshot_meta.uc` held a second copy of the
// same six names and no edge allows either file to import the other (O78).
// `known()` and `packages()` below stay exported at these names - they are
// this layer's door and `restore.uc` checks a name out of a `meta.json`
// against them - but the six they answer from are the lib's, so the api's
// allowlist and the list a snapshot COVERS can no longer drift apart. What
// that drift did when it was possible is written out in the lib file's
// header: not a smaller snapshot, a refused one.
//
// AND A NAME OUTSIDE IT IS REFUSED BEFORE A BUILDER IS ASKED FOR AN ARGV, so
// nothing outside the six ever becomes a command even in a call that went on
// to fail. That is an ORDER, not a value, and counting shell calls cannot see
// it: `shell_argv.keep()` would already have pushed the argv into its 32-entry
// ring and `builderName()` would vouch for it by name
// (`api/shell_argv.uc:70`, `:133`, `:152`). `packages/ci/probes/api-uci-text.uc` asserts it
// by filling that ring to its brim and checking that the oldest entry is still
// registered after a refused call - one more builder call, and it would not
// be, which a control assertion proves by making that call.
//
// FOUR FACTS THIS FILE RESTS ON THAT NO SOURCE IN THIS TREE CAN SETTLE.
// libuci and the `uci` CLI are not vendored - `openwrt-src` carries neither,
// and `bm/api/uci_commit.uc`'s header marks the same gap for `commit`. So:
//
//   1. that `uci import <pkg>` leaves DELTA RECORDS a later, separate process's
//      load re-applies, which is the only reason `importPackage` can write
//      through one process and commit through another. HALF OF THIS IS
//      CITABLE and was written here as though none of it were, which is the
//      mirror of the defect class this project keeps paying for - understating
//      what the tree proves invites the next reader to weaken the file.
//      `ucode-src/lib/uci.c:156-158` documents `cursor()`'s
//      `[delta_dir=/tmp/.uci]` as "the well known `/tmp/.uci` path which is
//      used as default by the uci command line tool", and `:160-162` adds that
//      changing it is how one would "isolate uncommitted application changes
//      from the uci cli or other processes on the system" - so at the default
//      path, which is the one `api/uci_cursor` uses, this process and the
//      `uci` CLI share a delta directory as a matter of documented design.
//      rpcd depends on the same thing across ubus calls - `rpc_uci_apply_config`
//      is `uci_load` then `uci_commit` then `uci_unload`
//      (`rpcd-src/uci.c:1444-1452`, and the same three at `:1346-1349`) over
//      deltas an EARLIER call saved (`:793`) and unloaded (`:801`). The `:710`
//      this header used to cite for that pair is neither: it is the error
//      return of the load at `:709`. What is left unsettled is narrower than
//      it was - only whether `uci import` without `-m` SAVES deltas rather
//      than writing `/etc/config` itself;
//   2. the exit status `uci export` and `uci import` answer. Both are read
//      here as "0 or nothing happened", which is the safe reading either way:
//      a non-zero export is not turned into a snapshot, and a non-zero import
//      is not followed by a commit;
//   3. the shape of the text - a `package` line per package, a `config` line
//      per section. Manual test 49 is the in-repo evidence a person checked on
//      hardware, and `counted()` below is written so that a mis-reading of it
//      is safe in the one direction that matters (see there);
//   4. that `uci import`'s child ends when its stdin closes. This was written
//      below as settled while the list above named only three, and it is the
//      load-bearing one: it is the whole reason the missing `popen` timeout is
//      survivable. Nothing here settles it -
//      `openwrt-src/package/system/uci` carries only a `Makefile` and `files`.
//      What IS citable is that neither half of that path can be bounded:
//      `popen(command, mode)` takes nothing else
//      (`ucode-src/lib/fs.c:536-553`), `uc_fs_pread` forwards to
//      `uc_fs_read_common` with no timeout (`fs.c:429`), and `uc_fs_pclose` is
//      a bare `pclose()` (`fs.c:359`) documented as awaiting the child's
//      termination (`fs.c:331-332`). See the paragraph on hangs below.
//
// Carried from `snapshot.uc:253-258` and `restore.uc:202-224`, which is code a
// real router ran, and marked rather than dressed up.
//
// WHAT THE PROBE'S FAKES CANNOT PROVE, in one sentence, because it is the only
// warning the next reader gets (the T14 lesson, `api/uci_commit.uc`'s header):
// no fake in `packages/ci/fakes/` models `/tmp/.uci`, so fact 1 above is
// asserted by nothing in this tree - `packages/ci/probes/api-uci-text.uc`
// proves the ORDER (write, then commit, then read back) and the refusals, and
// a router proves that the order does anything.
//
// NEITHER CALL IS BOUNDED INSIDE A DAEMON, and §4.1's "blocks uloop for at
// most `timeoutMs`" is not true of either of them here:
//   - `exportPackage` goes through `shell.capture`, whose `system()` timeout is
//     defeated by ANY other child of this process exiting inside the window
//     (`ucode-src/lib.c:4020-4037`; `api/shell.uc:35-49` records the proof).
//     Inside a process holding a `uloop.process` or an open `popen` handle it
//     bounds nothing at all.
//   - `importPackage` goes through `shell.uciImportWrite`, whose `popen` has no
//     timeout to give it (fact 4 above and its citations).
//
// AND THERE IS NO REMEDY TO POINT AT, which is the honest version of what this
// header used to say. It named `api/loop` (§1.4): that file does not exist -
// `packages/bm-agent/files/usr/share/ucode/bm/api/` has no `loop.uc`, it is
// T17's - and §4.20's `task(fn, onOutput)` forks `fn` into a child that
// inherits every fd including the ubus socket, so `fn` is "the one apk/fetch/
// usign call and nothing else". `importPackage` ends in `commit(pkg)`, which
// makes a bus call (`api/uci_commit.uc:217`), so it is not a `task` body.
// WHAT A HANG LOOKS LIKE FROM OUTSIDE, so the next reader need not re-derive
// it: a child that stops draining stdin without exiting blocks the `fwrite`
// inside `write()` against a 64 KiB pipe with up to `MAX_BYTES` to push, and
// then blocks `pclose()` in `waitpid`. There is no kill, no negative status
// and no log line - the daemon simply stops answering. Both calls are paid on
// a path a person started - a snapshot, a restore - never on a pass, and that
// is the only thing standing between this file and a stuck daemon [open item].
//
// NO `attach()` HERE, deliberately, and §4 convention 4 is still satisfied:
// this file reaches the router through `bm.api.shell` and `bm.api.uci`, each of
// which has the seam - a probe attaches the recorder to `shell` and a uci to
// `uci`, and both doors of this file are then fake. A third seam here would be
// a second place to mis-attach and nothing else. `api/state.uc` and
// `api/bm_tree.uc` are the same shape for the same reason.
//
// THE `popen` WRITE BRANCHES ARE `api/shell`'s PROBE'S TO HOLD, not this
// file's: a short write, a handle with no `write()`, whether the handle was
// closed anyway and whether SIGPIPE was ignored while the bytes went out all
// live in `api/shell.uc:314-360` and are asserted by
// `packages/ci/probes/api-shell.uc`. This file's probe drives them THROUGH
// `importPackage` and asserts only what `importPackage` answers.

// WHAT THE TWO DOORS ANSWER (`packages/docs/layers.md#anchor:api-answers`).
// `exportPackage` is the one that changed shape, and it changed because the two
// halves of its old `null` call for opposite reactions:
//
//   a value      the export text, or `importPackage`'s `{ok:true, package,
//                sections}`.
//   a refusal    `{ok:false, reason}` from `bm/lib/errors.uc:65`. THIS FILE
//                DECLINED: a name outside the six (`not-allowed`), a body that
//                filled the read ceiling (`too-large`), a body that names
//                another package, a package somebody else has left pending.
//                Retrying is refused again; the call, the body or the router's
//                pending state is what has to change.
//   `null`       uci did not answer, and `exportPackage` alone answers it: an
//                argv that would not build, a shell that could not be asked, a
//                `uci` that exited non-zero, a body that is not an export -
//                each logged - and A PACKAGE THAT IS NOT ON THIS ROUTER, which
//                is logged by nothing because it is an absence and not a
//                failure. `bm_pppoe` does not exist until the first pool is
//                created, and `snapshot.uc:255-259`'s `continue` on that null
//                is correct for exactly that one.
//
// SO THE `string|null` OPEN ITEM BELOW IS HALF CLOSED. The two decisions this
// file makes are now telling shapes rather than a shared null, and a caller can
// act on them without reading this file. What is still one value for two facts
// is the four unread roads against the absent package - `isRefusal` separates a
// refusal from both, but nothing in the RETURN separates a timed-out export
// from a `bm_pppoe` that was never created. Only `logread` does [open item].

import { capture, uciImportWrite } from 'bm.api.shell';
import { uciExport } from 'bm.api.shell_argv';
import { changes, commit } from 'bm.api.uci';
import { isRefusal, ok, refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
// The list itself moved to `bm/lib/uci_packages.uc` at T38 (O78). It was
// private here and private again in `bm/agent/model/snapshot_meta.uc`, and
// neither layer could import the other - `api -> model` and `model -> api`
// are both refused (§1.2, [B3]) - so the two copies could only be kept in
// step by hand. They are one array now, in the layer both are allowed to
// read. Aliased on the way in because this file exports `known` and
// `packages` under those same names, and shadowing a module import inside one
// function and not another is a name this dialect resolves at run time.
import { known as knownPackage, packages as sixPackages } from 'bm.lib.uci_packages';
import { matchText as match } from 'bm.lib.pattern';

// §4.1's ceiling for a short read. `uci export` is on its list of seven by
// name; the one this is tight for is a `bm_pppoe` of five thousand sessions
// (`snapshot.uc:46-49`), and a router that cannot print it in five seconds
// answers a killed child's negative status here, which is a package this file
// then declines to snapshot rather than one it snapshots wrongly. A rig row,
// not a guess to be widened here [open item].
const EXPORT_MS = 5000;

// §4.1's `maxBytes`. THE SAME VALUE `api/shell_capture.uc:90` DEFAULTS TO,
// restated so that the truncation comparison below reads locally - and no more
// than that: passing it rather than passing `null` is behaviourally invisible,
// which a mutant proved, so this comment no longer claims it is load-bearing.
// The arithmetic for the package it is tight for, so the next person sizing it
// does not start from nothing: a realistic `bm_pppoe` member section measures
// 133 bytes, so `snapshot.uc:46-49`'s five thousand of them is about 665 KB
// against this - comfortable, but a long ISP username and a longer interface
// name put a 5000-member pool within reach of the refusal.
const MAX_BYTES = 1048576;

/** ONE FAILURE UCI DID NOT ANSWER FOR, said once and answered as `null`. Never
 * `''` - §4's second convention is that `null` means "not read", and an empty
 * string handed back for a package nobody could read is exactly the confusion
 * it forbids.
 *
 * THE WORD "refused" IS KEPT IN THE LINE and it is deliberate rather than
 * sloppy: three of these sentences are the only record of what a snapshot lost,
 * and `packages/ci/probes/api-uci-text.uc:327`, `:360` find them by that word.
 * What separates these from the refusals below is the VALUE - `null` here,
 * `{ok:false, reason}` there - which is the half a caller can act on.
 *
 * EVERY `null` FROM `exportPackage` THAT WAS LOGGED IS A FAILURE, and one that
 * was not is a package that is not on this router. The signature §4.6 mandates
 * is `string|null`, so `denied()` below widens it exactly where this file made
 * a DECISION and no further: the ported snapshot controller
 * (`snapshot.uc:255-258` does `continue` on the null with the comment "A
 * package that is not on this router is not a failure") no longer reads an
 * out-of-allowlist name or a truncated body as "absent", but a timed-out
 * export, a non-zero `uci` and a contaminated body still reach it as the same
 * null an absent package does. Closing that last one needs a companion reader
 * or a widened §4.6 signature, which is a §4.6 decision and not a repair to
 * make here [open item]. */
function unread(what, why) {
	err('uci_text.' + what + ' refused: ' + why);

	return null;
}

/**
 * ONE REFUSAL THIS FILE DECIDED ON: logged, and answered as `{ok:false, reason}`.
 *
 * `reason` is the slug a view renders from; `why` is the sentence an operator
 * reads in `logread`, and the two are separate because a slug that grew into a
 * sentence would be a slug no view could switch on. `extra` carries whatever
 * that view needs to say something useful - the package, the ceiling that was
 * hit - exactly as `bm/lib/errors.uc:58-63` describes for a dump refusal.
 */
function denied(what, why, reason, extra) {
	err('uci_text.' + what + ' refused: ' + why);

	return refusal(reason, extra);
}

/**
 * A refusal raised AFTER the commit landed.
 *
 * That is a different fact from a refusal raised before it, and the slug alone
 * cannot carry it: `read-back-failed` says the verification did not happen and
 * a caller reads it as "nothing landed", when the body has in fact been
 * written and committed and only the check of it failed. So every refusal past
 * the commit carries `committed: true`, and it is written HERE, once, rather
 * than spelled at each of them - two spellings of one fact are two places for
 * it to stop being true.
 */
function changed(reason, detail) {
	detail.committed = true;

	err('uci_text.importPackage refused AFTER the commit landed: ' + reason +
		' - ' + sprintf('%J', detail) + '; /etc/config/' + detail.package +
		' has been rewritten and only the check of it failed');

	return refusal(reason, detail);
}

/** Whether this names a package this project reads or writes.
 *
 * Bound rather than re-implemented, and forwarded rather than re-exported:
 * this name is part of the api layer's surface (`probes/api-surface.uc`
 * counts it, `restore.uc:176-179` calls it) and has to stay callable at
 * `bm.api.uci_text.known` whatever the lib is called. The `type()` guard the
 * body used to carry went with the list - it is DEFENSIVE, not load-bearing:
 * `in` is already strict on the pinned build, `0`, `true`, `null` and `''`
 * are each `false` against the six, measured - and it stays in the lib
 * because `in`'s strictness is a property of a build. */
export function known(pkg) {
	return knownPackage(pkg);
};

/** The six names, as a COPY the caller may do anything to.
 *
 * The controller that walks a snapshot's `meta.json` must check the names it
 * finds there against the same list - `restore.uc:176-179` checks a name from
 * a file somebody could have edited, and an allowlist two files away is not a
 * guarantee - so the list has to leave this file. It leaves as a copy for the
 * reason the header gives: an exported array is an allowlist anyone can grow.
 * The copying is `bm.lib.uci_packages.packages`'s now, and it is a fresh one
 * per call there too. */
export function packages() {
	return sixPackages();
};

/**
 * The package a single line declares: its name, the line itself when the line
 * begins `package` and no name can be read from it, or null when it is not a
 * `package` line at all.
 *
 * BOTH QUOTINGS, AND THAT IS THE REPAIR. This used to accept `'` alone, which
 * is the spelling `uci export` emits - and the threat this guard exists for is
 * a body `uci export` did NOT write. Proven against this file: `package
 * firewall`, `package 'firewall'` and a tab-separated `package firewall` were
 * refused while `package "firewall"` was accepted and reached
 * `uci import bm_wanbind`. A guard that only knows the friendly spelling is
 * not a guard.
 *
 * AND IT FAILS CLOSED. A line that begins `package` and yields no name at all
 * is answered with the line, which no package name can equal, so it is refused
 * rather than skipped as the previous shape skipped it.
 *
 * TRIMMED, WHICH COSTS FALSE REFUSALS AND IS STILL RIGHT. `uci export` writes
 * `package` at column 0, so matching at column 0 would be closer to the format
 * and would stop an indented `package network` inside a multi-line option
 * VALUE from being refused. It is left tolerant because uci's parser is not
 * vendored (fact 3): nothing here can say what `uci import` does with an
 * indented `package` line, and the two mistakes are not the same size. A false
 * refusal is a restore a person retries; a missed one is `bm_wanbind` being
 * restored over `network`. Tolerance is the direction that fails closed.
 */
function declares(line) {
	let one = trim(line);

	if (!match(one, /^package[ \t]/))
		return null;

	let found = match(one, /^package[ \t]+["']?([A-Za-z0-9_]+)/);

	return found ? found[1] : substr(one, 0, 60);
}

/**
 * The first non-blank line of a body, trimmed and capped, or `''`.
 *
 * `uci export` output begins with its own `package` line (fact 3), so a first
 * line `declares()` cannot read as this package is not this package's export.
 * The LINE is answered rather than the name it declares so that the refusal
 * can quote what was actually there - a warning line declares nothing, and
 * "it declares null" tells an operator less than the sentence itself.
 *
 * THE CASE THIS IS FOR is not a hand-edited file: it is
 * `api/shell_capture.uc:194` building `2>&1` where `snapshot.uc:253` and
 * `:333` spelled `2>/dev/null`. The port swapped a
 * discarded stderr for a merged one, so a warning `uci` prints on a ZERO exit
 * is written into the snapshot file and fed back to `uci import` months later.
 * Proven: an export armed as a warning line followed by a real body came back
 * from `exportPackage` with the warning as its first line.
 *
 * WHAT THIS DOES NOT COVER, said plainly rather than left to be found: a
 * stderr line that lands AFTER the body still passes. Closing that needs a
 * `capture` that can discard stderr, and `api/shell_capture.uc` is not this
 * file's [open item]. The leading case is the one that happens, because stderr
 * is unbuffered and the redirected stdout is block-buffered until the child
 * exits - reasoning, not a citation, and marked as such.
 */
function firstLine(text) {
	for (let line in split(text, '\n')) {
		let one = trim(line);

		if (length(one))
			return substr(one, 0, 60);
	}

	return '';
}

/**
 * The first `package` line in the body naming something other than `pkg`, or
 * null.
 *
 * A body is meant to be one package's export, and `restore.uc:200-208` feeds
 * exactly that - one file per package, never `snapshot.uc:354`'s concatenated
 * `bundle()`, which is the download and is never handed to this function. What
 * `uci import <pkg>` does with a body that names a different package is fact
 * 2's neighbour - not vendored, not knowable from here - so a body that
 * disagrees with its own destination is refused rather than sent. The
 * alternative is a restore of `bm_wanbind` that rewrites `network` because a
 * snapshot file was hand-edited or two were concatenated, and the allowlist
 * above would have permitted both names.
 *
 * EVERY LINE, not the first: the concatenation this exists for puts the second
 * package's line in the middle of the body.
 */
function foreign(pkg, text) {
	for (let line in split(text, '\n')) {
		let name = declares(line);

		if (name !== null && name != pkg)
			return name;
	}

	return null;
}

/**
 * How many sections a body declares.
 *
 * A count rather than a parse, because the only question asked of it is
 * "did the package that came back have as many sections as the one that went
 * in", and a parser here would be a second, private reading of a format this
 * tree cannot cite (fact 3 above).
 *
 * TRIMMED FIRST, AND THAT IS DELIBERATE. `uci export` writes `config` at
 * column 0 and indents options, so a leading-whitespace-tolerant test can
 * over-count: an option whose VALUE contains a newline followed by the word
 * `config` counts as a section here. It is left tolerant anyway, because both
 * sides of the only comparison this feeds - the body written in, the body read
 * back - are counted by this same function. THE CANCELLATION IS NARROWER THAN
 * IT WAS WRITTEN HERE: it holds when the read-back is byte-identical to the
 * input, which is the case this check is for. When `uci` normalises the body
 * on the way back out - and re-quoting is one thing it certainly does - the
 * two sides can differ and the answer is `ok:false`, which is the safe
 * direction and not a correct reading. What the function must never do is
 * count differently on the two sides for a reason of its own, and that is why
 * there is one function rather than one per side.
 */
function counted(text) {
	let n = 0;

	for (let line in split(text, '\n')) {
		let one = trim(line);

		if (one == 'config' || match(one, /^config[ \t]/))
			n++;
	}

	return n;
}

/**
 * One package as `uci export` text, a REFUSAL, or null.
 *
 * A REFUSAL IS WHAT THIS FILE DECIDED, and there are two: a name outside the
 * six (`not-allowed`) and a body that filled the read ceiling (`too-large`).
 * Both used to be `null`, which is the confusion §4 forbids - a name outside a
 * closed allowlist is a call to FIX and will be refused every time it is
 * retried, while a null is a reason to try again later. `too-large` belongs
 * here for `bm/lib/errors.uc:58-63`'s own example: a dump above its ceiling is
 * a refusal to hand something over, not a failure to read it.
 *
 * `null` is "not read" in its remaining spellings - an argv that would not
 * build, a shell that could not be asked, a `uci` that answered non-zero, a
 * body that is not an export, and a package that is not on this router. §4's
 * second convention makes that last one matter: `bm_pppoe` does not exist until
 * the first pool is created, and a caller that got `''` back would write an
 * empty file into a snapshot and restore an emptied package out of it.
 * `snapshot.uc:257-259` skips the package on exactly this test. `unread()`'s
 * docstring says what a caller still cannot tell apart, and why that is a §4.6
 * decision rather than a repair.
 *
 * THE TRUNCATION REFUSAL IS THE ONE THAT PREVENTS SILENT DATA LOSS.
 * `readfile(path, limit)` stops at `limit` bytes and says nothing about it -
 * the loop runs `while (limit != 0)` and returns what it read
 * (`ucode-src/lib/fs.c:2746-2763`) - so a clipped export is indistinguishable
 * from a complete short one, and restoring it would DELETE every section past
 * the cut. A body that exactly fills the ceiling is therefore refused, at the
 * cost of refusing a genuine export of exactly `MAX_BYTES` bytes, which is the
 * cheaper of the two mistakes by a long way.
 *
 * THE OPENING LINE IS CHECKED LAST, after the empty test, because an absent
 * package prints nothing and that is not a failure to be logged.
 */
export function exportPackage(pkg) {
	if (!known(pkg))
		return denied('exportPackage',
			sprintf('%J is not one of the six packages a snapshot covers', pkg),
			'not-allowed', { package: pkg });

	let asked = uciExport(pkg);

	// `shell_argv` said no to a name this file's allowlist said yes to, which is
	// two allowlists disagreeing and not a router failing. It answers null and
	// logs its own line; this one names the caller that hit it, because a silent
	// return here was the one road out of this function that said nothing at all.
	if (asked === null)
		return unread('exportPackage', 'uci export ' + pkg + ' would not build an argv - bm.api.shell_argv would not take a name the six-package allowlist did');

	let got = capture(asked, EXPORT_MS, MAX_BYTES);

	if (got === null)
		return unread('exportPackage', 'the shell could not be asked for uci export ' + pkg);

	if (got.code != 0)
		return unread('exportPackage', sprintf('uci export %s answered %d: %s', pkg, got.code, trim(got.out)));

	if (length(got.out) >= MAX_BYTES)
		return denied('exportPackage',
			sprintf('the %s export filled the %d-byte read ceiling, so it may be cut short - and a cut-short export restored is a package with its tail deleted', pkg, MAX_BYTES),
			'too-large', { package: pkg, bytes: length(got.out), max: MAX_BYTES });

	if (!length(trim(got.out)))
		return null;

	let head = firstLine(got.out);

	if (declares(head) != pkg)
		return unread('exportPackage', sprintf('the %s export begins %J, not with its own package line - a body uci did not write, most likely a line capture merged from stderr', pkg, head));

	return got.out;
};

/**
 * Put one package back, wholesale. `{ok:true, package, sections}` or a
 * `{ok:false, reason}` slug from `bm.lib.errors`.
 *
 * NEVER `-m`. `shell_argv.uciImport` builds `uci import <pkg>` and has no
 * spelling that adds it, which is where that rule is actually held; what is
 * here is the reason. A merge import corrects the sections a change edited and
 * LEAVES the ones it added, so a restore would put the router back plus
 * whatever it was being restored from - and a restore that leaves debris is
 * not a restore (`restore.uc:205-208`).
 *
 * A COUNT IS NOT A DIFF, and §4.6 asks for the count. Two sections whose
 * options were swapped between them count the same, a renamed section counts
 * the same, and a `firewall` zone that lost half its `list network` entries
 * counts the same - `counted()` weighs no `option` and no `list` line. So
 * `{ok:true}` here means "as many sections as were asked for came back, and
 * they came back as this package", not "byte for byte".
 *
 * WHY NOT THE LINE-MULTISET COMPARE that `restore.uc:76-107` already writes,
 * which would catch all three. Because that function is a DIFF SHOWN TO A
 * PERSON before they press Restore, and this is a GATE. §4.6's whole stated
 * purpose is restoring a snapshot onto a router whose schema has moved, or
 * onto a DIFFERENT router (manual test 49) - and a router whose `uci` quotes,
 * orders or names anonymous sections even slightly differently would then fail
 * every restore that actually landed. uci is not vendored, so nothing here can
 * bound how much it normalises; a stricter gate built on an uncitable format
 * would refuse the case §4.6 exists for. The count plus the package identity
 * the read-back now proves is what this file can defend. Recorded rather than
 * quietly kept, because a line diff is the obvious next suggestion.
 *
 * The order is the whole function: refuse the name, refuse a body that
 * disagrees with the name, refuse a package somebody else has left pending,
 * count what is going in, write it through the one `popen` this tree permits,
 * commit it through `api/uci` (which loads the package into its own cursor
 * first - a fresh cursor has loaded nothing and `uc_uci_pkg_command` does not
 * load for itself, `ucode-src/lib/uci.c:1581-1589` [D47]), then read it back by
 * re-exporting and compare the counts. The read-back goes through
 * `exportPackage`, so it also proves the package that came back is THIS
 * package - a re-export naming another one with the same section count used to
 * answer `ok:true`.
 *
 * PENDING CHANGES ARE REFUSED, NOT SWEPT UP, and this is the guard the code
 * being ported did not have. `api/uci.commit` opens a fresh cursor and loads
 * the package (`api/uci_commit.uc:162-173`), and a load applies whatever delta
 * records the shared `/tmp/.uci` holds (fact 1's citations) - so an abandoned
 * LuCI Apply or an aborted `bmctl` write against `network` would be committed
 * as PART OF the restore of `network`, and the section-count read-back would
 * not notice, because a pending change to an existing option changes no count.
 * `restore.uc:224` had this. The test runs BEFORE the write because the
 * import's own deltas are indistinguishable from anyone else's afterwards, and
 * a `null` from `changes()` is not a refusal: null there is a package that
 * would not load, which is exactly the package a restore is about to create.
 *
 * EVERY REFUSAL FROM THE COMMIT ONWARDS MEANS THE ROUTER HAS BEEN CHANGED,
 * which is why the two after it go through `changed()` rather than `refusal()`
 * and carry `committed: true`. `commit-failed` is the one case that leaves
 * nothing pending -
 * `api/uci_commit.uc:185-202` reverts the delta records when a commit does not
 * land. `import-refused` and `import-failed` DO leave whatever the child
 * managed in `/tmp/.uci`; the pending-changes test above is what turns that
 * debris into a named refusal on the next attempt instead of a silent
 * fold-in.
 *
 * THE COMMIT IS `api/uci`'s AND NOT A SECOND SHELL, which is where this
 * departs from the code it is ported from: `restore.uc:224` spells it
 * `uci commit <name>` through a shell. Same libuci call in the end, and one
 * difference that matters - a commit through `api/uci` bumps the snapshot
 * cache's `serial`, drops the entry and emits `bm.uci.commit` on the bus when
 * one is attached (§4.5), so the daemon that has just had a package replaced
 * under it re-reads instead of serving what it remembered. A shelled
 * `uci commit` is invisible to all three.
 *
 * NOTHING IS RELOADED HERE. `network` becoming a different file is not netifd
 * knowing it - `api/uci.commit` emits no procd trigger by design (§4.5) and
 * neither does this. The restore controller reloads, in its own order, once.
 */
export function importPackage(pkg, text) {
	if (!known(pkg))
		return denied('importPackage', sprintf('%J is not one of the six packages a snapshot covers', pkg),
			'not-allowed', { package: pkg });

	if (type(text) != 'string' || !length(trim(text)))
		return denied('importPackage', 'a restore of ' + pkg + ' was asked for with no body to write',
			'empty-body', { package: pkg });

	let other = foreign(pkg, text);

	if (other !== null)
		return denied('importPackage', sprintf('the body handed to uci import %s declares %J, so importing it would rewrite that package instead', pkg, other),
			'wrong-package', { package: pkg, names: other });

	// `changes` refuses a malformed name and answers null for a package that
	// would not load - and null here is the package a restore is about to
	// create, so only a real, non-empty list stops the write. A refusal cannot
	// arrive: `known(pkg)` above is stricter than `nameOk`.
	let pending = changes(pkg);

	if (type(pending) == 'array' && length(pending))
		return denied('importPackage', sprintf('%s has %d change(s) pending in /tmp/.uci that this restore did not make, and a restore may not commit an edit of somebody elses as part of itself', pkg, length(pending)),
			'pending-changes', { package: pkg, pending: length(pending) });

	let wanted = counted(text);
	let status = uciImportWrite(pkg, text);

	if (status === null)
		return denied('importPackage', 'uci import ' + pkg + ' could not be written to - see the bm.api.shell line above for which half failed, and note that a SHORT write means part of the body reached the child',
			'import-refused', { package: pkg });

	if (status != 0)
		return denied('importPackage', sprintf('uci import %s exited %d, so whatever it managed is left in /tmp/.uci', pkg, status),
			'import-failed', { package: pkg, status: status });

	let landed = commit(pkg);

	// `commit` answers `{ok:true,…}`, a refusal, or `null` for a flash cycle uci
	// did not answer for - and `null.ok` RAISES in ucode
	// (`ucode-src/vm.c:1204-1207`), so the type test comes first and stays.
	if (!(type(landed) == 'object' && landed.ok === true))
		return denied('importPackage', 'the ' + pkg + ' body was written into /tmp/.uci and the commit of it did not land',
			'commit-failed', { package: pkg, detail: (type(landed) == 'object') ? landed.reason : null });

	let back = exportPackage(pkg);

	// A REFUSAL IS TRUTHY, and `exportPackage` can answer one now: a re-export
	// that filled the read ceiling is `{ok:false, reason:'too-large'}`, and
	// `counted()` handed that object would split a non-string. Both roads mean
	// the same thing to this caller - the body landed and the check of it did
	// not happen.
	if (back === null || isRefusal(back))
		return changed('read-back-failed', { package: pkg, wanted: wanted });

	let got = counted(back);

	if (got != wanted)
		return changed('section-count', { package: pkg, wanted: wanted, sections: got });

	return ok({ package: pkg, sections: got });
};
