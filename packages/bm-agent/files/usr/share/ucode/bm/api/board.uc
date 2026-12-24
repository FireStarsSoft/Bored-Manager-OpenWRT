// What this router says it is: procd's two `system` methods, the two release
// files, `/etc/board.json`, and the `id -u` fallback. §4.17.
//
// EVERY `facts.uc:NNN` IN THIS FILE NAMES THAT FILE AS IT STOOD BEFORE T27.
// T27 shimmed two of its twenty-three names onto this layer (`cpus` and
// `LEASE_DEFAULT`, `bm/facts.uc:1-13`) and inserted the explanation around
// them, so the bodies these numbers point at have moved down the file by
// about forty lines - `facts.uc:167-192` for the CPU count, for one, now
// starts at `:207`. They are kept rather than renumbered for the reason
// `api/rtnl_rules.uc` gives for the same situation: they are the PROVENANCE
// of a verbatim port, a port with no provenance is a rewrite nobody can
// review, and renumbering them buys a set of numbers that drift again at the
// next edit of a file M3 deletes outright. Archaeology, not an address.
// Found by a T30 critic; no gate catches it, because `check-docs.mjs` reads
// `packages/docs/` and never a `.uc` header.
//
// FIVE READS, ONE FILE, because they answer one question - "which router is
// this?" - out of four different doors. Two of them are the bus
// (`procd-src/system.c:845-846` publishes `board` and `info` NOARG on the
// object named `system`, `procd-src/system.c:857-859`), two are files procd itself reads, and the fifth is a
// fork. Splitting them by door would put `release()` beside `fs` and `board()`
// beside `ubus` and leave nobody a place to look up what a router calls
// itself. The file is well under the 300-code-line api ceiling either way
// (`packages/docs/layers.md#table:layers`), so this is a claim about where a
// maintainer looks, not about a number.
//
// §4.17'S OTHER TWO FUNCTIONS ARE NOT HERE, and this is where the old
// `api/system.uc` went: `flashFreeKb` is `bm.api.apk.freeKb`
// (`bm/api/apk_space.uc`, landed at T26), `fw4Loaded` is
// `bm.api.firewall.loaded` (T21, not written yet), and `logTail` is
// `bm.api.logread.tail` next door. Nothing in this file reads a mount, a
// firewall or a log.
//
// NULL IS "NOT READ" IN EVERY ANSWER HERE (§4's second convention), and for
// this file that rule has a second edge: a FIELD that the router did not
// print is null too, never `''`. That is a deliberate divergence from
// `bm/facts.uc release()` (`bm/facts.uc:349-382`), which initialises
// `{version:'', arch:'', target:''}` at `bm/facts.uc:350` and hands the empty
// strings back - a caller there cannot tell "this image has no DISTRIB_ARCH line" from "the
// architecture is the empty string", and one of those two is a router this
// package must refuse to build a package list for.
//
// WHAT THE FAKES CANNOT PROVE ABOUT THIS FILE (the D47 rule: say it in the
// header, name what the fake does not model):
//   - `packages/ci/fakes/ubus.uc` answers whatever a probe's method table
//     answers. No fake anywhere reproduces procd's own reply, so every KEY
//     this header names - `localtime`, `kernel`, `model`, `board_name`,
//     `release.*` - is asserted against a fixture transcribed from
//     `procd-src/system.c` and never against a router. If procd renames one,
//     this tree goes green and the router goes quiet.
//   - that fake's `lose()` severs the BUS, module-wide, and never a single
//     handle (`api/ubus.uc`'s own header records this), so "the bus is
//     silent" is proved here in the one shape the fake has.
//   - nothing models `id -u` either: `uid()` is proved against the recorded
//     argv and an armed status, so what is asserted is that this file asks
//     the right question and reads the answer, not that BusyBox answers it.
//
// NOTHING IS CACHED, on purpose and worth knowing before you poll it.
// `board()`'s answer cannot change while the router is up - kernel, model and
// board name are read once out of `/proc` and `/tmp/sysinfo` per call
// (`procd-src/system.c:137-249`) - so a caller that wants it every tick should
// hold it rather than ask again. `info()`'s answer changes every second and
// must not be held. One rule for both would be wrong for one of them, so this
// file keeps neither and says so.

// WHAT EACH FUNCTION HERE ANSWERS (`packages/docs/layers.md#anchor:api-answers`).
// This file is the one in §4.14-§4.18 with almost nothing to refuse, and the
// old wording hid that rather than saying it:
//   a VALUE     the table, the release, the model, the uid.
//   `null`      the system did not answer. Every road but one is this: a bus
//               that said nothing, a reply with no table in it, two release
//               files that named no release, a `/tmp/sysinfo/model` and a
//               `board.json` that both would not read, an `id -u` that did not
//               run or printed something that is not a uid. All of them are
//               worth retrying and worth telling an operator about, and every
//               one writes a line through `bm.lib.log.err`.
//   a REFUSAL   `{ok:false, reason, detail}` from `bm.lib.errors.refusal`, on
//               ONE road: `uid()` handed no argv by `bm.api.shell_argv.idU`.
//               `idU()` takes no argument and cannot refuse one today, so that
//               road is unreachable and kept for the reason its own doc gives.
//
// THE HELPER USED TO BE CALLED `refuse()` ON EVERY ONE OF THEM, which was the
// defect: none of these is this layer declining a call, they are the router
// declining to say, and a function named `refuse()` that answers `null` is
// exactly the confusion `layers.md#anchor:api-answers` was written against. The log
// wording for a not-answered road drops the word "refused" with it.

import { call as busCall } from 'bm.api.ubus';
import { readText, readJson } from 'bm.api.fs';
import { capture } from 'bm.api.shell';
import { idU } from 'bm.api.shell_argv';
import { isRefusal, refusal } from 'bm.lib.errors';
import { debug, err } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

// procd's object and its two NOARG methods (`procd-src/system.c:845-846`,
// `:857-859`). Neither takes arguments, so neither is ever passed any.
const OBJECT = 'system';

// The four files, at the paths `bm/facts.uc:35, 45-47` already reads them from.
const OPENWRT_RELEASE = '/etc/openwrt_release';
const OS_RELEASE = '/etc/os-release';
const BOARD_JSON = '/etc/board.json';
const SYSINFO_MODEL = '/tmp/sysinfo/model';

// A release file is a handful of `KEY='value'` lines and a model file is one
// name; the ceilings are here so a `/tmp` somebody has filled with a 200 MB
// file cannot hand it to a regex. A body that comes back AT one of them is
// refused rather than parsed - see `capped()` for why truncation is not a
// smaller answer to the same question.
//
// `/etc/board.json` has NO ceiling: `fs.readJson(path)` is `readText(path,
// null)` (`api/fs.uc:118-119`) and takes no limit, so a `board.json` is read
// whole. It is a rootfs file rather than a `/tmp` one, which is the whole of
// why that is tolerable, and it is the reason this comment does not name it.
const RELEASE_BYTES = 8192;
const MODEL_BYTES = 512;

// `id -u` prints one number and a newline. §4.1's five-second ceiling for a
// short read applies to the fork, not to the digits. This one is applied by
// `capture` rather than by `capped()` and NOTHING ASSERTS IT, on purpose:
// truncating a run of digits leaves a run of digits, so loosening it cannot
// change a well-formed answer - it bounds the read and nothing else.
const UID_BYTES = 64;
const SHORT_MS = 5000;

// What `/tmp/sysinfo/model` and `board.json`'s `model.name` both say on an
// image built for no particular device - `bm/facts.uc:270, 284` treats it as
// no answer at all, and so does this.
const GENERIC = 'generic';

const DIGITS = /^[0-9]+$/;

/** One thing THE ROUTER DID NOT SAY: null, plus a line an operator can find.
 * This is what almost every road in this file answers with, and it is not a
 * refusal - nothing a caller passed produced it and there is no call to
 * change. */
function unread(what, why) {
	err('board.' + what + ': ' + why);

	return null;
}

/** One POLICY REFUSAL, said twice: the sentence into `logread`, and
 * `{ok:false, reason, detail}` back. One caller, in `uid()`. */
function refuse(what, slug, why) {
	err('board.' + what + ' refused: ' + why);

	return refusal(slug, { detail: why });
}

/**
 * A file read under a ceiling - the body, or null for absent AND for a body
 * that came back at the ceiling.
 *
 * A CEILING HERE STOPS THE READ, IT DOES NOT TRIM IT, and that is the whole
 * point of the function. `readText(path, limit)` passes the limit to
 * `os.readfile(path, limit)`, which `fopen`s and keeps the FIRST `limit` bytes
 * (`ucode-src/lib/fs.c:2736`, `:2746-2757`); the tail is dropped with no
 * error. For a `KEY=value` file that is not a shorter answer to the same
 * question - the line that was cut may be `DISTRIB_ARCH`, and `release()`
 * would then fall through and name a DIFFERENT architecture out of the second
 * file while `source` still looked ordinary. Nothing this function reads is
 * bigger than a few hundred bytes on a real image
 * (`openwrt-src/package/base-files/files/etc/openwrt_release` is seven lines),
 * so a body at the ceiling means the file is not the file this reader is for.
 *
 * A file EXACTLY the ceiling's size takes the same road - the test cannot tell
 * it from a cut one, because `readfile` reports neither. That is the direction
 * to be wrong in: the answer is null and a line in `logread`, not a release
 * table built out of whatever survived.
 *
 * NULL AND NOT A REFUSAL, deliberately. The ceiling is this file's number, so
 * a case could be made for the second answer; it is written as the third
 * because nothing the CALLER passed produced it and there is no call to
 * change. A `/etc/openwrt_release` bigger than this reader expects is a router
 * that did not answer in a shape this reader understands. The same judgement
 * is written out at `api/proc.uc`'s `capped()`, in the same words.
 */
function capped(what, path, limit) {
	let body = readText(path, limit);

	if (type(body) != 'string')
		return null;

	if (length(body) < limit)
		return body;

	return unread(what, path + ' filled the whole ' + limit + '-byte ceiling, so what came back is the head of a bigger file and not the file');
}

/**
 * One `ubus call system <method>`, or null. Never a refusal.
 *
 * ALL THREE ROADS OUT ARE THE THIRD ANSWER and none is the second, which is
 * worth being explicit about now that they are different values. `api/ubus`'s
 * `{ok:false, reason}` covers a bus with nothing on the other end as well as a
 * call it would not make, and NOTHING HERE CAN TELL THOSE APART: the reason is
 * a string this file did not write. Passing it up as a refusal would claim a
 * distinction this file cannot make, so a bus that did not answer answers
 * `null` - which is also what §4 says a silent bus is - and the reason travels
 * in the `logread` line instead. If `api/ubus.call` ever separates the two,
 * this is the function that gets to propagate.
 *
 * `api/ubus.call` answers `{ok:true, data}` where `data` MAY LEGITIMATELY BE
 * NULL (its own header says so), and that is the one answer this wrapper
 * cannot pass on. Both methods end in `ubus_send_reply(ctx, req, b.head)`
 * (`procd-src/system.c:323` for `board`, `:437` for `info`) over a `blob_buf`
 * they have been filling since `blob_buf_init` (`:133` and `:386`
 * respectively), and neither has a road that sends nothing: `system_info`
 * returns a status instead of replying when `sysinfo`, `/proc/meminfo` or
 * `localtime` fail (`:354-358`, `:383-384`). So a successful call with no
 * table is the binding answering something this file does not understand, not
 * a router with no board - null, and a line in `logread`.
 *
 * THE SHAPE THAT REACHES THAT GUARD IS `data === null`, and nothing else can:
 * a client call hands ucode `blob_array_to_ucv(..., table=true)`, which is
 * `ucv_object_new` (`ucode-src/lib/ubus.c:590`, `:286-288`), or NULL when no
 * message came back at all - and `call` is invoked with three arguments, so
 * the `return` flag that would make it an ARRAY of replies is not set
 * (`ubus.c:860-866`, `:884`). `type(answer.data) != 'object'` is therefore a
 * null test with a wider door, kept wide because the door costs nothing; a
 * non-object, non-null body is not producible by the binding and is not
 * producible by `packages/ci/fakes/ubus.uc` either, so no assertion in this
 * tree claims to have driven one through it. What the probe drives is the
 * bare-status road, which is the null.
 *
 * A TABLE IS PASSED ON WHOLE AND NO KEY IS REQUIRED. Every key `board()` and
 * `info()` name below is emitted conditionally by procd - `kernel` and
 * `hostname` only `if (uname(&utsname) >= 0)` (`procd-src/system.c:135-139`),
 * `model` only if `/tmp/sysinfo/model` or the device tree answered
 * (`:183-215`), `board_name` likewise (`:217-249`) - so `{}` is a reply this
 * function returns as it stands, and a caller reads every field with
 * `exists()` or a null test rather than reaching through it.
 */
function askBus(method) {
	let answer = busCall(OBJECT, method, null, null);

	if (type(answer) != 'object')
		return unread(method, 'bm.api.ubus.call answered ' + type(answer));

	if (answer.ok !== true)
		return unread(method, 'ubus system ' + method + ': ' + answer.reason);

	if (type(answer.data) != 'object')
		return unread(method, 'ubus system ' + method + ' answered no table');

	return answer.data;
}

/**
 * `ubus call system board` - kernel, hostname, system, model, board_name,
 * rootfs_type and a `release` table, in that order
 * (`procd-src/system.c:137-138, 154, 191, 209, 224, 244, 252, 256`; `system`
 * is the `/proc/cpuinfo` read at `:154`, `:160` and `:173`). Every one of them
 * is conditional in procd and `askBus` imposes no floor - see its own doc.
 * Null when the bus is silent.
 *
 * `release` here is NOT the file `release()` below reads: procd builds it out
 * of `/usr/lib/os-release` and renames the keys as it goes - `NAME` becomes
 * `distribution`, `VERSION` becomes `version`, `OPENWRT_BOARD` becomes
 * `target`, `OPENWRT_RELEASE` becomes `description` (`:270-287`) - and there
 * is no `DISTRIB_ARCH` anywhere in it. An installer that needs the
 * architecture has to read the file.
 */
export function board() {
	return askBus('board');
};

/**
 * `ubus call system info` - localtime, uptime, load, memory, root, tmp, swap
 * (`procd-src/system.c:388-434`). Null when the bus is silent.
 *
 * `localtime` IS NOT AN EPOCH, and it is the reason this call matters more
 * than a status page. procd sends `now + tm->tm_gmtoff`
 * (`procd-src/system.c:388`) - the UTC epoch shifted by the router's own UTC
 * offset, so it reads as what the router's wall clock SAYS rather than as a
 * point in time. What reads it is lease expiry: `openwrt/main/service/
 * parse.ts:33-42` takes `localtime` out of this reply and
 * `parse.ts:55-73` rebases every lease onto the app's clock with it -
 * `remaining = lease.expires - routerNowSec`, then `now + remaining` - because
 * without it a router that has not reached NTP yet reports 1970 and every
 * lease shows as expired, which is what its own comment there says happened.
 *
 * SO THE TWO CLOCKS MUST BE THE SAME ONE, and on a router whose UTC offset is
 * not zero they are not. A dnsmasq lease expiry is an absolute time in the
 * router's `time()` base; `localtime` is that base plus `tm_gmtoff`; the
 * subtraction above is therefore short by the offset - an hour of lease life,
 * or two - on any router whose `zonename` is not UTC. dnsmasq is not vendored
 * in this tree, so the lease side of that pair is UNVERIFIED here and this
 * paragraph is a flag for whoever builds `api/dnsmasq`, not a claim: what is
 * verified is what procd sends, and that it is not a plain epoch.
 */
export function info() {
	return askBus('info');
};

/** The first line of a file, trimmed, or null - `/tmp/sysinfo/model` and
 * `id -u` are both one line and a newline.
 *
 * THE SPLIT IS AT A TAB AS WELL AS A NEWLINE, because procd's is:
 * `strtok(line, "\t\n")` (`procd-src/system.c:188`) ends the model name at
 * whichever comes first, and a device-tree model string may carry a tab. On
 * `Belkin<TAB>RT3200` procd publishes `Belkin`, so a `boardJson().model` that
 * split on the newline alone would disagree with the `board().model` beside it
 * about the same router. `trim()` takes the surrounding whitespace off what is
 * left, which strtok does not do and which a hand-written `/tmp/sysinfo/model`
 * needs. */
function firstLine(text) {
	if (type(text) != 'string')
		return null;

	let line = trim(split(split(text, '\n')[0], '\t')[0]);

	return length(line) ? line : null;
}

/** A `KEY=value` line's value, or null when the file has no such line.
 * `regexp()` rather than a literal because the key is the argument, and the
 * pattern is `bm/facts.uc:299`'s, kept: anchored to a line start so a key
 * that merely ENDS with the one asked for cannot answer for it. */
function readKey(body, prefix, key, quoted) {
	let value = quoted
		? "='([^'\n]*)'"
		: '="?([^"\n]*)"?';

	let found = match(body, regexp('(^|\n)' + prefix + key + value));

	if (!found)
		return null;

	let text = trim(found[2]);

	return length(text) ? text : null;
}

/** The three fields out of one already-read body, or null when that body
 * carries none of them - which is what makes `release()` fall through to the
 * second file rather than answer a table of three nulls. */
function releaseFrom(body, prefix, keys, quoted) {
	let out = {
		version: readKey(body, prefix, keys[0], quoted),
		arch: readKey(body, prefix, keys[1], quoted),
		target: readKey(body, prefix, keys[2], quoted)
	};

	return (out.version === null && out.arch === null && out.target === null)
		? null
		: out;
}

/**
 * `{version, arch, target, source}` or null - the port of `bm/facts.uc
 * release()` (`bm/facts.uc:349-382`), with §4's null rule applied per field.
 *
 * `arch` IS THE POINT OF THE FUNCTION. `DISTRIB_ARCH` is what an installer
 * needs to name a package for this router, and it exists in exactly one of the
 * three places a version can be read from: not in `ubus call system board`'s
 * `release` table (procd builds that out of `/usr/lib/os-release` and never
 * copies `OPENWRT_ARCH` into it, `procd-src/system.c:270-287`) and not under
 * that name in `/etc/os-release`. Hence two files and this order.
 *
 * `/etc/openwrt_release` is single-quoted (`DISTRIB_ARCH='x86_64'`),
 * `/etc/os-release` is double-quoted or bare - both spellings are read, which
 * is `facts.uc:299` and `:317` in one function rather than two.
 *
 * `source` is the path the answer came from. It costs one key and it is the
 * first thing anybody asks when the architecture is wrong on one router and
 * right on the next.
 *
 * WHAT MAKES THE FIRST FILE ENOUGH IS A VERSION OR AN ARCHITECTURE, and that
 * is `facts.uc:307`'s condition kept rather than loosened:
 * `if (length(out.version) || length(out.arch)) return out;` - `target` is
 * deliberately not in it. A first file that named only `DISTRIB_TARGET` has
 * not answered the question this function exists for, and `/etc/os-release`
 * beside it may carry the `OPENWRT_ARCH` that it did not; accepting the target
 * alone would answer `arch:null` with the architecture sitting in the next
 * file unread.
 *
 * THE TARGET IS STILL NOT THROWN AWAY. If the second file answers nothing
 * either, the first file's partial table is the answer after all - one read
 * that named something beats a refusal, and `source` still says which file it
 * came from. That is the one place this port is deliberately better than
 * `facts.uc`, which overwrites the target it already read with `''` as soon as
 * `/etc/os-release` exists and is keyless (`:311-323`: the three assignments
 * at `:321-323` run whether or not the keys were found).
 */
export function release() {
	let body = capped('release', OPENWRT_RELEASE, RELEASE_BYTES);
	let first = (body === null) ? null : releaseFrom(body, 'DISTRIB_', [ 'RELEASE', 'ARCH', 'TARGET' ], true);
	let enough = (first !== null && (first.version !== null || first.arch !== null));

	if (enough) {
		first.source = OPENWRT_RELEASE;

		return first;
	}

	body = capped('release', OS_RELEASE, RELEASE_BYTES);

	let second = (body === null) ? null : releaseFrom(body, '', [ 'VERSION_ID', 'OPENWRT_ARCH', 'OPENWRT_BOARD' ], false);

	if (second !== null) {
		second.source = OS_RELEASE;

		return second;
	}

	if (first !== null) {
		first.source = OPENWRT_RELEASE;

		return first;
	}

	return unread('release', 'neither ' + OPENWRT_RELEASE + ' nor ' + OS_RELEASE + ' names a release');
};

/** `board.json`'s `model.name`, or null - including for `generic`, which is
 * an image built for no device and not a name (`bm/facts.uc:284`). */
function modelFromJson(parsed) {
	if (type(parsed) != 'object' || type(parsed.model) != 'object')
		return null;

	let name = parsed.model.name;

	return (type(name) == 'string' && length(name) && name != GENERIC) ? name : null;
}

/**
 * `{model, json}` or null: what this router calls itself, and the file that
 * describes its ports.
 *
 * TWO SOURCES IN ONE ANSWER because §4.17 names two paths for one function and
 * a caller that had to read `/tmp/sysinfo/model` itself would be a second
 * reader of the router outside this layer. `model` is `/tmp/sysinfo/model`
 * first and `board.json`'s `model.name` second - `bm/facts.uc:268-289`'s order,
 * which is also procd's own (`procd-src/system.c:182-191` opens
 * `/tmp/sysinfo/model` before it looks anywhere else) - and null when neither
 * answered or both said `generic`. `json` is the parsed `/etc/board.json`, or
 * null when it is absent or will not parse (`api/fs.readJson` treats those as
 * one answer and says so in `logread`).
 *
 * The whole thing is null only when NEITHER file could be read: a router with
 * a model name and no `board.json` has been read, and `{model, json:null}` is
 * what that reads like.
 */
export function boardJson() {
	let named = firstLine(capped('boardJson', SYSINFO_MODEL, MODEL_BYTES));
	let parsed = readJson(BOARD_JSON);

	if (named === GENERIC)
		named = null;

	if (named === null && parsed === null)
		return unread('boardJson', 'neither ' + SYSINFO_MODEL + ' nor ' + BOARD_JSON + ' could be read');

	return {
		model: (named !== null) ? named : modelFromJson(parsed),
		json: parsed
	};
};

/**
 * The uid this process runs as, from a fork: an int, `null`, or the one
 * REFUSAL this file can answer.
 *
 * THIS IS THE FALLBACK, not the reader. §4.14 gives `api/proc.uid()` the
 * primary road - `/proc/self/status`, one file read, no child - and §4.17
 * gives this file "`uid()` fallback `id -u`" for the process that cannot get
 * there. A caller that has `api/proc` should use it; this one costs a fork and
 * a `/bin/sh`.
 *
 * `id -u` IS `openwrt/main/probe/command.ts:100`'s own probe line, and the one
 * difference from it is deliberate: that side answers -1 when the section came
 * back empty (`openwrt/main/probe/types.ts:247`), which is a value a uid can
 * never take and therefore a sentinel. §4's second convention has a spelling
 * for "not read" already, and it is null - a sentinel that has to be
 * remembered is a sentinel that will be compared against 0 by somebody.
 *
 * ROOT IS 0 AND 0 IS NOT FALSE. Every caller of this tests `=== 0` or
 * `!== null`; `if (!uid())` is true for root and for a fork that failed both,
 * which is the exact type-blindness `packages/ci/fakes/probe.uc`'s header
 * records for the whole tree (D40).
 *
 * THE NO-ARGV BRANCH BELOW CANNOT BE TAKEN TODAY and no assertion pretends
 * otherwise: `idU()` takes no argument, validates nothing and hands back
 * `keep('idU', [ 'id', '-u' ])` unconditionally. It is kept because every
 * other caller of a builder in this layer must read its refusal, and a reader
 * who found this one missing would have to open `shell_argv` to learn why.
 *
 * IT IS WRITTEN TO SURVIVE `shell_argv` CHANGING ITS ANSWER, which it is doing
 * in this same wave: a builder that used to answer `null` on a refusal now
 * answers `{ok:false, reason}`, and a null test alone would have read that
 * OBJECT as a good argv and handed it to `capture`. So a refusal from the
 * builder is passed straight up - it is a refusal of THIS call, in the layer
 * below, and re-wording it here would only lose the reason - and anything that
 * is not an array earns this file's own. The same guard is on `capture`'s
 * answer for the same reason.
 *
 * EVERY OTHER ROAD IS `null`: a fork that did not run, a non-zero status, an
 * output that is not digits. None of them is a call to change.
 */
export function uid() {
	let asked = idU();

	if (isRefusal(asked))
		return asked;

	if (type(asked) != 'array')
		return refuse('uid', 'bad-argv', 'bm.api.shell_argv.idU answered ' + type(asked) + ' where an argv array is the only thing capture() may be handed, so no id -u was run - the fix is in that builder and not in this call');

	let got = capture(asked, SHORT_MS, UID_BYTES);

	if (isRefusal(got))
		return got;

	if (type(got) != 'object')
		return unread('uid', 'id -u was not run');

	if (got.code !== 0)
		return unread('uid', 'id -u answered status ' + got.code);

	let line = firstLine(got.out);

	if (line === null || !match(line, DIGITS))
		return unread('uid', 'id -u printed ' + sprintf('%J', got.out) + ', which is not a uid');

	debug('board.uid: running as ' + line);

	return int(line);
};
