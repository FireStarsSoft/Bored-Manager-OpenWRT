// Every `/proc` read this tree makes, behind one door. §4.14.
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
// There is no C binding for `/proc` to wrap - each of these is a `readfile`
// that any file in the tree could do for itself, and three of them already
// did: `bm/facts.uc` reads `/proc/cpuinfo`, `/proc/meminfo`, `/proc/loadavg`,
// `/proc/modules` and `/proc/sys/kernel/osrelease` (`:167-267, 328-348,
// 538-565`), `bm/pppoe/counters.uc:84` reads `/proc/net/dev`, and
// `bm/tune.uc:73-80` reads `/proc/sys`. What this file adds is not a wrapper
// but ONE ANSWER PER QUESTION: a second reader of `/proc/meminfo` is a second
// answer waiting to disagree with the first, which is `facts.uc:15-17`'s own
// reason for being one file and is the whole of why these five readers move
// here rather than being copied into three controllers.
//
// THE RULE THIS FILE EXISTS FOR IS "NOT READ IS NULL, NEVER ZERO", and it is
// worth stating with the instance that proves it is not theoretical. procd's
// own `ubus call system info` publishes `memory.available` as 0 on a kernel
// too old to print `MemAvailable`: `available` is initialised to 0 under the
// comment `/* if linux < 3.14 MemAvailable is not in meminfo */`
// (`procd-src/system.c:360-361`), only ever assigned inside
// `if (!strcasecmp(key, "MemAvailable"))` (`:372`), and sent unconditionally
// at `:408`. A caller reading that number cannot tell a router with no memory
// left from a router that did not say - and "no memory left" is the reading
// that stops a pool being created. `meminfo()` below answers `null` there,
// and falls back to the kernel's own estimate with `estimated:true` beside it
// only when `MemFree` was actually read.
//
// WHERE §4.14's PORTS LINE AND §4.15 DISAGREE, AND HOW IT WAS SETTLED. §4.14
// lists `nics`/`pppoeDevices` (`bm/facts.uc:362-434`) and
// `bm/pppoe/ctl/pools.uc:178-248`'s `deviceInfo`/`carrierMacOf`/`macvlanReady` among the
// readers THIS file ports, while §4.15 gives `netDevices()` and
// `moduleLoaded()` to `api/sysfs` in the same paragraph. Every one of those
// five is a `/sys` walk and not a `/proc` read, so they are ported next door
// and this file has none of them. Two of them come out with no function of
// their own anywhere in `api`, deliberately: `pppoeDevices()` is a COUNT over
// a read - `links().sumByPrefix(['pppoe-']).count` here, or the sysfs list
// filtered - and `carrierMacOf()` is a CHOICE between netifd's answer and
// sysfs's, with a MAC validated through `bm.lib.mac`. A count and a choice
// are decisions, and this layer does not decide
// (`packages/docs/layers.md#table:layers`). The /sys readers live in sysfs;
// proc exposes /proc data and the controllers own counts and choices.
//
// WHAT THE FAKE CANNOT PROVE ABOUT THIS FILE (the D47 rule - name it here,
// because the next reader gets no other warning):
//   - `packages/ci/fakes/fs.uc` is an in-memory store a probe seeds. NOT ONE
//     LINE BELOW HAS EVER BEEN RUN AGAINST A ROUTER'S OWN `/proc` in this
//     repository. Every column position, every label spelling and the field
//     order of `/proc/net/dev` are transcribed into
//     `packages/ci/fakes/proc.uc` from the parsers already in this tree and
//     from `procd-src/system.c`; if the kernel prints something else, this
//     file and that fixture agree with each other and both are wrong.
//   - that fake's `lsdir(path, pattern)` IGNORES its pattern argument
//     (`packages/ci/fakes/fs.uc:220-229` never reads it) where the real one
//     hands it to `regexec`/`fnmatch` (`ucode-src/lib/fs.c:2420-2429`). So
//     nothing here passes a pattern: `processRunning` lists `/proc` whole and
//     filters the names itself, and a probe that proved otherwise would be
//     proving the fake.
//   - `/proc/<pid>/comm` is truncated by the kernel to `TASK_COMM_LEN - 1`
//     characters. NO KERNEL SOURCE IS VENDORED IN THIS TREE, so that length
//     is the one claim in this file with no `file:line` behind it - which is
//     exactly why `processRunning` REFUSES a name longer than `COMM_MAX`
//     rather than comparing a prefix and answering `true` for the wrong
//     process.
//
// NOTHING HERE IS CACHED and nothing here is cheap in a loop. `netdev()` is
// one read whatever the number of interfaces - that is the point of the file
// and the reason `bm/pppoe/model/counters.uc:10-15` chose it over an `awk` per
// device - but `processRunning()` is one `readfile` PER PROCESS on the box,
// and a caller polling it every second is doing several hundred file opens a
// second. It replaces `pidof mwan3track` [N6] for the one-off question, not
// for a tick.
//
// WHAT EVERY FUNCTION HERE ANSWERS (`packages/docs/layers.md#anchor:api-answers`),
// because this file used to answer one value for two situations:
//   a VALUE     the read was made and `/proc` answered.
//   a REFUSAL   `{ok:false, reason, detail, ...}` from `bm.lib.errors.refusal`
//               (`bm/lib/errors.uc:65`, recognised by `isRefusal` at `:102`).
//               THIS LAYER DECLINED TO READ: a name that is not a process
//               name, a name longer than `COMM_MAX`, a `/proc` holding more
//               entries than `PID_MAX`. Retrying earns the same answer
//               forever, so the caller's job is to change the call.
//   `null`      the system did not answer - a file that would not read, a
//               directory that would not list, a body that did not parse.
//               NEVER "empty", never "no", never "refused". Retrying, falling
//               back or telling an operator is what a caller does with it.
// Both are said out loud as well as returned: `refuse()` and `unread()` below
// each write a line through `bm.lib.log.err`, so a caller that drops the value
// still leaves an operator something to read.
//
// THE ONE ROAD THAT ANSWERS NEITHER IS A `readText` THAT CAME BACK EMPTY-
// HANDED - `capped()`'s null - and it is silent on purpose. `api/fs.readText`
// collapses "not there" and "there and unreadable" into one null
// (`api/fs.uc:104-116`), and `/sys/devices/system/cpu/online` is legitimately
// absent on a minimal kernel (`cpusOnline()`'s own doc), so a line per absent
// optional file is the noise that hides the real ones.

import { listDir, procSelfStatus, readText } from 'bm.api.fs';
import { linkSet, nativeLinkSet } from 'bm.api.proc_links';
import { refusal } from 'bm.lib.errors';
import { err } from 'bm.lib.log';
import { matchText as match, splitText as split } from 'bm.lib.pattern';

const PROC_ROOT = '/proc';
const PROC_CPUINFO = '/proc/cpuinfo';
const PROC_MEMINFO = '/proc/meminfo';
const PROC_MODULES = '/proc/modules';
const PROC_NET_DEV = '/proc/net/dev';
const PROC_LOADAVG = '/proc/loadavg';
const PROC_OSRELEASE = '/proc/sys/kernel/osrelease';

// `/sys` rather than `/proc`, and here rather than in `api/sysfs` because it
// is the FIRST half of one question `cpuinfo()` answers the second half of -
// `facts.uc:167-192` asks this file before it counts `processor` lines, and a
// caller that had to reach two api files to learn how many CPUs it has would
// put the join somewhere neither of them can see it.
const CPU_ONLINE = '/sys/devices/system/cpu/online';

// Ceilings, and every one of them is a REFUSAL rather than a trim - the
// reasoning `api/board.uc`'s `capped()` writes out in full. `readText(path,
// limit)` keeps the first `limit` bytes and reports nothing about the tail
// (`ucode-src/lib/fs.c:2736, 2746-2757`), so a `/proc/net/dev` cut at the
// ceiling is a device list silently missing its end - which reads as a router
// that lost interfaces, not as a read that did not finish.
//
// `/proc/net/dev` gets the large one because it is the file this door exists
// for: a 5,000-session PPPoE router prints 5,000 lines of about 130 bytes,
// and 4 MiB is that with room to spare while still being a number a `/proc`
// file cannot honestly reach on a box this code runs on.
const NETDEV_BYTES = 4194304;
const CPUINFO_BYTES = 262144;
const MODULES_BYTES = 262144;
const MEMINFO_BYTES = 65536;
const SMALL_BYTES = 4096;

// `/proc/<pid>/comm` holds one short name and a newline; the ceiling is here
// so a `/proc` entry that is not what this thinks it is cannot hand a regex a
// megabyte.
const COMM_BYTES = 256;

// The longest name `/proc/<pid>/comm` can hold, and the one number in this
// file that no vendored source states - see the header. A name longer than
// this is refused rather than prefix-matched.
const COMM_MAX = 15;

// How many `/proc` entries `processRunning` will walk before it gives up and
// says so. A partial walk that answered `false` would be inventing an answer
// out of a directory it did not finish reading, which is the failure this
// whole file is written against.
const PID_MAX = 4096;

// ARM tells you a part number rather than a name; the common ones, so a page
// can say Cortex-A53 rather than 0xd03. `bm/facts.uc:104-111`'s table, kept
// verbatim - and note that procd reads a DIFFERENT aarch64 line for its own
// `system` field (`CPU revision`, `procd-src/system.c:152`), so the two
// answers about one router are not the same string and are not meant to be.
const ARM_PARTS = {
	'0xd03': 'Cortex-A53',
	'0xd04': 'Cortex-A35',
	'0xd05': 'Cortex-A55',
	'0xd07': 'Cortex-A57',
	'0xd08': 'Cortex-A72',
	'0xd09': 'Cortex-A73',
	'0xd0b': 'Cortex-A76'
};

// The four `/proc/cpuinfo` spellings of "what this CPU is", in the order
// `facts.uc:205` asks them. x86 prints `model name`, MIPS prints `cpu model`
// and `system type`, ARM32 prints `Hardware`; ARM64 prints none of them and
// is handled below through `CPU part`. procd's own reader looks at four
// names of its own - `system type`, `processor`, `cpu`, `model name`
// (`procd-src/system.c:164-167`) - and TWO of them are in the list below,
// which is the corroboration that these layouts are real rather than
// defensive. The other two are not this file's: procd's `cpu` is not `cpu
// model`, and `processor` is the line `cpuinfo()` COUNTS rather than reads a
// name out of.
const MODEL_LABELS = [ 'model name', 'cpu model', 'Hardware', 'system type' ];

const DIGITS = /^[0-9]+$/;

// A process name a caller may ask about: no slash, no dot-dot, nothing that
// could become a path segment, because the name is compared against file
// CONTENT and never joined into a path - but a caller that thought otherwise
// should hear so here rather than at the open.
const COMM_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * One POLICY REFUSAL, said twice: a sentence an operator finds in `logread`,
 * and the `{ok:false, reason}` the caller gets back.
 *
 * `slug` is what a view renders off (`bm/lib/errors.uc:59-63`) and `why` is
 * the sentence; `extra`'s keys ride along so the sentence can be rebuilt with
 * the numbers in it. The log wording is unchanged from when this answered
 * null, because `packages/ci/probes` reads several of these by hand.
 */
function refuse(what, slug, why, extra) {
	let out = (type(extra) == 'object') ? extra : {};

	out.detail = why;

	err('proc.' + what + ' refused: ' + why);

	return refusal(slug, out);
}

/**
 * One THING `/proc` DID NOT SAY, said once and answered with null.
 *
 * A separate function from `refuse()` because the two call for opposite
 * responses and used to be one value: this is the one a caller may retry or
 * fall back from. It is for a read that HAPPENED and did not deliver - a
 * directory that would not list, a body that would not parse - which is an
 * error and is logged. An absent optional file is neither, and takes neither
 * road: it is a bare null, per the header.
 */
function unread(what, why) {
	err('proc.' + what + ': ' + why);

	return null;
}

/**
 * A file read under a ceiling: the body, or null for absent AND for a body
 * that came back AT the ceiling.
 *
 * A body exactly the ceiling's size answers null with a line in `logread`,
 * because `readfile` reports neither truncation nor exactness and the test
 * cannot tell them apart. That is the direction to be wrong in for every file
 * this door reads: half a `/proc/net/dev` parses perfectly and answers a
 * smaller router.
 *
 * NULL RATHER THAN A REFUSAL, AND IT IS A JUDGEMENT WORTH KNOWING ABOUT. The
 * ceiling is this file's number, so a case could be made that a body over it
 * is a policy refusal the way `PID_MAX` below is. It is written as a null
 * because nothing the CALLER passed produced it and there is no call to
 * change: a `/proc` file bigger than this reader expects is a router that did
 * not answer the question in a shape this reader understands, which is what
 * the third answer means. `netDevices`' `DEVICE_MAX` and `processRunning`'s
 * `PID_MAX` are refusals because they bound WORK this layer declines to do,
 * not a body it failed to make sense of.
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
 * A whole number, or null.
 *
 * Through a regex rather than through `int()` because `int('')` and
 * `int('abc')` are both NaN in ucode and `int('10 or more')` is 10 - so a
 * field that is not a number is refused before it is converted rather than
 * after (`bm/facts.uc:118-129`, kept).
 */
function digits(value) {
	if (type(value) != 'string')
		return null;

	let one = trim(value);

	return (length(one) && match(one, DIGITS)) ? int(one) : null;
}

/**
 * One `key: value` line out of a `/proc` file, or null.
 *
 * `(^|\n)` rather than a multiline flag, which ucode's regex has no way to
 * ask for, and `[ \t]` rather than `\s`, which POSIX ERE does not translate
 * inside a bracket expression (`bm/facts.uc:131-145`, kept). The anchor is
 * the load-bearing part: `Cached` is a substring of `SwapCached` and `part`
 * of `CPU part` sits inside nothing, but which one an unanchored pattern
 * found would depend on the order the kernel happens to print them in.
 */
function firstLine(body, label) {
	if (type(body) != 'string')
		return null;

	let found = match(body, regexp('(^|\n)' + label + '[ \t]*:[ \t]*([^\n]*)'));

	if (!found)
		return null;

	let one = trim(found[2]);

	return length(one) ? one : null;
}

/** How many lines carry `label:` - the `processor` count, and nothing else
 * uses it. Zero is an answer this function may give; `cpuinfo()` turns it
 * into null, because a file with no `processor` line has not told anybody
 * this router has no CPUs. */
function countLines(body, label) {
	if (type(body) != 'string')
		return 0;

	let found = match(body, regexp('(^|\n)' + label + '[ \t]*:', 'g'));

	return found ? length(found) : 0;
}

/** One `Label:   NNN kB` line of `/proc/meminfo` as an int, or null. */
function kilobytes(body, label) {
	let found = match(body, regexp('(^|\n)' + label + ':[ \t]+([0-9]+) kB'));

	return found ? int(found[2]) : null;
}

/**
 * `{totalKb, freeKb, availableKb, swapKb, estimated}` or null.
 *
 * `availableKb` IS THE FIELD THIS FUNCTION EXISTS FOR and the header says why
 * a zero there is unacceptable. Three outcomes and they are distinguishable:
 * the kernel printed `MemAvailable` (`estimated:false`), the kernel did not
 * and `MemFree` plus the reclaimable pages is the same estimate the kernel
 * itself would make (`estimated:true`, `bm/facts.uc:245-266`'s fallback
 * kept), or neither was there and the field stays null.
 *
 * The whole answer is null only when `/proc/meminfo` could not be read at
 * all, which is §4's second convention applied to the file rather than to a
 * field.
 */
export function meminfo() {
	let body = capped('meminfo', PROC_MEMINFO, MEMINFO_BYTES);

	if (body === null)
		return null;

	let out = {
		totalKb: kilobytes(body, 'MemTotal'),
		freeKb: kilobytes(body, 'MemFree'),
		availableKb: kilobytes(body, 'MemAvailable'),
		swapKb: kilobytes(body, 'SwapTotal'),
		estimated: false
	};

	if (out.availableKb !== null || out.freeKb === null)
		return out;

	out.availableKb = out.freeKb + (kilobytes(body, 'Buffers') ?? 0) +
		(kilobytes(body, 'Cached') ?? 0) + (kilobytes(body, 'SReclaimable') ?? 0);
	out.estimated = true;

	return out;
};

/** What the CPU calls itself, or null - the four labels above, then ARM64's
 * `CPU part` through `ARM_PARTS`. Null rather than `bm/facts.uc:215`'s `''`,
 * per §4's second convention: an empty string is a name, and a caller
 * printing it shows a router with a blank CPU instead of an unread one. */
function modelOf(body) {
	for (let label in MODEL_LABELS) {
		let found = firstLine(body, label);

		if (found !== null)
			return found;
	}

	let part = firstLine(body, 'CPU part');

	if (part === null)
		return null;

	part = lc(part);

	return exists(ARM_PARTS, part) ? ARM_PARTS[part] : ('ARM part ' + part);
}

/**
 * `{count, model}` or null - `/proc/cpuinfo` read once for both.
 *
 * THREE LAYOUTS, ONE ANSWER. x86 prints one `model name` per core, MIPS
 * prints `cpu model` and `system type`, ARM64 prints neither and gives a
 * `CPU part` number that has to be looked up - and `processor` lines are the
 * one thing all of them have, which is what makes `count` layout-independent
 * (`bm/facts.uc:190`, corroborated by procd reading the same set of labels at
 * `procd-src/system.c:164-167`).
 *
 * `count` IS NOT `cpusOnline()`. This one counts what `/proc/cpuinfo` lists;
 * some 32-bit ARM builds list only the cores that are online and some minimal
 * kernels have no `/sys/devices/system/cpu/online` at all, so the two
 * questions are asked separately here - and `cpus()` below is the join, for
 * the caller who wants `facts.cpus()`'s single number. Zero `processor` lines
 * is null, never 0: nothing here invents a core and nothing here reports a
 * router with none.
 */
export function cpuinfo() {
	let body = capped('cpuinfo', PROC_CPUINFO, CPUINFO_BYTES);

	if (body === null)
		return null;

	let counted = countLines(body, 'processor');

	return { count: (counted > 0) ? counted : null, model: modelOf(body) };
};

/**
 * How many CPUs are online, or null - `/sys/devices/system/cpu/online` is a
 * comma-separated range list (`0-3`, `0`, `0,2-3`) and says exactly what is
 * running, which a `processor` count does not. `bm/facts.uc:168-188` kept,
 * with the total refused rather than returned when it comes to zero.
 */
export function cpusOnline() {
	let body = capped('cpusOnline', CPU_ONLINE, SMALL_BYTES);

	if (body === null)
		return null;

	let total = 0;

	for (let part in split(trim(body), ',')) {
		let range = match(trim(part), /^([0-9]+)(-([0-9]+))?$/);

		if (!range)
			continue;

		let low = int(range[1]);
		let high = (range[3] !== null) ? int(range[3]) : low;

		if (high >= low)
			total += (high - low + 1);
	}

	if (total > 0)
		return total;

	return unread('cpusOnline', CPU_ONLINE + ' was read and no range in it parsed, so the total would be a 0 this file has no business reporting');
};

/**
 * How many CPUs this router has, or null - `bm/facts.uc:167-193 cpus()`, the
 * whole of it, kept as one function.
 *
 * IT IS HERE BECAUSE THE JOIN WRITTEN OUT BY HAND RAISES. This header used to
 * hand the next caller `cpusOnline() ?? cpuinfo().count`, which is the obvious
 * spelling and is wrong: `??` guards its left side and not the property access
 * on its right, so on a router where neither file could be read - the exact
 * state this file is written to survive - it dies with "left-hand side
 * expression is null" where the ported `facts.cpus()` answered null. A
 * one-line idiom that is right three times out of four and raises the fourth
 * is not something to leave in a comment for somebody to copy, so it is a
 * function instead, and the two halves stay exported because a caller that
 * wants to KNOW which of them answered still can.
 *
 * §4.14's function list names `cpusOnline()` and `cpuinfo()` and not this;
 * §4.14's ports line names `cpus` among the `facts.uc` readers this file
 * carries. This is that port, and the deviation is from the list rather than
 * from the ports line.
 */
export function cpus() {
	let online = cpusOnline();

	if (online !== null)
		return online;

	let listed = cpuinfo();

	return (listed !== null) ? listed.count : null;
};

/**
 * `{load1, load5, load15}` or null.
 *
 * The three fields are read as two integers each rather than through a float
 * parse, which is `bm/facts.uc:335-345` kept: the file's own format is
 * `%f %f %f` (`luci-src/modules/luci-mod-status/src/luci-bwc.c:54-55, 581`
 * scans exactly that), and ucode has no `strtod` that refuses trailing junk.
 * Null for the whole answer when the file did not parse, because a load
 * average of zero is a real reading and must not be what "not read" looks
 * like.
 */
export function loadavg() {
	let body = capped('loadavg', PROC_LOADAVG, SMALL_BYTES);

	if (body === null)
		return null;

	let found = match(body, /^([0-9]+)\.([0-9]+) ([0-9]+)\.([0-9]+) ([0-9]+)\.([0-9]+)/);

	if (!found)
		return unread('loadavg', PROC_LOADAVG + ' did not parse');

	return {
		load1: int(found[1]) + int(found[2]) / 100.0,
		load5: int(found[3]) + int(found[4]) / 100.0,
		load15: int(found[5]) + int(found[6]) / 100.0
	};
};

/** The kernel this router runs, which is also its module directory name, or
 * null (`bm/facts.uc:328-331`). */
export function osrelease() {
	let body = capped('osrelease', PROC_OSRELEASE, SMALL_BYTES);

	if (body === null)
		return null;

	let one = trim(body);

	return length(one) ? one : null;
};

/**
 * `{name: true}` for every loadable module currently loaded, or null.
 *
 * A map rather than an array because every caller asks "is this one loaded" -
 * `bm/facts.uc:545` looks for `nft_flow_offload` and nothing else - and a
 * membership test over an array is a loop somebody will write with `index()`
 * and a substring bug (`nf_flow_table` contains neither, but `nft_flow` would
 * find `nft_flow_offload`).
 *
 * ONLY THE NAME COLUMN IS VALIDATED, and the map is only as good as the
 * file it was built from: the pattern below is a name at the start of a line
 * followed by whitespace, so any readable prose becomes a one-entry map
 * (`/proc/modules` holding `this is not a modules file` answers
 * `{this: true}`). It is left that way on purpose. `/proc/modules`' remaining
 * columns - size, refcount, dependencies, state, address - are stated by no
 * source vendored in this tree, `bm/facts.uc:545`'s own anchor is the same
 * name-then-whitespace, and tightening this against a format nobody here can
 * open would answer `{}` on the first router that prints it differently. The
 * damage is bounded because every caller asks about a name it already knows.
 *
 * A BUILT-IN MODULE IS NOT IN THIS FILE and is not missing either:
 * `/proc/modules` lists what was loaded, so a kernel with `nft_flow_offload`
 * compiled in answers false here and true to `api/sysfs.moduleLoaded()`,
 * which reads `/sys/module`. `facts.uc:538-565` consults three sources for
 * exactly that reason - `/proc/modules` (`:539`, matched at `:545`), the
 * `.ko` file (`:555`) and `modules.builtin` (`:558`) - and this file offers
 * the first of them and says which.
 */
export function modulesLoaded() {
	let body = capped('modulesLoaded', PROC_MODULES, MODULES_BYTES);

	if (body === null)
		return null;

	let out = {};

	for (let line in split(body, '\n')) {
		let found = match(line, /^([A-Za-z0-9_-]+)[ \t]/);

		if (found)
			out[found[1]] = true;
	}

	return out;
};

/**
 * `{iface: {rx, tx, rxPackets, txPackets}}` or null - `/proc/net/dev` in ONE
 * read, whatever the number of interfaces.
 *
 * That is the whole reason this function exists rather than a per-device
 * `/sys/class/net/<n>/statistics/*` walk: one open and one read costs the
 * same for a pool of five hundred as for a pool of five
 * (`bm/pppoe/model/counters.uc:10-15`), and the alternative was an `awk` over SSH per
 * tick.
 *
 * THE FIELD NAMES ARE `rx`/`tx` AND THE PORTED CODE CALLS THEM
 * `rxBytes`/`txBytes`. §4.14 names the shape `{rx, tx, rxPackets,
 * txPackets}`; `bm/pppoe/model/counters.uc:125-135` builds `{rxBytes, txBytes}`. A controller
 * moving onto this door renames them, and a `?? 0` written across that rename
 * would turn every rate into zero silently - which is why it is said here and
 * not left to a reader diffing two files.
 *
 * The layout is `iface: rxBytes rxPackets errs drop fifo frame compressed
 * multicast txBytes txPackets …` - bytes at field 0, packets at 1, then eight
 * more receive counters before transmit starts at field 8
 * (`bm/pppoe/counters.uc:92-117`). A line whose four fields are not all numbers is
 * skipped rather than zeroed, and so are both banner lines, which carry no
 * colon at all.
 *
 * A READ THAT PARSED NO DEVICE AT ALL IS NULL AND NOT AN EMPTY MAP.
 * Skipping a line that does not parse is right per device and wrong per
 * file: skip every line and what comes back is `{}`, which `links()` turns
 * into a set answering `count() == 0` and sums of zero - the router whose
 * traffic dropped to the floor that the null below exists to prevent, reached
 * by the one road the null did not cover. Nothing legitimate arrives here:
 * `lo` is in `/proc/net/dev` on every kernel this runs on, so no rows means
 * the layout is not the one parsed above - which is exactly the thing this
 * file's header admits no fixture in this repository can prove.
 *
 * IT IS THE THIRD ANSWER AND NOT THE SECOND, and the word matters now that
 * the two are different values. A parse that found nothing is `/proc` failing
 * to answer in a shape this reader understands, so it is `null` plus a line in
 * `logread` - not `{ok:false, reason}`, which would say this layer declined a
 * call the caller could fix. There is no argument here to fix.
 */
export function netdev() {
	let body = capped('netdev', PROC_NET_DEV, NETDEV_BYTES);

	if (body === null)
		return null;

	let out = {};

	for (let line in split(body, '\n')) {
		let parts = split(trim(line), ':');

		if (length(parts) < 2)
			continue;

		let name = trim(parts[0]);

		if (!length(name))
			continue;

		// join() rather than parts[1], because an interface name cannot carry
		// a colon but this is parsing a file and being wrong here is silent
		// (`bm/pppoe/counters.uc:104-107`).
		let fields = split(trim(join(':', slice(parts, 1))), /[ \t]+/);

		if (length(fields) < 10)
			continue;

		let rx = digits(fields[0]);
		let rxPackets = digits(fields[1]);
		let tx = digits(fields[8]);
		let txPackets = digits(fields[9]);

		if (rx === null || rxPackets === null || tx === null || txPackets === null)
			continue;

		out[name] = { rx: rx, tx: tx, rxPackets: rxPackets, txPackets: txPackets };
	}

	if (!length(keys(out)))
		return unread('netdev', PROC_NET_DEV + ' was read and no line in it parsed as a device, so the layout is not the one this reads - an empty map here would answer a router with no interfaces');

	return out;
};

/**
 * `LinkSet {count(), get(name), sumByPrefix(prefixes), names(offset, limit)}`
 * over `/proc/net/dev`, or null when that file could not be read.
 *
 * Null rather than an empty set, because an empty set answers `count() == 0`
 * and a caller drawing a graph off that shows a router whose traffic dropped
 * to the floor - `bm/pppoe/counters.uc:59-63`'s own reason for the same choice.
 *
 * `handle` is optional and is `api/fast.load()`'s answer - the seam and the
 * set it builds are both `bm/api/proc_links.uc`, the other half of §4.14, and
 * nothing above `api` imports that file: `netdev()` and `links()` are §4.14's
 * names and both are here.
 *
 * THE FALLBACK IS PASSED IN RATHER THAN BUILT NEXT DOOR because that file
 * reads nothing itself, and it is a FUNCTION rather than a set because the
 * whole point of a native handle is that `/proc/net/dev` is not read: it is
 * called only if one of the native set's four methods raises, and `api/
 * proc_links.uc`'s `fenced()` calls it at most once.
 */
export function links(handle) {
	let ucodeSet = function() {
		let map = netdev();

		return (map !== null) ? linkSet(map) : null;
	};

	let native = nativeLinkSet(handle, ucodeSet);

	return (native !== null) ? native : ucodeSet();
};

/**
 * The uid this process runs as, from `/proc/self/status`, or null.
 *
 * THIS IS THE PRIMARY ROAD and `api/board.uid()` is the fallback: one file
 * read against a fork and a `/bin/sh` (§4.14 and §4.17 divide them that way,
 * and `api/board.uc`'s own header says so). `Uid:` prints real, effective,
 * saved and filesystem uids tab-separated and the first is the one asked for.
 *
 * ROOT IS 0 AND 0 IS NOT FALSE: every caller tests `=== 0` or `!== null`, and
 * `if (!uid())` is true for root and for a status file that was not there
 * both - the type-blindness `packages/ci/fakes/probe.uc`'s header records for
 * the whole tree (D40).
 */
export function uid() {
	let body = procSelfStatus();

	if (type(body) != 'string')
		return null;

	let found = match(body, /(^|\n)Uid:[ \t]+([0-9]+)/);

	return found ? int(found[2]) : null;
};

/**
 * This process's resident set size in kilobytes, or null.
 *
 * NULL IS WHAT EVERY PROBE IN THIS REPOSITORY SEES unless it seeds
 * `/proc/self/status` itself: `api/fs.procSelfStatus()` reads through the
 * injected `fs`, and the fake store holds nothing it was not given
 * (`api/fs.uc:194-196` and its `[F35]` note). So a seeded probe proves this
 * PARSER and the rig proves the NUMBER; nothing in CI has ever read this
 * router's own memory use, and a reading asserted here would be an assertion
 * about a fixture.
 *
 * `VmRSS` is absent for a kernel thread and on a kernel built without
 * `CONFIG_MMU`, which is another null rather than a zero.
 */
export function selfRss() {
	let body = procSelfStatus();

	if (type(body) != 'string')
		return null;

	let found = match(body, /(^|\n)VmRSS:[ \t]+([0-9]+) kB/);

	return found ? int(found[2]) : null;
};

/**
 * Whether a process of this name is running: `true`, `false`, a REFUSAL, or
 * `null`. Replaces `pidof mwan3track`, which is absent on some BusyBox builds
 * [N6].
 *
 * FOUR ROADS AND THEY ARE FOUR DIFFERENT VALUES, which they were not before:
 *   `true`/`false`  a `/proc` walk that finished. False is an ANSWER.
 *   a REFUSAL       this layer declined to walk: a name that is not a process
 *                   name, a name longer than `COMM_MAX`, a `/proc` holding
 *                   more entries than `PID_MAX`. `{ok:false, reason, detail}`,
 *                   never null, so a caller can tell it from the road below.
 *   `null`          `/proc` would not list. The system did not answer.
 *
 * **THE DEVIATION THIS DOC USED TO DECLARE IS GONE.** Three of the four roads
 * are policy refusals and all four used to answer `null`, on the argument that
 * §4.14 pins the shape at `bool|null` and that every caller does the same
 * thing with all four. `packages/docs/layers.md#anchor:api-answers` settles it the
 * other way and gives the reason: the two call for OPPOSITE responses. A null
 * is worth retrying and worth telling an operator about; a refusal will be
 * refused forever and is worth fixing at the call. One value for both left the
 * controller guessing, and the shape is now `bool|refusal|null`.
 *
 * **AND THE TRAP THAT CREATES, because it is the one that bites.** A refusal
 * is an OBJECT and objects are truthy, so `if (processRunning(name))` now
 * reads a refused call as "yes, it is running" where it used to read as no.
 * Every caller tests the three explicitly - `=== true`, `=== false`,
 * `isRefusal()` - or tests nothing.
 *
 * A walk that stopped early and said `false` would be reporting a process gone
 * on the busiest router in the fleet, which is why `PID_MAX` refuses rather
 * than truncates; and a name longer than `COMM_MAX` is refused rather than
 * prefix-matched because no read here could tell it from another name sharing
 * its first `COMM_MAX` characters - see the header for why that length is the
 * one uncited number in this file.
 *
 * `PID_MAX` COUNTS `/proc` ENTRIES AND NOT PIDS. `/proc` carries several
 * dozen names that are not numbers - `meminfo`, `net`, `self`, `sys` and the
 * rest - so a router is refused a little before it has `PID_MAX` processes,
 * not after. Counting the numeric ones first would mean walking the list
 * twice to decide whether to walk it once.
 *
 * A `comm` file that vanished between the listing and the read is skipped and
 * not counted as an error: a process exiting while this walks is ordinary,
 * and it is exactly the process that is no longer running.
 */
export function processRunning(name) {
	if (type(name) != 'string' || !match(name, COMM_NAME))
		return refuse('processRunning', 'bad-argument', sprintf('%J', name) + ' is not a process name - a letter or a digit, then letters, digits, dots, dashes and underscores');

	if (length(name) > COMM_MAX)
		return refuse('processRunning', 'name-too-long', sprintf('%J', name) + ' is longer than the ' + COMM_MAX + ' characters /proc/<pid>/comm can hold, so no read here could tell it from another name sharing its first ' + COMM_MAX, { max: COMM_MAX });

	let entries = listDir(PROC_ROOT);

	if (type(entries) != 'array')
		return unread('processRunning', PROC_ROOT + ' would not list');

	if (length(entries) > PID_MAX)
		return refuse('processRunning', 'too-large', PROC_ROOT + ' holds ' + length(entries) + ' entries, past the ' + PID_MAX + ' this will walk', { known: length(entries), max: PID_MAX });

	for (let entry in entries) {
		if (!match(entry, DIGITS))
			continue;

		let comm = readText(PROC_ROOT + '/' + entry + '/comm', COMM_BYTES);

		if (type(comm) != 'string')
			continue;

		if (trim(comm) == name)
			return true;
	}

	return false;
};
