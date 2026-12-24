// What this router is, read for the capacity report and nothing else. Ported
// from `bm/facts.uc` at T66, the task that took the last two importers off
// the `bm.facts` shim T27 left standing - `bm.agent.ctl.capacity`'s seven
// names, and the nine facts.uc's own `hardware()` folded together.
//
// THE PORT IS OVER `bm.api`, NOT OVER A RAW readfile/lsdir/access/popen. A
// runtime or ctl file may not import a C module at all
// (`packages/docs/layers.md#table:edges`), so every read below goes through
// `bm.api.proc`, `bm.api.board`, `bm.api.fs` or `bm.api.shell` - and every one
// of those doors already answers `null` for "could not read", never `''` and
// never a zero. That is the discipline facts.uc's own header described and
// this file keeps: a parser that did not match answers "unknown", never a
// guess, because a router whose /proc/cpuinfo has no `model name` line still
// has however many cores its `processor` lines count, and a reader that
// turned "not found" into 0 would tell somebody their box cannot carry a pool.
//
// WHY THIS IS `ctl` AND NOT A THIRD READER UNDER `api`. Three of these
// functions are DECISIONS over an already-read directory rather than a read
// of their own - which port is a switch, which `pppoe-*` device is a session,
// how nine separate facts fold into the report's one hardware object - and
// `bm.model` may never import `bm.api` (the same edge table), so a pure model
// fold could not do the reading either. `ctl` is the only layer both allowed
// to call `api` and allowed to hold a decision, which is what this file's
// decisions actually are.
//
// `nics()`, `pppoeDevices()` and `flowOffloadKernel()`'s /sys walks go
// through `bm.api.fs.listDir`/`exists`/`readText` rather than
// `bm.api.sysfs.netDevices()`, on purpose: that door answers every device on
// the box, `lo` included, with no opinion about which of them is a physical
// port, and refuses a directory over 512 entries where this stops itself at
// 32 - both are `bm.api.sysfs`'s own header naming this file's decision as
// not its to make. Using it here would silently change what a real router's
// capacity report says. The three `bm.api.fs` calls this file makes instead
// are `agent/ctl/readiness.uc`'s own precedent for the same substitution.
//
// `shellFacts()` IS THE ONE PRIMITIVE THAT DID NOT EXIST YET. facts.uc ran
// one `popen()` of a three-part compound shell string because a fork, not the
// work, is the expensive part of asking `df`, `command -v fw4` and `nft list
// tables inet` in the same breath. `bm.api.shell.capture()` only runs a
// registered argv, so the compound string became a single builder,
// `bm.api.shell_argv.capacityFacts()`, and the read goes through the same
// bounded, faked door every other shell read in this tree already uses.
//
// THE ONE PLACE THIS PORT ANSWERS SOMETHING DIFFERENT, ON ONE ROUTER SHAPE.
// `bm.api.board.release()` keeps the `target` it already read out of
// `/etc/openwrt_release` when `/etc/os-release` exists and names none of
// `VERSION_ID`/`OPENWRT_ARCH`/`OPENWRT_BOARD` at all - its own header calls
// this a deliberate fix over facts.uc, which threw that target away and
// answered `''` the moment the second file was merely readable, whether or
// not it named anything. `release()` below still folds every null field of
// that answer to `''`, same as facts.uc always did, so the ONLY router this
// changes anything for is one whose `/etc/openwrt_release` names a target and
// whose `/etc/os-release` exists and is otherwise silent -
// `hardware().arch`/`.target` and `capacity.uc`'s `ceiling.basis.arch`
// inherit it. `packages/ci/probes/agent/ctl_hardware.uc` carries a fixture of
// exactly that shape rather than only saying so here.

import * as proc from 'bm.api.proc';
import * as boardApi from 'bm.api.board';
import { leases } from 'bm.api.dnsmasq';
import { exists, listDir, readText } from 'bm.api.fs';
import * as shellApi from 'bm.api.shell';
import * as shellArgv from 'bm.api.shell_argv';
import { matchText as match, splitText as split } from 'bm.lib.pattern';

const SYS_NET = '/sys/class/net';
const PROC_MODULES = '/proc/modules';

/** The targets whose hardware can offload flows, as far as this knows. */
const HW_OFFLOAD_TARGETS = [ 'mediatek/', 'ramips/mt7621' ];

function text(value) {
	return type(value) == 'string' ? trim(value) : '';
}

/**
 * A whole number, or null.
 *
 * Through a regex rather than through `int()` because `int('')` and
 * `int('abc')` are both NaN in ucode and `int('10 or more')` is 10 - so a
 * field that is not a number has to be refused before it is converted rather
 * than after.
 */
function digits(value) {
	let one = text(value);

	return (length(one) && match(one, /^[0-9]+$/)) ? int(one) : null;
}

/** How many CPUs this router has, or null - `bm.api.proc.cpus()`, unchanged:
 * the online range first, the `processor` count second, null when neither
 * answers. */
export const cpus = proc.cpus;

/**
 * What the CPU calls itself, or ''.
 *
 * `bm.api.proc.cpuinfo().model` reads the same four /proc/cpuinfo layouts in
 * the same order - x86's `model name`, MIPS's `cpu model` and `system type`,
 * ARM32's `Hardware`, ARM64's `CPU part` through the same part-number table -
 * and answers null rather than '' for "none of them matched", which the
 * capacity report may not read: an ARM64 board with an unlisted part answered
 * an empty model string before facts.uc existed and must go on doing so.
 */
export function cpuModel() {
	let info = proc.cpuinfo();

	return (info != null && info.model != null) ? info.model : '';
};

/**
 * Total and available memory in kilobytes, or every field null.
 *
 * `bm.api.proc.meminfo()` is the same reader with the same `MemAvailable`/
 * `MemFree`-plus-reclaimable fallback; it answers null for the whole object
 * when `/proc/meminfo` could not be read, where the capacity report needs
 * `mem.totalKb` through a dot - a router that failed the read would take the
 * report down with it rather than say "unknown".
 */
export function memory() {
	let got = proc.meminfo();

	return (got != null) ? got : { totalKb: null, availableKb: null, swapKb: null, estimated: false };
};

/**
 * What this router calls itself, or ''.
 *
 * `bm.api.board.boardJson().model` is the same order - `/tmp/sysinfo/model`
 * first, `board.json`'s `model.name` second - folded from null to '' for the
 * same reason as every field here: `hardware()` below reads this straight
 * through a dot.
 */
export function board() {
	let got = boardApi.boardJson();

	return (got != null && got.model != null) ? got.model : '';
};

/**
 * The OpenWrt release, its architecture and its target - every field folded
 * from null to '', same as facts.uc always answered.
 *
 * THE ONE PLACE THIS FILE ANSWERS SOMETHING DIFFERENT, on one router shape:
 * see this file's own header. `bm.api.board.release()` keeps a target
 * `/etc/openwrt_release` already named when `/etc/os-release` exists and
 * answers nothing at all, where facts.uc threw it away and answered '' the
 * moment the second file was merely readable.
 */
export function release() {
	let got = boardApi.release();

	if (got == null)
		return { version: '', arch: '', target: '' };

	return {
		version: got.version ?? '',
		arch: got.arch ?? '',
		target: got.target ?? ''
	};
};

/** The kernel this router is running, which is also its module directory, or
 * ''. `bm.api.proc.osrelease()` unchanged; `flowOffloadKernel()` below is why
 * the fold to '' matters and not only `hardware()`: it turns a null into
 * "could not read" where '' still names a (missing) module directory to look
 * under. */
export function kernel() {
	let got = proc.osrelease();

	return (got != null) ? got : '';
};

/** One, five and fifteen minute load averages, or every field null.
 * `bm.api.proc.loadavg()` unchanged, folded the same way as `memory()`
 * above. */
export function loadavg() {
	let got = proc.loadavg();

	return (got != null) ? got : { load1: null, load5: null, load15: null };
};

/**
 * The network ports this router physically has, and how many.
 *
 * A netdev with a `device` link is behind a real bus; one with a
 * `phys_switch_id` is a port of a switch the SoC carries - its PRESENCE, not
 * its value, which is the whole reason this stays a `bm.api.fs.exists()`
 * rather than a read. Everything else - bridges, VLANs, `pppoe-*`, macvlans -
 * is something this router made, and counting those would report a box
 * dialling five hundred sessions as having five hundred network ports.
 *
 * `nicsKnown` is false when the directory could not be listed at all, so a
 * count of zero is never read as "this router has no network". Stopped at
 * thirty-two ports because a page shows a handful of these and a router with
 * more is a switch, whose whole port list would be most of the reply.
 */
export function nics() {
	let names = listDir(SYS_NET, null);
	let out = { list: [], count: 0, nicsKnown: false };

	if (type(names) != 'array')
		return out;

	out.nicsKnown = true;

	for (let name in names) {
		if (name == 'lo')
			continue;

		let base = SYS_NET + '/' + name;
		let kind = '';

		if (exists(base + '/device'))
			kind = 'pci';
		else if (exists(base + '/phys_switch_id'))
			kind = 'switch';

		if (!length(kind))
			continue;

		// -1 or EINVAL on a link that is down, which is not a speed and must
		// not be reported as one.
		let speed = digits(readText(base + '/speed', null));

		push(out.list, {
			name: name,
			kind: kind,
			up: text(readText(base + '/operstate', null)) == 'up',
			speedMbps: (speed != null && speed > 0) ? speed : null
		});

		out.count = out.count + 1;

		if (out.count >= 32)
			break;
	}

	return out;
};

/** How many `pppoe-*` devices exist, whoever dialled them - counted
 * separately from `nics()` because "how many ports does this router have" and
 * "how many sessions are dialled on them" are different questions. */
export function pppoeDevices() {
	let names = listDir(SYS_NET, null);

	if (type(names) != 'array')
		return null;

	let n = 0;

	for (let name in names) {
		if (substr(name, 0, 6) == 'pppoe-')
			n++;
	}

	return n;
};

/**
 * The one shell this file runs, and only for what nothing else can answer.
 *
 * Free space is a `df`, and whether fw4 has actually loaded its ruleset is an
 * `nft` - neither is a file to read - and both are folded into one command
 * because a fork is the expensive thing here, not the work.
 * `bm.api.shell_argv.capacityFacts()` is the argv this builds, registered so
 * `bm.api.shell.capture()` will run it; the compound string inside it is
 * facts.uc's own, unchanged.
 *
 * Null when nothing came back, which is what the probes see: every caller
 * treats that as "not checked" rather than as a verdict.
 */
export function shellFacts() {
	let got = shellApi.capture(shellArgv.capacityFacts(), null, null);

	if (type(got) != 'object' || type(got.out) != 'string')
		return null;

	let body = got.out;
	let cut = index(body, 'bm-df-end');

	return {
		df: (cut >= 0) ? substr(body, 0, cut) : body,
		fw4Present: (index(body, 'fw4here') >= 0),
		fw4Running: (index(body, 'fw4run') >= 0)
	};
};

/**
 * Free and total space on the overlay, from a `df` this file already ran.
 *
 * Pure string parsing of an already-produced transcript, touching no api door
 * at all - which is why it stays a ctl function rather than moving to
 * `bm.api`. Read from the end of the line rather than from the start:
 * BusyBox `df` without `-P` wraps a long device name onto its own line, so
 * the columns are only reliably positioned relative to the mount point.
 */
export function flash(shell) {
	let out = { totalKb: null, freeKb: null, mount: '' };

	if (type(shell) != 'object' || type(shell.df) != 'string')
		return out;

	let last = '';

	for (let line in split(shell.df, '\n')) {
		if (length(trim(line)))
			last = trim(line);
	}

	if (!length(last) || substr(last, 0, 10) == 'Filesystem')
		return out;

	let fields = split(last, /[ \t]+/);
	let n = length(fields);

	if (n < 5)
		return out;

	out.mount = fields[n - 1];
	out.freeKb = digits(fields[n - 3]);
	out.totalKb = digits(fields[n - 5]);

	return out;
};

/**
 * Whether fw4 is installed, and whether its ruleset is actually loaded.
 *
 * The shell's own two sentinels decide it when there is a shell to ask. With
 * none, the fallback looks in both places OpenWrt and its derivatives put the
 * binary - through `bm.api.fs.exists()`, never the value of anything - but
 * not finding it there is not the same as knowing there is none, so that
 * answer is null and the surfaces say "not checked" rather than "not
 * installed". Guessing a path is what made this file's predecessor wrong on
 * every real router; a fallback that turned a failed guess into a verdict
 * would be the same mistake wearing a different hat.
 */
export function fw4(shell) {
	if (type(shell) == 'object') {
		return {
			present: (shell.fw4Present === true),
			loaded: (shell.fw4Running === true)
		};
	}

	if (exists('/sbin/fw4') || exists('/usr/sbin/fw4'))
		return { present: true, loaded: null };

	return { present: null, loaded: null };
};

/**
 * Whether this kernel can do software flow offload at all.
 *
 * Three-valued on purpose: `false` is a router where turning the fw4 option
 * on would fail the firewall to load at the next boot, `null` is a router
 * this could not read. `nft_flow_offload` and nothing else -
 * `nf_flow_table` is `kmod-nf-flow`, which several other things pull in on
 * their own, so seeing it loaded says the flowtable core is there and not
 * that fw4's `flow_offloading` has an expression to compile to.
 */
export function flowOffloadKernel(osrelease) {
	let loaded = readText(PROC_MODULES, null);

	if (type(loaded) == 'string' && match(loaded, /(^|\n)nft_flow_offload[ \t]/))
		return true;

	let where = text(osrelease);

	if (!length(where))
		return null;

	let dir = '/lib/modules/' + where;

	if (exists(dir + '/nft_flow_offload.ko'))
		return true;

	let builtin = readText(dir + '/modules.builtin', null);

	if (type(builtin) == 'string' && index(builtin, 'nft_flow_offload') >= 0)
		return true;

	// The directory is there and the module is not, which is a real answer.
	return (type(listDir(dir, null)) == 'array') ? false : null;
};

/** Whether this target can offload flows in hardware, as far as this knows.
 * Pure - no export in `bm.api` or `bm.lib` carries the target table above or
 * this three-valued string, because it is a claim this tree makes about
 * hardware rather than something read off the router. */
export function hwOffloadCapable(target) {
	let one = text(target);

	for (let known in HW_OFFLOAD_TARGETS) {
		if (substr(one, 0, length(known)) == known)
			return 'yes';
	}

	return 'unknown';
};

/**
 * How many leases dnsmasq is holding, or null.
 *
 * Uses the same configured sources and newest-per-MAC inventory as binding,
 * including multiple dnsmasq instances. Null means some source is unread;
 * obsolete duplicate rows are not additional current clients.
 */
export function leaseCount() {
	let held = leases();
	return held === null ? null : held.count();
};

/** Everything above, in one object, for the report that reads all of it - the
 * same nineteen fields facts.uc's own `hardware()` answered, in the same
 * order; no single api export folds them, because `bm.api.board`'s own
 * header states its scope excludes mount, firewall and log. */
export function hardware(shell) {
	let mem = memory();
	let ports = nics();
	let load = loadavg();
	let where = release();
	let space = flash(shell);

	return {
		board: board(),
		arch: where.arch,
		target: where.target,
		openwrt: where.version,
		kernel: kernel(),
		cpus: cpus(),
		cpuModel: cpuModel(),
		memTotalKb: mem.totalKb,
		memAvailableKb: mem.availableKb,
		memAvailableEstimated: mem.estimated,
		swapKb: mem.swapKb,
		flashTotalKb: space.totalKb,
		flashFreeKb: space.freeKb,
		flashMount: space.mount,
		nics: ports.list,
		nicCount: ports.count,
		nicsKnown: ports.nicsKnown,
		load1: load.load1,
		load5: load.load5,
		load15: load.load15
	};
};
