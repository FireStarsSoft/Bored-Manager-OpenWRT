// Realistic /proc (and the one /sys file next to it) content, for the probes
// only.
//
// Same reasoning as `./dnsmasq.uc`: there is no ucode binding for `/proc` to
// stand in for - every reader `api/proc.uc` (§4.14) will carry is a plain
// `readfile()` already reachable through `./fs.uc`'s `seed()`. What a probe
// still needs is the exact column layout each reader expects, because a
// fixture built to the *wrong* layout would make a probe agree with a parser
// reading the wrong field - `probes/README`'s reason for `fs.uc`'s shell,
// repeated here for `/proc`.
//
// Every format below is cited against the parser that already reads it in
// this tree - `bm-agent/.../facts.uc` and `bm-pppoe-pool/.../counters.uc` -
// **not** against the Linux kernel's own `/proc` documentation, which is not
// vendored here. Matching this tree's own regexes is the claim this file
// makes; matching upstream `Documentation/filesystems/proc.rst` is not.

/** `/proc/meminfo`, the labels `facts.memory()` reads (`facts.uc:240-259`): `LABEL:   NNN kB`, one per line, in whatever order (the parser is per-line, not positional). */
export function meminfoText(fields) {
	let f = (type(fields) == 'object') ? fields : {};
	let lines = [];

	let put = function(label, value) {
		if (type(value) == 'int')
			push(lines, sprintf('%s: %8d kB', label, value));
	};

	put('MemTotal', f.totalKb);
	put('MemFree', f.freeKb);
	put('MemAvailable', f.availableKb);
	put('Buffers', f.buffersKb);
	put('Cached', f.cachedKb);
	put('SwapTotal', f.swapKb);
	put('SwapCached', f.swapCachedKb ?? 0);
	put('SReclaimable', f.sreclaimableKb);

	return join('\n', lines) + '\n';
};

/**
 * `/proc/cpuinfo`, one block per core. `layout` picks which label
 * `api/proc.cpuinfo()` has to find (`facts.uc:202-217`, whose label order is
 * kept at `api/proc.uc`'s `MODEL_LABELS`): `'x86'` -> `model name` per core,
 * `'mips'` -> `cpu model` per core plus a board-level `system type`,
 * `'arm32'` -> `model name` per core plus ONE trailing `Hardware` block,
 * `'arm64'` -> `CPU part` (looked up in `ARM_PARTS`, `facts.uc:104-111`, so a
 * probe wanting a *named* ARM64 core passes one of that table's own hex keys,
 * e.g. `'0xd08'` for `Cortex-A72`). `count` also drives the `processor`-line
 * count (`facts.uc:190`).
 *
 * `board` IS A SECOND STRING AND NOT THE SAME ONE, and the two layouts that
 * carry a second label both need it. On a real MIPS router `system type` is
 * the BOARD (`Qualcomm Atheros QCA956X ver 1 rev 0`) and `cpu model` is the
 * CPU (`MIPS 74Kc V5.0`); a fixture printing one string for both passes
 * whichever of the two labels the parser happened to read, which is exactly
 * the fixture-agrees-with-a-wrong-parser failure this file exists to stop.
 * ARM32 is the same shape for a different reason: a real one prints `model
 * name : ARMv7 Processor rev 5 (v7l)` per core and one `Hardware : <board>`
 * block after the last of them, so on that layout `model name` OUTRANKS
 * `Hardware` - and a fixture printing `Hardware` alone was proving a layout
 * no ARM kernel produces. `board` falls back to `model` when a probe does not
 * name one, and a probe that lets it is asserting nothing about which label
 * won.
 */
export function cpuinfoText(layout, model, count, board) {
	let n = (type(count) == 'int' && count > 0) ? count : 1;
	let where = (type(board) == 'string') ? board : model;
	let blocks = [];

	for (let i = 0; i < n; i++) {
		let lines = [ sprintf('processor\t: %d', i) ];

		if (layout == 'mips') {
			push(lines, sprintf('cpu model\t: %s', model));
			push(lines, sprintf('system type\t: %s', where));
		}
		else if (layout == 'arm64') {
			push(lines, sprintf('CPU part\t: %s', model));
		}
		else {
			// x86 and arm32 alike print `model name` per core; ARM32's board
			// block is added below, after the last core, where the kernel
			// puts it.
			push(lines, sprintf('model name\t: %s', model));
		}

		push(blocks, join('\n', lines));
	}

	if (layout == 'arm32') {
		push(blocks, join('\n', [
			sprintf('Hardware\t: %s', where),
			'Revision\t: 0000',
			'Serial\t\t: 0000000000000000'
		]));
	}

	return join('\n\n', blocks) + '\n';
};

/** `/sys/devices/system/cpu/online`, `facts.cpus()`'s first read (`facts.uc:167-188`): a comma-separated range list, e.g. `'0-3'` or `'0,2-3'`. */
export function cpuOnlineText(range) {
	return (type(range) == 'string' ? range : '0') + '\n';
};

/** `/proc/loadavg`, `facts.loadavg()`'s regex (`facts.uc:334-345`): three `int.int` fields, then `running/total` and the last pid - both trailing fields are unread by that parser but kept here for shape. */
export function loadavgText(load1, load5, load15, running, total, lastPid) {
	return sprintf('%.2f %.2f %.2f %d/%d %d\n',
		load1, load5, load15,
		(type(running) == 'int') ? running : 1,
		(type(total) == 'int') ? total : 1,
		(type(lastPid) == 'int') ? lastPid : 1);
};

/** `/proc/sys/kernel/osrelease`, `facts.kernel()` (`facts.uc:328-331`): the whole file, trimmed. */
export function osreleaseText(version) {
	return version + '\n';
};

/** `/proc/modules`, `facts.flowOffloadKernel()`'s anchor (`facts.uc:538-546`): `name` at the start of a line, whitespace, then whatever the kernel prints after it - only the name is read. */
export function modulesText(names) {
	let lines = [];

	for (let name in (type(names) == 'array') ? names : [])
		push(lines, sprintf('%s 16384 0 - Live 0x0000000000000000', name));

	return join('\n', lines) + '\n';
};

/**
 * `/proc/net/dev`, `bm.pppoe.counters.read()`'s format
 * (`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/counters.uc:83-120`):
 * two banner lines (ignored - the parser splits on `:` and skips anything
 * with fewer than two parts), then one `iface: ` line per device with
 * sixteen counters; `rxBytes` is field 0, `rxPackets` field 1, `txBytes`
 * field 8, `txPackets` field 9 after the colon - the other eight kernel
 * counters this fake never has to invent because nothing here reads them.
 */
export function netdevText(devices) {
	let lines = [
		'Inter-|   Receive                                                |  Transmit',
		' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed'
	];

	for (let name in (type(devices) == 'object') ? devices : {}) {
		let one = devices[name];
		let rxBytes = (type(one.rxBytes) == 'int') ? one.rxBytes : (one.rx ?? 0);
		let txBytes = (type(one.txBytes) == 'int') ? one.txBytes : (one.tx ?? 0);
		let rxPackets = (type(one.rxPackets) == 'int') ? one.rxPackets : 0;
		let txPackets = (type(one.txPackets) == 'int') ? one.txPackets : 0;

		push(lines, sprintf('%6s: %8d %7d 0 0 0 0 0 0 %8d %7d 0 0 0 0 0 0',
			name, rxBytes, rxPackets, txBytes, txPackets));
	}

	return join('\n', lines) + '\n';
};

/** `/proc/<pid>/comm` - one name, newline-terminated, the way the kernel writes it. `api/proc.processRunning(name)` walks every pid directory's `comm` file (§4.14 [N6]); the pid is the seeded path's own directory name, not anything this function reads. */
export function commText(name) {
	return name + '\n';
};

/** `/proc/self/status`'s `Uid:` line - real/effective/saved/filesystem, all the same value for a router process. */
export function statusUidLine(uid) {
	return sprintf('Uid:\t%d\t%d\t%d\t%d\n', uid, uid, uid, uid);
};

/**
 * `/proc/self/status` as a router process prints it, or the part of it two
 * readers here care about.
 *
 * `api/proc.uid()` reads the `Uid:` line - real, effective, saved and
 * filesystem uid, tab-separated, all the same value for a router process -
 * and `api/proc.selfRss()` reads `VmRSS`. The neighbouring lines are kept
 * because both parsers are anchored to a line start and a fixture of two
 * lines could not tell an anchored pattern from an unanchored one: `VmHWM`
 * sits directly above `VmRSS` in the real file and ends in the same three
 * letters as nothing else here, while `PPid` and `TracerPid` are what an
 * unanchored `Pid:` would find first.
 *
 * `rssKb` null leaves `VmRSS` out entirely, which is what a kernel thread and
 * a `CONFIG_MMU`-less build both look like.
 */
export function selfStatusText(uid, rssKb) {
	let lines = [
		'Name:\tbm-agentd',
		'Umask:\t0022',
		'State:\tS (sleeping)',
		'Tgid:\t1041',
		'Ngid:\t0',
		'Pid:\t1041',
		'PPid:\t1',
		'TracerPid:\t0',
		sprintf('Uid:\t%d\t%d\t%d\t%d', uid, uid, uid, uid),
		sprintf('Gid:\t%d\t%d\t%d\t%d', uid, uid, uid, uid),
		'VmPeak:\t   12345 kB',
		'VmSize:\t   11000 kB',
		'VmHWM:\t    4096 kB'
	];

	if (type(rssKb) == 'int')
		push(lines, sprintf('VmRSS:\t%8d kB', rssKb));

	push(lines, 'Threads:\t1');

	return join('\n', lines) + '\n';
};

/** One `/proc/sys` file: a value and a newline, which is all the kernel
 * prints for the four `api/sysctl` tunables and for `nf_conntrack_count`. */
export function sysctlText(value) {
	return sprintf('%d\n', value) ;
};

/**
 * The `/sys/class/net/<name>/` files one device answers with, as
 * `{path: content}` for a probe to seed.
 *
 * The FILE NAMES live here rather than in a probe for the reason this whole
 * file exists: `api/sysfs.netDevices()` reads five of them per device, and a
 * probe that spelled its own paths would agree with a reader that had the
 * wrong name for one of them. Only the keys present in `fields` produce a
 * file - which is how "tolerates a missing file per field" is driven.
 *
 * `device` IS A FILE HERE AND A SYMLINK ON A ROUTER (into `/sys/devices/…`).
 * The store's `access()` answers `true` for a file, a directory and a link
 * alike (`packages/ci/fakes/fs.uc:349-372`), and `api/sysfs` asks nothing
 * else of it, so the difference is invisible to the code under test - but it
 * is a difference, and a reader of a probe seeding a `device` "file" is
 * entitled to know that a router has no such thing.
 */
export function netDeviceFiles(name, fields) {
	let base = '/sys/class/net/' + name;
	let f = (type(fields) == 'object') ? fields : {};
	let out = {};

	if (f.device === true)
		out[base + '/device'] = '';

	if (type(f.operstate) == 'string')
		out[base + '/operstate'] = f.operstate + '\n';

	if (type(f.address) == 'string')
		out[base + '/address'] = f.address + '\n';

	if (type(f.speed) == 'string')
		out[base + '/speed'] = f.speed + '\n';

	if (type(f.switchId) == 'string')
		out[base + '/phys_switch_id'] = f.switchId + '\n';

	// A FILE THAT IS THERE AND HOLDS NOTHING is a third state and not the
	// absent one: `/sys` answers an empty read for an attribute whose driver
	// has no value to print, and `api/sysfs.attribute()` answers null for
	// both, because an attribute that reads back as nothing has not answered
	// the question - `bm/facts.uc:215` answered `''` there, which is the bug
	// that rule is written against. Nothing could seed this shape before, so
	// nothing proved the rule. A name in `empty` wins over the same field
	// named above, so a probe asks for one or the other and never both.
	for (let name in (type(f.empty) == 'array') ? f.empty : []) {
		if (name == 'switchId')
			out[base + '/phys_switch_id'] = '';
		else if (name == 'operstate' || name == 'address' || name == 'speed')
			out[base + '/' + name] = (name == 'address') ? '   \n' : '';
	}

	return out;
};
