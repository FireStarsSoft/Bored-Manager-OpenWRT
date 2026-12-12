// What this router is, read off three routers that are not the one this runs
// on.
//
// Every fact in the capacity report starts here, and every one of them has a
// file format that differs by architecture. /proc/cpuinfo is the worst: x86 has
// `model name`, MIPS has `cpu model` and `system type`, ARM64 has neither and
// only a part number. A reader keyed on the x86 spelling returns nothing on the
// other two - and a caller that read "nothing" as zero would tell somebody
// their four-core router has no CPUs and cannot carry a pool.
//
// So the cases here are three cpuinfo layouts, a kernel with no MemAvailable, a
// filesystem that will not answer, and a router with none of it. The last one
// is the shape the whole report has to survive, because it is exactly what the
// probe harness looks like: an unseeded `fs` answers null, and only what has
// been seeded exists. `bm.api.shell.capture()` is different from the rest -
// unattached, it would fork a real shell rather than answer anything this
// harness could see - so this file attaches the shared recorder before the
// one function that calls it, `shellFacts()`, is ever asked.
//
// T66 moved this file from `packages/ci/probes/agent/facts_shim.uc` (a probe
// over the `bm.facts` shim) to this path, driving `bm.agent.ctl.hardware` -
// the port that took the shim's last two importers, `bm.agent.ctl.capacity`
// and this file. `cpus` stayed a bare re-export of `bm.api.proc.cpus` through
// the move (T43 already took its own layout/blind/online-range coverage out of
// this file, onto `packages/ci/probes/api/proc.uc:134-148` - that split did
// not change), and `leaseLimits()`/`uciBoolean()` did not move at all: neither
// has a caller left once `bm.facts` is gone - `bm.agent.ctl.capacity` has read
// its lease ceiling through `bm.api.dnsmasq.leaseLimits()` since before this
// task - and their coverage of the surviving api door already lives in
// `packages/ci/probes/api/dnsmasq.uc`. Every other function here (`cpuModel`,
// `memory`, `board`, `release`, `nics`, ...) is its own implementation with its
// own null-vs-empty rules, per `bm/agent/ctl/hardware.uc`'s own header
// comments, so none of it belongs in an api probe.

import { seed, unlink, wipe } from 'fs';
import * as fakeShell from 'shell';
import { cursor } from 'uci';

import * as hw from 'bm.agent.ctl.hardware';
import * as shellApi from 'bm.api.shell';

import { check, report, resolves } from 'probe';

const X86 = 'processor\t: 0\n' +
	'model name\t: Intel(R) Celeron(R) J4125 CPU @ 2.00GHz\n' +
	'processor\t: 1\n' +
	'model name\t: Intel(R) Celeron(R) J4125 CPU @ 2.00GHz\n' +
	'processor\t: 2\n' +
	'model name\t: Intel(R) Celeron(R) J4125 CPU @ 2.00GHz\n' +
	'processor\t: 3\n' +
	'model name\t: Intel(R) Celeron(R) J4125 CPU @ 2.00GHz\n';

const MIPS = 'system type\t\t: MediaTek MT7621 ver:1 eco:3\n' +
	'processor\t\t: 0\n' +
	'cpu model\t\t: MIPS 1004Kc V2.15\n' +
	'processor\t\t: 1\n' +
	'cpu model\t\t: MIPS 1004Kc V2.15\n' +
	'processor\t\t: 2\n' +
	'cpu model\t\t: MIPS 1004Kc V2.15\n' +
	'processor\t\t: 3\n' +
	'cpu model\t\t: MIPS 1004Kc V2.15\n';

const ARM64 = 'processor\t: 0\n' +
	'BogoMIPS\t: 48.00\n' +
	'CPU implementer\t: 0x41\n' +
	'CPU part\t: 0xd03\n' +
	'processor\t: 1\n' +
	'BogoMIPS\t: 48.00\n' +
	'CPU part\t: 0xd03\n';

resolves('hardware', () => hw.hardware(null));

// ------------------------------------------------------------------- x86

// `cpus()` itself is not driven here (T43, unchanged by T66's move): it is a
// bare re-export of `bm.api.proc.cpus`, and the x86/MIPS/ARM64/blind/
// online-range cases that used to sit beside each `cpuModel()` check below
// are `packages/ci/probes/api/proc.uc:134-141`'s coverage word for word.
// `cpuModel()` has no api equivalent (see that function's own header in
// `bm/agent/ctl/hardware.uc`), so it stays.

seed('/proc/cpuinfo', X86);
check('and reads the name off them', hw.cpuModel(), 'Intel(R) Celeron(R) J4125 CPU @ 2.00GHz');

// ------------------------------------------------------------------ MIPS

wipe();
seed('/proc/cpuinfo', MIPS);
check('and finds a name where x86 keeps none', hw.cpuModel(), 'MIPS 1004Kc V2.15');

// ----------------------------------------------------------------- ARM64

wipe();
seed('/proc/cpuinfo', ARM64);
check('and its part number becomes a name', hw.cpuModel(), 'Cortex-A53');

// A part nobody here knows is still said out loud rather than dropped.
wipe();
seed('/proc/cpuinfo', 'processor\t: 0' + chr(10) + 'CPU part\t: 0xdff' + chr(10));
check('an unknown part is reported as one', hw.cpuModel(), 'ARM part 0xdff');

// ------------------------------------------------------- nothing at all

wipe();
check('rather than zero', hw.cpuModel(), '');

let bare = hw.hardware(null);

check('and the whole answer is still built', type(bare), 'object');
check('with memory unknown', bare.memTotalKb, null);
check('flash unknown', bare.flashFreeKb, null);
check('and no ports listed', bare.nicCount, 0);
check('which is not the same as having none', bare.nicsKnown, false);

// ----------------------------------------------------------------- memory

seed('/proc/meminfo',
	'MemTotal:        1017428 kB' + chr(10) +
	'MemFree:          612000 kB' + chr(10) +
	'MemAvailable:     700000 kB' + chr(10) +
	'SwapTotal:             0 kB' + chr(10));

let mem = hw.memory();
check('memory is read in kilobytes', mem.totalKb, 1017428);
check('and available is what the kernel says it is', mem.availableKb, 700000);
check('measured rather than estimated', mem.estimated, false);

// A kernel too old to publish MemAvailable. The estimate is the same one the
// kernel makes, and it says it is an estimate rather than passing for measured.
seed('/proc/meminfo',
	'MemTotal:         262144 kB' + chr(10) +
	'MemFree:          100000 kB' + chr(10) +
	'Buffers:            5000 kB' + chr(10) +
	'Cached:            20000 kB' + chr(10));

let older = hw.memory();
check('an older kernel is estimated from free, buffers and cache', older.availableKb, 125000);
check('and says so', older.estimated, true);

// `Cached` is a substring of `SwapCached`, and which one an unanchored search
// finds depends on the order the kernel prints them in. It prints `Cached`
// first today; nothing says it must, and a router that swaps would have had
// its available memory read off the wrong line.
seed('/proc/meminfo',
	'MemTotal:         262144 kB' + chr(10) +
	'MemFree:          100000 kB' + chr(10) +
	'Buffers:            5000 kB' + chr(10) +
	'SwapCached:       999999 kB' + chr(10) +
	'Cached:            20000 kB' + chr(10) +
	'SwapTotal:        200000 kB');

check('the cache line is read by name, not by whichever line contains the word',
	hw.memory().availableKb, 125000);

// ------------------------------------------------------------------ flash

check('a filesystem that will not answer leaves flash unknown', hw.flash(null).freeKb, null);

// BusyBox df without -P wraps a long device name onto its own line, so the
// columns are only reliably positioned relative to the mount point.
let wrapped = {
	df: 'Filesystem           1K-blocks      Used Available Use% Mounted on' + chr(10) +
		'/dev/mapper/a-very-long-name-indeed' + chr(10) +
		'                        122880     24576     98304  20% /overlay' + chr(10)
};

let space = hw.flash(wrapped);
check('a wrapped df line is read from the end', space.freeKb, 98304);
check('with its total', space.totalKb, 122880);
check('and its mount point', space.mount, '/overlay');

// -------------------------------------------------------------------- fw4
//
// The check that was wrong on every real router: the code asked
// `access('/usr/sbin/fw4')` and firewall4 installs `/sbin/fw4`, so a router
// with a working firewall was told it had none - while the readiness card,
// which has always used `command -v fw4`, said it was fine about the same
// router. Nothing here asserted fw4 at all, and the capacity probe seeded the
// same wrong path the code guessed, so both agreed with the bug.

check('the shell recorder attaches to bm.api.shell', shellApi.attach(fakeShell), true);

// The shell string itself, driven end to end through `bm.api.shell.capture`
// now rather than through a bare `popen`: `bm.api.shell_argv.capacityFacts()`
// is the one builder that renders it, and the fake recorder writes the armed
// transcript to the redirect target `bm.api.shell_capture.redirect` builds,
// same as any other capture this tree reads. This is the half that used to be
// checked by nothing: the sentinel the command echoes and the sentinel the
// parser looks for could be spelled differently and every other assertion
// here would still pass - which is exactly the shape of the bug this section
// exists for.
//
// The transcript is what a router prints, not what the code expects: df, the
// separator, then the two sentinels.
fakeShell.setCapture(0,
	'Filesystem           1K-blocks      Used Available Use% Mounted on' + chr(10) +
	'/dev/root               122880     24576     98304  20% /overlay' + chr(10) +
	'bm-df-end' + chr(10) +
	'fw4here' + chr(10) +
	'fw4run' + chr(10));

let live = hw.shellFacts();

check('the shell said fw4 is there', live.fw4Present, true);
check('and that its ruleset is loaded', live.fw4Running, true);
check('and the df survived the same read', hw.flash(live).freeKb, 98304);
check('and fw4 reads as present from it', hw.fw4(live).present, true);

// fw4 on the path but its ruleset not yet loaded - the two sentinels are two
// different questions, and reading one for the other would tell somebody a
// freshly-installed firewall was already protecting them.
fakeShell.setCapture(0,
	'Filesystem           1K-blocks      Used Available Use% Mounted on' + chr(10) +
	'/dev/root               122880     24576     98304  20% /overlay' + chr(10) +
	'bm-df-end' + chr(10) +
	'fw4here' + chr(10));

let installed = hw.shellFacts();

check('fw4 on the path is not the same as its ruleset being loaded', installed.fw4Present, true);
check('and the ruleset sentinel is its own', installed.fw4Running, false);

// The same router with no firewall: the separator is printed, neither sentinel
// is.
fakeShell.setCapture(0,
	'Filesystem           1K-blocks      Used Available Use% Mounted on' + chr(10) +
	'/dev/root               122880     24576     98304  20% /overlay' + chr(10) +
	'bm-df-end' + chr(10));

let bare2 = hw.shellFacts();

check('no sentinel means no fw4', bare2.fw4Present, false);
check('and no ruleset', bare2.fw4Running, false);
check('and the finding follows', hw.fw4(bare2).present, false);

// The command has to actually ask. A parser looking for a word nothing echoes
// is the failure that hid for six review rounds.
let asked = fakeShell.capturesAsked();
let saidHere = false;

for (let one in asked) {
	if (index(one.argv[2], 'echo fw4here') >= 0)
		saidHere = true;
}

check('and the command it ran is the one that echoes that word', saidHere, true);

// The shell is the answer where there is one, because it finds the binary
// wherever the distribution put it.
let told = hw.fw4({ fw4Present: true, fw4Running: true });
check('a shell that finds fw4 is what decides', told.present, true);
check('and it says whether the ruleset is loaded', told.loaded, true);

let quiet = hw.fw4({ fw4Present: false, fw4Running: false });
check('a shell that does not find it says so', quiet.present, false);

// With no shell at all - which is what the fallback below is for - the
// fallback looks for the binary. Both paths, because guessing one is what
// went wrong here.
wipe();
// Unknown, not absent. Not finding a binary in the two places it is usually put
// is not the same as knowing there is none, and a fallback that turned a failed
// guess into a verdict would be the original bug wearing a different hat.
check('no shell and no binary is unknown rather than absent', hw.fw4(null).present, null);
check('and the loaded question is unanswered rather than answered no',
	hw.fw4(null).loaded, null);

seed('/sbin/fw4', '');
check('fw4 where OpenWrt actually installs it is found', hw.fw4(null).present, true);

wipe();
seed('/usr/sbin/fw4', '');
check('and somewhere else on the path is found too', hw.fw4(null).present, true);

// ---------------------------------------------------------------- offload

wipe();
check('a kernel this cannot read is unknown rather than unable', hw.flowOffloadKernel(''), null);

seed('/proc/modules', 'nft_flow_offload 16384 1 - Live 0x0000000000000000' + chr(10));
check('a loaded module is a yes', hw.flowOffloadKernel('6.6.73'), true);

wipe();
seed('/lib/modules/6.6.73/nft_flow_offload.ko', 'x');
check('and one on disk is too', hw.flowOffloadKernel('6.6.73'), true);

wipe();
seed('/lib/modules/6.6.73/pppoe.ko', 'x');
seed('/lib/modules/6.6.73/modules.builtin', 'kernel/net/ipv4/ip_tunnel.ko' + chr(10));
check('a module directory without it is a no', hw.flowOffloadKernel('6.6.73'), false);

// `nf_flow_table` is `kmod-nf-flow`. `kmod-nft-offload` depends on it and so do
// several other things, so finding it loaded says the flowtable core is there -
// not that fw4's `flow_offloading` has an nftables expression to compile to.
// Counting it was an offer to switch on a firewall that would then not load.
wipe();
seed('/proc/modules', 'nf_flow_table 24576 1 - Live 0x0000000000000000' + chr(10) + '');
seed('/lib/modules/6.6.73/pppoe.ko', 'x');
check('the flowtable core on its own is not the expression fw4 needs',
	hw.flowOffloadKernel('6.6.73'), false);

check('a target known to offload in hardware says so', hw.hwOffloadCapable('ramips/mt7621'), 'yes');
check('and one nobody here knows about says that instead', hw.hwOffloadCapable('x86/64'), 'unknown');

// ------------------------------------------------------------------ ports

wipe();
seed('/sys/class/net/eth0/device', '');
seed('/sys/class/net/eth0/operstate', 'up' + chr(10));
seed('/sys/class/net/eth0/speed', '1000' + chr(10));
seed('/sys/class/net/lan1/phys_switch_id', 'aa' + chr(10));
seed('/sys/class/net/lan1/operstate', 'down' + chr(10));
seed('/sys/class/net/br-lan/uevent', 'x');
seed('/sys/class/net/pppoe-fpt101/uevent', 'x');
seed('/sys/class/net/lo/uevent', 'x');

let ports = hw.nics();

check('a port behind a bus and a switch port are both ports', ports.count, 2);
check('and the answer was actually read', ports.nicsKnown, true);
check('a bridge is not a port', ports.count, 2);
check('nor is a dialled session', ports.count, 2);
check('a link that is down has no speed', ports.list[1].speedMbps, null);
check('and one that is up has the one it negotiated', ports.list[0].speedMbps, 1000);

// The sessions are counted separately, because "how many ports does this router
// have" and "how many sessions are dialled on them" are different questions.
check('sessions are counted on their own', hw.pppoeDevices(), 1);

// A switch is not enumerated past its thirty-second port: a page shows a
// handful of these, and a router with more is a switch whose whole port list
// would be most of the reply.
wipe();

for (let i = 0; i < 40; i++) {
	seed('/sys/class/net/eth' + i + '/device', '');
	seed('/sys/class/net/eth' + i + '/operstate', 'up' + chr(10));
}

let many = hw.nics();
check('a switch is not enumerated past its thirty-second port', many.count, 32);
check('and the list stops at the same thirty-two', length(many.list), 32);

// ------------------------------------------------------------------ leases

let dhcp = cursor();
dhcp.set('dhcp', 'first', 'dnsmasq');
wipe();
check('a lease file that is not there is unknown', hw.leaseCount(), null);

seed('/tmp/dhcp.leases',
	'1893456000 aa:bb:cc:dd:ee:01 10.9.0.10 one *' + chr(10) +
	'1893456000 aa:bb:cc:dd:ee:02 10.9.0.11 two *' + chr(10));
check('rather than zero, which is a different thing', hw.leaseCount(), 2);
dhcp.set('dhcp', 'second', 'dnsmasq');
dhcp.set('dhcp', 'second', 'leasefile', '/tmp/other.leases');
seed('/tmp/other.leases', '0 02:42:00:00:00:01 10.11.0.2 other *\n');
check('capacity counts the other configured dnsmasq too', hw.leaseCount(), 3);
unlink('/tmp/other.leases');
check('capacity cannot count only the readable sources', hw.leaseCount(), null);
dhcp.delete('dhcp', 'second');

// ------------------------------------------------------------- the release

wipe();
seed('/etc/openwrt_release',
	"DISTRIB_ID='OpenWrt'" + chr(10) +
	"DISTRIB_RELEASE='25.12.5'" + chr(10) +
	"DISTRIB_TARGET='x86/64'" + chr(10) +
	"DISTRIB_ARCH='x86_64'" + chr(10));

let where = hw.release();
check('the release is read', where.version, '25.12.5');
check('with its architecture', where.arch, 'x86_64');
check('and its target', where.target, 'x86/64');

// A snapshot is a real answer, not a missing one.
seed('/etc/openwrt_release', "DISTRIB_RELEASE='SNAPSHOT'" + chr(10) + "DISTRIB_ARCH='mipsel_24kc'" + chr(10));
check('a snapshot says so', hw.release().version, 'SNAPSHOT');
check('and still names its architecture', hw.release().arch, 'mipsel_24kc');

// A neither-file router: not a mid-parse failure but the ordinary shape of an
// image with no release information at all, and this file's job is to fold
// that into three empty strings rather than pass a null through the dot
// hardware() reads it with.
wipe();
check('and the null fold, when neither file names a release', hw.release().version, '');
check('every field folds to empty rather than null', hw.release().arch, '');

// ACCEPTED CHANGE (T66): `bm.api.board.release()` keeps the target the first
// file already named when the second file EXISTS and answers nothing at all,
// where facts.uc threw it away and answered '' the moment the second file was
// merely readable. This is the one router shape this port disagrees with
// facts.uc about, and it is disagreed with on purpose - see
// `bm/agent/ctl/hardware.uc`'s own header.
wipe();
seed('/etc/openwrt_release', "DISTRIB_TARGET='x86/64'" + chr(10));
seed('/etc/os-release', 'PRETTY_NAME="OpenWrt"' + chr(10));

let mixed = hw.release();
check('ACCEPTED CHANGE: the target survives a keyless second file, where facts.uc overwrote it with an empty string', mixed.target, 'x86/64');
check('and the fields the second file never named stay empty too', mixed.version, '');

report();
