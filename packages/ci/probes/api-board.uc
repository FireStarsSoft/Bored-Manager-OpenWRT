// `bm.api.board` driven for real: procd's two `system` methods over the fake
// bus, the two release files and `/etc/board.json` in the fake store, and
// `id -u` through a runner that obeys `api/shell_capture`'s redirect. §4.17.
//
// WHERE THE FIXTURES COME FROM, because this is the half no fake can vouch
// for. `packages/ci/fakes/ubus.uc` answers whatever a method table answers, so
// the `board`/`info` replies below are transcribed from `procd-src/system.c`
// by hand - `kernel`/`hostname` (`procd-src/system.c:137-138`), `model` (`:191`), `board_name`
// (`:224`), `rootfs_type` (`:252`) and the renamed `release` table (`:256`,
// `:270-287`) for board; `localtime` (`:388`), `uptime` (`:391`), `load`
// (`:393`) and `memory` (`:399`) for info. If procd renames one of those, this
// file and the module agree with each other and both are wrong; that is
// written into `api/board.uc`'s header as the thing the fakes cannot prove.
//
// THE RELEASE FILES ARE REAL FIXTURES, not shapes invented here.
// `/etc/openwrt_release` is single-quoted `DISTRIB_*` assignments and
// `/etc/os-release` is double-quoted `VERSION_ID`/`OPENWRT_ARCH`/
// `OPENWRT_BOARD` - the two spellings `bm/facts.uc:299` and `:317` read, in one
// function now. Both bodies open with a DECOY whose key ENDS with the key
// being asked for, and it is first on purpose: `match()` answers the earliest
// occurrence in the subject, so a pattern that lost its line anchor reaches
// `BM_DISTRIB_ARCH` before it reaches `DISTRIB_ARCH` and an installer names a
// package for a router that is not this one. A decoy placed last would be
// reached by nothing and would prove nothing.

// OWN DOUBLE, NOT THE SHARED FAKE (shell): both doors are logged into one list in call order and the capture body is re-armed between calls, so moving this file onto the shared runner is a rewrite of its assertions rather than a line of it

import * as board from 'bm.api.board';
import * as bus from 'bm.api.ubus';
import * as fs from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as store from 'fs';
import * as fake from 'ubus';
import * as log from 'bm.lib.log';

import { isRefusal } from 'bm.lib.errors';
import { check, says, report } from 'probe';

log.capture();

// procd's `system board`, key for key (`procd-src/system.c:137-287`).
const BOARD = {
	kernel: '6.6.63',
	hostname: 'OpenWrt',
	system: 'ARMv8 Processor rev 4',
	model: 'Bananapi BPI-R3',
	board_name: 'bananapi,bpi-r3',
	rootfs_type: 'squashfs',
	release: {
		distribution: 'OpenWrt',
		version: '25.12.0',
		revision: 'r28000-abcdef',
		target: 'mediatek/filogic',
		description: 'OpenWrt 25.12.0 r28000-abcdef'
	}
};

// procd's `system info` (`procd-src/system.c:388-434`). `localtime` is the one
// that matters: it is `now + tm_gmtoff`, so it is what the router's wall clock
// SAYS and not a plain epoch.
const INFO = {
	localtime: 1757000000,
	uptime: 86400,
	load: [ 1024, 2048, 4096 ],
	memory: { total: 536870912, free: 268435456, available: 300000000 }
};

const OPENWRT_RELEASE = "BM_DISTRIB_ARCH='not-this-one'\n" +
	"DISTRIB_ID='OpenWrt'\n" +
	"DISTRIB_RELEASE='25.12.0'\n" +
	"DISTRIB_ARCH='aarch64_cortex-a53'\n" +
	"DISTRIB_TARGET='mediatek/filogic'\n";

const OS_RELEASE = 'BM_OPENWRT_ARCH="not-this-one"\n' +
	'NAME="OpenWrt"\n' +
	'VERSION_ID="25.12.0"\n' +
	'OPENWRT_ARCH="arm_cortex-a7"\n' +
	'OPENWRT_BOARD="bcm27xx/bcm2711"\n';

const BOARD_JSON = '{"model":{"id":"bananapi,bpi-r3","name":"Bananapi BPI-R3"},' +
	'"network":{"lan":{"device":"br-lan"}}}';

// What the `id -u` runner will answer, and what it saw.
let seen = [];
let idCode = 0;
let idOut = "0\n";

/**
 * The `/bin/sh -c` `api/shell_capture` builds, answered the way a shell
 * would: the redirect target is pulled back out of the command string and
 * `idOut` is written there, so what `uid()` reads is a file in the store and
 * not a value this closure handed it.
 *
 * The shared recorder `packages/ci/fakes/shell.uc` DOES do this too, since
 * F01. This sentence used to read "`probes/api-shell-capture.uc:47-58`
 * explains why the shared recorder cannot do this", and both halves of it were
 * wrong: those lines are that file's own runner rather than its explanation
 * (the explanation is at `:4-23`), and since F01 the shared recorder can. No
 * technical reason is left for the closure below - `idCode`/`idOut` is exactly
 * `setCapture(code, out)` - only the scope of a fix loop, which does not
 * rewrite the arming sites of a probe it does not own. Open, with T25 as the
 * owner of this file.
 */
function runner() {
	return {
		run: function(command, ms) {
			return 0;
		},
		capture: function(command, ms) {
			push(seen, { command: command, ms: ms });

			let found = match(command[2], /> ?'([^']+)'/);

			if (found)
				store.seed(found[1], idOut);

			return idCode;
		}
	};
}

check('the fake store is attached to api/fs', fs.attach({ fs: store }), true);
check('the runner to api/shell', shell.attach(runner()), true);
check('and the fake bus to api/ubus', bus.attach({ ubus: fake }), true);
check('which connects', bus.connect(2), true);

store.wipe();

// --------------------------------------------------- procd's two methods

fake.addObject('system', {
	board: { call: function(req) { return BOARD; }, args: {} },
	info: { call: function(req) { return INFO; }, args: {} }
});

let got = board.board();

check('board() answers procd table', type(got), 'object');
check('with the kernel uname reported', got.kernel, '6.6.63');
check('the model /tmp/sysinfo/model gave procd', got.model, 'Bananapi BPI-R3');
check('and the board name', got.board_name, 'bananapi,bpi-r3');

// The one key an installer would look for in the wrong place: procd builds its
// `release` table out of /usr/lib/os-release and copies no architecture into it
// (`procd-src/system.c:270-287` renames eight keys and drops the rest).
check('THE BUS TABLE CARRIES NO ARCHITECTURE, which is why release() reads a file',
	exists(got.release, 'arch'), false);
check('only the renamed target', got.release.target, 'mediatek/filogic');

let sys = board.info();

check('info() answers procd table', type(sys), 'object');
check('carrying localtime, which is what rebases a lease expiry', sys.localtime, 1757000000);
check('and uptime beside it', sys.uptime, 86400);

// ------------------------------------------------- the bus falls silent

fake.lose();

check('BOARD() IS NULL WHEN THE BUS IS SILENT, never an empty table', board.board(), null);
check('AND SO IS INFO()', board.info(), null);
check('and both are the null and NEVER a refusal - a silent bus is the router failing to answer, not a call to fix',
	(isRefusal(board.board()) || isRefusal(board.info())), false);
says('and the line an operator finds names the method that got no answer', log.find(/ubus system info/), /ubus system info/);

fake.restore();

check('and both answer again once the bus is back', type(board.board()), 'object');
check('info() too', type(board.info()), 'object');

// A method that answers nothing at all is not a router with no board: procd
// replies out of a blob_buf it has been filling since blob_buf_init
// (`procd-src/system.c:133` for board, `:386` for info - `:323` and `:437` are
// the `ubus_send_reply` calls those blobs end in) and returns a status instead
// when it cannot (`:354-358`, `:383-384`).
//
// WHAT THIS DRIVES IS THE BARE-STATUS ROAD, and that is the whole of what is
// reachable. A method returning an integer in range is a status code and the
// call answers `data:null` (`packages/ci/fakes/ubus.uc`'s own header, and
// `ucode-src/lib/ubus.c:1591-1613` on the router); a client call otherwise
// hands back `blob_array_to_ucv(..., table=true)`, i.e. an object (`:590`,
// `:286-288`). So a non-object non-null body is not producible here or there,
// and the null this drives through `type(answer.data) != 'object'` is the only
// input that guard has. Which is why the second assertion matters more than
// the first: `board()` answers null whether the guard stopped the reply or a
// null was passed straight through, and only the logged line tells the two
// apart. Null is the right answer on both roads and NOT a refusal - procd
// answered, in a shape this reader does not read - which is asserted here
// too, because a guard that had grown a `{ok:false}` would be telling a
// caller to fix a call it never made wrong.
fake.addObject('system', {
	board: { call: function(req) { return 0; }, args: {} },
	info: { call: function(req) { return INFO; }, args: {} }
});

log.capture();

check('a board reply that is not a table is null, not an empty object', board.board(), null);
check('and it is the null and not a refusal - procd answered, in a shape this reader cannot read',
	isRefusal(board.board()), false);
says('AND THE GUARD IS WHAT SAID SO, not a null falling through it',
	log.find(/board\.board:/), /answered no table/);

// The other half of the same door: a table procd only partly filled. Every key
// in `board` is conditional there - `kernel`/`hostname` only
// `if (uname(&utsname) >= 0)` (`procd-src/system.c:135-139`), `model` only if
// `/tmp/sysinfo/model` or the device tree answered (`:183-215`) - so this is a
// reply a real router sends, and this layer neither refuses it nor fills it in.
fake.addObject('system', {
	board: { call: function(req) { return { kernel: '6.6.63' }; }, args: {} },
	info: { call: function(req) { return INFO; }, args: {} }
});

let partial = board.board();
let sent = (type(partial) == 'object') ? partial : {};

check('A PARTIAL PROCD REPLY IS PASSED ON WHOLE, not refused for the keys it lacks',
	type(partial), 'object');
check('carrying the one key procd sent', sent.kernel, '6.6.63');
check('AND NOTHING INVENTED FOR THE ONES IT DID NOT', exists(sent, 'model'), false);

fake.addObject('system', {
	board: { call: function(req) { return BOARD; }, args: {} },
	info: { call: function(req) { return INFO; }, args: {} }
});

// ------------------------------------------------------------- release()

check('with neither file on disk, release() is null', board.release(), null);

store.seed('/etc/openwrt_release', OPENWRT_RELEASE);

let rel = board.release();

check('RELEASE() YIELDS DISTRIB_ARCH', rel.arch, 'aarch64_cortex-a53');
check('the release beside it', rel.version, '25.12.0');
check('and the target', rel.target, 'mediatek/filogic');
check('naming the file it read', rel.source, '/etc/openwrt_release');

// The decoy: BM_DISTRIB_ARCH would answer for DISTRIB_ARCH under an unanchored
// pattern, and an installer would name a package for a router that is not this
// one.
check('a key that merely ENDS with the one asked for cannot answer for it',
	rel.arch != 'not-this-one', true);

// A field the image does not carry is null and never '' - §4's second
// convention, and the divergence from `bm/facts.uc:294`'s three empty strings
// that `api/board.uc`'s header records.
store.seed('/etc/openwrt_release', "DISTRIB_ARCH='mips_24kc'\n");

let thin = board.release();

check('an image with only an architecture still reads', thin.arch, 'mips_24kc');
check('AND THE MISSING VERSION IS NULL, not the empty string', thin.version, null);
check('the missing target too', thin.target, null);

// The second file, which is a different quoting and different key names.
store.wipe();
store.seed('/etc/os-release', OS_RELEASE);

let fell = board.release();

check('release() falls through to /etc/os-release', fell.arch, 'arm_cortex-a7');
check('reading OPENWRT_BOARD as the target', fell.target, 'bcm27xx/bcm2711');
check('VERSION_ID as the version', fell.version, '25.12.0');
check('and says which file answered', fell.source, '/etc/os-release');

// A first file that reads but names nothing must not stop the fall-through: an
// empty /etc/openwrt_release is a real shape on an image built without it.
store.seed('/etc/openwrt_release', '# nothing here\n');

check('a first file with no keys in it still falls through', board.release().arch, 'arm_cortex-a7');

// BOTH FILES AT ONCE, which is what a stock image actually looks like, and the
// only shape that can tell the precedence from an accident of seeding. The two
// fixtures deliberately name DIFFERENT architectures; on a stock image they do
// not (both templates take `%A` -
// `openwrt-src/package/base-files/files/etc/openwrt_release:5` and
// `openwrt-src/package/base-files/files/usr/lib/os-release:13`), which is exactly why an order that had
// silently reversed would never show on a router until somebody built an image
// where they diverge.
store.seed('/etc/openwrt_release', OPENWRT_RELEASE);

let both = board.release();

check('WITH BOTH FILES ON DISK, /etc/openwrt_release IS THE ONE THAT ANSWERS',
	both.arch, 'aarch64_cortex-a53');
check('and source names it, so the two can never be confused afterwards',
	both.source, '/etc/openwrt_release');

// `facts.uc:307`'s condition, kept: a first file that named only a TARGET has
// not answered the question this function exists for, and the architecture may
// be sitting unread in the file beside it.
store.seed('/etc/openwrt_release', "DISTRIB_TARGET='mediatek/filogic'\n");

let onlyTarget = board.release();

check('A FIRST FILE THAT NAMES ONLY A TARGET IS NOT ENOUGH - version or arch is the test',
	onlyTarget.arch, 'arm_cortex-a7');
check('and the answer says the second file is where it came from',
	onlyTarget.source, '/etc/os-release');

// ...but the target is not thrown away either. One read that named something
// beats a refusal.
store.wipe();
store.seed('/etc/openwrt_release', "DISTRIB_TARGET='mediatek/filogic'\n");

let kept = board.release();
let last = (type(kept) == 'object') ? kept : {};

check('WITH NO SECOND FILE THE TARGET-ONLY FIRST FILE IS THE ANSWER AFTER ALL',
	last.target, 'mediatek/filogic');
check('still named as coming from the file that carried it',
	last.source, '/etc/openwrt_release');

// A CEILING STOPS THE READ, IT DOES NOT TRIM IT - and what it answers is the
// THIRD answer, a null with a line in `logread`, not a refusal: nothing the
// caller passed produced it and there is no call to change, which is the
// judgement `api/board.uc`'s `capped()` writes out in full. `readText` passes the limit to
// `os.readfile(path, limit)`, which keeps the FIRST `limit` bytes and drops
// the rest with no error (`ucode-src/lib/fs.c:2736`, `:2746-2757`), and
// `packages/ci/fakes/fs.uc:158-169` truncates from the same end. The fixture
// below is built so that TRUNCATION WOULD ANSWER: the architecture line is
// inside the first 8192 bytes and the padding pushes the file past them, so a
// reader that parsed what it got would name `mips_24kc` for a router whose
// /etc/os-release says `arm_cortex-a7`.
let pad = '# a /tmp somebody filled, one line at a time\n';

while (length(pad) < 8192)
	pad += pad;

store.wipe();
store.seed('/etc/os-release', OS_RELEASE);
store.seed('/etc/openwrt_release', "DISTRIB_ARCH='mips_24kc'\n" + pad);

log.capture();

check('A RELEASE FILE THAT FILLS ITS CEILING IS NOT PARSED AS FAR AS IT GOT - the file beside it answers',
	board.release().arch, 'arm_cortex-a7');
check('and source names the file that really answered, so a truncated read can never be mistaken for it',
	board.release().source, '/etc/os-release');
says('and the line an operator finds names the ceiling it filled',
	log.find(/board\.release:/), /8192-byte ceiling/);

// ----------------------------------------------------------- boardJson()

store.wipe();

check('with neither file, boardJson() is null', board.boardJson(), null);

store.seed('/etc/board.json', BOARD_JSON);

let bj = board.boardJson();

check('board.json alone reads', type(bj), 'object');
check('with the model name out of it', bj.model, 'Bananapi BPI-R3');
check('and the file itself, so a caller reads the ports without a second read',
	bj.json.network.lan.device, 'br-lan');

store.seed('/tmp/sysinfo/model', "Xiaomi AX3600\n");

check('/tmp/sysinfo/model wins, the way procd reads it first',
	board.boardJson().model, 'Xiaomi AX3600');

// `generic` is an image built for no device, and `bm/facts.uc:270, 284` treats
// it as no answer at all.
store.seed('/tmp/sysinfo/model', "generic\n");

check('a generic model falls back to board.json', board.boardJson().model, 'Bananapi BPI-R3');

store.wipe();
store.seed('/tmp/sysinfo/model', "Xiaomi AX3600\n");

let noJson = board.boardJson();

check('a model with no board.json is still a read', noJson.model, 'Xiaomi AX3600');
check('AND THE FILE IS NULL, which is "not read" and not "no ports"', noJson.json, null);

// procd ends the model name at `strtok(line, "\t\n")` (`procd-src/system.c:188`),
// so a device-tree model string carrying a tab is published as its first field
// and `board().model` beside this one would disagree if this split on the
// newline alone.
store.seed('/tmp/sysinfo/model', "Belkin\tRT3200\n");

check('A TAB ENDS THE MODEL NAME, the way strtok does it for procd',
	board.boardJson().model, 'Belkin');

store.seed('/tmp/sysinfo/model', "  Xiaomi AX3600  \n");

check('and the whitespace around a hand-written model file comes off',
	board.boardJson().model, 'Xiaomi AX3600');

// `generic` is not a name in EITHER file. Until now only /tmp/sysinfo/model
// had ever been asked, so the exclusion inside board.json was carried by
// nothing.
store.wipe();
store.seed('/etc/board.json', '{"model":{"id":"generic","name":"generic"},"network":{}}');

check('GENERIC IN BOARD.JSON IS NOT A NAME EITHER, and null beats a lie',
	board.boardJson().model, null);
check('though the file itself still comes back, ports and all',
	type(board.boardJson().json), 'object');

// The model ceiling, the same rule as the release one: a body at the ceiling
// is not read at all - null, and a line in `logread` - so board.json answers
// instead of a 512-byte fragment of a file that is not a model file.
store.seed('/etc/board.json', BOARD_JSON);

let huge = 'X';

while (length(huge) < 512)
	huge += huge;

store.seed('/tmp/sysinfo/model', huge);

check('AN OVERSIZED /tmp/sysinfo/model IS NOT READ AS A MODEL AT ALL, and board.json names the router',
	board.boardJson().model, 'Bananapi BPI-R3');

// ----------------------------------------------------------------- uid()

seen = [];
idCode = 0;
idOut = "0\n";

let who = board.uid();

check('ROOT IS 0, AND IT IS AN INT', who, 0);
check('one call reached the shell', length(seen), 1);
check('through /bin/sh -c, which is what the redirect needs', seen[0].command[0], '/bin/sh');
says('running the id -u the builder made', seen[0].command[2], /^exec 'id' '-u' >/);
check('with the five-second short-read ceiling', seen[0].ms, 5000);

idOut = "1000\n";

check('a non-root uid reads too', board.uid(), 1000);

idOut = "uid=0(root)\n";

check('OUTPUT THAT IS NOT DIGITS IS NULL, never a truncated number', board.uid(), null);

idOut = "0\n";
idCode = 127;

check('and a status that says the command never ran is null', board.uid(), null);

idCode = 1;
idOut = '';

check('an empty answer is null as well', board.uid(), null);

report();
