// `bm.agent.ctl.snapshot` driven against the fake store, a fake netlink and a
// shell runner that answers one body per package - no router, no `/bin/sh`, no
// `/etc/config`.
//
// EVERY ASSERTION THAT MATTERS HERE IS ABOUT THE STORE. A `take()` that
// answered `{ok:true}` and wrote nothing, a `take()` that failed and left half
// a directory behind, a `remove()` that answered ok with the tree still there,
// a pruner that named the right ids and deleted none of them: each is invisible
// to a probe that only reads the return value, and each is the failure this
// controller exists to prevent. So the fake records directories, modes and
// bytes, and this file reads them back through the same `stat`/`lsdir` the code
// under test goes through.
//
// THE ONE FAILURE THAT IS WORSE THAN A FAILED SNAPSHOT is a snapshot that
// SUCCEEDED and is missing a package. `bm/restore.uc` imports only what a
// snapshot holds, so a package skipped at capture time is a package the
// rollback leaves changed with nothing left to undo it - the guard armed on
// that snapshot puts every OTHER package back and stops. So the three answers
// `api/uci_text.exportPackage` can give are each driven separately below and
// each asserted for what the snapshot ends up holding, not for what `take()`
// said:
//
//   a REFUSAL (`too-large`, `not-allowed`) must take the whole snapshot down -
//   asserted at "a package too big to vouch for" and at the allowlist block;
//   `null` for a package that is simply not on this router must be skipped
//   without failing anything - asserted at "a package this router does not
//   have";
//   `null` for a `uci` that answered NON-ZERO is skipped too, which is the one
//   confusion the port does not close (`agent/ctl/snapshot.uc:462-469` says so)
//   - asserted here as the behaviour it is, so that closing it is a visible
//   change rather than a silent one.
//
// HOW THE TRAVERSAL BLOCK IS ARMED, because a probe that plants nothing proves
// nothing. The fake store is a flat map of path strings, so it does not resolve
// `..` or `.` - a hostile id would therefore "harm nothing" against it whatever
// the controller did. So the block below PLANTS REAL CONTENT at the exact keys
// the concatenation would build (`/etc/bm/snapshots/../state/meta.json`,
// `/etc/bm/snapshots/./baseline/meta.json`) and asserts that `meta`, `exported`
// and `bundle` still answer null. On a build with `pathOf` deleted every one of
// those would hand back the planted object. And `remove()` is asserted on its
// SLUG rather than on the survival of the tree: `pathOf` answers
// `no-such-snapshot` while `api/fs_temp.rmdirTree`'s own `..` fence answers
// `not-removable` (`api/fs_temp.uc:249-251`), so the slug is what says WHICH
// fence fired and therefore that the near one is still there.
//
// WHAT IS NOT ASSERTED HERE, and why, because an honest gap is worth more than
// a green line that means nothing:
//
//   1. A FAILED `routes.txt` WRITE. `rules.txt`'s is reached (a directory is
//      planted at the path `writeAtomic` renames onto, so the read-back
//      disagrees), but `packages/ci/fakes/fs_faults.uc` arms by CALL and not by
//      PATH, so there is no way to fail the second diagnostic write and not the
//      first. The `routes.txt` branch below it is byte-identical to the one
//      that is covered, and it is untested.
//   2. THAT `uci import` ROUND-TRIPS what `bundle()` produces. Nothing in this
//      tree can prove that; `api/uci_text.uc`'s own header says libuci is not
//      vendored. What is proven here is the shape of the stream and the one
//      thing about it a person can be hurt by - a truncated stored export
//      running its last option onto the next `package` line.
//   3. THAT `SIZE_DEPTH` AND `api/fs_temp`'s `TREE_DEPTH` ARE THE SAME NUMBER.
//      Both are the literal 4 and neither can see the other; `TREE_DEPTH` is
//      private, so a probe can only assert the observable half - that a row's
//      `size` counts the bytes of a file inside `uci/`, three levels down. It
//      is asserted, and the copied constant is reported.
//
// A NOTE ON LOG ASSERTIONS. `debug()` is gated on `BM_DEBUG` and `capture()`
// does not lift the gate (`bm/lib/log.uc:199-202`), so the two KEEP-class
// pruning sentences and the "not a name this writes" line CANNOT be asserted as
// said - and the block below asserts one of them as NOT said, because the
// controller's own docstring claims the opposite.
//
// OWN DOUBLE, NOT THE SHARED FAKE (shell): the `uci export` harness from `packages/ci/probes/api-uci-text.uc:83`, reused verbatim so this file and that one agree about what a capture answers

import * as snap from 'bm.agent.ctl.snapshot';
import * as shape from 'bm.agent.model.snapshot_meta';
import * as uciText from 'bm.api.uci_text';
import * as apiFs from 'bm.api.fs';
import * as apiRtnl from 'bm.api.rtnl';
import * as apiShell from 'bm.api.shell';
import * as apiUci from 'bm.api.uci';
import * as registry from 'registry';
import * as store from 'fs';
import * as faults from 'fs_faults';
import * as kernel from 'rtnl';
import * as log from 'bm.lib.log';

import { CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { isOk, isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

// ucode resolves a name when it COMPILES the function that mentions it
// (`packages/ci/fakes/probe.uc:46-52`), so every piece of state a helper below
// reads is declared before the first helper, not beside the block that uses it.

/** What the shell runner will answer for `uci export <pkg>`, by package name.
 * A package with nothing armed answers the empty body, which is what a router
 * without `bm_pppoe` prints (`api/uci_text.uc:434-437`) - so the DEFAULT here
 * is the absence and not a failure. */
let bodies = {};

/** The exit status for one package's export, 0 unless a block says otherwise. */
let codes = {};

/** Which packages the shell was actually asked to export, in order. */
let asked = [];

const DIR = snap.DIR;

// `api/uci_text.uc:193`'s `MAX_BYTES`, restated so the `too-large` arm below
// reads locally. A body at or over this fills the read ceiling and is refused.
const CEILING = 1048576;

/** One package's export, in the shape `uci export` writes: a `package` line,
 * then `config <type> '<name>'` at column 0 with its options indented. The
 * first line has to be this package's own or `exportPackage` refuses the body
 * before the snapshot ever sees it (`api/uci_text.uc:486-487`). */
function body(pkg) {
	return 'package ' + pkg + "\n\nconfig thing 'one'\n\toption enabled '1'\n\n";
}

/** A body that fills the read ceiling. Copied in shape from
 * `packages/ci/probes/api-uci-text.uc:167-175`: it still opens with its own
 * `package` line, so the assertion tests the CEILING and not the first-line
 * guard beside it. */
function bigBody(pkg) {
	let head = 'package ' + pkg + "\n";
	let out = 'x';

	while (length(out) < CEILING + 4096)
		out += out;

	return head + substr(out, 0, CEILING + 4096 - length(head));
}

/** Roughly 1.1 MB of export text, for the budget block. Built by doubling to
 * 64 KB and then adding whole units, so its length is exactly 17 * 65536 and a
 * reader can do the budget arithmetic without running anything. */
function filler() {
	let unit = "package network\n";

	while (length(unit) < 65536)
		unit += unit;

	let out = '';

	for (let i = 0; i < 17; i++)
		out += unit;

	return out;
}

/**
 * A `/bin/sh -c` that only knows how to obey a redirect, per package.
 *
 * `api/shell_capture.redirect` builds `exec 'uci' 'export' '<pkg>'
 * >'<dir>/out' 2>&1`, so the package name can be read back out of the command
 * and the armed body written at the redirect target - which is exactly what a
 * shell does with it. `packages/ci/probes/api-uci-text.uc:121-137` is the same
 * runner with ONE armed body; this one keys on the package, because the whole
 * point of several assertions below is that the six packages answer
 * DIFFERENTLY within a single `take()`.
 */
function runner() {
	return {
		run: function(command, ms) {
			return 0;
		},
		capture: function(command, ms) {
			let named = match(command[2], /'uci' 'export' '([A-Za-z0-9_]+)'/);
			let pkg = named ? named[1] : '';

			push(asked, pkg);

			let target = match(command[2], /> ?'([^']+)'/);

			if (target)
				store.seed(target[1], exists(bodies, pkg) ? bodies[pkg] : '');

			return exists(codes, pkg) ? codes[pkg] : 0;
		}
	};
}

/** Every one of the six answering a good export. Read off the MODEL's list
 * rather than off a literal six, so the last block - which grows that list -
 * does not have to be kept in step by hand. */
function armAll() {
	for (let name in shape.packages())
		bodies[name] = body(name);
}

/** A snapshot directory built by hand, so its `at` is a number this file chose
 * rather than whatever `time()` said. `take()` cannot be used for the ordering
 * and retention blocks for exactly that reason. */
function plant(id, at, why, packages, text) {
	let path = DIR + '/' + id;

	store.mkdir(DIR, 0o700);
	store.mkdir(path, 0o700);
	store.mkdir(path + '/uci', 0o700);
	store.seed(path + '/meta.json', sprintf('%J\n', {
		id: id,
		at: at,
		reason: why,
		release: '2.4.0',
		schema: 2,
		packages: packages,
		baseline: (id == shape.BASELINE)
	}));

	for (let name in packages)
		store.seed(path + '/uci/' + name + '.uci', text);
}

/** Whether anything at all lives at this path in the store. `access()` answers
 * true or NULL and never false (`packages/ci/fakes/fs.uc:443-446`), so the
 * comparison is against `true` and the answer here is a real boolean. */
function present(path) {
	return (store.access(path) === true);
}

/** The ids `list()` answered, rendered - so one assertion covers membership AND
 * order, which are two different rules and fail differently. */
function ids() {
	let out = [];

	for (let one in snap.list())
		push(out, one.id);

	return sprintf('%J', out);
}

/** One row out of `list()` by id, or a shape that FAILS an assertion rather
 * than crashing the probe. `packages/ci/probes/api-uci-text.uc:181-189`'s rule:
 * a mutation that drops a row must red one line and leave every later
 * assertion still running. */
function rowOf(id) {
	for (let one in snap.list())
		if (one.id == id)
			return one;

	return {};
}

/** The same rule for `meta()`, which answers null by design. */
function metaOf(id) {
	let one = snap.meta(id);

	return (type(one) == 'object') ? one : {};
}

/** One key out of a refusal, without reaching into a null if the controller
 * ever stops answering one. */
function field(one, key) {
	return (type(one) == 'object') ? one[key] : null;
}

/** A file's whole contents, or `''` for one that is not there - so `index()`
 * and `says()` below are never handed a null. */
function fileAt(path) {
	let got = store.readfile(path, null);

	return (type(got) == 'string') ? got : '';
}

/** Substring containment. `index()` on two strings is the byte offset or -1
 * (`ucode-src/lib.c:431-467`), NOT the array membership test the same name does
 * elsewhere in this tree. */
function holds(haystack, needle) {
	return (type(haystack) == 'string' && index(haystack, needle) >= 0);
}

/** The last `n` bytes, or `''` for something that is not a string. */
function tail(one, n) {
	return (type(one) == 'string') ? substr(one, 0 - n) : '';
}

/**
 * Every fake back to a known state - THE LOG AND THE FAULT SEAMS INCLUDED.
 *
 * `log.find` answers the FIRST matching line, and several blocks below assert
 * on a sentence another block also produces; a block that did not clear the
 * capture would assert on the previous block's line and pass while saying
 * nothing. `store.wipe()` clears the fault seams itself
 * (`packages/ci/fakes/fs.uc:119`), which is what keeps an armed `short` from
 * failing the next block for a reason nobody wrote down.
 *
 * The netlink goes back to "answers, and holds nothing", which is a router with
 * no policy rules rather than one whose dump failed - two different documents
 * inside a snapshot, and the block on them says so.
 */
function fresh() {
	store.wipe();
	kernel.setRules([]);
	kernel.setRoutes(null);
	kernel.setRulesReadable(true);
	kernel.setRoutesReadable(true);
	bodies = {};
	codes = {};
	asked = [];
	log.capture();
}

log.capture();

// ------------------------------------------------------------------ attach
//
// An unasserted attach is the single most common way a probe in this tree
// proves nothing: a refused attach leaves the api module on the REAL system,
// where every read answers null and every assertion below would pass for the
// wrong reason. All four are asserted, and the two that go through `registry`
// are asserted on the BOOLEAN their own `attach` answers rather than on the
// deps object `registry.attach` hands back.

check('the fake store is attached to api/fs, so every snapshot below is written into it',
	apiFs.attach({ fs: store }), true);
check('the per-package export runner is attached to api/shell, which is the door uci_text reaches through',
	apiShell.attach(runner()), true);
check('a loading uci is attached to api/uci, which is the cursor api/uci_text commits through',
	registry.attach(apiUci, [ 'uci' ]).uci !== null, true);
check('the fake netlink is attached to api/rtnl, which is where rules.txt and routes.txt now come from',
	registry.attach(apiRtnl, [ 'rtnl' ]).rtnl !== null, true);

// ------------------------------------------------------- what the file says
//
// The constants, before anything writes: a controller that re-derived one of
// these instead of importing it would answer the same thing today and drift
// tomorrow, which is the whole reason T36 moved them.

check('a snapshot lives under the path api/bm_tree names, not one this controller built',
	snap.DIR, '/etc/bm/snapshots');
check('the never-pruned snapshot is called baseline here as well as in the model',
	snap.BASELINE, shape.BASELINE);
check('the six packages a snapshot covers are the model\'s list, in the model\'s order',
	sprintf('%J', snap.PACKAGES), sprintf('%J', shape.PACKAGES));
check('known() forwards to the model - a wireless password is somebody else\'s',
	snap.known('wireless'), false);
check('and network is a package this controller will read and write',
	snap.known('network'), true);
check('asking whether a null is a package does not raise',
	snap.known(null), false);

// -------------------------------------------- the first take on a router
//
// The recursion is the interesting half: the first snapshot ever taken becomes
// the baseline THROUGH A SECOND CALL, and the depth is exactly two because the
// inner call is made with `{baseline:true}` and the guard in front of it reads
// `!asBaseline`.

fresh();
armAll();

let firstEver = snap.take('tune');

check('the first take on a router with no snapshots answers ok', firstEver.ok, true);
check('and hands back the id it made, not the baseline\'s', tail(field(firstEver, 'id'), 5), '-tune');
check('IT MADE A BASELINE TOO, WITHOUT BEING ASKED - one take, two directories',
	present(DIR + '/baseline/meta.json'), true);
check('and the baseline says it is one, in its own meta', metaOf('baseline').baseline, true);
check('so a router that has taken one snapshot has two', length(snap.list()), 2);
check('the baseline was taken for the reason the outer call was given',
	metaOf('baseline').reason, 'tune');
check('and it captured every one of the six packages', length(metaOf('baseline').packages), 6);
check('the snapshot beside it records the release that took it',
	metaOf(field(firstEver, 'id')).release, RELEASE);
check('and the config schema it was taken under', metaOf(field(firstEver, 'id')).schema, CONFIG_SCHEMA);
check('and it lists the packages that were captured, not the ones that were asked for',
	sprintf('%J', metaOf(field(firstEver, 'id')).packages), sprintf('%J', shape.PACKAGES));
check('the baseline sorts LAST even though it was taken in the same second',
	ids(), '[ "' + field(firstEver, 'id') + '", "baseline" ]');

// A bm_pppoe export carries the ISP password in cleartext, so the directory is
// the fence and the files are 0600 rather than whatever procd's umask allowed.
check('the snapshots directory is 0700, which is the only fence a cleartext ISP password has',
	field(store.stat(DIR), 'mode'), 0o700);
check('and each snapshot of its own is 0700 too',
	field(store.stat(DIR + '/baseline'), 'mode'), 0o700);
check('and the uci directory inside it',
	field(store.stat(DIR + '/baseline/uci'), 'mode'), 0o700);
check('a stored export is 0600', field(store.stat(DIR + '/baseline/uci/bm_pppoe.uci'), 'mode'), 0o600);
check('meta.json is 0600', field(store.stat(DIR + '/baseline/meta.json'), 'mode'), 0o600);
check('and so is rules.txt', field(store.stat(DIR + '/baseline/rules.txt'), 'mode'), 0o600);

let secondEver = snap.take('again');

check('a second take succeeds', secondEver.ok, true);
check('AND DOES NOT MAKE A SECOND BASELINE - three directories, not four', length(snap.list()), 3);
check('the baseline still records the reason the FIRST take gave it',
	metaOf('baseline').reason, 'tune');

// ------------------------------ two takes in one second (O79, closed at T38)
//
// The id was `sprintf('%d-%s', time(), slug(reason))` and nothing else, so two
// snapshots taken in the same second for the same reason were the same
// directory - and `mkdirp` answers true for a directory that is already there,
// so the second take did not fail: it wrote its `meta.json` and its `uci/`
// files OVER the first one's. `guard.arm()` reaches it, naming its snapshot
// after the verb being guarded, so two guarded writes a second apart from a
// script collide. What was destroyed is the OLDER of the two - the state
// further back, which is the one a person restoring is reaching for.
//
// DRIVEN AGAINST AN OCCUPIED NAME RATHER THAN AGAINST TWO REAL TAKES, because
// two real takes are only in the same second MOST of the time and a probe
// that is right most of the time is worse than none. Both the current second
// and the next one are occupied here, so the clock ticking between `time()`
// and `take()` changes nothing about what is asserted.

fresh();
armAll();

let second = time();

plant(second + '-collide', 111, 'the-original', [ 'network' ], 'first body');
plant((second + 1) + '-collide', 222, 'the-original-too', [ 'network' ], 'second body');

let dodged = snap.take('collide');

check('a take whose plain name is occupied still succeeds', dodged.ok, true);
check('AND DOES NOT REUSE THE OCCUPIED NAME', (field(dodged, 'id') == second + '-collide'), false);
check('nor the next second\'s, which is also occupied here',
	(field(dodged, 'id') == (second + 1) + '-collide'), false);
check('the name it took ends in an attempt number, so the epoch prefix and the slug are untouched',
	match(field(dodged, 'id'), /^[0-9]+-collide-[0-9]$/) ? true : false, true);
check('and it is a name a restore will accept', shape.validId(field(dodged, 'id')), true);

check('THE SNAPSHOT THAT WAS ALREADY THERE STILL HOLDS WHAT IT HELD - the whole point',
	metaOf(second + '-collide').reason, 'the-original');
check('down to the bytes of its stored export',
	fileAt(DIR + '/' + second + '-collide/uci/network.uci'), 'first body');
check('and so does the one beside it', metaOf((second + 1) + '-collide').reason, 'the-original-too');

// Four: the two planted, the one just taken, and the baseline this router had
// none of. Three of them would exist if the take had written over an occupied
// name, which is the arithmetic that makes this assertion say something.
check('four snapshots exist, not three', length(snap.list()), 4);

// ------------------------------------------- the baseline is not protected
//
// `remove()` refuses the baseline and `take(reason, {baseline:true})` is an
// exported spelling that writes straight over it. Driven here rather than
// argued about: the second call replaces the reason, replaces the bytes, and
// leaves the file of a package that has since stopped exporting behind with
// nothing in meta.json naming it.

fresh();
armAll();

let baseOne = snap.take('the-original', { baseline: true });

check('a caller may ask for a baseline outright', baseOne.ok, true);
check('and it lands at the one fixed id there is', field(baseOne, 'id'), 'baseline');
check('with bm_pppoe captured, because the pool exists today',
	type(snap.exported('baseline', 'bm_pppoe')), 'string');

bodies.bm_pppoe = '';
bodies.network = "package network\n\nconfig interface 'wan'\n";

let baseTwo = snap.take('the-overwrite', { baseline: true });

check('A SECOND BASELINE TAKE OVERWRITES THE FIRST - remove() refuses it and nothing else does',
	baseTwo.ok, true);
check('the way back to before any of this now records the LATER reason',
	metaOf('baseline').reason, 'the-overwrite');
check('and holds the router as it is now, not as it was before any of this',
	snap.exported('baseline', 'network'), "package network\n\nconfig interface 'wan'\n");
check('the package that stopped exporting is no longer named in meta.json',
	length(metaOf('baseline').packages), 5);
check('BUT ITS FILE FROM THE FIRST BASELINE IS STILL ON DISK, contradicting the meta beside it',
	type(snap.exported('baseline', 'bm_pppoe')), 'string');

// ------------------------------------------------ rules.txt and routes.txt
//
// D133: rendered from `api/rtnl` structures, never shelled out to `ip`. Read by
// a person after a restore and never restored, which is why a failure to write
// one does not fail a snapshot and why neither is in a bundle.

fresh();
armAll();
kernel.setRules([ { priority: 100, src: '10.0.0.0/24', table: 42, action: 1 } ]);
kernel.setRoutes([ { table: 254, dst: '', oif: 'eth0', gateway: '1.2.3.4', type: 1, scope: 0 } ]);

let diag = snap.take('diagnostics');

check('a fresh snapshot holds a rules.txt', present(DIR + '/' + field(diag, 'id') + '/rules.txt'), true);
check('and a routes.txt beside it', present(DIR + '/' + field(diag, 'id') + '/routes.txt'), true);
says('rules.txt names the renderer that made it, so nobody diffs it against real ip output',
	fileAt(DIR + '/' + field(diag, 'id') + '/rules.txt'),
	/rendered from netlink by bm.agent.model.rtnl_text/);
check('and it carries the rule netlink actually answered with',
	holds(fileAt(DIR + '/' + field(diag, 'id') + '/rules.txt'), "100:\tfrom 10.0.0.0/24 lookup 42"), true);
check('routes.txt carries the default route, with oif rendered as dev',
	holds(fileAt(DIR + '/' + field(diag, 'id') + '/routes.txt'), 'default via 1.2.3.4 dev eth0 table main'), true);

let stream = snap.bundle(field(diag, 'id'));

check('a whole snapshot bundles to a string', type(stream), 'string');
check('AND NEITHER DIAGNOSTIC FILE IS IN IT - a bundle is fed straight back to uci import',
	holds(stream, 'rendered from netlink'), false);
check('nor is a route line', holds(stream, 'dev eth0 table main'), false);
check('and nothing is wrapped around it either - no header, no comment',
	holds(stream, '#'), false);

fresh();
armAll();
kernel.setRulesReadable(false);
kernel.setRoutesReadable(false);

let blind = snap.take('netlink-down');

check('a netlink dump that did not come back does not fail the snapshot', blind.ok, true);
check('rules.txt is written anyway', present(DIR + '/' + field(blind, 'id') + '/rules.txt'), true);
says('AND IT SAYS NETLINK DID NOT ANSWER, which is not the same document as a router with no rules',
	fileAt(DIR + '/' + field(blind, 'id') + '/rules.txt'), /NETLINK DID NOT ANSWER/);
says('and routes.txt says it about the route dump',
	fileAt(DIR + '/' + field(blind, 'id') + '/routes.txt'), /NETLINK DID NOT ANSWER/);
check('so the file is a document and not an empty one',
	length(fileAt(DIR + '/' + field(blind, 'id') + '/rules.txt')) > 0, true);

// A DIAGNOSTIC WRITE THAT FAILED. The seams in `packages/ci/fakes/fs_faults.uc`
// arm by CALL and not by PATH, so the only way to fail one write and not the
// rest is to make the target itself impossible: a directory is planted where
// `rules.txt` belongs, `writeAtomic` renames its temporary onto that name, and
// the read-back finds a directory of size 0 where it wrote bytes. The path is
// predictable only for the baseline, which is why this rides the recursion.

fresh();
armAll();
store.mkdir(DIR + '/baseline/rules.txt', 0o700);

let stillOk = snap.take('rules-unwritable');

check('a rules.txt that would not write DOES NOT FAIL THE SNAPSHOT it was taken for',
	stillOk.ok, true);
says('and the failure is said out loud rather than discarded the way writefile\'s answer was',
	log.find(/rules.txt did not write/), /the snapshot itself is complete, since that file is never restored/);
check('the baseline it happened inside is a complete snapshot all the same',
	present(DIR + '/baseline/meta.json'), true);
check('and still lists its six packages', length(metaOf('baseline').packages), 6);

// --------------------------------------- a failed take leaves nothing behind
//
// Every failure road past the `mkdirp` removes the directory again. A
// half-written snapshot that `list()` can see is a snapshot `restore()` reads
// back as missing packages - and the guard armed on it would put every other
// package back and leave that one changed.

fresh();
armAll();
faults.arm('short', 0);

let unwritable = snap.take('will-not-write');

check('a take whose first export cannot be written is refused', isRefusal(unwritable), true);
says('by the slug a caller branches on, never by an English sentence',
	reasonOf(unwritable), /^write-failed$/);
says('with the sentence in detail, where a view and logread both find it',
	field(unwritable, 'detail'), /^cannot write the network export/);
check('naming the package that could not be written', field(unwritable, 'package'), 'network');
check('and the reason the disk gave for it', field(unwritable, 'why'), 'write-failed');
check('THE DIRECTORY IT HAD STARTED IS GONE - not empty, gone',
	length(store.lsdir(DIR, null)), 0);
check('so list() reports no snapshots rather than one that cannot be restored',
	length(snap.list()), 0);

faults.arm('short', null);

// AND THE SAME THING PARTWAY THROUGH, which is the shape that matters: one
// package already written into the directory when the next one is refused.

fresh();
armAll();

let keeper = snap.take('keeper');

check('a good take before the interesting one', keeper.ok, true);

store.resetCounters();
bodies.firewall = bigBody('firewall');

let halfway = snap.take('halfway');

check('A PACKAGE TOO BIG TO VOUCH FOR TAKES THE WHOLE SNAPSHOT DOWN', isRefusal(halfway), true);
says('named as an export this project refused, not as a router that did not answer',
	reasonOf(halfway), /^export-refused$/);
check('with the package that was refused', field(halfway, 'package'), 'firewall');
check('AND THE REASON uci_text GAVE FOR IT - too-large, the one that would have been skipped',
	field(halfway, 'why'), 'too-large');
says('and the sentence says what a snapshot missing a package would cost',
	field(halfway, 'detail'), /rollback that leaves that package changed/);
check('an export HAD already been written into that directory before it refused',
	store.writes() > 0, true);
check('and the half-written directory is gone - only the two good snapshots are left',
	sprintf('%J', store.lsdir(DIR, null)), '[ "' + field(keeper, 'id') + '", "baseline" ]');

// THE BASELINE'S OWN CREATION FAILING. The recursion runs first, so the outer
// call has made nothing of its own when it forwards the failure - and nothing
// of the inner call survives either.

fresh();

let nothing = snap.take('no-uci-here');

check('a router whose uci exported nothing at all is refused', isRefusal(nothing), true);
says('as nothing having been exported, which is a router problem and not an argument problem',
	reasonOf(nothing), /^nothing-exported$/);
says('with the question an operator should ask next',
	field(nothing, 'detail'), /is uci working on this router/);
check('THE OUTER CALL REPORTED THE BASELINE\'S FAILURE RATHER THAN CARRYING ON - nothing is on disk',
	length(store.lsdir(DIR, null)), 0);

// AND A STRAY FILE CALLED baseline DOES NOT BREAK SNAPSHOTTING. `exists` rather
// than `isDir` is the test on purpose: with `isDir` a plain file at that path
// would send every take down the recursion, fail the mkdirp inside it, and
// leave the router unable to take a snapshot at all.

fresh();
armAll();
store.seed(DIR + '/baseline', 'somebody put a file here');

let past = snap.take('stray-file');

check('a plain file called baseline does not send every take down the recursion', past.ok, true);
check('the router can still take a snapshot', tail(field(past, 'id'), 11), '-stray-file');
check('and the stray file was neither read nor written',
	fileAt(DIR + '/baseline'), 'somebody put a file here');
check('list() does not offer it as a snapshot, because it is not a directory',
	length(snap.list()), 1);

// ------------------------------------------------- an id on the path line
//
// The check is on the LINE THAT BUILDS THE PATH, because an id arrives from
// `ubus call bm.agent config_delete` and from `bmctl config restore` and both
// hand it straight through - and the LuCI app grants config_delete to a web
// session. Real content is planted at every key the concatenation would build,
// so a build with `pathOf` deleted hands back an object here instead of null.

fresh();
armAll();

let held = snap.take('held');

check('one good snapshot to be hostile around', held.ok, true);

store.mkdir('/etc/bm/state', 0o700);
store.seed('/etc/bm/state/guard.json', '{"armed":true}');

store.mkdir(DIR + '/../state', 0o700);
store.mkdir(DIR + '/../state/uci', 0o700);
store.seed(DIR + '/../state/meta.json', '{"id":"state","at":9,"reason":"not a snapshot","packages":["network"]}');
store.seed(DIR + '/../state/uci/network.uci', "package network\n\nconfig interface 'lan'\n");

store.mkdir(DIR + '/./baseline', 0o700);
store.mkdir(DIR + '/./baseline/uci', 0o700);
store.seed(DIR + '/./baseline/meta.json', '{"id":"baseline","at":8,"reason":"dot spelling","packages":["network"]}');
store.seed(DIR + '/./baseline/uci/network.uci', "package network\n\nconfig interface 'lan'\n");

store.mkdir(DIR + '/a', 0o700);
store.mkdir(DIR + '/a/b', 0o700);
store.mkdir(DIR + '/a/b/uci', 0o700);
store.seed(DIR + '/a/b/meta.json', '{"id":"b","at":7,"reason":"a slash","packages":["network"]}');

let id64 = '';

while (length(id64) < 64)
	id64 += 'a';

let id65 = id64 + 'a';

plant(id64, 6400, 'planted', [ 'network' ], "package network\n");
plant(id65, 6500, 'planted', [ 'network' ], "package network\n");

check('meta() will not read a snapshot out of ../state', snap.meta('../state'), null);
check('exported() will not read a package out of ../state', snap.exported('../state', 'network'), null);
check('bundle() will not build a uci import stream out of ../state', snap.bundle('../state'), null);
check('AND remove() REFUSES IT AT pathOf, not at rmdirTree\'s own .. fence - the slug says which',
	reasonOf(snap.remove('../state')), 'no-such-snapshot');
check('so the tree ../state names is still there afterwards',
	fileAt(DIR + '/../state/uci/network.uci'), "package network\n\nconfig interface 'lan'\n");
check('and the file outside the snapshot tree entirely is untouched',
	fileAt('/etc/bm/state/guard.json'), '{"armed":true}');

check('./baseline is not a name a snapshot may have, so meta() reads nothing for it',
	snap.meta('./baseline'), null);
check('and remove() refuses it as no such snapshot - the ID CHECK CATCHES IT, not the baseline test',
	reasonOf(snap.remove('./baseline')), 'no-such-snapshot');
check('the real baseline is still on disk after that spelling', present(DIR + '/baseline/meta.json'), true);
check('and the tree ./baseline names is untouched too', present(DIR + '/./baseline/meta.json'), true);

check('an id with a slash in it reads nothing', snap.meta('a/b'), null);
check('and deletes nothing', reasonOf(snap.remove('a/b')), 'no-such-snapshot');
check('the tree that slash names is still there', present(DIR + '/a/b/meta.json'), true);

check('a 64-character id is a name a snapshot may have, and its meta reads back',
	metaOf(id64).reason, 'planted');
check('a 65-character one is not, and nothing is read for it', snap.meta(id65), null);
check('nothing is exported out of it either', snap.exported(id65, 'network'), null);
check('and nothing is deleted for it', reasonOf(snap.remove(id65)), 'no-such-snapshot');
check('so the 65-character directory is still there', present(DIR + '/' + id65 + '/meta.json'), true);

check('an empty id reads nothing', snap.meta(''), null);
check('a null id reads nothing and does not raise', snap.meta(null), null);
check('an int id reads nothing and does not raise either', snap.meta(7), null);
check('bundle() of a null id is null', snap.bundle(null), null);
check('exported() of a null id is null', snap.exported(null, 'network'), null);
check('exported() will not read a package outside the six, whatever the id',
	snap.exported(field(held, 'id'), 'wireless'), null);
check('removing a null answers a refusal rather than raising',
	reasonOf(snap.remove(null)), 'no-such-snapshot');
check('and the refusal renders the id it was handed, so a reply key stays readable',
	field(snap.remove(null), 'id'), 'null');
check('removing an int is refused the same way', reasonOf(snap.remove(7)), 'no-such-snapshot');
check('AND THE SNAPSHOT THAT WAS THERE ALL ALONG SURVIVED EVERY ONE OF THOSE',
	present(DIR + '/' + field(held, 'id') + '/meta.json'), true);

// -------------------------------------------------- remove(), and the baseline

fresh();
armAll();

let doomed = snap.take('doomed');

check('removing a snapshot that is there answers ok', isOk(snap.remove(field(doomed, 'id'))), true);
check('AND THE DIRECTORY IS ACTUALLY GONE, not merely reported gone',
	present(DIR + '/' + field(doomed, 'id')), false);
check('with the stored export inside it',
	present(DIR + '/' + field(doomed, 'id') + '/uci/network.uci'), false);
check('and the list no longer offers it', ids(), '[ "baseline" ]');
check('removing it a second time is refused, because there is nothing there',
	reasonOf(snap.remove(field(doomed, 'id'))), 'no-such-snapshot');

check('THE BASELINE IS NEVER DELETED', reasonOf(snap.remove('baseline')), 'baseline-protected');
says('and the refusal says what it is for, in detail rather than in reason',
	field(snap.remove('baseline'), 'detail'), /the way back to how this router was before any of this/);
check('the baseline directory survived being asked for twice',
	present(DIR + '/baseline/meta.json'), true);

store.seed(DIR + '/loose-file', 'not a snapshot');

let loose = snap.remove('loose-file');

check('a plain file left in the snapshots directory is refused, not removed',
	reasonOf(loose), 'not-removable');
check('naming what the tree remover said about it', field(loose, 'why'), 'not-a-directory');
check('and the file is still there', fileAt(DIR + '/loose-file'), 'not a snapshot');

// --------------------------------------------------------- what list() shows

fresh();
plant('baseline', 9000, 'oldest job, newest stamp', [ 'network' ], "package network\n");
plant('1000-old', 1000, 'old', [ 'network' ], "package network\n");
plant('2000-new', 2000, 'new', [ 'network' ], "package network\n");

check('three snapshot directories read as three rows', length(snap.list()), 3);
check('NEWEST FIRST AND THE BASELINE LAST HOWEVER NEW IT IS',
	ids(), '[ "2000-new", "1000-old", "baseline" ]');
check('the baseline row is flagged as one', rowOf('baseline').baseline, true);
check('and an ordinary row is not', rowOf('2000-new').baseline, false);
check('a row carries the reason its meta.json recorded', rowOf('1000-old').reason, 'old');

// A row's size has to count the bytes of a file three levels down, because that
// is the tree the remover walks - a size that stopped short would have the
// pruner subtracting bytes the deletion did not free.
plant('3300-sized', 3300, 'sized', [], '');
store.seed(DIR + '/3300-sized/uci/network.uci', 'package network');

check('A ROW\'S SIZE COUNTS THE BYTES INSIDE uci/, three levels down',
	rowOf('3300-sized').size,
	length(fileAt(DIR + '/3300-sized/meta.json')) + length('package network'));

store.mkdir(DIR + '/3000-bad', 0o700);
store.seed(DIR + '/3000-bad/meta.json', '{not json');

check('a snapshot whose meta.json will not parse does not stop the others being listed',
	length(snap.list()), 5);
check('meta() answers null for it rather than raising', snap.meta('3000-bad'), null);
check('its row reads at 0, which is what the pruner takes as the oldest', rowOf('3000-bad').at, 0);
check('its reason reads unknown', rowOf('3000-bad').reason, 'unknown');
check('it names no packages', length(rowOf('3000-bad').packages), 0);
check('and no release', rowOf('3000-bad').release, '');
says('and the reader said the file would not parse rather than swallowing it',
	log.find(/will not parse/), /treating it as absent/);

fresh();
plant('baseline', 100, 'the way back', [ 'network' ], "package network\n");
store.mkdir(DIR + '/4000-nometa', 0o700);
store.mkdir(DIR + '/4000-nometa/uci', 0o700);

check('a snapshot directory with no meta.json at all is still a row', length(snap.list()), 2);
check('with schema 0', rowOf('4000-nometa').schema, 0);
check('no release', rowOf('4000-nometa').release, '');
check('and no packages, so a bundle of it is null', snap.bundle('4000-nometa'), null);

fresh();
plant('baseline', 100, 'the way back', [ 'network' ], "package network\n");
store.mkdir(DIR + '/.hand-made', 0o700);
store.seed(DIR + '/.hand-made/meta.json', '{"id":".hand-made","at":500,"reason":"by hand","packages":[]}');

check('a directory whose name is not one this project writes is not listed as a snapshot',
	ids(), '[ "baseline" ]');
check('AND NO LINE AN OPERATOR CAN READ SAYS IT WAS SKIPPED - the call is debug(), which is gated',
	log.count(/not a name this writes/), 0);

fresh();

check('a snapshots directory that would not open reports no snapshots', length(snap.list()), 0);
says('AND SAYS SO OUT LOUD, because the empty array there is a fold and not a fact',
	log.find(/would not open/), /reporting no snapshots rather than none being there/);

// ------------------------------------------------------------------ pruning
//
// The controller feeds the model's plan and deletes what it names; it must not
// re-derive the decision. What is asserted is which directories are actually
// gone from the store afterwards.

fresh();
armAll();
plant('baseline', 1, 'the way back', [ 'network' ], "package network\n");

for (let i = 0; i < 15; i++)
	plant(sprintf('%04d-manual', 1000 + i), 1000 + i, 'manual', [ 'network' ], "package network\n");

check('fifteen hand-taken snapshots and a baseline are sixteen rows before anything is taken',
	length(snap.list()), 16);

let sixteenth = snap.take('one-more');

check('the take that makes a sixteenth ordinary snapshot succeeds', sixteenth.ok, true);
check('AND THE DIRECTORY IS CUT BACK TO TEN ORDINARY SNAPSHOTS PLUS THE BASELINE',
	length(snap.list()), 11);
check('the oldest went', present(DIR + '/1000-manual'), false);
check('and the sixth oldest with it, which is exactly the count that had to go',
	present(DIR + '/1005-manual'), false);
check('the seventh oldest stayed', present(DIR + '/1006-manual'), true);
check('the newest hand-taken one was never in danger', present(DIR + '/1014-manual'), true);
check('THE BASELINE SURVIVES THE COUNT', present(DIR + '/baseline/meta.json'), true);
check('and the snapshot just taken is on disk', present(DIR + '/' + field(sixteenth, 'id') + '/meta.json'), true);
check('a pruned snapshot took its stored exports with it', present(DIR + '/1000-manual/uci/network.uci'), false);

// R20: guards prune in their own class, so a busy afternoon of auto-armed
// guards cannot evict the snapshot somebody took by hand.

fresh();
armAll();
plant('baseline', 1, 'the way back', [ 'network' ], "package network\n");
// `<epoch>-guard-<reason>`, which is what `bm/guard.uc` produces: the guard's
// mark is the FIRST SLUG SEGMENT AFTER THE EPOCH and not a `guard-` prefix, so
// a reimplementation that tested for a prefix would match none of these and R20
// would look implemented and do nothing (`agent/model/snapshot_meta.uc:168-185`).
// `slug` has already reduced `guard-tune_set` to `guard-tune-set` by the time it
// is a directory name, so the underscore spelling is not one a router writes.
plant('1000-guard-tune-set', 1000, 'guard-tune_set', [ 'network' ], "package network\n");
plant('1001-guard-b', 1001, 'guard-b', [ 'network' ], "package network\n");
plant('1002-guard-c', 1002, 'guard-c', [ 'network' ], "package network\n");
plant('1003-guard-d', 1003, 'guard-d', [ 'network' ], "package network\n");
plant('1004-guard', 1004, 'guard', [ 'network' ], "package network\n");
plant('2000-manual', 2000, 'manual', [ 'network' ], "package network\n");
plant('2001-manual', 2001, 'manual', [ 'network' ], "package network\n");
plant('2002-manual', 2002, 'manual', [ 'network' ], "package network\n");

let byHand = snap.take('by-hand');

check('a take with five guards and three hand-taken snapshots standing succeeds', byHand.ok, true);
check('R20: THE TWO OLDEST GUARDS GO, in a retention grouping of their own',
	present(DIR + '/1000-guard-tune-set'), false);
check('with the next oldest guard', present(DIR + '/1001-guard-b'), false);
check('three guards are kept, which is a grouping of their own', present(DIR + '/1002-guard-c'), true);
check('the bare epoch-guard spelling is kept as a guard too', present(DIR + '/1004-guard'), true);
check('AND NOT ONE HAND-TAKEN SNAPSHOT WAS EVICTED BY A GUARD', present(DIR + '/2000-manual'), true);
check('nor the next', present(DIR + '/2001-manual'), true);
check('nor the newest', present(DIR + '/2002-manual'), true);
check('the baseline survives the guard grouping as well as the ordinary one',
	present(DIR + '/baseline/meta.json'), true);
check('so eight snapshots are left, three guards and five that are not',
	length(snap.list()), 8);

// THE TOTAL THE CONTROLLER HANDS THE PLAN. A total of 0 - or one already
// reduced by the KEEP deletions - would evict nothing here, and the whole
// budget rule would be a branch nothing reaches. Two snapshots of 1114112 bytes
// each put the directory at roughly 2.23 MB against a 2 MB budget; one strike
// is enough to get under it, so exactly one goes, and it is the older.

fresh();
armAll();

let heavy = filler();

plant('baseline', 1, 'the way back', [ 'network' ], "package network\n");
plant('1000-big', 1000, 'big', [ 'network' ], heavy);
plant('2000-big', 2000, 'big', [ 'network' ], heavy);

check('a planted snapshot really does weigh over a megabyte', rowOf('2000-big').size > 1000000, true);

let overBudget = snap.take('over-budget');

check('the take that tips the directory over the budget still succeeds', overBudget.ok, true);
says('AND THE BUDGET SPENT THE OLDEST - which only happens if the WHOLE directory was measured and handed to the plan',
	log.find(/to stay under the size budget/),
	/pruning snapshot 1000-big to stay under the size budget/);
check('the oldest heavy snapshot is gone, bytes and all',
	present(DIR + '/1000-big/uci/network.uci'), false);
check('and only the oldest - one strike was enough to get under the budget',
	present(DIR + '/2000-big/uci/network.uci'), true);
check('THE BASELINE IS EXEMPT FROM THE BUDGET AS WELL AS FROM THE COUNT',
	present(DIR + '/baseline/meta.json'), true);
check('and the snapshot just taken is kept', present(DIR + '/' + field(overBudget, 'id') + '/meta.json'), true);

// ----------------------------------------------------------------- bundle()

fresh();
plant('baseline', 1, 'the way back', [ 'network' ], "package network\n");
store.mkdir(DIR + '/5000-bundle', 0o700);
store.mkdir(DIR + '/5000-bundle/uci', 0o700);
store.seed(DIR + '/5000-bundle/meta.json',
	'{"id":"5000-bundle","at":5000,"reason":"bundle","release":"2.5.0","schema":3,"packages":["network","firewall"],"baseline":false}');
store.seed(DIR + '/5000-bundle/uci/network.uci',
	"package network\n\nconfig interface 'lan'\n\toption proto 'dhcp'");
store.seed(DIR + '/5000-bundle/uci/firewall.uci',
	"package firewall\n\nconfig defaults\n\toption input 'ACCEPT'\n");

let joined = snap.bundle('5000-bundle');

check('the stored file really was written without a trailing newline, so this is the case that matters',
	tail(fileAt(DIR + '/5000-bundle/uci/network.uci'), 1), "'");
check('a bundle is the stored packages concatenated', type(joined), 'string');
says('in the order they were captured, network first', joined, /^package network/);
check('A TRUNCATED EXPORT DOES NOT RUN ITS LAST OPTION ONTO THE NEXT package LINE',
	holds(joined, "option proto 'dhcp'\npackage firewall"), true);
check('and the stream ends in a newline', tail(joined, 1), "\n");

store.mkdir(DIR + '/6000-empty', 0o700);
store.mkdir(DIR + '/6000-empty/uci', 0o700);
store.seed(DIR + '/6000-empty/meta.json',
	'{"id":"6000-empty","at":6000,"reason":"empty","packages":["network"],"baseline":false}');

check('a snapshot with nothing readable in it bundles to null, never to an empty string',
	snap.bundle('6000-empty'), null);
check('and one with no meta.json to read bundles to null too', snap.bundle('7000-absent'), null);

store.mkdir(DIR + '/8000-forged', 0o700);
store.mkdir(DIR + '/8000-forged/uci', 0o700);
store.seed(DIR + '/8000-forged/meta.json',
	'{"id":"8000-forged","at":8000,"reason":"forged","packages":["wireless"],"baseline":false}');
store.seed(DIR + '/8000-forged/uci/wireless.uci', "package wireless\n\nconfig wifi-iface\n");

check('A HAND-EDITED meta.json NAMING A SEVENTH PACKAGE BUNDLES NOTHING - the allowlist is on the read too',
	snap.bundle('8000-forged'), null);

// ----------------------------------------------------------- currentExport()

fresh();
armAll();

check('currentExport hands back what the router has right now',
	snap.currentExport('network'), body('network'));
check('and null for a package outside the six, before anything reaches a shell',
	snap.currentExport('wireless'), null);

bodies.firewall = '';

check('a package this router does not have is null, and never the empty string',
	snap.currentExport('firewall'), null);

bodies.network = bigBody('network');

check('A too-large CURRENT EXPORT IS FOLDED INTO null, which understates every diff against it',
	snap.currentExport('network'), null);
says('and the line in logread is the only warning a person gets',
	log.find(/current network export was refused/), /understate what would change/);

// ---------------------------------- the three answers, inside a real take()

fresh();
armAll();
bodies.bm_pppoe = '';

let noPool = snap.take('no-pool');

check('a package this router does not have does not fail a snapshot', noPool.ok, true);
check('IT IS SIMPLY NOT IN THE CAPTURE', sprintf('%J', field(noPool, 'packages')),
	'[ "network", "firewall", "dhcp", "bm_agent", "bm_wanbind" ]');
check('and no empty file was written where it would have gone',
	present(DIR + '/' + field(noPool, 'id') + '/uci/bm_pppoe.uci'), false);
check('meta.json records the five that were captured',
	length(metaOf(field(noPool, 'id')).packages), 5);
check('and nothing was logged for it - a router without bm_pppoe would say so on every snapshot',
	log.count(/exportPackage refused/), 0);

fresh();
armAll();
codes.dhcp = 1;
bodies.dhcp = 'uci: Entry not found\n';

let nonZero = snap.take('uci-failed');

check('A uci THAT ANSWERED NON-ZERO IS SKIPPED, and the snapshot is written without it',
	nonZero.ok, true);
check('so the capture is five packages and dhcp is not one of them',
	sprintf('%J', field(nonZero, 'packages')),
	'[ "network", "firewall", "bm_agent", "bm_pppoe", "bm_wanbind" ]');
check('and the snapshot holds no dhcp export at all',
	present(DIR + '/' + field(nonZero, 'id') + '/uci/dhcp.uci'), false);
says('the only record of it is the line api/uci_text wrote on the way past',
	log.find(/exportPackage refused/), /Entry not found/);

// --------------------------------------------- the allowlist is NOT an alias
//
// LAST, DELIBERATELY: this block pushes into every exported spelling of the
// six-name list, and every assertion after it would be reading a poisoned
// allowlist if any of them were the array `known()` tests against.
//
// THIS PROBE FOUND IT THE OTHER WAY. `PACKAGES` was the model's own array and
// `known()` read that array, so ONE `push(snapshot_meta.PACKAGES, 'wireless')`
// from anywhere in the process made `known('wireless')` true in every importer
// at once - and because T37 made a refused export fail the whole take, the
// router then could not take ANY snapshot, including the guard snapshot armed
// before every write. `api/uci_text.uc:24-32` had already solved exactly this
// and its header is the argument that was applied here.

fresh();
armAll();

let grown = snap.PACKAGES;

push(grown, 'wireless');
push(shape.PACKAGES, 'wireless');

check('pushing into the controller export does not teach the controller a seventh package',
	snap.known('wireless'), false);
check('nor into the model export - `known()` reads a private list neither of them is',
	shape.known('wireless'), false);
check('api/uci_text keeps its own six, so nothing outside them ever reaches a shell',
	uciText.known('wireless'), false);
check('the two exported arrays are not the same array either',
	length(snap.PACKAGES) == length(shape.PACKAGES), true);

let survived = snap.take('after-the-push');

check('AND THE ROUTER CAN STILL TAKE A SNAPSHOT - one push used to stop every one of them',
	field(survived, 'ok'), true);
check('covering the six the model really holds, and not a seventh',
	sprintf('%J', field(survived, 'packages')),
	'[ "network", "firewall", "dhcp", "bm_agent", "bm_pppoe", "bm_wanbind" ]');

report();
