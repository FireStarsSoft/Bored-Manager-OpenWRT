// `bm/agent/ctl/info.uc` - the version handshake every surface reads first -
// driven against the shared fakes through the two api doors it touches:
// `api/fs` (for `procSelfStatus`, and underneath `features`/`meta`/`guard` for
// the descriptor directory and the two state files) and `api/uci` (for the one
// `bm_agent.main` section). `bm.agent.ctl.features`, `bm.agent.ctl.meta` and
// `bm.agent.ctl.guard` are the real controllers on those same fakes, not
// doubles, so what is asserted below is the whole reply as a router would
// answer it.
//
// WHY THIS FILE IS WORTH ITS LENGTH. `info()` is the FIRST call every surface
// makes and the one they branch on: module 3.5.0 compares `apiVersion` against
// its own and falls back to driving the router over SSH on a mismatch, LuCI
// reads `guard` to decide whether to draw a countdown banner, and
// `packages/ci/probes/contract/baseline_2_5_0.uc:81-84` pins three of its keys
// into the 2.5.0 anchor. A key that changes name here is not a bug in one
// screen, it is a router the app stops driving.
//
// SO THE KEY SET IS ASSERTED AGAINST THE CONTRACT, NOT AGAINST THE CODE.
// The twelve names below were read off `packages/contract/bm.agent.json`'s
// `methods.info.reply` table and the three off `methods.stats.reply` - the
// same two tables rendered into `packages/docs/contract/bm-agent.md#info`
// and `#stats` - and NOT off the
// object literal at `bm/agent/ctl/info.uc:301-343`. A probe that reads the
// expected shape out of the subject agrees with any rename in it. A key
// MISSING is the worse half of that and is why the count is asserted too: a
// reply that lost `dataSchema` still passes every assertion written about the
// eleven that are left.
//
// THREE PLACES AN UNKNOWN COULD READ AS A FACT, and each is asserted from both
// sides:
//
//   `dataSchema`  `null` on a router nobody has stamped, and NEVER 0 - the one
//                 place a wrong answer makes the next `bmctl migrate` skip a
//                 step. Schema 0 IS a record, so the `0` case is asserted too:
//                 a `meta ? meta.schema : null` written as `meta.schema ? ...`
//                 makes the two one answer.
//   `enabled`     TRUE unless the option says no, because that is the shipped
//                 default (`packages/bm-agent/files/etc/config/bm_agent:9`).
//                 Every spelling in `bm/lib/uci_values.uc:32`'s negative list
//                 is asserted, including the two the legacy read BACKWARDS.
//   `features`    folded from `null` to `[]` on purpose, for wire
//                 compatibility. The fold is asserted so that a future edit
//                 letting the null escape goes red - and so is the `err` line
//                 underneath it, because the fold hides the ANSWER and must
//                 not hide the EVIDENCE.
//
// AND THE COST IS COUNTED, NOT ASSUMED. `packages/ci/fakes/uci.uc:102-113`
// says why: "`info()` opening five cursors to answer one question ... is
// perfectly correct and falls over at five hundred", and this is the call the
// app polls. The cursor count, the whole-package reads, the commits and the
// per-descriptor read count are all asserted for ONE `info()`. The last of
// those is how the double walk of the features directory below became a
// number instead of a suspicion.
//
// NO DOUBLE OF ANYTHING (`packages/docs/layers.md#anchor:own-double`): every
// seam takes the shared fake by the identifier it was imported under.

import * as ctl from 'bm.agent.ctl.info';
import * as features from 'bm.agent.ctl.features';
import * as apiFs from 'bm.api.fs';
import * as apiUci from 'bm.api.uci';
import * as apiUbus from 'bm.api.ubus';
import * as apiNetifd from 'bm.api.netifd';
import * as registry from 'registry';
import * as store from 'fs';
import * as uciStore from 'uci';
import * as fakeBus from 'ubus';
import * as log from 'bm.lib.log';

import { API_VERSION, CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

// Declared above every use: there is no hoisting, so a module-scope `const`
// below a function is an undeclared variable inside it.

/** The section `bm/agent/ctl/info.uc:78-79` names, and the package the fake
 * only knows about once something writes to it - which is what makes the
 * "no /etc/config/bm_agent at all" case below reachable, and why it is the
 * first thing asserted. */
const AGENT_PKG = 'bm_agent';
const AGENT_SEC = 'main';

const FEATURES = '/usr/share/bm/features';
const WANBIND = FEATURES + '/bm-wanbind.json';
const PPPOE = FEATURES + '/bm-pppoe-pool.json';

const META = '/etc/bm/state/meta.json';
const GUARD = '/etc/bm/state/guard.json';
const STATUS = '/proc/self/status';

const CONTRACTS = '/usr/share/bm/contract';

/** Where `CONTRACT_DIR + '/' + object + '.json'` LANDS for the traversal name
 * below. Seeded with something worth stealing so that "the refusal read
 * nothing" is proven by a read counter on a file that was really there, not by
 * there being no file. */
const TRAVERSAL = CONTRACTS + '/bm/../../etc/passwd.json';

/** The thirteen 2.5.0-and-T41 keys, sorted, off
 * `packages/contract/bm.agent.json`'s `methods.info.reply` - name, release,
 * apiVersion, schema, dataSchema, started, uptime, enabled, updateUrl,
 * features, provides, guard, and `interfaces`, which T41 added with the
 * netifd store behind it - PLUS the eight T42 adds: `contractRev`, `methods`,
 * `native`, `limits`, `backend`, `arch`, `guardPolicy` and `featuresRead`, off
 * `packages/docs/architecture.md`'s row for this file (this file's own
 * header, above `export function info`, names each one). The contract JSON
 * has not been regenerated for these eight yet - that is a separate task's
 * job - so unlike the thirteen above, these are read off the design text and
 * this file's own header rather than off `packages/contract/bm.agent.json`. */
const INFO_KEYS = 'apiVersion,arch,backend,contractRev,dataSchema,enabled,features,featuresRead,guard,guardPolicy,interfaces,limits,methods,name,native,provides,release,schema,started,updateUrl,uptime';

/** The three, sorted, off `methods.stats.reply`. */
const STATS_KEYS = 'rssKb,served,uptime';

/** `guard_status`'s armed shape, which `info().guard` nests whole - the
 * contract note at `packages/docs/contract/bm-agent.md#info` says so and
 * `bm/agent/ctl/guard.uc:177-219` builds it. */
const GUARD_KEYS = 'armed,armedAt,deadline,reason,remaining,snapshot';

// ------------------------------------------------------------------ helpers

/** One field, or null - so an assertion about a reply that came back null is
 * READ rather than a raise that stops every assertion after it. Reaching into
 * a null raises on this build. */
function field(value, key) {
	return (type(value) == 'object') ? value[key] : null;
}

/** An answer's keys, sorted, as one sentence: a key that appears or disappears
 * is then ONE wrong line naming both shapes, rather than a silence. */
function keyLine(value) {
	return (type(value) == 'object') ? join(',', sort(keys(value))) : 'NOT AN OBJECT';
}

/** The nth descriptor's own `name`, or null - same reason as `field`. */
function nameAt(list, i) {
	let all = (type(list) == 'array') ? list : [];

	return (i < length(all)) ? field(all[i], 'name') : null;
}

/** The nth descriptor's own `provides`, on the same terms. */
function capsAt(list, i) {
	let all = (type(list) == 'array') ? list : [];

	return (i < length(all)) ? field(all[i], 'provides') : null;
}

/** The capability list as one sentence, and a sentence that is NOT a list when
 * the answer was not an array - so a fold to `[]` cannot read here as "no
 * capabilities" either. */
function capLine(list) {
	return (type(list) == 'array') ? join(',', list) : 'NOT AN ARRAY';
}

/** `info().enabled` after writing `value` at `bm_agent.main.enabled`, or after
 * taking the option away when `value` is null.
 *
 * `set(..., '')` IS A DELETE IN LIBUCI (`ucode-src/lib/uci.c:964-965`, modelled at
 * `packages/ci/fakes/uci.uc:340-344`), so `option enabled ''` is a value this
 * fake cannot hold and no assertion below spells it. That is not a gap in the
 * probe: it is a value `/etc/config` cannot hold either, and `flag`'s
 * empty-string arm (`bm/lib/uci_values.uc:148`) is reached from this call site
 * only by a uci that answered `''` for an option it had - which is the road
 * `readOption`'s own header at `api/uci_cursor.uc:255-256` says does not
 * exist. */
function enabledWith(value) {
	let cur = uciStore.cursor();

	if (value === null)
		cur.delete(AGENT_PKG, AGENT_SEC, 'enabled');
	else
		cur.set(AGENT_PKG, AGENT_SEC, 'enabled', value);

	return field(ctl.info(), 'enabled');
}

log.capture();

// ------------------------------------------------------------- the attaches
//
// An unasserted attach is the single most common way a probe in this tree
// proves nothing. `api/fs.attach` and `api/uci.attach` both answer FALSE for a
// deps object they will not take and leave the module reading the real system
// (`bm/api/fs.uc:131-148`, `bm/api/uci.uc:80-108`), on which every path below
// is absent - so `features` would be null, `dataSchema` null, `enabled` true
// and half this file would pass for the wrong reason. Each attach is asserted
// twice: once for the boolean, and once for a read only the fake can answer.

check('the registry hands bm.api.fs the shared filesystem fake',
	registry.attach(apiFs, [ 'fs' ]).fs !== null, true);
check('and bm.api.fs TOOK it - the door bm.agent info reaches /proc, the feature descriptors and both state files through',
	apiFs.attach({ fs: store }), true);

check('the shared uci fake is attached to bm.api.uci, which is the door bm.agent info reads bm_agent.main through',
	apiUci.attach({ uci: uciStore }), true);

// T42's additions reach the bus twice: `arch` through `bm.api.board.info()`
// (`ubus call system info`) and `live()` through `bm.api.ubus.call('bm.agent',
// ...)`. Attached here, sandboxed, rather than left to whatever the real
// `ubus` C module does when nothing has claimed it - which on a machine that
// happens to run a real ubusd is a call this probe must never make.
check('the fake bus attaches to api/ubus, which arch and live() both reach through',
	apiUbus.attach({ ubus: fakeBus }), true);
check('and connects', apiUbus.connect(2), true);

store.wipe();
store.seed(STATUS, 'Name:\tucode\nVmRSS:\t4096 kB\n');

check('AND bm.api.fs READS THROUGH IT - a /proc/self/status seeded in the fake is the one stats() parses, which the real one on this build would not have',
	field(ctl.stats(), 'rssKb'), 4096);

// Seeded in a package that is NOT bm_agent, deliberately: the first assertion
// of the `enabled` block below is about a router with no /etc/config/bm_agent
// on it at all, and the fake only knows a package once something has written
// to it (`packages/ci/fakes/uci.uc:87-92`). Witnessing the uci attach through
// `bm_agent` would create the very file that case is about.
let seedCursor = uciStore.cursor();

seedCursor.set('network', 'lan', 'interface');
seedCursor.set('network', 'lan', 'proto', 'static');

check('AND bm.api.uci READS THROUGH IT - a section seeded in the shared fake is the one the api door answers with',
	field(apiUci.getAll('network', 'lan'), 'proto'), 'static');

check('a router that has answered no bus request has served nothing, and the counter starts there rather than at the first call',
	field(ctl.stats(), 'served'), 0);

// ============================================= the T42 additions (read-once)
//
// `contractRev` and `methods` are READ ONCE PER PROCESS AND CACHED
// (`bm/agent/ctl/info.uc`'s own header says so, right above `selfContract`),
// so this block has to run BEFORE ANY OTHER CALL into `ctl.info()` in this
// probe - the very next section makes the first one, at `let first =
// ctl.info()`, and whatever the contract file holds at THAT instant is what
// this whole process answers for the rest of its life. Seed one contract,
// read it, then seed a DIFFERENT one and prove the second read did not move.
//
// Three of the other six T42 keys are asserted here too, at their DEFAULT
// value: `native`/`backend` fail soft with no `bmfast.so` on this build for
// the whole of this probe's run (nothing here ever calls `apiFast.attach`),
// and `limits.dumpMax` reads a `bm_agent.main.dump_max` nothing has set YET -
// a later block ("limits.dumpMax") sets one and proves the OTHER half, that
// the key actually tracks it. `guardPolicy` and `featuresRead` are asserted
// where the option and the directory they read already have a reason to
// exist. `arch` gets its own three lines right below, because unlike the
// other seven it is read fresh on every call rather than cached, and both
// halves of that are worth pinning where the fixture is easy to seed and
// wipe without disturbing anything else this block already set up.

store.mkdir(CONTRACTS, 0o755);
store.seed(CONTRACTS + '/bm.agent.json',
	'{"object":"bm.agent","apiVersion":3,"contractRev":7,"methods":{"stats":{},"info":{},"contract":{}}}');

let capturedInfo = ctl.info();

check('contractRev is the int this router\'s generated contract carries, read on the FIRST bm.agent info this process ever answered',
	field(capturedInfo, 'contractRev'), 7);
check('methods is that same contract\'s method names, sorted rather than however the file happened to order them',
	join(',', field(capturedInfo, 'methods') ?? []), 'contract,info,stats');

store.seed(CONTRACTS + '/bm.agent.json',
	'{"object":"bm.agent","apiVersion":3,"contractRev":99,"methods":{"one":{}}}');

check('AND NEITHER MOVES - the contract is read once per process, so a second file landing on disk changes nothing this process has already answered',
	field(ctl.info(), 'contractRev'), 7);
check('methods holds the same list for the same reason',
	join(',', field(ctl.info(), 'methods') ?? []), 'contract,info,stats');

check('native is bm.api.fast.report(null), the same safe-to-wire shape reload() reports after a refresh',
	keyLine(field(capturedInfo, 'native')), 'abi,autoQualified,available,backend,compatible,features,profile,reason,rtnlSha256,rtnlVersion,ruleReason,rulesSafe');
check('and available is false, because this build carries no bmfast.so for it to find',
	field(field(capturedInfo, 'native'), 'available'), false);

check('limits carries exactly the three keys the design names',
	keyLine(field(capturedInfo, 'limits')), 'dumpMax,pageMax,replyBudget');
check('pageMax is the literal metrics.uc pages devices/interfaces with',
	field(field(capturedInfo, 'limits'), 'pageMax'), 500);
check('replyBudget is the literal metrics.uc measures a page against',
	field(field(capturedInfo, 'limits'), 'replyBudget'), 524288);
check('and dumpMax is the live ceiling off bm.api.netifd.dumpMax(null), unset here so it answers the module default',
	field(field(capturedInfo, 'limits'), 'dumpMax'), 1160);

check('backend is ucode on a build with no bmfast.so to prefer', field(capturedInfo, 'backend'), 'ucode');

// arch is bm.api.board.release().arch - DISTRIB_ARCH out of
// /etc/openwrt_release - and NOT bm.api.board.info(), which is ubus call
// system info and carries no architecture field at all.
check('arch is null when neither release file is on disk',
	field(capturedInfo, 'arch'), null);

store.seed('/etc/openwrt_release', "DISTRIB_ARCH='mipsel_24kc'\n");

check('and once /etc/openwrt_release names one, arch carries exactly what board.release() calls the field',
	field(ctl.info(), 'arch'), 'mipsel_24kc');

store.wipe();

check('and null again once the file is gone - arch is read fresh every call, unlike contractRev/methods above',
	field(ctl.info(), 'arch'), null);

// ================================================== the reply IS an interface
//
// Asserted against `packages/contract/bm.agent.json`, not against the object
// literal. The count is asserted beside the names because a MISSING key is the
// worse half: every other assertion in this file is written about a key it
// names, so a reply that quietly lost one goes unnoticed by all of them.

let first = ctl.info();

check('bm.agent info answers exactly the twenty-one keys the thirteen-key contract plus the eight T42 adds give it, by name and in no other spelling',
	keyLine(first), INFO_KEYS);
check('and exactly twenty-one of them, so a twenty-second key added here is one wrong line rather than a silent widening of a shipped interface',
	length(keys(first)), 21);

check('bm.agent info names the package it is', field(first, 'name'), 'bm-agent');
check('and the release it was built from, which is bm.version and not a string of its own',
	field(first, 'release'), RELEASE);
check('THE NUMBER THE MODULE FALLS BACK TO SSH OVER - apiVersion is bm.version.API_VERSION and nothing else',
	field(first, 'apiVersion'), API_VERSION);
check('schema is what this build understands, and it is CONFIG_SCHEMA',
	field(first, 'schema'), CONFIG_SCHEMA);
check('schema is an int and is NEVER null, which is the half of the pair dataSchema is allowed to be',
	type(field(first, 'schema')), 'int');
check('started is an int - the stamp a surface subtracts from', type(field(first, 'started')), 'int');
check('bm.agent infos uptime is an int', type(field(first, 'uptime')), 'int');
check('enabled is a bool and not the string uci handed over', type(field(first, 'enabled')), 'bool');
check('updateUrl is a string even when the router never set one', type(field(first, 'updateUrl')), 'string');
check('bm.agent infos features key is an array', type(field(first, 'features')), 'array');
check('and its provides key is an array', type(field(first, 'provides')), 'array');
check('and its guard key is an object', type(field(first, 'guard')), 'object');

// THE EIGHT T42 ADDS ARE HERE NOW, AND THE OLD "NOT-YET" CHECKS ABOVE THIS
// COMMENT ARE GONE - they used to assert `exists(first, 'methods') == false`
// and the same for `contractRev`/`guardPolicy`, which T42 makes false
// statements on purpose. `contractRev`/`methods`/`native`/`limits`/`backend`/
// `arch` already have their values pinned in the block above this section;
// what is new here is that they are PRESENT on `first` too (the cache read
// through a second, later call), plus the two this section had not reached
// yet.
check('contractRev is present and an int', type(field(first, 'contractRev')), 'int');
check('methods is present and an array', type(field(first, 'methods')), 'array');
check('native is present and an object', type(field(first, 'native')), 'object');
check('limits is present and an object', type(field(first, 'limits')), 'object');
check('backend is present and a string', type(field(first, 'backend')), 'string');
check('guardPolicy is a string - auto or off, never the armed-guard object guard already carries',
	type(field(first, 'guardPolicy')), 'string');
check('and it defaults to auto from 3.0.0, because nothing here has set bm_agent.main.guard yet',
	field(first, 'guardPolicy'), 'auto');
check('featuresRead is a bool', type(field(first, 'featuresRead')), 'bool');
check('and it is false here - no features directory exists at this point in the probe',
	field(first, 'featuresRead'), false);

let firstStats = ctl.stats();

check('bm.agent stats answers exactly the three keys the contract gives it', keyLine(firstStats), STATS_KEYS);
check('and exactly three, so a fourth counter added here is a change somebody makes on purpose',
	length(keys(firstStats)), 3);
check('served is stats key alone and is not carried in info - two doors reporting one counter is two numbers to keep in step',
	exists(first, 'served'), false);
check('and rssKb is stats alone as well', exists(first, 'rssKb'), false);
check('while stats carries no guard record - the countdown banner is infos business',
	exists(firstStats, 'guard'), false);

// ================================================================== enabled
//
// THE SHIPPED DEFAULT IS ON. `bm/agent/ctl/info.uc:216` reads this with
// `flag(value, true)` - the NEGATIVE list, "true unless it says no" - and
// deliberately not `api/uci.boolean`, which is the positive list and answers
// FALSE for an absent option (`bm/lib/uci_values.uc:172-179`). Reading it that
// way would report the agent as disabled on every router whose `bm_agent` has
// no `enabled` line - a hand-trimmed conffile, a section restored from an old
// snapshot - after which the module stops driving the agent and falls back to
// SSH. Both no-option roads are asserted, and so is every spelling of "no".

check('A ROUTER WITH NO /etc/config/bm_agent AT ALL REPORTS THE AGENT ENABLED, because the shipped default is on and an absent conffile is not a router saying stop',
	field(ctl.info(), 'enabled'), true);
check('and its updateUrl is the empty string rather than a null a caller would have to test for',
	field(ctl.info(), 'updateUrl'), '');

// The section exists now; the option still does not. A different fact from the
// one above and the same answer, which is the point - `getAll` folds "no
// package" and "no section" into one null (`api/uci_cursor.uc:250`) and the
// controller cannot tell them apart.
let makeSection = uciStore.cursor();

makeSection.set(AGENT_PKG, AGENT_SEC, 'agent');

check('a bm_agent.main section with no enabled option in it reports the agent ENABLED, which is the reading the negative list exists for',
	field(ctl.info(), 'enabled'), true);

check("option enabled '1' - what the shipped conffile says - is enabled", enabledWith('1'), true);
check("option enabled 'on' is enabled", enabledWith('on'), true);
check("option enabled 'true' is enabled", enabledWith('true'), true);
check("option enabled 'yes' is enabled", enabledWith('yes'), true);
check("option enabled '0' is the one thing the conffile comment tells an operator to write, and it stops the agent",
	enabledWith('0'), false);
check("option enabled 'no' is stopped", enabledWith('no'), false);
check("option enabled 'off' is stopped", enabledWith('off'), false);
check("option enabled 'false' is stopped", enabledWith('false'), false);
check("option enabled 'disabled' is stopped - a WIDENING over the four bm/agent.uc's negative list spelled, and every widening here is in the same direction",
	enabledWith('disabled'), false);
check("option enabled 'FALSE' is stopped, where the 2.5.0 reading answered ENABLED because it never folded case",
	enabledWith('FALSE'), false);
check("option enabled ' 0 ' is stopped, where the 2.5.0 reading answered ENABLED because it never trimmed",
	enabledWith(' 0 '), false);
check("option enabled 'Off' is stopped too, by the same fold", enabledWith('Off'), false);
check("option enabled 'banana' is ENABLED - nothing in it says no, which is the whole difference between flag() and uciBoolean()",
	enabledWith('banana'), true);
check('a uci LIST where an option was expected reports enabled, because a list is not a string and the fallback is the default',
	enabledWith([ '0', '0' ]), true);

check('taking the enabled option away again puts the router back to the default rather than leaving the last value behind',
	enabledWith(null), true);

// ============================================================ guardPolicy
//
// `bm_agent.main.guard` - the `auto`/`off` SWITCH `bm.api.guard.policy()`
// reads - and NOT the armed-guard RECORD `info().guard` already carries above
// (`/etc/bm/state/guard.json`, a different file entirely). The section this
// probe is inside already exists by this point, so this is the first place in
// the file it is safe to set an option on it without disturbing the "no
// /etc/config/bm_agent at all" case earlier.

let guardPolicyCursor = uciStore.cursor();

guardPolicyCursor.set(AGENT_PKG, AGENT_SEC, 'guard', 'off');

check('guardPolicy reads off the switch, not the armed-guard record info().guard carries',
	field(ctl.info(), 'guardPolicy'), 'off');

guardPolicyCursor.delete(AGENT_PKG, AGENT_SEC, 'guard');

check('and back to auto once the option is taken away - auto is the 3.0.0 default, not a router that refused',
	field(ctl.info(), 'guardPolicy'), 'auto');

// -------------------------------------------------------------- limits.dumpMax
//
// The early T42 block above pins the MODULE DEFAULT (1160, unset). This pins
// the OTHER half - that `limits.dumpMax` actually tracks `bm_agent.main.
// dump_max` rather than always answering that default - which only a router
// that HAS set the option can prove. `info.uc`'s `config()` now resolves this
// itself and hands `bm.api.netifd.dumpMax` an override instead of calling it
// with `null` (see that function's docstring for why), so this also proves
// the OTHER half of THAT change: an override handed over by one caller must
// not change what the SAME function answers a DIFFERENT caller who still
// passes `null` - `dumpMax` holds no cache and no state between calls, and
// this is the assertion that would catch it if a future edit gave it one.

guardPolicyCursor.set(AGENT_PKG, AGENT_SEC, 'dump_max', '250');

check('limits.dumpMax follows bm_agent.main.dump_max once a router has set one',
	field(field(ctl.info(), 'limits'), 'dumpMax'), 250);
check('AND A DIFFERENT CALLER PASSING null STILL READS THE SAME ROUTER - info()\'s override does not leak into or cache on bm.api.netifd.dumpMax itself',
	apiNetifd.dumpMax(null), 250);

guardPolicyCursor.delete(AGENT_PKG, AGENT_SEC, 'dump_max');

check('and back to the module default once the option is taken away',
	field(field(ctl.info(), 'limits'), 'dumpMax'), 1160);
check('which is the same default a caller who passes null straight through gets',
	apiNetifd.dumpMax(null), 1160);

// ================================================================ updateUrl

let urlCursor = uciStore.cursor();

urlCursor.set(AGENT_PKG, AGENT_SEC, 'update_url', 'https://example.invalid/bm-packages.json');

check('the update_url option reaches the reply under the key the contract spells, updateUrl',
	field(ctl.info(), 'updateUrl'), 'https://example.invalid/bm-packages.json');

urlCursor.set(AGENT_PKG, AGENT_SEC, 'update_url', '  https://example.invalid/spaced.json  ');

check('AND IT IS TRIMMED - a hand-edited option with a space in front used to be fetched with the space welded on, which bm.update would fail on',
	field(ctl.info(), 'updateUrl'), 'https://example.invalid/spaced.json');

urlCursor.set(AGENT_PKG, AGENT_SEC, 'update_url', [ 'https://a.invalid/x', 'https://b.invalid/y' ]);

check('a uci list where the URL should be answers the empty string rather than an array on the wire, which is the same default a router with no option gets',
	field(ctl.info(), 'updateUrl'), '');

urlCursor.set(AGENT_PKG, AGENT_SEC, 'update_url', 'https://example.invalid/bm-packages.json');

// A uci that would not open AT ALL - `cursor()` answering nothing, which is
// the one road out of `api/uci_cursor.open` that is always an error and never
// an absence (`bm/api/uci_cursor.uc:187-209`).
log.capture();
uciStore.fault('cursor', true);

let unreadable = ctl.info();

uciStore.fault('cursor', false);

check('A ROUTER WHOSE /etc/config WOULD NOT OPEN AT ALL STILL REPORTS THE AGENT ENABLED - api/uci folds "unread" and "absent" into one null and the default is on, so this is the one place in the reply where an unknown reads as a fact',
	field(unreadable, 'enabled'), true);
check('and its updateUrl reads as the empty string, indistinguishable from a router that simply never set one',
	field(unreadable, 'updateUrl'), '');
says('the only trace of it is the api door saying the cursor answered nothing',
	log.find(/could not be opened/), /answered nothing/);

// =============================================================== dataSchema
//
// THE REFUTE RULE AT THE ONE PLACE A WRONG ANSWER COSTS SOMETHING. `bmctl
// migrate` reads this to decide which steps to run; `null` means "nobody has
// stamped this router" and `0` means "stamped, at schema 0". A `meta.schema()`
// written as `meta.schema ? meta.schema : null` makes those one answer and the
// next migration skips a step against data nothing converted.

store.wipe();
store.seed(STATUS, 'VmRSS:\t4096 kB\n');

check('dataSchema is NULL on a fresh router - never 0, which would say the disk had been stamped at schema 0',
	field(ctl.info(), 'dataSchema'), null);
check('and schema beside it is still the number this build understands, so the pair says "stamped at nothing, understands N"',
	field(ctl.info(), 'schema'), CONFIG_SCHEMA);

store.seed(META, '{"schema":0,"release":"2.0.0","firstSeen":1600000000,"stampedAt":1600000000}');

check('A ROUTER STAMPED AT SCHEMA 0 ANSWERS 0 AND NOT NULL - schema 0 IS a record, and folding it back to null would re-run a chain that has already run',
	field(ctl.info(), 'dataSchema'), 0);
check('and it is an int, not the bool a truthiness test would leave behind',
	type(field(ctl.info(), 'dataSchema')), 'int');

store.seed(META, '{"schema":2,"release":"2.4.1","firstSeen":1600000000,"stampedAt":1600000100}');

check('a stamped router carries the number that is on the disk, which is the half of the pair that can disagree with the build',
	field(ctl.info(), 'dataSchema'), 2);

store.seed(META, '{"schema":"2","release":"2.4.1"}');

check('a stamp whose schema is not an int reads as never stamped, because the controller under this will not hand out a record it cannot read',
	field(ctl.info(), 'dataSchema'), null);

// ====================================================== features and provides
//
// THE FOLD IS THE SUBJECT HERE, not the directory. `features.list()` and
// `features.provides()` answer `null` for a directory that would not open -
// asserted next door in `packages/ci/probes/agent/ctl_features_meta.uc` - and
// `bm/agent/ctl/info.uc:145-147` turns that into `[]` on the way onto the
// wire, deliberately, because both keys are declared `array` in the contract
// and `packages/ci/probes/contract/baseline_2_5_0.uc:84` calls `length()` on
// one of them. Both halves are asserted: that the fold happens, and that the
// door underneath still answers null - so an edit that moves the fold DOWN a
// layer, or lets the null escape UP one, is a wrong line either way.

store.wipe();
log.capture();

let unread = ctl.info();

check('THE DOOR UNDERNEATH STILL SAYS "NOT READ" - features.list() answers null for a directory that would not open, and this probe would be proving nothing about the fold if it did not',
	features.list(), null);
check('and the capability fold propagates that null rather than inventing a router that can do nothing',
	capLine(features.capabilities(features.list())), 'NOT AN ARRAY');
check('as does provides(), which is that fold over its own read', capLine(features.provides()), 'NOT AN ARRAY');
check('but bm.agent info carries an ARRAY for features, because array is what the contract declares and length() is what the 2.5.0 baseline calls on it',
	type(field(unread, 'features')), 'array');
check('an empty one, which is where "this agent could not read what else is installed" becomes "nothing else is installed"',
	length(field(unread, 'features')), 0);
check('and an array for provides on the same terms - the key the module branches on to decide whether to offer binding at all',
	capLine(field(unread, 'provides')), '');
check('featuresRead is false here - the "not read" fact the array fold above hides from the wire',
	field(unread, 'featuresRead'), false);

says('THE FOLD HIDES THE ANSWER AND NOT THE EVIDENCE - the api doors error line is still written where an operator will find it',
	log.find(/bm_tree.features/), /not saying what it has/);

// COUNTED, AND THE NUMBER IS ONE. This probe found it at TWO: `info()` called
// `featureList()` and `featureProvides()`, each its own `bm_tree.features()`,
// so one reply walked the directory twice and wrote the api door's error line
// twice for one failure - on a call the app and LuCI both poll, and against
// `bm/agent/ctl/features.uc`'s own paragraph saying two lines in `logread` for
// one failure is what `bm/api/fs_write.uc:39-43` declines to do. The fold is
// now `features.capabilities(list)` over a list `info()` already holds.
// A fresh capture, so the number is what ONE reply costs and not what this
// file has accumulated.
log.capture();
ctl.info();

check('ONE bm.agent info WRITES THE UNREADABLE-DIRECTORY LINE ONCE, because features and provides come from one walk of it',
	log.count(/not saying what it has/), 1);

store.mkdir(FEATURES, 0o755);

check('a features directory that IS there and holds nothing answers an empty array through the same key - the fold makes this reply identical to the unreadable one above',
	length(field(ctl.info(), 'features')), 0);
check('and the door underneath now says [] rather than null, which is the fact the fold destroyed',
	type(features.list()), 'array');
check('AND featuresRead FLIPS TO TRUE once the directory lists, even empty - "nothing else is installed" is now a fact, not a fold hiding an unknown',
	field(ctl.info(), 'featuresRead'), true);

// `routing` BEFORE `binding`, deliberately out of order: `info()` now hands
// the SAME array to both keys - `features: unreadAsEmpty(installed)` and
// `provides: unreadAsEmpty(featureCapabilities(installed))`
// (`bm/agent/ctl/info.uc:336-337`) - and `sort()` is in place and hands back
// the array it was given (`ucode-src/lib.c:1555`, `:1566`). A fold that sorted
// its INPUT rather than its own `out` would therefore reorder what a package
// said about itself, in the same reply, and every already-sorted fixture in
// this tree would have agreed with it.
store.seed(WANBIND, '{"name":"bm-wanbind","version":"1.4.0","ubus":"bm.wanbind","apiVersion":3,"provides":["routing","binding"]}');
store.seed(PPPOE, '{"name":"bm-pppoe-pool","version":"1.3.0","ubus":"bm.pppoe","apiVersion":3,"provides":["binding","pool"]}');

let installed = ctl.info();

check('two installed packages reach bm.agent info as two descriptors', length(field(installed, 'features')), 2);
check('ordered by the name each package gives itself rather than by the file name it was dropped in as',
	nameAt(field(installed, 'features'), 0), 'bm-pppoe-pool');
check('the capability set is flat, sorted and deduped - a capability two packages claim reaches the module once',
	capLine(field(installed, 'provides')), 'binding,pool,routing');
check('AND NO DESCRIPTORS OWN provides WAS SORTED ON THE WAY THROUGH - the fold sorts the array it built, never the one it was handed, so a package still says what it said',
	capLine(capsAt(field(installed, 'features'), 1)), 'routing,binding');

store.resetCounters();
ctl.info();

check('ONE bm.agent info READS EVERY FEATURE DESCRIPTOR ONCE - and the two keys therefore describe the same instant, where two walks could put a package installed between them in one list and not the other',
	store.reads(WANBIND), 1);
check('and the second descriptor once as well, so the saving is per file and not a one-off',
	store.reads(PPPOE), 1);

// ==================================================================== guard
//
// LuCI reads this nested record to decide whether to draw a countdown banner -
// `bm/agent/ctl/guard.uc:206-208` names the three surfaces that render it - so
// what matters here is that `info()` carries the record itself and not an
// empty object standing where one should be.

store.wipe();
store.mkdir(FEATURES, 0o755);

check('with nothing armed the guard record is the one-key "no" and not an empty object',
	keyLine(field(ctl.info(), 'guard')), 'armed');
check('and the guard nested in bm.agent info says so in a bool, not in a string a page would have to parse',
	field(field(ctl.info(), 'guard'), 'armed'), false);

let now = time();

store.seed(GUARD, sprintf('{"snapshot":"2026-09-10T12-00-00-guard","reason":"update apply","armedAt":%d,"deadline":%d}',
	now, now + 600));

let armed = field(ctl.info(), 'guard');

check('A GUARD RECORD PLANTED ON THE DISK REACHES bm.agent info WHOLE - LuCI reads this and nothing else to decide whether a countdown is running',
	keyLine(armed), GUARD_KEYS);
check('the guard nested in bm.agent info is armed', field(armed, 'armed'), true);
check('and names the snapshot a confirm-or-expire would go back to',
	field(armed, 'snapshot'), '2026-09-10T12-00-00-guard');
check('and why it was armed, which is the sentence a banner prints', field(armed, 'reason'), 'update apply');
check('the deadline is the int the record carried', field(armed, 'deadline'), now + 600);
check('and remaining is counted from now rather than stored, so a reply read a minute later is not a minute stale',
	(field(armed, 'remaining') > 0 && field(armed, 'remaining') <= 600), true);

store.seed(GUARD, sprintf('{"snapshot":"overdue","reason":"update apply","armedAt":%d,"deadline":%d}', now - 900, now - 300));

check('an OVERDUE guard is still armed rather than quietly forgotten - nothing prunes the record on its deadline',
	field(field(ctl.info(), 'guard'), 'armed'), true);
check('and its remaining goes negative, which is the state a surface shows as restoring rather than as a countdown that has gone strange',
	(field(field(ctl.info(), 'guard'), 'remaining') < 0), true);

store.seed(GUARD, '{"snapshot":"half","reason":"update apply"}');

check('a guard record with no deadline in it is not a guard - a half-written record must not draw a banner nothing will ever take down',
	keyLine(field(ctl.info(), 'guard')), 'armed');

store.seed(GUARD, '{"armed":true,"deadl');

check('and neither is one a power cut truncated', field(field(ctl.info(), 'guard'), 'armed'), false);

// ==================================================================== rssKb
//
// `-1` RATHER THAN 0 IS THE WHOLE REASON THE FUNCTION HAS A SPECIAL VALUE:
// a caller has to be able to tell "no memory used" from "nobody asked".
// `packages/docs/contract/bm-agent.md#stats` documents the -1 by name, so it is
// not free to become a null either.

store.wipe();

check('rssKb is -1 when /proc/self/status did not answer at all', field(ctl.stats(), 'rssKb'), -1);
check('AND NOT 0, which would read as a daemon using no memory rather than as a question nobody could answer',
	(field(ctl.stats(), 'rssKb') == 0), false);
check('and not null either, because the contract types it int and a surface subtracts from it',
	type(field(ctl.stats(), 'rssKb')), 'int');

store.seed(STATUS, 'Name:\tucode\nVmRSS:\t4096 kB\n');
check('a VmRSS written with a tab is parsed, which is how the kernel writes it', field(ctl.stats(), 'rssKb'), 4096);

store.seed(STATUS, 'VmRSS:     8192 kB\n');
check('and one written with spaces is parsed too', field(ctl.stats(), 'rssKb'), 8192);

// PINNED AS THE REPAIR, and it was pinned as the divergence until T38. There
// was a second parser of this one file in this package - `bm/agent/ctl/
// info.uc` carried `bm/agent.uc:64`'s unanchored, suffix-free pattern while
// `api/proc.selfRss()` anchored the field and demanded the ` kB` the kernel
// always writes - and this assertion held the disagreement still (O80). O80
// is closed: the controller calls `selfRss()` and folds `null` to -1, so
// text `/proc` does not produce is now "not read" rather than a number.
store.seed(STATUS, 'VmRSS:\t4096\n');
check('a VmRSS with no kB suffix is -1, because the one parser left is the api one and the kernel always writes the suffix',
	field(ctl.stats(), 'rssKb'), -1);

store.seed(STATUS, 'VmRSS:\t kB\n');
check('a VmRSS line with no number in it is -1 rather than 0', field(ctl.stats(), 'rssKb'), -1);

store.seed(STATUS, 'Name:\tucode\nVmSize:\t9000 kB\n');
check('a status file with no VmRSS line at all is -1', field(ctl.stats(), 'rssKb'), -1);

// PINNED AS THE REPAIR, and it too was pinned as a defect until T38 - by the
// prediction that "the guard that would close it is one `type()` test". That
// is the test, and it arrived as a side effect of closing O80 rather than on
// its own: `int()` of a digit run past int64 is NaN, a DOUBLE and not an int
// (`ucode-src/lib.c:1031-1046`, ERANGE; asserted at
// `packages/ci/probes/lib-values.uc:63-65`), `api/proc.selfRss()` hands that double back, and the
// controller's fold asks `type(kb) == 'int'` before believing it. The
// contract types this key `int` and it is now an int on every road.
store.seed(STATUS, 'VmRSS:\t99999999999999999999 kB\n');

let absurd = field(ctl.stats(), 'rssKb');

check('a VmRSS past int64 is -1, the value this reply already uses for a number nobody could read',
	absurd, -1);
check('and its type is int, which is what the contract promises', type(absurd), 'int');

// PINNED AS THE REPAIR, the third of the three O80 closed at once. The
// controller's pattern was unanchored, so the FIRST `VmRSS:` anywhere in the
// file won - including one inside another field's VALUE, which would have
// been reported as this daemon's memory use. `api/proc.selfRss` anchors with
// `(^|\n)` (`bm/api/proc.uc:727`) and is now the only parser.
store.seed(STATUS, 'Name:\tVmRSS:\t1\nVmRSS:\t4096 kB\n');

check('an earlier line that merely CONTAINS VmRSS: does not win over the real field, because the api pattern is anchored to the start of a line',
	field(ctl.stats(), 'rssKb'), 4096);

// ============================================================ served/serve()
//
// The counter is bumped from OUTSIDE, by the ubus wrapper and by nothing else,
// because a caller reaching these functions directly - bmctl, another module
// in this package - is not a request the router served. `view -> ctl` is an
// allowed edge and `ctl -> view` is refused
// (`packages/docs/layers.md#table:edges` against `#anchor:absent-pairs`), so the value sits here
// and the view reaches in.

store.wipe();
store.seed(STATUS, 'VmRSS:\t4096 kB\n');

check('AFTER EVERY info() AND stats() THIS PROBE HAS MADE, served IS STILL 0 - reading the counters is not a request the router served, and a bump anywhere in info() or stats() would have shown up here',
	field(ctl.stats(), 'served'), 0);

check('serve() answers the new total, so a view may log or assert on it without a second call into stats()',
	ctl.serve(), 1);
check('and a second bump counts up rather than replacing', ctl.serve(), 2);
check('stats().served reports exactly what the view bumped', field(ctl.stats(), 'served'), 2);

ctl.info();
ctl.info();
ctl.stats();

check('and three more reads of the two verbs did not move it - the number answers one question however it is asked',
	field(ctl.stats(), 'served'), 2);
check('there is no reset: serve() only ever counts up, so two callers cannot disagree about what was put back',
	ctl.serve(), 3);

// ============================================================= uptime/started

let before = ctl.info();

check('started is the module-load stamp and does not move between calls', field(ctl.info(), 'started'), field(before, 'started'));
check('uptime is never negative at the door the contract describes', (field(before, 'uptime') >= 0), true);
check('and two calls a moment apart do not go backwards',
	(field(ctl.info(), 'uptime') >= field(before, 'uptime')), true);

let drift = time() - (field(before, 'started') + field(before, 'uptime'));

check('started plus uptime is now, which is the invariant a surface renders a countdown from',
	(drift >= 0 && drift <= 2), true);
check('stats() counts from the same STARTED info() does - the gap between the two is the seconds between the calls, never a whole uptime',
	((ctl.stats().uptime - ctl.info().uptime) <= 1), true);

// ================================================================= contract()
//
// THREE ANSWERS, HANDED THROUGH UNCHANGED: the parsed object, a refusal with a
// slug for a name that is not a ubus object name, and `null` for a well-formed
// name this router does not carry. The argument arrives from a bus call, so
// the third of those is the one the pattern at `bm/api/bm_tree.uc:213` exists
// for.

store.wipe();
store.mkdir(CONTRACTS, 0o755);
store.seed(CONTRACTS + '/bm.agent.json', '{"object":"bm.agent","apiVersion":3,"contractRev":2,"methods":{"info":{}}}');
log.capture();

check('a ubus object this router carries answers its generated contract, parsed', field(ctl.contract('bm.agent'), 'object'), 'bm.agent');
check('with the revision a caller compares', field(ctl.contract('bm.agent'), 'contractRev'), 2);

check('A WELL-FORMED NAME WITH NO FILE ANSWERS null - this router does not carry that object, which is a different sentence from a contract that says nothing',
	ctl.contract('bm.wanbind'), null);
check('and specifically NOT {}, which a view would render as a feature with no methods',
	(type(ctl.contract('bm.wanbind')) == 'object'), false);

store.seed(CONTRACTS + '/bm.pppoe.json', '{"object":"bm.ppp');

check('a contract file a power cut truncated also answers null, because api/fs.readJson treats what will not parse as absent',
	ctl.contract('bm.pppoe'), null);
says('and THAT one leaves a line behind, which is the only thing telling it apart from the object that is simply not installed',
	log.find(/bm.pppoe.json will not parse/), /treating it as absent/);

// ------------------------------------------------ the names that are refused

log.capture();
store.resetCounters();
store.seed(TRAVERSAL, 'root:x:0:0:root:/root:/bin/ash');

let traversal = ctl.contract('bm/../../etc/passwd');

check('a contract name with a path in it is REFUSED, not looked up - the argument reaches this from a bus call',
	isRefusal(traversal), true);
says('and the refusal carries the slug a caller branches on, not an English sentence',
	reasonOf(traversal), /^bad-object-name$/);
check('the refusal names what it would not take, which is the key a view needs to say anything useful',
	field(traversal, 'object'), '"bm/../../etc/passwd"');
check('AND THE TRAVERSAL READ NOTHING OFF THE STORE - the file the concatenation would have landed on was there, and was never opened',
	store.reads(TRAVERSAL), 0);
says('with one line in logread naming the argument', log.find(/bm_tree.contract refused/), /is not a ubus object name/);

let doubleDot = ctl.contract('bm..wanbind');

check('an empty label between two dots is refused as well - bm..wanbind is not a ubus object name',
	isRefusal(doubleDot), true);
says('by the same slug, because it is the same finding arrived at by a different spelling',
	reasonOf(doubleDot), /^bad-object-name$/);

let empty = ctl.contract('');

check('contract("") is refused rather than turned into a path that is just .json', isRefusal(empty), true);
says('with the same slug the two malformed names earned', reasonOf(empty), /^bad-object-name$/);

let intArg = ctl.contract(7);

check('an int where a name was expected is refused rather than coerced - match() coerces its subject, so the type test one layer down is what stops this',
	isRefusal(intArg), true);
check('and the refusal quotes what actually arrived, so a view can print what the caller sent',
	field(intArg, 'object'), '7');

let nothing = ctl.contract(null);

check('and contract(null) is refused too - there is no "all contracts" road, deliberately',
	isRefusal(nothing), true);
says('by the same slug as every other non-name', reasonOf(nothing), /^bad-object-name$/);

check('a refusal is the three-key envelope bm.lib.errors builds and nothing invented here',
	keyLine(traversal), 'object,ok,reason');
check('and its ok is a bool false, which is what isRefusal actually tests', field(traversal, 'ok'), false);

// ====================================================== what one call COSTS
//
// `packages/ci/fakes/uci.uc:102-113`: "info() opening five cursors to answer
// one question ... is perfectly correct and falls over at five hundred". This
// is the call the app polls, so the cost is a number here rather than a
// sentence in a header. `bm/agent/ctl/info.uc:178-227`'s `config()` promises
// ONE read and no cursor of its own; that promise is unchanged.
//
// A GATE RUN CAUGHT THIS PROBE ASSERTING THE WRONG THING HERE ONCE ALREADY.
// The first cut of this section pinned `conversions()` at 1, reasoned from
// `bm.api.uci`'s low-level `get(pkg,sec,opt)` fake method - which does not
// convert. But `bm.api.uci.get()` (what `bm.api.netifd.dumpMax` and
// `bm.api.guard.policy()` both called) is `readOption`
// (`api/uci_cursor.uc:262-277`), and `readOption` does not reach that method
// at all: it calls `readSection(pkg,sec)` underneath, which is `get_all`
// under another name - A WHOLE SECOND CONVERSION OF THE SAME SECTION, not the
// cheap single-field lookup its name suggested. The gate read `got:3` and was
// right; this comment was wrong, and `bm/agent/ctl/info.uc`'s `config()` now
// folds `limits.dumpMax`'s resolution into the ONE section it already reads
// (see that function's own docstring) rather than calling `dumpMax(null)`.
//
// SO THE COUNT IS TWO, NOT ONE AND NOT THREE. `config()` opens one
// (`getAll`, `dumpMax` folded in for free); `guardPolicy` still opens its
// own, because `bm.api.guard.policy()` has no pure interpreter this file may
// call instead of the whole function, and `bm/api/guard.uc` is not this work
// package's file to add one to (see the call site's own comment in
// `info.uc`). `native` costs nothing here either - `bm.api.fast`'s cache was
// warmed once, for the whole life of this process, by the very first
// `ctl.info()` this probe ever made (the T42 additions block, above) and
// nothing between there and here has called `fast.refresh()` to drop it.

store.wipe();
store.mkdir(FEATURES, 0o755);
store.seed(STATUS, 'VmRSS:\t4096 kB\n');

uciStore.resetCounters();
store.resetCounters();

ctl.info();

check('one bm.agent info now opens TWO uci cursors - config() (dumpMax folded in) and guardPolicy, which could not be',
	uciStore.opened(), 2);
check('and neither reads the whole package, so a bm_agent with a thousand sections still costs the same',
	uciStore.packageReads(), 0);
check('converting the section TWICE - once for config(), once for guardPolicy - not the once T37 promised, and not three',
	uciStore.conversions(), 2);
check('every cursor opened is opened with no flags at all, so nothing here turns strict parsing off for the whole tree',
	uciStore.lastFlags(), null);
check('and bm.agent info commits nothing, on any package', uciStore.commitsAll(), 0);
check('info() does not read /proc/self/status - rssKb belongs to stats and a poll of info must not pay for it',
	store.reads(STATUS), 0);

ctl.stats();

check('while stats() reads /proc/self/status exactly once per call', store.reads(STATUS), 1);

store.resetCounters();
ctl.info();
ctl.stats();
ctl.contract('bm.agent');

check('info, stats and contract are read verbs and between them write not one byte to the store',
	store.writes(), 0);

// ------------------------------------ the thirteenth key: interfaces (T41)
//
// §5.2's `info` row asks for `interfaces:{complete, auditing}` and T37's
// header deferred it here. What is asserted is BOTH halves: that the key is
// there, and that reading it starts nothing - `info` on a router whose daemon
// never ran must not subscribe, fill or arm anything, so the honest answer on
// this probe (which has no netifd at all) is `complete:false` with no sweep
// to report.

let reply = ctl.info();

check('info carries the interface store fact', type(reply.interfaces), 'object');
check('AND SAYS THE STORE IS NOT COMPLETE, because nothing has filled it here',
	reply.interfaces.complete, false);
check('with no sweep to report, because no audit was armed either',
	reply.interfaces.auditing, null);
check('and reading it started nothing - still not one byte written',
	store.writes(), 0);

// =================================================================== reload()
//
// Re-reads `bm_agent`, refreshes the native handshake, and re-arms the
// store's audit - the three actions §5.2's row promises, each proven by its
// own assertion rather than by trusting the return shape alone. Both options
// this section sets are given KNOWN values first, rather than trusted from
// whatever an earlier section left the section holding, so this block reads
// the same whether or not something upstream of it changes.
//
// PLACED LAST, DELIBERATELY. `reload()` calls `bm.agent.ctl.iface_store.
// rearm()`, which ARMS the store's auditor - the one thing the "interfaces
// (T41)" block just above depends on NOT having happened yet
// (`reply.interfaces.auditing` is only `null` while `auditor === null`). Two
// sections that must run in that order are easier to keep in that order than
// to keep independent of it, so this one runs after both.

let reloadCursor = uciStore.cursor();

reloadCursor.set(AGENT_PKG, AGENT_SEC, 'enabled', '1');
reloadCursor.set(AGENT_PKG, AGENT_SEC, 'update_url', 'https://example.invalid/reload-1.json');

let firstReload = ctl.reload();

check('reload answers exactly the five keys the design names',
	keyLine(firstReload), 'audit,enabled,native,ok,updateUrl');
check('ok is true', field(firstReload, 'ok'), true);
check('enabled reflects the section as it stands right now', field(firstReload, 'enabled'), true);
check('and updateUrl does too', field(firstReload, 'updateUrl'), 'https://example.invalid/reload-1.json');
check('native is the same safe report shape info() carries',
	keyLine(field(firstReload, 'native')), 'abi,autoQualified,available,backend,compatible,features,profile,reason,rtnlSha256,rtnlVersion,ruleReason,rulesSafe');
check('audit is the auditor\'s own {done,total} progress',
	keyLine(field(firstReload, 'audit')), 'done,total');
check('total is 1 - this probe seeded exactly one network interface section, back where bm.api.uci was first attached',
	field(field(firstReload, 'audit'), 'total'), 1);

reloadCursor.set(AGENT_PKG, AGENT_SEC, 'enabled', '0');
reloadCursor.set(AGENT_PKG, AGENT_SEC, 'update_url', 'https://example.invalid/reload-2.json');

let secondReload = ctl.reload();

check('AND IT RE-READS - a second reload answers what the section says NOW, not what the first call saw',
	field(secondReload, 'enabled'), false);
check('updateUrl moves the same way', field(secondReload, 'updateUrl'), 'https://example.invalid/reload-2.json');
check('calling reload again RE-POINTS the same auditor rather than losing its place - still nothing new to sweep',
	field(field(secondReload, 'audit'), 'total'), 1);

// Now that this store carries an auditor, `info().interfaces.auditing` would
// no longer read `null` if anything above this line called `info()` again -
// which is exactly why the T41 block stays above this one and not below it.
check('and info().interfaces.auditing now reports it, proving reload really did reach the store',
	type(field(ctl.info(), 'interfaces').auditing), 'object');

// ====================================================================== live()
//
// `bmctl`'s own door onto a RUNNING daemon (O82) - null before anything is on
// the bus, the daemon's own object once one answers, and a refusal for any
// name that is not info or stats, before the call is ever made.

check('live(info) answers null before any daemon is on the bus - a router with no bm.agent object at all',
	ctl.live('info'), null);
check('live(config_restore) is refused outright - only info and stats are read off a live daemon',
	ctl.live('config_restore'), null);

fakeBus.addObject('bm.agent', {
	info: { args: {}, call: function(req) {
		return { name: 'bm-agent', release: 'live-fixture', apiVersion: 99 };
	} }
});

check('live(info) answers the running daemon\'s own object once one is published on the bus',
	sprintf('%J', ctl.live('info')), sprintf('%J', { name: 'bm-agent', release: 'live-fixture', apiVersion: 99 }));
check('live(config_restore) is STILL refused, even with a bm.agent object on the bus - the name is checked before the call is made',
	ctl.live('config_restore'), null);

report();
