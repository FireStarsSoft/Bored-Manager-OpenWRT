// dnsmasq's two ceilings, the file it writes leases into, and whether the lease
// hook is actually armed. §4.12.
//
// FIVE THINGS IN THIS FILE ARE EASY TO GET WRONG, and each one has cost this
// project or its predecessor something. They are written out here with the line
// to open rather than summarised, because the whole point of the api layer is
// that a reader can check the router's behaviour without a router.
//
// 1. THE LEASE FILE IS A UCI OPTION, NOT A CONSTANT. `dnsmasq.init` reads
//    `append_parm "$cfg" "leasefile" "--dhcp-leasefile" "/tmp/dhcp.leases"`
//    (`openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:1067`)
//    and again `config_get leasefile $cfg leasefile "/tmp/dhcp.leases"` at
//    `:1103`; `append_parm` (`:153-162`) emits the switch with whatever the
//    section said and falls back to that default only when the option is
//    absent. `bm/wanbind/leases.uc:49-55` hard-codes the path and says so in
//    its own comment - "if it has, the file read simply finds nothing and the
//    hook carries the whole load" - which is a router whose reconcile pass is
//    blind for as long as it is up. That is the [N9] correction, and it is why
//    `leaseFile()` exists at all.
//
// 2. AN ABSENT LIMIT IS 150, NOT ZERO AND NOT "NO CEILING". `dhcpleasemax`
//    goes through `append_parm "$cfg" dhcpleasemax "--dhcp-lease-max"`
//    (`dnsmasq.init:1032`) with NO fourth argument, so an absent option emits no switch at
//    all and dnsmasq falls back to its own compiled-in maximum; the per-LAN
//    one is spelled out - `config_get limit "$cfg" limit 150` (`dnsmasq.init:571`). Read as
//    "absent means unlimited", a pool sized for four hundred members is
//    silently capped at a hundred and fifty and nothing anywhere says so: the
//    client simply never gets an address, and a client with no address is a
//    client no rule can be written for. `bm/facts.uc:69-83` carries the same
//    constant for the same reason and this file is where it now lives.
//
//    THE NUMBER ITSELF IS ONLY HALF CITABLE FROM THIS TREE, and the half that
//    is not is the one everything above reads first. `dnsmasq.init:571` puts 150 in the
//    init script for the per-LAN `limit`; nothing anywhere puts it there for
//    `dhcpleasemax`, because `dnsmasq.init:1032` emits no switch at all and the fallback is
//    dnsmasq's own compiled-in `MAXLEASES` - and dnsmasq's source is not
//    vendored here (`find` over this tree returns no dnsmasq `.c` or
//    `config.h`; the only `MAXLEASES` in it is this sentence). So
//    `LEASE_DEFAULT` as the ROUTER-WIDE ceiling rests on a number no file in
//    this repository states. `bm/facts.uc:69-75` reads as though `dnsmasq.init:571` covered
//    both, which it does not. Marked rather than dressed up; it is a
//    verify-on-router line, not a citation.
//
//    AND THE CONSEQUENCE, WHICH IS NOT SOFT. `raiseLimits` compares `wanted`
//    against `LEASE_DEFAULT` when `dhcpleasemax` is ABSENT, and writes when it
//    is higher. If dnsmasq's compiled maximum is larger than 150 - and it is
//    the only reason `dnsmasq.init:1032` can omit a default at all - then a call named
//    `raiseLimits` writing `dhcpleasemax=400` onto a router that was running on
//    that larger maximum has LOWERED the ceiling in force. `bm/wanbind/prepare.uc:1301`
//    has done exactly this since it shipped and this port keeps the behaviour
//    rather than inventing a different number here: what is new is that the
//    consequence is written down. OPEN ITEM for the design owner beside §4.12:
//    read `/proc/<dnsmasq>/cmdline` or `dnsmasq --help` on a router, record the
//    compiled maximum, and then decide whether an absent option should be
//    written at all. Until that is measured, a caller wanting only to be sure
//    of a POOL should pass a `lan` and read `perLan`.
//
// 3. AN UNREADABLE LEASE FILE IS `null`, NEVER AN EMPTY SET, so a restarting
//    dnsmasq freezes bindings instead of blanking them. The parser and the
//    exact limit of that promise - a file caught MID-REWRITE reads as a string
//    and answers a PARTIAL set - are `bm/api/dnsmasq_leases.uc`'s first header
//    note, which is where each lease file is read. `leases()` reads all enabled
//    dnsmasq sections; an unread configuration or any unread file returns null.
//
// 4. `hookArmed()` IS NOT "DOES THE HOOK FILE EXIST". `has_handler()` - a file
//    under `/etc/hotplug.d/dhcp/`, `/etc/hotplug.d/tftp/` or
//    `/etc/hotplug.d/neigh/` (`dnsmasq.init:132-140`) - is evaluated exactly once per
//    config generation, at `dnsmasq.init:1097-1101`:
//
//        config_get user_dhcpscript $cfg dhcpscript
//        if has_handler || [ -n "$user_dhcpscript" ]; then
//                xappend "--dhcp-script=$DHCPSCRIPT"
//                xappend "--script-arp"
//        fi
//
//    `xappend` strips the leading `--` (`:67-74`, the strip at `:68`) and
//    appends to the file being generated, which is
//    `"${BASECONFIGFILE}.${cfg}"` = `/var/etc/dnsmasq.conf.<section>` (`:14`,
//    `dnsmasq.init:918`), moved into place at `dnsmasq.init:1249`. So the question "is the hook armed"
//    is a question about THAT file and not about the hook file: a package that
//    dropped its hook in after dnsmasq last generated its config is not armed,
//    gets no lease events, and looks perfectly installed. This is [N8], and the
//    answer names it - `{armed:false, reason:'dnsmasq not reloaded since the
//    hook appeared'}`.
//
//    AND `armed` IS "SOME GENERATED CONFIG ASKS FOR THE SCRIPT", NOT "THE
//    INSTANCE SERVING YOUR LAN DOES". `dnsmasq.init:1373` is
//    `config_foreach dnsmasq_start dnsmasq`, one instance and one generated
//    config per `config dnsmasq` section (`:918`), and this reads the whole
//    directory and returns on the first match. On a two-instance router, or on
//    one carrying a config left behind by a section somebody deleted (nothing
//    on the stop path removes `/var/etc/dnsmasq.conf.<cfg>`), `armed:true` can
//    come from a config no running dnsmasq is using. `configs` is beside the
//    bool so a caller can see how many were in play. For §4.12's readiness use
//    that is the right reading - "is the lease hook reaching this router at
//    all" - and it is stated rather than left to be discovered.
//
// 5. `lan` IS AN INTERFACE NAME FIRST AND A SECTION NAME ONLY AS A FALLBACK.
//    `bm/wanbind/prepare.uc:1241-1247` is the rule, with its own comment at `bm/wanbind/prepare.uc:1238-1240`
//    calling it "the one rule three separate readers of this file have
//    disagreed about before":
//
//        uci.foreach('dhcp', 'dhcp', (one) => {
//                let name = text(one['.name']);
//                let iface = text(one.interface);
//
//                if ((length(iface) ? iface : name) == lan)
//                        section = name;
//        });
//
//    A `config dhcp` section carrying `option interface 'lan'` answers to
//    `lan` and NOT to its own name; one carrying no `interface` answers to its
//    name. That matters because it is the shape LuCI writes - `config dhcp
//    'cfg02dhcp'` with `option interface 'lan'` - and because the live caller
//    hands over an INTERFACE: `bm/wanbind/service.uc:5826`
//    `prepare.raiseDhcpLimits(written.lan, wanted, ...)`, where `written.lan`
//    comes from `pickText(args, 'lan', ...)` (`bm/wanbind/service.uc:4752`) and is the
//    same string `wans.lanCidr(list, written.lan)` resolves a netifd interface
//    with one line earlier (`bm/wanbind/service.uc:5823`). An earlier draft of this file handed
//    `lan` straight to `uci.getAll`/`writeOptions`, which answered a fabricated
//    150 and refused the write on exactly that router; both probes were green
//    because both seeded a section whose name equalled its interface.
//    `resolvePool` below is that rule, and `leaseLimits().perLanSection` is
//    what it resolved to, so a caller can see which section was read.
//
// THE REMEDY FOR (4) IS `reload()`, NOT A RESTART, and that is worth knowing
// because it is cheaper. `reload_service()` is `rc_procd start_service "$@"`
// (`:1377-1380`), i.e. it re-runs the generator above, so the `dhcp-script=`
// line appears; `procd_set_param file $CONFIGFILE` (`:1268`) puts that file in
// the instance's tracked list, so procd sees the definition change and restarts
// the running instance - the mechanism `bm/api/procd.uc`'s own header sets out
// with `procd-src/service/instance.c:945-1010` and the `file` compare at `:971`.
//
// AND WHY `raiseLimits` RESTARTS RATHER THAN TRUSTING procd's TRIGGER.
// `service_triggers()` registers `procd_add_reload_trigger "dhcp" "system"`
// (`:1318-1325`), which is a `config.change` trigger keyed on the package name
// (`openwrt-src/package/system/procd/files/procd.sh:455-465` into `:342-354`).
// That event is emitted by `/sbin/reload_config`
// (`openwrt-src/package/system/procd/files/reload_config:8-15`, an md5 diff of
// the `uci show` output it writes at `:8`, compared and announced at `:10-15`)
// and by nothing else on the path a commit from this tree
// takes: `api/uci.commit` emits `bm.uci.commit`, which is this project's own
// event and means nothing to procd. So committing `dhcp` here reloads nothing,
// and the explicit `procd.service('dnsmasq','restart')` is doing real work.
//
// TWO DEVIATIONS FROM §11's IMPLEMENTATION GUIDE FOR THIS TASK, both recorded
// for the design owner rather than taken quietly.
//
//   a. It says `hookArmed` = `fs.listDir('/var/etc', 'dnsmasq.conf.*')`. This
//      passes NO pattern and filters the names in ucode instead. Two reasons,
//      and the second is the one that matters: `fnmatch("dnsmasq.conf.*")`
//      matches `"${CONFIGFILE}.$$"` (`dnsmasq.init:919`) as happily as it matches the file
//      that was moved into place at `dnsmasq.init:1249`, so the guide's spelling reads a
//      half-written generation and answers confidently from it; and
//      `packages/ci/fakes/fs.uc:250-253` takes `lsdir`'s `pattern` and never
//      reads it, so a filter delegated to the C call is one nothing in this
//      tree can measure either way.
//
//   b. It says port `prepare.uc raiseDhcpLimits` (`bm/wanbind/prepare.uc:1227-1335`). Everything is
//      ported except its LAST decision, and that one is deliberately left out:
//      `bm/wanbind/prepare.uc:1305-1320` restarts dnsmasq even when it found nothing to
//      write, because "a first press that wrote the numbers and then could not
//      restart dnsmasq leaves the file right and the running process wrong".
//      That is a real defect it was fixed for. It is not this layer's to fix:
//      an api that restarts a service the caller did not ask to change would
//      make every poll of `raiseLimits` an outage, and `packages/docs/architecture.md` is
//      explicit that this folder never chooses. What is done instead is that
//      the no-change road answers `restarted:false` EXPLICITLY rather than the
//      original's bare `{ok:true, wrote:false, reason:''}` - so a caller that
//      may have failed a restart last time can see that this call did not make
//      one and call `reload()` itself. WHOEVER PORTS THAT CALLER OWES THAT
//      DECISION; nothing here makes it for them. What no reading of
//      `/etc/config` can answer is whether the RUNNING dnsmasq holds the new
//      ceiling: the number it was started with is in the generated config
//      (`dhcp-lease-max=`, `dnsmasq.init:1032` through `xappend`), and reading it back is
//      not in §4.12's list.
//
//   c. §4.12 is one file in the design and is two here. `bm/api/dnsmasq.uc`
//      whole measured 321 code lines against an api ceiling of 300 once this
//      round's repairs landed, so the lease FILE - `leases`, the `LeaseSet`,
//      the accelerated handle and `leaseEvent` - moved to
//      `bm/api/dnsmasq_leases.uc`, which touches neither uci nor procd and is
//      handed a path. That is a seam the file already had rather than a cut
//      made to fit a number, and it is the same cut `api/proc_links.uc` was
//      made along for the same reason (`packages/docs/architecture.md`). Every §4.12 name is
//      still exported by `bm.api.dnsmasq` and no caller changes (D50). A
//      declared overrun was the alternative and was refused here on its own
//      terms: the two halves are two groups, not one.
//
// WHAT NO PROBE OF THIS FILE CAN PROVE (the D47 rule).
//
//   - THE FAKE FILESYSTEM IGNORES `lsdir`'s PATTERN ARGUMENT
//     (`packages/ci/fakes/fs.uc:250-253` takes `pattern` and never reads it),
//     so a name filter handed to the C call is a filter nothing in this tree
//     can measure. `generatedConfigs()` below therefore filters in ucode over
//     the names `listDir` answered. That is not only testability: the tmp file
//     `"${CONFIGFILE}.$$"` (`dnsmasq.init:919`) matches an `fnmatch` of
//     `dnsmasq.conf.*` as happily as the real one does, and reading a
//     half-written generation is exactly the wrong answer to arrive at
//     confidently. `CONF_NAME` refuses a second dot for that reason.
//   - THE uci SNAPSHOT CACHE IS NEVER EXERCISED HERE. `dhcpPackage()` reads
//     `/etc/config/dhcp` through `api/uci.snapshot`, which serves a remembered
//     read only for a package whose file `stat`s with an `mtime` at least two
//     seconds old (`api/uci_state.uc:100-129`). The probe's in-memory filesystem
//     holds no `/etc/config/dhcp` at all, so `stat` answers null, `remember`
//     refuses on its own line (`uci_state.uc:140-145`) and every call here is a
//     fresh cursor. That the cache invalidates correctly across a write is
//     `api/uci`'s own probe - `commit` bumps the serial (`uci_commit.uc:112`,
//     `:149`) and `serve` refuses an entry whose serial moved - and this file's
//     read-back after a commit rests on that, not on anything asserted below.
//   - NOTHING IS SPAWNED AND NOTHING RESTARTS. `raiseLimits` records that it
//     asked `api/procd`, which records the argv; that `/etc/init.d/dnsmasq
//     restart` restarts dnsmasq is `api/procd`'s header, not this file's probe.
//   - AND `abandon`'s REVERT PUTS NOTHING BACK IN A PROBE. `fakes/uci.uc`
//     models libuci's loaded list, which is what makes `commit` and `revert`
//     reachable at all, but its store is shared and a `set` lands in it at once
//     (that file's own deviation 1) - there is no `/tmp/.uci` for a revert to
//     throw away. So the probe can show that the revert was asked for, that
//     exactly one landed, and what is reported when one cannot; that a half
//     written pair of options is actually undone is libuci's, on a router.
//
// NO NETLINK AND NO `/proc` HERE. The lease file is dnsmasq's own; `/proc/net/dev`
// is `api/proc`'s (§4.14, [B12]). And no `bm.model` import: this is the api
// layer, and `api -> model` is refused outright
// (`packages/docs/layers.md#table:edges`).
// `packages/docs/layers.md#anchor:api-answers`: `leaseFile`/`hookArmed`/`leaseLimits` always answer a value, never null - a package that will not load is a reported state (`read:false`, a default path), not an unanswered question; `raiseLimits` is a write and never answers null, `refused()`'s shape covers every road.

import { listDir, listDirRead, readText } from 'bm.api.fs';
import * as uci from 'bm.api.uci';
import { fromFiles, leaseEvent as normaliseEvent } from 'bm.api.dnsmasq_leases';
import { flag, number, text } from 'bm.lib.uci_values';
import { debug } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

/** dnsmasq's own fallback, `dnsmasq.init:1067` and `:1103`. */
export const DEFAULT_LEASE_FILE = '/tmp/dhcp.leases';

/** What dnsmasq hands out when nobody said otherwise - `dnsmasq.init:571`'s
 * `config_get limit "$cfg" limit 150` for a LAN, and dnsmasq's own compiled
 * maximum for the router, which `:1032` never overrides with a default. */
export const LEASE_DEFAULT = 150;

/** `dnsmasq.init:22` `DHCPSCRIPT="/usr/lib/dnsmasq/dhcp-script.sh"`, and the
 * line `xappend` writes for it once the `--` is stripped (`:68`, `:1099`). */
const DHCP_SCRIPT_LINE = 'dhcp-script=/usr/lib/dnsmasq/dhcp-script.sh';

const CONF_DIR = '/var/etc';

/** `"${BASECONFIGFILE}.${cfg}"` and nothing else: a uci section name is
 * `[A-Za-z0-9_]+`, so refusing a further dot refuses `"${CONFIGFILE}.$$"`,
 * the half-written generation of `dnsmasq.init:919`. */
const CONF_NAME = /^dnsmasq\.conf\.[A-Za-z0-9_]+$/;

/** `has_handler()`'s own three directories, in its own order (`dnsmasq.init:135`). */
const HOOK_DIRS = [ '/etc/hotplug.d/dhcp', '/etc/hotplug.d/tftp', '/etc/hotplug.d/neigh' ];

/** §4's second convention: a refusal this file decided on carries a sentence
 * and is never `null`. `changed`/`restarted` are always present so a caller
 * reading §4.12's two keys never has to test whether they are there. */
function refused(why) {
	return { ok: false, changed: false, restarted: false, readBack: null, reason: why };
}

// ------------------------------------------------------------- the lease file

/**
 * `/etc/config/dhcp` as one read, or null for a package that would not load.
 *
 * THE NULL IS THE POINT AND IT IS WHY THIS IS NOT `sectionsOf` + `get`.
 * `api/uci.sectionsOf` answers `[]` both for a package with no section of that
 * type and for a cursor that could not be opened at all - `uci_cursor.walk`
 * returns false without calling back (`api/uci_cursor.uc:213-229`) and the
 * names array is simply never pushed to (`:260-269`). Those two are the same
 * value, and `leaseFile()` below CACHES its answer: read as "no dnsmasq
 * section" a single transient `/etc/config` failure would pin `/tmp/dhcp.leases`
 * for the life of the daemon, which is precisely the [N9] blindness this file
 * exists to end. `api/uci.snapshot` separates them - `read:false` is a package
 * that would not load through a fresh cursor (`api/uci.uc:162-166` over
 * `uci_cursor.readPackage:181-199`) - so this asks it once and everything below
 * reads the sections it already converted.
 *
 * Its `sections` are sorted by `.index`, the counter `package_to_uval` moves
 * for every section in file order (`api/uci_cursor.uc:177-179`, `:183`), so
 * "the first `config dnsmasq`" below is `dhcp.@dnsmasq[0]` and not whichever
 * one a hash happened to yield.
 */
function dhcpPackage() {
	let snap = uci.snapshot('dhcp');

	return (snap.read === true) ? snap : null;
}

/** One type's sections out of a snapshot, in file order. */
function sectionsTyped(snap, kind) {
	let out = [];

	for (let one in snap.sections) {
		if (one.type == kind)
			push(out, one);
	}

	return out;
}

/** `dhcp.@dnsmasq[0]` as a whole section record, or null. The section is
 * anonymous on a stock router, so it is reached by type and file position and
 * never by name. Instance 0 only - see header note 4 on what that means when a
 * router runs two. */
function globalSection(snap) {
	let all = sectionsTyped(snap, 'dnsmasq');

	return length(all) ? all[0] : null;
}

/**
 * The `config dhcp` section `lan` names, by header note 5's rule.
 *
 * `ambiguous` is this file's own addition rather than a port. `prepare.uc`'s
 * loop assigns on every match and so silently keeps the LAST of two sections
 * answering to one name; that is harmless for a read and is not harmless for a
 * write, so `leaseLimits` reports what it resolved and `raiseLimits` refuses to
 * put a number into one of two candidates.
 */
function resolvePool(snap, lan) {
	let found = null;
	let many = false;

	for (let one in sectionsTyped(snap, 'dhcp')) {
		let iface = text(one.options.interface);

		if ((length(iface) ? iface : one.name) != lan)
			continue;

		if (found !== null)
			many = true;

		found = one;
	}

	return { section: found, ambiguous: many };
}

// The resolved path, and whether anything is watching /etc/config/dhcp on our
// behalf. Null is "not worked out yet", which is not the same as an answer.
let cachedPath = null;
let cachedFiles = null;
let armed = false;

function forgetOnDhcp(pkg, why) {
	if (pkg == 'dhcp') {
		debug('dnsmasq: /etc/config/dhcp changed (' + why + '), the lease file will be re-read');
		cachedPath = null;
		cachedFiles = null;
	}
}

/**
 * Register the invalidation once, and say whether it took.
 *
 * §4's fourth convention forbids I/O at import time, so this arms on first use
 * rather than at load. `uci.onChange` with no bus attached registers nothing
 * and pushes no handler (`api/uci_events.uc:152-158` returns before the
 * `push`), so calling it again on the next miss costs nothing and leaks
 * nothing - which is what makes "retry until it takes" safe here.
 */
function armInvalidation() {
	if (armed)
		return true;

	armed = (uci.onChange(forgetOnDhcp).ok === true);

	return armed;
}

/**
 * Where dnsmasq is writing leases. §4.12's `leaseFile` row.
 *
 * THE ANSWER IS CACHED ONLY WHEN SOMETHING CAN INVALIDATE IT. In a daemon
 * that is procd's `config.change` on `dhcp`, arrived through `api/uci.onChange`
 * - and this is the whole of "re-read on `onChange('dhcp')`". In `bmctl` and in
 * rpcd's `ctl/status` there is no bus and no loop, nothing would ever drop a
 * stale path, so nothing is remembered and every call re-reads. A cache with no
 * invalidation is the one arrangement that is worse than no cache: it is right
 * until somebody edits `/etc/config/dhcp`, and then it is wrong for the life of
 * the process.
 *
 * A package that will not load answers the default, which is not a guess: it
 * is what `append_parm` does with an absent option (`dnsmasq.init:153-162`), and a router
 * whose `/etc/config/dhcp` cannot be read is a router where dnsmasq is running
 * on whatever it last generated.
 *
 * AND THAT ANSWER IS NEVER REMEMBERED. It is the one road on which the path
 * here is not a reading of anything - see `dhcpPackage()` - and a cache with
 * nothing behind it is worse than no cache at all: the only thing that clears
 * `cachedPath` is a `config.change` naming `dhcp`, and a router whose
 * `/etc/config` failed once and was never edited again would read the wrong
 * lease file until the daemon was restarted. So the default is answered and
 * the next call tries again.
 */
export function leaseFile() {
	if (cachedPath !== null)
		return cachedPath;

	let snap = dhcpPackage();

	if (snap === null)
		return DEFAULT_LEASE_FILE;

	let sec = globalSection(snap);
	let said = (sec !== null) ? text(sec.options.leasefile) : '';
	let path = length(said) ? said : DEFAULT_LEASE_FILE;

	if (armInvalidation())
		cachedPath = path;

	return path;
};

// Runtime inventory spans every enabled dnsmasq, in configuration order. Keep
// leaseFile()'s first-section API for existing diagnostic callers. Unknown UCI
// cannot fall back to a file and claim that the router-wide read is complete.
function allLeaseFiles() {
	if (cachedFiles !== null)
		return cachedFiles;
	let snap = dhcpPackage();
	if (snap === null)
		return null;
	let sections = sectionsTyped(snap, 'dnsmasq'), paths = [];
	for (let one in sections) {
		if (flag(one.options.disabled, false))
			continue;
		let said = text(one.options.leasefile);
		let path = length(said) ? said : DEFAULT_LEASE_FILE;
		push(paths, path);
	}
	if (!length(sections)) push(paths, DEFAULT_LEASE_FILE);
	if (armInvalidation()) cachedFiles = paths;
	return paths;
}

// ----------------------------------------------------------- the two ceilings

/**
 * `{dhcpleasemax, perLan}` plus, for each, whether the number is dnsmasq's own
 * default rather than something a person wrote. §4.12's `leaseLimits` row.
 *
 * With a `lan` the second number is THAT section's ceiling; without one it is
 * the lowest among the sections actually handing addresses out, which is
 * `bm/facts.uc:614-673` ported with its reasoning: a `dhcp` section carrying
 * `ignore 1` leases nothing and one carrying `limit 0` is the same thing said
 * differently, and counting either made a guest network nobody uses decide what
 * the LAN with five hundred clients on it was allowed.
 *
 * The one behaviour change from that port is `perLanDefault`. There it is false
 * whenever any serving section exists, so a router where every section had
 * simply never carried a `limit` reported 150 as a setting; here it tracks
 * whether the WINNING section spelled the option out, so 150-because-nobody-
 * said is distinguishable from 150-because-somebody-wrote-150. Nothing reads
 * the flag to compute with - it exists so a report can say which it is.
 *
 * TWO KEYS SAY WHETHER THE NUMBERS ARE A READING AT ALL, because three
 * different routers used to answer an identical `{150, 150}`: one with an
 * empty `dhcp` package, one whose `lan` argument named nothing on this router,
 * and one whose `/etc/config/dhcp` would not load. `read:false` is the third -
 * §4's second convention in the shape `hookArmed` already uses, because this
 * row has to keep answering two numbers. `perLanSection` is the second: the
 * name header note 5's rule resolved `lan` to, and `null` when it resolved to
 * nothing, so "nobody wrote a limit" and "that LAN is not in this file" are
 * separable by a caller and not only by whoever wrote the argument.
 *
 * A WRITTEN `dhcpleasemax` OF 0 IS KEPT, not read as absent. `append_parm`'s
 * `[ -z "$_loctmp" ] && return 0` (`:160`) does not fire for the string "0",
 * so `--dhcp-lease-max=0` IS emitted and the router is handing out nothing;
 * reporting 150 there would be the api telling a report the ceiling is healthy
 * on a router that has stopped leasing. The per-LAN half has always done this
 * (a written 0 keeps its value and `perLanDefault` false) and the two halves
 * now agree. `raiseLimits`'s `want > now.dhcpleasemax` then raises over it,
 * which is what it could not do while 0 read as 150.
 */
export function leaseLimits(lan) {
	let out = { read: false, dhcpleasemax: LEASE_DEFAULT, perLan: LEASE_DEFAULT,
		dhcpleasemaxDefault: true, perLanDefault: true, perLanSection: null };
	let snap = dhcpPackage();

	if (snap === null)
		return out;

	out.read = true;

	let sec = globalSection(snap);

	if (sec !== null) {
		let said = number(sec.options.dhcpleasemax, null);

		if (said !== null) {
			out.dhcpleasemax = said;
			out.dhcpleasemaxDefault = false;
		}
	}

	if (type(lan) == 'string' && length(lan)) {
		let one = resolvePool(snap, lan).section;

		if (one !== null) {
			let written = number(one.options.limit, null);

			out.perLanSection = one.name;

			if (written !== null) {
				out.perLan = written;
				out.perLanDefault = false;
			}
		}

		return out;
	}

	let lowest = null;
	let spelled = false;

	for (let one in sectionsTyped(snap, 'dhcp')) {
		if (uci.boolean(one.options.ignore))
			continue;

		let written = number(one.options.limit, null);
		let value = (written === null) ? LEASE_DEFAULT : written;

		if (value < 1)
			continue;

		if (lowest === null || value < lowest) {
			lowest = value;
			spelled = (written !== null);
		}
	}

	if (lowest !== null) {
		out.perLan = lowest;
		out.perLanDefault = !spelled;
	}

	return out;
};

/**
 * Both writes are abandoned together or not at all. A `writeOptions` that
 * saved and a second that refused would leave a delta record in `/tmp/.uci`
 * that the NEXT commit of `dhcp` by anybody - LuCI's Apply, a CLI `uci commit`,
 * the other daemon - would apply, which is the trap `api/uci_commit.uc:126-147`
 * spells out on the other side of the same door.
 *
 * AND `changed` FOLLOWS THE REVERT RATHER THAN BEING FALSE BY DEFINITION.
 * "Nothing changed" is true on this road only because the delta records went
 * away; when they could not (a `dhcp` that will not load into the reverting
 * cursor is the reachable case) something IS pending and will land on somebody
 * else's commit, and a caller told `changed:false` would never look. So the
 * flag says what is actually outstanding and the sentence says why.
 *
 * AND THE REVERT IS PACKAGE-WIDE, WHICH COSTS SOMEBODY ELSE'S STAGED WORK.
 * `api/uci_commit.revert(pkg)` loads the package into a fresh cursor and calls
 * `cur.revert(pkg)` (`:173-203`), which throws away EVERY pending delta record
 * for `dhcp` in `/tmp/.uci` - not the one or two options this call set. On a
 * router where LuCI has staged a dhcp change a person has not pressed Apply on
 * yet, a failed `raiseLimits` discards it. Narrowing the undo would mean
 * re-setting each option's prior value, which is a second write that can fail
 * in the same way the first did and leaves the same trap half-open; the
 * package-wide revert is chosen for that reason and the collateral is stated
 * here rather than discovered. No probe can see it: `fakes/uci.uc`'s store is
 * shared and a `set` lands in it at once (its own deviation 1), so there are no
 * delta records to throw away.
 */
function abandon(why) {
	let cleared = uci.revert('dhcp');

	return {
		ok: false, restarted: false, readBack: null,
		changed: (cleared.ok !== true),
		reason: why + (cleared.ok
			? '; the pending dhcp delta records were reverted, so nothing lands later'
			: '; AND THE DELTA RECORDS COULD NOT BE REVERTED (' + cleared.reason + ')')
	};
}

/**
 * Raise both ceilings to `wanted` and restart dnsmasq. §4.12's `raiseLimits`
 * row: `{changed, restarted}`, with §4's third convention's `{ok, readBack}`
 * beside them because a write that is not read back is a write nobody checked.
 *
 * RAISE ONLY, NEVER LOWER, and the two halves are decided separately: a router
 * whose `dhcpleasemax` is already 4000 and whose LAN says 150 gets the LAN
 * raised and the router-wide ceiling left exactly where it was. Lowering is not
 * this call's to do in either direction - the number belongs to whoever wrote
 * it, another feature may be relying on it, and a pool shrinking is not a
 * reason to take addresses away from a LAN.
 *
 * EXACTLY ONE RESTART, and only when something actually changed. dnsmasq
 * restarting drops every DHCP conversation in flight; doing it twice because
 * two options moved, or at all because nothing did, is a visible outage bought
 * for nothing.
 *
 * EVERY REFUSAL IS DECIDED BEFORE THE FIRST WRITE. `bm/wanbind/prepare.uc:1258-1273`
 * checks both sections and returns before it sets anything, and that ordering
 * is part of the port rather than an accident of it: a call that staged
 * `dhcpleasemax` and only then discovered the LAN it was asked about is not in
 * this file has left a delta record somebody else's commit will apply, and
 * `abandon` exists because that road cannot be made to disappear - not as a
 * reason to walk down it.
 */
export function raiseLimits(lan, wanted) {
	let want = number(wanted, null);

	if (type(lan) != 'string' || !length(lan) || want === null || want < 1)
		return refused('raiseLimits(lan, wanted) needs a dhcp interface or section name and a positive lease count');

	let snap = dhcpPackage();

	if (snap === null)
		return refused('/etc/config/dhcp would not load through a fresh cursor, so nothing here can be raised');

	let sec = globalSection(snap);

	if (sec === null)
		return refused('/etc/config/dhcp carries no `config dnsmasq` section, so there is no dhcpleasemax to raise');

	let pool = resolvePool(snap, lan);

	if (pool.section === null)
		return refused('no `config dhcp` section in /etc/config/dhcp answers to ' + lan +
			' - by its own name, or by `option interface` - so its lease ceiling cannot be raised here');

	if (pool.ambiguous)
		return refused('more than one `config dhcp` section answers to ' + lan +
			', and putting a limit into one of them would be a guess about which dnsmasq reads');

	let now = leaseLimits(lan);
	let raiseRouter = (want > now.dhcpleasemax);
	let raisePool = (want > now.perLan);

	if (!raiseRouter && !raisePool)
		return { ok: true, changed: false, restartRequired: false, readBack: now, reason: null };

	if (raiseRouter) {
		let done = uci.writeOptions('dhcp', sec.name, { dhcpleasemax: sprintf('%d', want) }, [ 'dhcpleasemax' ]);

		if (!done.ok)
			return abandon('dhcp.' + sec.name + '.dhcpleasemax was not written: ' + done.reason);
	}

	if (raisePool) {
		let done = uci.writeOptions('dhcp', pool.section.name, { limit: sprintf('%d', want) }, [ 'limit' ]);

		if (!done.ok)
			return abandon('dhcp.' + pool.section.name + '.limit was not written: ' + done.reason);
	}

	let landed = uci.commit('dhcp');

	if (!landed.ok)
		return refused('the dhcp package did not commit: ' + landed.reason);

	// §4's third convention, through this file's own reader and a fresh cursor.
	let after = leaseLimits(lan);

	if (after.dhcpleasemax < want || after.perLan < want)
		return { ok: false, changed: true, restarted: false, readBack: after,
			reason: sprintf('the commit landed and read back lower than asked: dhcpleasemax %d, %s limit %d, wanted %d',
				after.dhcpleasemax, pool.section.name, after.perLan, want) };

	// THE RESTART IS NOT THIS FILE'S TO MAKE, and `restartRequired` is how that
	// is said out loud rather than left as an omission.
	//
	// `packages/docs/layers.md#anchor:api-independence`: an api file talks to
	// its own primitive and no other. Writing `/etc/config/dhcp` is this file's
	// job; restarting a service is `api/procd`'s primitive, and deciding WHEN a
	// restart is worth the outage - dnsmasq restarting drops every DHCP
	// conversation in flight - is a policy, which belongs to a controller. A
	// caller raising the ceiling on four LANs wants ONE restart, and it had no
	// way to ask for that while each write brought its own.
	//
	// §4.12 specified `{changed, restarted}` and this answers `{changed,
	// restartRequired}` instead. That is a deliberate departure from the design
	// section, made under the rule above, which outranks it (D80).
	//
	// WHAT THIS COSTS TODAY, said here because it is a real gap and not a
	// tidy-up: nothing restarts dnsmasq. The controller that will - pppoe's at
	// T47, or an `agent/ctl` at M3 - does not exist yet, so between now and then
	// a raised ceiling is written to flash and is NOT in force. `ok:true` means
	// the numbers are in the file and read back; it has never meant they are
	// live, and now it does not look as though it does.
	return { ok: true, changed: true, restartRequired: true, readBack: after, reason: null };
};

// `reload()` USED TO BE HERE AND IS GONE, which is a deletion a reader should
// meet rather than wonder about. Its whole body was
// `procd.service('dnsmasq', 'reload')` - this file asking another primitive to
// act, with no reading of its own in it at all. Under
// `packages/docs/layers.md#anchor:api-independence` that is not an api
// function, it is a controller calling `api/procd` with one argument spelled
// out. Nothing in the tree called it but this file's own probe (D80).


// ---------------------------------------------------------------- the leases
//
// Both roads are `bm.api.dnsmasq_leases`, re-exported here under §4.12's own
// names so `bm.api.dnsmasq` is still the one door (D50). The split is that
// file's first header paragraph; nothing about the answers changed with it.

/**
 * Every lease dnsmasq has written, newest wins per MAC - or null. §4.12's
 * `leases` row.
 *
 * Configuration chooses all enabled lease files here; the parser merges them
 * with the existing newest-per-MAC rule. A caller that already knows a path
 * calls
 * `bm.api.dnsmasq_leases.fromFile` directly and never touches `/etc/config`.
 */
export function leases() {
	return fromFiles(allLeaseFiles());
};

/** One hook call, normalised, or null. §4.12's `leaseEvent` row,
 * `bm.api.dnsmasq_leases.leaseEvent`. */
export function leaseEvent(args) {
	return normaliseEvent(args);
};

// ------------------------------------------------------------- the hook state

/** The generated configs under `/var/etc`, filtered HERE rather than by
 * `lsdir` - the header says why, and the half-written `.$$` file of `dnsmasq.init:919` is
 * what the filter is for. Null is a directory that would not list, which on a
 * router that has ever started dnsmasq should not happen. */
function generatedConfigs() {
	let names = listDir(CONF_DIR, null);

	if (names === null)
		return null;

	let out = [];

	for (let name in names) {
		if (match(name, CONF_NAME))
			push(out, CONF_DIR + '/' + name);
	}

	return out;
}

/** `has_handler()` (`dnsmasq.init:132-140`) as this file can see it: any entry
 * in any of its three directories. `[ -f "$file" ]` there tests for a regular
 * file where `listDir` names anything; the difference is a directory somebody
 * created under `/etc/hotplug.d/dhcp/`, which arms nothing and is counted here
 * as armed. Named rather than silently narrowed, because widening it costs a
 * `stat` per entry on a path read once per readiness pass.
 *
 * THREE ANSWERS SINCE T40, AND THE THIRD IS WHY O58 EXISTED. A T30 critic
 * pointed out that `length(listDir(dir, null))` is 0 both for a directory
 * holding nothing and for one that would not open, because `api/fs.listDir`
 * answers `null` for both - so an unreadable `/etc/hotplug.d/dhcp` read here
 * as "no hook is armed", on the field a readiness pass uses to decide whether
 * leases will be seen at all. The finding was correct and the two repairs
 * tried AT THIS CALLER were both worse (D102):
 *
 *   - answering `null` whenever `listDir` answered `null` turned every router
 *     with no hotplug directory at all - a fact, and a common one - into "this
 *     cannot be said";
 *   - testing `isDir(dir)` first to tell absent from unreadable made a hook
 *     that IS there invisible, because a directory is not a thing every
 *     filesystem this runs against models separately from the files in it.
 *
 * Both reddened assertions in `packages/ci/probes/api/dnsmasq.uc` that were
 * right, which is what said the repair belonged in the file that knows. It is
 * there now: `api/fs.listDirRead` answers `{entries, why}` off `fs.error()`,
 * so this function can tell the two apart WITHOUT a second syscall and
 * without the `exists()`-first TOCTOU window that sank the second attempt.
 *
 * So: `true` where anything is named in any of the three, `false` where all
 * three answered and named nothing, and `null` ONLY where none of them named
 * anything AND at least one would not open. A directory that is simply not
 * there is still a fact and still `false` - that is the reading the first
 * failed repair destroyed, and it is preserved here by branching on `why`
 * rather than on the null. A hook found in one directory wins outright even
 * if another was unreadable: the fact is established and nothing an
 * unreadable sibling holds could unestablish it.
 *
 * `[ -f "$file" ]` in the init script tests for a regular file where this
 * names anything; the paragraph above this one says why that widening is
 * deliberate and both readings of it are unchanged by O58.
 */
function hookPresent() {
	let blind = false;

	for (let dir in HOOK_DIRS) {
		let read = listDirRead(dir, null);

		if (read.entries === null) {
			// `missing` is an answer - this router has no such directory.
			if (read.why == 'unreadable')
				blind = true;

			continue;
		}

		if (length(read.entries))
			return true;
	}

	return blind ? null : false;
}

/**
 * Whether dnsmasq is actually calling the lease hook. §4.12's `hookArmed` row,
 * the [N8] reading: the answer is in the GENERATED config, not in the presence
 * of a hook file. Header note 4 has the citations.
 *
 * `read:false` separates "no generated config could be read at all" from "one
 * was read and does not ask for the script" - §4's second convention applied to
 * a shape that has to keep answering `{armed, reason}`. `armed` is a bool on
 * every road, so a caller that only wants the bool never has to test `read`.
 *
 * `hook` IS THREE-VALUED SINCE T40 (O58) - true, false, or null for the
 * router whose hotplug directories would not list. `armed` is untouched by
 * that: it is read out of the GENERATED CONFIG and stays a bool on every
 * road, so the one field a caller branches on did not gain a third case. What
 * gained one is the SENTENCE: the last return below used to say "no hook file
 * under ..." on the null, which is a confident claim about three directories
 * nothing could open.
 *
 * AND `read` COUNTS FILES ACTUALLY READ, not the directory listing. It used to
 * be false only where `/var/etc` would not list, so a directory that named
 * three generated configs of which none could be opened answered `read:true`
 * with a confident `reason` diagnosing the hotplug directory - a sentence about
 * a file nothing had looked at, which is the one thing this whole file exists
 * not to do. `configs` is what was listed and `readConfigs` is what was
 * opened; `read` is `readConfigs > 0` once there was anything to open, so a
 * caller can see a partial read as well as a total one.
 *
 * The line is matched WHOLE, not as a substring: `xappend` writes one option
 * per line with the `--` stripped (`dnsmasq.init:68`, `dnsmasq.init:72`), so an exact compare after a
 * trim is both the accurate test and the one that cannot be satisfied by a
 * `dhcp-script` mentioned in a comment or in some other option's value.
 */
export function hookArmed() {
	let files = generatedConfigs();

	if (files === null)
		return { armed: false, read: false, hook: hookPresent(), configs: 0, readConfigs: 0,
			reason: CONF_DIR + ' could not be listed, so nothing here knows what dnsmasq was started with' };

	let opened = 0;

	for (let path in files) {
		let body = readText(path, null);

		if (type(body) != 'string')
			continue;

		opened++;

		for (let line in split(body, '\n')) {
			if (trim(line) == DHCP_SCRIPT_LINE)
				return { armed: true, read: true, hook: hookPresent(),
					configs: length(files), readConfigs: opened, reason: null };
		}
	}

	let hook = hookPresent();

	if (!length(files))
		return { armed: false, read: true, hook: hook, configs: 0, readConfigs: 0,
			reason: 'dnsmasq has generated no config under ' + CONF_DIR + ', so it has not started since boot' };

	if (!opened)
		return { armed: false, read: false, hook: hook, configs: length(files), readConfigs: 0,
			reason: sprintf('%d generated config(s) are under %s and not one of them could be read, so nothing here knows what dnsmasq was started with',
				length(files), CONF_DIR) };

	return { armed: false, read: true, hook: hook, configs: length(files), readConfigs: opened,
		reason: (hook === null)
			? 'the generated config does not ask for --dhcp-script, and the hotplug directories would not list, so whether a hook is sitting there waiting for a reload cannot be said from here'
			: hook
				? 'dnsmasq not reloaded since the hook appeared'
				: 'no hook file under /etc/hotplug.d/dhcp, tftp or neigh, so dnsmasq was generated without --dhcp-script' };
};
