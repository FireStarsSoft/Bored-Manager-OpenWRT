// `/etc/config/firewall`, and fw4's own reading of it. §4.11.
//
// FW4 PUBLISHES NO UBUS OBJECT. There is nothing to call and nothing to
// subscribe to: `fw4` is a shell script that pipes a rendered ruleset into the
// `nft` CLI - `utpl -S $MAIN | nft $VERBOSE -f $STDIN`
// (`firewall4-src/root/sbin/fw4:35-36`) - so every question this file answers
// about the running firewall is answered from uci, from `/var/run/fw4.state`,
// or from `nft list tables inet`, and every change is uci plus a reload.
//
// EVERY RELOAD IS A FULL REBUILD. The rendered ruleset opens `table inet fw4`
// / `flush table inet fw4` (`firewall4-src/root/usr/share/firewall4/templates/ruleset.uc:8-9`),
// so a reload is not an increment: the whole table goes and
// comes back. That is why `reload()` below is the only road out of this file
// and why it runs behind `api/procd`'s 3 s coalescer - twenty edits in a burst
// are one rebuild, not twenty.
//
// AND WHY `stop` IS UNSAYABLE. `/etc/init.d/firewall stop` is
// `stop_service() { fw4 flush; }` (`firewall4-src/root/etc/init.d/firewall:20-22`),
// and `flush()` is `nft list tables | while read dummy family table;
// do nft delete table "$family" "$table"; done` (`firewall4-src/root/sbin/fw4:58-69`) -
// every nft table of EVERY family on the router, including tables no OpenWrt
// package owns. `api/procd`'s per-service verb table refuses
// `('firewall','stop')` for that reason (§4's eighth convention [K7],
// `api/procd.uc`'s VERBS), and nothing here goes near `fw4` as a binary: the
// only argv this file can produce is `nft list tables inet`, through
// `api/shell_argv.nftTablesInet`, whose builder allowlist has no `fw4` in it
// at all.
//
// ------------------------------------------------ what fw4 does with a zone
//
// Read in `firewall4-src/root/usr/share/ucode/fw4.uc` (HEAD `b6e5157527d3`,
// the openwrt pin at `openwrt-src/package/network/config/firewall4/
// Makefile:13`), and the reason this file is not a thin uci reader: a zone
// section is not a zone. fw4 drops sections, drops options and drops whole
// zones, and a caller that reads `/etc/config/firewall` literally will believe
// in a zone the router does not have.
//
//   * `option name` is MANDATORY and is an identifier
//     (`fw4.uc:1990`, `parse_identifier` at `:1599-1601`, whose regex
//     `/^[a-zA-Z_.][a-zA-Z0-9\/_.-]*$/` is `:1600`). A section with no `name`
//     is skipped outright - `parse_opt` answers NaN for a REQUIRED option that
//     is absent (`:1610-1614`), `parse_options` turns that into `false`
//     (`:877-878`) and `parse_zone` returns (`:2024-2027`). There is NO
//     fallback to the section name, which is the one correction this file
//     makes to `bm/pppoe/firewall.uc:93-106`'s `lanZone`.
//   * `option enabled '0'` skips it too (`fw4.uc:2028-2031`), and an UNPARSABLE
//     boolean or family skips it as an invalid option, not as a disabled one.
//   * `option mtu_fix` on a kernel below 4.10 DROPS THE WHOLE ZONE
//     (`fw4.uc:2039-2042`), which is why `ensureZone` refuses to write it there.
//   * `extra`, `extra_src`, `extra_dest` and `custom_chains` are UNSUPPORTED
//     (`fw4.uc:2008-2010`, `fw4.uc:2013`). fw4 warns and IGNORES them (`fw4.uc:888-889` - the
//     option is not copied into `rv`); the zone survives. So the refusal in
//     `ensureZone` is this tree's, not fw4's, and it exists so a caller cannot
//     write an option that will silently do nothing.
//   * `list network`/`list device` and `option network 'lan guest'` are the
//     same thing to fw4: `to_array` splits a plain string on `[ \t]+`
//     (`:264-276`). `bm/pppoe/firewall.uc:33-45`'s `listOf` does not, so
//     `option network 'lan guest'` read there as one member named "lan guest".
//   * a trailing `+` on a device becomes an nft `*` prefix match
//     (`fw4.uc:2113-2140`, the `match(device.device, /^([^+]*)(\+)?$/)` at `fw4.uc:2117`
//     and the rewrite at `fw4.uc:2136-2137`); a bare `+` contributes NOTHING at all
//     (`fw4.uc:2126-2127`, "nftables does not support wildcard only matches"), an
//     inverted bare `+` is rewritten to the pattern `/never/` (`fw4.uc:2130-2133`),
//     and `list device '*'` is DROPPED by that same loop (`api/firewall_fw4`'s
//     `fw4Device` header has the road) rather than claiming every device.
//   * ONE THING HERE IS DELIBERATELY NOT MODELLED, and it is the only place
//     this file knowingly answers less than fw4 would. When a zone's whole
//     `match_devices` list resolves to no POSITIVE pattern, fw4 falls back to
//     one device group with `devices_pos` null (`fw4.uc:2151-2162`) and the template
//     emits no `iifname` predicate at all (`firewall4-src/root/usr/share/firewall4/templates/zone-match.uc:1-2`): the
//     zone then matches EVERY device. Whether that fallback fires cannot be
//     decided from `/etc/config/firewall`, because `match_devices` also holds
//     one entry per netifd-resolved `network` member (`fw4.uc:2060-2076`) and this
//     layer cannot see which of those are up. So a zone whose device list is
//     nothing but `*` reads here as claiming nothing. That is an UNDER-claim,
//     which is the safe direction for `zoneOf`: the alternative over-claims
//     every interface on the router for a zone that has one real member.
//   * THE THIRD MEMBERSHIP SOURCE, the one people forget: fw4 appends to
//     `zone.network` one entry per LIVE netifd interface whose `data.zone`
//     equals the zone's name (`related_ubus_networks`, `fw4.uc:2050-2058`, off
//     `read_ubus`'s `networks[ifc.interface] = {..., zone: ifc.data?.zone}` at
//     `fw4.uc:617-676`). An interface can therefore be in a zone that names it
//     nowhere. `api/netifd.normalise` already lifts that field out as
//     `.zone` (`api/netifd.uc:496`), which is what `zoneOf` reads.
//   * and the trap in the other direction: a `network` entry naming an
//     interface netifd is not listing is DROPPED WITHOUT A WORD - the loop at
//     `fw4.uc:2060-2076` only looks inside `if (exists(this.state.networks,
//     e.device))`, and even a listed interface contributes no device match
//     while `net.device` is null (`fw4.uc:2064`), which is what a configured but
//     down interface looks like (`device: ifc.l3_device ?? ifc.device`,
//     `:621`). So membership BY NETWORK NAME is only ever as good as netifd
//     listing that interface with a device. Pools do not rely on it: they join
//     a zone by `list device 'pppoe-<prefix>+'` (`bm/pppoe/firewall.uc:
//     118-124`), which is a pattern rather than a per-member entry.
//
// ------------------------------------------------------ `/var/run/fw4.state`
//
// Written by `load(true)` and carrying `{zones, ipsets, networks, ubus_rules,
// includes}` (`fw4.uc:826-843`, the key list at `:830-836`) - NOT rules, NOT
// forwardings, NOT defaults. §4.11 cites `:826-831` for that list, which is
// the `if (use_statefile)` and the first key only; the other four are at
// `:832-835`. It is DELETED at the start of every reload (`firewall4-src/root/sbin/fw4:31`),
// by stop (`firewall4-src/root/sbin/fw4:53`) and by flush (`firewall4-src/root/sbin/fw4:67`), so a reader that catches the router
// mid-reload sees nothing. `state()` therefore answers null while it is
// absent, and NOTHING in this file decides membership from it: it is
// corroboration for `zoneOf`, and it is stale between an ifup and fw4's own
// hotplug reload.
//
// -------------------------------------- what the fakes here cannot prove (D47)
//
// Three things, and they are the three a reader should not take from a green
// probe:
//
//   1. NOTHING IS SPAWNED AND NOTHING IS RELOADED. `reload()` is asserted as
//      the argv `/etc/init.d/firewall reload` and as the coalescer's shape.
//      That the init script's `reload_service` is `fw4 reload`
//      (`firewall4-src/root/etc/init.d/firewall:24-26`) is read, not run.
//   2. `loaded()` READS TEXT THIS PROCESS ARMED. `nft` is not in any clone
//      here, so the one line the parse looks for - `table inet fw4` - is
//      transcribed from `fw4`'s own `nft list tables` reader (`firewall4-src/root/sbin/fw4:63`) and has
//      never been read off a router.
//   3. THE KERNEL COMPARISON IS AGAINST A SEEDED `/proc/version`. fw4 reads
//      it with `fs.open`/`read("line")` and encodes it (`fw4.uc:494-505`); this file
//      reads the same file through `api/fs.readText` and compares major/minor,
//      because `api/proc` is T24 and no task may depend on a higher id
//      (§11.0). A router whose `/proc/version` cannot be read is treated the
//      way fw4 treats it - `v = 0`, below 4.10, `mtu_fix` refused - which
//      fails closed, because the alternative is writing an option that drops
//      the zone.

// ------------------------------- THE THREE ANSWERS THIS FILE GIVES [api-answers]
//
// `packages/docs/layers.md#anchor:api-answers`, applied here. Which of the
// three a caller holds has to be decidable without reading this file:
//
//   a value    `zones()`'s array, `zoneOf`/`lanZone`'s zone NAME, `state()`'s
//              tables, `loaded()`'s boolean, and the `{ok:true, …}` envelopes
//              of `ensureZone`, `setZoneList`, `removeZone`, `commit` and
//              `reload`.
//   a refusal  `{ok:false, reason}` from `bm.lib.errors.refusal`, LOGGED
//              through `err` by `refuse()` below as well as returned. This
//              layer declining: a shape fw4 would delete the zone over, an
//              option name that is not `network` or `device`, a zone holding a
//              member the caller does not own, an argument `zoneOf` or
//              `lanZone` cannot read.
//   `null`     nothing answered, and NOTHING ELSE. `zones()` for a
//              `/etc/config/firewall` that would not load; `state()` for a
//              `/var/run/fw4.state` that is absent - which is every reload -
//              or that would not parse (`api/fs.readJson` logs that one);
//              `loaded()` for an `nft` that did not answer. Never `[]`, never
//              `false`, and in `zoneOf`'s case never "no zone".
//
// AND THE ONE THAT READS LIKE A REFUSAL AND IS NOT. `zoneOf(iface, list)`
// answers `null` for an interface that is in no zone at all, which is a real
// answer and is why its argument refusal had to stop being `null` too: those
// two used to be the same value, and a caller could not tell "this interface
// belongs to nobody" from "you handed me something I cannot read". The zone
// membership `null` is NOT logged - an interface in no zone is not a failure
// (api-answers: absence is not logged) - and the refusal beside it always is.
// `lanZone` is the same pair. The idiom the old header gave,
// `lanZone(zones()) ?? 'lan'`, is now WRONG for a router whose firewall config
// would not load: `zones()` answers `null`, `lanZone(null)` refuses, and a
// refusal is truthy, so `??` hands the refusal on. A controller that wants the
// stock name writes the test out: `let z = lanZone(zones()); return
// (type(z) == 'string') ? z : 'lan';`.

import { readJson, readText } from 'bm.api.fs';
import * as uci from 'bm.api.uci';
import { capture } from 'bm.api.shell';
import { nftTablesInet } from 'bm.api.shell_argv';
import { now } from 'bm.lib.clock';
import { refusal } from 'bm.lib.errors';
import { err, notice } from 'bm.lib.log';
import {
	fw4Bool, fw4Device, fw4Family, fw4Invert, fw4List, fw4Matches
} from 'bm.api.firewall_fw4';
import { text, uciName } from 'bm.lib.uci_values';
import { matchText as match } from 'bm.lib.pattern';

const PKG = 'firewall';

/** `STATEFILE` in `fw4.uc:5` and `STATE` in `firewall4-src/root/sbin/fw4:7`. */
const STATE_FILE = '/var/run/fw4.state';

/** fw4's own source for the kernel version (`fw4.uc:495`). */
const VERSION_FILE = '/proc/version';

/** `nft list tables inet` is a handful of lines; a bad answer is not a big one. */
const NFT_MS = 5000;
const NFT_BYTES = 65536;

/** §4.11: `loaded()` is cached ten seconds, with `{fresh:true}` to bypass. */
const LOADED_TTL = 10;

/** The four fw4 IGNORES (`fw4.uc:2008-2010` and `:2013`), refused here so a
 * caller cannot write an option that does nothing. The four are NOT one span:
 * `:2011` is blank and `:2012` is `mtu_fix: [ "bool" ]`, which fw4 supports and
 * this file writes. `disable_ipv6` is UNSUPPORTED on `defaults` (`:1971`), not
 * on a zone, and is not in this list. */
const ZONE_UNSUPPORTED = [ 'extra', 'extra_src', 'extra_dest', 'custom_chains' ];

/** The three single-valued zone options THIS file can read, and fw4's own
 * parser for each. A value one of them answers null for is a value `parse_opt`
 * answers NaN for (`fw4.uc:1629-1632`), which deletes the zone. */
const ZONE_PARSED = { 'enabled': fw4Bool, 'family': fw4Family, 'mtu_fix': fw4Bool };

/** `option name`'s own shape (`parse_identifier`, `fw4.uc:1599-1601`; the
 * regex itself is `:1600`). Spelled `[a-zA-Z]` rather than
 * with a character class alias, because POSIX ERE under musl has no `\w`. */
const ZONE_NAME = /^[a-zA-Z_.][a-zA-Z0-9\/_.-]*$/;

/** `fw4.uc:499`'s first two groups. The patch level is read there and is not
 * read here: nothing in this file compares below a minor version. */
const VERSION_LINE = /^Linux version ([0-9]+)\.([0-9]+)/;


/** `{at, value}` for `loaded()`, or null. */
let tables = null;

/**
 * What the last reload that actually RAN answered.
 *
 * `api/procd.coalescer` calls its function for its effect and discards the

/**
 * One refusal, said once and returned once: api-answers' second answer.
 *
 * `where` is the phrase that goes before "refused" in the log, so one call
 * writes both the sentence an operator reads and the value the caller reads -
 * and a refusal cannot reach the caller without reaching `logread` too. It
 * carries the subject where there is one (`ensureZone refused "wan"`), which
 * is why it is a phrase rather than just a function name.
 *
 * `reason` is the sentence, not a slug, unlike `bm.api.fetch`'s: these reasons
 * name a zone, an option and a member list, and the callers of this file have
 * rendered them since it was written.
 */
function refuse(where, why) {
	err('firewall.' + where + ': ' + why);

	return refusal(why);
}

/**
 * Is the kernel at least 4.10, which is what `mtu_fix` needs
 * (`fw4.uc:2039-2042`)?
 *
 * Fails closed, exactly as fw4 does: an unreadable or unrecognised
 * `/proc/version` is `v = 0` there (`:494-505`), which is below every
 * threshold. Not cached - the answer cannot change while the router is up, but
 * a probe's filesystem can, and a cached "no" taken before the fake was seeded
 * would be a refusal nothing could clear.
 */
function mtuFixAllowed() {
	let line = readText(VERSION_FILE, 256);
	let m = (type(line) == 'string') ? match(line, VERSION_LINE) : null;

	if (!m)
		return false;

	let major = +m[1];
	let minor = +m[2];

	if (type(major) != 'int' || type(minor) != 'int')
		return false;

	return (major > 4 || (major == 4 && minor >= 10));
}

/**
 * One zone section as fw4 would read it. `renders` is whether fw4 builds a
 * zone out of it at all, and `reason` is why not, in fw4's own words.
 *
 * `members` is every `list network` and `list device` entry as `to_array`
 * hands it over - the string the FILE holds, before `parse_invert` takes the
 * `!` off it and `parse_device` takes the `+` off it. It exists for
 * `removeZone`'s ownership test and for nothing else: a caller's `owned` list
 * holds what it wrote, and matching that against fw4's reading of it made a
 * pool unable to remove the zone it had just written.
 *
 * ONLY THE THREE OPTIONS THIS FILE READS ARE VALIDATED, and that is a limit
 * rather than a decision. fw4 skips a zone whose `masq`, `counter`,
 * `auto_helper`, `log`, `helper` or any of the other twenty options in the
 * spec at `fw4.uc:1987-2022` is unparsable, by exactly the same road; knowing
 * that would mean transcribing every one of its parsers, and `renders` would
 * still be a guess about the twenty-first. So `renders:true` means "nothing
 * THIS file can see stops fw4 building it", `state()` is how a caller finds
 * out what fw4 actually built, and the header says so.
 */
function zoneRecord(section, mtuOk) {
	let options = section.options;
	let name = text(options.name);
	let enabled = exists(options, 'enabled') ? fw4Bool(options.enabled) : true;
	// ABSENT AND `any` ARE NOT THE SAME VALUE HERE, though they behave the
	// same: fw4 leaves the key OFF a zone whose `family` is absent
	// (`fw4.uc:885`, `if (res != null)`) and sets 0 for `any`. Both are falsy,
	// so `infer_family` treats them alike (`:374`, `:377`) - but `null` is also
	// what an UNPARSABLE family answers, and that one drops the zone. The two
	// are therefore tracked apart, or a zone with no family at all would read
	// as a zone fw4 refuses.
	let said = exists(options, 'family');
	let family = said ? fw4Family(options.family) : null;
	let mtuFix = exists(options, 'mtu_fix') ? fw4Bool(options.mtu_fix) : false;
	let members = [];
	let networks = [];
	let devices = [];
	let dropped = false;

	// A NULL FROM `fw4Invert` DELETES THE ZONE, and it is not the null
	// `fw4Device` answers two lines below. `network` and `device` are
	// PARSE_LIST options (`fw4.uc:1993-1994`), and `parse_list` answers NaN
	// for the WHOLE option the moment ONE entry parses to null (`:1653-1656`)
	// - `parse_options` turns that into `false` (`:877-878`) and `parse_zone`
	// returns (`:2024-2027`). `parse_invert` answers null for an entry with
	// nothing left after the `!` (`:1302-1311`), and the everyday spelling of
	// that is `option device '! eth0'`: `to_array` splits on blanks
	// (`:264-276`), so the `!` is an entry of its own. Skipping it - which is
	// what this loop used to do - reported a POSITIVE membership on eth0 for
	// a zone the router does not have.
	for (let entry in fw4List(options.network)) {
		let one = fw4Invert(entry);

		push(members, entry);

		if (one === null)
			dropped = true;
		else
			push(networks, one);
	}

	for (let entry in fw4List(options.device)) {
		let one = fw4Invert(entry);

		push(members, entry);

		if (one === null)
			dropped = true;
		else
			push(devices, fw4Device(one));
	}

	let reason = null;

	// IN THE SPEC'S OWN ORDER (`fw4.uc:1987-2022`), because `parse_options`
	// walks the spec by key and returns at the FIRST NaN (`:869`, `:877-878`):
	// `enabled` is the first key, `name` the second. A zone with an unreadable
	// `enabled` and no `name` at all is one fw4 refuses over `enabled`, and a
	// ladder that tested the name first said so in the wrong words.
	if (enabled === null)
		reason = 'skipped due to invalid options';
	else if (!length(name))
		reason = "option 'name' is mandatory but not set";
	else if (!match(name, ZONE_NAME))
		reason = "option 'name' specifies invalid value '" + name + "'";
	else if ((said && family === null) || dropped || mtuFix === null)
		reason = 'skipped due to invalid options';
	else if (enabled === false)
		reason = 'is disabled, ignoring section';
	else if (mtuFix === true && mtuOk !== true)
		reason = "option 'mtu_fix' requires kernel 4.10 or later";

	return {
		section: section.name,
		name: name,
		index: section.index,
		enabled: (enabled === true),
		family: family,
		renders: (reason === null),
		reason: reason,
		members: members,
		networks: networks,
		devices: devices
	};
}

/**
 * Every `config zone`, in file order, as fw4 reads them. `null` - never `[]` -
 * for a `/etc/config/firewall` that would not load (api-answers' third
 * answer). There is no refusal road: this call takes no argument.
 *
 * THAT `null` IS NOT LOGGED HERE and it is left that way on purpose rather
 * than by omission. `api/uci.snapshot` answers `{read:false, reason}` for two
 * different things - a package that would not load through a fresh cursor, and
 * one whose file is not there at all - and api-answers logs the first and not
 * the second. This file cannot tell them apart from `snap.reason` without
 * matching on its sentence, so the road that does decide something on it -
 * `removeZone` - logs its own refusal, and the bare read stays quiet. Raised
 * with the task rather than settled here.
 *
 * Through `api/uci.snapshot`, so this costs one C pass and one cache entry
 * rather than a walk per question, and so a package that would not load is
 * distinguishable from one with no zones. A snapshot is READ-ONLY to its
 * caller (`api/uci.uc`'s `snapshot` header) and nothing here writes into one.
 */
export function zones() {
	let snap = uci.snapshot(PKG);

	if (snap.read !== true)
		return null;

	let out = [];

	// ONE `/proc/version` read for the whole walk, not one per zone. It is the
	// answer to a question about the kernel, and the kernel does not change
	// between two sections of one file - but `mtuFixAllowed` is a file read,
	// and a router with fifty zones would otherwise make fifty of them every
	// time anything asked which zone an interface is in.
	let mtuOk = mtuFixAllowed();

	for (let one in snap.sections) {
		if (one.type == 'zone')
			push(out, zoneRecord(one, mtuOk));
	}

	return out;
};

/**
 * Which zone is this interface in? The zone's `name`, or `null`, or a refusal -
 * and THOSE LAST TWO USED TO BE THE SAME VALUE, which is the worst confusion
 * this file has had in it.
 *
 *   the name   a zone this interface is in, first in file order (below).
 *   `null`     this interface is in NO zone. A real answer, arrived at by
 *              reading every zone that renders; not a failure, so it is not
 *              logged (api-answers: absence is not logged).
 *   a refusal  `{ok:false, reason}`, logged: the arguments are not an
 *              interface record and a zone list. `zoneOf(iface, zones())` on a
 *              router whose `/etc/config/firewall` would not load is exactly
 *              this - `zones()` answers `null` and there is no list to walk -
 *              and it must not read as "in no zone", because a caller that
 *              believes that writes a zone-less rule for an interface that has
 *              one. A refusal is TRUTHY; `zoneOf(...) ?? 'lan'` and
 *              `if (!zoneOf(...))` both take the wrong road on it, and the
 *              test a caller wants is `type(zone) == 'string'`.
 *
 * `iface` is `api/netifd.normalise`'s record - `{name, device, l3Device,
 * zone}` - and all three membership sources of §4.11 are read from it:
 *
 *   1. `network` membership, by interface NAME. Subject to fw4's own silent
 *      drop (header): fw4 only honours a `network` entry for an interface
 *      netifd is listing, so this answers what the config SAYS and `state()`
 *      is how a caller corroborates it.
 *   2. the `device` list, wildcards included, against ONE device: the l3 one
 *      when the interface has one and the physical one when it does not. That
 *      `??` is what fw4 stores (`net.device = ifc.l3_device ?? ifc.device`,
 *      `fw4.uc:621`) and it is not an order to try both - the physical name is
 *      kept separately as `physdev` (`:622`), and its only readers are
 *      flowtable resolution (`:522`, `:550`), never zone membership. Trying
 *      both answered memberships fw4 does not build: an interface with
 *      `l3_device br-lan` over `eth0`, in a zone naming `eth0`, is in no
 *      zone as far as the zone-match rule is concerned.
 *   3. the netifd hint: `data.zone` naming this zone (`:2050-2058`). It is
 *      checked LAST only because the other two are cheaper; it is not weaker.
 *      An interface with `option zone` on its proto and no mention in
 *      `/etc/config/firewall` is genuinely in that zone.
 *
 * Zones fw4 would not build are skipped, so a disabled zone and a zone with a
 * name a router refuses never win a membership verdict here. First match in
 * FILE ORDER, which is the order fw4 pushes them (`:2233`).
 *
 * AND FIRST IS NOT ONLY. fw4 has no notion of "the zone an interface is in":
 * every zone that parses is kept (`:2233`) and the ruleset emits one jump rule
 * per zone per match rule (`firewall4-src/root/usr/share/firewall4/templates/ruleset.uc:125-127` for input,
 * `firewall4-src/root/usr/share/firewall4/templates/ruleset.uc:145-147` for forward), so a device named by two zones gets rules from
 * both. A caller taking this answer as "the" zone is
 * choosing the first of possibly several, not reading a fact.
 */
export function zoneOf(iface, list) {
	if (type(iface) != 'object' || type(list) != 'array')
		return refuse('zoneOf refused', 'a membership question is an interface record and the array zones() answered, not a ' + type(iface) + ' and a ' + type(list));

	let who = text(iface.name);
	let l3 = text(iface.l3Device);
	let dev = length(l3) ? l3 : text(iface.device);
	let hint = text(iface.zone);

	for (let zone in list) {
		if (type(zone) != 'object' || zone.renders !== true)
			continue;

		for (let entry in zone.networks) {
			if (entry.invert === false && length(who) && entry.value == who)
				return zone.name;
		}

		for (let one in zone.devices) {
			if (fw4Matches(one, dev))
				return zone.name;
		}

		if (length(hint) && hint == zone.name)
			return zone.name;
	}

	return null;
};

/**
 * The zone LAN clients sit in: the first zone holding the `lan` network, or
 * `null`, or a refusal - `zoneOf`'s three answers, for the same reasons.
 *
 * NULL, NOT `'lan'`. `bm/pppoe/firewall.uc:106` answers `'lan'` when it
 * finds nothing, and that guess belongs a layer up: this folder never chooses
 * (`packages/docs/architecture.md`).
 *
 * AND THE IDIOM THAT USED TO BE HERE IS NOW WRONG. This docblock said a
 * controller writes `lanZone(zones()) ?? 'lan'`. It may not: `zones()` answers
 * `null` for a `/etc/config/firewall` that would not load, `lanZone(null)` is
 * a refusal, and a refusal is truthy, so `??` would hand the refusal object on
 * as if it were a zone name. The decision still belongs to the controller and
 * it now has to be written out - `let z = lanZone(zones()); return
 * (type(z) == 'string') ? z : 'lan';` - which is the point: falling back to
 * the stock name because no zone holds `lan` is a choice, and falling back to
 * it because the config would not load is a different one.
 */
export function lanZone(list) {
	if (type(list) != 'array')
		return refuse('lanZone refused', 'the lan zone is looked up in the array zones() answered, not in a ' + type(list));

	for (let zone in list) {
		if (type(zone) != 'object' || zone.renders !== true)
			continue;

		for (let entry in zone.networks) {
			if (entry.invert === false && entry.value == 'lan')
				return zone.name;
		}
	}

	return null;
};

/**
 * `/var/run/fw4.state`, or null while it is absent - which is EVERY reload,
 * restart and stop, from the `rm -f $STATE` at `firewall4-src/root/sbin/fw4:31`, `firewall4-src/root/sbin/fw4:53` and
 * `firewall4-src/root/sbin/fw4:67` until the rebuild finishes.
 *
 * Shape-checked rather than trusted, because the one caller that matters reads
 * `zones[].match_devices` and a null there is an empty membership rather than
 * an unread one. Corroboration only: nothing in this file takes a membership
 * verdict from it (§4.11).
 */
export function state() {
	let parsed = readJson(STATE_FILE);

	if (type(parsed) != 'object' || type(parsed.zones) != 'array')
		return null;

	let out = [];

	for (let one in parsed.zones) {
		if (type(one) != 'object' || type(one.name) != 'string')
			continue;

		push(out, {
			name: one.name,
			match_devices: (type(one.match_devices) == 'array') ? one.match_devices : [],
			match_rules: (type(one.match_rules) == 'array') ? one.match_rules : []
		});
	}

	return {
		zones: out,
		networks: (type(parsed.networks) == 'object') ? parsed.networks : {}
	};
};

/** The shape refusals of §4.11, before anything is written. */
function shapeRefusal(name, shape) {
	if (!length(text(name)) || !uciName(name) || !match(name, ZONE_NAME))
		return "a zone name is uci's own section name and fw4's identifier (fw4.uc:1600), not " + sprintf('%J', name);

	if (type(shape) != 'object')
		return 'ensureZone needs a shape object';

	for (let key in ZONE_UNSUPPORTED) {
		if (exists(shape, key))
			return "'" + key + "' is UNSUPPORTED in fw4 (fw4.uc:2008-2010, :2013): it is warned about and ignored, so writing it would do nothing at all";
	}

	// A VALUE FW4 CANNOT PARSE IS REFUSED ON `mtu_fix`'s OWN GROUND, which is
	// not that the option is unsupported but that writing it hands the caller
	// an `ok` for a zone the router deletes: `parse_opt` answers NaN
	// (`fw4.uc:1629-1632`), `parse_options` answers `false` (`:877-878`) and
	// `parse_zone` returns (`:2024-2027`). `zones()` reports every one of them
	// as `renders:false`, and an `ensureZone` that wrote them anyway was an
	// api disagreeing with its own reader. `enabled '0'` is NOT one of these:
	// a deliberately disabled zone is a zone fw4 skips on purpose (`:2028
	// -2031`) and a caller is entitled to write one.
	for (let key in ZONE_PARSED) {
		if (exists(shape, key) && ZONE_PARSED[key](shape[key]) === null)
			return "'" + key + "' is " + sprintf('%J', shape[key]) + ", which fw4 cannot parse (fw4.uc:1629-1632): the option is not ignored, it deletes the WHOLE zone";
	}

	if (fw4Bool(shape.mtu_fix) === true && !mtuFixAllowed())
		return "'mtu_fix' below kernel 4.10 makes fw4 skip the WHOLE zone (fw4.uc:2039-2042), so it is not written";

	return null;
}

/**
 * The zone exists and carries this shape. `{ok, created, changed, readBack}`.
 *
 * `name` is both the uci section name and `option name` - the spelling
 * `bm/pppoe/firewall.uc` uses and the only one where fw4's zone name and the
 * section a later call addresses are the same string.
 *
 * NOT COMMITTED HERE. `commit()` is a separate call because a caller writing a
 * zone and its forwarding in one pass must commit once, and because a commit
 * is a flash write on the router this tree is not entitled to make per option
 * (`api/uci_edit.withCursor` saves the delta records, `api/uci_commit.commit`
 * turns them into a file).
 *
 * Read back through `api/uci.readBack`, which opens a FRESH cursor (§4's third
 * convention, F06).
 */
export function ensureZone(name, shape) {
	let why = shapeRefusal(name, shape);

	// The log line is `refuse()`'s now rather than a `notice` of its own: one
	// call, one sentence, one refusal, so no road out of this function can
	// answer a caller without saying so where an operator reads.
	if (why !== null)
		return refuse('ensureZone refused ' + sprintf('%J', name), why);

	let made = uci.ensureSection(PKG, name, 'zone');

	if (made.ok !== true)
		return made;

	let wanted = { name: name };
	let managed = [ 'name' ];

	for (let key in shape) {
		wanted[key] = shape[key];

		// `name` is already in the list. `writeOptions` searches `managed`
		// rather than keying it, so a second entry changes no answer - but a
		// managed list that names an option twice is one an assertion about
		// "these are the options this call owns" cannot read.
		if (key != 'name')
			push(managed, key);
	}

	let written = uci.writeOptions(PKG, name, wanted, managed);

	if (written.ok !== true)
		return written;

	let back = uci.readBack(PKG, name);

	if (back === null || back['.type'] != 'zone' || text(back.name) != name)
		return refuse('ensureZone refused ' + sprintf('%J', name), 'the zone was written and read back as ' + sprintf('%J', back));

	return {
		ok: true,
		created: (made.created === true),
		changed: written.changed,
		removed: written.removed,
		readBack: back
	};
};

/**
 * One of a zone's two list options, whole. `network` and `device` and nothing
 * else: those are the two §4.11 names, and an api that took any option name
 * would be one typo from replacing `option input` with a list.
 *
 * An EMPTY list deletes the option, which is `api/uci.listSet`'s documented
 * behaviour and not a choice made here (`api/uci_edit.uc:268-275`: uci cannot
 * hold a list with no elements).
 *
 * WHAT NO PROBE HERE PROVES (D47): the entry-by-entry read-back comparison
 * below. The shared uci fake has no lever that answers a SUCCESSFUL write with
 * a same-length, different-membered list, so nothing in `packages/ci/probes`
 * can tell this loop from the length test on the line above it. The case it
 * exists for is a write that landed on the wrong section - a libuci fact
 * (`ucode-src/lib/uci.c:1585-1586`, the loaded-package road D47 was written
 * about), not one the fake models.
 */
export function setZoneList(name, option, values) {
	if (option != 'network' && option != 'device')
		return refuse('setZoneList refused', "setZoneList writes 'network' or 'device', not " + sprintf('%J', option));

	if (type(values) != 'array')
		return refuse('setZoneList refused', 'setZoneList writes the WHOLE list at once, so values is an array of members - an empty one deletes the option - and not a ' + type(values));

	let done = uci.listSet(PKG, name, option, values);

	if (done.ok !== true)
		return done;

	let back = uci.readBack(PKG, name);

	// A READ-BACK THAT DID NOT HAPPEN IS NOT AN EMPTY LIST.
	//
	// This used to fold `back === null` into `stored = []`, and then compare
	// lengths. With `values` empty - which `removeZone`'s caller and every
	// "clear this list" road passes - `[] == []` was true and the call answered
	// `{ok:true, readBack:[]}`: a write reported as VERIFIED when nothing had
	// been read back at all. §4's third convention is that every write reads
	// back through this file's own reader; a null from that reader means the
	// convention could not be honoured, and the only honest answer is to say so
	// (`packages/docs/layers.md#anchor:api-answers`).
	if (back === null)
		return refuse('setZoneList refused', option + ' was written but could not be read back, so nothing here has verified it');

	let stored = exists(back, option) ? fw4List(back[option]) : [];
	let same = (length(stored) == length(values));

	// ENTRY BY ENTRY, not by count: two lists of the same length and different
	// members is exactly what a write that landed on the wrong section looks
	// like, and a length test reads it as agreement.
	for (let i = 0; same && i < length(values); i++) {
		if (stored[i] != values[i])
			same = false;
	}

	if (!same)
		return refuse('setZoneList refused', option + ' read back as ' + sprintf('%J', stored) + ' rather than ' + sprintf('%J', values));

	return { ok: true, readBack: stored };
};

/**
 * Delete a zone, unless somebody else is in it.
 *
 * `owned` is the member entries the CALLER claims - the `network` and `device`
 * strings it wrote. Any member outside that list is somebody else's and the
 * removal is refused with their names in `reason`, because a zone with a
 * foreign member is a zone whose deletion takes a stranger's traffic with it
 * (`bm/pppoe/firewall.uc:10-15`'s ownership rule, kept).
 *
 * `name` IS THE UCI SECTION NAME, not fw4's zone name. They are the same
 * string for a zone `ensureZone` wrote (it writes both), and they are not for
 * a zone LuCI wrote: `config zone 'cfg0492bc'` with `option name 'lan'` is
 * addressed here as `cfg0492bc`, while `zoneOf` and `lanZone` answer `lan`.
 * Feeding one of those answers back is the "there is no such zone section"
 * road, which reports `removed:false` and touches nothing - a refusal, never a
 * wrong deletion.
 *
 * `owned` holds the file's own spellings for the same reason - `pppoe-ab+`
 * and `!eth9`, not `pppoe-ab` and `eth9`.
 *
 * §4.11 spells this `removeZone(name)`. The second argument is this file's
 * (**recorded deviation**): ownership is a controller's fact - T47 knows a
 * pool's naming rule and this layer must not - and an api that decided it
 * would be choosing, which is the one thing `bm/api` does not do. `owned`
 * absent means NOTHING is owned, so a zone with any member at all is refused:
 * the safe direction.
 */
export function removeZone(name, owned) {
	let list = zones();

	// A REFUSAL AND NOT A `null`, and it is the one road here where the two
	// readings are close enough to be worth the sentence. `zones()` answering
	// `null` is "nothing answered"; what THIS function does with that is
	// decline to delete a section whose membership it could not read, which is
	// a decision this layer made and a caller may not retry its way past while
	// the file is unreadable. The value the caller gets says which: a refusal.
	if (list === null)
		return refuse('removeZone refused', '/etc/config/firewall would not load, so no zone was removed');

	let mine = {};

	for (let one in ((type(owned) == 'array') ? owned : []))
		mine[text(one)] = true;

	let found = null;

	for (let zone in list) {
		if (zone.section == name)
			found = zone;
	}

	if (found === null)
		return { ok: true, removed: false, reason: 'there is no such zone section' };

	let foreign = [];

	// AGAINST THE STRING THE FILE HOLDS - `members` - and never fw4's reading
	// of it. A pool joins a zone as `list device 'pppoe-ab+'` and owns exactly
	// that spelling; `fw4Device` takes the `+` off and `fw4Invert` takes a `!`
	// off, so a comparison against `.value` made every caller a stranger in
	// the zone it had just written. `members` is also the only list carrying
	// an entry BOTH parsers dropped - a `+` in the middle, or an entry that is
	// nothing but `!` - and a stranger's entry may not be deleted just because
	// fw4 ignores it.
	for (let entry in found.members) {
		if (!exists(mine, entry))
			push(foreign, entry);
	}

	if (length(foreign))
		return refuse('removeZone refused ' + sprintf('%J', name), 'the zone still holds ' + sprintf('%J', foreign) + ', which this caller does not own');

	let gone = uci.del(PKG, name, null);

	if (gone.ok !== true)
		return gone;

	return { ok: true, removed: true, readBack: uci.readBack(PKG, name) };
};

/**
 * Is fw4's table on the router right now? `true`, `false`, or null for "not
 * read" - and null is what an `nft` that is not there answers, never `false`.
 *
 * `nft list tables inet` through `api/shell.capture`, whose argv comes from
 * the builder allowlist (`bm/api/shell_argv.uc:311-312`). Cached ten
 * seconds because two daemons and a status page ask it, and `{fresh:true}`
 * bypasses the cache without disturbing it.
 *
 * The line looked for is `table inet fw4`, which is the shape `fw4`'s own
 * flush loop reads back (`firewall4-src/root/sbin/fw4:63`, `while read dummy family
 * table`). `nft` is not vendored in this tree, so that spelling is
 * transcribed and unverified against a real binary (header, point 2).
 */
export function loaded(opts) {
	let fresh = (type(opts) == 'object' && opts.fresh === true);
	let stamp = now();

	if (!fresh && tables !== null && (stamp - tables.at) < LOADED_TTL)
		return tables.value;

	let argv = nftTablesInet();

	// `type(argv) == 'array'` and not `argv !== null`, so the guard stays true
	// of what the builder actually answers: `bm.api.shell_argv` refuses with
	// `{ok:false, reason}` now, and a null test would read that OBJECT as an
	// argv. `nftTablesInet()` takes no argument and cannot refuse today, so no
	// behaviour here changes - the test is written for the shape rather than
	// for the value so that it stays right if it ever can.
	let answer = (type(argv) == 'array') ? capture(argv, NFT_MS, NFT_BYTES) : null;

	if (type(answer) != 'object' || type(answer.code) != 'int' || answer.code != 0) {
		notice('firewall.loaded: nft list tables inet did not answer; the ruleset state is unknown');

		return null;
	}

	let found = false;

	for (let line in split(answer.out, '\n')) {
		if (trim(line) == 'table inet fw4')
			found = true;
	}

	tables = { at: stamp, value: found };

	return found;
};

/** `/etc/config/firewall`, saved deltas and all, into the file. */
export function commit() {
	return uci.commit(PKG);
};

// `reload()` IS GONE, and with it this file's coalescer, `reloadNow()` and the
// `lastAnswer` slot it needed (D80).
//
// Its body was `procd.service('firewall', 'reload')` behind a 3 s window: a
// second OpenWrt subsystem, plus a batching policy about how many edits share
// one rebuild. `packages/docs/layers.md#anchor:api-independence` puts both in
// `ctl` - this file writes the zone and says the ruleset has not been rebuilt;
// the controller reloads, once, for however many edits it just made. That is
// the composition the coalescer was standing in for, and a controller can do it
// without guessing a window length on everyone's behalf.