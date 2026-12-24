// `config wanbind 'main'`: the numbers a new instance is given, and the one
// switch that turns the instance half off.
//
// T62 CREATED THIS FILE WITH THE READ HALF, and that is a decision about the
// order of two tasks rather than a split of one. `instance_check` and
// `instance_set` weigh a spec against these numbers - every `allocateInstance`
// default and every range a finding quotes comes out of `read()` - and the
// design lists T62 before the task that owns this file. Leaving `read()` in
// `service.uc` would have meant T62's controllers importing the flat file that
// imports them, which is the one kind of cycle ucode cannot survive: it hands
// the second importer a half-built module and the missing name shows at run
// time. T63 brought `set`, the one verb of its task that arms a guard.
//
// Nothing here is a cache. Every number is read off the snapshot the caller
// took, because an instance created a second after a settings Save must be
// stamped with what the Save wrote.

// `bm.model.tables`, not `bm.facts` - which was a shim onto it since T32 and
// was one of the five names T66 deleted outright; this file never imported it.
import * as tables from 'bm.model.tables';
import * as bands from 'bm.model.bands';

import { notice } from 'bm.lib.log';
import { matchText as match } from 'bm.lib.pattern';

import { refusedBeforeGuard, withGuardAsync } from 'bm.ctl.guarded';

import * as cfg from 'bm.wanbind.ctl.config';

// `windows`, `read` and `inWindow`: the PPPoE pools' table windows, which a
// `wan_table_base` must not reach into.
import * as pools from 'bm.wanbind.ctl.pools';

import * as prep from 'bm.wanbind.ctl.prepare';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as passCtl from 'bm.wanbind.ctl.pass';
import * as seats from 'bm.wanbind.ctl.seats';
import * as flushCtl from 'bm.wanbind.ctl.flush';

const PACKAGE = 'bm_wanbind';

/**
 * Where a WAN's own routing table is numbered from when this half has to give
 * one. The app's binding half uses the same base, so a router driven from both
 * ends keeps one convention rather than two.
 *
 * The shipped default, and only that: the number in force comes from
 * `option wan_table_base`, and it has to, because the window it opens must not
 * land on top of a PPPoE pool's. Both daemons read the same constant from
 * `bm.model.tables` so they cannot disagree about where it starts.
 */
export const WAN_TABLE_BASE = tables.WAN_TABLE_BASE_DEFAULT;
export const WAN_TABLE_SPAN = tables.WAN_TABLE_SPAN;

/**
 * What an instance is stamped with when whoever created it named no number.
 *
 * Defaults for a create, and nothing else. Every instance carries its own copy
 * of each of these in its own section and reads that copy for ever after, which
 * is exactly what makes them safe to change on a running router: moving one
 * decides what the next instance gets and says nothing about the ones already
 * in the file, whose rules were written against the numbers they carry.
 *
 * `config wanbind 'main'` may override any of them - that is what `settings_get`
 * answers with, and what the commented block in /etc/config/bm_wanbind
 * describes at a shell.
 */
export const RULE_PREF_BASE = bands.RULE_PREF_BASE;
export const CATCH_ALL_PREF_BASE = bands.CATCH_ALL_PREF_BASE;

/**
 * The routing table a new instance's catch-all rule is stamped with by
 * default, off `bm.model.bands.TABLE_DEFAULT` - renamed here because "the
 * default table" means nothing outside this file's own `option table`, while
 * `TABLE_DEFAULT` is `bands`' name for the same number shared with the rule
 * arithmetic. Same defaults-for-a-create rule as `RULE_PREF_BASE` and
 * `CATCH_ALL_PREF_BASE` above.
 */
export const CATCH_ALL_TABLE = bands.TABLE_DEFAULT;

/** The default `wan_warn_uptime` a settings read falls back to when
 * `/etc/config/bm_wanbind` names none. The same five seconds
 * `bm.wanbind.model.direct_plan.WAN_WARN_UPTIME` defaults the planner to - a
 * second literal, not an import, so the two have to be changed together by
 * hand; nothing in either file enforces that they agree. */
export const WAN_WARN_UPTIME = 5;

/** The default `wan_error_grace` a settings read falls back to: how many
 * seconds a WAN may be down before an instance moves its clients off it
 * (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/view/cli_rules.uc:58`).
 * `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/model/config_instances.uc:199`
 * reads the same 20 as its own inline fallback for a spec that named none; the
 * two are not tied to each other. */
export const WAN_ERROR_GRACE = 20;

/** The default `release_grace` a settings read falls back to - the same two
 * minutes `bm.wanbind.model.direct_plan.RELEASE_GRACE` defaults the planner
 * to. A second literal, not an import; see `WAN_WARN_UPTIME` above for the
 * same gap. */
export const RELEASE_GRACE = 120;

/**
 * How far above `catch_all_pref_base` a new instance may be seated.
 *
 * One priority per instance, taken in order, so a router with three instances
 * numbers them 30000, 30001 and 30002 and a surface can say "slot 2" rather
 * than quoting a five-digit number nobody chose.
 */
export const CATCH_ALL_SPAN = bands.CATCH_ALL_SPAN;

// The room an instance needs between its client rules and its catch-all, which
// is also the largest number of clients it can seat. `bm.wanbind.config`
// refuses a narrower one; this is here so that a caller is told before the
// write rather than by the read-back afterwards.
export const MIN_PREF_SPAN = bands.MIN_PREF_SPAN;

/** The largest `clients_per_wan` this ctl layer will accept - imported by
 * `ctl/instance_findings.uc` as the ceiling a spec is checked against.
 * `bm.wanbind.model.config_instances` enforces the same 4096 on its own,
 * unrelated copy of this constant, for the read path this file does not
 * cover. */
export const MAX_CLIENTS_PER_WAN = 4096;
// And the other two ceilings that file applies, for the same reason.
export const MAX_TABLE = bands.MAX_TABLE;
export const MAX_PREF = bands.MAX_PREF;

/** The lower interval bound `set()` below validates a write against: below
 * this a full pass on a large LAN would overlap the previous one.
 * `bm.wanbind.model.config_main` enforces the same number on its own,
 * separate copy, for the read path this file does not cover. */
export const MIN_INTERVAL = 5;

/** The upper interval bound `set()` validates against - see `MIN_INTERVAL`
 * above for the matching, unlinked copy in `bm.wanbind.model.config_main`. */
export const MAX_INTERVAL = 3600;

/**
 * The longest any of the three per-instance timers may be. A day is already far
 * past the point where a number is a policy rather than a typo.
 */
export const MAX_GRACE = 86400;

/**
 * The same, with a real default behind it.
 *
 * `clients_per_wan 0` is a real value meaning no limit, and a UCI option that
 * is simply absent has to come back as the shipped default rather than as zero.
 * `wanbind/service.uc`'s own reader, kept as it was - see `ctl/bind.uc`'s note
 * on why the four small readers are not `bm.lib.uci_values`.
 */
function numberOr(value, fallback) {
	if (type(value) == 'int')
		return value;

	if (type(value) == 'double')
		return int(value);

	if (type(value) == 'string' && match(trim(value), /^[0-9]+$/))
		return int(trim(value));

	return fallback;
}

/**
 * `config wanbind 'main'` in full, with the shipped defaults filled in.
 *
 * The seven numbers are read here rather than in `bm.wanbind.config` because
 * that file's question is whether one *section* can be used, and none of these
 * is about a section. They are what a section is given when it is created and
 * says nothing for itself; an instance that already exists carries its own copy
 * and never looks at them again, which is the whole reason they can be changed
 * on a running router at all.
 *
 * `enabled` and `interval` come from `cfg.main()` rather than from a second
 * reader of the same two options, so this method and the running process cannot
 * come to different conclusions about whether anything is happening.
 * `direct_pref_base` comes from the band for the same reason: the clamping and
 * the refusal for that number already live there.
 *
 * `band` rides along because a caller about to write a priority needs to know
 * whether the band it would go in is safe at all, and that is a question about
 * the instances rather than about this section.
 */
export function read(snap) {
	let main = cfg.main(snap);
	let band = cfg.directBand(snap);
	let local = cfg.localBand(snap);

	let out = {
		enabled: main.enabled,
		interval: main.interval,
		direct_pref_base: band.base,
		rule_pref_base: RULE_PREF_BASE,
		catch_all_pref_base: CATCH_ALL_PREF_BASE,
		catch_all_table: CATCH_ALL_TABLE,
		wan_table_base: WAN_TABLE_BASE,
		wan_warn_uptime: WAN_WARN_UPTIME,
		wan_error_grace: WAN_ERROR_GRACE,
		release_grace: RELEASE_GRACE,
		band: band,

		// Whether a bound address may still reach the networks this router
		// serves, and where the rules that let it sit. On by default: a binding
		// that cut a machine off its own LAN is not what anybody asked for when
		// they pinned it to a WAN.
		lan_local: local.enabled,
		local_pref_base: local.base,
		local: local
	};

	// Off the snapshot rather than out of a cursor of its own. The defaults
	// above are the shipped ones, so a router that lost /etc/config/bm_wanbind
	// still answers this question - it simply has no instances for the answer
	// to apply to, and `raw` is seven nulls.
	let raw = main.raw;

	out.rule_pref_base = numberOr(raw.rule_pref_base, RULE_PREF_BASE);
	out.catch_all_pref_base = numberOr(raw.catch_all_pref_base, CATCH_ALL_PREF_BASE);
	out.catch_all_table = numberOr(raw.catch_all_table, CATCH_ALL_TABLE);
	out.wan_table_base = numberOr(raw.wan_table_base, WAN_TABLE_BASE);
	out.wan_warn_uptime = numberOr(raw.wan_warn_uptime, WAN_WARN_UPTIME);
	out.wan_error_grace = numberOr(raw.wan_error_grace, WAN_ERROR_GRACE);
	out.release_grace = numberOr(raw.release_grace, RELEASE_GRACE);

	return out;
};

/**
 * Whether the caller sent this key at all - absent means unchanged, and
 * `enabled false` is falsy and a real instruction.
 */
function given(args, key) {
	return (type(args) == 'object') && exists(args, key);
}

function pickNumber(args, key, fallback) {
	return given(args, key) ? numberOr(args[key], fallback) : fallback;
}

/**
 * A flag out of whatever the caller sent. ubus hands a real boolean through, but
 * a shell and LuCI send the string UCI stores, and reading '0' as true would
 * switch the pools back on that somebody had just switched off.
 */
function pickFlag(args, key, fallback) {
	if (!given(args, key))
		return fallback;

	let value = args[key];

	if (type(value) == 'bool')
		return value;

	if (type(value) == 'int')
		return value != 0;

	if (type(value) == 'string')
		return !(trim(value) in [ '', '0', 'no', 'off', 'false', 'disabled' ]);

	return fallback;
}

/** The ten keys as `settings_set` reads them: absent means unchanged. */
function wanted(args, previous) {
	return {
		enabled: pickFlag(args, 'enabled', previous.enabled),
		interval: pickNumber(args, 'interval', previous.interval),
		direct_pref_base: pickNumber(args, 'direct_pref_base', previous.direct_pref_base),
		rule_pref_base: pickNumber(args, 'rule_pref_base', previous.rule_pref_base),
		catch_all_pref_base: pickNumber(args, 'catch_all_pref_base', previous.catch_all_pref_base),
		catch_all_table: pickNumber(args, 'catch_all_table', previous.catch_all_table),
		wan_table_base: pickNumber(args, 'wan_table_base', previous.wan_table_base),
		wan_warn_uptime: pickNumber(args, 'wan_warn_uptime', previous.wan_warn_uptime),
		wan_error_grace: pickNumber(args, 'wan_error_grace', previous.wan_error_grace),
		release_grace: pickNumber(args, 'release_grace', previous.release_grace),
		lan_local: pickFlag(args, 'lan_local', previous.lan_local),
		local_pref_base: pickNumber(args, 'local_pref_base', previous.local_pref_base)
	};
}

/**
 * Why these settings cannot be written, or null.
 *
 * Every refusal `settings_set` has before it touches the router, in the order it
 * has always asked them: arithmetic over the numbers, and one read of the PPPoE
 * pools' windows. Lifted out of the write so the door can ask it BEFORE a guard
 * is armed (O102): a typo in a priority used to cost `bm.agent` a snapshot and a
 * live countdown first, and the corrected call a second later was refused
 * because one was already armed.
 */
function refusalOf(args, previous, want) {
	if (want.interval < MIN_INTERVAL || want.interval > MAX_INTERVAL) {
		return (sprintf('interval %d is outside %d-%d. Below %d a full pass on a large LAN would overlap the one before it, and nothing here changes that fast',
			want.interval, MIN_INTERVAL, MAX_INTERVAL, MIN_INTERVAL));
	}

	if (want.direct_pref_base < 1 || want.direct_pref_base + previous.band.span - 1 > MAX_PREF) {
		return (sprintf('direct_pref_base %d cannot hold the %d ip rule priorities a binding band is',
			want.direct_pref_base, previous.band.span));
	}

	if (want.rule_pref_base < 1 || want.rule_pref_base > MAX_PREF)
		return (sprintf('rule_pref_base %d is not an ip rule priority', want.rule_pref_base));

	if (want.direct_pref_base + previous.band.span > want.rule_pref_base) {
		return (sprintf('direct_pref_base %d opens a band of %d that reaches %d, which is not below rule_pref_base %d. A binding numbered up there is adopted by an instance as one of its own client assignments, found to have no lease behind it, and deleted on the next pass',
			want.direct_pref_base, previous.band.span,
			want.direct_pref_base + previous.band.span - 1, want.rule_pref_base));
	}

	if (want.catch_all_pref_base - want.rule_pref_base < MIN_PREF_SPAN) {
		return (sprintf('only %d ip rule priorities between rule_pref_base %d and catch_all_pref_base %d; at least %d are needed, and that number is also the most clients one instance could seat',
			want.catch_all_pref_base - want.rule_pref_base, want.rule_pref_base,
			want.catch_all_pref_base, MIN_PREF_SPAN));
	}

	// The escapes have to be read before every binding and before every
	// assignment, which is what being below both bases means. Refused rather
	// than corrected: a base that reaches into the binding band is the same as
	// having no escapes at all, silently, on a router where every page reads
	// bound.
	if (want.local_pref_base < 1 || want.local_pref_base + previous.local.span - 1 > MAX_PREF) {
		return (sprintf('local_pref_base %d cannot hold the %d ip rule priorities the LAN-local band is',
			want.local_pref_base, previous.local.span));
	}

	if (want.local_pref_base + previous.local.span > want.direct_pref_base) {
		return (sprintf('local_pref_base %d opens a band of %d that reaches %d, which is not below direct_pref_base %d. The LAN-local rules have to be read before every binding, or a bound address is sent out of its WAN addressed to a network on the other side of this router',
			want.local_pref_base, previous.local.span,
			want.local_pref_base + previous.local.span - 1, want.direct_pref_base));
	}

	if (want.catch_all_table < 1 || want.catch_all_table > MAX_TABLE)
		return (sprintf('catch_all_table %d is not a routing table number', want.catch_all_table));

	if (want.catch_all_table == bands.TABLE_MAIN || want.catch_all_table == bands.TABLE_LOCAL) {
		return (sprintf('catch_all_table %d is the router\'s own main or local table; putting an `unreachable default` in it would take the router off the network',
			want.catch_all_table));
	}

	// The other half of the promise `bm.model.tables` makes: the pool refuses a
	// `table_base` that reaches this band, and this refuses a band that reaches a
	// pool's window. Without it a base could be set that every candidate falls
	// inside, and `allocateWanTable` then returns 0 for every WAN with a refusal
	// naming a remedy that makes it worse.
	// One read of the pools, two ends of the band tested against it. Reading the
	// file twice to ask two halves of one question is how two answers about one
	// router come to disagree.
	let windows = pools.windows(pools.read());
	// Only when this call is the one moving it. `want.wan_table_base` carries the
	// stored value forward when the key is absent, so testing the value refused
	// every unrelated settings change on a router that already had an
	// overlapping base - including the capacity report's own button for turning
	// LAN-local rules back on. A base already on disk is what `bandOnPool` and
	// the capacity `tables` finding are for.
	let moving = exists(args, 'wan_table_base') &&
		want.wan_table_base != previous.wan_table_base;
	let onPool = moving ? pools.inWindow(windows, want.wan_table_base) : null;

	if (moving && onPool == null)
		onPool = pools.inWindow(windows, want.wan_table_base + WAN_TABLE_SPAN - 1);

	if (onPool != null) {
		return (sprintf('wan_table_base %d opens %d-%d, which overlaps pool %s\'s table window %d-%d. Move one of the two so the windows do not meet',
			want.wan_table_base, want.wan_table_base, want.wan_table_base + WAN_TABLE_SPAN - 1,
			onPool.id, onPool.from, onPool.to));
	}

	if (want.wan_table_base < 1 || want.wan_table_base + 999 > MAX_TABLE) {
		return (sprintf('wan_table_base %d cannot hold the thousand routing table numbers a WAN is given one out of; the highest is %d',
			want.wan_table_base, MAX_TABLE));
	}

	for (let one in [ [ 'wan_warn_uptime', want.wan_warn_uptime ], [ 'wan_error_grace', want.wan_error_grace ], [ 'release_grace', want.release_grace ] ]) {
		if (one[1] < 0 || one[1] > MAX_GRACE)
			return (sprintf('%s %d is not a number of seconds; 0 to %d', one[0], one[1], MAX_GRACE));
	}

	return null;
}

/**
 * Change `config wanbind 'main'` - the guarded half of `set` below.
 *
 * Absent means unchanged, as everywhere else here. Two of the ten do something
 * beyond being written:
 *
 * `interval` re-arms the timer through `schedule()`, so a router told to
 * reconcile every ten seconds does not wait out the old interval first.
 *
 * `enabled` going false takes every instance's rules off *before* the section
 * says so, and that ordering is the whole of why this method exists rather than
 * a `uci set`. The daemon decides what to look at by reading its config, so a
 * switched-off pool is one it never reads again - and its rules would stay on
 * the router with nothing left that knew whose they were, the catch-all
 * included, which is a LAN pointed at an unreachable table by nobody. The
 * hand-placed bindings are untouched: `enabled` is the instance half's switch
 * and says nothing about them.
 *
 * A band that is not usable afterwards is put back and refused. It is the one
 * setting whose being wrong is silent - every future `bind` is refused by a
 * sentence about a number nobody remembers changing.
 */
function apply(args) {
	let snap = cfg.snapshot();

	let previous = read(snap);
	let want = wanted(args, previous);

	let refuse = function(reason) {
		return { ok: false, reason: reason, settings: previous };
	};

	let no = refusalOf(args, previous, want);

	if (no)
		return refuse(no);

	// The rules come off before the config stops describing them. Every usable
	// instance, one at a time and by its own numbers, and the whole call is
	// refused if any of them cannot be done - which is what packages/README.md
	// says Stop does, said here in the one place that can do it.
	if (previous.enabled && !want.enabled) {
		for (let one in cfg.configured(snap)) {
			if (!one.usable)
				continue;

			let out = flushCtl.flush({ instance: one.id });

			if (!out.ok) {
				return refuse(sprintf('the pools were left switched on: %s\'s rules could not be taken off (%s), and switching off while they are still on the router leaves a LAN pointed at an unreachable table with nothing left maintaining it. Try again, or run `bmwan flush --instance %s` first',
					one.id, out.reason, one.id));
			}
		}
	}

	let raw = bindCtl.rawSection('main');
	let uci = prep.openConfig();

	if (!uci) {
		return refuse('nothing was written: /etc/config could not be opened, so /etc/config/bm_wanbind is exactly as it was. Check that the overlay is mounted and writable');
	}

	uci.set(PACKAGE, 'main', 'wanbind');
	uci.set(PACKAGE, 'main', 'enabled', want.enabled ? '1' : '0');
	uci.set(PACKAGE, 'main', 'interval', sprintf('%d', want.interval));
	uci.set(PACKAGE, 'main', 'direct_pref_base', sprintf('%d', want.direct_pref_base));
	uci.set(PACKAGE, 'main', 'rule_pref_base', sprintf('%d', want.rule_pref_base));
	uci.set(PACKAGE, 'main', 'catch_all_pref_base', sprintf('%d', want.catch_all_pref_base));
	uci.set(PACKAGE, 'main', 'catch_all_table', sprintf('%d', want.catch_all_table));
	uci.set(PACKAGE, 'main', 'wan_table_base', sprintf('%d', want.wan_table_base));
	uci.set(PACKAGE, 'main', 'wan_warn_uptime', sprintf('%d', want.wan_warn_uptime));
	uci.set(PACKAGE, 'main', 'wan_error_grace', sprintf('%d', want.wan_error_grace));
	uci.set(PACKAGE, 'main', 'release_grace', sprintf('%d', want.release_grace));
	uci.set(PACKAGE, 'main', 'lan_local', want.lan_local ? '1' : '0');
	uci.set(PACKAGE, 'main', 'local_pref_base', sprintf('%d', want.local_pref_base));

	if (uci.commit(PACKAGE) === null)
		return refuse('the settings would not commit to /etc/config/bm_wanbind; the file may be read-only or the overlay full');

	// The file has changed, so the read this call arrived with describes a
	// router that no longer exists. Everything below asks what was actually
	// written, which is not the question every line above was asking.
	snap = cfg.snapshot();

	// Read back through the daemon's own readers rather than trusted, exactly
	// as a section is. The band is the one that can fail here: it is worked out
	// from where the instances have put their priority ranges, so a
	// direct_pref_base that is fine on its own may still reach one of them.
	let after = read(snap);

	// Only when this call moved the base, which is the distinction the
	// `wan_table_base` gate a few lines above draws. Read as a value, an unrelated
	// save - a pass interval, `lan_local`, the capacity report's own button - was
	// written to flash and rolled straight back on any router whose band already
	// reached an instance's `rule_pref_base`, because `want` carries the stored
	// base forward and the read-back refuses the same number again.
	//
	// Gated instead on the band having *been* usable, a save that moves the base
	// from one unusable number to another went through unrefused: the pre-write
	// test compares against the main section's `rule_pref_base` while `bandFrom`
	// compares against each instance's own, which is lower. So the question is
	// whether this call moved it, and a band that was already unusable and is not
	// being moved is the capacity report's to raise.
	if (!after.band.usable && exists(args, 'direct_pref_base') &&
	    want.direct_pref_base != previous.direct_pref_base) {
		bindCtl.restore('main', raw, 'settings');
		return refuse(after.band.reason);
	}

	// The two that are not only a value in a file.
	seats.setMain(cfg.main(snap));
	passCtl.schedule();

	// Switched back on: a pass now rather than in up to `interval` seconds,
	// for the reason `bind` runs one - somebody who pressed this is watching a
	// LAN full of clients that are not bound yet.
	if (!previous.enabled && after.enabled)
		passCtl.pass();

	notice(sprintf('settings: pools are %s, reconciling every %ds', after.enabled ? 'on' : 'off', after.interval));

	return { ok: true, reason: null, settings: after };
};

/**
 * `settings_set`: the one T63 verb on §5.2's closed arming list.
 *
 * `(args, done, caller)` is `bm.ctl.guarded.withGuardAsync`'s calling shape, the
 * same one `bm.pppoe.ctl.settings.set` has: `done` is how a deferred ubus request
 * is answered, and `caller` is how `bm.agent` is asked. The refusals that cost
 * nothing are answered first, through `refusedBeforeGuard`, so a call that was
 * never going to write arms nothing; everything that writes - the flush when the
 * pools are switched off, the section, the read-back - runs inside the guard.
 */
export function set(args, done, caller) {
	let sent = (type(args) == 'object') ? args : {};
	let previous = read(cfg.snapshot());
	let no = refusalOf(sent, previous, wanted(sent, previous));

	if (no)
		return refusedBeforeGuard(no, { settings: previous }, done);

	return withGuardAsync(sent.guard, 'settings_set', () => apply(sent), caller, done);
};

/** `settings_get`: the main section with the shipped defaults filled in. */
export function get() {
	return read();
};
