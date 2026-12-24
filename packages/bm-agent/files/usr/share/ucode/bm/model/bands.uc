// Where every ip rule this router writes is numbered, and the three table
// numbers the kernel keeps for itself.
//
// FOUR BANDS, IN ONE ORDER, AND THE ORDER IS THE WHOLE RULE. The kernel takes
// the lowest matching rule, so what is read first decides:
//
//   local      18000 + 64      one `to <this LAN> lookup main` per LAN, read
//                              before every binding - without them a bound
//                              machine reaches the internet and not the
//                              printer on the next desk, because its WAN's
//                              table knows only how to leave the building
//                              (`wanbind/config.uc:427-447`)
//   direct     19000 + 1000    the hand-placed one-to-one bindings; 1000 is
//                              `DIRECT_PREF_SPAN` in the module's records.ts
//                              and 19000 its `directPrefBase` default, and
//                              both halves have to agree about the width or
//                              the app allocates a number the router refuses
//                              (`wanbind/config.uc:419-424`)
//   rule       20000           an instance's per-client assignments
//                              (`wanbind/config.uc:302`)
//   catch-all  30000           the fail-closed fence at the bottom of an
//                              instance (`wanbind/config.uc:303`)
//
// A binding numbered above `rule_pref_base` is not merely out of order: the
// instance adopts that rule as one of its own client assignments, finds no
// lease behind it, and deletes it on the next pass - once per pass, for ever,
// with nothing on any surface saying why that address keeps losing its WAN
// (`wanbind/config.uc:406-417`). That is the failure this file exists to
// refuse.
//
// REFUSE, NEVER SHIFT. `nesting()` answers findings and no numbers. Nothing
// here corrects a base, widens a span or picks a different one, because the
// two daemons and the app all allocate out of these bands independently: a
// module that quietly moved `direct_pref_base` would move it for one reader
// and not the other three, and the router would then have two answers about
// where a binding lives. Every 2.5.0 producer of these sentences refuses too
// (`wanbind/service.uc:6093-6127` and `wanbind/config.uc:182-215`, both AS THEY
// STOOD IN 2.5.0 - neither file holds those lines now, and this citation is a
// record of where the sentences came from rather than somewhere to go and look).
//
// WHY THE KERNEL'S THREE TABLE NUMBERS ARE HERE AND NOT IN `tables.uc`. §5.1
// puts them in this file's row, and the reason holds up: 253/254/255 are not
// an allocation policy, they are a fact about Linux, and `tables.uc` imports
// them from here rather than either file spelling them twice. **253 is
// deliberately usable**: OpenWrt leaves `default` empty, and a table with
// nothing in it is the natural home for `unreachable default`
// (`wanbind/config.uc:58-61`).
//
// ONE THING THIS FILE DOES NOT DO: check a band against the ROUTER. Whether
// 19000 is free is a question about rules netlink would have to be asked for,
// which is a controller's job through `api/rtnl`. This says only what the
// numbers must be with respect to each other.

import { number } from 'bm.lib.uci_values';
import { finding, hasError } from 'bm.model.findings';

/** The LAN-local escapes: one rule per LAN, read before every binding.
 * `wanbind/config.uc:446-447`. */
export const LOCAL_PREF_BASE = 18000;
/** The width of the LAN-local band above `LOCAL_PREF_BASE`: 64 ip rule
 * priorities, one per LAN. Read by `defaults()` and `asked()` below to fill a
 * caller's `local_pref_base`/`local_span` pair, and imported (under a local
 * `LOCAL_PREF_SPAN` alias) by `bm.wanbind.ctl.readiness` and
 * `bm.wanbind.model.config_bindings`, which compare a configured
 * `local_pref_base` against this same span before writing a rule. */
export const LOCAL_PREF_SPAN = 64;

/** The hand-placed one-to-one bindings. `wanbind/config.uc:423-424`. */
export const DIRECT_PREF_BASE = 19000;
/** The width of the hand-placed one-to-one band above `DIRECT_PREF_BASE`:
 * 1000 ip rule priorities, mirrored in the app's own `records.ts` (see the
 * file header above). Read by `defaults()`/`asked()` below, by
 * `bm.wanbind.model.config_bindings`'s own band-width check, and reported
 * back through `bm.agent.model.capacity_constants`'s `DIRECT_PREF_SPAN` row -
 * a probe checks that row's `calibrate` field names `bm/model/bands.uc`
 * rather than the pre-T31 `bm/wanbind/config.uc` it used to carry its own
 * copy under. */
export const DIRECT_PREF_SPAN = 1000;

/** An instance's per-client assignments. `wanbind/config.uc:302`. */
export const RULE_PREF_BASE = 20000;

/** The fail-closed fence at the bottom of an instance.
 * `wanbind/config.uc:303`. */
export const CATCH_ALL_PREF_BASE = 30000;

/**
 * How far above the catch-all base an instance may be seated: one priority per
 * instance, taken in order, so a router with three numbers them 30000, 30001
 * and 30002. `wanbind/service.uc`'s own constant until T62, and here since T63
 * because the no-state flush has to recognise a fence nobody remembers by the
 * band it sits in - the question this file exists to answer once.
 */
export const CATCH_ALL_SPAN = 1000;

/**
 * The room an instance needs between its client rules and its catch-all,
 * which is also the largest number of clients it can seat. A range narrower
 * than this is a configuration that would run out during an ordinary evening.
 * `wanbind/config.uc:47-50`.
 */
export const MIN_PREF_SPAN = 64;

/** The kernel's own ceiling for an ip rule priority. `wanbind/config.uc:450`. */
export const MAX_PREF = 0x7fffffff;

/**
 * The three Linux keeps, and the highest number there is.
 *
 * 253 `default`, 254 `main`, 255 `local`. Only 254 and 255 are refused: a
 * catch-all in 253 is deliberate (`wanbind/config.uc:58-61`,
 * `:212-215`). `wanbind/config.uc:61` names the ceiling.
 */
export const TABLE_DEFAULT = 253;
/** Linux's own `main` routing table - the one a default route lands in when
 * no policy rule points elsewhere first. `tableRefusal()` below refuses a
 * caller that tries to write a rule into it (a rule pointing at 254 would
 * send an address out over whichever connection the router already prefers,
 * while every surface still reads that address as bound to a WAN), and
 * `bm.wanbind.ctl.lan`, `.rules`, `.settings`, `.instance_findings`,
 * `bm.wanbind.model.direct_resolve`, `.rules_plan`, `.monitor_report`,
 * `.monitor_reasons`, `.monitor_classify`, `.bind_plan`, `.config_bindings` and
 * `.config_instances` all re-read this constant for the same comparison. */
export const TABLE_MAIN = 254;
/** Linux's own `local` table, which holds the router's own addresses and no
 * way off the router. `tableRefusal()` below refuses the same write into it
 * that it refuses for `TABLE_MAIN`, and the same `bm.wanbind.*` callers that
 * read `TABLE_MAIN` compare a configured table number against this one right
 * beside it before accepting either. */
export const TABLE_LOCAL = 255;
/** The highest routing table number Linux allows. `tableRefusal()` below is
 * the one place in this file that bounds a table number against it directly;
 * `bm.wanbind.ctl.settings`, `.instance_findings`, `bm.wanbind.model.config_instances`,
 * `.config_bindings` and `.bind_plan` each import it (`settings.uc` re-exports
 * its own copy as `MAX_TABLE`) to refuse a `catch_all_table` or
 * `wan_table_base` above it rather than repeating 65535. */
export const MAX_TABLE = 65535;

/**
 * The four bands as they ship, as data.
 *
 * A fresh object every call, deliberately: a caller that reads the defaults
 * and then overwrites one of them must not be editing the constant every
 * other caller reads next.
 */
export function defaults() {
	return {
		local: { base: LOCAL_PREF_BASE, span: LOCAL_PREF_SPAN },
		direct: { base: DIRECT_PREF_BASE, span: DIRECT_PREF_SPAN },
		rule: { base: RULE_PREF_BASE },
		catchAll: { pref: CATCH_ALL_PREF_BASE }
	};
};

/** A band's last priority: base + span - 1. Nowhere else spells the -1. */
export function top(base, span) {
	return base + span - 1;
};

/**
 * Whether a routing table number is one a caller may write into.
 *
 * A sentence or null, `carrierRefusal`'s idiom. `main` and `local` are the
 * router's own: a rule pointing at 254 sends the address out over whichever
 * connection the router would have picked anyway while every surface reads
 * `bound`, and 255 holds the router's own addresses and no way off it
 * (`wanbind/config.uc:717-721`, `:212-215`).
 */
export function tableRefusal(table) {
	let want = number(table, 0);

	if (want < 1 || want > MAX_TABLE)
		return sprintf('%d is not a routing table number; they run from 1 to %d', want, MAX_TABLE);

	if (want == TABLE_MAIN) {
		return sprintf('table %d is the router\'s own main table. A rule pointing there sends this address out over whichever connection the router would have picked anyway, while every row on every surface reads bound', want);
	}

	if (want == TABLE_LOCAL)
		return sprintf('table %d is the local table, which holds the router\'s own addresses and no way off the router', want);

	return null;
};

/** The band layout the caller asked about, with every absent number defaulted. */
function asked(input) {
	let one = (type(input) == 'object') ? input : {};

	return {
		localPrefBase: number(one.localPrefBase, LOCAL_PREF_BASE),
		localSpan: number(one.localSpan, LOCAL_PREF_SPAN),
		directPrefBase: number(one.directPrefBase, DIRECT_PREF_BASE),
		directSpan: number(one.directSpan, DIRECT_PREF_SPAN),
		rulePrefBase: number(one.rulePrefBase, RULE_PREF_BASE),
		catchAllPref: number(one.catchAllPref, CATCH_ALL_PREF_BASE)
	};
}

/**
 * Whether these four bands nest: local below direct below rule below
 * catch-all, each with room for its own span.
 *
 * Answers `{ok, findings, bands}` - `bands` being what was actually judged,
 * so a caller can show the defaults it filled in. `ok` is false when any
 * finding is an error, which is `bm.model.findings.hasError` and not a second
 * count of the same thing.
 *
 * EVERY RULE IS CHECKED, where 2.5.0's `wanbind/service.uc:6093-6127` returned
 * on the
 * first. That is the one behaviour difference and it is deliberate: a form
 * that fixes the first refusal and is then refused by the second is a form
 * somebody fills in twice. A caller wanting 2.5.0's single sentence takes
 * `findings[0]`.
 *
 * The sentences are `settingsSet`'s, kept word for word, because they are what
 * reaches syslog, `bmwan status` and the app, and an operator who has seen one
 * of them before must not have to read a new one for the same fault.
 */
export function nesting(input) {
	let want = asked(input);
	let out = [];

	if (want.directPrefBase < 1 || top(want.directPrefBase, want.directSpan) > MAX_PREF) {
		push(out, finding('error', 'direct_pref_base',
			sprintf('direct_pref_base %d cannot hold the %d ip rule priorities a binding band is',
				want.directPrefBase, want.directSpan)));
	}

	if (want.rulePrefBase < 1 || want.rulePrefBase > MAX_PREF) {
		push(out, finding('error', 'rule_pref_base',
			sprintf('rule_pref_base %d is not an ip rule priority', want.rulePrefBase)));
	}

	if (want.directPrefBase + want.directSpan > want.rulePrefBase) {
		push(out, finding('error', 'direct_pref_base',
			sprintf('direct_pref_base %d opens a band of %d that reaches %d, which is not below rule_pref_base %d. A binding numbered up there is adopted by an instance as one of its own client assignments, found to have no lease behind it, and deleted on the next pass',
				want.directPrefBase, want.directSpan,
				top(want.directPrefBase, want.directSpan), want.rulePrefBase)));
	}

	if (want.catchAllPref - want.rulePrefBase < MIN_PREF_SPAN) {
		push(out, finding('error', 'catch_all_pref',
			sprintf('only %d ip rule priorities between rule_pref_base %d and catch_all_pref_base %d; at least %d are needed, and that number is also the most clients one instance could seat',
				want.catchAllPref - want.rulePrefBase, want.rulePrefBase,
				want.catchAllPref, MIN_PREF_SPAN)));
	}

	if (want.localPrefBase < 1 || top(want.localPrefBase, want.localSpan) > MAX_PREF) {
		push(out, finding('error', 'local_pref_base',
			sprintf('local_pref_base %d cannot hold the %d ip rule priorities the LAN-local band is',
				want.localPrefBase, want.localSpan)));
	}

	if (want.localPrefBase + want.localSpan > want.directPrefBase) {
		push(out, finding('error', 'local_pref_base',
			sprintf('local_pref_base %d opens a band of %d that reaches %d, which is not below direct_pref_base %d. The LAN-local rules have to be read before every binding, or a bound address is sent out of its WAN addressed to a network on the other side of this router',
				want.localPrefBase, want.localSpan,
				top(want.localPrefBase, want.localSpan), want.directPrefBase)));
	}

	return { ok: !hasError(out), findings: out, bands: want };
};
