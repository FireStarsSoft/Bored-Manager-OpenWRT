// One finding, and the three things a caller does with a list of them.
//
// A finding is the row a surface colours: a level, the field it points at, and
// a sentence somebody reads. Three files spell it today and no two agree:
//
//   `bm/wanbind/model/bind_plan.uc:110-112`
//                                 returns `{level, label, detail}` and leaves
//                                 `detail` exactly as it arrived - `null`
//                                 included, which renders as the word "null"
//                                 in a table cell that took it for a string.
//   `bm/pppoe/config.uc:752`      PUSHES into a list the caller passes in, and
//                                 coerces a falsy `detail` to `''`. So the two
//                                 disagree on the empty case AND on who owns
//                                 the array.
//   `bm/capfind.uc:52`            a different shape entirely - `{key, level,
//                                 label, detail, fix, values}` - because the
//                                 capacity page offers a button per row. That
//                                 one is NOT folded in here: it is the agent's
//                                 own model and it splits into
//                                 `agent/model/capacity_findings.uc` at T36
//                                 (§5.2). This file is §5.1's three-key shape,
//                                 and nothing else.
//
// The shape wins that `pppoe/config.uc` has: `detail` is always a string. A
// surface that has to test whether a sentence is a sentence before printing it
// is a surface that will one day forget to, and 2.5.0's `bm/wanbind/service.uc`
// had seventy-eight call sites that all passed a real one - so normalising costs nothing
// there and closes the hole here.
//
// LEVELS ARE NOT VALIDATED, and that is deliberate. The vocabulary is frozen
// in `packages/contract/enums.json` (`findingLevel`: `error`, `warning`,
// `info`, `pass`) and checked by `scripts/check-contract.mjs` where the reply
// that carries it is declared. A model that also refused a fourth word would
// be a second reader of that enum - and a wrong one the day the enum grows,
// silently dropping rows a router meant to send. What this file guarantees is
// the SHAPE; `hasError` then asks the one question the envelope turns on.
//
// `refusal()` is `bm.lib.errors.refusal` with a `findings` key, and is a
// wrapper rather than a rewrite for the reason that file's own header gives:
// "`findings[]` is carried through untouched as one of `extra`'s keys; its
// shape belongs to `bm.model.findings`, which arrives at T31"
// (`packages/bm-agent/files/usr/share/ucode/bm/lib/errors.uc:18-20`). This is
// that arrival, taking the half it was left.

import { refusal as envelope } from 'bm.lib.errors';

/**
 * One row: a level a surface can colour, a field it can point at, a sentence.
 *
 * `bm/wanbind/model/bind_plan.uc:110-112` with the two coercions the other spelling has.
 * A non-string `level` or `label` becomes `''` rather than travelling as a
 * number that a view would compare against `'error'` and never match.
 */
export function finding(level, label, detail) {
	return {
		level: (type(level) == 'string') ? level : '',
		label: (type(label) == 'string') ? label : '',
		detail: (type(detail) == 'string') ? detail : ''
	};
};

/**
 * Whether anything in the list stops the write.
 *
 * 2.5.0's `bm/wanbind/service.uc` `hasError` verbatim, plus the guard it did not need there
 * and does here: this one is called on lists that came from a read, and a read
 * that did not happen answers `null` (§4 convention 2). `hasError(null)` is
 * therefore "nothing said no", not a crash - the caller has already decided
 * what an unread thing means before it gets here.
 *
 * A row that is not an object cannot carry a level, so it cannot be the error.
 * That is not tolerance for junk: `merge()` below is where junk is dropped, and
 * this stays a pure question so that asking it never edits anything.
 */
export function hasError(findings) {
	if (type(findings) != 'array')
		return false;

	for (let one in findings) {
		if (type(one) == 'object' && one.level == 'error')
			return true;
	}

	return false;
};

/**
 * Several checks' lists as one list, in the order they were checked.
 *
 * Takes an ARRAY OF LISTS, not a variadic - ucode has rest parameters, but
 * nothing else in this tree uses them and a caller building the lists in a
 * loop wants the array anyway (`instanceCheck` collects one list per section).
 *
 * Three things it does that `push` in a loop does not:
 *
 *   - a `null` list is skipped, because "this check did not run" is a state
 *     that reaches here (§4 convention 2) and it is not an empty check;
 *   - every row is put through `finding()`, so a list built by the old pppoe
 *     spelling arrives in this one's shape rather than beside it;
 *   - a row that is not an object is DROPPED rather than normalised into an
 *     all-empty finding, because an empty row renders as a blank line in a
 *     table and a blank line is the one thing a findings list must never say.
 *
 * Duplicates are kept. Two checks that both noticed the same thing said it
 * twice, and this file does not get to decide that one of them was wrong -
 * the sentences carry ids (`bm/wanbind/ctl/instance_findings.uc:1000`,
 * `bm/wanbind/ctl/instance_set.uc:199`), so two rows that are
 * byte-identical are two rows about the same thing and the caller that built
 * both is where that is worth fixing.
 */
export function merge(lists) {
	let out = [];

	if (type(lists) != 'array')
		return out;

	for (let list in lists) {
		if (type(list) != 'array')
			continue;

		for (let one in list) {
			if (type(one) != 'object')
				continue;

			push(out, finding(one.level, one.label, one.detail));
		}
	}

	return out;
};

/**
 * The refusal envelope §6a gives a write that a check said no to.
 *
 * `{ok:false, reason, findings}` - `bm.lib.errors.refusal` for the first two
 * keys and this file for the third, which is the split that file's header
 * asks for. `findings` is always an array, empty included: a caller rendering
 * `reply.findings` must not have to test for the key first, and a refusal
 * with no rows is a real answer (`instanceCheck`'s `refuseInstanceId` road,
 * `bm/wanbind/ctl/instance_findings.uc:1000`, builds exactly one row precisely so the list is never
 * empty there - other callers have no such row to build).
 *
 * `extra` is anything else the answer carries. It is filled in FIRST by
 * `errors.refusal`, so neither it nor a `findings` key inside it can overwrite
 * the two things this envelope exists to state.
 */
export function refusal(reason, findings, extra) {
	let out = envelope(reason, extra);

	out.findings = (type(findings) == 'array') ? merge([ findings ]) : [];

	return out;
};
