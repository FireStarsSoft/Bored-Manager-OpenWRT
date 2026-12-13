// The four roads out of `rtnl.request`, and what `apply()` can still say about
// each of them. Split from `./rtnl_writes.uc` for the buffering reason
// `./rtnl.uc`'s header gives.
//
// WHY A STAND-IN MODULE AND NOT THE FAKE KERNEL. `packages/ci/fakes/rtnl.uc`
// produces two of the four: `null` with an empty socket (the write landed) and
// `false` with a sentence in it (the kernel refused, in words). The other two
// are the ones this file exists for, and neither can be asked for:
//
//   - `null` WITH A COMPLAINT IN THE SOCKET. That is an ARGUMENT error:
//     `err_return(NLE_INVAL, NULL)` (`ucode-src/lib/rtnl.c:3457-3464`) with
//     `err_return` itself `set_error(code, ...); return NULL;` (`:100`) - the
//     call answers ucode `null` and leaves the error behind in one breath, so
//     clearing the socket first cannot pre-empt it. The shipped code read the
//     one-shot socket twice on this road and threw the sentence away.
//   - `false` WITH AN EMPTY SOCKET. STATE_ERROR with nothing in `last_error`
//     (`:3554-3564` answers `false`; `uc_nl_error` answers null while
//     `last_error.code` is 0, `:3316-3317`). It is the one road where the
//     `=== false` branch is the only thing that notices, and the error string
//     alone cannot see it.
//
// WHAT IT IS NOT EVIDENCE FOR: there is no errno anywhere. The module exports
// a STRING built by `strerror()` (`rtnl.c:3358`) and nothing else, so every
// number below is this tree translating C-locale English. A router under
// another locale answers -1 for all of them - said in `bm/api/rtnl_rules.uc`'s
// header, and not fixable from here.

import * as rtnl from 'bm.api.rtnl';
import * as log from 'bm.lib.log';

import * as kernel from 'rtnl';

import { check, report } from 'probe';

log.capture();

const C = kernel.const;

// One op, sent four times against four different stand-ins. `apply()` is what
// is read because it is the only export that answers with the sentence's
// meaning rather than a boolean.
const OPS = [ [ 'add', 'src', 100, '10.0.0.7/32', 201 ] ];

/** A module that answers `answer` to every request and hands out `text` once,
 * exactly as `uc_nl_error` does - it clears the slot on the way out
 * (`set_error(0, NULL)`, `rtnl.c:3333`), so a second read is empty. */
function standIn(answer, text) {
	let pending = null;

	return {
		'const': C,
		request: function(cmd, flags, message) {
			pending = text;

			return answer;
		},
		error: function() {
			let out = pending;

			pending = null;

			return out;
		}
	};
}

// ------------------------------------------- null plus a complaint: road three

check('a stand-in answering null with a complaint attaches',
	rtnl.attach({ rtnl: standIn(null, 'RTNETLINK answers: File exists') }), true);

check('THE SENTENCE SURVIVES A null ANSWER - the socket is read ONCE, so an argument error still names what it was',
	rtnl.apply(OPS)[0], 17);

// ------------------------------------------ false plus an empty slot: road four

check('a stand-in answering false with nothing in the socket attaches',
	rtnl.attach({ rtnl: standIn(false, null) }), true);

check('A REFUSAL WITH NO WORDS IS STILL A REFUSAL - this is the one road where the === false branch is the only thing that notices',
	rtnl.apply(OPS)[0], -1);

// ---------------------------------------------------------------- the ERRNOS
//
// Four sentences `strerror()` produces for the errors this package actually
// meets, mapped back to the number §4.9 says `apply()` answers with.

check('the kernel refusing a rule it cannot parse comes back as EINVAL and not as -1',
	rtnl.attach({ rtnl: standIn(false, 'RTNETLINK answers: Invalid argument') }) &&
		rtnl.apply(OPS)[0] == 22, true);
check('ENOENT keeps its own number too',
	rtnl.attach({ rtnl: standIn(false, 'RTNETLINK answers: No such file or directory') }) &&
		rtnl.apply(OPS)[0] == 2, true);
check('and a sentence nothing here recognises is -1, never a number invented for it',
	rtnl.attach({ rtnl: standIn(false, 'RTNETLINK answers: Operation not supported') }) &&
		rtnl.apply(OPS)[0] == -1, true);

// ------------------------------------------------------------- the dump count
//
// `ruleDumpsMade()` counts netlink ROUND TRIPS, not answers. A dump the socket
// refused cost one just the same, and a counter that hid the expensive
// failures would be worth less than none - which is a claim nothing held
// before this assertion existed.

check('the fake kernel goes back on', rtnl.attach({ rtnl: kernel }), true);

kernel.setRules([]);
kernel.setRulesReadable(false);
rtnl.resetRuleDumps();

check('a refused dump answers null', rtnl.rules(), null);
check('AND STILL COUNTS - the round trip was paid for whether or not the socket answered',
	rtnl.ruleDumpsMade(), 1);

kernel.setRulesReadable(true);

report();
