// The harness itself: an assertion label survives a 4 KB stdout flush boundary
// with stderr being written across it. O57/D85, and the only probe in this tree
// whose subject is the plumbing rather than a module.
//
// WHAT WENT WRONG, MEASURED RATHER THAN FEARED. ucode flushes stdout in 4 KB
// blocks and writes stderr unbuffered. `scripts/check-ucode.sh` used to capture
// a probe with `2>&1`, which does not interleave the two by LINE - it
// interleaves them by flush. So an assertion line that happened to cross a
// boundary came back cut in half with a log line spliced into the middle:
//
//     ok    segment-0-...-segment-bm-agent: notice this-is-the-splice
//
// `scripts/teeth.mjs` looks a case's `expect` up among the assertion names its
// probe printed (`runBaseline`, `scripts/teeth.mjs:1197-1212`), so a frozen
// case whose label straddled a boundary was REFUSED on a tree where nothing was
// wrong. Two labels were shortened to make it go away; that lowered the
// probability and fixed nothing. The fix is that `check-ucode.sh` no longer
// merges the streams - stdout is captured alone and stderr is printed after it
// when a run fails, which loses no diagnostic and cannot splice.
//
// WHY THE FIX IS NOT IN `bm/lib/log.uc`. The obvious-looking repair is to stop
// `capture()` also writing the line with `warn`. That would be wrong, and
// `packages/ci/probes/lib-log.uc:117-131` is the assertion that says so: a
// captured line MUST still reach stderr, so that a probe which fails while a
// capture is open still shows what the daemon said. Suppressing it would trade
// a harness bug for a blind spot in every failure report.
//
// HOW THIS FILE PROVES IT. It counts the bytes it has printed - every `check`
// line is exactly `16 + length(label)` bytes, because `  ok    ` is 8, ` = ` is
// 3, `%J` of `true` is 4 and the newline is 1 - fills stdout to just under
// 4096, then makes ONE assertion with a label long enough to cross the
// boundary, and writes to stderr immediately afterwards, while the tail of that
// line is still sitting in the buffer. That is the exact shape that used to
// splice. `packages/ci/teeth/lib.json` carries a case whose `expect` is that
// long label.
//
// THAT THE CASE COULD NOT BE PLANTED BEFORE THE REPAIR IS MEASURED, NOT
// REASONED. It was written here as a reasoned claim first, and then run three
// ways on 2026-09-10 against a one-case manifest holding only that case:
//
//   with the repair          1/1 case(s) proved teeth, exit 0
//   with `2>&1` put back     0/1, REFUSED before the tree was touched, exit 2
//   with the repair again    1/1, exit 0
//
// and the refusal names the half that breaks rather than some other failure:
// "check-ucode.sh --probe reported ok (bm-probe-ok) - an expect that names no
// assertion of the unmutated probe cannot be proven red, only printed". The
// probe stays GREEN; what the merge destroys is the baseline's ability to find
// the label among the assertions it printed. The script was restored from a
// byte-identical copy afterwards and `check-teeth` re-run.

import { prefix, notice } from 'bm.lib.log';

import { check, report } from 'probe';

// The line `check` prints is `  ok    <label> = <value>\n`. With a value of
// `true` that is 8 + length(label) + 3 + 4 + 1.
let printed = 0;

function fill(target) {
	while (printed < target) {
		let label = 'stdout filler, so the long label below starts near a flush boundary ' +
			sprintf('%04d', printed);

		check(label, true, true);
		printed += 16 + length(label);
	}
}

// ------------------------------------------------------------- the boundary

// 4048, not 4030: the filler label is 72 characters, so each line is exactly 88
// bytes and the counter lands on a multiple of 88. NOTHING may be printed
// between this call and the long label below - an extra assertion of its own
// would push the long line's START past 4096 and the boundary would fall in the
// filler instead, which is the mistake this comment exists to stop the next
// reader repeating. It was made once here, and the probe passed against a
// deliberately un-repaired check-ucode.sh, which is how it was caught.
fill(4030);

// The label below is 150 characters, so the line is 166 bytes and crosses 4096
// from a start under it. The assertion is a real one - a tag outside the shape
// leaves the prefix alone, `bm/lib/log.uc:44` - and `packages/ci/teeth/lib.json`
// reds it by widening that shape.
prefix('bm-wanbind');

check('A LABEL THIS LONG IS EXACTLY WHAT USED TO BE CUT IN HALF BY A FLUSH BOUNDARY, and the tag it asserts on is that a name outside the shape leaves the prefix alone',
	prefix('Not A Tag'), 'bm-wanbind');

// Straight after, while the tail of that line is still in the buffer. This is
// the write that used to land in the middle of it.
notice('the stderr write that used to splice the line above');

check('and the prefix is still what it was', prefix('Not A Tag'), 'bm-wanbind');
check('the byte counter landed where the boundary needs it', (printed == 4048), true);

// A second one, past the boundary, so a fix that only saved the first line
// would still be caught.
check('A SECOND LONG LABEL PAST THE BOUNDARY, because a repair that rescued only the first line across a flush would leave every later assertion in a long probe exactly as broken as before',
	prefix('bm-pppoe'), 'bm-pppoe');

notice('a second stderr write, after the second long label');

check('the prefix took the well-formed name', prefix('Not A Tag'), 'bm-pppoe');

report();
