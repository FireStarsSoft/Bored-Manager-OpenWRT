// One word, quoted so that a shell - and UCI's own file format, which quotes
// the same way - reads it back as exactly these bytes.
//
// Its own file rather than a tenth function in `lib/uci_values.uc`, and the
// reason is worth writing down rather than leaving to be re-derived. §4.1 puts
// `quote(word)` in `api/shell.uc` and §5.0 puts `uci_values.quote` in lib; they
// are one function and the design never says which home wins, which the T11
// port recorded as an ambiguity. Correcting four wrong sentences in
// `uci_values.uc` took that file to 193 of the 200-line lib ceiling, and
// `packages/docs/layers.md#table:allowlist` is not a row this task may raise - its allowlist
// may not grow. `layers.md#anchor:counting-lines` answers exactly that case in its own words:
// "split by behaviour, don't cut comments."
//
// So it splits, and the seam is behavioural rather than arithmetic: everything
// left in `uci_values` reads a value somebody else wrote, and this renders one
// for somebody else to read. `api/shell` (T12) imports this and writes no
// second spelling; so may `api/uci_text`, whose file format quotes the same
// way. It is lib rather than api because it touches nothing outside the
// process, and `api -> lib` is the allowed direction (§1.2).

import { replaceText as replace } from 'bm.lib.pattern';

/**
 * A single-quoted string in POSIX sh has no escapes at all, so the only thing
 * that can end it is a `'`: the quote is closed, an escaped quote is appended
 * outside it, and a new one is opened. `it's` becomes `'it'\''s'`.
 *
 * An int is spelled out in decimal rather than quoted as nothing, because
 * `system(argv, ms)` renders one with `ucv_to_string`
 * (`ucode-src/lib.c:3976-3977`, the `UC_ARRAY` arm) and §4.1's `capture` is
 * that same argv put through `join(' ', map(argv, quote))`.
 * Two spellings of one command that must not
 * disagree: `run(['sleep', 3])` sleeps for three seconds, and `capture` of the
 * same argv without this arm would run `sleep ''`.
 *
 * Everything else - null, a bool, an object, an array, a double - is an empty
 * quoted word. `system` would write those as `null`, `true` or `Infinity`
 * (`'' + 1e400` on the pinned build), each of them a word a command would try
 * to read as an operand; an empty operand is the safer of the two
 * disagreements, and T12's builder allowlist is where an argv carrying one is
 * refused rather than rendered at all.
 */
export function quote(word) {
	let one = (type(word) == 'string') ? word : '';

	if (type(word) == 'int')
		one = '' + word;

	return '\'' + replace(one, /'/g, '\'\\\'\'') + '\'';
};
