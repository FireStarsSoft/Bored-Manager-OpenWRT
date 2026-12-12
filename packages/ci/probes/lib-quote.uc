// The one spelling of a shell word, against golden vectors.
//
// `quote()` was the tenth export of `bm.lib.uci_values` until the corrections
// that file needed took it to 193 of the 200-line lib ceiling; it is
// `bm.lib.shell_quote` now, and this is `lib-values.uc`'s quote section moved
// across with the vectors the move made necessary.
//
// It matters more than a coercion does. `api/shell.capture` (§4.1) is
// `system(['/bin/sh', '-c', join(' ', map(argv, quote)) + ' >' + dir + '/out'])`
// - the only place in the tree where an argv is flattened back into a string a
// shell parses - so every byte this function fails to quote is a byte `/bin/sh`
// reads as syntax. The `$`, the space, the newline and the quote below are
// there for that reason and not for tidiness.

import { quote } from 'bm.lib.shell_quote';

import { check, report, says } from 'probe';

// Written as pieces rather than as one escaped literal, because a probe that
// gets its own escaping wrong asserts the same mistake twice.

const SQ = '\'';
const ESC = SQ + '\\' + SQ + SQ;

check('a plain word is wrapped', quote('hello'), SQ + 'hello' + SQ);
check('a space is inside the quotes', quote('a b'), SQ + 'a b' + SQ);
check('a dollar sign is not a variable', quote('$HOME'), SQ + '$HOME' + SQ);
check('a newline survives', quote('a\nb'), SQ + 'a\nb' + SQ);
check('and a quote closes, escapes and reopens', quote("it's"),
	SQ + 'it' + ESC + 's' + SQ);
check('two of them', quote("''"), SQ + ESC + ESC + SQ);
check('an empty word is an empty quoted word', quote(''), SQ + SQ);

says('the escape is the POSIX one and not a backslashed quote',
	quote("it's"), /it.\\..s/);

// ------------------------------------------------------------ the int arm
//
// `system(argv, ms)` renders an int operand with `ucv_to_string`
// (`ucode-src/lib.c:3978`), so `run(['sleep', 3])` sleeps for three seconds.
// `capture` of that same argv goes through this function, and without the int
// arm it would run `sleep ''` - the operand still there, and empty. The two
// spellings of one command have to agree, which is what these assert.

check('an int is spelled out, the way system() spells it', quote(3), SQ + '3' + SQ);
check('nought is a value, not an absence', quote(0), SQ + '0' + SQ);
check('a negative one keeps its sign', quote(-5), SQ + '-5' + SQ);
check('and the whole 32-bit range', quote(4294967295), SQ + '4294967295' + SQ);
check('a sleep argument is not an empty word', quote(3) != SQ + SQ, true);

// Everything else is an empty quoted word, deliberately: `system` would have
// written `null`, `true` or `Infinity` there, each of them a word a command
// would read as an operand. An empty operand is the safer disagreement, and
// T12's builder allowlist is where an argv carrying one is refused outright.
check('a non-string quotes as nothing rather than as "null"', quote(null), SQ + SQ);
check('a bool does not become the word true', quote(true), SQ + SQ);
check('nor does a double become Infinity', quote(1e400), SQ + SQ);
check('an object is nothing either', quote({ a: 1 }), SQ + SQ);
check('and an array', quote([ 1, 2 ]), SQ + SQ);
check('the answer is always a string', type(quote(null)), 'string');

report();
