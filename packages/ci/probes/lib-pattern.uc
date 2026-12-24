// One meaning for a pattern on both ucode builds a 25.12 router can carry.
//
// Every answer in the table is the one the ucode in the OpenWrt images gives
// (`2026.01.16~85922056`), written down as a literal. The ucode the feed serves
// now reads 25 of the 29 patterns differently when it is asked directly, so
// this file is worth running on both: `UCODE_ENGINE=feed` picks the second one
// (`scripts/check-ucode.sh`).
//
// ON THE IMAGE'S ENGINE THE CORRECTION IS IDLE, and a table that only passed
// there would say nothing about it. So the table is walked twice. The second
// walk switches the correction on and spells each pattern so that this engine
// reads it line by line, which is what the feed's engine does to the plain one.
// The answers have to be the same literals again. What that walk cannot reach
// on the image's engine is the question the module asks at load, whether it is
// needed at all: a module that always answered "no" is red on the feed only.

import { force, matchText, replaceText, splitText } from 'bm.lib.pattern';
import { uciName } from 'bm.lib.uci_values';

import { check, report } from 'probe';

// The built-in, asked directly: this file does not import `match` from anywhere.
const LINE_BY_LINE = (match("a\nb", /^a$/) != null);

/** `check` compares by identity, so arrays are compared as they print. */
function same(what, got, want) {
	return check(what, sprintf('%J', got), sprintf('%J', want));
}

// text, source, flags -> what match, replace with 'X' and split answer
const TABLE = [
	// The whole text, and not one good line of it.
	[ "abc", '^[a-z]+$', '', [ "abc" ], "X", [ "", "" ] ],
	[ "abc\n", '^[a-z]+$', '', null, "abc\n", [ "abc\n" ] ],
	[ "abc\ndef", '^[a-z]+$', '', null, "abc\ndef", [ "abc\ndef" ] ],
	[ "a\n\nb", '^$', '', null, "a\n\nb", [ "a\n\nb" ] ],
	[ "a\nbc", '^b', '', null, "a\nbc", [ "a\nbc" ] ],
	[ "abc\ndef", 'c$', '', null, "abc\ndef", [ "abc\ndef" ] ],
	[ "10.0.0.1\n10.0.0.2", '^([0-9]{1,3}\\.){3}[0-9]{1,3}$', '', null, "10.0.0.1\n10.0.0.2", [ "10.0.0.1\n10.0.0.2" ] ],

	// `.` and `[^x]` take a line break like any other byte.
	[ "a\nb", '^a.b$', '', [ "a\nb" ], "X", [ "", "" ] ],
	[ "a\nb", 'a[^x]b', '', [ "a\nb" ], "X", [ "", "" ] ],
	[ "\n", '^[^;]+$', '', [ "\n" ], "X", [ "", "" ] ],
	[ "1;x\nabc", '[^a-z]+', '', [ "1;" ], "Xx\nabc", [ "", "x", "abc" ] ],

	// A line found by naming the break, the way `api/proc` and `api/board` do.
	[ "x=1\ny=2\n", '(^|;)y=([0-9]+)', '', null, "x=1\ny=2\n", [ "x=1\ny=2\n" ] ],
	[ "x=1\ny=2\n", '(^|\n)y=([^\n]*)', '', [ "\ny=2", "\n", "2" ], "x=1X\n", [ "x=1", "\n" ] ],

	// Every flag, alone and with another.
	[ "x=1\ny=2\n", '=.*$', 'g', [ [ "=1\ny=2\n" ] ], "xX", [ "x", "" ] ],
	[ "x=1\ny=2\n", '[^\n]+', 'g', [ [ "x=1" ], [ "y=2" ] ], "X\nX\n", [ "", "\n", "\n" ] ],
	[ "a \n b", '[ \n]+', 'g', [ [ " \n " ] ], "aXb", [ "a", "b" ] ],
	[ "ABC\ndef", '^abc$', 'i', null, "ABC\ndef", [ "ABC\ndef" ] ],
	[ "ABC\ndef", '^[a-z]+$', 'gi', null, "ABC\ndef", [ "ABC\ndef" ] ],
	[ "abc\ndef", '^[a-z]+$', 's', [ "abc" ], "X\ndef", [ "", "\n", "" ] ],
	[ "abc\ndef", '^[a-z]+$', 'gs', [ [ "abc" ], [ "def" ] ], "X\nX", [ "", "\n", "" ] ],

	// A pattern that matches nothing at all, at either end.
	[ "abc\ndef", '^', 'g', [ [ "" ] ], "Xabc\ndef", [ "a", "bc\ndef" ] ],
	[ "a\nb\n", '$', '', [ "" ], "a\nb\nXa\nb\n", [ "a", "\n", "b", "\n" ] ],

	// Every byte that prints as an escape, because the corrected pattern is
	// read back out of the printed one.
	[ "q\"r\n/x", '^q"r$', '', null, "q\"r\n/x", [ "q\"r\n/x" ] ],
	[ "a\\nb\n", '^a\\\\nb$', '', null, "a\\nb\n", [ "a\\nb\n" ] ],
	[ "a.b\nc", '^a\\.b$', '', null, "a.b\nc", [ "a.b\nc" ] ],
	[ "a/b\nc", '^[a-z]+/b$', '', null, "a/b\nc", [ "a/b\nc" ] ],
	[ "\tz\n", '^\t[a-z]$', '', null, "\tz\n", [ "\tz\n" ] ],
	[ "\u0001\nb", '^[\u0001-\u0008]$', '', null, "\u0001\nb", [ "\u0001\nb" ] ],
	[ "\u00e9\nabc", '^\u00e9$', '', null, "\u00e9\nabc", [ "\u00e9\nabc" ] ]
];

/** One walk of the table. `spell` turns the flags into the ones to compile. */
function walk(label, spell) {
	for (let row in TABLE) {
		let re = regexp(row[1], spell(row[2]));
		let what = sprintf('%s: %J by %J flags %J', label, row[0], row[1], row[2]);

		same(what + ' match', matchText(row[0], re), row[3]);
		same(what + ' replace', replaceText(row[0], re, 'X'), row[4]);
		same(what + ' split', splitText(row[0], re), row[5]);
	}
}

/** The flags that make THIS engine read a pattern the way the feed's engine
 * reads it with the flags it was written with. */
function asTheFeedReads(flags) {
	if (LINE_BY_LINE)
		return flags;

	return (index(flags, 's') >= 0) ? replace(flags, 's', '') : flags + 's';
}

const GOOD_LINE = regexp('^[a-z]+$', asTheFeedReads(''));
const ESCAPED = regexp('(^|\n)a\\.b/"c$', asTheFeedReads(''));

// ------------------------------------------------------- as this engine loads it

walk('as loaded', (flags) => flags);

// --------------------------------------------------- with the correction running

force(false);
same('uncorrected, one good line passes for the text', matchText("abc\ndef", GOOD_LINE), [ "abc" ]);

force(true);
walk('corrected', asTheFeedReads);

same('corrected, match reads the whole text', matchText("abc\ndef", GOOD_LINE), null);
same('corrected, replace reads the whole text', replaceText("abc\ndef", GOOD_LINE, 'X'), "abc\ndef");
same('corrected, split reads the whole text', splitText("abc\ndef", GOOD_LINE), [ "abc\ndef" ]);
same('corrected, an escaped pattern is still the same pattern', matchText("x\na.b/\"c", ESCAPED), [ "\na.b/\"c", "\n" ]);
same('and is read against the whole text too', matchText("x\na.b/\"c\n", ESCAPED), null);
same('corrected, a text that prints as two lines is read whole',
	matchText(proto({}, { tostring: () => "abc\ndef" }), GOOD_LINE), null);

// More patterns than the module keeps, twice over, and the first one again.
for (let round = 0; round < 2; round++)
	for (let i = 0; i < 300; i++)
		if (matchText(i + "\nx", regexp('^' + i + '$', asTheFeedReads(''))) != null)
			check('a pattern built at run time is corrected too', i, null);

same('and the first is right after the others pushed it out', matchText("abc\ndef", GOOD_LINE), null);

// ------------------------------------- everything the built-ins take besides that

for (let mode in [ null, true ]) {
	let as = mode ? 'corrected' : 'as loaded';

	force(mode);

	same(as + ', a null text has no match', matchText(null, /a/), null);
	same(as + ', nor a replacement', replaceText(null, /a/, 'X'), null);
	same(as + ', and is not split', splitText(null, /a/), null);
	same(as + ', a number is searched as it prints', matchText(125, /2/), [ "2" ]);
	same(as + ', and replaced as it prints', replaceText(125, /2/, 'X'), "1X5");
	same(as + ', but is not split', splitText(125, /2/), null);
	same(as + ', an array is searched as it prints', matchText([ "a\nb" ], /a.*b/), [ "a\\nb" ]);
	same(as + ', and so is an object', matchText({ a: "b\nc" }, /b.*c/), [ "b\\nc" ]);
	same(as + ', an array is not split', splitText([ "a\nb" ], /a/), null);

	same(as + ', match wants a pattern and not a string', matchText("a\nb", 'a'), null);
	same(as + ', match without a pattern', matchText("a\nb"), null);
	same(as + ', replace takes a string to look for', replaceText("a.b\n.", '.', 'X'), "aXb\nX");
	same(as + ', and split a string to cut at', splitText("a\nb\nc", "\n"), [ "a", "b", "c" ]);
	same(as + ', a limit stops a string split', splitText("a\nb\nc", "\n", 2), [ "a", "b\nc" ]);
	same(as + ', a null limit is no limit', splitText("a\nb\nc", "\n", null), [ "a", "b", "c" ]);
	same(as + ', a limit stops a pattern split', splitText("a b\nc", /[ \n]/, 2), [ "a", "b\nc" ]);
	same(as + ', a limit of nought splits nothing off', splitText("a b\nc", /[ \n]/, 0), []);
	same(as + ', a limit stops a replacement', replaceText("a b\nc", /[ \n]/g, '-', 1), "a-b\nc");
	same(as + ', and a null one does not', replaceText("a b\nc", /[ \n]/g, '-', null), "a-b-c");
	same(as + ', replace with nothing to put there', replaceText("a\nb", /a/), null);
	same(as + ', a function is given the match and its groups',
		replaceText("k=v\nl=w", /([a-z])=([a-z])/g, (all, key, value) => value + '=' + key), "v=k\nw=l");
	same(as + ', and a string can name them', replaceText("k=v\n", /([a-z])=([a-z])/, '$2=$1'), "v=k\n");
}

// ------------------------------------------- through a check that guards something

force(null);
check('a section name with a second line hidden behind it is refused', uciName("lan\nwan; reboot"), false);
check('and the name alone is not', uciName('lan'), true);

// The correction switched to whatever this engine does not need. The answer is
// then wrong on both, and it can only be wrong if the validator's own `match`
// is the one from `bm.lib.pattern`.
force(!LINE_BY_LINE);
check('the validator reads its pattern through bm.lib.pattern', uciName("lan\nwan; reboot"), true);

force(null);
check('and null puts the answer back', uciName("lan\nwan; reboot"), false);

report();
