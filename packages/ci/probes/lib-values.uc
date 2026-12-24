// Every value coercion in `bm.lib.uci_values`, against golden vectors.
//
// This is the file eight private copies collapse into at T27, so the whole of
// what a caller may rely on has to be written down as an assertion here rather
// than inferred from whichever copy somebody happens to read. The four the
// design names by name - `intOr('')` and `intOr('x')` both answering the
// fallback, and every `uciBoolean` spelling - are below with the reason each
// one exists beside it.
//
// The one fact everything in `number()`/`intOr()` rests on: `int('')` is NaN,
// which is a **double**, not an int and not something `!` can test for. A
// coercion written the obvious way answers NaN, and NaN compares equal to
// nothing at all - itself included - so a limit read that way is neither the
// number, nor zero, nor the default. The type assertions are therefore on
// `type()` and not only on the value.

// `quote()` used to be the tenth export here and is now `bm.lib.shell_quote`,
// asserted by `lib-quote.uc`: the corrections this file's module needed took it
// to 193 of the 200-line lib ceiling, and that function was the one piece of it
// that renders a value rather than reading one.
//
// One thing to know before adding an assertion below: `probe.check` compares
// with `!=`, and on the pinned build `0 != false`, `1 != true` and `'' != false`
// are all **false**. So a value assertion alone cannot tell a bool from an int
// or from an empty string, and every predicate here carries a `type()`
// assertion beside its first vector for that reason.

import {
	text, number, intOr, objectOr, arrayOr, listOf, wordsOf, flag, uciBoolean, uciName
} from 'bm.lib.uci_values';

import { check, report } from 'probe';

// ------------------------------------------------------------------- text()

check('a string comes back as itself', text('wan'), 'wan');
check('and is trimmed - the four copies that trim win over the two that do not',
	text('  wan \t '), 'wan');
check('an empty string stays empty', text(''), '');
check('a number is not text', text(5), '');
check('nor is null', text(null), '');
check('nor is an object', text({}), '');
check('nor is an array', text([]), '');
check('nor is a bool', text(true), '');

// ----------------------------------------------------------------- number()

check('an int is itself', number(7, 99), 7);
check('nought is a value, not an absence', number(0, 99), 0);
check('a double is truncated toward zero', number(3.9, 99), 3);
check('a digit string is read', number('500', 99), 500);
check('with the whitespace around it ignored', number(' 500 ', 99), 500);
check('an empty string is not a number', number('', 99), 99);
check('nor is a word', number('x', 99), 99);
check('nor is a signed one - no option this reads is negative', number('-5', 99), 99);
check('nor is a decimal spelled as text', number('1.5', 99), 99);
check('null is not a number', number(null, 99), 99);
check('a bool is not a number', number(true, 99), 99);

// The guard neither copy has. `int()` of a digit string past int64 is NaN, so
// `bm/wanbind/service.uc:932` and `bm/pppoe/config.uc:97` answer NaN here - a value that is
// not the number, not the fallback, and equal to nothing it is compared with.
check('a digit string past int64 answers the fallback, not NaN',
	number('99999999999999999999', 500), 500);
check('and the answer is an int', type(number('99999999999999999999', 500)), 'int');
check('an infinity answers the fallback too', number(1e400, 500), 500);

// ------------------------------------------------------------------ intOr()
//
// The design names both of these. They are one assertion in two halves: the
// empty string is what an absent ubus argument looks like once something has
// stringified it, and 'x' is what a shell caller sends. `int()` answers NaN
// for both, so a coercion that called `int()` first would answer NaN for both.

check("intOr('') answers the fallback", intOr('', 42), 42);
check("intOr('x') answers the fallback", intOr('x', 42), 42);
check('and the fallback is what came back, as an int', type(intOr('', 42)), 'int');
check('an int passes through', intOr(7, 42), 7);
check('nought passes through - it is a value', intOr(0, 42), 0);
check('a digit string does not: intOr is the strict one, number() is not',
	intOr('7', 42), 42);
check('a double does not either', intOr(7.0, 42), 42);
check('nor does null', intOr(null, 42), 42);

// -------------------------------------------------------- objectOr/arrayOr()

check('an object is itself', type(objectOr({ a: 1 })), 'object');
check('and keeps what it held', objectOr({ a: 1 }).a, 1);
check('a non-object is an empty object', length(keys(objectOr(null))), 0);
check('an array is not an object', length(keys(objectOr([ 1 ]))), 0);
check('an array is itself', length(arrayOr([ 1, 2 ])), 2);
check('a non-array is an empty array', length(arrayOr(null)), 0);
check('an object is not an array', length(arrayOr({ a: 1 })), 0);

// ----------------------------------------------------------------- listOf()
//
// O98's third library move, arriving at T51 with `pppoe/model/record_values`'s
// spelling. `arrayOr` above answers "is this an array"; this answers the
// different question UCI actually asks, where one option written once reads
// back as a bare string and the same option written twice reads back as an
// array, and a caller wants a list either way.

check('an array comes back as a list', length(listOf([ 'a', 'b' ])), 2);
check('and it is an array, not the string it could have been',
	type(listOf([ 'a', 'b' ])), 'array');
check('every entry is trimmed', listOf([ ' a ', 'b\t' ])[0], 'a');
check('and the second one too', listOf([ ' a ', 'b\t' ])[1], 'b');
check('an empty entry is dropped rather than carried as an empty string',
	length(listOf([ 'a', '', '   ', 'b' ])), 2);
check('a bare string is a list of one', length(listOf('wan')), 1);
check('and it is trimmed like an array entry', listOf('  wan  ')[0], 'wan');

// THE DIVERGENCE O98 MUST NOT RESOLVE BY ACCIDENT, asserted so that adopting
// this function for `agent/ctl/capacity.uc` at T65 reds here first rather than
// changing what that controller counts on a live router. `capacity.uc:102`
// splits a string on whitespace, so `option network 'lan wan'` is TWO networks
// there; here it is one - a UCI option holding a space is one value that
// happens to contain a space, which is what `uci get` hands back.
check('a string with whitespace inside it is ONE entry, not two - capacity.uc:102 splits and this does not',
	length(listOf('lan wan')), 1);
check('and the space survives inside that one entry', listOf('lan wan')[0], 'lan wan');

check('absent is an empty list', length(listOf(null)), 0);
check('and the empty list is an array, so a caller may index it without testing',
	type(listOf(null)), 'array');
check('a string that is only whitespace is empty, not a list holding \'\'',
	length(listOf('   ')), 0);
check('a number is not a list - it reads through text(), which refuses it',
	length(listOf(5)), 0);
check('an object is not a list either', length(listOf({ a: 1 })), 0);

// ---------------------------------------------------------------- wordsOf()
//
// `agent/ctl/capacity.uc`'s spelling, given its own name at T65 rather than
// folded into `listOf` above - see that function's own comment for why the
// two must disagree. This is for an `option` fw4 or netifd itself splits on
// whitespace, such as a zone's `option network 'lan wan'`.

check('wordsOf: a string with a space inside it is two entries, not one - the opposite of listOf',
	length(wordsOf('lan wan')), 2);
check('wordsOf: the first word', wordsOf('lan wan')[0], 'lan');
check('wordsOf: and the second one', wordsOf('lan wan')[1], 'wan');
check('wordsOf: a tab separates words too - fw4 does not care which whitespace it is',
	length(wordsOf("lan\twan")), 2);
check('wordsOf: leading and trailing whitespace is trimmed away, not kept as an empty entry',
	length(wordsOf('  lan  ')), 1);
check('and what is left is the word alone', wordsOf('  lan  ')[0], 'lan');
check('wordsOf: an empty string is an empty list', length(wordsOf('')), 0);
check('wordsOf: so is null', length(wordsOf(null)), 0);
check('wordsOf: an array comes back exactly as it arrived, untrimmed and with its empties',
	length(wordsOf([ ' a ', '' ])), 2);
check('wordsOf: including the untrimmed entry - unlike listOf, this does not read it through text()',
	wordsOf([ ' a ', '' ])[0], ' a ');
check('wordsOf: and the empty one, not dropped the way listOf drops it',
	wordsOf([ ' a ', '' ])[1], '');

// ------------------------------------------------------------------- flag()
//
// The negative reading: anything that is not one of the five ways of saying no
// is a yes. Empty answers the fallback, which is the disagreement resolved in
// favour of `pppoe/config.uc:72` - see the function's own comment.

check('flag: a real bool passes through', flag(true, false), true);
check('flag: and so does a false one', flag(false, true), false);
check('flag: a non-zero int is a yes', flag(1, false), true);
check('flag: and nought is a no', flag(0, true), false);

// `flag(1, false)` above is also the fourth disagreement the function's table
// now names: `layout.uc:145 truth` reads a non-string through its own `text()`,
// which answers '' for an int, so `truth(1)` is **false** where this is true.
// The type assertion is what stops the whole set passing on ints and lengths.
check('flag: the answer is a bool, never the int or string it read',
	type(flag('1', false)), 'bool');
check('flag: and a bool when it answers the fallback too',
	type(flag(null, false)), 'bool');

for (let no in [ '0', 'no', 'off', 'false', 'disabled' ])
	check('UCI says no as ' + no, flag(no, true), false);

for (let no in [ 'NO', 'Off', 'FALSE', 'Disabled' ])
	check('and says it in capitals as ' + no, flag(no, true), false);

check('a spelling nobody uses to say no is a yes', flag('banana', false), true);
check('so is 1', flag('1', false), true);
check('whitespace around a no is still a no', flag('  off  ', true), false);
check('an empty option answers the fallback - empty is absent', flag('', true), true);
check('and the other way round', flag('', false), false);
check('null answers the fallback', flag(null, true), true);
check('an object answers the fallback', flag({}, false), false);

// ------------------------------------------------------------- uciBoolean()
//
// The positive reading, and the one the design names: is this switched **on**.
// `facts.uc:590-604` records what the narrow version cost - `tune.uc` read
// `option flow_offloading` as true only when spelled `'1'`, so a router already
// running flow offload was told it was off, had its session ceiling cut to
// sixty-four, was called unstable, and was offered a button to switch on what
// was already on.

for (let yes in [ '1', 'true', 'yes', 'on', 'enabled' ])
	check('UCI says yes as ' + yes, uciBoolean(yes), true);

for (let yes in [ 'TRUE', 'Yes', 'ON', 'Enabled' ])
	check('and says it in capitals as ' + yes, uciBoolean(yes), true);

check('whitespace around a yes is still a yes', uciBoolean(' on '), true);

for (let no in [ '0', 'no', 'off', 'false', 'disabled', '', 'banana' ])
	check('and everything else is not a yes: ' + no, uciBoolean(no), false);

check('uciBoolean: a real bool passes through', uciBoolean(true), true);
check('uciBoolean: and a false one', uciBoolean(false), false);
check('null is not a yes', uciBoolean(null), false);
check('uciBoolean: the answer is a bool, not the 1 or 0 a comparison would pass',
	type(uciBoolean('banana')), 'bool');

// Deliberate, and named here so it is a decision rather than a surprise: this
// is the *UCI* reader, and UCI stores strings. A value that reached the process
// already typed - a ubus argument - is read with `flag()`, which does have an
// int branch. Reported to the design owner as an open question rather than
// widened here on my own authority.
check('an int is not a spelling UCI has, so it is not a yes', uciBoolean(1), false);

// ---------------------------------------------------------------- uciName()

check('a section name is one', uciName('wan'), true);
check('digits and underscores are in', uciName('lan_guest2'), true);
check('a device name is not a section name', uciName('br-lan'), false);
check('nor is a VLAN device', uciName('eth1.101'), false);
check('an empty name is not a name', uciName(''), false);
check('a number is not a name - the type guard config.uc:455 does not have',
	uciName(5), false);
check('null is not a name', uciName(null), false);
check('uciName: the answer is a bool, not the match array or a 1',
	type(uciName('wan')), 'bool');
check('uciName: and a bool when it says no', type(uciName('br-lan')), 'bool');

report();
