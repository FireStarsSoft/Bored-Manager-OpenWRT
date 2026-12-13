// `bm.version`'s four constants and its three comparison helpers.
//
// WHY THIS FILE EXISTS. `parse`, `compare` and `isNewer` had no probe at all
// [F32], and they are what a downgrade check turns on: `bm/update.uc` refuses
// an archive whose version is not strictly newer, and it asks these three.
// A version that answered "older" for a build nobody could parse would let an
// agent install over a newer one silently - which is precisely why `parse`
// answers **null** rather than `[0,0,0]`, and why the case is the first
// assertion below and the teeth case in
// `packages/ci/teeth/model-version.json`.
//
// THE FILE DOES NOT MOVE, and that is a requirement rather than an accident:
// `scripts/check-packages.mjs:324` reads it at the literal path
// `packages/bm-agent/files/usr/share/ucode/bm/version.uc`, and
// `packages/bm-agent/files/usr/share/bm/agentd.uc:16` imports it as
// `bm.version`. `packages/docs/layers.md#table:paths` carries it as the one
// named `lib` exception outside `bm/lib/`. This probe therefore imports it by
// the dotted name the daemon uses, not by a path - if the module name ever
// stopped resolving, this file would stop loading, which is the check.
//
// It lives under `probes/model/` because the design puts it there (T34), not
// because the file is a model. The layer table above is the authority on that.

import {
	RELEASE, API_VERSION, CONFIG_SCHEMA, BMFAST_ABI, parse, compare, isNewer
} from 'bm.version';

import { check, says, report } from 'probe';

// -------------------------------------------------------------- the numbers

says('RELEASE is three dotted numbers', RELEASE, /^[0-9]+\.[0-9]+\.[0-9]+$/);
check('and it parses as its own version', length(parse(RELEASE)), 3);
check('API_VERSION is an int, not the string a JSON round trip would make',
	type(API_VERSION), 'int');
check('CONFIG_SCHEMA is an int too', type(CONFIG_SCHEMA), 'int');
check('and BMFAST_ABI', type(BMFAST_ABI), 'int');

// The four are four because no two of them move together. Written as an
// assertion so that collapsing a pair - the mistake the header argues
// against - is a red gate rather than a code review.
check('API_VERSION and CONFIG_SCHEMA are separate numbers, not one number twice',
	(API_VERSION === CONFIG_SCHEMA && API_VERSION === BMFAST_ABI), false);
check('every one of them is at least 1', (API_VERSION >= 1 && CONFIG_SCHEMA >= 1 && BMFAST_ABI >= 1), true);

// ------------------------------------------------------------------ parse()

let one = parse('1.2.10');

check('a version parses to three numbers', length(one), 3);
check('major', one[0], 1);
check('minor', one[1], 2);
check('patch - ten, not one and then a nought', one[2], 10);
check('and they are ints', type(one[0]), 'int');
check('a leading zero is a number like any other', parse('01.02.03')[1], 2);
// Length rather than `parse(...)[0]`, deliberately: a planted change that
// stops the trim answers null here, and indexing a null raises - which would
// end this probe at this line and leave every assertion below it unmeasured.
// teeth then reports "red, but not at" and proves nothing. Measured: the case
// in `packages/ci/teeth/model-version.json` was exactly that until this line
// stopped indexing.
check('surrounding whitespace is trimmed', length(parse('  2.5.0  ')), 3);
check('nought is a version', parse('0.0.0')[0], 0);

// THE ONE THAT MATTERS. Anything that is not three dotted numbers is null and
// never `[0,0,0]`: reading an unparseable version as 0.0.0 would make it older
// than everything, which is the exact wrong answer for a downgrade check.
check('an empty string is null, not 0.0.0', parse(''), null);
check('and so is a word', parse('unknown'), null);
check('two numbers are not a version', parse('1.2'), null);
check('nor are four', parse('1.2.3.4'), null);
check('nor is a suffix - 1.2.3-rc1 is a build this cannot order', parse('1.2.3-rc1'), null);
check('nor a v prefix', parse('v1.2.3'), null);
check('nor a negative part', parse('1.-2.3'), null);
check('nor letters among the digits', parse('1.2.x'), null);
check('null is not a string, so it is not a version', parse(null), null);
check('nor is a number', parse(3), null);
check('nor an array of three', parse([ 1, 2, 3 ]), null);

// ---------------------------------------------------------------- compare()

check('older is -1', compare('1.2.3', '1.2.4'), -1);
check('newer is 1', compare('1.2.4', '1.2.3'), 1);
check('the same is nought', compare('1.2.3', '1.2.3'), 0);
check('and nought is an int, not a false', type(compare('1.2.3', '1.2.3')), 'int');

// Component by component, most significant first. 1.10.0 is newer than 1.9.0
// and a string compare would say the opposite.
check('minor is compared as a number, not as text', compare('1.10.0', '1.9.0'), 1);
check('and so is patch', compare('1.0.10', '1.0.9'), 1);
check('major outranks minor', compare('2.0.0', '1.99.99'), 1);
check('and minor outranks patch', compare('1.2.0', '1.1.99'), 1);

// Null on either side, and it is not -1. A caller deciding whether an update
// is a downgrade has to be able to tell "older" from "no idea", and refuse on
// the second rather than proceed.
check('an unparseable candidate is not older, it is unknown', compare('', '1.2.3'), null);
check('an unparseable current is unknown too', compare('1.2.3', ''), null);
check('and so are two of them', compare('', ''), null);
check('a null is unknown, not nought', compare(null, '1.2.3'), null);

// ----------------------------------------------------------------- isNewer()

check('a newer candidate is newer', isNewer('2.6.0', '2.5.0'), true);
check('the same version is not', isNewer('2.5.0', '2.5.0'), false);
check('an older one is not', isNewer('2.4.9', '2.5.0'), false);
check('and the answer is a bool', type(isNewer('2.6.0', '2.5.0')), 'bool');

// Unknown on either side is NOT newer - an update the agent cannot reason
// about is one it does not take. The `=== 1` in the body is what makes this
// true, and a `> 0` there would answer the same for -1 and for null on a
// looser comparison, so both roads are asserted.
check('an unparseable candidate is not newer', isNewer('', '2.5.0'), false);
check('an unparseable current is not newer either', isNewer('2.6.0', ''), false);
check('a null candidate is not newer', isNewer(null, '2.5.0'), false);
check('and neither is a number', isNewer(3, '2.5.0'), false);

// The release this build carries is not newer than itself, which is the check
// `update_check` makes against a repository offering the same version.
check('this build is not an update to itself', isNewer(RELEASE, RELEASE), false);

report();
