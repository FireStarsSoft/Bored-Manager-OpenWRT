// `bm.model.paging` against §6a's table, verb by verb, and against the two
// sizes [P8] names.
//
// THE SEVEN SPECS BELOW ARE COPIES, AND THAT IS CHECKED ELSEWHERE. Each one is
// the `paging` block of a real method in `packages/contract/bm.wanbind.json`
// or `packages/contract/bm.pppoe.json`. A probe cannot read those files - it
// runs under `check-ucode.sh` from whatever directory the caller happened to
// be in - so `tests/unit/openwrt-paging-contract.test.ts` reads them on the
// node side and pins all seven against §6a's numbers. Between the two, a
// number that moves in the contract and not here (or the other way) is a red
// gate rather than a probe quietly asserting yesterday's table.
//
// WHAT §6a's LEGACY TABLE SAYS, and where each number comes from in the 2.5.0
// daemons - the wanbind ones cited where they live since T63:
//
//   assignments  unbounded  `wanbind/ctl/seats.uc:191-241` - no window at all
//   bindings     unbounded  `wanbind/ctl/bind.uc:1141-1317`   "
//   wans         unbounded    "
//   layout       unbounded    "
//   waiting      500        `wanbind/ctl/seats.uc:40-41`, `:249-253`
//   rules        2000       `wanbind/ctl/monitor.uc:66-67`, `:83-88`
//   sessions     500        `pppoe/ctl/sessions.uc:78`, `:99-103` (ROW_LIMIT)
//
// The `default`/`max` pair beside each `legacy` value is the WINDOWED numbers,
// which for the four unbounded verbs the contract does not state at all - so
// this file also asserts what happens when it does not, because "the contract
// says nothing about a window and the caller asked for one" is a real request
// the day LuCI 2.6.0 ships.

import { normalize, window, guard, asked } from 'bm.model.paging';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

// packages/contract/bm.wanbind.json, method `bindings`.
const BINDINGS = { rows: 'bindings', legacy: 'unbounded' };

// packages/contract/bm.wanbind.json, method `waiting`.
const WAITING = { rows: 'waiting', default: 500, max: 2000, legacy: 500 };

// packages/contract/bm.wanbind.json, method `rules`.
const RULES = { rows: 'rules', default: 2000, max: 5000, legacy: 2000 };

// packages/contract/bm.pppoe.json, method `sessions`.
const SESSIONS = { rows: 'sessions', default: 500, max: 500, legacy: 500 };

// The 2.6.0 shape §6a's excerpt gives `bindings`: the same verb once it has
// grown the keys the design adds. Used for the sort/filter cases, because the
// four unbounded verbs are exactly the ones that gain them.
const PAGED = {
	rows: 'bindings', default: 500, max: 500, legacy: 'unbounded',
	filterFields: [ 'id', 'name', 'target', 'wan', 'lan', 'state' ],
	sortKeys: [ 'id', 'wan', 'state' ]
};

// --------------------------------------------------- normalize: the two roads
//
// The whole of [F11] is these six assertions. An absent `limit` key is a
// different request from `limit:0`, and every 2.5.0 caller sends the first.

check('no limit key on an unbounded verb means every row',
	normalize({}, BINDINGS).limit, 0);
check('and that road is not windowed', normalize({}, BINDINGS).windowed, false);
check('limit:0 is the default page, not every row',
	normalize({ limit: 0 }, BINDINGS).limit, 500);
check('and that road IS windowed', normalize({ limit: 0 }, BINDINGS).windowed, true);
check('no limit key on waiting is 500, the number it uses today',
	normalize({}, WAITING).limit, 500);
check('no limit key on rules is 2000, the number it uses today',
	normalize({}, RULES).limit, 2000);
check('no limit key on sessions is 500 - ROW_LIMIT',
	normalize({}, SESSIONS).limit, 500);
check('and none of those three is windowed either',
	normalize({}, RULES).windowed, false);

// A CLI that assigns every option it knows sends `limit:null` for one nobody
// typed. That must not cost the caller the legacy road.
check('limit:null is an absent limit, not a zero',
	normalize({ limit: null }, BINDINGS).limit, 0);
check('and stays off the windowed road', normalize({ limit: null }, BINDINGS).windowed, false);

// ------------------------------------------------ normalize: default and max

check('a limit the caller named is honoured', normalize({ limit: 20 }, WAITING).limit, 20);
check('above max it is capped', normalize({ limit: 9000 }, WAITING).limit, 2000);
check('rules caps at 5000, not 2000 - max, not default',
	normalize({ limit: 9000 }, RULES).limit, 5000);
check('sessions caps at 500, where default and max are the same number',
	normalize({ limit: 9000 }, SESSIONS).limit, 500);
check('a negative limit is not a count, so it is the default',
	normalize({ limit: -5 }, WAITING).limit, 500);
check('nor is a word', normalize({ limit: 'lots' }, WAITING).limit, 500);
check('a digit string is a count, because ubus is not the only caller',
	normalize({ limit: '20' }, WAITING).limit, 20);

// A verb whose contract states no window at all: the four unbounded ones. A
// caller that asks for a page anyway gets the module's own floor rather than
// an unbounded answer with a `limit` key on it.
check('an unbounded verb asked for a page gives 500', normalize({ limit: 0 }, BINDINGS).limit, 500);
check('and a caller asking for more is capped there - max defaults to default',
	normalize({ limit: 3000 }, BINDINGS).limit, 500);

// ------------------------------------------------------- normalize: the rest

check('offset defaults to nought', normalize({}, BINDINGS).offset, 0);
check('an offset is read', normalize({ offset: 40 }, BINDINGS).offset, 40);
check('a negative offset is not a position', normalize({ offset: -3 }, BINDINGS).offset, 0);
check('filter is lower-cased, because the match is case-insensitive',
	normalize({ filter: 'Kitchen' }, PAGED).filter, 'kitchen');
check('and trimmed', normalize({ filter: '  wan2 ' }, PAGED).filter, 'wan2');
check('no filter is the empty string, not null', normalize({}, PAGED).filter, '');
check('sort names a key the contract lists', normalize({ sort: 'wan' }, PAGED).sortKey, 'wan');
check('ascending by default', normalize({ sort: 'wan' }, PAGED).descending, false);
check('a leading minus is descending', normalize({ sort: '-wan' }, PAGED).descending, true);
check('and the key is the rest of it', normalize({ sort: '-wan' }, PAGED).sortKey, 'wan');
check('the echo is what the caller sent', normalize({ sort: '-wan' }, PAGED).sort, '-wan');

// A key the contract does not list is IGNORED, not refused - but the echo must
// not claim it was honoured, or a caller cannot tell an unsorted list from a
// sorted one.
check('an unlisted sort key sorts nothing', normalize({ sort: 'detail' }, PAGED).sortKey, '');
check('and the echo says so rather than lying', normalize({ sort: 'detail' }, PAGED).sort, '');
check('a verb with no sortKeys sorts nothing', normalize({ sort: 'id' }, BINDINGS).sortKey, '');
check('a bare minus names no key', normalize({ sort: '-' }, PAGED).sortKey, '');

// Nothing at all is a page, because a controller may call this before it has
// an argument object to hand.
check('no args is still a page', normalize(null, BINDINGS).offset, 0);
check('no spec either', type(normalize(null, null)), 'object');
check('and a specless page is bounded', normalize(null, null).limit, 500);

// ------------------------------------------------------------------- window()

let rows = [];

for (let i = 0; i < 12; i++)
	push(rows, { id: sprintf('b%02d', i), wan: sprintf('wan%d', i % 3), state: 'bound' });

let all = window(rows, normalize({}, BINDINGS), PAGED.filterFields);

check('the legacy road answers every row', length(all.rows), 12);
check('total counts them all', all.total, 12);
check('filtered equals total when nothing was filtered', all.filtered, 12);
check('and nothing was capped', all.capped, false);
check('truncated is the same bool under the name pppoe emits', all.truncated, false);

let page = window(rows, normalize({ limit: 5 }, PAGED), PAGED.filterFields);

check('a window of five is five rows', length(page.rows), 5);
check('starting at the start', page.rows[0].id, 'b00');
check('total is still the whole list', page.total, 12);
check('and capped says the window did not reach the end', page.capped, true);
check('truncated agrees with capped', page.truncated, true);

let second = window(rows, normalize({ limit: 5, offset: 5 }, PAGED), PAGED.filterFields);

check('an offset moves the window', second.rows[0].id, 'b05');
check('and the offset is echoed', second.offset, 5);
check('the last page is short', length(window(rows, normalize({ limit: 5, offset: 10 }, PAGED), []).rows), 2);
check('and not capped, because it reached the end',
	window(rows, normalize({ limit: 5, offset: 10 }, PAGED), []).capped, false);
check('an offset past the end is an empty page, not a crash',
	length(window(rows, normalize({ limit: 5, offset: 99 }, PAGED), []).rows), 0);
check('with the total still told', window(rows, normalize({ offset: 99 }, PAGED), []).total, 12);

// A read that answered nothing is the controller's `read:false`, not this
// function's business - but it must not raise on the way past.
check('a null list is an empty page', length(window(null, normalize({}, BINDINGS), []).rows), 0);
check('with a total of nought', window(null, normalize({}, BINDINGS), []).total, 0);
check('a null page is still a page', type(window(rows, null, [])), 'object');

// --------------------------------------------------------------------- filter

let hits = window(rows, normalize({ filter: 'WAN1' }, PAGED), PAGED.filterFields);

check('the filter is case-insensitive both ways', length(hits.rows), 4);
check('total is counted BEFORE the filter', hits.total, 12);
check('and filtered after it', hits.filtered, 4);
check('a filter matching nothing answers nothing',
	length(window(rows, normalize({ filter: 'zzz' }, PAGED), PAGED.filterFields).rows), 0);
check('but still says how many there were',
	window(rows, normalize({ filter: 'zzz' }, PAGED), PAGED.filterFields).total, 12);
check('a filter with no fields to search filters nothing',
	length(window(rows, normalize({ filter: 'wan1' }, PAGED), []).rows), 12);

// A field that is not a string is searched as the text it renders as, because
// a monitor filtering on `table` types 9001 and means the number.
let numbered = [ { id: 'a', table: 9001 }, { id: 'b', table: 42 } ];

check('a number field is searched as its text',
	length(window(numbered, normalize({ filter: '900' }, { sortKeys: [] }), [ 'table' ]).rows), 1);
check('an object field matches nothing rather than raising',
	length(window([ { id: 'a', o: {} } ], normalize({ filter: 'x' }, {}), [ 'o' ]).rows), 0);

// The window is cut AFTER the filter, which is the only order in which
// "12 of 3,000" and a five-row page are both true.
let both = window(rows, normalize({ filter: 'wan1', limit: 2 }, PAGED), PAGED.filterFields);

check('filter first, then the window', length(both.rows), 2);
check('total before', both.total, 12);
check('filtered between', both.filtered, 4);
check('and capped against the FILTERED count, not the total', both.capped, true);

// ----------------------------------------------------------------------- sort

let sorted = window(rows, normalize({ sort: '-id' }, { sortKeys: [ 'id' ] }), []);

check('descending puts the last first', sorted.rows[0].id, 'b11');
check('and the first last', sorted.rows[11].id, 'b00');
check('the echo travels with the rows', sorted.sort, '-id');
check('the caller list is NOT reordered - sort() works in place',
	rows[0].id, 'b00');

let byNumber = window([ { n: 9 }, { n: 100 }, { n: 20 } ],
	normalize({ sort: 'n' }, { sortKeys: [ 'n' ] }), []);

check('numbers sort as numbers, not as text', byNumber.rows[0].n, 9);
check('so a hundred is after twenty', byNumber.rows[2].n, 100);

let mixed = window([ { k: 'b' }, { k: null }, { k: 'a' } ],
	normalize({ sort: 'k' }, { sortKeys: [ 'k' ] }), []);

check('a missing value sorts as empty rather than raising', mixed.rows[0].k, null);
check('and the rest keep their order', mixed.rows[1].k, 'a');

// ------------------------------------------------------------------- guard()
//
// The two sizes [P8] names. Rows are built to a stated width so the numbers
// below are measured rather than asserted: each assertion prints the byte
// count it saw.

function bindingRows(count, pad) {
	let out = [];
	let filler = '';

	for (let i = 0; i < pad; i++)
		filler += 'x';

	for (let i = 0; i < count; i++) {
		push(out, {
			id: sprintf('bind-%04d', i),
			name: 'device-' + i,
			target: sprintf('192.168.1.%d', i % 254),
			targetKind: 'ip',
			wan: sprintf('wan%d', i % 32),
			lan: 'lan',
			state: 'bound',
			table: 9000 + (i % 900),
			pref: 18000 + i,
			whenDown: 'hold',
			reason: filler
		});
	}

	return out;
}

function replyOf(list) {
	return { bindings: list, total: length(list), filtered: length(list),
		offset: 0, limit: 0, capped: false, truncated: false, sort: '', read: true };
}

let legacyReply = replyOf(bindingRows(3000, 30));
let legacyBytes = length(sprintf('%J', legacyReply));

check('the 3,000-row legacy reply is over half a megabyte',
	(legacyBytes > 600000), true);
check('and under a megabyte - the ~700 KB [P8] names',
	(legacyBytes < 900000), true);
check('it is passed through untouched on the legacy road',
	guard(legacyReply, { budget: 524288, rows: 'bindings', windowed: false }), null);

// The same reply on the windowed road IS refused - which is the half of [P8]
// that makes the legacy road mean something.
let refused = guard(legacyReply, { budget: 524288, rows: 'bindings' });

check('the same reply windowed is refused', isRefusal(refused), true);
check('with the reason §6a names', reasonOf(refused), 'page-too-large');
check('and the size it measured', refused.bytes, legacyBytes);
check('and the budget it measured against', refused.budget, 524288);

// The hint is how many rows of the average size seen here fit under the
// budget. It must be a real page - smaller than what was asked for, larger
// than nothing - and it must actually fit when the caller re-asks with it.
check('the hint is a count', type(refused.limitHint), 'int');
check('smaller than the page that was refused', (refused.limitHint < 3000), true);
check('and not zero, because a smaller page does fit', (refused.limitHint > 0), true);

let reAsked = replyOf(bindingRows(refused.limitHint, 30));

check('re-asking with the hint answers under the budget',
	(length(sprintf('%J', reAsked)) <= 524288), true);

// The 1.1 MiB case: over UBUS_MSG_MAX itself (1048576, `bm/capacity.uc:81`).
// On the legacy road it still travels, because today's daemon has no oversize
// handling at all and a `{ok:false}` here would be a shape no 2.5.0 caller has
// ever parsed. The bus is what answers, exactly as it does today.
let hugeReply = replyOf(bindingRows(3000, 160));
let hugeBytes = length(sprintf('%J', hugeReply));

check('the oversize reply is past UBUS_MSG_MAX', (hugeBytes > 1048576), true);
check('and is roughly the 1.1 MiB [P8] names', (hugeBytes < 1300000), true);
check('the legacy road does not intercept it either',
	guard(hugeReply, { budget: 524288, rows: 'bindings', windowed: false }), null);
check('but the windowed road does', isRefusal(guard(hugeReply, { rows: 'bindings' })), true);

// The default budget is 512 KB, so a caller that passes no budget at all gets
// the same verdict as one that passes the number.
check('the default budget is the 512 KB §5.1 names',
	guard(legacyReply, { rows: 'bindings' }).budget, 524288);
check('and §5.1s two-argument spelling still works',
	reasonOf(guard(legacyReply, 524288)), 'page-too-large');
check('a budget of nought is not a budget, so the default stands',
	guard(legacyReply, { budget: 0, rows: 'bindings' }).budget, 524288);

// Under the budget there is nothing to say. `null` is "no refusal" here, not
// "not read": this is a model, and the idiom is `carrierRefusal`'s.
check('a small reply earns no refusal', guard(replyOf(bindingRows(3, 10)), 524288), null);
check('a reply exactly at the budget is not over it',
	guard({ pad: '' }, { budget: length(sprintf('%J', { pad: '' })), rows: 'x' }), null);

// A reply that is over budget with NO rows in it cannot be fixed by paging,
// and the hint says so with a zero rather than with a one that would be
// refused again.
let noRows = { bindings: [], blob: '' };

for (let i = 0; i < 600000; i++)
	noRows.blob += 'y';

check('an over-budget reply with no rows hints nothing',
	guard(noRows, { rows: 'bindings' }).limitHint, 0);
check('a reply whose rows key names no array hints nothing either',
	guard(legacyReply, { rows: 'nosuchkey' }).limitHint, 0);
says('and it is still a page-too-large refusal',
	reasonOf(guard(legacyReply, { rows: 'nosuchkey' })), /^page-too-large$/);

// ------------------------------------------------------------------- asked()
//
// T64's gate for §6a's legacy road: true the moment any of the four keys was
// SENT, whatever it was sent as - `sent()`'s own rule, echoed rather than
// re-derived.

check('nothing sent is nothing asked', asked({}), false);
check('a limit sent as null is still nothing asked - the CLI-assigns-every-key case',
	asked({ limit: null }), false);
check('limit:0 is a real send, even though it means "the default page"',
	asked({ limit: 0 }), true);
check('an empty filter was still named, so it counts',
	asked({ filter: '' }), true);
check('offset alone is enough', asked({ offset: 0 }), true);
check('sort alone is enough', asked({ sort: '' }), true);
check('a non-object asks for nothing rather than raising', asked('bindings'), false);
check('and neither does null', asked(null), false);

report();
