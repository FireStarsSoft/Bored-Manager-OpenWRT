// `bm.model.findings` against golden vectors, and against the two spellings
// it replaces.
//
// The vectors are not invented. Every one below is either a shape one of the
// two 2.5.0 producers really answers with - `bm/wanbind/model/bind_plan.uc:110-112` and
// `bm/pppoe/config.uc:752` - or one of the cases where the two DISAGREE, which
// is the whole reason there is a model here. The disagreements, and what this
// module picked:
//
//   detail is null      service.uc keeps it; config.uc coerces to ''.
//                       -> '' wins. A view printing a `null` renders the word.
//   who owns the array  service.uc returns a row; config.uc pushes into the
//                       caller's list. -> returning wins; `merge` is the only
//                       thing here that builds a list.
//   junk in the list    neither guards. -> `merge` drops non-objects and
//                       `hasError` ignores them.
//
// `bm/capfind.uc:52`'s six-key row is NOT in scope and has no vector here: it is
// the agent's own capacity shape and splits into
// `agent/model/capacity_findings.uc` at T36 (§5.2). Naming that here so a
// reader does not go looking for the `fix`/`values` keys.

import { finding, hasError, merge, refusal } from 'bm.model.findings';
import { isRefusal, reasonOf } from 'bm.lib.errors';
import { check, says, report } from 'probe';

// ---------------------------------------------------------------- finding()

let row = finding('error', 'lan', 'no LAN is set');

check('a finding carries the level it was given', row.level, 'error');
check('and the label', row.label, 'lan');
check('and the sentence', row.detail, 'no LAN is set');
check('and nothing else - three keys, not four', length(keys(row)), 3);

// The disagreement between the two producers, settled. `bm/wanbind/model/bind_plan.uc:110-112`
// hands `detail` through untouched, so a caller that had nothing to say put a
// null in a table cell; `bm/pppoe/config.uc:753` coerces. The coercion wins.
check('a null detail is the empty string, not null',
	finding('warning', 'lan', null).detail, '');
check('and it is a string, which is what a view prints',
	type(finding('warning', 'lan', null).detail), 'string');
check('a missing detail is the empty string too',
	finding('info', 'tables').detail, '');
check('an object detail is not a sentence', finding('info', 'x', {}).detail, '');
check('nor is a number', finding('info', 'x', 42).detail, '');

// A level that is not a string cannot be compared against 'error' by any
// surface, so it is emptied rather than travelling as a 3 that matches nothing.
check('a non-string level is emptied', finding(3, 'x', 'y').level, '');
check('a non-string label is emptied', finding('info', 7, 'y').label, '');

// The vocabulary is NOT validated here - it is frozen in
// packages/contract/enums.json (findingLevel: error, warning, info, pass) and
// checked where the reply that carries it is declared. A model that also
// refused a fourth word would drop rows the day the enum grows.
check('pass is a level, because the contract enum has four members',
	finding('pass', 'memory', 'enough').level, 'pass');
check('and a word nothing knows is carried, not dropped',
	finding('catastrophe', 'x', 'y').level, 'catastrophe');

// --------------------------------------------------------------- hasError()

check('a list with an error has one', hasError([ finding('error', 'a', 'b') ]), true);
check('a list without one does not',
	hasError([ finding('warning', 'a', 'b'), finding('info', 'c', 'd') ]), false);
check('an empty list has none', hasError([]), false);
check('and the answer is a bool, not a row', type(hasError([])), 'bool');

// `pass` is the level `capfind.uc` uses for a requirement that is MET. It is
// not an error, and a gate that treated any non-info level as one would refuse
// every capacity report on a healthy router.
check('pass is not an error', hasError([ finding('pass', 'memory', '') ]), false);

// A read that did not happen answers null (§4 convention 2). Asking this
// question of it must not raise: the caller has already decided what an unread
// thing means before it gets here.
check('null is not a list, and asking is not a crash', hasError(null), false);
check('nor is an object', hasError({ level: 'error' }), false);
check('a non-object row cannot be the error', hasError([ 'error' ]), false);
check('but a real row beside it still is',
	hasError([ 'error', finding('error', 'a', 'b') ]), true);

// The order the loop runs in is not the answer: an error last is still an
// error. `bm/wanbind/model/bind_plan.uc:115-122` walks the whole list, and so does this.
check('an error at the end is found',
	hasError([ finding('info', 'a', ''), finding('error', 'b', '') ]), true);

// ------------------------------------------------------------------ merge()

let one = [ finding('error', 'a', 'first') ];
let two = [ finding('info', 'b', 'second') ];
let both = merge([ one, two ]);

check('two lists become one', length(both), 2);
check('in the order they were checked', both[0].detail, 'first');
check('and the second is second', both[1].detail, 'second');
check('the inputs are not touched', length(one), 1);

// "This check did not run" reaches here as a null and is not an empty check.
check('a null list is skipped, not counted',
	length(merge([ one, null, two ])), 2);
check('so is a non-array', length(merge([ one, 'nope', two ])), 2);
check('merging nothing answers a list, not null', type(merge(null)), 'array');
check('and that list is empty', length(merge(null)), 0);
check('merging an empty list of lists is empty too', length(merge([])), 0);

// The pppoe spelling's rows arrive in this one's shape rather than beside it.
// `bm/pppoe/config.uc:753` pushes a bare object literal, so this is exactly what a list
// built by the old producer looks like.
let old = merge([ [ { level: 'info', label: 'Direct carrier mode' } ] ]);

check('an old-spelling row is normalised', length(old), 1);
check('and gains the detail key it never had', old[0].detail, '');
check('with the level it did have', old[0].level, 'info');
check('and three keys exactly', length(keys(old[0])), 3);

// A blank row is the one thing a findings list must never say, so junk is
// dropped rather than normalised into an all-empty finding.
check('a non-object row is dropped, not blanked',
	length(merge([ [ 'boom', 7, null ] ])), 0);
check('and a real row beside the junk survives',
	length(merge([ [ 'boom', finding('info', 'a', 'b') ] ])), 1);

// Duplicates are KEPT. Two checks that both noticed the same thing said it
// twice, and this file does not get to decide one of them was wrong.
let twice = merge([ [ finding('error', 'a', 'same') ], [ finding('error', 'a', 'same') ] ]);

check('an identical row from two checks is said twice', length(twice), 2);

// ---------------------------------------------------------------- refusal()

let no = refusal('would-not-bind', [ finding('error', 'id', 'no such instance') ]);

check('a refusal is not ok', no.ok, false);
check('and carries its reason', no.reason, 'would-not-bind');
check('and its findings', length(no.findings), 1);
check('which are rows, not strings', no.findings[0].label, 'id');

// The envelope is `bm.lib.errors`'s, so the two readers of a refusal agree.
check('lib.errors reads it as a refusal', isRefusal(no), true);
check('and pulls the same reason out of it', reasonOf(no), 'would-not-bind');

// `findings` is ALWAYS an array. A caller rendering reply.findings must not
// have to test for the key first.
check('a refusal with no findings still has the key',
	type(refusal('nope', null).findings), 'array');
check('and it is empty', length(refusal('nope', null).findings), 0);
check('a non-array findings argument is emptied too',
	length(refusal('nope', 'boom').findings), 0);

// A reason nobody gave is visible rather than well-formed, which is
// `bm/lib/errors.uc:25`'s rule inherited whole.
check('a refusal with no reason says so', refusal(null, []).reason, 'no-reason-given');

// `extra` cannot overwrite the two things the envelope exists to state, and
// cannot smuggle a second findings list past the normalisation above.
let carried = refusal('nope', [ finding('error', 'a', 'b') ],
	{ ok: true, reason: 'other', findings: [ 'junk' ], instance: 'w1' });

check('extra cannot turn a refusal into a success', carried.ok, false);
check('nor rewrite the reason', carried.reason, 'nope');
check('nor slip an unnormalised findings list past', length(carried.findings), 1);
check('but everything else it carried is there', carried.instance, 'w1');

// The rows inside a refusal go through `merge`, so an old-spelling row that
// arrives on the way out of a 2.5.0 check comes out in this shape.
let ported = refusal('bad', [ { level: 'error', label: 'id' } ]);

check('a refusal normalises the rows it was handed', ported.findings[0].detail, '');
says('and the sentence it renders is a string', ported.findings[0].detail, /^$/);

report();
