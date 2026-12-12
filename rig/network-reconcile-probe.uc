// Real libuci, with all three cursor directories isolated from the router.
import * as uci from 'uci';
import { readfile } from 'fs';
import { attach } from 'bm.api.uci';
import { fromSpec } from 'bm.pppoe.model.record';
import { desired, reconcile } from 'bm.pppoe.ctl.network';

let root = ARGV[0];
if (!match(root || '', /^\/tmp\/bm-rig-transition-[0-9]+$/))
	die('owned temporary directory required');
function cursor() { return uci.cursor(root + '/config', root + '/delta', root + '/override'); }
if (!attach({ uci: { cursor } })) die('isolated cursor refused');
function snapshot() {
	let cur = cursor();
	if (cur.load('network') !== true) die('network input unread');
	let rows = cur.get_all('network');
	if (type(rows) != 'object') die('network input has no sections');
	return rows;
}
function canonical(value) {
	if (type(value) == 'object') {
		let result = {};
		for (let key in sort(keys(value)))
			if (key != '.index') result[key] = canonical(value[key]);
		return result;
	}
	if (type(value) == 'array') return map(value, canonical);
	return value;
}
function equal(a, b) { return sprintf('%J', canonical(a)) == sprintf('%J', canonical(b)); }
function ordered(rows) {
	return sort(keys(rows), (a, b) => rows[a]['.index'] - rows[b]['.index']);
}
let spec = json(readfile(root + '/pool.json'));
let record = fromSpec(spec.id, spec, 1757000000);
let want = desired(record, '52:54:00:50:00:03');
let expected = sort([...keys(want.devices), ...keys(want.interfaces)]);
let before = snapshot();
for (let name in expected) if (exists(before, name)) die('test section already exists');
let first = reconcile(record, null, '52:54:00:50:00:03');
let after = snapshot();
let firstBytes = readfile(root + '/config/network');
let second = reconcile(record, null, '52:54:00:50:00:03');
let secondBytes = readfile(root + '/config/network');
let added = sort(filter(keys(after), (name) => !exists(before, name)));
let removed = sort(filter(keys(before), (name) => !exists(after, name)));
let changed = sort(filter(keys(before), (name) => exists(after, name) && !equal(before[name], after[name])));
let orderChanged = !equal(ordered(before), filter(ordered(after), (name) => exists(before, name)));
let idempotent = firstBytes == secondBytes && equal(after, snapshot()) && second.ok === true &&
	!length(second.added) && !length(second.removed) && second.rewritten === 0;
printf('%J\n', {
	complete: first.ok === true && !length(removed) && !length(changed) && !orderChanged &&
		equal(added, expected) && idempotent,
	oldCount: length(before), newCount: length(after), expectedAdded: expected,
	added, removed, changed, orderChanged, idempotent, first, second
});
