// Local control of the real patched function, executed by pinned ucode.
let state;
function connect() {
	if (state.noBus) return null;
	return {
		list: function() { return state.objects; },
		call: function(object, method) {
			if (object == 'network.device') die('aggregate read forbidden\n');
			if (type(object) != 'string' || !match(object, /^odhcp6c\..+$/))
				die('unexpected object\n');
			if (method != 'get_statistics') die('unexpected method\n');
			push(state.calls, object);
			return state.stats[object];
		}
	};
}
let tested = @@FUNCTION@@;
let checks = 0;
function check(value, name) { if (!value) die(name + '\n'); checks++; }

state = { objects: [], stats: {}, calls: [] };
let value = tested();
check(type(value.result) == 'object' && length(value.result) == 0, 'empty publisher list');
check(length(state.calls) == 0, 'no calls without publishers');

state = { objects: [], stats: { 'odhcp6c.wan6': { rx: 11 }, 'odhcp6c.ppp-r5101': { rx: 22 } }, calls: [] };
for (let i = 0; i < 1004; i++) push(state.objects, 'network.interface.rig' + i);
push(state.objects, 'odhcp6c.wan6', 'odhcp6c.ppp-r5101', 'odhcp6c.', null, 42);
value = tested();
check(length(value.result) == 2 && value.result.wan6.rx == 11 && value.result['ppp-r5101'].rx == 22, 'published stats mapped');
check(length(state.calls) == 2, 'only published clients read');

state = { objects: [ 'odhcp6c.gone' ], stats: {}, calls: [] };
value = tested();
check(type(value.result) == 'object' && length(value.result) == 0, 'vanished publisher skipped');

state = { objects: null, stats: {}, calls: [] };
check(tested() === false, 'failed lookup is not empty');
state.objects = {};
check(tested() === false, 'wrong lookup type is not empty');
state.noBus = true;
check(tested() === false, 'failed connection is not empty');
printf('{"complete":true,"checks":%d}\n', checks);
