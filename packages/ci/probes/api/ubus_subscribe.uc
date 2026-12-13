// Subscription counts, with and without libubus automatic pattern matching.
// Real callback multiplicity is also checked by rig/ubus-notify.uc on a VM.
// OWN DOUBLE, NOT THE SHARED FAKE (ubus): the shared fake deliberately has no automatic pattern subscriptions; this adapter adds an existing automatic registration and injectable unsubscribe errors while retaining its real notification dispatch.
import * as api from 'bm.api.ubus';
import * as fake from 'ubus';
import * as scale from 'scale';
import { check, report } from 'probe';

for (let automatic in [ false, true ]) {
	let label = automatic ? 'automatic' : 'manual';
	let name = 'probe.subscription.' + label;
	let bus = fake.connect(), publisher = bus.publish(name, {});
	let raw = null, registered = false, status = 0, broken = null;
	let incoming = [], removals = [];
	api.attach({ ubus: { connect: () => ({
		...bus,
		error: function(numeric) {
			if (!status) return bus.error(numeric);
			let value = status; status = 0;
			return numeric ? value : 'fixture unsubscribe error';
		},
		subscriber: function(notify, remove, patterns) {
			raw = bus.subscriber(notify, remove, patterns);
			if (automatic) registered = raw.subscribe(patterns[0]) === true;
			return {
				subscribe: function(object) { registered = raw.subscribe(object) === true; return registered; },
				unsubscribe: function(object) {
					if (broken == 'throw') die('unsubscribe failed');
					if (broken == 'status') { status = 9; return null; }
					if (!registered) { status = 4; return null; }
					registered = false;
					return raw.unsubscribe(object);
				},
				remove: () => raw.remove()
			};
		}
	}) } });
	api.connect();
	let watch = api.subscribe(name, (message) => push(incoming, message.data.sequence), (id) => push(removals, id));
	check(label + ' subscription succeeds', watch != null, true);
	if (watch == null) continue;
	publisher.notify('interface.update', { sequence: 1 });
	check(label + ' first notification arrives once', sprintf('%J', incoming), sprintf('%J', [ 1 ]));
	check(label + ' resubscribe succeeds', watch.resubscribe(), true);
	check(label + ' repeated resubscribe succeeds', watch.resubscribe(), true);
	publisher.notify('interface.update', { sequence: 2 });
	check(label + ' repeated rejoin never multiplies notifications', sprintf('%J', incoming), sprintf('%J', [ 1, 2 ]));
	for (let failure in [ 'status', 'throw' ]) {
		broken = failure;
		check(label + ' failed detach refuses another subscription ' + failure, watch.resubscribe(), false);
		publisher.notify('interface.update', { sequence: failure });
	}
	check(label + ' detach failures retain exactly one existing subscription', sprintf('%J', incoming), sprintf('%J', [ 1, 2, 'status', 'throw' ]));
	broken = null;
	fake.dropObject(name); registered = false;
	check(label + ' publisher removal is reported once', length(removals), 1);
	check(label + ' missing publisher cannot be rejoined', watch.resubscribe(), false);
	publisher = bus.publish(name, {});
	if (automatic) registered = raw.subscribe(name) === true;
	check(label + ' recreated publisher can be rejoined', watch.resubscribe(), true);
	publisher.notify('interface.update', { sequence: 3 });
	check(label + ' recreated publisher notification arrives once', sprintf('%J', incoming), sprintf('%J', [ 1, 2, 'status', 'throw', 3 ]));
	check(label + ' watch is removed', watch.remove(), true);
	publisher.notify('interface.update', { sequence: 4 });
	check(label + ' removed watch receives nothing', length(incoming), 5);
	publisher.remove();
}
// The scale fixture must implement the same detach boundary as real ubus.
let scaled = scale.busFor([], {}), delivered = 0;
let scaleWatch = scaled.subscriber(() => { delivered++; }, () => {}, []);
check('scale detach without registration is not found', scaleWatch.unsubscribe('network.interface'), null);
check('scale detach reports NOT_FOUND', scaled.error(true), 4);
check('scale subscriber joins', scaleWatch.subscribe('network.interface'), true);
scaled.notify({ type: 'interface.update', data: { interface: 'wan' } });
check('scale subscriber receives its notification', delivered, 1);
check('scale subscriber detaches', scaleWatch.unsubscribe('network.interface'), true);
scaled.notify({ type: 'interface.update', data: { interface: 'wan' } });
check('scale unsubscribe prevents later notifications', delivered, 1);
check('scale subscriber can rejoin', scaleWatch.subscribe('network.interface'), true);
scaled.notify({ type: 'interface.update', data: { interface: 'wan' } });
check('scale rejoin restores notification delivery', delivered, 2);
scaleWatch.remove();
report();
