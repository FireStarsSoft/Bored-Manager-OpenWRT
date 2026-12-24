// Real ubus binding regression: notify callbacks receive ubus.request resources.
// A fake plain object cannot prove this boundary. The private object touches no
// network configuration and is removed before this process returns.
import * as loop from 'uloop';
import * as ubus from 'ubus';
import * as api from 'bm.api.ubus';

loop.init();
let bus = ubus.connect();
if (bus === null) die('ubus unavailable');
let publisher = ubus.connect();
let object = publisher.publish('bm.rig.notify', { ping: { args: {}, call: () => ({ ok: true }) } });
if (object === null) die('private test object could not be published');
let result = { rawType: null, projectedType: null, data: null, kind: null, info: null, rawCount: 0, wrappedCount: 0 };
let raw = bus.subscriber(function(message) { result.rawType = type(message); result.rawCount++; });
if (raw === null || raw.subscribe('bm.rig.notify') !== true) die('raw subscription failed: ' + bus.error());
api.attach({ ubus: { connect: () => bus } });
api.connect();
let wrapped = api.subscribe('bm.rig.notify', function(message) {
	result.wrappedCount++;
	result.projectedType = type(message);
	result.data = message.data.marker;
	result.kind = message.type;
	result.info = type(message.info);
});
if (wrapped === null) die('api subscription failed');
if (wrapped.resubscribe() !== true || wrapped.resubscribe() !== true) die('api resubscription failed');
let send = loop.timer(10, function() { object.notify('interface.update', { marker: 'real-notify' }); });
let finish = loop.timer(300, function() { loop.end(); });
loop.run();
raw.remove();
wrapped.remove();
object.remove();
loop.done();
result.ok = result.rawType == 'resource' && result.projectedType == 'object' &&
	result.data == 'real-notify' && result.kind == 'interface.update' && result.info == 'object' &&
	result.rawCount == 1 && result.wrappedCount == 1;
printf('%J\n', result);
exit(result.ok ? 0 : 1);
