// Full business reads for the device join. A UI window must not limit which
// bindings may annotate a lease. Bounds protect against a non-progressing peer;
// reaching one is an unread result, never a complete empty join.
import { objectOr, text } from 'bm.lib.uci_values';

/** Read both complete binding sources; cb receives read:false if either walk fails or stops progressing. */
export function read(caller, cb) {
	let pending = 2, complete = 0;
	let out = { assignments: {}, bindings: {}, byIp: {}, read: false };
	let settle = function(ok) {
		if (ok) complete++;
		if (--pending == 0) { out.read = complete == 2; cb(out); }
	};
	let walk = function(method, consume) {
		let offset = 0, pages = 0;
		let next;
		next = function() {
			let reply = null;
			// The first unparameterized call also reads legacy, unwindowed
			// packages. Only a peer declaring more rows is asked for a window.
			caller('bm.wanbind', method, pages ? { offset: offset, limit: 500 } : {},
				function(answer) {
					if (type(answer) == 'object' && answer.ok === true) reply = objectOr(answer.data);
				}, function() {
					if (reply === null || reply.ok === false || reply.read === false || type(reply[method]) != 'array') {
						settle(false); return;
					}
					let rows = reply[method];
					for (let row in rows) consume(row);
					offset += length(rows); pages++;
					let more = reply.capped === true || (type(reply.total) == 'int' && offset < reply.total);
					if (!more) { settle(true); return; }
					if (!length(rows) || pages >= 10) { settle(false); return; }
					next();
				});
		};
		next();
	};
	walk('assignments', function(one) {
		out.assignments[text(one.mac)] = { wan: text(one.wan), lan: text(one.lan), instance: text(one.instance),
			state: 'bound', wanStatus: length(text(one.wanStatus)) && one.wanStatus != 'bound' ? 'wan-error' : 'bound' };
	});
	walk('bindings', function(one) {
		let row = { wan: text(one.wan), lan: text(one.lan), state: text(one.state) };
		if (text(one.targetKind) == 'mac') out.bindings[text(one.label)] = row;
		else out.byIp[text(one.label)] = row;
	});
};
