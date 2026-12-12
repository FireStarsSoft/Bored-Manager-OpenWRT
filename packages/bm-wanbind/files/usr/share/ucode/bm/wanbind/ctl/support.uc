// Compact router-wide counts; no paginated table is walked through ubus.
import * as support from 'bm.ctl.support';
import * as wans from 'bm.wanbind.ctl.wans';
import * as seats from 'bm.wanbind.ctl.seats';
import * as direct from 'bm.wanbind.ctl.direct';
import * as pass from 'bm.wanbind.ctl.pass';

/** Project a binding or instance edit using the preflight's existing snapshots. */
export function forecast(spec, kind, live, configs) {
	let options = kind == 'direct'
		? { ip: spec.ip, mac: spec.mac, wan: spec.wan, lan: spec.lan }
		: { lan: spec.lan, range_from: spec.rangeFrom, range_to: spec.rangeTo };
	let changes = {};
	changes[spec.id] = { type: kind, options: options };
	return support.findings({ bm_wanbind: changes }, { ifaces: live, configs: configs });
};

/** Summarize complete daemon facts and UCI, preserving unread/audit state. */
export function report(snap) {
	let facts = wans.readState(), core = direct.summary(), ips = [];
	let read = core.ready === true && pass.netifdState().ok === true
		&& core.lastPassAt > 0 && !length(core.lastUnverified);
	for (let st in seats.each()) {
		if (!st.ready || !st.lastPassAt || length(st.readReason || '')) read = false;
	}
	for (let row in direct.bindings()) if (row.state == 'bound') push(ips, row.ip);
	for (let row in seats.allAssignments('')) if (row.wanStatus == 'bound') push(ips, row.ip);
	return support.report({ ifaces: wans.list(), read: facts.read === true && facts.blind === null,
		auditing: facts.auditing, boundIps: ips, bindingsRead: read, configs: { bm_wanbind: snap } });
};
