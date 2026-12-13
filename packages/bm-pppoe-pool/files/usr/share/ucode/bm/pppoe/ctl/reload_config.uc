// Pin current owned network identities for the serialized administrative
// reload. Credentials stay in this process's signature, never in the log.
import { snapshot } from 'bm.api.uci';
import * as records from 'bm.pppoe.ctl.records';
import * as network from 'bm.pppoe.ctl.network';

/** Config signature and wanted {name:{proto,device}} for current pools only.
 * DOWN PPP is valid; unread config and missing materialized devices are not. */
export function read() {
	let snap = snapshot('network');
	let config = snapshot('bm_pppoe');
	if (snap.read !== true || config.read !== true)
		return { read: false, reason: 'owned network or pool configuration is unread' };
	let sections = {};
	let count = 0;
	for (let row in snap.sections) {
		sections[row.name] = row;
		if (row.type == 'interface')
			count++;
	}
	let wanted = {};
	let pinned = {};
	for (let one in records.pools()) {
		let desired = network.desired(one, null);
		for (let name in desired.interfaces) {
			let row = sections[name];
			let want = desired.interfaces[name];
			if (row == null || row.type != 'interface' || row.options.proto !== want.proto || row.options.device !== want.device)
				return { read: false, reason: 'owned interface ' + name + ' does not match its pool configuration' };
			wanted[name] = { proto: want.proto, device: want.device };
			pinned[name] = row;
		}
		for (let name in desired.devices) {
			if (sections[name] == null || sections[name].type != 'device')
				return { read: false, reason: 'owned device section ' + name + ' is missing' };
			pinned[name] = sections[name];
		}
	}
	let ordered = [];
	for (let name in sort(keys(pinned)))
		push(ordered, pinned[name]);
	return { read: true, signature: sprintf('%J', ordered), wanted: wanted, count: count };
};
