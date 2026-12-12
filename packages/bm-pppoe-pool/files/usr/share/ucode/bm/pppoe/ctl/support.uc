import * as support from 'bm.ctl.support';
import { sectionFor } from 'bm.model.pool_naming';
import { interfaceOptions } from 'bm.pppoe.model.desired';

/** Project the network sections a pool edit replaces and return support warnings. */
export function forecast(one, previous) {
	let changes = {};
	if (type(previous) == 'object') {
		for (let member in previous.members) changes[sectionFor(previous.prefix, member.vlan)] = null;
	}
	for (let member in one.members) {
		changes[sectionFor(one.prefix, member.vlan)] = {
			type: 'interface', options: interfaceOptions(one, member)
		};
	}
	return support.findings({ network: changes }, null);
};

/** Append warnings to an accepted pool check without changing admission. */
export function checked(verdict, one, previous) {
	if (verdict.ok)
		for (let row in forecast(one, previous)) push(verdict.findings, row);
	return verdict;
};
