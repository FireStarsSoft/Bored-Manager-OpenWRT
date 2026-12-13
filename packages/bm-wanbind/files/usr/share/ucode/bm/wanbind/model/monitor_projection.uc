// Whole-router facts for the app's paged monitor. Annotate the freshly
// classified entries before any filter/window can hide a managed source.
import { hostAddress } from 'bm.lib.ipv4';
import { sourceMatcher, competitor } from 'bm.wanbind.model.monitor_classify';

/** Annotate classified rules against the whole managed source set and return unfiltered app totals. */
export function annotate(placed, facts, low) {
	let managed = [], writes = false;
	for (let entry in placed) {
		let owner = entry.verdict.owner;
		if (owner == 'manual' || owner == 'client') {
			let host = hostAddress(entry.rule.cidr);
			if (host !== null) push(managed, host);
		}
		if (owner == 'manual' || owner == 'client' || owner == 'catch-all' || owner == 'local') writes = true;
	}
	let reachesSource = sourceMatcher(managed);
	let summary = { total: 0, foreign: 0, unreachable: 0, selectors: 0 };
	for (let entry in placed) {
		let rule = entry.rule, owner = entry.verdict.owner;
		entry.appOutranks = low > 0 && writes && competitor(owner) && rule.pref < low && reachesSource(rule);
		if (owner == 'kernel') continue;
		summary.total++;
		if (competitor(owner)) summary.foreign++;
		let table = facts['' + rule.table];
		if (rule.table > 0 && table && !table.hasDefault && !table.unreachable) summary.unreachable++;
		if (!length(rule.cidr)) summary.selectors++;
	}
	return summary;
};
