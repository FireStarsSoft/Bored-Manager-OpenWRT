// Shared snapshot collection for support reporting and write forecasts.
// Callers supply their own netifd/binding facts; no cross-feature imports or
// synchronous calls back into a daemon that may be waiting for this reply.
import { snapshot } from 'bm.api.uci';
import { fromFile } from 'bm.api.dnsmasq_leases';
import { fw4Bool, fw4Family, fw4List, fw4Invert, fw4Device } from 'bm.api.firewall_fw4';
import { objectOr, arrayOr, text, flag } from 'bm.lib.uci_values';
import * as model from 'bm.model.support';

function wanDevices(config) {
	let devices = [];
	for (let one in arrayOr(config.sections)) {
		let opts = objectOr(one.options);
		if (one.type != 'zone' || fw4Bool(opts.masq) !== true
		    || (exists(opts, 'enabled') && fw4Bool(opts.enabled) !== true)
		    || (exists(opts, 'family') && !(fw4Family(opts.family) in [ 0, 4 ]))) continue;
		for (let entry in fw4List(opts.device)) {
			let pattern = fw4Device(fw4Invert(entry));
			if (pattern !== null && pattern.invert === false) push(devices, pattern);
		}
	}
	return devices;
}

/** Reuse supplied configuration snapshots and read each enabled lease file once. */
export function collect(live) {
	let data = objectOr(live), configs = {}, paths = {}, rows = [], read = true, daemons = 0;
	let given = objectOr(data.configs);
	for (let pkg in [ 'network', 'firewall', 'dhcp', 'bm_wanbind' ])
		configs[pkg] = type(given[pkg]) == 'object' ? given[pkg] : snapshot(pkg);
	for (let one in arrayOr(configs.dhcp.sections)) {
		let opts = objectOr(one.options);
		if (one.type != 'dnsmasq') continue;
		daemons++;
		if (flag(opts.disabled, false)) continue;
		let path = text(opts.leasefile);
		paths[length(path) ? path : '/tmp/dhcp.leases'] = true;
	}
	if (!daemons) paths['/tmp/dhcp.leases'] = true;
	for (let path in paths) {
		let held = fromFile(path);
		if (held === null) { read = false; continue; }
		for (let one in held.page(0, held.count())) push(rows, one);
	}
	return { ...data, configs: configs, wanDevices: wanDevices(configs.firewall),
		now: time(), leases: rows, leasesRead: read };
};

/** Router-wide support counts, separate from hardware capacity estimates. */
export function report(live) {
	return model.report(collect(live));
};

/** Warning-only preflight using the same accounting as the capacity report. */
export function findings(changes, live) {
	return model.findings(collect(live), changes);
};
