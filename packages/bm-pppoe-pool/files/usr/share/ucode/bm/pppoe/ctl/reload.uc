// Pool administrative reloads, serialized in their daemon rather than inside
// an ubus handler. A network reply timeout leaves its request unresolved: do
// not repeatedly restart that generation while netifd is still applying it.
// Readback uses the existing capped dump and only current owned identities.
// PPP up/IP is deliberately not this barrier; dial/forwarding acceptance is
// still the caller's separate workload check. No firmware or IPv6 policy here.

import { timer } from 'bm.api.loop';
import { dumpAsync, reloadAsync } from 'bm.api.netifd';
import { serviceAsync } from 'bm.api.procd';
import { millis } from 'bm.lib.clock';
import { err } from 'bm.lib.log';

const STEP_MS = 3000;
const ADMIN_MS = 120000;
const SERVICE_MS = 30000;
const READ_LIMIT = 40;

/** One queue for one pool daemon. readConfiguration() returns an owned-only
 * config signature, wanted {name:{proto,device}}, and configured count. */
export function create(readConfiguration) {
	let active = null;
	let queued = null;
	let wake = null;
	let generation = 0;
	let last = { generation: 0, stage: 'idle', pending: false, reason: null };
	let pump = null;
	let poll = null;
	let startNetwork = null;
	let finish = null;
	let previousUnresolved = false;
	let previousProof = null;

	let publish = function(stage, reason) {
		last = { generation: active !== null ? active.id : generation, stage: stage, pending: true, reason: reason };
	};
	let schedule = function(ms, fn) {
		wake = timer(ms, function() { wake = null; fn(); });
		if (wake === null) {
			publish('failed', 'cannot arm the administrative reload timer');
			err('pool reload: ' + last.reason);
			if (active !== null)
				finish(last.reason, active.networkIssued && !active.networkSettled);
		}
	};
	finish = function(reason, unresolved) {
		last = { generation: active.id, stage: reason == null ? 'idle' : 'failed',
			pending: reason != null, reason: reason };
		previousUnresolved = unresolved === true;
		previousProof = previousUnresolved ? active.proof : null;
		if (reason != null) {
			if (queued === null)
				queued = { network: false, firewall: false, removed: {} };
			queued.network = queued.network || (active.network && !active.networkSettled);
			queued.firewall = queued.firewall || active.firewall;
			for (let name in active.removed)
				queued.removed[name] = true;
			err('pool reload generation ' + active.id + ': ' + reason + '; reload remains pending');
		}
		active = null;
		// A failed/unresolved generation is not silently retried. A later
		// explicit edit/reload can retry, starting with readback if unresolved.
		if (reason == null && queued !== null)
			schedule(STEP_MS, pump);
	};
	let expired = function(reserve) {
		let now = millis();
		return now <= 0 || now < active.began || now + reserve > active.deadline;
	};
	let readback = function(proof, got) {
		if (type(got) != 'object' || got.ok !== true || got.dropped !== 0 || type(got.ifaces) != 'array')
			return 'the current network inventory is unread or partial';
		let rows = {};
		for (let row in got.ifaces)
			rows[row.name] = row;
		for (let name in proof.wanted) {
			let want = proof.wanted[name];
			let row = rows[name];
			// main_dev is reported while a PPP interface is down too
			// (netifd-src/ubus.c:827-833). No up, IP or error-state test.
			if (row == null || row.proto !== want.proto || row.device !== want.device || row.available !== true)
				return 'owned interface ' + name + ' has not materialized on its configured device';
		}
		for (let name in active.removed) {
			if (!exists(proof.wanted, name) && exists(rows, name))
				return 'removed owned interface ' + name + ' is still present';
		}
		return null;
	};
	let firewall = function() {
		if (expired(SERVICE_MS)) {
			finish('the administrative budget cannot admit another 30 s firewall reload', false);
			return;
		}
		active.firewallAttempts++;
		publish('firewall', null);
		let current = active;
		serviceAsync('firewall', 'reload', function(result) {
			if (active !== current)
				return;
			if (expired(0)) {
				finish('the administrative budget elapsed while firewall reload was running', false);
				return;
			}
			if (type(result) == 'object' && result.ok === true && result.code === 0) {
				finish(null, false);
				return;
			}
			let code = type(result) == 'object' ? result.code : null;
			let why = type(result) == 'object' && result.reason != null ? result.reason : 'firewall child did not answer';
			// system kills its direct child only. Negative/no-answer is not
			// proof descendants exited, so it must never trigger an auto-retry.
			if (type(code) != 'int' || code <= 0 || current.firewallAttempts >= 2) {
				finish(why, false);
				return;
			}
			current.stable = 0;
			publish('readback', why);
			schedule(STEP_MS, poll);
		});
	};
	poll = function() {
		if (active === null)
			return;
		if (expired(0) || active.reads >= READ_LIMIT) {
			finish('network readback exceeded the 120 s administrative budget: ' + (last.reason ?? 'not settled'), active.networkIssued && !active.networkSettled);
			return;
		}
		// A successful reply finishes that server invocation. New edits must
		// start their own generation, not wait for those unapplied new names.
		if (queued !== null && queued.network && active.networkOk) {
			queued.firewall = queued.firewall || active.firewall;
			for (let name in active.removed)
				queued.removed[name] = true;
			finish(null, false);
			return;
		}
		let proof = active.proof;
		if (proof.read !== true) {
			active.stable = 0;
			publish('readback', proof.reason);
			schedule(STEP_MS, poll);
			return;
		}
		active.reads++;
		let current = active;
		dumpAsync({ known: proof.count }, function(got) {
			if (active !== current)
				return;
			let after = readConfiguration();
			let expectedSignature = current.confirmPrevious ? current.target.signature : proof.signature;
			let changed = after.read !== true || after.signature !== expectedSignature;
			let reason = changed && !(queued !== null && queued.network)
				? 'owned configuration changed while network readback was in flight' : readback(proof, got);
			if (reason != null) {
				current.stable = 0;
				publish('readback', reason);
				schedule(STEP_MS, poll);
				return;
			}
			current.stable = current.signature === proof.signature ? current.stable + 1 : 1;
			current.signature = proof.signature;
			if (current.stable < 2) {
				publish('readback', null);
				schedule(STEP_MS, poll);
				return;
			}
			if (queued !== null && queued.network) {
				// Drain the old generation/child before applying a newer edit.
				queued.firewall = queued.firewall || current.firewall;
				for (let name in current.removed)
					queued.removed[name] = true;
				finish(null, false);
			}
			else if (current.confirmPrevious) {
				current.confirmPrevious = false;
				current.proof = current.target;
				current.stable = 0;
				current.signature = null;
				if (current.network)
					startNetwork(current);
				else
					schedule(STEP_MS, poll);
			}
			else {
				current.networkSettled = true;
				if (current.firewall)
					firewall();
				else
					finish(null, false);
			}
		});
	};
	startNetwork = function(current) {
		current.networkIssued = true;
		current.networkSettled = false;
		publish('network', null);
		reloadAsync(function(answer) {
			if (active !== current)
				return;
			current.networkOk = answer.ok === true;
			publish('readback', current.networkOk ? null : ('network reload unresolved: ' + (answer.reason ?? 'no reply')));
			schedule(STEP_MS, poll);
		});
	};
	pump = function() {
		if (active !== null || queued === null)
			return;
		let began = millis();
		active = { ...queued, id: ++generation, began: began, deadline: began + ADMIN_MS,
			reads: 0, stable: 0, signature: null, firewallAttempts: 0,
			networkOk: false, networkIssued: false, networkSettled: false, confirmPrevious: previousUnresolved,
			proof: readConfiguration() };
		active.target = active.proof;
		if (previousUnresolved)
			active.proof = previousProof;
		queued = null;
		if (began <= 0) {
			finish('the administrative monotonic clock is unread', previousUnresolved);
			return;
		}
		if (active.target.read !== true) {
			finish(active.target.reason, previousUnresolved);
			return;
		}
		if (active.network && !active.confirmPrevious)
			startNetwork(active);
		else {
			publish('readback', null);
			poll();
		}
	};
	return {
		request: function(network, firewall, removed) {
			let fresh = active === null && wake === null;
			if (queued === null)
				queued = { network: false, firewall: false, removed: {} };
			queued.network = queued.network || network === true;
			queued.firewall = queued.firewall || firewall === true;
			for (let name in (type(removed) == 'array' ? removed : []))
				queued.removed[name] = true;
			if (active === null && wake === null)
				schedule(STEP_MS, pump);
			return fresh;
		},
		status: function() { return { ...last, pending: last.pending || active !== null || queued !== null }; }
	};
};
