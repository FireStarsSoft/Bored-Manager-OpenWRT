// One pool's shape, turned from a `bm.api.uci.snapshot('bm_pppoe')` answer
// into the records `bm.wanbind.ctl.pools.read()` hands out.
//
// WHAT CHANGED AT T65, AND WHAT DID NOT. Until T65 this walk lived inside
// `wanbind/pools.uc`'s own `read()`, holding a live `uci.cursor()` and calling
// `cursor().foreach(PACKAGE, 'pool', ...)` directly - a C-module touch no
// model file may make. It now takes the snapshot `bm.wanbind.ctl.pools.read()`
// already took through `bm.api.uci.snapshot`, and walks `snap.sections`, which
// `api/uci` has sorted into file order (`api/uci_cursor.byIndex`) - the same
// order `foreach` handed over, the same move `wanbind/model/config_instances.uc`
// made at T53 for `config instance`. Same skip rules (a `seq_from` set skips
// the section; an empty trimmed `prefix` skips it too), same fields, same
// `table_base` fallback of 10000, same `carrier_mode` test. No bound, no
// default and no field moved.
//
// Layer: model, feature wanbind (ceiling 500 code lines,
// `packages/docs/layers.md#table:layers`). Pure: no api import, no C module,
// no clock, no log.

import { matchText as match } from 'bm.lib.pattern';

function text(value) {
	return (type(value) == 'string') ? trim(value) : '';
}

function number(value, fallback) {
	let one = text(value);

	if (!length(one) || !match(one, /^[0-9]+$/))
		return fallback;

	return int(one);
}

/**
 * Every pool the router has configured.
 *
 * Pools written by the model before 3.0.0 carry `seq_from` instead of member
 * sections. They are left out: they name no interfaces this daemon could match
 * a WAN against, and guessing at what they would have dialled is exactly the
 * kind of inference that put a WAN in the wrong pool's window.
 */
export function poolsFrom(snap) {
	let out = [];

	if (type(snap) != 'object' || snap.read !== true || type(snap.sections) != 'array')
		return out;

	for (let section in snap.sections) {
		if (section.type != 'pool')
			continue;

		let options = (type(section.options) == 'object') ? section.options : {};

		if (length(text(options.seq_from)))
			continue;

		let prefix = text(options.prefix);

		if (!length(prefix))
			continue;

		push(out, {
			id: text(section.name),
			prefix: prefix,
			zone: text(options.zone),
			tableBase: number(options.table_base, 10000),
			carrier: text(options.carrier),
			carrierMode: (text(options.carrier_mode) == 'direct') ? 'direct' : 'vlan'
		});
	}

	return out;
};
