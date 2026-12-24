// The four numbers this daemon runs on: their defaults, their bounds, and the
// two questions anybody asks about them.
//
// `enabled` (whether it watches at all), `counter_interval` (how often a
// counter pass happens), `redial_after` and `redial_batch` (how patient the
// watchdog is and how many members it may dial at once). They live in
// `/etc/config/bm_pppoe`'s `main` section; reading that section is
// `bm.pppoe.ctl.records`' job and writing it is `bm.pppoe.ctl.settings`', and
// neither of them decides what a legal value is. This file does, once.
//
// ONE SPELLING OF THREE BOUNDS, WHICH IS THE POINT OF THE FILE. Until T51 each
// range was written twice over: `pppoe/config.uc:210 main()` clamped a value it
// had read off the disk to it, and `pppoe/config.uc:233 settingsRefusal()`
// refused a value arriving on the wire outside it. The two agreed - 1..300,
// 0..86400, 1..500 both times - but only because somebody kept them agreeing,
// and they answer for the same number at the two ends of its life. A widened
// bound applied to one of them and not the other has a shape worth naming: the
// write is accepted and the value is then silently clamped back on the next
// read, so the file on disk and the daemon's behaviour disagree for as long as
// the router is up, and `settings_get` - which reads the running record, not
// the disk - reports the clamped value, so the reply agrees with the daemon and
// nothing on any surface says the write did not take. The gate for that is
// `BOUNDS` below being the only place a number appears.
//
// Everything here is a question over plain values. Nothing reads the router,
// nothing writes it, nothing reads a clock.

import { flag, number } from 'bm.lib.uci_values';

/**
 * What a router with no `main` section runs on, and what any single option
 * out of range falls back to.
 *
 * `enabled` defaults true: a package installed and started is watching. The
 * other three are 2.5.0's own numbers, carried over unchanged.
 */
export const DEFAULTS = {
	enabled: true,
	counterInterval: 5,
	redialAfter: 120,
	redialBatch: 20
};

/**
 * Each number, once: the option as `/etc/config/bm_pppoe` spells it, the key
 * the running record holds it under, and the closed interval it has to be in.
 *
 * `redial_after` starts at 0 and the other two at 1 because 0 means "off" for
 * the watchdog and means nothing at all for an interval or a batch size.
 */
export const BOUNDS = {
	counter_interval: { key: 'counterInterval', min: 1, max: 300,
		says: 'counter_interval has to be 1 to 300 seconds' },
	redial_after: { key: 'redialAfter', min: 0, max: 86400,
		says: 'redial_after has to be 0 (off) to 86400 seconds' },
	redial_batch: { key: 'redialBatch', min: 1, max: 500,
		says: 'redial_batch has to be 1 to 500' }
};

/**
 * Why this write should be refused, or `null`.
 *
 * Only the keys that arrived are judged - a `settings_set` naming one option
 * is a partial edit and the others keep whatever they hold. `-1` as the
 * fallback is deliberate and is what makes a non-numeric value refusable: it
 * is outside every interval above, so `counter_interval: 'soon'` is refused by
 * the same comparison that refuses `counter_interval: 0` rather than needing a
 * type test of its own.
 *
 * `enabled` is not here because there is no value of it to get wrong:
 * `bm.lib.uci_values.flag` reads anything at all as a yes or a no.
 */
export function refusal(values) {
	if (type(values) != 'object')
		return null;

	for (let option in BOUNDS) {
		if (!exists(values, option))
			continue;

		let bound = BOUNDS[option];
		let got = number(values[option], -1);

		if (got < bound.min || got > bound.max)
			return bound.says;
	}

	return null;
};

/**
 * The four raw option values as uci hands them back, folded into the record
 * the daemon runs on.
 *
 * Out of range is the DEFAULT, not the nearest bound: a router carrying
 * `counter_interval 0` gets 5 rather than 1, which is 2.5.0's behaviour and
 * the safer of the two - a value somebody typed wrong is more likely to have
 * been meant as "leave it alone" than as "the smallest legal number".
 *
 * `raw` missing entirely - no `main` section, or a read that failed - answers
 * `DEFAULTS`, because every lookup below misses and every miss defaults.
 */
export function fromUci(raw) {
	let one = (type(raw) == 'object') ? raw : {};

	let out = {
		enabled: flag(one.enabled, DEFAULTS.enabled),
		counterInterval: DEFAULTS.counterInterval,
		redialAfter: DEFAULTS.redialAfter,
		redialBatch: DEFAULTS.redialBatch
	};

	for (let option in BOUNDS) {
		let bound = BOUNDS[option];
		let got = number(one[option], DEFAULTS[bound.key]);

		out[bound.key] = (got >= bound.min && got <= bound.max)
			? got
			: DEFAULTS[bound.key];
	}

	return out;
};
