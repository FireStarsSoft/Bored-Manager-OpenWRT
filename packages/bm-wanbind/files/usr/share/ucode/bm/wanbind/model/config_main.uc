// The one global section of /etc/config/bm_wanbind, as a question over data.
//
// `config main` says whether the daemon runs at all and how often it
// reconciles, and it carries the seven create-time defaults an instance
// inherits. Nothing else about the file is decided here: the instances are
// `config_instances.uc`'s and the one-to-one bindings are
// `config_bindings.uc`'s.
//
// WHAT CHANGED AT T53, AND WHAT DID NOT. Until T53 this was `readMain(uci)` in
// `bm/wanbind/config.uc`, holding a live uci cursor and reading one option at a
// time through it. It now takes the SNAPSHOT `bm.api.uci.snapshot` already
// produces - `{read, sections, byName}`, each section
// `{name, type, index, anonymous, options}` - so this file reads no router,
// opens no cursor, and can be asked its questions by a probe with nothing
// underneath it at all. Every number, every bound and every sentence is the
// one that was here before.
//
// THE SEVEN `raw` READS ARE NOT INTERPRETED HERE, on purpose, and the reason is
// worth keeping where somebody editing this will see it: what a MISSING
// create-time default falls back to is a decision about creating an instance,
// not a fact about the global section. `service.settingsRead` owns the
// fallbacks and applies them. They are read here rather than where they are
// used because the alternative is a second walk of the same file to answer the
// same question - which is what `settings_get` did, on the call every surface
// makes first.
//
// `option direct_pref_base`, `option local_pref_base` and `option lan_local`
// sit on this same section and are deliberately NOT read here. Answering what
// they are worth is not a question about the global section at all - it is a
// question about where the instances have put their own priority ranges - so
// `config_bindings.bandFrom` and `.localFrom` own them, exactly as
// `directBand()` owned `direct_pref_base` before the split.
//
// Layer: model, feature wanbind (ceiling 500 code lines,
// `packages/docs/layers.md#table:layers`). Pure: no api import, no C module,
// no clock, no log.

import { flag, number } from 'bm.lib.uci_values';

// Below this a full pass on a large LAN would overlap the previous one.
const MIN_INTERVAL = 5;
const MAX_INTERVAL = 3600;

// What a router with no `option interval` runs at, and what one with an
// unusable number is put back to.
const DEFAULT_INTERVAL = 30;

// The seven create-time defaults, in the order the section spells them. Listed
// once, here, because `readMain` hands them back under these exact keys and
// `service.settingsRead` reads them back by the same names: two spellings of
// this list would be a default that is read and never applied.
const RAW_KEYS = [
	'rule_pref_base',
	'catch_all_pref_base',
	'catch_all_table',
	'wan_table_base',
	'wan_warn_uptime',
	'wan_error_grace',
	'release_grace'
];


/**
 * One section's options out of a snapshot, or `{}`.
 *
 * Exported because `config_bindings.uc` asks the same question of the same
 * section - the two band bases and `lan_local` live on `main` beside the
 * numbers above - and a second private copy of this lookup is a second chance
 * to disagree about what an unreadable file answers.
 *
 * `{}` FOR EVERY WAY OF NOT HAVING IT, which is what makes the readers total:
 * an unread package (`{read:false, reason}`, which carries no `byName` at all),
 * a package that read and holds no `main` section, and a `main` whose options
 * are missing all land on the same empty object, and `flag`/`number`/`text`
 * turn an absent key into the caller's own fallback. That is the answer the
 * cursor road gave by raising inside `readMain`'s try and falling through to
 * the defaults - the raise is gone, the behaviour is not.
 */
export function optionsOf(snap, name) {
	if (type(snap) != 'object' || type(snap.byName) != 'object')
		return {};

	let one = snap.byName[name];

	return (type(one) == 'object' && type(one.options) == 'object') ? one.options : {};
};

/**
 * The global section, or the shipped defaults where there is none.
 *
 * `reason` is null when the section is usable and a sentence when a number in
 * it was not: it is CARRIED OUT rather than logged from here, because this is
 * read once per snapshot and a snapshot is taken by every ubus call - a router
 * with one bad number would otherwise write one syslog line per question
 * somebody asked it. `snapshot({ log: true })`, which only the reconcile pass
 * sets, is where the sentence becomes a line.
 *
 * AN OUT-OF-RANGE INTERVAL IS CORRECTED AND REPORTED, where every refusal next
 * door drops its section instead. The asymmetry is deliberate and old: an
 * instance whose numbers were quietly changed would have the rules already on
 * the router written against the numbers it used to have, so the next pass
 * would fail to recognise its own work and write a second copy of every rule.
 * The reconcile interval owns nothing that is already written down, so a router
 * with a typo in it reconciles every 30 seconds and says why, rather than not
 * reconciling at all.
 */
export function readMain(snap) {
	let options = optionsOf(snap, 'main');

	let out = {
		enabled: flag(options.enabled, true),
		interval: DEFAULT_INTERVAL,
		reason: null,
		raw: {}
	};

	// EXACTLY AS THE SECTION SPELLS THEM, and `null` for an option that is not
	// there rather than `''`. `service.settingsRead` tells "absent, so take the
	// shipped default" from "written, and written as the empty string" by that
	// difference, and it is `api/uci`'s own second convention besides. An
	// absent key of a ucode object reads null, so the assignment carries it.
	for (let key in RAW_KEYS)
		out.raw[key] = options[key];

	let interval = number(options.interval, DEFAULT_INTERVAL);

	if (interval < MIN_INTERVAL || interval > MAX_INTERVAL) {
		out.reason = sprintf('interval %d is outside %d-%d; using %d',
			interval, MIN_INTERVAL, MAX_INTERVAL, DEFAULT_INTERVAL);
		interval = DEFAULT_INTERVAL;
	}

	out.interval = interval;

	return out;
};
