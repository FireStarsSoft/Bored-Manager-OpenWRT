// `bm.status` - a daemon-independent read of what this router carries, for a
// page that has to say something before any of `bm-agent`, `bm-pppoe` or
// `bm-wanbind` has started. Every other `info` in this tree is a daemon
// answering about itself; this one is answered by rpcd itself, from a script
// rpcd loads once at its own start and keeps for its own whole life
// (`packages/bm-ui/files/usr/share/rpcd/ucode/bm_status.uc`, whose own
// header says why a return-style script and not a daemon's method table).
//
// `config()`'s FIVE PAIRS ARE BY TYPE, NOT BY NAME. The design names
// `bm_agent/main`, `bm_wanbind/main`, `bm_pppoe/main` as the sections a page
// may read before a daemon answers, and on disk those singletons are typed
// sections given the name `main`, not sections named after their package:
// `config agent 'main'` (`packages/bm-agent/files/etc/config/bm_agent:6`),
// `config wanbind 'main'` (`packages/bm-wanbind/files/etc/config/bm_wanbind:36`),
// `config pppoe 'main'` (`packages/bm-pppoe-pool/files/etc/config/bm_pppoe:24`).
// `sectionsOfType` below walks by that TYPE, so the five pairs this file
// answers are `bm_agent/agent`, `bm_wanbind/wanbind`, `bm_wanbind/instance`,
// `bm_pppoe/pppoe` and `bm_pppoe/pool`.
//
// `bm_wanbind/direct` AND `bm_pppoe/member` ARE REFUSED ABOVE EVERY OTHER
// PAIR THIS FILE MIGHT BE ASKED FOR, BEFORE A SINGLE uci CALL IS MADE. At the
// design's 5,000-binding scale (OpenWRT design §6b, K3) those sections would
// be converted and blobmsg-encoded on rpcd's own single thread and pass the
// 1 MiB ubus ceiling near ~3,500 of them - and nothing bounds that work once
// it has started: rpcd runs a handler synchronously with no timeout of its
// own (`rpcd-src/ucode.c:458`). So both are refused the same way every other
// disallowed pair is, `ALLOWED` below never lists them, and `config()` checks
// the allowlist before it asks `bm.api.uci` anything.
//
// WHY THIS FILE WIRES `bm.api.procd` TO `bm.api.ubus` ITSELF. Every other
// reader of `bm.api.procd.running` is a daemon whose own `runtime/daemon.uc`
// connects once at boot (`bm/agent/runtime/daemon.uc:111, 121`: `apiUbus.
// connect()` then `attachProcd({bus: apiUbus})`) - but rpcd has no runtime
// layer to do that for a script it loads once and keeps running for its own
// whole life (`rpcd-src/ucode.c:56-63`). So `services()` below does the same
// two calls a boot would, lazily, the first time anything asks for a
// service's state, and only once: `apiUbus.connect()` is itself idempotent,
// "one process-wide connection, reconnecting lazily" (`bm/api/ubus.uc:643-649`),
// but `procd.attach` has no reason to be asked twice, so a flag guards it. If
// this router has no ubusd to connect to, `attach` still succeeds - it only
// checks the SHAPE of what it is handed, never that a connection is live
// (`bm/api/procd.uc:206-214`) - and every `running()` call then answers
// `null` the way a `bus` of `null` always would (`:350-351`); nothing here
// raises either way.
//
// WHY `password` AND `username` ARE BOTH STRIPPED, NOT ONLY `password`.
// `/etc/config/bm_pppoe` carries plaintext pool and member credentials and is
// installed 0600 for that reason (`packages/bm-pppoe-pool/Makefile:94-95,155`,
// `$(INSTALL_CONF)`'s own default mode), and rpcd runs every handler as root
// and sends the object a method returns straight to the browser, unmodified
// (`rpcd-src/ucode.c:481-488`) - so the file's mode is not what keeps a
// credential off the wire, this strip is. `username` travels with it because
// an account name is half of a credential pair on its own, and none of the
// five allowed types needs a caller to see it back. (This header cannot cite
// an `openwrt/README.md` line promising "no query returns them" the way this
// file's own spec expected one to exist - the closest passages found, item 33
// and the shared-account paragraph above it, promise no password reaches a
// command line or a check report, not that no ubus reply carries one. Said
// here rather than left for a citation gate that cannot check prose against
// intent.)
//
// `hasPassword` is `bm/pppoe/model/record.uc:244`'s own reading applied to a
// raw uci option rather than a normalised record field - see `passwordSet`
// below for why that difference needs its own null check.

import { list as featureList, capabilities as featureCapabilities } from 'bm.agent.ctl.features';
import { schema as diskSchema } from 'bm.ctl.meta';
import { sectionsOfType } from 'bm.api.uci';
import { attach as procdAttach, running as procdRunning } from 'bm.api.procd';
import * as apiUbus from 'bm.api.ubus';
import { refusal, isRefusal } from 'bm.lib.errors';
import { guard as pageGuard } from 'bm.model.paging';

/** The number `info().apiVersion` answers. `scripts/check-contract.mjs` reads
 * this exact line with `/^export const API_VERSION = (\d+);/m`. */
export const API_VERSION = 1;

/** The three daemons this package ships, in the fixed order `info().services`
 * answers them in - a name `bm.api.procd`'s own verb table already carries
 * (`bm/api/procd.uc:144-147`), not this file's to invent again. */
const DAEMONS = ['bm-agent', 'bm-pppoe', 'bm-wanbind'];

/** The five `(package, type)` pairs a page may read before any daemon
 * answers, keyed by uci TYPE - see the header for why type and not name.
 * Anything else - `bm_wanbind/direct` and `bm_pppoe/member` above all - is
 * refused before a single uci call is made. */
const ALLOWED = {
	bm_agent: ['agent'],
	bm_wanbind: ['wanbind', 'instance'],
	bm_pppoe: ['pppoe', 'pool']
};

/** Whether `procdAttach` has already been handed `bm.api.ubus` - see the
 * header for why this file does that wiring itself, and only once. */
let procdWired = false;

/** The lazy, once-only wiring the header describes. Never raises: a router
 * with no ubusd still leaves `procdRunning` answering `null` afterwards. */
function ensureProcd() {
	if (procdWired)
		return;

	procdWired = true;
	apiUbus.connect();
	procdAttach({ bus: apiUbus });
}

/** `[{name, running}]` for every daemon this package ships - `running` is
 * `true`, `false` or `null` exactly as `bm.api.procd.running` answers it. */
function services() {
	ensureProcd();

	let out = [];

	for (let name in DAEMONS)
		push(out, { name: name, running: procdRunning(name) });

	return out;
}

/** `[]` for a value that is not an array - the same fold
 * `bm.agent.ctl.info`'s private `unreadAsEmpty` makes (`bm/agent/ctl/info.uc:213-215`),
 * repeated here rather than reached for: that function is not exported and
 * this file may not import a private name out of a sibling controller. */
function orEmpty(value) {
	return (type(value) == 'array') ? value : [];
}

/**
 * The one thing no daemon's own `info` can promise: an answer while
 * `bm-agent`, `bm-pppoe` and `bm-wanbind` are ALL stopped. rpcd loads this
 * whole file once at its own start and keeps it for its own life (see the
 * file header), so this is `bm.agent.ctl.status.info` - the `bm.status`
 * object's version handshake - never a daemon answering about itself.
 * `apiVersion`/`methods` let a page ask this object what it serves the same
 * way it asks a daemon; `features`/`provides`/`featuresRead` are the same
 * descriptors `bm.agent.ctl.info.info` answers, off the same directory
 * listing; `services` is which of the three daemons procd currently runs,
 * fetched lazily through `ensureProcd()` since this script has no
 * `runtime/daemon.uc` of its own to wire that connection at boot.
 */
export function info() {
	let installed = featureList();

	return {
		apiVersion: API_VERSION,
		methods: ['info', 'config'],
		features: orEmpty(installed),
		provides: orEmpty(featureCapabilities(installed)),
		featuresRead: (type(installed) == 'array'),
		dataSchema: diskSchema(),
		services: services()
	};
};

/**
 * Whether `options` carried a non-empty `password` - a string or a uci list,
 * either way. `bm/pppoe/model/record.uc:244`'s own expression is
 * `length(one.password) > 0`, and it is safe unguarded there because `one`
 * is a NORMALISED record whose `password` field a parser has already turned
 * into a string with `text()`, never left absent. `options` here is a raw
 * uci section's options object, where a type that never had a `password`
 * option set carries no such key at all - so this checks presence with `!=
 * null` before asking `length()` about it, rather than trust an absent key
 * and a numeric comparison to agree on what "not there" means.
 */
function passwordSet(options) {
	let value = options.password;

	return (value != null) && (length(value) > 0);
}

/** One section, `password` and `username` removed from `options` and
 * `hasPassword` added in `password`'s place - defence in depth for every
 * type this file answers, not only the pool and member sections that
 * actually carry credentials. */
function scrub(section) {
	let hasPassword = passwordSet(section.options);
	let options = {};

	for (let key in section.options) {
		if (key != 'password' && key != 'username')
			options[key] = section.options[key];
	}

	return { name: section.name, index: section.index, options: options, hasPassword: hasPassword };
}

/**
 * One uci type's sections, for the same daemon-independent page `info()`
 * above serves - `bm.agent.ctl.status.config`, readable before any of the
 * three daemons is up. Only the five `(package, type)` pairs `ALLOWED` lists
 * are answered; everything else - `bm_wanbind/direct` and `bm_pppoe/member`
 * above all - is refused `type-not-allowed` before a single uci call, because
 * at this design's binding scale either would be converted and
 * blobmsg-encoded on rpcd's own single thread with nothing to time it out
 * (see the file header). Every `password` and `username` is stripped from
 * what comes back through `scrub()`, and `pageGuard` refuses a reply over the
 * wire budget rather than let rpcd send a partial page silently.
 */
export function config(pkg, kind) {
	let pkgOk = (type(pkg) == 'string');
	let kindOk = (type(kind) == 'string');
	let takes = pkgOk && kindOk && (type(ALLOWED[pkg]) == 'array') && (index(ALLOWED[pkg], kind) >= 0);

	if (!takes)
		return refusal('type-not-allowed', { package: pkgOk ? pkg : '', type: kindOk ? kind : '' });

	// A FRESH cursor every call, never a kept one: `sectionsOfType` opens and
	// drops its own (`bm/api/uci_cursor.uc`'s header, "EVERY FUNCTION HERE
	// OPENS ITS OWN CURSOR AND DROPS IT") - load-bearing here specifically,
	// because rpcd keeps this whole script's interpreter for its own life
	// (`rpcd-src/ucode.c:56-63`), so a cursor kept at this file's own module
	// scope would go on answering the file as it read on rpcd's last restart.
	let sections = sectionsOfType(pkg, kind);

	if (sections === null)
		return { package: pkg, type: kind, sections: [], read: false };

	if (isRefusal(sections))
		return sections;

	let out = [];

	for (let section in sections)
		push(out, scrub(section));

	let reply = { package: pkg, type: kind, sections: out, read: true };
	let refused = pageGuard(reply, { rows: 'sections' });

	return (refused !== null) ? refused : reply;
};
