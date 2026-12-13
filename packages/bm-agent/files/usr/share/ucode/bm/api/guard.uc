// The guard policy, in the one place every daemon can import. §4.21.
// BUILT SO FAR: only `policy()` below. `route()`, `armed()`, `joined()`, `asked()`, `askedAsync()` and `withGuard(Async)` are this file's specification for a port not yet landed (see the closing note).
//
// A guard is commit-confirm: a snapshot taken BEFORE a change, a deadline
// written to a file, and a timer in another process that puts the snapshot
// back when nobody confirms. `bm-agent` owns all of that - `bm/guard.uc`
// writes `guard.json` and takes the snapshots, `/etc/init.d/bm-guard` runs
// the countdown - and §5.5 keeps it that way: NOTHING IN THIS FILE TOUCHES
// `guard.json`, A SNAPSHOT, OR A TIMER. This file holds the decision alone -
// arm, join, refuse, or run unguarded - and reaches the agent over the bus.
//
// WHY IT IS `api` AND NOT `agent/ctl`. Three daemons apply the same rule to
// their own mutating verbs (`bm.wanbind bind…`, `bm.pppoe pool_create…`,
// `bm.agent config_restore`, §5.2's arming list) and a daemon may not import
// another feature's controller (§1.2, `packages/docs/layers.md#table:edges`).
// Three copies of one rule would be three writers of it. `api` is the only
// layer all three can reach, so the rule lives here, reading `api/uci` and
// calling `api/ubus` and nothing else.
//
// THE TABLE IS THE SPECIFICATION (§5.2, "Guard policy"). It is transcribed
// here rather than cited so a reader can check the code against it without
// leaving the file; `route()`, `armed()` and `joined()` below are its three
// columns.
//
// | `bm_agent.main.guard` | caller sends | active guard? | result |
// |---|---|---|---|
// | `off` (default 2.6.0-2.7.0) | nothing / `''` | any | runs unguarded; reply `guard:{armed:false}` |
// | any | `'arm'` | none | arms (120 s, snapshot `guard-<reason>`), runs, reply `guard:{armed:true, snapshot, deadline}`; the SURFACE confirms afterwards, never this file |
// | any | `'arm'` | one active | refused, `reason` = the sentence at `packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:140` |
// | any | `'<snapshot id>'` | matches the active guard | runs under it, reply `guard:{armed:true, joined:true, snapshot}` - the only join there is |
// | any | `'<snapshot id>'` | none / different | refused `guard-mismatch` |
// | any | `'off'` | any | runs unguarded (`bmctl … --no-guard`, the app's deliberate `guard:'off'` sites) |
// | `auto` (default from 3.0.0) | nothing / `''` | none | arms as `'arm'` would - **except `tune_set`, which never arms** [P1] |
// | `auto` | nothing / `''` | one active | refused as `'arm'` would be - never silently joined |
// | any policy that would arm | any | **`bm.agent` unreachable / `guard_arm` errors** | runs unguarded, reply `guard:{armed:false, reason}` |
//
// ROW 7'S EXCEPTION IS NOT ENFORCED HERE, AND CANNOT BE. `tune_set` never
// arms - even under `auto` at 3.0.0 [P1] - because it is not on §5.2's closed
// arming list and therefore never calls this file at all; a reader checking
// the code against the table above will find no branch for it because the
// exception lives at the caller. The probe that holds it is `agent/ctl`'s
// (§11, T37), not this file's.
//
// THE LAST ROW IS THE ONE PEOPLE FORGET, and it is why a refusal here is
// narrow. A router whose agent is stopped must still take LuCI and CLI
// writes: that is what the module does today, at
// `openwrt/main/agent/jobs.ts:121-128`, where a `guard_arm` that would not
// answer becomes "no safety net for this change" - a warning on the job, not a
// refusal of it. So every failure to arm runs the operation unguarded and says
// so in `guard.reason`, and the ONE arm answer that refuses instead is "a
// guard is already armed", because layering a second unconfirmed change on top
// of the first is the state commit-confirm exists to prevent.
//
// WHICH MAKES `ALREADY` A STRING COMPARISON, and that is worth knowing about.
// `bm.agent guard_arm` has no code for "already armed" - `arm()` answers
// `{ok:false, reason:'a guard is already armed - confirm or cancel it first'}`
// (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:140`) and every other
// failure has the same shape. The constant below is that line, verbatim, and
// it is the discriminator. If a later change to `bm/guard.uc` reworded it, no
// gate in this tree would notice: this file would stop refusing row 3 and
// start running those calls unguarded, which is the safe direction to fail but
// not the correct one. §5.2's table spells the sentence as "a guard is already
// armed BY <reason> - confirm or cancel it first"; the shipped line carries no
// `by <reason>` (opened and read - `packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:140` is quoted
// above), and the
// shipped line is what LuCI renders today, so the shipped line is what is
// copied here. Recorded for the design owner rather than silently reconciled.
//
// WHAT `packages/ci/fakes/ubus.uc` CANNOT PROVE ABOUT THIS FILE. Two things,
// and the second one inverted the table's last row on the deferred door while
// every probe stayed green.
//
// (1) Its `defer` invokes the reply callback synchronously, so a probe driving
// `withGuardAsync` through the production `api/ubus.callAsync` sees `fn` run
// and `done` fire inside the `callAsync` call itself. That the reply really
// waits for the arm answer is therefore proved through an INJECTED caller that
// holds its callback (`packages/ci/probes/api/guard.uc`), which is also the
// shape a daemon uses; the fake can only show the two orderings agree.
//
// (2) ITS `defer` INVOKES THE REPLY CALLBACK FOR AN OBJECT THAT IS NOT THERE
// AND THE C DOES NOT. The fake runs `doCall` and then `cb(ret, reply)`
// whatever `ret` came back as (`packages/ci/fakes/ubus.uc:765,777`).
// `uc_ubus_defer` resolves the name FIRST and leaves without pushing
// `replycb` when it cannot: `rv = ubus_lookup_id(&c->ctx,
// ucv_string_get(objname), &id); if (rv != UBUS_STATUS_OK) err_return(rv,
// "Failed to resolve object name '%s'", …)`
// (`ucode-src/lib/ubus.c:1017-1021`), and `err_return` is `do { set_error(err,
// __VA_ARGS__); return NULL; } while(0)` (`ucode-src/lib/ubus.c:26`) - the
// error slot set, NULL returned, NOTHING RAISED, no callback. The one branch
// that does invoke `replycb` on a failure is `uc_ubus_defer_common`'s `else`
// at `ucode-src/lib/ubus.c:984-992`, and it is reached only after the lookup
// has already succeeded. A stopped `bm-agent` is precisely a lookup failure.
//
// SO `askedAsync` READS THE RETURN VALUE AS WELL AS THE CALLBACK.
// `api/ubus.callAsync` reports that outcome in its return value alone -
// `c.defer` neither raises nor calls `wrapped`, so `failedOn` picks the status
// up several lines later and the function returns `{ok:false, status, reason}`
// with nothing having been answered
// (`packages/bm-agent/files/usr/share/ucode/bm/api/ubus.uc:774-785`). Its own
// paragraph at `:729-733` describes the `:984-992` branch and does not hold
// for this one; recorded for that file's owner rather than reconciled from
// here. Without the return-value door below, a router with `bm-agent` stopped
// ran no `fn` and sent no reply on any daemon verb of §5.2's arming list: the
// handler had already deferred, so its caller got UBUS_STATUS_TIMEOUT and the
// write never happened - the exact inverse of the table's last row, and of
// `openwrt/main/agent/jobs.ts:121-128`.
//
// AND THE RULE NOTHING IN THIS TREE HAD WRITTEN DOWN (open item O35). A
// handler that defers MUST KEEP THE REQUEST OBJECT ALIVE ITSELF until it
// replies. `request.defer()` sets `callctx->deferred` and nothing more
// (`ucode-src/lib/ubus.c:1153`); the persistent-reference call that keeps a
// deferred request from being collected - `ucv_resource_persistent_set(…)` at
// `ucode-src/lib/ubus.c:1586` - is on the OTHER branch, the one taken when a
// handler returns a `ubus.deferred` resource. On the `defer()` branch the C
// drops its own reference and collects at once (`ucv_put(reqobj)` and
// `ucv_gc(vm)`, `ucode-src/lib/ubus.c:1637,1640`), and a collected request
// runs `free_request` → `uc_ubus_request_finish(callctx, UBUS_STATUS_TIMEOUT)`
// (`ucode-src/lib/ubus.c:2629-2633`). So a handler that calls
// `api/ubus.defer(request)`, hands `withGuardAsync` a `done` that does not
// mention `request`, and returns, gives its caller an immediate
// UBUS_STATUS_TIMEOUT instead of an open request. The closure IS the
// reference: `done` must be written as `(reply) => ubus.reply(request, reply)`
// so that `request` is captured by it and lives as long as it does.
//
// THE ARM WINDOW IS THE CALLER'S TO SET, and §4.21's signature does not carry
// it - recorded for the design owner rather than left as a silent 120 s.
// `packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:113` defaults to
// `DEFAULT_TIMEOUT = 120` and refuses outside 15-3600
// (`:118-119`, refused at `:256-260`), and `agent/view/methods_gen.uc:88-97`
// already declares the key (`guard_arm: { args: { timeout: 0, reason: '' } }`), so the trailing
// `timeout` argument of both doors below is passed through when it is a
// positive int and LEFT OUT otherwise - an absent key is `bm-agent`'s own
// default, which is the behaviour every caller had before. It exists because
// both shipping callers that arm already scale the window for exactly the
// chunked verbs §5.2's arming list names: `openwrt/main/agent/jobs.ts:70-72`
// (`Math.min(3_600, Math.max(120, 120 + items * 30))`, whose comment at
// `:61-66` says a five-thousand-session pool is written in chunks and "a guard
// that expired in the middle of one would undo the very change it exists to
// protect") and `openwrt/main/agent/install.ts:65` (`GUARD_WINDOW_SEC = 300`,
// the window module 3.7.0's `update_apply` door sends).
//
// AND `guard` IS A STRING ON THE DAEMONS AND A BOOLEAN ON `bm.agent`. §5.2's
// arming list ends "`bm.agent` `config_restore`, `update_apply`/
// `update_rollback` (their existing `guard:bool` keeps its meaning)", and that
// bool is real: `agent/view/methods_gen.uc:130-136` declares `update_apply`'s
// args as `{ dry_run: false, guard: false, timeout: 0 }`, so ubus coerces
// what arrives to a boolean and `agent/view/ubus.uc:143` normalises it to one.
// `route()` therefore maps `true` to the `'arm'` row and `false` to the `'off'`
// row EXPLICITLY. Reading it as "not a string, so nothing was sent" - which is
// what this file did until the value was traced - runs `guard:true`
// unguarded under the 2.6.0/2.7.0 `off` default and ARMS on `guard:false`
// under the 3.0.0 `auto` default: both the inverse of what the caller asked
// for, and the second one arms a router that said not to.
//
// ONE THING THE PORT OF THOSE TWO VERBS STILL HAS TO DECIDE, and §5.2 does
// not: today `agent/ctl/update.uc:1217-1222` REFUSES the update when the guard will not
// arm ("could not arm the guard, so the update was not started"), and row 9
// of the table above runs unguarded instead. Moving `update_apply` onto
// `withGuard` therefore changes its behaviour on a router that cannot arm,
// whichever way it is left. Recorded here because this is where the porter
// will be reading; the decision is the design owner's, not this file's.
// `packages/docs/layers.md#anchor:api-answers`: `policy()` always answers a value - `'auto'` or `'off'` - it cannot refuse or fail to read a uci flag it already defaults on error.

import { get as uciOption } from 'bm.api.uci';

/**
 * `auto` from 3.0.0, and still a CODE default: the shipped
 * `/etc/config/bm_agent` carries no `option guard`, because a shipped conffile
 * is never edited by an upgrade [N3] and a default written into one could
 * never be changed again. That is why this flips here and not in the file -
 * no shipped `etc/config` file changes at this release (R22), and a router
 * upgraded from 2.7.0 gets the new default without anybody rewriting its
 * configuration.
 *
 * THE FOLD REVERSES WITH THE DEFAULT. Until 3.0.0 anything that was not `auto`
 * read as `off`, because a typo must not arm a router. Now anything that is
 * not `off` reads as `auto`, because a typo must not DISARM one: an unarmed
 * write that cuts the connection leaves nobody to put it back, while an armed
 * write that nobody meant costs a snapshot and a countdown that expires into
 * the configuration the router already had. The two are not symmetrical, and
 * the safe direction moved when the default did.
 *
 * What made the flip allowed is T83's audit, not this line: every mutating
 * call the module makes now either runs inside a `guard_arm`…`guard_confirm`
 * job or sends `guard:'off'` on purpose (`tests/unit/openwrt-arming-audit.test.ts`
 * holds that list), so `auto` cannot silently restore a write the module
 * intended to keep.
 */
export function policy() {
	let raw = uciOption('bm_agent', 'main', 'guard');

	return (type(raw) == 'string' && lc(trim(raw)) == 'off') ? 'off' : 'auto';
};

