/**
 * The arming audit: every call this module makes that can reach a write verb
 * on the router, and what stops it leaving an unconfirmed guard behind.
 *
 * §5.2's rule has three ways to be right and the one way to be wrong is
 * silent: a write joins a guard the job armed, or is confirmed by
 * `client.ts` the moment it comes back armed and unjoined, or is sent with
 * `guard:'off'` on purpose. Get any of the three wrong and nothing fails
 * today - the write still lands - the failure is two minutes later, when the
 * router puts back a change nobody told it to keep.
 *
 * The table below is every call site under `openwrt/main` of `objectCall`/
 * `agentCall`, or a named wrapper in `agent/*.ts`, that reaches a method
 * whose contract entry in `packages/contract/bm.*.json` carries
 * `"access": "write"` - read fresh out of the tree, not out of memory. Four
 * treatments, matching design's own three plus the trivial one:
 *
 *   (a) job       - reached only from inside a `runMutationJob`/`jobs.start`
 *                    whose `kind` is on `agent/jobs.ts`'s `GUARDED_KINDS`
 *                    list (line 61); `guardedJobs` arms before the job's own
 *                    items and confirms after, and every write in between
 *                    joins that snapshot via `deps.guard()`.
 *   (b) single     - reached with no job around it, or from inside one whose
 *                    `kind` is NOT on `GUARDED_KINDS` (so `guardedJobs` never
 *                    arms anything and `deps.guard()` reads `''` throughout).
 *                    The router's own `auto` policy may still arm one of its
 *                    own around the write, and `client.ts` `objectCall`
 *                    confirms that itself before the call returns
 *                    (`armedUnjoined`, D411/T72).
 *   (c) guard:off  - the deps for that one call are built with
 *                    `guard: () => 'off'`, so `guardArgs` sends `guard:'off'`
 *                    on a router new enough to have the key, and nothing at
 *                    all on one that is not - either way nothing arms.
 *   (d) never      - the verb's own contract entry carries `"guard": "never"`
 *                    (`AGENT_GUARD_METHODS`/`WANBIND_GUARD_METHODS`/
 *                    `PPPOE_GUARD_METHODS` in `agent/contract/enums.gen.ts`
 *                    do not name it), so `guardArgs` never sends a `guard`
 *                    key for it and there is nothing to confirm.
 *
 * bm.agent (`AGENT_GUARD_METHODS` = config_restore, update_apply,
 * update_rollback - only those three can arm; everything else below is (d)
 * by contract regardless of how it is called):
 *
 *   file:line                          verb            treatment
 *   agent/uninstall.ts:202             config_snapshot (d) never (uninstall job's own snapshot item)
 *   agent/jobs.ts:147                  guard_arm       (d) never - the arm step `guardedJobs` itself runs
 *   agent/guard.ts:64                  guard_arm       (d) never - `armGuard`; exported from the barrel, called by nothing under openwrt/main
 *   agent/client.ts:414                guard_confirm   (d) never - the auto-confirm inside `objectCall` itself: this line IS treatment (b)'s machinery
 *   agent/jobs.ts:182                  guard_confirm   (d) never - the confirm step `guardedJobs` itself runs: this line IS treatment (a)'s machinery
 *   agent/install.ts:565               guard_confirm   (d) never - the update door's own hand-rolled confirm, after its own read-back (see below)
 *   agent/guard.ts:101                 guard_confirm   (d) never - `confirmGuard`; exported, called by nothing under openwrt/main
 *   agent/guard.ts:114                 guard_cancel    (d) never - `cancelGuard`; exported, called by nothing under openwrt/main
 *   agent/install.ts:238               update_check    (d) never
 *   agent/install.ts:628               update_apply    (a) job - a hand-rolled arm+poll+confirm, not `guardedJobs`/`GUARDED_KINDS`; the
 *                                                       pinned decision names this "option (a), design §6d" directly. `{guard:true,
 *                                                       timeout:GUARD_WINDOW_SEC}` is sent as a literal call argument, not through
 *                                                       `deps.guard()` - a different mechanism from the string-snapshot one this file is
 *                                                       otherwise about, confirmed by `agent/install.ts:565` after the read-back.
 *   agent/install.ts:628               update_rollback (a) job - the same call site; `door.method` is `'update_apply'` for the `github`
 *                                                       source and `'update_rollback'` for `previous` (A1's package; still being built
 *                                                       as this audit was written, so this line may move)
 *   -                                  config_restore  no caller under openwrt/main. `agent/guard.ts`'s `armGuard`/`confirmGuard`/
 *                                                       `cancelGuard`/`underGuard` are exported from the barrel and never imported
 *                                                       elsewhere; no handler in `runtime/handlers.ts` names it. The mechanism `client.ts`
 *                                                       would run for it is still proven below, against a hand-scripted reply.
 *   -                                  config_delete   no caller under openwrt/main
 *   -                                  install_packages no caller under openwrt/main (the group-based door `install_packages` predates
 *                                                       and is separate from the per-package `install_package` below)
 *   setup/install.ts:125               install_package (d) never (A2's package; setup's own install job)
 *   limits.ts:470                      tune_set        (d) never - see the comment at that call site
 *
 * bm.wanbind (`WANBIND_GUARD_METHODS` = bind, unbind, settings_set,
 * instance_set, instance_delete, bind_many, unbind_many):
 *
 *   file:line                          verb            treatment
 *   wanbind/devices.ts:284             reassign        (d) never
 *   wanbind/devices.ts:294             pin             (d) never
 *   wanbind/devices.ts:296             unassign        (d) never
 *   wanbind/devices.ts:297             release         (d) never
 *   wanbind/devices.ts:308             reconcile       (d) never
 *   wanbind/plan-bind.ts:63            bind_check      (d) never
 *   wanbind/plan.ts:223                instance_check  (d) never
 *   wanbind/settings.ts:331            settings_set    (b) single - `settingsApply`; no job at all
 *   wanbind/instances.ts:86            instance_set    (a)/(b) - `writeInstance`, shared: reached from 'binding-edit' (instances.ts:362,
 *                                                       NOT on GUARDED_KINDS -> (b)) and from 'binding-start'/'binding-stop'
 *                                                       (instances.ts:454, ON GUARDED_KINDS -> (a)). Both leave no unconfirmed guard,
 *                                                       by two different mechanisms; only the (b) road is driven below, since the (a)
 *                                                       road is already proven end to end by openwrt-guard-ids.test.ts.
 *   wanbind/instances.ts:209           instance_set    (b) single - 'binding-create' (instances.ts:206), not on GUARDED_KINDS
 *   wanbind/instances.ts:404           instance_set    (b) single - `raiseDhcpLimits`, the capacity report's lease-max fix; no job
 *   wanbind/handover.ts:275            instance_set    (b) single - the instance half of the 3.3.x handover, on every tick; NOT owned
 *                                                       by this package. It restates a record the same way the bind_many handover
 *                                                       does (see wanbind/handover-bindings.ts below) and arguably wants the same
 *                                                       `guard:'off'` treatment for the same reason - flagged in the final report
 *                                                       rather than changed, since handover.ts is outside this package's file list.
 *   wanbind/instances.ts:506           instance_delete (a) job - 'binding-delete' (instances.ts:503), ON GUARDED_KINDS
 *   wanbind/direct.ts:133              bind            (b) single - `directEdit`, reached from 'direct-edit'/'direct-enable'/
 *                                                       'direct-disable' (direct.ts:378,420), none on GUARDED_KINDS
 *   wanbind/direct.ts:183              bind            (b) single - `applyBind`, 'direct-create' (direct.ts:180), not on GUARDED_KINDS
 *   wanbind/direct.ts:516              unbind_many     (b) single - 'direct-delete' (direct.ts:508), not on GUARDED_KINDS
 *   wanbind/direct.ts:581              unbind          (b) single - 'direct-delete' (direct.ts:578), not on GUARDED_KINDS
 *   wanbind/handover-bindings.ts:157   bind_many       (c) guard:'off' - deliberately; see the comment on `sendBatch`
 *   -                                  flush           no caller under openwrt/main (dead; agent/wanbind-api.ts's own comment says so)
 *
 * bm.pppoe (`PPPOE_GUARD_METHODS` = pool_create, pool_add, pool_set,
 * pool_delete, settings_set - `pool_create` is `"access": "none"`, not
 * `"write"`, so it is a footnote rather than a table row, but it is still
 * guard:arm and still called, so it is worth naming: pppoe/create.ts:42,
 * inside the 'pppoe-create' job (create.ts:36), which IS on GUARDED_KINDS ->
 * treatment (a)):
 *
 *   file:line                          verb            treatment
 *   pppoe/plan.ts:373                  pool_check      (d) never
 *   pppoe/actions.ts:36                action          (d) never
 *   pppoe/actions.ts:121               reconcile       (d) never
 *   pppoe/settings.ts:98               settings_set    (b) single - `settingsApply`; no job at all
 *   pppoe/edit.ts:35                   pool_set        (b) single - "Inline rather than a job", by its own doc comment
 *   pppoe/lifecycle.ts:79              pool_delete     (a) job - 'pppoe-delete' (lifecycle.ts:73), ON GUARDED_KINDS
 *   -                                  pool_add        no caller under openwrt/main (this module always uses `pool_create`'s
 *                                                       file-path form instead, per the contract's own note on `pool_add`)
 *
 * Every guard-arm verb this module actually reaches (bind, unbind, bind_many,
 * unbind_many, settings_set x2, instance_set, instance_delete, pool_set,
 * pool_delete, pool_create, update_apply, update_rollback) lands in (a), (b)
 * or (c) above. None is left to chance.
 */
import { describe, expect, it } from 'vitest'
import type { ModuleContext, ModuleExecResult } from '@shared/modules'
import {
  agentCall,
  poolSet,
  poolSettingsSet,
  tuneSet,
  wanbindBind,
  wanbindBindMany,
  wanbindInstanceSet,
  wanbindSettingsSet
} from '../../openwrt/main/agent'
import type { AgentCapability } from '../../openwrt/main/probe'
import { fakeAgent, type AgentDaemon } from '../helpers/agent'
import { bindingCapability, fakeWanbind } from '../helpers/wanbind'
import { fakePppoe, poolInfoEntry } from '../helpers/pppoe'

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

/**
 * The connection, over as many fakes as a scenario needs.
 *
 * Also answers the mktemp/cat>/rm round trip `pool_set` (and every other
 * spec-carrying pppoe call) pushes its payload through - see `agent/pppoe.ts`
 * `pushPayload`. None of the fakes below model that file push themselves,
 * the same way `tests/helpers/pppoe.ts`'s own header comment says a test that
 * needs one has to.
 */
function contextOver(
  daemons: Array<{ answer(command: string): ModuleExecResult | null }>
): { ctx: ModuleContext } {
  const ctx = {
    connected: true,
    exec: async (command: string) => {
      if (command.includes('mktemp /tmp/bm-pool.')) return ok('/tmp/bm-pool.AAAAAA\n')
      if (command.startsWith('umask 077; cat > ')) return ok()
      if (command.startsWith('rm -f ')) return ok()
      for (const daemon of daemons) {
        const answered = daemon.answer(command)
        if (answered) return answered
      }
      return ok('')
    },
    log: () => {}
  } as unknown as ModuleContext
  return { ctx }
}

/** A router carrying bm-wanbind 2.6.0: apiVersion 4, at or above WANBIND_GUARD_API. */
function wanbindCapability(agent: AgentDaemon): AgentCapability {
  return bindingCapability({
    release: '2.6.0',
    canGuard: true,
    methods: agent.state.methods,
    features: [
      { name: 'bm-wanbind', version: '2.6.0', apiVersion: 4, provides: ['binding', 'direct'] }
    ]
  })
}

/** A router carrying bm-pppoe-pool 2.6.0: apiVersion 6, at or above PPPOE_GUARD_API. */
function pppoeCapability(): AgentCapability {
  return {
    installed: true,
    running: true,
    release: '2.6.0',
    apiVersion: 3,
    schema: 2,
    dataSchema: 2,
    provides: ['pppoe'],
    features: [
      { name: 'bm-pppoe-pool', version: '2.6.0', apiVersion: 6, provides: ['pppoe'] }
    ],
    methods: [],
    guard: null,
    usable: true,
    problem: null,
    canGuard: true,
    canUpdate: true
  }
}

/** The `bm.agent` capability alone, for a call that never reaches a feature object. */
function agentCapability(agent: AgentDaemon): AgentCapability {
  return {
    installed: true,
    running: true,
    release: '2.6.0',
    apiVersion: agent.state.apiVersion,
    schema: 2,
    dataSchema: 2,
    provides: [],
    features: [],
    methods: agent.state.methods,
    guard: null,
    usable: true,
    problem: null,
    canGuard: true,
    canUpdate: true
  }
}

/**
 * The shape every scenario below proves: the write went through, and it left
 * no countdown running that nobody is going to confirm. Under `auto` that
 * means the daemon's own guard was armed and then confirmed, in one call -
 * `agent.count('guard_confirm')` is 1 and the record itself is unarmed again.
 */
function expectConfirmedSingleWrite(agent: AgentDaemon, reply: { ok: boolean }): void {
  expect(reply.ok).toBe(true)
  expect(agent.state.guard.armed).toBe(false)
  expect(agent.count('guard_confirm')).toBe(1)
}

describe('the arming audit', () => {
  it('every single write under auto leaves the guard disarmed or confirmed', async () => {
    // wanbind settings_set - wanbind/settings.ts:331, no job around it.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
      const { ctx } = contextOver([agent, daemon])
      const capability = wanbindCapability(agent)

      const reply = await wanbindSettingsSet({ ctx, capability: () => capability }, { interval: 45 })

      expectConfirmedSingleWrite(agent, reply)
    }

    // wanbind instance_set - wanbind/instances.ts:86 (`writeInstance`) and
    // :209, both reached from a job kind that is not on GUARDED_KINDS.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
      const { ctx } = contextOver([agent, daemon])
      const capability = wanbindCapability(agent)

      const reply = await wanbindInstanceSet(
        { ctx, capability: () => capability },
        'bmi_home',
        { lan: 'lan', carrier: 'eth1' }
      )

      expectConfirmedSingleWrite(agent, reply)
    }

    // wanbind bind - wanbind/direct.ts:133 and :183, both under 'direct-*'
    // job kinds, none of which GUARDED_KINDS names.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
      const { ctx } = contextOver([agent, daemon])
      const capability = wanbindCapability(agent)

      const reply = await wanbindBind(
        { ctx, capability: () => capability },
        { id: 'bmdir_a1', name: 'Workshop', ip: '10.0.0.11', wan: 'wan1' }
      )

      expectConfirmedSingleWrite(agent, reply)
    }

    // pppoe settings_set - pppoe/settings.ts:98, no job around it.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const daemon = fakePppoe({ apiVersion: 6, guard: agent.guardBus('auto') })
      const { ctx } = contextOver([agent, daemon])
      const capability = pppoeCapability()

      const reply = await poolSettingsSet({ ctx, capability: () => capability }, { redial_after: 90 })

      expectConfirmedSingleWrite(agent, reply)
    }

    // pppoe pool_set - pppoe/edit.ts:35, "inline rather than a job" by its
    // own doc comment. Needs an existing pool: pool_set refuses an unknown id.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const daemon = fakePppoe({
        apiVersion: 6,
        guard: agent.guardBus('auto'),
        pools: [poolInfoEntry({ id: 'fpt1' })]
      })
      const { ctx } = contextOver([agent, daemon])
      const capability = pppoeCapability()

      const reply = await poolSet({ ctx, capability: () => capability }, 'fpt1', { label: 'Front desk' })

      expectConfirmedSingleWrite(agent, reply)
    }

    // agent config_restore - no caller anywhere under openwrt/main today (see
    // the header table), so there is no module code path to drive it through.
    // `bm.agent`'s own guarded verbs arm in-process rather than over the bus
    // `guardRoute` models for wanbind/pppoe, and `fakeAgent` has never had to
    // model that for a verb nothing calls - so the reply is scripted by hand,
    // the way `openwrt-guard-ids.test.ts` scripts `guard_confirm` itself for
    // its own "confirm does not land" case. What this still proves is real:
    // `objectCall`'s auto-confirm reads `data.guard.armed`/`.joined` off
    // WHATEVER reply came back, for any object and any verb - it does not
    // know or care that this one has no caller yet.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      agent.on('config_restore', () => ({
        ok: true,
        id: 'baseline',
        restored: ['bm_wanbind'],
        reloaded: ['network'],
        changes: 3,
        reason: '',
        dryRun: false,
        packages: ['bm_wanbind'],
        detail: '',
        missing: [],
        package: '',
        unread: [],
        unverified: [],
        guard: { armed: true, snapshot: 'guard-9', deadline: 1_700_000_120 }
      }))
      const { ctx } = contextOver([agent])
      const capability = agentCapability(agent)

      const reply = await agentCall(
        { ctx, capability: () => capability },
        'config_restore',
        { id: 'baseline' }
      )

      expectConfirmedSingleWrite(agent, reply)
    }
  })

  it('the handover and tune_set never leave an armed guard', async () => {
    // wanbind/handover-bindings.ts:157 - sent with guard:'off' deliberately,
    // so nothing arms even though this router's bm-wanbind is new enough to
    // have the key (apiVersion 4).
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
      const { ctx } = contextOver([agent, daemon])
      const capability = wanbindCapability(agent)

      const reply = await wanbindBindMany(
        { ctx, capability: () => capability, guard: () => 'off' },
        [{ id: 'bmdir_a1', name: 'Workshop', ip: '10.0.0.11', wan: 'wan1' }]
      )

      expect(reply.ok).toBe(true)
      expect(daemon.payloads('bind_many').at(-1)?.guard).toBe('off')
      expect(agent.state.guard.armed).toBe(false)
      expect(agent.count('guard_confirm')).toBe(0)
    }

    // limits.ts:470 - tune_set carries `"guard": "never"` in the contract
    // (design §5.2 [P1]), so no `guard` key is ever sent for it and nothing
    // is there to arm, whatever the router's own policy is.
    {
      const agent = fakeAgent({ release: '2.6.0' })
      const { ctx } = contextOver([agent])
      const capability = agentCapability(agent)

      const reply = await tuneSet({ ctx, capability: () => capability }, { conntrackMax: 262_144 })

      expect(reply.ok).toBe(true)
      expect(agent.payloads('tune_set').at(-1)).not.toHaveProperty('guard')
      expect(agent.state.guard.armed).toBe(false)
      expect(agent.count('guard_confirm')).toBe(0)
    }
  })

  /**
   * §5.2's own T85 deliverable lives in `tests/unit/openwrt-update-door.test.ts`
   * rather than here, and the reason is worth writing down.
   *
   * `bm.agent`'s three arming verbs are the only place the 3.0.0 cut-over
   * changed this road at all: `guardArgs` compares each OBJECT's apiVersion
   * against that object's own `*_GUARD_API`, and `bm.wanbind`/`bm.pppoe` did
   * not move at 3.0.0 - so every scenario above reads the same on a 2.6.0
   * router and on this one. `bm.agent` crossed `AGENT_GUARD_API`, so the
   * module sends it a `guard` key for the first time.
   *
   * But `update_apply`/`update_rollback` do NOT take `objectCall`'s
   * auto-confirm road: their reply carries `arm()`'s own record, which has no
   * `armed` field for `armedUnjoined` to read, so the confirm is the update
   * door's own explicit one. Driving them through a bare `agentCall` here
   * would leave a guard armed and prove nothing about the module, because the
   * module never calls them that way. The door test drives the door.
   *
   * `config_restore` is the third and has no caller anywhere under
   * `openwrt/main` (the header table), so there is no module road to drive it
   * down; it is named here rather than left looking covered.
   */
})
