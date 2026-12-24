/**
 * Every method name the renderer can call, in one list.
 *
 * The renderer reaches these by string, from `openwrt/module.json` and the UI
 * specs, so a name that is registered here and nowhere else is a dead button
 * nothing reports. Keeping the whole set in one file is what makes the two
 * lists comparable at a glance.
 *
 * Every one of them goes through `handle` rather than `ctx.handle`, which is
 * the module's single requirements gate: what a method needs from the router is
 * declared in `requirements.ts`, and nothing is registered that has not
 * declared it. The two hand-written `if` chains that used to guard the create
 * forms - and nothing else - are gone; `bindingApply` and `bindingStart` are
 * checked on exactly the same terms `bindingCheck` is, which they never were.
 *
 * Almost every entry is a single call into the domain that owns it. The ones
 * that are not fall into two groups, and both exist because the caller is a
 * JSON spec that cannot branch, filter or join for itself:
 *
 * - the dashboard's waiting queue, which is one table over every instance and
 *   so has to be joined from as many calls as there are instances.
 * - the refusals a page-wide table needs, where the row it acted on has no
 *   instance behind it at all.
 *
 * A drawer's open tab is not one of them any more: it arrives here as a scope
 * argument and is passed straight through, because what "needs attention"
 * means is a property of the rows, and it belongs beside them.
 */
import type { ModuleCheckFinding, ModuleCheckReport } from '@shared/check'
import type { OkResult } from '@shared/types'
import { isPageQuery } from '../agent'
import { isRecord } from '../util'
import { installHint, requirementRefusal, requirementWarnings } from '../requirements'
import { emitUi, type OpenWrtRuntime } from './container'
import { refreshCapabilities, startPollers } from './readiness'

/**
 * Both device actions are addressed by the instance that owns the device. The
 * dashboard offers them on every DHCP lease it can see, and a device no
 * instance manages carries an empty id - which reached the binding engine as
 * "no valid device was selected", a refusal that names neither the device nor
 * anything to do about it.
 *
 * A bulk action sends an array of `instance|mac` keys instead, and the engine
 * discards the ones with no instance itself, so only the single-row form is
 * checked here.
 */
const UNMANAGED_DEVICE =
  'No WAN Binding instance manages this device, so there is no WAN to give it or take away. Create an instance for its LAN on the Connection page, under WAN Binding; devices on that LAN are assigned on the next sweep.'

function noInstance(idOrKeys: unknown): boolean {
  return !Array.isArray(idOrKeys) && !String(idOrKeys ?? '').trim()
}

/**
 * The values a form-backed method was called with.
 *
 * A `form` block sends ONE ARGUMENT PER FIELD, in the order its spec lists
 * them - a `checkForm` is the one that sends a single object. Written for the
 * object alone, `bindingUpdate` received the name string where it expected the
 * whole form, read every field off it as `undefined`, and answered "Save:
 * done" having changed nothing at all.
 *
 * So the positional shape is the one the page uses, and the field order named
 * at each call site is part of that method's signature. A single object is
 * still accepted, because that is what a hand-written call sends and what
 * these methods would receive if their form ever became a `checkForm` - the
 * same two-shapes courtesy `hintsSet` extends below, and for the same reason.
 *
 * An argument that is `undefined` is left out rather than written as an
 * explicit `undefined`, because the domain distinguishes a field the form did
 * not send from one it sent empty: the first keeps what the record has, the
 * second is somebody clearing the box and is refused.
 */
function formValues(
  keys: readonly string[],
  args: readonly unknown[]
): Record<string, unknown> {
  if (args.length === 1 && isRecord(args[0])) return args[0]
  const values: Record<string, unknown> = {}
  keys.forEach((key, index) => {
    if (args[index] !== undefined) values[key] = args[index]
  })
  return values
}

function isReport(value: unknown): value is ModuleCheckReport {
  return (
    typeof value === 'object' &&
    value !== null &&
    Array.isArray((value as ModuleCheckReport).findings)
  )
}

/**
 * Fold the router-wide warnings into a report the domain just produced.
 *
 * They go first because they are about the router rather than about the values,
 * and a user reading a plan needs to know the plan may not be what actually
 * happens before they read what it is. `ok` is left exactly as the domain set
 * it: a competing ip rule is worth knowing about, not worth refusing over.
 */
function withWarnings(
  result: unknown,
  warnings: readonly ModuleCheckFinding[]
): unknown {
  if (result instanceof Promise) {
    return result.then((value) => withWarnings(value, warnings))
  }
  if (!isReport(result)) return result
  return { ...result, findings: [...warnings, ...result.findings] }
}

export function registerHandlers(runtime: OpenWrtRuntime): void {
  const {
    agent,
    ctx,
    binding,
    capacity,
    config,
    events,
    jobs,
    latch,
    limits,
    pppoe,
    queries,
    rules,
    scan,
    service,
    setup
  } = runtime

  /**
   * The module's one requirements gate.
   *
   * Nothing below calls `ctx.handle` directly. What a method needs is declared
   * in `requirements.ts`, and every registration passes through this, so a
   * capability that vanished after an instance was created stops the next call
   * with a sentence naming it instead of a shell error from the middle of a
   * reconcile - and a method added tomorrow cannot arrive without a gate,
   * because `npm run check` compares the two lists.
   *
   * The verdict is read here, on each call, rather than captured when the
   * handlers were registered: a probe lands under these, and a form checked a
   * second later has to see the new answer.
   */
  const handle = (method: string, fn: (...args: never[]) => unknown): void => {
    ctx.handle(method, (...args: never[]) => {
      const caps = latch.capabilities
      const refusal = requirementRefusal(method, caps)
      if (refusal) return refusal
      const warnings = requirementWarnings(method, caps)
      const result = fn(...args)
      return warnings.length ? withWarnings(result, warnings) : result
    })
  }

  // Reading methods never open SSH; visible tables may poll these frequently.
  handle('selectOptions', (kind: unknown, query: unknown) => isPageQuery(query) ? binding.optionPage(kind, query) : binding.options(kind))
  handle('deviceRows', (query: unknown) => isPageQuery(query) ? queries.devicePage(query) : queries.deviceRows())
  handle('pppoePools', () => pppoe.pools())
  // The second argument narrows the rows - `attention`, `up`, `down` - and is
  // decided by the folder that owns them, not here.
  handle('pppoeRows', (poolId: unknown, scope: unknown, query: unknown) =>
    isPageQuery(scope) ? pppoe.page(poolId, 'all', scope) : isPageQuery(query) ? pppoe.page(poolId, scope, query) : pppoe.rows(poolId, scope))
  handle('pppoeLegacyRows', () => pppoe.legacyRows())
  // Async on purpose: the carrier list is one ubus call, made when a create
  // form opens rather than on every tick.
  handle('pppoeCarriers', (query: unknown) => isPageQuery(query) ? pppoe.carrierPage(query) : pppoe.carrierOptions())
  handle('pppoeSettingsGet', () => pppoe.settingsGet())
  handle('bindingRows', (id: unknown, scope: unknown, query: unknown) =>
    isPageQuery(scope) ? binding.assignmentPage(id, scope) : isPageQuery(query) ? binding.assignmentPage(id, query, scope) : binding.rows(id, scope))
  handle('bindingWaitingRows', (id: unknown, query: unknown) => {
    if (isPageQuery(id)) return binding.waitingPage('', id)
    if (isPageQuery(query)) return binding.waitingPage(id, query)
    const wanted = String(id ?? '').trim()
    if (wanted) return binding.waitingRows(wanted)
    // Asked with no instance by the dashboard. Why a device is waiting - held
    // by hand, out of preferences, or simply queued - was computed on every
    // pass and readable only by opening the right instance's drawer, so the
    // instance each row belongs to is carried alongside it.
    const instances = binding.list()
    const names = new Map(instances.map((instance) => [instance.id, instance.name]))
    return instances.flatMap((instance) =>
      binding
        .waitingRows(instance.id)
        .map((row) => ({ ...row, instance: names.get(row.instanceId) ?? '' }))
    )
  })
  handle('bindingEventRows', (id: unknown) => binding.eventRows(id))
  handle('directRows', (query: unknown) => isPageQuery(query) ? binding.directPage(query) : binding.directRows())
  handle('scanRows', (query: unknown) => isPageQuery(query) ? scan.page(query) : scan.rows())
  handle('eventRows', (source: unknown, limit: unknown) => events.rows(source, limit))
  handle('rulesEffective', () => rules.effective())
  // The one sentence that says which condition is actually stopping an install
  // on this router, so the settings page stops listing three and leaving the
  // user to guess. Every create form's refusal already ends with it.
  handle('installHint', () => ({ hint: installHint(latch.capabilities, 'a package') }))

  handle('sweepNow', async (): Promise<OkResult> => {
    if (!ctx.connected) {
      // Every other refusal in this module ends with what to do about it; this
      // one used to be four words and a dead end.
      return {
        ok: false,
        error: 'not connected to a router - connect this machine entry, then refresh again'
      }
    }
    const available = await refreshCapabilities(latch)
    if (available.problem) return { ok: false, error: available.problem }
    latch.applied = null
    latch.probing = null
    startPollers(latch, available)
    service.forceDumpNextTick()
    await Promise.all([service.run(), service.runSlow()])
    // The pool cache too, past its TTL: this is the button a person presses
    // when they want the page to reflect the router right now.
    await pppoe.refresh()
    return { ok: true }
  })
  handle('hintsSet', (payload: unknown): OkResult => {
    // A checkbox sends what it wants, not a request to flip whatever is stored:
    // the old toggle answered "the opposite of the server's copy", which is the
    // wrong answer whenever the page was opened before another surface changed
    // it. A `form` submit hands over its whole values object, so read the flag
    // out of that as well as accepting it bare.
    const value =
      payload && typeof payload === 'object' && !Array.isArray(payload)
        ? (payload as Record<string, unknown>).hintsOn
        : payload
    config.setHints(value === true || value === 'true' || value === 'on' || value === '1')
    emitUi(runtime)
    return { ok: true }
  })

  handle('setupCheck', (values: unknown) => setup.check(values))
  handle('setupApply', (payload: unknown) => setup.apply(payload))

  // The router-side packages. Everything they offer has an SSH equivalent that
  // predates them, so none of it is required for the module to work - which is
  // exactly why the table keeps answering on a router that has none.
  handle('agentRows', () => agent.rows())
  handle('agentInstallCheck', (values: unknown) => agent.installCheck(values))
  handle('agentInstallApply', (payload: unknown) => agent.installApply(payload))
  handle('agentUninstallCheck', (values: unknown) => agent.uninstallCheck(values))
  handle('agentUninstallApply', (payload: unknown) => agent.uninstallApply(payload))

  // Every gate lives in `requirements.ts`, so the same conditions stop the
  // applies and the actions that the checks are stopped by - which is the
  // whole point of routing everything through `handle`.
  handle('poolCreateCheck', (values: unknown) => pppoe.createCheck(values))
  handle('poolCreateApply', (payload: unknown) => pppoe.createApply(payload))
  // The row's edit forms: `poolSetCheck(id, values)`, values last, the way
  // every other form-backed method on this list takes them.
  handle('poolSetCheck', (id: unknown, values: unknown) => pppoe.setCheck(id, values))
  handle('poolSetApply', (id: unknown, payload: unknown) => pppoe.setApply(id, payload))
  // `force` passed through rather than dropped. Both gates a delete can hit -
  // the daemon's, over a configured binding, and this side's, over a running
  // instance - take it, and `bmpppoe` and LuCI can both send it; the app could
  // not, so the refusal this release sharpened was a dead end on the one surface
  // most people use.
  handle('poolDelete', (id: unknown, force: unknown) => pppoe.delete(id, force))
  handle('pppoePoolAction', (id: unknown, action: unknown) => pppoe.poolAction(id, action))
  handle('pppoeConnAction', (names: unknown, action: unknown) =>
    pppoe.connAction(names, action)
  )
  handle('pppoeSettingsCheck', (values: unknown) => pppoe.settingsCheck(values))
  handle('pppoeSettingsApply', (payload: unknown) => pppoe.settingsApply(payload))

  // `dnsmasq` is in this one's requirements for a reason worth keeping written
  // down: without that gate a missing package reached binding.check() and came
  // back as a configuration verdict - "LAN has no dnsmasq DHCP section" - which
  // sends the user editing /etc/config/dhcp on a router that has no dnsmasq to
  // configure.
  handle('bindingCheck', (values: unknown) => binding.createCheck(values))
  handle('bindingApply', (payload: unknown) => binding.createApply(payload))
  // The row's edit form: name, sticky, remap, in that order. See `formValues`.
  handle('bindingUpdate', (id: unknown, ...rest: unknown[]) =>
    binding.update(id, formValues(['name', 'sticky', 'remap'], rest))
  )
  handle('bindingStart', (id: unknown) => binding.start(id))
  handle('bindingStop', (id: unknown) => binding.stop(id))
  handle('bindingDelete', (id: unknown) => binding.delete(id))
  handle('bindingUnassign', (id: unknown, mac: unknown) =>
    noInstance(id) ? { ok: false, error: UNMANAGED_DEVICE } : binding.unassign(id, mac)
  )
  handle('bindingReassign', (id: unknown, mac: unknown) =>
    noInstance(id) ? { ok: false, error: UNMANAGED_DEVICE } : binding.reassign(id, mac)
  )
  // The WAN name is the third argument because the row supplies the first two;
  // `ActionSpec.prompt` appends its value after `argsFromRow`.
  handle('bindingPin', (id: unknown, mac: unknown, wan: unknown) =>
    noInstance(id) ? { ok: false, error: UNMANAGED_DEVICE } : binding.pin(id, mac, wan)
  )

  // The hand-placed one-to-one bindings. Its edit form lists name, whenDown,
  // enabled, in that order.
  handle('directCheck', (values: unknown) => binding.bindCheck(values))
  handle('directApply', (payload: unknown) => binding.bindApply(payload))
  // Ticking Enabled on a switched-off binding is the row's Enable button by
  // another route, and the two have to refuse a router in the same words.
  //
  // The sentence is fetched from `directEnable`'s own entry rather than listed
  // again here, so neither door can be reworded without the other. Whether this
  // particular Save is a switch-on depends on what the binding currently is,
  // which only the domain knows - so the verdict is rendered here and the
  // decision is made there. `requirementRefusal` returns an `OkResult` for an
  // action, so it can only answer with an `OkResult`. The shape is narrowed
  // anyway because the return type admits both and reading `.error` off a check
  // report would hand the domain an empty string - a save let straight through.
  // It is a type narrowing, not a guard against something that happens today.
  handle('directUpdate', (id: unknown, ...rest: unknown[]) => {
    const verdict = requirementRefusal('directEnable', latch.capabilities)
    const refusal = verdict && !isReport(verdict) ? (verdict.error ?? '') : ''
    return binding.directUpdate(id, formValues(['name', 'whenDown', 'enabled'], rest), refusal)
  })
  handle('directEnable', (id: unknown) => binding.directEnable(id))
  handle('directDisable', (id: unknown) => binding.directDisable(id))
  handle('directDeleteMany', (ids) => binding.directDeleteMany(ids))
  handle('directDelete', (id: unknown) => binding.directDelete(id))

  // The daemon's own numbers: the priority bands, the catch-all table and the
  // three timers an instance is stamped with when it is created. They used to
  // be module settings, which meant this side held an opinion about numbers the
  // rules on the router had been written against.
  handle('bindingSettingsGet', () => binding.settingsGet())
  handle('bindingSettingsCheck', (values: unknown) => binding.settingsCheck(values))
  handle('bindingSettingsApply', (payload: unknown) => binding.settingsApply(payload))

  // One button, and it deliberately runs even while the periodic scan is
  // gated off: somebody is looking at the page by definition.
  handle('scanNow', () => scan.scanNow())
  handle('capacityReport', () => capacity.snapshot())
  handle('capacityRefresh', async () => {
    await capacity.refresh()
    return { ok: true, data: 'The router has been asked again.' }
  })
  handle('capacityFix', (key) => capacity.fix(key))
  handle('scanExplain', (pref, cidr, dst, table) =>
    scan.explain(Number(pref) || 0, String(cidr ?? ''), String(dst ?? ''), Number(table) || 0)
  )

  handle('rulesCheck', (values: unknown) => rules.check(values))
  handle('rulesApply', (payload: unknown) => rules.apply(payload))
  handle('rulesReset', () => rules.reset())

  // The router-wide scale limits: read live off the slow tick's `tune_get`,
  // applied by the router's own agent, which is the only writer since T83.
  // The domain does its own gating - no router, no slow tick answer yet -
  // because raising conntrack is sometimes the fix for the very state a
  // capability gate would refuse on.
  handle('limitsEffective', () => limits.effective())
  handle('limitsCheck', (values: unknown) => limits.check(values))
  handle('limitsApply', (payload: unknown) => limits.apply(payload))
  // The one-touch answer to the pool create check's own refusal: above
  // sixty-four sessions it says flow offload has to be on, and this is what
  // that sentence points at.
  handle('tuneFlowOffload', () => limits.enableFlowOffload())

  handle('jobCancel', (id: unknown) => jobs.cancel(id))
  handle('jobsClear', () => jobs.clearFinished())
}
