/** Fixed headless SDK host for the ordinary uninstall acceptance owner.
 * The product module, handlers, check token and Jobs implementation are real.
 * Only transport and this run's in-memory SDK storage belong to the rig.
 */
import type { ModuleActivate, ModuleContext, ModuleExecOptions, ModuleExecResult } from '../shared/modules'

export type UninstallTransport = (command: string, options?: ModuleExecOptions) => Promise<ModuleExecResult>
export interface UninstallReceipt {
  complete: boolean
  check: unknown
  apply: unknown
  job: unknown
  commands: number
  afterDisposeCalls: string[]
  pollingScheduled: false
  streamsOpened: false
}

function bounded(value: unknown): unknown {
  const encoded = JSON.stringify(value)
  if (encoded.length > 512 * 1024) throw new Error('ordinary uninstall SDK storage cap')
  return JSON.parse(encoded)
}

export async function activatedUninstall(
  activate: ModuleActivate,
  transport: UninstallTransport,
  deadline: number,
  receipt: (value: unknown) => void = () => {}
): Promise<UninstallReceipt> {
  let stopped = false, commands = 0, pending = 0
  let hostData: unknown = null, config: unknown = null, capabilities: Record<string, unknown> | null = null
  const handlers = new Map<string, (...args: unknown[]) => unknown>()
  const jobs = new Map<string, Record<string, unknown>>()
  const afterDisposeCalls: string[] = []
  const active = (name: string) => {
    if (stopped) { afterDisposeCalls.push(name); throw new Error('ordinary uninstall context disposed') }
    if (Date.now() >= deadline) throw new Error('ordinary uninstall original deadline')
  }
  const exec: UninstallTransport = async (command, options) => {
    active('exec')
    if (++commands > 40 || pending >= 4) throw new Error('ordinary uninstall fixed transport count')
    pending++
    try { return await transport(command, options) } finally { pending-- }
  }
  const context = {
    id: 'openwrt', connected: true, hasSudo: false, hostKey: 'ordinary-uninstall-owned-host',
    isPrimaryInstance: true, tabActive: false,
    exec, execSudo: exec,
    stream: async () => { throw new Error('ordinary uninstall forbids streams') },
    streamSudo: async () => { throw new Error('ordinary uninstall forbids streams') },
    streamActive: () => false, detailMode: () => 'off',
    fastIntervalMs: () => 0, slowIntervalSec: () => 60,
    createPoller: () => ({ start: () => active('poller start'), stop: () => {} }),
    handle: (name: string, handler: (...args: unknown[]) => unknown) => {
      active('handle'); if (handlers.has(name)) throw new Error('duplicate module handler'); handlers.set(name, handler)
    },
    emit: (event: string, value: unknown) => {
      active('emit')
      if (event === 'capabilities') capabilities = value as Record<string, unknown>
      if (event === 'jobs') {
        const rows = (value as { jobs: Record<string, unknown>[] }).jobs
        if (!Array.isArray(rows) || rows.length > 10) throw new Error('ordinary uninstall job census')
        for (const row of rows) jobs.set(String(row.id), bounded(row) as Record<string, unknown>)
        receipt({ event, value })
      }
    },
    configGet: () => config, configSet: (value: unknown) => { active('configSet'); config = bounded(value) },
    onConfigChange: () => () => {},
    hostDataGet: () => hostData, hostDataSet: (value: unknown) => { active('hostDataSet'); hostData = bounded(value) },
    addHistory: () => { throw new Error('ordinary uninstall forbids background history sampling') },
    isModuleEnabled: () => false,
    notify: () => 'ok', log: () => {},
    secretGet: async () => null, secretList: async () => [],
    secretSet: async () => { throw new Error('ordinary uninstall forbids secrets') },
    secretDelete: async () => { throw new Error('ordinary uninstall forbids secrets') },
    recordQuery: async () => ({ rows: [] }),
    recordAppend: async () => { throw new Error('ordinary uninstall forbids record sampling') },
    recordDelete: async () => { throw new Error('ordinary uninstall forbids record deletion') }
  } as unknown as ModuleContext
  const hooks = activate(context)
  let checked: unknown = null, applied: unknown = null, finished: unknown = null
  const wait = async (predicate: () => boolean) => {
    while (!predicate()) { active('wait'); await new Promise(resolve => setTimeout(resolve, 10)) }
  }
  try {
    // The real module's connection lifecycle probes the actual transported
    // bootstrap/readiness replies. Pollers are registered but never scheduled.
    hooks.applyPollers?.()
    await wait(() => capabilities !== null && capabilities.probed === true)
    const call = (name: string, ...args: unknown[]) => {
      const handler = handlers.get(name)
      if (!handler) throw new Error('ordinary uninstall handler missing: ' + name)
      return handler(...args)
    }
    checked = await call('agentUninstallCheck', {})
    receipt({ phase: 'check', value: checked })
    const check = checked as { ok?: boolean; token?: string }
    if (check.ok !== true || typeof check.token !== 'string') throw new Error('ordinary uninstall actual check refused')
    applied = await call('agentUninstallApply', { token: check.token, values: {} })
    receipt({ phase: 'apply', value: applied })
    const apply = applied as { ok?: boolean; data?: string }
    if (apply.ok !== true || typeof apply.data !== 'string') throw new Error('ordinary uninstall actual apply refused')
    await wait(() => jobs.has(apply.data!) && jobs.get(apply.data!)?.state !== 'running')
    finished = jobs.get(apply.data!)
    const job = finished as { kind?: string; state?: string; items?: { name: string; status: string }[] }
    if (job.kind !== 'openwrt-agent-uninstall' || job.state !== 'done' || job.items?.length !== 3 ||
        job.items.some(item => item.status !== 'ok')) throw new Error('ordinary uninstall job did not finish all three items')
    await wait(() => pending === 0)
    return { complete: true, check: checked, apply: applied, job: finished, commands,
      afterDisposeCalls, pollingScheduled: false, streamsOpened: false }
  } finally {
    hooks.dispose?.()
    stopped = true
    if (pending !== 0) throw new Error('ordinary uninstall transport still pending at disposal')
  }
}
