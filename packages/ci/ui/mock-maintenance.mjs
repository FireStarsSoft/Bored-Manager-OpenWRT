// mock-maintenance.mjs - the mock router's snapshot, install and update
// answers (T77), over the same `store` mock-agent.mjs keeps. Installs and
// updates are jobs here the way they are on a router: the verb answers at
// once and the work runs on the router's clock (`now()`), so a test with
// fake timers can walk a 300 s install job or an update's eleven steps.

import { armGuard } from './mock-guard.mjs'
import { GROUPS, routerState } from './mock-agent.mjs'

const sec = (ms) => Math.floor(ms / 1000)

const CONFIG = {
  network: ["config interface 'lan'", "\toption proto 'static'", "\toption ipaddr '192.168.1.1'"],
  bm_pppoe: ["config pool 'fpt'", "\toption username 'fpt-account-01'", "\toption password 'not-a-real-password'", "\toption vlan '101'"],
  bm_wanbind: ["config instance 'home'", "\toption lan 'lan'", "\toption clients_per_wan '8'"]
}

// ------------------------------------------------------------- snapshots

function configList(_args, { now, store }) {
  return { snapshots: routerState(store, now).snapshots.map((one) => ({ ...one })) }
}

function configSnapshot(args, { now, store }) {
  const state = routerState(store, now)
  const at = sec(now())
  const reason = typeof args.reason === 'string' && args.reason ? args.reason : 'manual'
  const id = `${at}-${reason}`
  state.snapshots.push({ id, at, reason, baseline: false, release: state.release, schema: 3, size: 21_888 })
  return { ok: true, id, packages: Object.keys(CONFIG), reason }
}

function find(state, id) {
  return state.snapshots.find((one) => one.id === id) ?? null
}

/** Every snapshot but the newest differs from now by the same few lines, credentials among them. */
function differences(state, entry) {
  const newest = state.snapshots.at(-1)
  if (entry === newest) return []
  return [
    { package: 'bm_pppoe', restores: ["\toption password 'an-older-password'", "\toption vlan '100'"], discards: ["\toption password 'not-a-real-password'", "\toption vlan '101'"], stored: true, current: true },
    { package: 'bm_wanbind', restores: ["\toption clients_per_wan '4'"], discards: ["\toption clients_per_wan '8'"], stored: true, current: true }
  ]
}

function configDiff(args, { now, store }) {
  const state = routerState(store, now)
  const entry = find(state, args.id)
  if (!entry) return { ok: false, reason: `no snapshot called ${String(args.id)}` }
  const packages = differences(state, entry)
  const changes = packages.reduce((sum, one) => sum + one.restores.length + one.discards.length, 0)
  return { ok: true, id: entry.id, at: entry.at, reason: entry.reason, changes, packages }
}

function configRestore(args, { now, store }) {
  const state = routerState(store, now)
  const entry = find(state, args.id)
  if (!entry) return { ok: false, reason: `no snapshot called ${String(args.id)}` }
  const packages = differences(state, entry)
  const changes = packages.reduce((sum, one) => sum + one.restores.length + one.discards.length, 0)
  if (args.dry_run === true) return { ok: true, id: entry.id, dryRun: true, changes, packages }
  const at = sec(now())
  state.snapshots.push({ id: `${at}-before-restore-${entry.id}`, at, reason: `before-restore-${entry.id}`, baseline: false, release: state.release, schema: 3, size: 21_888 })
  return {
    ok: true,
    id: entry.id,
    restored: packages.map((one) => one.package),
    reloaded: [
      { service: 'network', ok: true },
      { service: 'bm-wanbind', ok: true }
    ],
    changes
  }
}

function configExport(args, { now, store }) {
  const entry = find(routerState(store, now), args.id)
  if (!entry) return { ok: false, reason: `no snapshot called ${String(args.id)}` }
  const text = Object.entries(CONFIG)
    .map(([name, lines]) => `package ${name}\n\n${lines.join('\n')}\n`)
    .join('\n')
  return { ok: true, id: entry.id, text }
}

function configDelete(args, { now, store }) {
  const state = routerState(store, now)
  const entry = find(state, args.id)
  if (!entry) return { ok: false, reason: `no snapshot called ${String(args.id)}`, id: String(args.id) }
  if (entry.baseline) return { ok: false, reason: 'the baseline is never deleted', id: entry.id }
  state.snapshots = state.snapshots.filter((one) => one !== entry)
  return { ok: true, id: entry.id }
}

// --------------------------------------------------------------- installs

const PLAN = ['space', 'update', 'add', 'space']

/** One job as the ring holds it, worked out from how long it has run. */
function jobNow(job, now, state) {
  const elapsed = (now() - job.startedAt) / 1000
  const share = Math.min(1, elapsed / job.seconds)
  if (share >= 1 && job.state === 'running') {
    job.state = 'done'
    job.step = ''
    for (const name of job.packages) state.installed.add(name)
  }
  const index = Math.min(PLAN.length - 1, Math.floor(share * PLAN.length))
  const steps = job.state === 'done' ? PLAN.map((step) => ({ step, ok: true, detail: '' })) : PLAN.slice(0, index).map((step) => ({ step, ok: true, detail: '' }))
  return {
    job: job.id,
    at: sec(job.startedAt),
    kind: 'package',
    subject: job.name,
    packages: [...job.packages],
    state: job.state,
    step: job.state === 'done' ? '' : PLAN[index],
    steps,
    reason: '',
    freeKb: 81_920 - Math.round(share * 1_024),
    lockedRetry: false
  }
}

function installPackage(args, { now, store }) {
  const state = routerState(store, now)
  const name = typeof args.name === 'string' ? args.name : ''
  const group = GROUPS.find((one) => one.packages.includes(name))
  if (!group) return { ok: false, reason: `"${name}" is not a package this router may install - one of: ${GROUPS.flatMap((one) => one.packages).join(', ')}` }
  const running = state.jobs.find((one) => jobNow(one, now, state).state === 'running')
  if (running) return { ok: false, reason: `an install is already running (${running.id}); wait for it to finish` }
  if (args.dry_run === true) return { ok: true, dryRun: true, name, group: group.key, steps: PLAN.map((step) => ({ step })) }
  const job = { id: `install-${state.nextJob++}`, name, packages: [name], startedAt: now(), seconds: Number(store.installSeconds ?? 8), state: 'running' }
  state.jobs.push(job)
  state.jobs = state.jobs.slice(-20)
  return { ok: true, ...jobNow(job, now, state), name, group: group.key, started: true }
}

function installStatus(args, { now, store }) {
  const state = routerState(store, now)
  const entries = state.jobs.map((one) => jobNow(one, now, state))
  const running = entries.find((one) => one.state === 'running')
  if (typeof args.job === 'string' && args.job) {
    const one = entries.find((entry) => entry.job === args.job)
    if (!one) return { ok: false, jobs: [], reason: `no install job called ${args.job} - this process remembers the last 20` }
    return { ok: true, jobs: [one], running: running?.job ?? '', max: 20 }
  }
  return { ok: true, jobs: entries, running: running?.job ?? '', max: 20 }
}

// ---------------------------------------------------------------- updates

const STEPS = ['blockers', 'fetch', 'verify', 'download', 'sha256', 'guard', 'stage', 'apk', 'migrate', 'version', 'promote']
const LATEST = '2.7.0'

function updateCheck(_args, { now, store }) {
  const state = routerState(store, now)
  record(state, now)
  const newer = state.release !== LATEST
  return {
    ok: true,
    current: state.release,
    latest: LATEST,
    newer,
    comparable: true,
    minAgentVersion: '2.6.0',
    configSchema: 3,
    packages: [
      { name: 'bm-agent', version: LATEST, size: 188_416 },
      { name: 'bm-ui', version: LATEST, size: 312_320 },
      { name: 'luci-app-bm', version: LATEST, size: 4_096 }
    ],
    notes: 'The router\'s own pages move out of LuCI into bm-ui, served at /bm/.',
    key: 'b5c3a1f0e2d4c6b8',
    url: 'https://updates.example.invalid/bm/',
    caBundle: true,
    manifestPath: '/tmp/bm-update/manifest.json'
  }
}

/**
 * The record `update_status` reads, walked on the router's clock: one step
 * every `store.updateStepSeconds`. Every update answer settles it first, so a
 * job that finished between two calls has moved the release before anything
 * reads it.
 */
function record(state, now) {
  const job = state.update
  if (!job) return null
  const index = Math.floor((now() - job.startedAt) / 1000 / job.stepSeconds)
  if (index >= STEPS.length && job.state === 'installing') {
    job.state = 'done'
    if (job.direction === 'update') state.release = job.to
    else state.release = job.from
  }
  return job.state === 'installing' ? { ...job, step: STEPS[Math.min(index, STEPS.length - 1)] } : { ...job, step: null }
}

function updateStatus(_args, { now, store }) {
  const state = routerState(store, now)
  const job = record(state, now)
  if (!job) return { at: 0, from: state.release, to: state.release, packages: [] }
  return {
    state: job.state,
    step: job.step,
    from: job.from,
    to: job.to,
    packages: [...job.packages],
    at: sec(job.startedAt),
    job: job.id,
    migrated: job.state === 'done',
    reason: null,
    detail: null,
    apkRunning: job.state === 'installing' && job.step === 'apk',
    direction: job.direction
  }
}

function startUpdate(state, now, store, direction, args) {
  const running = record(state, now)
  if (running?.state === 'installing') return { ok: false, reason: 'an update is already running' }
  if (args.guard !== false) armGuard(store, { now: now(), seconds: Number.isInteger(args.timeout) && args.timeout > 0 ? args.timeout : 180, snapshot: `${sec(now())}-guard-update`, reason: direction === 'update' ? 'Update' : 'Rollback' })
  const from = state.release
  const to = direction === 'update' ? LATEST : '2.6.0'
  state.update = {
    id: `update-${sec(now())}`,
    direction,
    from,
    to,
    packages: ['bm-agent', 'bm-ui', 'luci-app-bm'],
    startedAt: now(),
    stepSeconds: Number(store.updateStepSeconds ?? 2),
    state: 'installing'
  }
  return { ok: true, job: state.update }
}

function updateApply(args, { now, store }) {
  const state = routerState(store, now)
  record(state, now)
  if (state.release === LATEST) return { ok: false, reason: `this router already runs ${LATEST}`, current: state.release, latest: LATEST }
  if (args.dry_run === true) return { ok: true, dryRun: true, current: state.release, latest: LATEST, packages: ['bm-agent', 'bm-ui', 'luci-app-bm'] }
  const started = startUpdate(state, now, store, 'update', args)
  if (!started.ok) return started
  return { ok: true, from: started.job.from, to: started.job.to, packages: [...started.job.packages], recorded: true }
}

function updateRollback(args, { now, store }) {
  const state = routerState(store, now)
  record(state, now)
  if (state.release !== LATEST) return { ok: false, reason: 'there is no previous set on this router to go back to' }
  const started = startUpdate(state, now, store, 'rollback', args)
  if (!started.ok) return started
  return { ok: true, packages: [...started.job.packages], migrated: false, job: started.job.id, recorded: true }
}

export const maintenanceAnswers = {
  'bm.agent config_list': configList,
  'bm.agent config_snapshot': configSnapshot,
  'bm.agent config_diff': configDiff,
  'bm.agent config_restore': configRestore,
  'bm.agent config_export': configExport,
  'bm.agent config_delete': configDelete,
  'bm.agent install_package': installPackage,
  'bm.agent install_status': installStatus,
  'bm.agent update_check': updateCheck,
  'bm.agent update_apply': updateApply,
  'bm.agent update_rollback': updateRollback,
  'bm.agent update_status': updateStatus
}
