import { agent } from '../api/client.gen'
import { ask, type Asked } from '../api/run'
import { t } from '../i18n/t'
import type { JobReader, JobSnapshot, JobState } from './jobs'

/**
 * Installs as jobs (design §6b, F03). `install_package` installs ONE package
 * from the agent's fixed table and answers at once with a job id; the job is
 * then watched through `install_status {job}` every two seconds - so an apk
 * run that takes minutes never holds a request open past the 20 s transport
 * ceiling. A readiness group (`pppoe` is three packages) is those jobs one
 * after another behind one reader: the agent refuses a second install while
 * one runs, so a sequence is the only honest way to install a group as jobs.
 * Only the first package refreshes the package index (`update:false` on the
 * rest - `bm/agent/model/install_plan.uc`'s "one index refresh for the
 * group, not one per name").
 */

/** One entry of the agent's install ring (`bm/agent/ctl/install.uc`). */
type Entry = {
  state?: unknown
  step?: unknown
  freeKb?: unknown
  reason?: unknown
  steps?: unknown
}

const STATES: readonly JobState[] = ['queued', 'running', 'done', 'failed', 'cancelled']

/** The plan's step tokens (`install_plan.uc` `plan()`), as the words the panel shows. */
function stepSentence(step: string, name: string): string {
  switch (step) {
    case 'space':
      return t('Checking the free space on the router')
    case 'update':
      return t('Refreshing the package index')
    case 'add':
      return t('Installing %s with apk', name)
    default:
      return step
  }
}

/** The step that failed and what it printed, off the entry's own step log. */
function failure(entry: Entry): { output: string | null } {
  const steps = Array.isArray(entry.steps) ? (entry.steps as Array<{ ok?: unknown; detail?: unknown }>) : []
  const failed = [...steps].reverse().find((one) => one && one.ok === false)
  return { output: failed && typeof failed.detail === 'string' && failed.detail ? failed.detail : null }
}

function snapshotOf(entry: Entry | null | undefined, name: string, prefix: string): JobSnapshot {
  const state = STATES.includes(entry?.state as JobState) ? (entry?.state as JobState) : 'running'
  const step = typeof entry?.step === 'string' && entry.step ? stepSentence(entry.step, name) : null
  const snapshot: JobSnapshot = {
    state,
    step: step ? `${prefix}${step}` : prefix.replace(/: $/, '') || null,
    freeKb: typeof entry?.freeKb === 'number' ? entry.freeKb : null,
    reason: typeof entry?.reason === 'string' && entry.reason ? entry.reason : null
  }
  if (state === 'failed' && entry) snapshot.output = failure(entry).output
  return snapshot
}

/**
 * A reader for `packages`, installed in order. It starts the next package's
 * job when the one before is done, and the whole sequence is `done` only when
 * the last one is - `failed` the moment any one fails, with that package's
 * own reason.
 */
export function installReader(packages: readonly string[]): JobReader {
  let index = 0
  let job: string | null = null
  return async (): Promise<Asked<JobSnapshot>> => {
    const name = packages[index] ?? ''
    const prefix = packages.length > 1 ? t('%s (%d of %d): ', name, index + 1, packages.length) : ''
    if (job === null) {
      const started = await ask(agent.installPackage, { name, update: index === 0 })
      if (!started.ok) return started
      if (started.data.ok === false || typeof started.data.job !== 'string') {
        return { ok: true, data: { state: 'failed', reason: String(started.data.reason || t('The router would not start the install, and did not say why.')) } }
      }
      job = started.data.job
      return { ok: true, data: snapshotOf(started.data, name, prefix) }
    }
    const status = await ask(agent.installStatus, { job })
    if (!status.ok) return status
    const entry = Array.isArray(status.data.jobs) ? (status.data.jobs[0] as Entry | undefined) : undefined
    if (status.data.ok === false || !entry) {
      return { ok: true, data: { state: 'failed', reason: String(status.data.reason || t('The router no longer knows that install.')) } }
    }
    const now = snapshotOf(entry, name, prefix)
    if (now.state === 'done' && index < packages.length - 1) {
      index += 1
      job = null
      return { ok: true, data: { ...now, state: 'running' } }
    }
    return { ok: true, data: now }
  }
}
