import { agent } from '../api/client.gen'
import { ask, type Asked } from '../api/run'
import { t } from '../i18n/t'
import type { JobReader, JobSnapshot } from './jobs'

/**
 * An update or a rollback, watched as a job (design §6b, F03). The verb is
 * sent and not waited on: apk replaces the very daemon answering it, so its
 * reply may never arrive. What says how far it got is `update_status` - the
 * durable record (`update.json`) the agent writes before its apk step, plus
 * `{state, step}` from the walk running in the daemon right now.
 *
 * THREE SOURCES, READ IN THIS ORDER, and each one exists for a road the
 * others miss:
 *  1. A live walk (`state: installing`) is this job, whatever the record
 *     says: the record keeps the LAST update's job id until the apk step, so
 *     the download and verify steps would otherwise read as not started.
 *  2. A finished record whose job id is not `before` - the id the record
 *     held when this job was sent - is this job's result. One still carrying
 *     `before` is the previous update's, and never this one's: a router that
 *     updated yesterday must not report today's update done at once.
 *  3. The verb's own reply, when it came: a refusal (`ok:false`) never
 *     writes a record at all, and an update that finished without replacing
 *     the daemon answers in full.
 * A send that failed in transport while no record moved is given
 * `GIVE_UP_MS` for the daemon to come back and say otherwise, then reported.
 */
const STEPS: Readonly<Record<string, () => string>> = {
  blockers: () => t('Checking that nothing blocks an update'),
  fetch: () => t('Fetching the signed manifest'),
  verify: () => t("Checking the manifest's signature"),
  download: () => t('Downloading the packages'),
  sha256: () => t('Checking each package against the manifest'),
  guard: () => t('Arming the countdown and taking a snapshot'),
  stage: () => t('Keeping the current set for a rollback'),
  apk: () => t('Installing with apk'),
  migrate: () => t('Running the schema migration'),
  version: () => t('Reading the router back'),
  promote: () => t('Keeping the new set as the current one')
}

export const GIVE_UP_MS = 90_000

export function stepText(step: unknown): string | null {
  return typeof step === 'string' && STEPS[step] ? STEPS[step]() : null
}

/** Every step, in the order an update runs them - the "what an update does" list. */
export function allSteps(): string[] {
  return Object.values(STEPS).map((sentence) => sentence())
}

type Reply = { ok?: unknown; reason?: unknown; hint?: unknown; to?: unknown; verified?: unknown; running?: unknown; migrated?: unknown }

function reasonOf(reply: Reply): string {
  const reason = typeof reply.reason === 'string' && reply.reason ? reply.reason : t('The router would not do it, and did not say why.')
  return typeof reply.hint === 'string' && reply.hint ? `${reason} ${reply.hint}` : reason
}

/** What the verb's own reply says about the result - the sentences the retired page gave. */
function doneFrom(reply: Reply, rollback: boolean): JobSnapshot {
  if (rollback) return { state: 'done', step: t('The previous set is back.'), reason: t('The countdown at the top of the page is running: keep the change once the router still answers.') }
  const to = typeof reply.to === 'string' ? reply.to : '?'
  if (reply.verified === false) {
    const running = typeof reply.running === 'string' ? reply.running : '?'
    return { state: 'failed', reason: t('apk reported success but this router still answers %s. Check “logread -e bm-agent”.', running) }
  }
  const migration = reply.migrated === false ? t('The schema migration did not finish; “bmctl schema” at a console says why.') : null
  if (reply.verified === null) return { state: 'done', step: t("Installed %s, but the router's own version could not be read back.", to), reason: migration }
  return { state: 'done', step: t('Installed %s.', to), reason: migration ?? t('The countdown at the top of the page is running: keep the change once the router still answers.') }
}

type Record_ = { state?: unknown; step?: unknown; job?: unknown; to?: unknown; migrated?: unknown; reason?: unknown; detail?: unknown }

function fromRecord(record: Record_, rollback: boolean): JobSnapshot {
  if (record.state === 'failed') {
    const reason = typeof record.reason === 'string' && record.reason ? record.reason : typeof record.detail === 'string' && record.detail ? record.detail : null
    return { state: 'failed', step: stepText(record.step), reason: reason ?? t('It stopped and the router did not say why. Check “logread -e bm-agent”.') }
  }
  return doneFrom({ to: record.to, migrated: record.migrated, verified: true }, rollback)
}

/**
 * A reader for one update (`direction: 'update'`) or rollback, whose verb is
 * `send` - started here, once, when the reader is made.
 */
export function updateJob(direction: 'update' | 'rollback', before: string | null, send: () => Promise<Asked<Reply>>): JobReader {
  const rollback = direction === 'rollback'
  let sent: Asked<Reply> | null = null
  let failedAt = 0
  void send().then((answer) => {
    sent = answer
    if (!answer.ok) failedAt = Date.now()
  })
  return async (): Promise<Asked<JobSnapshot>> => {
    const reply = sent as Asked<Reply> | null
    if (reply?.ok && reply.data.ok === false) return { ok: true, data: { state: 'failed', reason: reasonOf(reply.data) } }
    const answer = await ask(agent.updateStatus, {})
    if (!answer.ok) return reply?.ok ? { ok: true, data: doneFrom(reply.data, rollback) } : answer
    const record = answer.data
    if (record.state === 'installing') return { ok: true, data: { state: 'running', step: stepText(record.step) ?? t('Installing') } }
    if ((record.job ?? null) !== before && (record.state === 'done' || record.state === 'failed')) return { ok: true, data: fromRecord(record, rollback) }
    if (reply?.ok) return { ok: true, data: doneFrom(reply.data, rollback) }
    if (reply && !reply.ok && Date.now() - failedAt > GIVE_UP_MS) {
      return { ok: true, data: { state: 'failed', reason: t('The router never recorded it: %s', reply.error) } }
    }
    return { ok: true, data: { state: 'queued', step: rollback ? t('Waiting for the router to start the rollback') : t('Waiting for the router to start the update') } }
  }
}
