import { t } from '../i18n/t'

/**
 * One entry of `bm.agent config_list` - the contract types the list as
 * `array`, so every field is read here, once, and a page never meets a
 * missing one as `undefined` in a sentence.
 */
export type Snapshot = {
  id: string
  /** Router epoch seconds. */
  at: number
  reason: string
  baseline: boolean
  release: string
  schema: number
  /** Bytes. */
  size: number
}

export function snapshotsOf(reply: { snapshots?: unknown } | null | undefined): Snapshot[] {
  const list = Array.isArray(reply?.snapshots) ? reply.snapshots : []
  const out: Snapshot[] = []
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue
    const one = raw as Record<string, unknown>
    if (typeof one.id !== 'string' || !one.id) continue
    out.push({
      id: one.id,
      at: typeof one.at === 'number' ? one.at : 0,
      reason: typeof one.reason === 'string' ? one.reason : '',
      baseline: one.baseline === true,
      release: typeof one.release === 'string' ? one.release : '',
      schema: typeof one.schema === 'number' ? one.schema : 0,
      size: typeof one.size === 'number' ? one.size : 0
    })
  }
  return out
}

/**
 * Whether a snapshot is one the countdown took on its own before a change -
 * R20's second retention class. The mark is the reason's FIRST segment
 * (`guard`, or `guard-<verb>`), never a prefix of anything longer: the agent
 * names a guard snapshot `<epoch>-guard-<verb>` (`bm/agent/model/snapshot_meta.uc`,
 * O69), and a person's own snapshot called `guardian` is not one.
 */
export function isGuard(entry: Snapshot): boolean {
  return !entry.baseline && (entry.reason === 'guard' || entry.reason.startsWith('guard-'))
}

/**
 * Why a snapshot was taken, as a sentence - the reasons the agent writes are
 * tokens (`manual`, `guard-<verb>`, `before-restore-<id>`), and the baseline is
 * its own case: the first snapshot, taken before any of this touched the
 * router.
 */
export function reasonText(entry: Snapshot): string {
  if (entry.baseline) return t('Before any of this touched the router')
  if (entry.reason.startsWith('before-restore-')) return t('Kept before restoring %s', entry.reason.slice('before-restore-'.length))
  if (entry.reason === 'manual') return t('Asked for by hand')
  if (isGuard(entry)) {
    const verb = entry.reason.slice('guard-'.length)
    return verb && verb !== 'guard' ? t('Taken by the countdown before %s', verb) : t('Taken by the countdown before a change')
  }
  return entry.reason || t('Not recorded')
}

/** An option whose value is a credential, in `uci export` text: `option password '...'`, `list key '...'`. */
const SECRET = /^(\s*(?:option|list)\s+)([\w-]*(?:password|passwd|username|psk|secret|token|key)[\w-]*)(\s+)\S.*$/i

/**
 * A configuration line as a page may show it. A snapshot is the router's own
 * `uci export`, so its lines carry PPPoE accounts, Wi-Fi keys and the like;
 * the value of any option named for one is replaced before it reaches the
 * page, and the line keeps its name, so a changed password still shows as a
 * changed line. The whole file stays one Download away for the person who
 * needs it.
 */
export function maskSecret(line: string): string {
  return line.replace(SECRET, (_all, head: string, name: string, gap: string) => `${head}${name}${gap}'••••••'`)
}
