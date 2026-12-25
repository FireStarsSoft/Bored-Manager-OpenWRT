/**
 * The check that decides whether packages may be installed, and the job that
 * installs them.
 *
 * Five sources, two doors. Three of them - pinned to this module release,
 * carried in a bundle from the user's own machine, or already sitting on the
 * router - stage a directory of verified files on the router and end at the
 * same single `apk add --allow-untrusted`, because the differences between
 * them are about *trust* and that is settled before this file installs
 * anything. The other two - the latest release, fetched by the router, and
 * the set the router ran before its last update - never reach that door: the
 * router already trusts its own signed manifest and its own kept `previous`
 * package set more than anything re-verified from this side, so this file
 * asks it to run `update_apply`/`update_rollback` over ubus and reads the
 * result back, rather than shelling out an `apk add` of its own.
 *
 * Of the first three the router fetches none: the pinned files are downloaded
 * in this process (`download.ts` says why) and sent over the connection, as a
 * bundle is. What `apk add` itself may still fetch is an OpenWrt package these
 * depend on and the router lacks, from the router's own feed.
 *
 * `apk upgrade` does not appear here and must never appear here, for the reason
 * `setup/install.ts` gives at length: the OpenWrt documentation warns that
 * upgrading every package on a running router can leave it unbootable.
 */
import {
  failedCheck,
  hasBlockingFinding,
  type ModuleCheckFinding,
  type ModuleCheckReport
} from '@shared/check'
import type { ModuleExecResult } from '@shared/modules'
import { shQuote } from '@shared/shell'
import type { OkResult } from '@shared/types'
import type { JobItemSpec } from '../jobs'
import { MIN_AGENT_RELEASE, releaseAtLeast } from './release'
import { isRecord, textField } from '../util'
import { needsPackageTarget, readPackageTarget, selectPackages } from './package-target'
import { downloadPinned } from './download'
import {
  NOTHING_PINNED,
  PINNED_BASE,
  PINNED_PACKAGES,
  PINNED_RELEASE,
  hasPinnedRelease
} from './manifest'
import {
  SAFE_ARCHIVE,
  STAGE_DIR,
  keepRollbackPoint,
  notTaken,
  ordered,
  sendPackage,
  stageBundle,
  stagePath,
  unstage
} from './stage'
import {
  isInstallSource,
  type AgentRuntime,
  type FrozenInstallPlan,
  type InstallSource,
  type StagedPackage
} from './types'
import {
  describeGithub,
  describePrevious,
  updateDoorFor,
  RESTART_GRACE_MS
} from './update-door'

const INSTALL_TIMEOUT_MS = 300_000

function clean(result: ModuleExecResult): string {
  return `${result.stderr || ''}\n${result.stdout || ''}`
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .pop()
    ?.slice(0, 200) ?? `exit ${result.code}`
}

/**
 * The gates every source shares, in the order they are worth reporting.
 *
 * Deliberately the same shape and largely the same words as `setup/plan.ts`:
 * a user who has read one refusal on the settings page should recognise the
 * other, because they are the same conditions about the same router.
 */
function commonRefusal(runtime: AgentRuntime): ModuleCheckReport | null {
  const caps = runtime.deps.capabilities()

  if (!runtime.deps.ctx.connected) {
    return failedCheck('Not connected to a router', 'Connect the machine entry and try again.')
  }
  if (!caps.probed) {
    return failedCheck(
      'The router has not been checked yet',
      'Run Check again first, so this page knows what is actually on the router.'
    )
  }
  if (caps.problem) {
    return failedCheck('This machine cannot be managed yet', caps.problem)
  }
  if (!caps.pkgManager) {
    return failedCheck(
      'No apk package manager on this router',
      'These packages are installed with apk, which this firmware does not have.'
    )
  }
  if (!caps.isRoot) {
    return failedCheck(
      'Installing packages needs root',
      caps.uid < 0
        ? 'The router did not report a user id for this login.'
        : `This login is uid ${caps.uid}. Connect as root to install packages from here.`
    )
  }

  return null
}


/**
 * What the five sources describe, before anything is fetched or applied.
 *
 * `pinned` decides everything from constants baked into this module build and
 * makes no call to the router at all. `github` and `previous` do reach it -
 * `update_check`, or a read of `update_status` - but only to ask a question;
 * neither writes anything at check time, which is what `update_apply`/
 * `update_rollback` are for once Install is actually pressed. `bundle` and
 * `path` touch the router in a stronger sense - one uploads and unpacks, the
 * other reads a file - because neither can be verified any other way, and
 * finding out that a bundle is corrupt after pressing Install is strictly
 * worse than finding out now; the report says which of the two happened.
 */
async function describe(
  runtime: AgentRuntime,
  source: InstallSource,
  values: Record<string, unknown>
): Promise<{ ok: boolean; plan: FrozenInstallPlan | null; findings: ModuleCheckFinding[] }> {

  if (source === 'pinned') {
    // THE PINNED SET HAS TO CLEAR THE MODULE'S OWN FLOOR. `pin:packages`
    // rewrites `manifest.ts` at each release and does not run until there is a
    // tag to take hashes from, so between releases this constant names an
    // older set than R17 admits. Installing it used to succeed - the download
    // and the sha256 both pass, the job says done - and the very next
    // readiness read then marks the router unusable, with the two
    // self-service update doors refused because they need a usable agent. A
    // refusal here is the honest answer: the packages this build pins are not
    // ones it can drive.
    if (hasPinnedRelease() && !releaseAtLeast(PINNED_RELEASE, MIN_AGENT_RELEASE)) {
      return {
        ok: false,
        plan: null,
        findings: [{
          level: 'error',
          label: `The pinned packages are ${PINNED_RELEASE}, below the ${MIN_AGENT_RELEASE} this module drives`,
          detail: `Installing them would succeed and leave a router this module cannot manage. Use another source, or build a module whose pinned set was regenerated at ${MIN_AGENT_RELEASE} or newer.`
        }]
      }
    }

    if (!hasPinnedRelease()) {
      return {
        ok: false,
        plan: null,
        findings: [{ level: 'error', label: 'Nothing is pinned to this module release', detail: NOTHING_PINNED }]
      }
    }

    const files = needsPackageTarget(PINNED_PACKAGES)
      ? selectPackages(PINNED_PACKAGES, await readPackageTarget(runtime.deps))
      : [...PINNED_PACKAGES]
    if (!files.length) {
      return { ok: false, plan: null, findings: [{ level: 'error', label: 'No pinned package matches the router architecture' }] }
    }
    return {
      ok: true,
      plan: {
        source,
        release: PINNED_RELEASE,
        dir: '',
        files: ordered(files.map((entry) => ({ ...entry }))),
        base: PINNED_BASE
      },
      findings: [
        {
          level: 'info',
          label: `Release ${PINNED_RELEASE}, pinned to this module build`,
          detail: `Each file is downloaded by the machine Bored Manager runs on, checked against a sha256 compiled into the module, and sent to the router over this connection, so a changed release cannot be substituted for this one. That machine needs to be able to reach ${PINNED_BASE}. The router only needs its own package feed, and only for OpenWrt packages it is missing.`
        }
      ]
    }
  }

  if (source === 'github') return describeGithub(runtime)

  if (source === 'previous') return describePrevious(runtime)

  if (source === 'bundle') {
    // Either the file input or the box beside it. A bundle is base64 text, so
    // pasting it works and does not depend on how a browser handles the upload.
    const bundle = textField(values, 'bundleFile') || textField(values, 'bundleText')
    const staged = await stageBundle(runtime.deps, bundle)

    if (!staged.ok) {
      return {
        ok: false,
        plan: null,
        findings: [{ level: 'error', label: 'That bundle cannot be installed', detail: staged.error ?? '' }]
      }
    }

    return {
      ok: true,
      plan: { source, release: '', dir: staged.dir, files: staged.files, base: '' },
      findings: staged.notes.map((note) => ({ level: 'info', label: note }))
    }
  }

  const staged = await stagePath(runtime.deps, textField(values, 'path'))
  if (!staged.ok) {
    return {
      ok: false,
      plan: null,
      findings: [{ level: 'error', label: 'That path cannot be installed', detail: staged.error ?? '' }]
    }
  }

  return {
    ok: true,
    plan: { source: 'path', release: '', dir: '', files: staged.files, base: '' },
    findings: [
      { level: 'warning', label: 'Nothing here verifies this file', detail: staged.notes.join(' ') }
    ]
  }
}

export async function checkInstall(runtime: AgentRuntime, raw: unknown): Promise<ModuleCheckReport> {
  const refusal = commonRefusal(runtime)
  if (refusal) return refusal

  // A CHECK IS NOT FREE WHILE A JOB IS RUNNING, which is why this refusal is
  // here and not only on `applyInstall`. The staging directory is one slot on
  // the runtime (`agent/types.ts`, `staged`), and the first thing this
  // function does below is delete whatever is in it - so a second check
  // started while an install job is still copying out of that directory takes
  // the ground out from under it, and the job's own `apk add` would then run
  // against a path its sha256 never covered. T85 found it.
  if (runtime.deps.jobs.busy) {
    return failedCheck(
      'Another job is still running',
      'Wait for it to finish - a check clears the staging directory the running job is installing from.'
    )
  }

  const values = (isRecord(raw) ? raw : {})
  const source = values.source
  if (!isInstallSource(source)) {
    return failedCheck('Pick where the packages should come from', 'Choose one of the five sources.')
  }

  // Whatever a previous check left in tmpfs. Done before the new one so a user
  // who checks a bundle five times is charged for one copy of it, not five.
  if (runtime.staged) {
    await unstage(runtime.deps, runtime.staged)
    runtime.staged = null
  }

  const described = await describe(runtime, source, values)
  const findings: ModuleCheckFinding[] = [...described.findings]

  if (!described.ok || !described.plan) {
    return { ok: false, findings }
  }

  const plan = described.plan
  // Asked again: a job may have started while the router was answering this
  // check, and `runtime.staged` is that job's directory now.
  if (runtime.deps.jobs.busy) {
    if (plan.dir) await unstage(runtime.deps, plan.dir)
    return failedCheck('Another job is still running', 'Wait for it to finish, then check again.')
  }
  runtime.staged = plan.dir || null

  const agent = runtime.deps.agent()
  if (agent.installed && source !== 'github' && source !== 'previous') {
    findings.push({
      level: 'info',
      label: `Replacing the agent this router already has (${agent.release})`,
      detail:
        'Configuration under /etc/config and everything under /etc/bm - snapshots included - is left alone. The service restarts when the install finishes.'
    })
  }

  for (const entry of plan.files) {
    findings.push({
      level: 'pass',
      label: `Install ${entry.name}`,
      detail: entry.file === entry.name ? undefined : entry.file
    })
  }

  if (source === 'github') {
    findings.push({ level: 'pass', label: 'Ask the router to update itself' })
  }

  if (source === 'previous') {
    findings.push({ level: 'pass', label: 'Ask the router to go back to its previous packages' })
  }

  if (hasBlockingFinding(findings)) return { ok: false, findings }

  return {
    ok: true,
    token: runtime.install.issue(values, Object.freeze({ ...plan, files: Object.freeze(plan.files) })),
    findings
  }
}

/** Resolve the set together and replace its files even when the version is unchanged. */
function installCommand(files: readonly string[]): string {
  return `apk add --allow-untrusted --force-reinstall ${files.map(shQuote).join(' ')}`
}


function jobItems(runtime: AgentRuntime, plan: FrozenInstallPlan): JobItemSpec[] {
  const deps = runtime.deps
  const items: JobItemSpec[] = []

  if (plan.source === 'github' || plan.source === 'previous') return updateDoorFor(runtime, plan.source)

  // Downloaded at apply time, never at check time: a check that changes nothing
  // is the promise every other check on this module makes.
  if (plan.source === 'pinned') {
    items.push({
      name: 'Make room on the router',
      run: async () => {
        const result = await deps.ctx.exec(
          `umask 077; mktemp -d /tmp/bm-stage.XXXXXX`,
          { timeoutMs: 15_000 }
        )
        const dir = (result.stdout || '').trim().split(/\r?\n/)[0] ?? ''
        if (!STAGE_DIR.test(dir)) {
          throw new Error('could not make a temporary directory on the router')
        }
        runtime.staged = dir
      }
    })

    for (const entry of plan.files) {
      items.push({
        name: `Download ${entry.file}`,
        run: async (cancelled) => {
          if (cancelled()) return
          const dir = runtime.staged ?? ''
          const bytes = await downloadPinned(plan.base, entry, cancelled)
          await sendPackage(deps, dir, entry.file, bytes)

          // Against the hash compiled into this module, which is the whole
          // reason this source is trusted at all - and on the router, because
          // the copy there is the one `apk add` is about to be given.
          const sum = await deps.ctx.exec(`sha256sum ${shQuote(`${dir}/${entry.file}`)}`, { timeoutMs: 60_000 })
          const found = (sum.stdout || '').trim().match(/^([0-9a-f]{64})/)
          if (!found) throw notTaken(entry.file, 'its checksum there could not be read')
          if (found[1] !== entry.sha256) {
            throw notTaken(entry.file, 'the copy that arrived does not match the checksum this module was built with')
          }
        }
      })
    }
  }

  items.push({
    name: `Install ${plan.files.length} package(s)`,
    run: async (cancelled) => {
      if (cancelled()) return

      const paths = plan.files.map((entry) =>
        // A `path` source names the file where the user left it; every other
        // source has staged it into a directory this module made.
        plan.source === 'path' ? entry.file : `${runtime.staged ?? plan.dir}/${entry.file}`
      )

      for (const entry of plan.files) {
        // The last gate before a shell, on names that came from a manifest
        // rather than from this module's own table.
        if (plan.source !== 'path' && !SAFE_ARCHIVE.test(entry.file)) {
          throw new Error(`${entry.file} is not a plain archive name; nothing was installed`)
        }
      }

      const result = await deps.ctx.exec(installCommand(paths), { timeoutMs: INSTALL_TIMEOUT_MS })
      if (result.code !== 0) {
        throw new Error(`apk add failed: ${clean(result)}`)
      }
    }
  })

  // Only for the two sources that staged into one: `bmctl stash` takes a
  // `/tmp/bm-stage.XXXXXX` directory of archives and a `path` install names
  // files wherever the operator left them. `stage.ts` says the rest.
  if (plan.source === 'pinned' || plan.source === 'bundle') {
    items.push({
      name: 'Keep the installed package set',
      run: () => keepRollbackPoint(deps, runtime.staged ?? plan.dir)
    })
  }

  items.push({
    name: 'Read the router back',
    run: async () => {
      let next = await deps.reprobe()
      if (!next.agent.installed) {
        throw new Error(
          'apk reported success but the router still has no agent - check `logread -e bm-agent`'
        )
      }
      if (!next.agent.running) {
        // Asked again before it is called a failure. `bm-agent`'s postinst
        // restarts the service a few seconds after apk returns - deferred so
        // that an update taken from the router can answer before the process
        // running it is replaced - so a first read landing inside that gap sees
        // a service that is on its way back up, not one that would not start.
        await new Promise((resolve) => setTimeout(resolve, RESTART_GRACE_MS))
        next = await deps.reprobe()
      }
      if (!next.agent.running) {
        throw new Error(
          `${next.agent.release} is installed but its service is not running - check \`logread -e bm-agent\``
        )
      }
    }
  })

  return items
}

export function applyInstall(runtime: AgentRuntime, raw: unknown): OkResult {
  const payload = (isRecord(raw) ? raw : {})
  const token = typeof payload.token === 'string' ? payload.token : ''
  const taken = runtime.install.take(token, payload.values)

  if (!taken) return { ok: false, error: 'that check expired or the form changed - check again' }
  if (!runtime.deps.ctx.connected) {
    return { ok: false, error: 'the router disconnected after the check' }
  }
  if (runtime.deps.jobs.busy) {
    return { ok: false, error: 'another job is still running - wait for it to finish' }
  }

  const plan = taken.payload
  if (plan.source !== 'github' && plan.source !== 'previous' && !plan.files.length) {
    return { ok: false, error: 'that plan installs nothing - check again' }
  }

  const staged = plan.dir
  const label =
    plan.source === 'github'
      ? 'Update the router packages from GitHub'
      : plan.source === 'previous'
        ? 'Go back to the packages this router ran before its last update'
        : `Install ${plan.files.length} router package(s)${plan.release ? ` (${plan.release})` : ''}`

  let jobId: string
  try {
    const job = runtime.deps.jobs.start({
      kind: 'openwrt-agent-install',
      label,
      items: jobItems(runtime, plan),
      onError: 'abort',
      onFinished: async (finished) => {
        runtime.deps.event(
          'agent-install',
          `Router packages ${finished.state}: ${plan.source}${plan.release ? ` ${plan.release}` : ''}`
        )
        // Whatever was staged, however it ended. A few hundred kilobytes of
        // tmpfs on a router with 64 MB of RAM is not nothing.
        if (staged) await unstage(runtime.deps, staged)
        if (runtime.staged && runtime.staged !== staged) {
          await unstage(runtime.deps, runtime.staged)
        }
        runtime.staged = null
        // A job that aborted never reached its verify step, so every surface
        // would still be showing what was true before it started.
        if (finished.state !== 'done') await runtime.deps.reprobe()
      }
    })
    jobId = job.id
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }

  return { ok: true, data: jobId }
}

/** Exported for the settings table: what this module build would install. */
export function pinnedSummary(): { release: string; packages: StagedPackage[] } {
  return { release: PINNED_RELEASE, packages: PINNED_PACKAGES.map((entry) => ({ ...entry })) }
}
