/**
 * Installing what the router is missing, from the settings page.
 *
 * Every package the user ticks becomes one `bm.agent install_package` call,
 * polled with `install_status` until the router says it is done or failed
 * (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/install.uc one()`,
 * `status()`). The router runs `apk` itself now - this file never builds a
 * command line and never opens a shell - and `apk upgrade` is still never
 * run anywhere in that chain: the OpenWRT documentation warns that upgrading
 * every package on a running router can leave it unbootable, and the
 * router's own install plan only ever emits an `update` step and an `add`
 * step.
 *
 * Before this, `applySetup` built the `apk` command line itself, quoted a
 * name out of `../packages.ts` onto it, and ran it over SSH with its own
 * lock-retry and `--force-reinstall` fallback. All three now happen on the
 * router: the free-space gate is the ring entry's own `space` step, the
 * database-lock retry is `bm/api/apk.uc`'s, and the fallback off
 * `--force-reinstall` for an apk older than OpenWrt 25.12.3 is
 * `bm/api/apk.uc:141-193`'s. What used to be a friendly rewrite of apk's raw
 * stderr (the database-lock and `breaks: world[...]` sentences) is gone too -
 * the ring entry's own `detail` is what a step failed on, and repeating it is
 * enough now that it was not typed here.
 */
import type { OkResult } from '@shared/types'
import { agentCall, unwrap, type AgentDeps } from '../agent'
import type { AgentReplies } from '../agent/contract'
import { CancelledError, type JobItemSpec, type OpenWrtJob } from '../jobs'
import { isInstallablePackage, packageGroup, type PackageGroup } from '../packages'
import type { OpenWrtCapabilities } from '../probe'
import { asRecord, type SetupRuntime } from './runtime'

/**
 * How long one package is waited for before this side stops watching.
 *
 * Longer than the router's own worst case, never shorter: the first package
 * carries the index refresh (two minutes, `UPDATE_MS` in
 * `packages/bm-agent/files/usr/share/ucode/bm/api/apk.uc`), every package one
 * `apk add` (five, `ADD_MS` in the same file), and a locked database costs a
 * three-second pause before its one retry (`LOCK_RETRY_MS` in `api/apk_run.uc`).
 * The three minutes this used to be were the ceiling of the `apk add` this
 * module ran itself over SSH; kept against the router's five, a slow install
 * was reported failed here while the router went on to finish it.
 */
const INSTALL_TIMEOUT_MS = 480_000
/** How often a package's job is polled once the router defers it. */
const INSTALL_POLL_MS = 1_000
/** How long the verify step waits before asking the router a second time. */
const VERIFY_RETRY_MS = 3_000

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/** One `steps` entry off a ring reply, read defensively: it travels as `unknown[]`. */
interface InstallStepResult {
  step: string
  ok: boolean
  detail: string
}

function readSteps(raw: unknown): InstallStepResult[] {
  if (!Array.isArray(raw)) return []
  const out: InstallStepResult[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const record = item as Record<string, unknown>
    if (typeof record.step !== 'string' || typeof record.ok !== 'boolean') continue
    out.push({
      step: record.step,
      ok: record.ok,
      detail: typeof record.detail === 'string' ? record.detail : ''
    })
  }
  return out
}

/** One `install_status` `jobs[]` entry, the same loose read as `readSteps`. */
function asInstallEntry(value: unknown): AgentReplies.InstallPackageReply | null {
  return value && typeof value === 'object' ? (value as AgentReplies.InstallPackageReply) : null
}

/**
 * Why a package that installed cleanly left its capability missing.
 *
 * "The router may need a reboot" is the whole of this sentence on purpose. It
 * used to also name the alternatives link `ip-full` leaves unswitched and the
 * kernel that refuses policy routing outright - both read off `caps.ip`, which
 * came from the SSH preflight this file no longer runs. Nothing over ubus
 * answers those two questions today, so a router that hits either case again
 * gets the generic sentence instead of a wrong one.
 */
function stillMissingMessage(groups: readonly PackageGroup[]): string {
  const titles = groups.map((group) => group.title).join(', ')
  return `${titles} still not available after installing; the router may need a reboot`
}

/** Starts the install job and returns its id; progress arrives on `jobs`. */
export function applySetup(runtime: SetupRuntime, raw: unknown): OkResult {
  const payload = asRecord(raw)
  const token = typeof payload.token === 'string' ? payload.token : ''
  const taken = runtime.session.take(token, payload.values)
  if (!taken) return { ok: false, error: 'that check expired or the form changed - check again' }
  if (!runtime.ctx.connected) return { ok: false, error: 'the router disconnected after the check' }
  if (runtime.deps.jobs.busy) {
    return { ok: false, error: 'another job is still running - wait for it to finish' }
  }

  const plan = taken.payload
  // The last gate before a call reaches the router. A plan that has been
  // tampered with in any way that matters cannot get past this.
  if (!plan.packages.length || !plan.packages.every(isInstallablePackage)) {
    return { ok: false, error: 'that plan is not installable - check again' }
  }

  const deps: AgentDeps = {
    ctx: runtime.ctx,
    capability: () => runtime.deps.capabilities().agent
  }

  const items: JobItemSpec[] = []
  plan.packages.forEach((name, index) => {
    items.push({
      name: `${plan.repair ? 'Run the install again for' : 'Install'} ${name}`,
      run: async (cancelled) => {
        // No `cancelled()` here. The runner does not start an item of a job
        // somebody cancelled (`jobs.ts`, the loop's own check before each
        // one), so a guard on this line would be a second reading of the same
        // answer a microsecond later - and a teeth case planted against it
        // went green, which is how it was found. The check that does the work
        // is inside the poll loop below, where this side waits on a router
        // that is still installing.

        // `update: index === 0` is the whole of how the index refresh moved:
        // the FIRST package's call carries it, `install_plan` puts an `update`
        // step ahead of that one package's `add`, and every later package in
        // this same job passes `update:false` so the index is not re-pulled
        // once per name (`install.uc:489-495`'s group plan does the same
        // thing for the same reason).
        const outcome = unwrap(
          await agentCall<AgentReplies.InstallPackageReply>(
            deps,
            'install_package',
            { name, force: plan.repair, update: index === 0 },
            INSTALL_TIMEOUT_MS
          )
        )
        if (!outcome.ok || !outcome.data) {
          throw new Error(`${name} failed to install: ${outcome.error ?? 'the agent did not answer'}`)
        }

        // RUNNING, ON A REAL ROUTER. The daemon hands `install.one` its own
        // executor and answers with the ring entry as it stands when the walk
        // first yields - the install goes on in the background and nothing
        // holds the bus reply open for it
        // (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/router.uc:36-39`,
        // `:261-265`). So this loop is how the job is followed, not a
        // precaution. Only an inline run - `bmctl install`, a probe - answers
        // `done` or `failed` at once, and then the loop never starts.
        let entry = outcome.data
        const deadline = Date.now() + INSTALL_TIMEOUT_MS
        while (entry.state === 'running') {
          const job = typeof entry.job === 'string' ? entry.job : ''
          if (!job) {
            throw new Error(`${name}: the router started the install but did not say which job it was`)
          }
          // One cancel check an iteration, and this is it. Two of them - one
          // here and one after the sleep - meant neither could be proved on
          // its own: whichever was planted, the other still ended the loop, so
          // a case aimed at either went green. What a single check costs is at
          // most one more poll after a cancel that landed mid-sleep; what it
          // buys is a line whose absence a test can see.
          if (cancelled()) throw new CancelledError()
          if (Date.now() >= deadline) {
            throw new Error(
              `${name} did not finish installing within ${Math.round(INSTALL_TIMEOUT_MS / 1_000)} s - ` +
                'it may still be running on the router; check Router packages, in Module settings.'
            )
          }
          await sleep(INSTALL_POLL_MS)

          const polled = unwrap(
            await agentCall<AgentReplies.InstallStatusReply>(deps, 'install_status', { job })
          )
          if (!polled.ok || !polled.data) {
            throw new Error(
              `${name}: could not read the install's progress back: ${polled.error ?? 'the agent did not answer'}`
            )
          }
          const found = asInstallEntry(
            Array.isArray(polled.data.jobs) ? polled.data.jobs[0] : null
          )
          if (found) entry = found
        }

        if (entry.state === 'failed') {
          const steps = readSteps(entry.steps)
          const lastFailed = [...steps].reverse().find((step) => !step.ok)
          const reason =
            (typeof entry.reason === 'string' && entry.reason.trim()) ||
            lastFailed?.detail ||
            'the router did not say why'
          throw new Error(`${name} failed to install: ${reason}`)
        }

        // `done`. apk update's failure is tolerated on the router the same way
        // it always was here - one unreachable feed must not cancel an install
        // of packages the router already has cached - so this is the one place
        // a package that installed cleanly still reports a warning.
        const steps = readSteps(entry.steps)
        const updateStep = steps.find((step) => step.step === 'update')
        const lockedNote = entry.lockedRetry
          ? ' (the package database was locked once while this ran; the router retried and continued)'
          : ''
        if (updateStep && !updateStep.ok) {
          return { warning: `package index refresh failed: ${updateStep.detail}${lockedNote}` }
        }
        return entry.lockedRetry
          ? `the package database was locked once installing ${name}; the router retried and continued`
          : undefined
      }
    })
  })
  items.push({
    name: 'Verify what the router can do now',
    run: async () => {
      const missing = (caps: OpenWrtCapabilities): PackageGroup[] =>
        plan.groups
          .map((key) => packageGroup(key))
          .filter((group): group is PackageGroup => group !== null)
          .filter((group) => !caps[group.capability])

      let next = await runtime.deps.reprobe()
      let stillMissing = missing(next)
      if (stillMissing.length) {
        // Asked twice before it is called a failure, the way the agent
        // installer already does. `refreshCapabilities` joins a probe that is
        // already in flight, and the readiness poller is guaranteed to be
        // ticking here - it only runs while a surface showing `capabilities` is
        // open, which is exactly the page this job was started from. A tick
        // whose probe went on the wire before the install finished would
        // otherwise answer this step with what was true before the install.
        await new Promise((resolve) => setTimeout(resolve, VERIFY_RETRY_MS))
        next = await runtime.deps.reprobe()
        stillMissing = missing(next)
      }
      if (stillMissing.length) throw new Error(stillMissingMessage(stillMissing))
    }
  })

  let job: OpenWrtJob
  try {
    job = runtime.deps.jobs.start({
      kind: 'openwrt-setup',
      label: `${plan.repair ? 'Reinstall' : 'Install'} ${plan.packages.length} package(s) with ${plan.manager}`,
      items,
      onError: 'abort',
      onFinished: async (finished) => {
        runtime.deps.event(
          'packages-install',
          `Package ${plan.repair ? 'reinstall' : 'install'} ${finished.state}: ${plan.packages.join(
            ', '
          )} via ${plan.manager}`
        )
        // A job that aborted never reached its verify step, so the readiness
        // checklist would otherwise still be showing what was true before.
        if (finished.state !== 'done') await runtime.deps.reprobe()
      }
    })
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }
  return { ok: true, data: job.id }
}
