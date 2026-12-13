/**
 * The two install sources the ROUTER drives, and the three job items they share.
 *
 * `github` fetches the published release; `previous` puts back the set this
 * router kept from before its last update. Neither builds an apk command line
 * on this side at all - that is `install.ts`, for the three sources that stage
 * files onto the router - and neither can be driven by anything but the agent
 * itself, which is why both are refused outright without a usable one.
 *
 * Each runs the same three items: ask the router to start, wait for it to say
 * it finished, then read it back and keep the change. What tells them apart is
 * one method name and a few sentences (`UpdateDoorSpec`), because the router
 * side of the two is identical: something runs `apk add` under the router's own
 * commit-confirm guard, the service running it is replaced while it works, and
 * the guard is only worth confirming once the router is answering again.
 *
 * Until module 3.7.0 this was one `ctx.exec('bmctl update --json …')` and the
 * same read-back; the rollback half was a sentence telling somebody to type
 * `bmctl rollback` at a router shell.
 */
import type { ModuleCheckFinding } from '@shared/check'
import type { JobItemSpec } from '../jobs'
import type { AgentCapability } from '../probe'
import { agentCall, unwrap, updateGuardKey, type AgentCallResult, type AgentDeps } from './client'
import type { AgentReplies } from './contract'
import type { AgentRuntime, FrozenInstallPlan } from './types'

/** What a describe step answers, the same shape `install.ts`'s own sources answer. */
export interface DescribedSource {
  ok: boolean
  plan: FrozenInstallPlan | null
  findings: ModuleCheckFinding[]
}

/**
 * How long to give the service before "not running" is treated as a failure.
 *
 * `bm-agent`'s postinst restarts it three seconds after apk returns, deferred
 * on purpose so that an update taken from the router can send its answer before
 * the process running it is replaced. Comfortably longer than that, because the
 * cost of waiting is a few seconds on a step nobody watches and the cost of not
 * waiting is an install that worked being reported as broken.
 */
export const RESTART_GRACE_MS = 6_000

/**
 * The guard window this module asks `update_apply`/`update_rollback` for.
 *
 * The router's own default is 120 seconds, which has to cover the install,
 * the schema migration (`update_apply` only - a rollback runs none), the
 * agent's deferred restart and this module reading the router back before the
 * confirm can be sent. Five minutes is comfortably inside what the agent will
 * accept and comfortably outside what any of that takes.
 */
const GUARD_WINDOW_SEC = 300

/**
 * How long `update_check` gets to answer.
 *
 * It fetches and verifies a signed manifest over the network before it says
 * anything, so the default 30 s call budget every other `agentCall` gets is
 * cutting it close on a slow uplink; a minute is not.
 */
const UPDATE_CHECK_CALL_MS = 60_000

/**
 * How long the single `update_apply`/`update_rollback` call gets.
 *
 * Comfortably above `GUARD_WINDOW_SEC`: the router answers only once the
 * whole job - fetch, verify, download, stage, `apk add`, migrate, read back,
 * promote - has actually finished, so a call budget shorter than the guard
 * window would time out a run that was still going to succeed.
 */
const APPLY_CALL_MS = 330_000

/** How often the wait step polls `update_status` once the apply/rollback call itself gave no answer. */
const UPDATE_POLL_MS = 2_000

/**
 * The two refusals `github` and `previous` share, written once so the wording
 * cannot drift between the source that fetches a newer release and the one
 * that goes back to an older one: neither can run without an agent already on
 * the router, new enough to be asked to drive its own update.
 */
function selfServiceRefusal(agent: AgentCapability): ModuleCheckFinding | null {
  if (!agent.usable) {
    return {
      level: 'error',
      label: 'This source needs an agent already installed',
      detail:
        (agent.problem ??
          'There is no agent on this router yet, so nothing there can fetch and verify a release.') +
        ' Install from the pinned release or a bundle first; after that this router can update itself.'
    }
  }

  // No separate "too old to update itself" refusal any more. Self-update
  // arrived at apiVersion 3, and since T83 an agent below 3 - or below the
  // 2.6.0 release floor (R17) - is not usable at all, so the branch above has
  // already said everything there is to say about it.
  return null
}

/** Whichever of the two the router actually answers with, read defensively for the handful of fields both doors below need. */
type UpdateDoorReply = AgentReplies.UpdateApplyReply & AgentReplies.UpdateRollbackReply

/** What tells `github`'s three job items from `previous`'s - everything else about them is identical. */
interface UpdateDoorSpec {
  /** `update_apply` for `github`, `update_rollback` for `previous`. */
  method: 'update_apply' | 'update_rollback'
  /** The first item's own name. */
  askLabel: string
  /** "the update" / "the rollback", mid-sentence. */
  noun: string
  /** Mid-sentence past tense: "the router ___ and its agent is not answering". */
  didThis: string
  /**
   * The wait step accepts only a fresh record carrying this `direction`, when
   * given. `previous` sets it because both doors write the very same durable
   * record (`update.json`), told apart only by this one field
   * (`update_job.uc`'s own header); `github` leaves it unset because an
   * `update_apply` job/at pair the wait already confirmed changed cannot be
   * the rollback record this router has never written yet a first time, so
   * the extra test would only ever agree with the one this file already
   * makes.
   */
  requireDirection?: 'update' | 'rollback'
}

const GITHUB_DOOR: UpdateDoorSpec = {
  method: 'update_apply',
  askLabel: 'Ask the router to update itself',
  noun: 'the update',
  didThis: 'updated itself'
}

const PREVIOUS_DOOR: UpdateDoorSpec = {
  method: 'update_rollback',
  askLabel: 'Ask the router to go back to its previous packages',
  noun: 'the rollback',
  didThis: 'went back to its previous packages',
  requireDirection: 'rollback'
}

/**
 * The `job`/`at` a fresh `update_status` record is compared against, so the
 * wait step can tell "still the old record" from "a new one landed".
 *
 * A read that fails refuses to start rather than guessing. With no baseline
 * the wait step would take the record an EARLIER update left behind - `done`,
 * with a job and a time of its own - for this one finishing, and report
 * success on a router that had not even begun.
 */
async function readUpdateStatusBaseline(
  agentDeps: AgentDeps,
  noun: string
): Promise<{ job: string | null; at: number | null }> {
  const status = await agentCall<AgentReplies.UpdateStatusReply>(agentDeps, 'update_status').then(unwrap)
  if (!status.ok) {
    throw new Error(
      `could not read the router's update record before starting ${noun}, so its end could not be told ` +
        `from an earlier one's: ${status.error ?? 'the agent did not answer'}`
    )
  }
  return { job: status.data?.job ?? null, at: status.data?.at ?? null }
}

/**
 * Whether a failed `update_apply`/`update_rollback` call may still have
 * started the job on the router.
 *
 * Only two failures mean that. ubus's own timeout (`Command failed: Request
 * timed out`) is the ordinary one: the method answers at completion, which is
 * longer than the CLI waits. And a connection that dropped, or an exec that
 * outlived its own budget, is `objectCall`'s "Could not reach the agent" - the
 * call may have landed before the link went. Every other failure is the
 * router or ubus refusing the call outright (a permission, an argument, a
 * method this build lacks), and waiting five minutes for a record that will
 * never appear only delays the sentence that says so.
 */
function mayHaveStarted(result: Pick<AgentCallResult, 'error' | 'exitCode'>): boolean {
  // ubusmsg.h: TIMEOUT=7, CONNECTION_FAILED=10. `ubus -S` omits stderr,
  // including when package hooks replace the daemon with a request in flight.
  const said = result.error ?? ''
  return result.exitCode === 7 || result.exitCode === 10 ||
    /request timed out/i.test(said) || said.startsWith('Could not reach the agent')
}

/**
 * The job's last item, shared by `github` and `previous` because the router
 * side of it is identical either way: something just ran `apk add`, the
 * service it belongs to is about to be replaced out from under this call, and
 * the guard that operation armed is only worth confirming once the router has
 * proven it is still answering.
 *
 * `update_apply`/`update_rollback {guard:true}` arm a commit-confirm guard
 * around the whole walk and, like a person running the equivalent command at
 * a console, deliberately leave it armed rather than confirm it themselves:
 * nothing on the router's side can promise this module is still able to talk
 * to it once its own connection - possibly the very thing the update just
 * touched - comes back. That is exactly right when a person is there to
 * decide, and exactly wrong for a job nobody is watching: the countdown
 * running out leaves the router restoring the configuration it had before,
 * and a job that read `ok:true` as the end of the story would call that
 * success. The packages stay installed either way - the `previous` source is
 * what undoes those - so what a user would actually lose is their
 * configuration, not the release.
 *
 * So the router is read back first - the guard is only worth confirming if
 * what it is guarding actually works - and confirmed after. A confirm that
 * fails is a warning rather than a failure: the update itself landed, and
 * what happens next is the router restoring on its own, which is the safe
 * direction and is what the guard is for.
 */
function readBackItem(runtime: AgentRuntime, door: UpdateDoorSpec, agentDeps: AgentDeps): JobItemSpec {
  const deps = runtime.deps

  return {
    name: 'Read the router back and keep the change',
    run: async (): Promise<void | { warning: string }> => {
      // Waited out rather than probed into. `bm-agent`'s postinst backgrounds
      // its own restart a few seconds after apk returns - deferred so that an
      // update taken from the router can answer before the process running it
      // is replaced - so the object disappears at a moment this side cannot
      // see coming. Probing first would as often as not be answered by the
      // process the update just replaced, and the confirm a moment later
      // would land in the gap.
      await new Promise((resolve) => setTimeout(resolve, RESTART_GRACE_MS))

      let next = await deps.reprobe()

      if (!next.agent.running) {
        await new Promise((resolve) => setTimeout(resolve, RESTART_GRACE_MS))
        next = await deps.reprobe()
      }

      if (!next.agent.installed || !next.agent.running) {
        throw new Error(
          `the router ${door.didThis} and its agent is not answering afterwards. The packages ` +
            'stay installed; what the guard will do is put back the configuration the router ' +
            'had before and reload its network. To put the previous packages back on purpose, ' +
            'use Module settings, Router packages, source: the set this router ran before its ' +
            'last update.'
        )
      }

      // One call, the way `guardedJobs` confirms its own. Reaching this item
      // at all is the proof that matters: the update landed and the router is
      // answering over a connection that is evidently still carrying
      // commands. An agent too old to have a guard answers this the same way
      // it answers everything else it does not have, and that is not a
      // failure either - there was nothing counting down.
      agentDeps.completingUpdate = 'confirm'
      const confirm = (): Promise<{ ok: boolean; error: string | null }> =>
        agentCall(agentDeps, 'guard_confirm').then(unwrap)

      let kept = await confirm()

      // Once more, because the only thing this call is racing is a restart
      // that takes a second or two. A single attempt that lands in it leaves
      // the router undoing an update this side just reported as done.
      if (!kept.ok) {
        await new Promise((resolve) => setTimeout(resolve, RESTART_GRACE_MS))
        kept = await confirm()
      }

      if (!kept.ok) {
        return {
          warning:
            `${next.agent.release} is installed and stays installed, but the guard ${door.noun} ` +
            `armed was not confirmed: ${kept.error ?? 'the agent did not answer'}. Unless ` +
            '`bmctl config confirm` is run on the router, it will put back the configuration ' +
            'it had before the update - network, firewall, dhcp and this module\'s own - and ' +
            'reload those services, within the guard\'s timeout.'
        }
      }

      if (!next.agent.usable) {
        return { warning: next.agent.problem ?? 'The restored packages cannot be managed by this module.' }
      }
    }
  }
}

/**
 * The three items `github` and `previous` both run: ask the router to drive
 * itself through `update_apply`/`update_rollback`, wait for it to say it is
 * done, then read it back and keep the change. Factored into one function
 * because the two sources differ only in which method they call and what a
 * few sentences call the result - see `UpdateDoorSpec`.
 */
function updateDoorItems(runtime: AgentRuntime, door: UpdateDoorSpec): JobItemSpec[] {
  const deps = runtime.deps
  const agentDeps: AgentDeps = { ctx: deps.ctx, capability: deps.agent }
  const readBack = readBackItem(runtime, door, agentDeps)

  // Closed over by the three items below rather than threaded as arguments:
  // the job runner calls each `run()` with nothing but `cancelled`, so this is
  // where the first item leaves what the second and third need to find.
  let baseline: { job: string | null; at: number | null } = { job: null, at: null }
  let answered = false

  return [
    {
      name: door.askLabel,
      run: async () => {
        // The router does the fetching (or, for `previous`, the reinstalling),
        // the verification and the install; it also arms its own guard around
        // the whole thing. Repeating any of that here would be a second
        // implementation of the part that has to be right, running on the
        // side of the connection that cannot be trusted to survive it.
        //
        // The guard window is named rather than left at the router's own 120
        // seconds. Everything that has to happen before the confirm - the
        // install, the migration (`update_apply` only; a rollback runs none),
        // the deferred restart of the agent, and this module reading the
        // router back - has to fit inside it, and on a slow router with a
        // large configuration it did not.
        baseline = await readUpdateStatusBaseline(agentDeps, door.noun)

        const result = await agentCall<UpdateDoorReply>(
          agentDeps,
          door.method,
          { guard: updateGuardKey(deps.agent()), timeout: GUARD_WINDOW_SEC },
          APPLY_CALL_MS
        )

        if (!result.ok) {
          // `update_apply`/`update_rollback` answer only once the whole walk
          // has finished, which routinely outlives what one ubus call over
          // SSH is prepared to sit through. A dropped or timed-out reply is
          // therefore not read as a failure here: it is read as "may have
          // started", and the next item finds out which by polling
          // `update_status` instead of trusting this call's own silence.
          // Anything else is a refusal, and says so now.
          if (!mayHaveStarted(result)) {
            throw new Error(`the router refused ${door.noun}: ${result.error ?? 'no reason given'}`)
          }
          deps.ctx.log(
            `openwrt: ${door.method} did not answer (${result.error ?? 'no reason given'}) - the router may still be working on it`
          )
          agentDeps.completingUpdate = 'poll'
          return
        }

        const applied = unwrap(result)
        if (!applied.ok) {
          const hint = applied.data && typeof applied.data.hint === 'string' ? ` (${applied.data.hint})` : ''
          throw new Error(`the router refused ${door.noun}: ${applied.error}${hint}`)
        }

        // The call answered before this item returned, which means the whole
        // thing - `apk add` included - already finished inside it. The next
        // item has nothing left to wait for.
        answered = true
        agentDeps.completingUpdate = 'poll'
      }
    },
    {
      name: 'Wait for the router to finish',
      run: async (cancelled): Promise<void> => {
        if (answered) return

        const deadline = Date.now() + GUARD_WINDOW_SEC * 1_000

        // A cancel THROWS rather than returning: a return reads as this step
        // having finished, and the runner files the item as done. What a
        // cancel here actually leaves is a router still working on its own -
        // the job only stops watching - and a guard nobody confirms, which
        // puts the configuration back within its window, the safe direction.
        const stopIfCancelled = (): void => {
          if (cancelled()) {
            throw new Error(
              `stopped watching ${door.noun}; the router carries on by itself, and unless its guard ` +
                'is confirmed it puts the previous configuration back within the guard window'
            )
          }
        }

        while (Date.now() < deadline) {
          stopIfCancelled()

          const status = await agentCall<AgentReplies.UpdateStatusReply>(agentDeps, 'update_status').then(
            unwrap
          )
          // A poll that fails is not an error - it is usually the agent
          // restarting after `apk add` replaced its own files - so this keeps
          // polling on it rather than giving up on the router's word for it.
          const data = status.ok ? status.data : null

          if (data) {
            const changed = data.job !== baseline.job || data.at !== baseline.at
            const onThisWalk = !door.requireDirection || data.direction === door.requireDirection

            if (changed && onThisWalk && data.state === 'done') return

            if (changed && onThisWalk && data.state === 'failed') {
              throw new Error(
                `the router's own ${door.noun} failed: ${data.reason ?? 'no reason given'}${data.detail ? ` (${data.detail})` : ''}`
              )
            }
          }

          stopIfCancelled()
          await new Promise((resolve) => setTimeout(resolve, UPDATE_POLL_MS))
        }

        throw new Error(
          `the router did not report ${door.noun} finishing within ${GUARD_WINDOW_SEC} s - check ` +
            "`update_status` and this router's own log (`logread -e bm-agent`) for what it is doing"
        )
      }
    },
    {
      ...readBack,
      run: async (cancelled) => {
        try {
          return await readBack.run(cancelled)
        } finally {
          delete agentDeps.completingUpdate
        }
      }
    }
  ]
}

/**
 * What the `github` source would do, asked of the router rather than assumed.
 *
 * `update_check` fetches and verifies the published manifest before it says
 * anything, so this is the one check step on this form that reaches the
 * network - and it changes nothing: the release it names is installed only if
 * somebody then presses Install.
 */
export async function describeGithub(runtime: AgentRuntime): Promise<DescribedSource> {
  const agent = runtime.deps.agent()
  const agentDeps: AgentDeps = { ctx: runtime.deps.ctx, capability: runtime.deps.agent }
  const source = 'github' as const
  const refused = selfServiceRefusal(agent)
  if (refused) return { ok: false, plan: null, findings: [refused] }

  const checked = await agentCall<AgentReplies.UpdateCheckReply>(
    agentDeps,
    'update_check',
    {},
    UPDATE_CHECK_CALL_MS
  ).then(unwrap)

  if (!checked.ok || !checked.data) {
    const hint =
      checked.data && typeof checked.data.hint === 'string' ? ` (${checked.data.hint})` : ''
    return {
      ok: false,
      plan: null,
      findings: [
        {
          level: 'error',
          label: 'The router could not check for an update',
          detail: `${checked.error ?? 'the agent did not answer'}${hint}`
        }
      ]
    }
  }

  const found = checked.data
  // The generator types `newer` as a plain `boolean`, but `update.uc`'s own
  // `check()` answers the literal `null` when either version string would
  // not parse (`ctl/update.uc:712-713`) - the generated type does not model
  // the third state the wire actually sends, so it is read here as the
  // three-valued thing it is on the wire rather than trusted at face value.
  const newer = found.newer as unknown as boolean | null | undefined

  if (newer === false) {
    return {
      ok: false,
      plan: null,
      findings: [
        {
          level: 'error',
          label: 'Nothing newer to install',
          detail: `This router already runs ${found.current ?? 'an unknown release'}; the published release is ${found.latest ?? 'an unknown release'}.`
        }
      ]
    }
  }

  if (newer !== true) {
    // `null` on the wire, or - in principle, since this generated type does
    // not distinguish the two - a reply this file has never seen: neither
    // means "install this", and the router's own `update_apply` would
    // refuse this release the same way.
    return {
      ok: false,
      plan: null,
      findings: [
        {
          level: 'error',
          label: 'The router could not compare its release with the published one',
          detail: `It runs ${found.current ?? 'an unknown string'} against a published ${found.latest ?? 'an unknown string'} - one of the two would not parse as a version.`
        }
      ]
    }
  }

  return {
    ok: true,
    plan: { source, release: found.latest ?? '', dir: '', files: [], base: '' },
    findings: [
      {
        level: 'info',
        label: `Release ${found.latest} is available (this router runs ${found.current})`,
        detail:
          'It fetches the release manifest, checks the signature against the key it was built with, downloads each package and matches it against the hash in that manifest. The module only asks it to start and reports what it says.'
      }
    ]
  }
}

/**
 * What the `previous` source would do. The router keeps the set it replaced
 * under `/etc/bm/packages/previous`; nothing here can see inside it, so the
 * check says what the router last did and what it will refuse to do.
 */
export async function describePrevious(runtime: AgentRuntime): Promise<DescribedSource> {
  const agent = runtime.deps.agent()
  const agentDeps: AgentDeps = { ctx: runtime.deps.ctx, capability: runtime.deps.agent }
  const source = 'previous' as const
  const refused = selfServiceRefusal(agent)
  if (refused) return { ok: false, plan: null, findings: [refused] }

  const findings: ModuleCheckFinding[] = []
  const status = await agentCall<AgentReplies.UpdateStatusReply>(agentDeps, 'update_status').then(unwrap)

  // `direction` is null only when the router has never written a durable
  // update record at all (`update_job.uc`'s `statusOf`) - present, it says
  // which of the two things `previous`/`github` write this one was.
  if (status.ok && status.data && status.data.direction) {
    const did = status.data.direction === 'rollback' ? 'went back to its previous packages' : 'updated'
    findings.push({
      level: 'info',
      label: `Last time, this router ${did} - from ${status.data.from ?? 'an unknown release'} to ${status.data.to ?? 'an unknown release'}`
    })
  }

  findings.push({
    level: 'info',
    label: 'The router reinstalls the package set it kept from before its last update',
    detail:
      'It keeps that set under /etc/bm/packages/previous, and refuses - changing nothing - when it has none to go back to.'
  })

  return {
    ok: true,
    plan: { source, release: '', dir: '', files: [], base: '' },
    findings
  }
}

/** The three items of whichever door this plan names. */
export function updateDoorFor(runtime: AgentRuntime, source: 'github' | 'previous'): JobItemSpec[] {
  return updateDoorItems(runtime, source === 'github' ? GITHUB_DOOR : PREVIOUS_DOOR)
}
