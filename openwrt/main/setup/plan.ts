/**
 * The gates an install has to pass, the report the user reads before confirming
 * it, and the token that ties the two together.
 *
 * Nothing here talks to the router at all, and nothing here changes anything on
 * it - not even a package index refresh, which is slow and is a change in its
 * own right. The three checkboxes select *which* frozen group runs, never
 * *what* runs: the only thing that leaves this file is a list of allowlisted
 * names sealed into the token. Free space used to be its own SSH read taken
 * here, at check time; it is now the same reading the readiness probe already
 * took, off whichever road answered it - ubus when the router can, a shell
 * `df` when it cannot - so a check that changes nothing stays a check that asks
 * nothing.
 */
import {
  failedCheck,
  hasBlockingFinding,
  type ModuleCheckFinding,
  type ModuleCheckReport
} from '@shared/check'
import { PACKAGE_GROUPS } from '../packages'
import { APK_REQUIRED, SPACE_BAD_KB, SPACE_WARN_KB } from '../probe'
import { asRecord, type FrozenSetupPlan, type SetupRuntime } from './runtime'

/**
 * The checkbox that turns "install what is missing" into "run the install again
 * for everything ticked".
 *
 * Without it the only answer this page had for a group the probe reports as
 * present was "Everything selected is already installed" - which is the exact
 * situation somebody is on this page for when a package is there but not
 * working. It is off by default: re-running an install nobody asked for is a
 * change to a router for no reason.
 */
const REPAIR_KEY = 'repair'

/** Checkbox values arrive as booleans, strings or nothing at all. */
function selected(values: Record<string, unknown>, key: string): boolean {
  const value = values[key]
  if (typeof value === 'boolean') return value
  if (typeof value === 'string') return value === 'true' || value === 'on' || value === '1'
  return false
}

/**
 * What would be installed, and whether this router can take it. Nothing is
 * mutated here - not even a package index refresh, which is slow and is a
 * change in its own right.
 */
export async function checkSetup(
  runtime: SetupRuntime,
  raw: unknown
): Promise<ModuleCheckReport> {
  const caps = runtime.deps.capabilities()
  if (!runtime.ctx.connected) {
    return failedCheck('Not connected to a router', 'Connect the machine entry and try again.')
  }
  if (!caps.probed) {
    return failedCheck(
      'The router has not been checked yet',
      'Run Check again first, so this page knows what is actually missing.'
    )
  }
  if (caps.problem) {
    return failedCheck('This machine cannot be managed yet', caps.problem)
  }
  if (!caps.pkgManager) {
    // Behind `caps.problem` today, which already blocks a router with no apk
    // database. Kept because it is the gate that owns this refusal, and it
    // reads the one constant the checklist card and every install hint read.
    return failedCheck('No apk package manager on this router', APK_REQUIRED)
  }
  if (!caps.isRoot) {
    return failedCheck(
      'Installing packages needs root',
      caps.uid < 0
        ? 'The router did not report a user id for this login.'
        : `This login is uid ${caps.uid}. Connect as root to install packages from here.`
    )
  }
  if (!caps.agent.usable) {
    // Everything below this line ends at `bm.agent install_package` now, so a
    // router with no agent to answer it cannot run any of it. There is nothing
    // to fall back to: the shell install this page used to run went at T83,
    // and the router packages themselves come in through Router packages,
    // which needs no agent.
    return failedCheck(
      'Installing packages needs the router packages',
      'Install them first from Router packages, in Module settings - the agent is what runs the install now.'
    )
  }

  const values = asRecord(raw)
  const repair = selected(values, REPAIR_KEY)
  const chosen = PACKAGE_GROUPS.filter((group) => selected(values, group.key))
  if (!chosen.length) {
    return failedCheck('Nothing selected', 'Tick at least one group to install.')
  }
  // Repair deliberately keeps the groups the probe says are already there. That
  // is the whole point of it: the capability test reads artefacts on disk, and
  // a package can satisfy it while being broken in a way nothing here can see.
  const wanted = repair ? chosen : chosen.filter((group) => !caps[group.capability])
  if (!wanted.length) {
    return failedCheck(
      'Everything selected is already installed',
      'The router already reports support for all of it. Tick "Run the install again" as well if a package is present but not working.'
    )
  }
  const packages = wanted.flatMap((group) => [...group.packages])

  const findings: ModuleCheckFinding[] = []
  // The readiness road's own reading, not a second one taken here: `-1`/negative
  // means the router has not answered it yet, the same "not known" `preflight`
  // used to report when the SSH read failed outright.
  const freeKb = caps.overlayFreeKb
  if (freeKb >= 0 && freeKb < SPACE_BAD_KB) {
    findings.push({
      level: 'error',
      label: `Only ${freeKb} KB free on the overlay`,
      detail: 'Free some space on the router before installing anything.'
    })
  } else if (freeKb >= 0 && freeKb < SPACE_WARN_KB) {
    findings.push({
      level: 'warning',
      label: `${Math.round(freeKb / 1024)} MB free on the overlay`,
      detail: 'Enough for these packages, but the router has little room left.'
    })
  }
  // The "no default route" warning that used to live here is gone with the SSH
  // preflight it was read from: no ubus call answers it, and an unreachable
  // feed is no longer silent - the first package's index refresh reports it as
  // a warning on the job (`setup/install.ts`), which is the road this check
  // cannot take without changing anything.
  if (/snapshot/i.test(caps.release) && packages.some((name) => name.startsWith('kmod-'))) {
    findings.push({
      level: 'warning',
      label: 'Kernel modules on a snapshot build often refuse to install',
      detail:
        'Snapshot kernels change daily and a kmod package built for a different one will be rejected. Flashing a matching image is the usual fix.'
    })
  }

  if (repair) {
    // What this can and cannot do depends on the router, and it is decided by
    // running the command rather than by reading a version string. OpenWRT
    // patched `--force-reinstall` into apk for v25.12.3; on that router or
    // newer the files are genuinely written again, and on an older one apk
    // rejects the option, the install falls back to the plain command, and the
    // job says so in a warning rather than reporting a step that changed
    // nothing as a success.
    findings.push({
      level: 'warning',
      label: 'Running the install again, including what is already present',
      detail:
        'Each package is unpacked again with `apk add --force-reinstall`, so a package whose files were damaged is repaired and not just re-recorded. That option arrived in OpenWrt 25.12.3; on an older router apk refuses it, the plain install runs instead, and the job says that all it could restore was anything genuinely missing.'
    })
  }

  findings.push({
    level: 'info',
    label: 'The router refreshes its package index first'
  })
  for (const group of wanted) {
    const already = caps[group.capability]
    for (const name of group.packages) {
      findings.push({
        level: 'pass',
        label: `${already ? 'Run the install again for' : 'Install'} ${name}`,
        detail: group.purpose
      })
    }
  }

  if (hasBlockingFinding(findings)) return { ok: false, findings }
  const plan: FrozenSetupPlan = Object.freeze({
    manager: caps.pkgManager,
    repair,
    groups: Object.freeze(wanted.map((group) => group.key)),
    packages: Object.freeze(packages)
  })
  return { ok: true, token: runtime.session.issue(values, plan), findings }
}
