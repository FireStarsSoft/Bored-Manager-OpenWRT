/**
 * What both check gates need from each other, and nothing either of them owns.
 *
 * `plan.ts` gates an instance and `plan-bind.ts` gates a one-to-one binding.
 * They share four things and no behaviour: how a section name is made, how the
 * daemon's own findings are re-read, and the one refusal that comes before
 * either gate does any work. Split out when `plan.ts` reached the six hundred
 * lines this folder allows - by behaviour, which is the rule here, rather than
 * by cutting the comments that say why any of it is the way it is.
 */
import type { ModuleCheckFinding, ModuleCheckReport } from '@shared/check'
import { failedCheck } from '@shared/check'
import { daemonProblem, daemonReady } from './runtime'
import type { BindingRuntime } from './types'

/**
 * An id becomes a UCI section name, and UCI section names hold only letters,
 * digits and underscores. Nothing composes one from anything a person typed -
 * both are generated below - so this is a guard against a future caller rather
 * than against the forms, and it refuses rather than repairing: an id quietly
 * rewritten would name a section this module could never find again.
 */
const SECTION_ID = /^[A-Za-z0-9_]{1,32}$/

/**
 * A section name nothing on this router is using.
 *
 * Random rather than counted, because the counter would have to live somewhere
 * and the only durable place left on this side is the event ring. Six base36
 * characters against a list the router just gave us is enough; the date-stamped
 * fallback exists so that a router answering with a list of every possible id
 * ends in a section name rather than in a loop.
 */
export function makeId(prefix: string, taken: ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 50; attempt++) {
    const id = `${prefix}${Math.random().toString(36).slice(2, 8)}`
    // `Math.random()` occasionally produces a short base36 expansion, and an id
    // of four characters is still unique - it is just not the shape the rest of
    // the module recognises at a glance.
    if (id.length === prefix.length + 6 && SECTION_ID.test(id) && !taken.has(id)) return id
  }
  return `${prefix}${Date.now().toString(36).slice(-6)}`
}

/**
 * A daemon finding as a report reads it.
 *
 * The daemon labels its findings with the field they are about - `lan`, `wan`,
 * `pref` - because `bmwan` and LuCI print the label and then the sentence. This
 * report shows the label as the headline, so those arrived as findings titled
 * literally "lan" with the whole explanation folded underneath.
 *
 * So a label that is plainly a field key is dropped in favour of the first
 * sentence of its own detail. A finding whose label is already prose - every one
 * this module writes itself - is left exactly as it is.
 */
const FIELD_LABEL = /^[a-z][a-z_]*$/

export function headline(label: string, detail: string): { label: string; detail?: string } {
  if (!FIELD_LABEL.test(label) || !detail) return { label, ...(detail ? { detail } : {}) }
  const stop = detail.search(/[.;] /)
  if (stop < 0) return { label: detail }
  return { label: detail.slice(0, stop + 1).trim(), detail: detail.slice(stop + 2).trim() }
}

/**
 * The daemon's findings, as the check report's own.
 *
 * Re-read defensively rather than trusted: this arrives as parsed JSON from a
 * router, and a finding with no label would render as an empty row that the
 * operator has no way to interpret. The four levels are spelled the same on
 * both sides, so anything else becomes `info` rather than being dropped - a
 * sentence the router wanted said is worth more than its severity.
 */
export function findingsOf(reply: { findings?: unknown }): ModuleCheckFinding[] {
  if (!Array.isArray(reply.findings)) return []
  return reply.findings
    .filter(
      (entry): entry is { level: string; label: string; detail?: string } =>
        typeof entry === 'object' &&
        entry !== null &&
        typeof (entry as { label?: unknown }).label === 'string'
    )
    .map((entry) => ({
      level:
        entry.level === 'error' || entry.level === 'warning' || entry.level === 'pass'
          ? entry.level
          : 'info',
      ...headline(entry.label, typeof entry.detail === 'string' ? entry.detail : '')
    }))
}

/**
 * The two things that must be true before either gate does any work.
 *
 * The daemon gate is here as well as in the requirement table because a check
 * that got past it would issue a token for a router with nothing to apply it
 * to, and the apply would fail with whatever a call to a missing ubus object
 * sounds like. The sentence under the headline is `bindingDaemonProblem`'s own
 * and is never reworded here: an operator who reads one wording on this form
 * and another on the readiness card is reading about the same router.
 */
export function notReady(runtime: BindingRuntime, what: 'instance' | 'binding'): ModuleCheckReport | null {
  if (!runtime.ctx.connected) {
    return failedCheck('The router is not connected', 'Connect the machine entry and try again.')
  }
  if (!daemonReady(runtime)) {
    return failedCheck(
      what === 'instance'
        ? 'This router cannot be given a WAN Binding instance'
        : 'This router cannot be given a one-to-one binding',
      daemonProblem(runtime)
    )
  }
  return null
}

// -------------------------------------------------------------------- instance
