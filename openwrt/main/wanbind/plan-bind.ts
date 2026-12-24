/**
 * The create gate for one address on one WAN port.
 *
 * The other half of `plan.ts`, and the same contract: what needs no router to
 * decide is decided here, everything about the router's interfaces, zones,
 * priorities and tables is asked of the daemon and shown as it answered. Split
 * out of that file when it reached this folder's six-hundred-line limit.
 */
import { hasBlockingFinding, type ModuleCheckFinding, type ModuleCheckReport } from '@shared/check'
import { wanbindBindCheck, type WanbindBindSpec } from '../agent'
import { isSafeUciValue } from '../uci'
import { ipv4ToInt, isRecord, textField } from '../util'
import { findingsOf, makeId, notReady } from './plan-findings'
import { agentDeps } from './runtime'
import type { BindingRuntime } from './types'

/** Lower-cased colon form, which is the spelling the daemon answers in. */
const MAC_ADDRESS = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/

/**
 * The spelling every other surface accepts, made into the one the daemon uses.
 *
 * A MAC copied out of a Windows dialog is written with dashes, and that is what
 * most people paste. `bmwan bind`, LuCI and the daemon's own `bindableMac` all
 * read a dash as a colon; this form was the only surface that did not, so the
 * one place with a Save button refused an address the router would have taken -
 * and the release notes for 3.5.0 say in two places that this paste must work.
 */
function canonicalMac(typed: string): string {
  return typed.trim().replace(/-/g, ':').toLowerCase()
}

const BINDING_PREFIX = 'bmd_'

/**
 * The one-to-one bindings somebody wrote, as opposed to the seats an instance
 * handed out.
 *
 * The daemon reports both through `bindings` and tells them apart with
 * `source`, and the difference decides two things here: a name only has to be
 * unique among the sections a person can see and edit, and a seat on an address
 * is not a reason to refuse binding that address - taking a client off its
 * instance and pinning it is the whole point of the form.
 */
function manualBindings(runtime: BindingRuntime): ReadonlyArray<{
  id: string
  name: string
  targetKind: string
  label: string
  enabled?: boolean
  usable?: boolean
}> {
  return (runtime.cache.bindings?.bindings ?? []).filter((binding) => binding.source === 'manual')
}

/** Ask the router about a binding, fold its findings in, freeze the spec. */
async function checkBindWithDaemon(
  runtime: BindingRuntime,
  spec: WanbindBindSpec,
  values: Record<string, unknown>,
  local: ModuleCheckFinding[]
): Promise<ModuleCheckReport> {
  const reply = await wanbindBindCheck(agentDeps(runtime), spec)

  if (!reply.ok && !reply.data) {
    return {
      ok: false,
      findings: [
        ...local,
        {
          level: 'error',
          label: 'The router could not check this binding',
          detail: reply.error ?? 'It did not answer.'
        }
      ]
    }
  }

  const data = reply.data
  // `bind_check` answers only `ok` and `findings` - no `reason` - so there is
  // no separate sentence to fold in here (`bm-wanbind.replies.gen.ts`
  // `BindCheckReply`, generated from `packages/contract/bm.wanbind.json`).
  const findings = [...local, ...findingsOf(data ?? {})]

  const ok = data?.ok === true && !hasBlockingFinding(findings)
  if (!ok) return { ok: false, findings }

  return {
    ok: true,
    // The spec already carries its own id, so unlike an instance there is
    // nothing to wrap it in.
    token: runtime.bindSession.issue(values, Object.freeze({ ...spec })),
    findings
  }
}

/** The create gate for one address on one WAN port. */
export async function checkBind(
  runtime: BindingRuntime,
  raw: unknown
): Promise<ModuleCheckReport> {
  const refusal = notReady(runtime, 'binding')
  if (refusal) return refusal

  const values = isRecord(raw) ? raw : {}
  const findings: ModuleCheckFinding[] = []
  const held = manualBindings(runtime)

  const name = textField(values, 'name')
  if (!name || name.length > 80 || !isSafeUciValue(name)) {
    findings.push({
      level: 'error',
      label: 'Binding name must contain 1-80 characters on one line'
    })
  } else if (held.some((binding) => binding.name.toLowerCase() === name.toLowerCase())) {
    findings.push({ level: 'error', label: `A one-to-one binding named "${name}" already exists` })
  }

  const kindRaw = textField(values, 'targetKind').toLowerCase()
  const kind = kindRaw === 'mac' ? 'mac' : kindRaw === 'ip' ? 'ip' : ''
  if (!kind) {
    findings.push({
      level: 'error',
      label: 'Choose whether this binding names an IP address or a device MAC'
    })
  }

  const typed = textField(values, 'address')
  const address = kind === 'mac' ? canonicalMac(typed) : typed
  if (kind === 'ip' && ipv4ToInt(address) == null) {
    findings.push({
      level: 'error',
      label: 'The address must be an IPv4 address',
      detail: 'Write it in dotted form, for example 192.168.1.50.'
    })
  } else if (kind === 'mac' && !MAC_ADDRESS.test(address)) {
    findings.push({
      level: 'error',
      label: 'The MAC must be twelve hexadecimal digits',
      detail: 'For example 02:00:00:11:0b:97. Dashes are read as colons.'
    })
  } else if (kind) {
    // Two sections naming one target is two rules for one address, and only the
    // lower priority ever runs - so the second binding reads as created,
    // steers nothing, and the operator has no way to see which of the pair is
    // in force. The daemon refuses this too; refusing here means the sentence
    // names the binding that already has it.
    //
    // And only against a section that claims anything. The daemon's list carries
    // every `config direct` on the router, switched-off and reader-refused ones
    // included, and `readDirect` skips both when it decides who follows an
    // address - so counting them here made this check stricter than the write it
    // precedes: after pressing Disable on a binding, which this page's own hint
    // says frees the address, a create for that address was refused with a
    // sentence naming the section that had just been switched off, while the
    // daemon, LuCI and `bmwan` all accepted it.
    const owner = held.find(
      (binding) =>
        binding.enabled !== false &&
        binding.usable !== false &&
        binding.targetKind === kind &&
        binding.label.toLowerCase() === address.toLowerCase()
    )
    if (owner) {
      findings.push({
        level: 'error',
        label: `The one-to-one binding "${owner.name}" already follows ${address}`,
        detail:
          'Change that binding instead - its WAN port cannot be edited, so if it is the wrong one, delete it and create this one again.'
      })
    }
  }

  const wan = textField(values, 'wan')
  if (!wan) findings.push({ level: 'error', label: 'Choose the WAN port this address leaves by' })

  const whenDownRaw = textField(values, 'whenDown')
  if (whenDownRaw && whenDownRaw !== 'hold' && whenDownRaw !== 'fallback') {
    findings.push({
      level: 'error',
      label: 'Choose what happens to this address while its WAN is down'
    })
  }

  if (hasBlockingFinding(findings)) return { ok: false, findings }

  const id = makeId(
    BINDING_PREFIX,
    new Set((runtime.cache.bindings?.bindings ?? []).map((binding) => binding.id))
  )
  // Empty means "work it out", which is what the first option in the select
  // says and what the daemon does with an absent `lan`.
  const lan = textField(values, 'lan')
  const spec: WanbindBindSpec = {
    id,
    name,
    wan,
    ...(lan ? { lan } : {}),
    whenDown: whenDownRaw === 'fallback' ? 'fallback' : 'hold',
    ...(kind === 'mac' ? { mac: address } : { ip: address }),
    enabled: true
  }
  // `pref` and `table` are deliberately absent: the daemon allocates the first
  // from its own band and reads the second off netifd, and a number sent from
  // here would be this module deciding something it no longer owns.
  return checkBindWithDaemon(runtime, spec, values, findings)
}

