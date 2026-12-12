/**
 * The oldest router packages this module drives, and the one way releases are
 * compared.
 *
 * Both used to live in `probe/`, which is the natural home for the readiness
 * verdict that reads them - until T85 gave `agent/install.ts` a reason to ask
 * the same question about the set this build PINS, before any router has been
 * read at all. `agent/` ranks `shared` and `probe/` ranks above it
 * (`openwrt/README.md#Code map`: runtime > domains > probe > shared), so the
 * import ran the wrong way across the map and `check-size` refused it. The
 * fact itself is not probe material: it is a fact about this module, needed by
 * the layer that installs packages as much as by the layer that judges a
 * router, so it belongs at the floor where both can reach it.
 *
 * Moving it also ended a duplicate. `agent/tune.ts agentAtLeast` carried its
 * own copy of the comparison loop, character for character, and a floor with
 * two implementations is one bad edit away from two answers.
 */

/**
 * R17: module 3.7.0 manages routers carrying packages 2.6.0 or newer.
 *
 * Below it a router is refused with one readiness row naming the update,
 * however new its `apiVersion` happens to read: 3.7.0 talks to the router only
 * over `bm.agent`'s ubus objects, and a release older than this one is the
 * newest generation that still answered the SSH road this module no longer
 * has. Compared part by part in `judgeAgent`, and against this build's own
 * pinned set in `agent/install.ts` - an unparseable release reads as older,
 * because "cannot tell" must never wave a router through the floor rather
 * than naming it.
 */
export const MIN_AGENT_RELEASE = '2.6.0'

/**
 * Whether `release` is at least `minimum`, part by part.
 *
 * An unparseable part reads as older, because "cannot tell" must never wave a
 * router - or a pinned package set - through a floor rather than naming it.
 * Only as many parts as `minimum` names are compared, so a longer `release`
 * is not penalised for carrying one.
 */
export function releaseAtLeast(release: string, minimum: string): boolean {
  const left = release.split('.')
  const right = minimum.split('.')
  for (let index = 0; index < right.length; index++) {
    const have = Number.parseInt(left[index] ?? '', 10)
    const need = Number.parseInt(right[index] ?? '0', 10)
    if (!Number.isFinite(have)) return false
    if (have > need) return true
    if (have < need) return false
  }
  return true
}
