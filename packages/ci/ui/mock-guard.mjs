// mock-guard.mjs - the mock router's commit-confirm guard (T76, the guard bar):
// `guard_status`, `guard_confirm`, `guard_cancel`, and `armGuard`, which the
// writes that arm it (T77 on) and the tests call. Kept apart from
// mock-answers.mjs so the answer modules that arm it import it without a cycle.

/**
 * Arms the mock's guard, the way a write with `guard: 'arm'` would - for a
 * test, and for the pages that write (T77 on). `store` is the router's own.
 */
export function armGuard(store, { now = Date.now(), seconds = 300, snapshot = 'guard-1726740000', reason = 'Asked for by hand' } = {}) {
  store.guard = { armed: true, snapshot, reason, armedAt: now, deadline: now + seconds * 1000 }
}

/** `bm.agent guard_status` - nothing armed until a write arms it; `remaining` from the router's own clock. */
export function guardStatus(_args, { now, store }) {
  const guard = store.guard
  if (!guard?.armed) return { armed: false }
  return {
    armed: true,
    snapshot: guard.snapshot,
    reason: guard.reason,
    armedAt: Math.floor(guard.armedAt / 1000),
    deadline: Math.floor(guard.deadline / 1000),
    remaining: Math.max(0, Math.round((guard.deadline - now()) / 1000))
  }
}

/** `bm.agent guard_confirm` - keeps the change; with nothing armed, the daemon's refusal. */
export function guardConfirm(_args, { store }) {
  const guard = store.guard
  if (!guard?.armed) return { ok: false, reason: 'No change is waiting to be confirmed.' }
  store.guard = { armed: false }
  return { ok: true, snapshot: guard.snapshot }
}

/** `bm.agent guard_cancel` - puts the snapshot back now. */
export function guardCancel(_args, { store }) {
  const guard = store.guard
  if (!guard?.armed) return { ok: false, reason: 'No change is waiting to be confirmed.' }
  store.guard = { armed: false }
  return { ok: true, snapshot: guard.snapshot, restored: ['bm_wanbind', 'network'] }
}
