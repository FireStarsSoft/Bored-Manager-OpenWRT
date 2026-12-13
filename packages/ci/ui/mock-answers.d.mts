import type { Answer } from './fake-rpc.mjs'

/** The mock router's answers, one per `ui:true` method - see `mock-answers.mjs`. */
export const answers: Record<string, Answer>

/** Arms the mock's commit-confirm guard in `store`, as a write with `guard: 'arm'` would. */
export function armGuard(
  store: Record<string, unknown>,
  options?: { now?: number; seconds?: number; snapshot?: string; reason?: string }
): void
