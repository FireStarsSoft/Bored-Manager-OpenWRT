/** Types for `fake-rpc.mjs` - the mock router a jsdom test drives through a stubbed `fetch`. */

export const NULL_SESSION: string
export const SESSION_IDLE_MS: number
export const MOCK_LOGIN: { username: string; password: string }
export const SCENARIOS: readonly string[]
export const SLOW_MS: number
export const EXPIRED_AFTER_MS: number

export type Answer = (
  args: Record<string, unknown>,
  context: { scenario: string; now: () => number; store: Record<string, unknown> }
) => Record<string, unknown>

export type FakeRouter = {
  handle(body: string | unknown): Promise<unknown>
  calls: Array<{ object: string; method: string; args: Record<string, unknown> }>
  sessions: Map<string, { username: string; createdAt: number; lastUsed: number }>
  /** This router's own mutable state, as the answers keep it (the guard, jobs). */
  store: Record<string, unknown>
  setScenario(name: string): void
  readonly scenario: string
}

export function createFakeRouter(options?: {
  answers?: Record<string, Answer>
  scenario?: string
  now?: () => number
  sleep?: (ms: number) => Promise<void>
  acl?: Set<string>
}): FakeRouter

export function loadContract(object: string): unknown
export function checkReplyAgainstContract(object: string, method: string, reply: unknown): void
