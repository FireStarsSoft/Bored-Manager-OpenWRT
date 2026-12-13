/**
 * The one import site for the generated contract.
 *
 * Every file in this folder except this one is written by
 * `scripts/gen-contract.mjs` from `packages/contract/*.json` - edit the
 * contract, not a `.gen.ts` file (see `packages/contract/README.md`). Three
 * objects, three pairs of `args`/`replies` files plus a shared `records` file
 * per object that carries one (`packages/contract/README.md` "records"), and
 * one `enums.gen.ts` for every enum union, its `_MEMBERS` array, and the
 * per-object paging/guard floors ("`guard` and `guardSince`", "`paging`").
 *
 * Re-exported as nine namespaces rather than flattened, because the three
 * objects' generated files declare names that collide (`Finding`, `InfoReply`,
 * and every inlined enum union) - flattening would make the last export win
 * and silently hide the other two. The enum unions, their `_MEMBERS` arrays
 * and the six floors have no such collision (`enums.json` is shared) and are
 * exported flat.
 *
 * `scripts/check-size.mjs`'s barrel rule means this file is the only legal
 * way for anything outside this folder to reach a generated type: a reach
 * past it - `import type { X } from '../agent/contract/bm-wanbind.replies.gen'`
 * - is a cross-folder import of a file rather than of the barrel, and the
 * gate refuses it.
 */
export * as AgentArgs from './bm-agent.args.gen'
export * as AgentRecords from './bm-agent.records.gen'
export * as AgentReplies from './bm-agent.replies.gen'
export * as WanbindArgs from './bm-wanbind.args.gen'
export * as WanbindRecords from './bm-wanbind.records.gen'
export * as WanbindReplies from './bm-wanbind.replies.gen'
export * as PppoeArgs from './bm-pppoe.args.gen'
export * as PppoeRecords from './bm-pppoe.records.gen'
export * as PppoeReplies from './bm-pppoe.replies.gen'
export * from './enums.gen'

/**
 * A reply narrowed to the keys a caller may read without an `undefined`
 * check, typed exactly as the contract has them.
 *
 * Every generated `*Reply` interface is all-optional by design: the contract
 * does not record which branch of a method contributes which key
 * (`packages/contract/README.md` "`reply`"), so the generator cannot mark any
 * of them required. A wrapper that only ever returns one branch's worth of
 * data - `bm.wanbind info` never answers without `settings`, say - uses
 * `Answer<InfoReply, 'settings' | ...>` to say so once, in the type, instead
 * of every reader re-deriving it from a comment.
 */
export type Answer<R, K extends keyof R> = R & { [P in K]-?: Exclude<R[P], undefined> }
