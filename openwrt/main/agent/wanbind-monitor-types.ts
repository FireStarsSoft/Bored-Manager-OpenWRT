/**
 * What the rule monitor answers with.
 *
 * Split from `wanbind-types.ts` because it is a different question: everything
 * there describes what this router is configured to do, and everything here
 * describes what its kernel is actually holding and what the daemon makes of
 * each rule in it. The monitor's whole vocabulary travels together, so `scan/`
 * can name a row or a table by indexing the reply rather than importing five
 * types that could drift apart.
 *
 * From T70 these are aliases of the generated contract
 * (`openwrt/main/agent/contract/`) - see the header of `wanbind-types.ts` for
 * why, and `agent/contract/index.ts` for `Answer`.
 */
import type { Answer, RuleOwner, WanbindRecords, WanbindReplies } from './contract'

export type WanbindRuleOwner = RuleOwner

/**
 * One row of the monitor: a rule on the router, and why it is there.
 *
 * `reason` is the whole feature. Anybody can list `ip rule show`; what somebody
 * looking at a router actually needs is a sentence saying why *this* address is
 * not on the default connection, built from what the router says rather than
 * from what any surface assumes.
 */
export type WanbindRuleRow = WanbindRecords.Rule

export type WanbindTableRow = WanbindRecords.Table

export type WanbindRulesReply = Answer<
  WanbindReplies.RulesReply,
  'ok' | 'read' | 'count' | 'capped' | 'limit' | 'rules' | 'bands' | 'main' | 'tables'
>

/**
 * One rule and its sentence, which the list above no longer carries per row.
 *
 * `rule` stays optional even here: it is only ever sent alongside `found:
 * true`, and an `Answer` key promises presence, not a value that a sibling flag
 * still has to gate.
 */
export type WanbindRuleExplainReply = Answer<WanbindReplies.RuleExplainReply, 'ok' | 'read' | 'found'>

/** Who is waiting for a WAN, what they are waiting on, and how many there are. */
export type WanbindWaitingReply = Answer<WanbindReplies.WaitingReply, 'waiting'>

/** What the kernel is holding against what the last pass decided it should. */
export type WanbindVerifyReply = Answer<
  WanbindReplies.VerifyReply,
  'ok' | 'read' | 'checked' | 'present' | 'missing' | 'extra'
>
