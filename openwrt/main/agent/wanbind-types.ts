/**
 * The shapes `bm.wanbind` answers with, and the ones it is asked in.
 *
 * From T70 these are aliases of the generated contract
 * (`openwrt/main/agent/contract/`), not hand-copied fields: every record and
 * reply of `bm.wanbind` lives in `bm-wanbind.records.gen.ts` and
 * `bm-wanbind.replies.gen.ts`, generated from `packages/contract/bm.wanbind.json`
 * (`packages/contract/README.md` "records", "`reply`"). This file keeps the
 * exported names so importers do not move, narrows each all-optional reply to
 * the keys this module actually relies on with `Answer` (`agent/contract/index.ts`),
 * and still hand-writes the handful of things that are not the daemon's to
 * describe: this module's own driven-version floors, and the app-side input
 * shapes a form composes before the daemon ever sees them.
 *
 * Two conventions ran through the hand-written version and still hold:
 *
 * **Field names are the daemon's own spelling.** The arguments are snake_case
 * because ubus type-checks a call against the template the daemon published, and
 * a key spelled the other way is not a weaker call - it is no call at all. The
 * replies are camelCase because that is what the daemon's ucode builds. Two
 * spellings in one file is uglier than one and is the truth.
 *
 * **An absent argument means "keep what the section has".** Every mutating verb
 * is create-and-edit in one, so an edit that says only which WAN an address
 * leaves by must not also be read as saying it has no name, sits behind no LAN
 * and holds when its WAN goes down. The wrappers in `wanbind-api.ts` therefore
 * omit a field rather than sending it empty, and there is deliberately no
 * spelling for "clear it" - a field is emptied at a router shell with `uci
 * delete`.
 */
import type { Answer, BindingState, FindingLevel, WanbindRecords, WanbindReplies } from './contract'

/**
 * The contract generation this module drives.
 *
 * 1 is packages 2.0.0 to 2.3.0: the daemon owned binding *instances* and the
 * module still wrote one-to-one bindings itself. 2 is 2.4.0, where it owns both
 * and this module writes no rule at all. The two cannot be mixed - see
 * `requirements.ts` for the sentence a router on the older contract gets. Not
 * generated: it is this module's own driven-version floor, not a fact
 * `bm.wanbind.json` states about the daemon.
 */
export const WANBIND_API = 2

/**
 * The contract whose `rules` verb takes `bands_only` and answers `outranking`.
 *
 * Not a minimum - the probe falls back to reading the rule table by shape. It is
 * how a surface tells "no binding daemon here" from "one that cannot answer this
 * question yet", which are two different sentences to put in front of a person.
 * Not generated, for the same reason as `WANBIND_API`.
 */
export const WANBIND_VERDICT_API = 3

export type WanbindSettings = WanbindRecords.Settings
export type WanbindBand = WanbindRecords.Band
export type WanbindFindingLevel = FindingLevel
export type WanbindFinding = WanbindRecords.Finding
export type WanbindInstanceConfig = WanbindRecords.InstanceConfig
export type WanbindInstanceState = WanbindRecords.InstanceState
export type WanbindNetlinkCounters = WanbindRecords.NetlinkCounters

export type WanbindInfo = Answer<
  WanbindReplies.InfoReply,
  | 'name'
  | 'release'
  | 'apiVersion'
  | 'enabled'
  | 'bindingsMaintained'
  | 'interval'
  | 'uptime'
  | 'settings'
  | 'instances'
  | 'configured'
  | 'core'
  | 'netlink'
>

/** No importer today - kept as an alias rather than dropped (T70 keeps API surface). */
export type WanbindStats = Answer<
  WanbindReplies.StatsReply,
  'rssKb' | 'uptime' | 'eventsHandled' | 'assigned' | 'released' | 'queueDepth' | 'lastPassMs' | 'netlink'
>

export type WanbindAssignment = WanbindRecords.Assignment
export type WanbindWaiting = WanbindRecords.WaitingRow

/** The empty string is a binding with no rule and therefore no state yet. */
export type WanbindBindingState = BindingState | ''

export type WanbindBinding = WanbindRecords.Binding

export type WanbindBindingsReply = Answer<
  WanbindReplies.BindingsReply,
  'bindings' | 'filtered' | 'counts' | 'band' | 'instances' | 'maintained'
>

export type WanbindVerdict = WanbindRecords.Verdict

export type WanbindLayoutReply = Answer<WanbindReplies.LayoutReply, 'ok' | 'interfaces' | 'stated'>

export type WanbindWan = WanbindRecords.Wan

export type WanbindWansReply = Answer<WanbindReplies.WansReply, 'ok' | 'wans' | 'carriers'>

/**
 * What `instance_check` and `instance_set` are given. `id` travels beside it.
 *
 * Hand-written, not generated: this is the app's own INPUT shape, which
 * `instanceArgs()` in `wanbind-api.ts` translates into the daemon's snake_case
 * arguments - the generated args type exists too, but types every enum-like
 * argument as `string` by the contract's rule (`packages/contract/README.md`
 * "`args`" - "an enum reaches an argument as a `\"string\"`"), which is not a
 * shape worth composing a form against.
 */
export interface WanbindInstanceSpec {
  name?: string
  lan: string
  carrier: string
  sticky?: boolean
  remap?: boolean
  range_from?: string
  range_to?: string
  clients_per_wan?: number
  enabled?: boolean
  /**
   * The three numbers a create leaves to the router.
   *
   * Sent only when this module is handing over an instance it wrote itself
   * before 3.4.0, where they are what the rules already standing were written
   * against - so sending them is what makes the daemon adopt those rules rather
   * than write a second set somewhere else and sweep the first a moment later.
   */
  rule_pref_base?: number
  catch_all_pref?: number
  catch_all_table?: number
  wan_warn_uptime?: number
  wan_error_grace?: number
  release_grace?: number
  raise_dhcp_limits?: boolean
}

export type WanbindInstanceCheckReply = Answer<
  WanbindReplies.InstanceCheckReply,
  'ok' | 'findings' | 'allocated' | 'scope' | 'pool' | 'moves'
>

export type WanbindInstanceSetReply = Answer<
  WanbindReplies.InstanceSetReply,
  'ok' | 'findings' | 'flushed' | 'prepared' | 'read' | 'verified' | 'unverified'
>

export type WanbindInstanceDeleteReply = Answer<
  WanbindReplies.InstanceDeleteReply,
  'ok' | 'id' | 'removed' | 'forwardings' | 'reason'
>

/**
 * What `bind` is given. One method for create and for update, because the
 * router is the source of truth: a module that lost track of what it wrote has
 * to converge on it rather than make a second binding for one address.
 *
 * Hand-written, not generated, for the same reason as `WanbindInstanceSpec`.
 */
export interface WanbindBindSpec {
  id: string
  name?: string
  ip?: string
  mac?: string
  wan: string
  lan?: string
  whenDown?: 'hold' | 'fallback'
  pref?: number
  table?: number
  enabled?: boolean
}

/**
 * `findings` dropped: the daemon's `bind` reply has never carried one (only
 * `bind_check` does) - a hand-mirror mistake T70's records draft caught, not a
 * field the contract removed.
 */
export type WanbindBindReply = Answer<WanbindReplies.BindReply, 'ok'>

export type WanbindCheckReply = Answer<WanbindReplies.BindCheckReply, 'ok' | 'findings'>

/**
 * What `bind_many` answers: one row per spec, in the order they were sent.
 *
 * `pref` and `table` are what the daemon stamped the section with, which for a
 * handover is what the rule already standing was written at - the caller sent
 * them and the daemon adopting them is the whole point of the call.
 */
export type WanbindBindManyReply = Answer<
  WanbindReplies.BindManyReply,
  'ok' | 'written' | 'refused' | 'results'
>

/** What `unbind_many` answers: one row per id, whether or not it went. */
export type WanbindUnbindManyReply = Answer<
  WanbindReplies.UnbindManyReply,
  'ok' | 'removed' | 'results'
>

export type WanbindUnbindReply = Answer<
  WanbindReplies.UnbindReply,
  'ok' | 'id' | 'removed' | 'swept' | 'reason'
>
