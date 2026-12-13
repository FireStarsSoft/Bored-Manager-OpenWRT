/**
 * Reading a whole list off a daemon that answers one page at a time.
 *
 * Every list verb on the three objects is windowed from the release that gave
 * it `paging` - and the window is not large. `bm.agent devices` caps at 500
 * rows, `bm.pppoe sessions` at 500, and a router with a five-thousand-session
 * pool under four binding instances has more than that of nearly everything.
 * Asking once and rendering what came back is how a table shows the first five
 * hundred rows with a total above it saying 5,000 and no way to reach the rest;
 * the app's own page vocabulary has no paged table to hand the job to (R7), so
 * the module walks the pages itself and hands the surface one list.
 *
 * THREE STATES, NOT TWO, and `pagingOf` in `client.ts` is what tells them
 * apart:
 *
 *   pages           the installed package is at or above its object's
 *                   `pagingSince`, so `limit` and `offset` both mean something
 *   declaredBefore  it is below that floor and still takes one or both keys,
 *                   because they predate the paging contract (`bm.wanbind
 *                   waiting` and `rules`, `bm.pppoe sessions`) - the walk works
 *                   there too, inside whatever legacy window the daemon keeps
 *   neither         it is below the floor and the keys do not exist on it. One
 *                   call, no window, and the answer IS the whole list: those
 *                   verbs were unbounded before they were paged
 *
 * The third case is why this cannot simply always send `limit`. ubus refuses
 * the WHOLE call for an argument a method's template does not declare
 * (`ucode-src/lib/ubus.c:1440-1502`), so a walk that guessed would not read a
 * short list, it would read nothing at all - and on the older package, which is
 * the one whose user is least able to say what went wrong.
 */
import { objectCall, pagingOf, type AgentDeps } from './client'

/**
 * Rows per page.
 *
 * 500 and not the per-verb maximum, because three of the seven cap there and
 * a caller that asked for more would be refused by the two that do not. It is
 * also the number the reply budget was sized against: a page over 512 KB is
 * refused with a `limitHint` rather than truncated, and 500 rows of the widest
 * row shape in the contract sits inside it.
 */
export const PAGE_LIMIT = 500

/**
 * How many pages one walk may ask for.
 *
 * A bound rather than a budget: the loop already stops on an empty page and on
 * reaching the router's own total, and this is what stands between a daemon
 * that miscounts and a module that asks it the same question for ever. Ten
 * pages is five thousand rows, which is the largest router this release is
 * designed for - and a walk that hits the bound says so through `capped`
 * rather than quietly returning a short list.
 */
export const MAX_PAGES = 10

export interface PageWalk<Row, Reply> {
  /**
   * Every page asked for came back. False leaves `error` set and `rows`
   * holding whatever arrived before the walk stopped - the same two-field
   * shape `AgentCallResult` has, so a caller can put a walk and a plain call
   * through one "which of these failed first" helper.
   */
  ok: boolean
  rows: Row[]
  /**
   * The router's own total for the list, or however many rows arrived when it
   * did not say - which is every pre-paging daemon, where the one reply was
   * the whole list.
   */
  total: number
  /** Rows the walk did not read: it stopped at `MAX_PAGES` with more to come. */
  capped: boolean
  pages: number
  /**
   * The FIRST page's reply, for everything in it that is not the row list.
   *
   * First and not last, because those fields describe the router rather than
   * the page - `bindings` carries its counts and its priority bands, `wans`
   * carries the carrier list - and a reader wants them from the same moment as
   * the rows it is showing. `total` above is the exception and comes from the
   * last page read: a list that grew while it was being walked is better
   * judged against a number taken after the growth than before it.
   */
  first: Reply | null
  /** Why the walk stopped early, or null. Rows read before it are kept. */
  error: string | null
}

export interface WalkOptions {
  limit?: number
  maxPages?: number
  timeoutMs?: number
}

/**
 * Walk one verb's pages and return every row.
 *
 * `read` is how a caller says where the rows are in its own reply shape, and
 * what the daemon called the total: the seven paged verbs each name their list
 * after themselves (`assignments`, `bindings`, `devices`), so there is no key
 * this side could guess.
 *
 * A page that fails ends the walk with whatever was read before it, never with
 * an exception and never with an empty list presented as an answer: a caller
 * that got four pages of five and a sentence saying why can show four pages and
 * the sentence, which is more than the router said a moment ago.
 */
export async function walkPages<Row, Reply extends object>(
  deps: AgentDeps,
  object: string,
  method: string,
  args: Record<string, unknown>,
  read: (reply: Reply) => { rows?: readonly Row[]; total?: unknown },
  options: WalkOptions = {}
): Promise<PageWalk<Row, Reply>> {
  const window = pagingOf(deps.capability(), object, method)
  const limit = Math.max(1, Math.trunc(options.limit ?? PAGE_LIMIT))
  const maxPages = Math.max(1, Math.trunc(options.maxPages ?? MAX_PAGES))

  const out: PageWalk<Row, Reply> = {
    ok: true,
    rows: [],
    total: 0,
    capped: false,
    pages: 0,
    first: null,
    error: null
  }

  let offset = 0
  let known: number | null = null

  while (out.pages < maxPages) {
    const page: Record<string, unknown> = { ...args }
    if (window.sendLimit) page.limit = limit
    // Not on the first call even where it is allowed: a daemon that takes
    // `offset` and not `limit` is answering out of its own legacy window, and
    // sending a zero it would have used anyway is one more key on the wire.
    if (window.sendOffset && offset > 0) page.offset = offset

    const reply = await objectCall<Reply>(deps, object, method, page, options.timeoutMs)
    if (!reply.ok || !reply.data) {
      out.ok = false
      out.error = reply.error ?? `The agent refused ${method}.`
      break
    }

    const said = read(reply.data)
    const rows = said.rows ?? []
    if (out.first === null) out.first = reply.data
    out.pages += 1
    out.rows.push(...rows)
    if (typeof said.total === 'number' && said.total >= 0) known = Math.trunc(said.total)

    // A page that came back empty ends the walk whatever the total says. The
    // alternative is asking the same offset until `maxPages` runs out, which is
    // what a daemon whose total disagrees with its own list would cause.
    if (rows.length === 0) break
    // No total, one page. Every paged verb in the contract answers with one, so
    // a reply without it is a daemon that is not paging at all - the legacy,
    // unbounded shape, where the single reply IS the list. Walking on would ask
    // the same question until `maxPages` ran out and return the same rows ten
    // times over, which is how a two-row pool became a twenty-row one.
    if (known === null) break
    // Nothing to advance with: this verb takes no `offset` on this router, so
    // the one reply is all there is. It is also all there was - the verbs
    // without `offset` were unbounded before they were paged.
    if (!window.sendOffset) break

    offset += rows.length
    if (known !== null && offset >= known) break
  }

  out.total = known ?? out.rows.length
  out.capped = out.error === null && known !== null && out.rows.length < known
  return out
}
