// How big a reply is, in the units the thing that carries it counts in.
//
// One expression, and the reason it has a file of its own is that it had three
// homes and no owner. `bm/api/ubus.uc:832` measured a reply against ubus's
// message ceiling; `bm/model/paging.uc:345` measured a page against the paging
// budget; and the agent's dashboard measures its own payload against a per-tick
// budget before trimming rows off it. Three callers, one measurement, and the
// two that could not share it were the two the layer rules keep apart -
// `model -> api` is forbidden (§1.2, [B3]), so the api one could not be the
// owner, and a model may not be imported by api either. `lib` is the layer both
// of them are allowed to read, which is the whole of why this is here and not
// next to any of its callers. Recorded as O65 and closed at T36.
//
// WHAT IT IS NOT. It is not "the size on the wire". `%J` is ucode's own JSON
// writer, and ubus frames a blobmsg rather than a JSON document, so the number
// this returns is an estimate of a payload and not a frame length - which is
// exactly why every caller compares it against a budget it set well below the
// real ceiling rather than against the ceiling itself. The estimate is the same
// estimate in all three places, which is the property that matters: two budgets
// measured two ways would let a reply pass one gate and fail the next.

/**
 * The length of `value` written as JSON.
 *
 * Anything at all may be passed: `%J` renders a scalar, an array, an object or
 * `null` without complaint, so a caller never has to test a value before asking
 * how big it is.
 */
export function bytes(value) {
	return length(sprintf('%J', value));
};
