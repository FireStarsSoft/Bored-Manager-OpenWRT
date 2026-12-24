// The shape a refusal has, so that "the system did not answer" and "this tree
// declined to ask" are never the same value.
//
// §4's second convention: `null` means "not read", never "empty" - and **a
// policy refusal is never `null`**. A call the api layer declined to make (a
// netifd dump above `DUMP_MAX`, a page over the reply budget, an init verb
// outside a service's allowlist) answers `{ok:false, reason}` so the caller
// can tell the two apart. §6a fixes the envelope those reasons travel in:
//
//   read     rows + paging fields + `read`
//   write    `{ok:true, ..., guard:{...}}`
//            `{ok:false, reason, findings?[]}`
//   fence    `{ok:false, reason, internal:true}` - and only from `serve`'s
//            exception fence, which is why `internal()` is its own function
//            here rather than a flag any caller can pass
//
// No `Finding` type lives here. `findings[]` is carried through untouched as
// one of `extra`'s keys; its shape belongs to `bm.model.findings`, which
// arrives at T31 and which this file may not import (`lib -> lib` only).

// What a refusal says when the caller gave it nothing to say. A refusal with
// no reason is a bug in the caller, and it is one that has to stay visible:
// the alternative is a well-formed refusal that reads as though somebody
// decided something.
const NO_REASON = 'no-reason-given';

/** `extra`'s keys, copied into `out`. A non-object is nothing to copy. */
function fill(out, extra) {
	if (type(extra) != 'object')
		return out;

	for (let key in extra)
		out[key] = extra[key];

	return out;
}

/**
 * A success, plus whatever the caller is answering with.
 *
 * `extra` is filled in first and `ok` written after it, so a caller that
 * happens to carry an `ok` key of its own - a read-back of a section that has
 * one, most obviously - cannot turn a success into a refusal by accident.
 */
export function ok(extra) {
	let out = fill({}, extra);

	out.ok = true;

	return out;
};

/**
 * A refusal, whose `reason` always wins over a `reason` the payload brought -
 * `fill()` runs first and `out.reason` is written after it, exactly as `ok()`
 * writes its verdict last. (Key order in the answer is `extra`'s first; that is
 * immaterial to a ubus reply, and no caller may depend on it.)
 *
 * `reason` is a slug, not a sentence: `too-large`, `page-too-large`,
 * `not-allowed`. The sentence an operator reads is built by the view out of
 * the slug and the rest of the keys - `{ok:false, reason:'too-large', known,
 * max}` is §4.8's dump refusal, and the view needs `known` and `max` to say
 * anything useful about it.
 */
export function refusal(reason, extra) {
	let out = fill({}, extra);
	let said = (type(reason) == 'string') ? trim(reason) : '';

	out.ok = false;
	out.reason = length(said) ? said : NO_REASON;

	return out;
};

/**
 * The exception fence's answer, and nothing else's.
 *
 * `internal:true` tells a view that the daemon caught something it had no
 * sentence for, which is a different thing to render from a policy refusal -
 * and a different thing to page somebody about. §4.7 puts the only producer of
 * it in `api/ubus.serve`.
 */
export function internal(reason) {
	let out = refusal(reason, null);

	out.internal = true;

	return out;
};

/** Whether this is one of the envelopes above, answering yes. */
export function isOk(value) {
	return (type(value) == 'object' && value.ok === true);
};

/**
 * Whether this is a refusal - which is not the same as "not ok".
 *
 * A `null` is not a refusal: it is "the system did not answer", and treating
 * the two alike is the confusion this whole file exists to prevent.
 */
export function isRefusal(value) {
	return (type(value) == 'object' && value.ok === false);
};

/** The reason out of a refusal, or '' - so a caller may render it without
 * testing first. */
export function reasonOf(value) {
	if (type(value) != 'object' || type(value.reason) != 'string')
		return '';

	return value.reason;
};
