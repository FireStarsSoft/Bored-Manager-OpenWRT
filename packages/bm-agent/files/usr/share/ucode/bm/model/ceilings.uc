// The two numbers that say how much one pool, and one router, are expected to
// carry - and the only place either of them is written.
//
// Both are judgements about load rather than facts read off a router, which is
// why they are model and not api ([B3]), and both are needed by two packages at
// once, which is why they are in the shared `bm/model/` rather than in either
// daemon's own:
//
//   FLOW_OFFLOAD_THRESHOLD  `bm/facts.uc:104` and
//                           `bm/pppoe/config.uc:55` both wrote `= 64`, with
//                           two paragraphs of the same argument above them.
//   MEMBER_MAX              `bm/pppoe/config.uc:39`, `bm/pppoe/service.uc:61`
//                           and `bm/capacity.uc:79` wrote `500` three times -
//                           and the capacity one names `bm/pppoe/config.uc` as
//                           its source in the reply, so the report told anybody
//                           reading it that this number was somebody else's
//                           while holding its own copy.
//
// `bm/facts.uc:31` said in as many words that T31 was where these landed. T31
// took `WAN_TABLE_BASE_DEFAULT`, `WAN_TABLE_SPAN` and `POOL_TABLE_SPAN` off the
// same list and left these two, and T35's constants grep did not catch it
// because that grep searched for the twelve names section 11 named. They land
// here at T36 - before `agent/model/capacity_constants.uc` can become a fourth
// spelling of MEMBER_MAX, which is what porting the CONSTANTS table verbatim
// would have made it.
//
// Nothing else belongs in this file. A number that only one daemon reads is
// that daemon's own model; a number read off a router is `api`; and a number
// about numbering - a band base, a table window - is `bm/model/bands.uc` or
// `bm/model/tables.uc` next door.

/**
 * The session or binding count above which fw4 flow offload stops being a
 * nicety.
 *
 * Without a flowtable the kernel walks the whole policy list for every packet.
 * At a handful of sessions that is free; at five hundred it is what caps the
 * router, and it caps it in a way that looks like the ISP being slow rather
 * than like a setting nobody turned on.
 *
 * A threshold rather than a measurement, and marked as one wherever it is used
 * (`source: 'heuristic'`, `calibrated: false` in the capacity constants).
 * Offload also only bypasses *established* flows: the first packet of every
 * connection still walks the list, so a router doing mostly short connections
 * is slower than this number suggests.
 */
export const FLOW_OFFLOAD_THRESHOLD = 64;

/**
 * How many members one pool may have before the fan-out is the problem rather
 * than the dialling.
 *
 * A ceiling in code, not an estimate: `bm/pppoe/config.uc` refuses a pool that
 * lists more, and the capacity report divides a wanted session count by this to
 * say how many pools a router needs.
 */
export const MEMBER_MAX = 500;
