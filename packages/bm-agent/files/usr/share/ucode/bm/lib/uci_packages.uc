// The six UCI packages this project reads and writes, written once.
//
// One list, two layers, and the reason it has a file of its own is the same
// reason `bm/lib/size.uc` has one: it had two homes and no owner.
// `bm/api/uci_text.uc:174` kept it private as the allowlist a package name is
// checked against before `uci export`/`uci import` is asked for an argv;
// `bm/agent/model/snapshot_meta.uc:60` kept its own copy as the list a
// snapshot COVERS. `api -> model` is forbidden and so is `model -> api`
// (§1.2, [B3]), so neither could be the owner. `lib` is the layer both are
// allowed to read, and that is the whole of why this is here rather than
// beside either caller. Recorded as O78 and closed at T38.
//
// WHAT WENT WRONG WHILE THERE WERE TWO. The failure is not hypothetical and
// it is not symmetric. `bm/agent/ctl/snapshot.uc`'s `take()` walks the model's
// list and hands each name to `api/uci_text.exportPackage`, which checks it
// against the api's list - so a name present in one and absent from the other
// does not produce a smaller snapshot, it produces a REFUSED one: T37 made a
// refusal from any package fail the whole take, and the guard snapshot armed
// before every write goes through the same door. Two lists that agree today
// and are edited by two tasks is the shape that ends with a router that
// cannot snapshot anything.
//
// PRIVATE ARRAY, COPIES OUT, AND `known()` READS NEITHER COPY. ucode has no
// `freeze` - naming it is `Reference error: access to undeclared variable
// freeze` under the `-S` every check here runs with (`api/shell_argv.uc:
// 13-16` proves it in this tree) - and `const` binds the NAME, not the array.
// An exported array is therefore an allowlist any module in the process can
// grow: `push(uciPackages.PACKAGES, 'wireless')` from anywhere would make
// `known('wireless')` true in every importer at once. Both callers had
// already been repaired to this shape for exactly that reason
// (`api/uci_text.uc:24-32`, `agent/model/snapshot_meta.uc:61-73`); the shape
// moves here with the list so there is one place to read it.
//
// WHAT THIS FILE IS NOT. It is not "every UCI package on the router" and it
// is not a capability. It is the closed set this project is willing to touch:
// everything it writes to, plus the three of the router's own that it
// changes. Anything else belongs to somebody else and is left strictly alone -
// a restore that also put back a wireless password would be a surprise nobody
// asked for (`bm/snapshot.uc:25-33`, the 2.5.0 body).

// PRIVATE. Read it through `packages()` or ask `known()`; see the header.
const NAMES = [ 'network', 'firewall', 'dhcp', 'bm_agent', 'bm_pppoe', 'bm_wanbind' ];

/**
 * The six names, freshly copied per call.
 *
 * A caller may sort the result, push to it or empty it; the next call answers
 * the six again and `known()` below never reads what came back. A `const`
 * copy built once at load would not do: it can be pushed into exactly once
 * and every walk after that reads the poisoned array.
 */
export function packages() {
	return [ ...NAMES ];
};

/**
 * Whether `name` is a UCI package this project will read or write.
 *
 * `x in array` is membership in this dialect, and a non-string is answered
 * `false` rather than compared - a caller handing this `null` gets "no", not
 * a raise.
 */
export function known(name) {
	return type(name) == 'string' && (name in NAMES);
};

/**
 * How many there are, without handing out a copy to count.
 *
 * Here because both callers' headers quote the number in prose ("its OWN
 * six-name allowlist", "the six names") and a list that grows should not
 * leave two comments claiming six. Nothing in the shipped tree branches on
 * it; the probe does.
 */
export function count() {
	return length(NAMES);
};
