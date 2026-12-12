// Everything `bmwan` writes that is not one verb's own table, so `cli.uc`,
// `cli_instance.uc`, `cli_bind.uc`, `cli_seats.uc` and `cli_rules.uc` stay
// lists of commands rather than walls of printing.
//
// PORTED FROM `packages/bm-wanbind/files/usr/share/bm/bmwan.uc` (2.5.0, 2177
// lines, read in full). Every format string below is that file's, byte for
// byte, including the column widths - a table a person has learned to read is
// a contract as much as a reply key is, and T64 moves it rather than rewrites
// it.
//
// EVERY BYTE GOES THROUGH `io.out`/`io.err`, never through the bare
// `print`/`warn` builtins, so a probe supplying its own `io` sees exactly what
// a terminal would and nothing else.
//
// `printFindings` RETURNS THE ERROR COUNT, which is 2.5.0's own shape
// (`printFindings()` there is also `errors()`'s only caller) and not every
// package's: `bm/pppoe/view/cli_print.uc`'s own `printFindings` prints and
// answers nothing, because nothing in that CLI needed the count back. Here
// `bind --check`, `instance check` and the rest all read it to decide their
// exit code, so the porter kept the return rather than dropping it to match a
// neighbour that never needed it.
//
// `printPage` IS THE ONE FUNCTION T64 ADDS. Every list `bmwan` prints -
// `list`, `waiting`, `wans`, `layout`, `bindings`, `rules`, `events` - grew a
// paging envelope on the wire at T64 (the paging legacy rule: a request that asks
// for none of `offset`/`limit`/`filter`/`sort` is answered exactly as before,
// so this footer is printed only when the caller actually typed one of those
// flags - `ctx.pagingTyped()` at the call site - or when the reply says it
// capped a default window on its own). `filteredCount` stands in for `total`
// wherever the reply carries one, because a filtered request's "how many rows
// in total" and "how many matched" are two different numbers and the row
// count on screen has to agree with the one that follows "of".

/** `%J` and nothing else, which is what every `--json` road answers. */
export function asJson(io, value) {
	io.out(sprintf('%J\n', value));
};

/**
 * `1690000000` as something a person can read without doing arithmetic. Not a
 * locale-aware date: this runs on a router whose clock may not have been set
 * since it booted, and an elapsed time is honest about that in a way a
 * confidently wrong timestamp is not.
 */
export function ago(at) {
	if (type(at) != 'int' || at <= 0)
		return 'unknown';

	let delta = time() - at;

	if (delta < 0)
		return 'in the future (check the router clock)';
	if (delta < 90)
		return sprintf('%ds ago', delta);
	if (delta < 5400)
		return sprintf('%dm ago', delta / 60);
	if (delta < 172800)
		return sprintf('%dh ago', delta / 3600);

	return sprintf('%dd ago', delta / 86400);
};

/** A list the daemon may not have sent, so that every loop over one is one
 * line. */
export function arrayOr(value) {
	return (type(value) == 'array') ? value : [];
};

/**
 * A number the daemon may not have sent.
 *
 * A gap prints as a gap rather than as zero, because zero is an answer here
 * and a wrong one: "0 events handled" reads as a daemon sitting idle, and what
 * it would actually mean is a reply this CLI could not find the figure in.
 */
export function figure(value) {
	return (type(value) == 'int') ? sprintf('%d', value) : '-';
};

/** `clients_per_wan` as a column: 1, a number, or the word for 0. */
export function perWan(limit) {
	if (type(limit) != 'int')
		return '1';
	if (limit == 0)
		return 'no limit';

	return sprintf('%d', limit);
};

/** How many findings are the kind that stop a write. */
export function errors(findings) {
	let bad = 0;

	for (let one in arrayOr(findings)) {
		if (one.level == 'error')
			bad++;
	}

	return bad;
};

/**
 * The findings of a check, in the shape 2.5.0 printed them.
 *
 * Level first because it is what the eye needs first - three of these are
 * information and one of them is why nothing will be written - and the detail
 * below the label because the detail is a sentence and the label is a
 * heading. Returns the error count, which is what a `--check` road's exit code
 * is built from.
 */
export function printFindings(io, findings) {
	for (let one in arrayOr(findings)) {
		io.out(sprintf('  %-8s %s\n', (type(one.level) == 'string') ? uc(one.level) : 'NOTE', one.label));
		if (length(one.detail))
			io.out(sprintf('           %s\n', one.detail));
	}

	return errors(findings);
};

/**
 * Rules this daemon wrote and could not find again a moment later.
 *
 * Reported wherever there is room for it, because it is the one number that
 * explains the thing that otherwise cannot be explained: every row says
 * bound, the daemon says it wrote the rule, and the address leaves by the
 * wrong WAN. The counter is under `netlink` in the answers that carry it and
 * under `core` in the ones that do not, and either being non-zero is the same
 * news.
 */
export function unverified(result) {
	let counters = (type(result.netlink) == 'object') ? result.netlink : result.core;

	if (type(counters) != 'object' || type(counters.unverified) != 'int' || !counters.unverified)
		return 0;

	return counters.unverified;
};

/**
 * The footer every paged list prints once it has shown its rows: which of how
 * many, and how many there were before `--filter` narrowed them.
 *
 * `rowsKey` names the reply's own row array (`'bindings'`, `'rules'`, ...) so
 * one function serves every list rather than one copy per verb. Answers
 * nothing - no return value a caller has to check - when `result` carries
 * neither `total` nor `filteredCount`: that is the legacy road, and a
 * request that never asked for paging prints no paging footer.
 */
export function printPage(io, result, rowsKey) {
	let rows = arrayOr(result[rowsKey]);
	let total = (type(result.filteredCount) == 'int') ? result.filteredCount : result.total;

	if (type(total) != 'int')
		return;

	let from = (type(result.offset) == 'int') ? result.offset : 0;

	io.out(length(rows)
		? sprintf('\nshowing %d-%d of %d\n', from + 1, from + length(rows), total)
		: sprintf('\nshowing none of %d\n', total));

	if (type(result.filteredCount) == 'int' && type(result.total) == 'int' && result.filteredCount != result.total)
		io.out(sprintf('%d before --filter\n', result.total));
};
