// Picker projections are formed before paging, so ineligible rows and the
// automatic LAN choice count correctly even after a search or page change.
import * as info from 'bm.wanbind.ctl.info';
import { normalize, window, guard } from 'bm.model.paging';
import { matchText as match } from 'bm.lib.pattern';

/** Search and sort the eligible choices before returning a bounded window. */
export const PAGE = { rows: 'options', default: 50, max: 500,
	filterFields: [ 'value', 'label' ], sortKeys: [ 'value', 'label' ] };

function text(value) { return type(value) == 'string' ? value : ''; }

function carrierAllowed(name) {
	if (!length(name) || length(name) > 15) return false;
	let parts = split(name, '.');
	if (!match(parts[0], /^[A-Za-z0-9_][A-Za-z0-9_-]*$/)) return false;
	for (let i = 1; i < length(parts); i++) if (!match(parts[i], /^[0-9]{1,4}$/)) return false;
	return !match(parts[0], /^(lo$|pppoe-|ifb|tun|tap|wg|veth|docker|incus)/i) &&
		(length(parts) > 1 || !match(parts[0], /^br-/i));
}

/** Project WAN/LAN/carrier labels with the source's read/audit state preserved. */
export function choices(args) {
	let opts = type(args) == 'object' ? args : {};
	let kind = text(opts.kind);
	let lan = kind == 'lan-ifaces' || kind == 'binding-lans';
	if (!lan && kind != 'wan-ports' && kind != 'binding-carriers')
		return { ok: false, reason: 'unknown option source', options: [] };
	let source = lan ? info.interfaces({}, true) : info.wanList({}, true);
	if (source.ok !== true) return { ...source, options: [] };
	let rows = [];
	if (kind == 'binding-lans') push(rows, { value: '', label: 'Let the router work it out', rank: -1 });
	if (kind == 'binding-carriers') {
		for (let row in source.carriers) {
			if (!carrierAllowed(row.device)) continue;
			push(rows, { value: row.device, rank: 0,
				label: sprintf('%s — %d interfaces%s', row.device, length(row.wans), row.up ? '' : ' (down)') });
		}
	}
	else for (let row in (lan ? source.interfaces : source.wans)) {
		if (!length(row.name) || row.name == 'loopback') continue;
		let rank = row.role == (lan ? 'lan' : 'uplink') ? 0 : row.role == 'unclear' ? 2 : 4;
		let detail = lan ? text(row.cidr) : text(row.proto);
		let evidence = row.role == 'unclear' ? ' — the router cannot tell which side this is' :
			row.role == (lan ? 'uplink' : 'lan') ? ' — the router reads this as ' + row.role : '';
		push(rows, { value: row.name, rank: rank,
			label: row.name + (length(detail) ? ' — ' + detail : '') +
				(length(row.device) ? ' on ' + row.device : '') +
				(!lan && row.table > 0 ? sprintf(' · table %d', row.table) : '') +
				(!lan && length(row.pool) ? ' · pool ' + row.pool : '') +
				(!lan && row.state != 'available' ? ' (' + text(row.state) + ')' : '') + evidence });
	}
	sort(rows, (a, b) => a.rank != b.rank ? a.rank - b.rank : a.value < b.value ? -1 : a.value > b.value ? 1 : 0);
	let result = window(rows, normalize(opts, PAGE), PAGE.filterFields);
	let reply = { ok: true, options: map(result.rows, (row) => ({ value: row.value, label: row.label })),
		read: source.read, auditing: source.auditing, total: result.total, filteredCount: result.filtered,
		offset: result.offset, limit: result.limit, capped: result.capped, sort: result.sort };
	let refused = guard(reply, { windowed: true, rows: 'options' });
	return refused !== null ? refused : reply;
};
