// `bm.wanbind wans` answers 2.5.0's row spelling again for `errorCode` and
// `ipv4` - T69-A.
//
// The differential that found this called `bm.wanbind wans {}` on the same
// fixture under 2.5.0 and today and compared the reply VALUES: 2.5.0 answered
// `errorCode: ''` for a WAN with no error where today answers `errorCode:
// null`, and today's `ipv4` carries an extra `ptp` key 2.5.0 never sent. Both
// came from `bm.wanbind.ctl.info.wanList` copying `bm.api.netifd.normalise`'s
// fields onto the wire unchanged - D323 joined the two shapes only where a
// WAN's state is decided; the fix reads `bm.wanbind.model.wans.wireError`/`wireAddress`.
//
// THE RIG is `bm.wanbind.ctl.info.wanList` itself, called through the real
// `bm.wanbind.ctl.wans` facts store over a fake netifd - the way LuCI opens
// the page - rather than the two helpers asked in isolation, because the row
// this reds is the one a picker actually draws. Wiring copied from `packages/
// ci/probes/wanbind/ctl_info_paging.uc` (a plain `{call: function(...)}}`
// double is enough: this file drives no notify and no audit).

import { cursor } from 'uci';

import * as wansCtl from 'bm.wanbind.ctl.wans';
import * as infoCtl from 'bm.wanbind.ctl.info';
import * as wansModel from 'bm.wanbind.model.wans';

import { check, report } from 'probe';

const PACKAGE = 'bm_wanbind';

let uci = cursor();

// ----------------------------------------------------------------- the router

function lan(name, device, addr) {
	return {
		interface: name,
		proto: 'static',
		device: device,
		l3_device: device,
		up: true,
		uptime: 40000,
		'ipv4-address': [ { address: addr, mask: 24 } ]
	};
};

// Four WANs, one per case the spec names.
let router = [
	lan('lan', 'br-lan', '10.9.0.1'),

	// A WAN with no error and an address.
	{
		interface: 'w01', proto: 'dhcp', device: 'eth1.11', l3_device: 'eth1.11',
		up: true, uptime: 900, ip4table: '10001',
		'ipv4-address': [ { address: '203.0.113.1', mask: 24 } ]
	},

	// A WAN with two errors, different codes - the wire spelling is the LAST.
	{
		interface: 'w02', proto: 'pppoe', device: 'eth1.12', l3_device: 'eth1.12',
		up: false, uptime: 5, ip4table: '0',
		errors: [
			{ subsystem: 'pppoe', code: 'AUTH_FAILED' },
			{ subsystem: 'pppoe', code: 'NO_DEVICE' }
		]
	},

	// A WAN with an address on a point-to-point link, so netifd's own `ptp`
	// exists on the store row and has to be dropped on the way to the wire.
	{
		interface: 'w03', proto: 'pppoe', device: 'eth1.13', l3_device: 'eth1.13',
		up: true, uptime: 900, ip4table: '10003',
		'ipv4-address': [ { address: '203.0.113.3', mask: 32, ptpaddress: '203.0.113.254' } ]
	},

	// A WAN with no address at all.
	{
		interface: 'w04', proto: 'dhcp', device: 'eth1.14', l3_device: 'eth1.14',
		up: true, uptime: 900, ip4table: '10004'
	}
];

let bus = {
	call: function(object, method, args) {
		if (object == 'network.interface' && method == 'dump')
			return { interface: router };

		if (object == 'network' && method == 'reload')
			return {};

		return null;
	}
};

uci.set('network', 'lan', 'interface');
uci.set('network', 'lan', 'proto', 'static');
uci.set('network', 'lan', 'device', 'br-lan');
uci.set('network', 'lan', 'ipaddr', '10.9.0.1');

for (let i = 1; i <= 4; i++)
	uci.set('network', sprintf('w%02d', i), 'interface');

uci.set(PACKAGE, 'main', 'wanbind');
uci.set(PACKAGE, 'main', 'interval', '30');

wansCtl.attach(bus);

// ============================================================================
// `wans {}`, the way LuCI calls it.

let reply = infoCtl.wanList({});

check('the call answers ok', reply.ok, true);
check('five rows: the LAN and four WANs', length(reply.wans), 5);

function rowFor(name) {
	for (let row in reply.wans) {
		if (row.name == name)
			return row;
	}

	return null;
};

let clean = rowFor('w01');
let twoErr = rowFor('w02');
let ptp = rowFor('w03');
let noAddr = rowFor('w04');

check('a row exists for w01', clean != null, true);
check('a row exists for w02', twoErr != null, true);
check('a row exists for w03', ptp != null, true);
check('a row exists for w04', noAddr != null, true);

// ----------------------------------------------------------------------------
// `errorCode` - 2.5.0's rule: '' for none, the LAST code for more than one.

check('no error wires as the empty string, not null',
	clean ? clean.errorCode : null, '');
check('two errors wire the last error code, not the first',
	twoErr ? twoErr.errorCode : null, 'NO_DEVICE');
check('the point-to-point WAN has no error either',
	ptp ? ptp.errorCode : null, '');
check('no address is not an error',
	noAddr ? noAddr.errorCode : null, '');

// ----------------------------------------------------------------------------
// `ipv4` - `{addr, mask}` or null, and never `ptp`.

check('a WAN with an address wires addr and mask',
	clean ? sprintf('%J', clean.ipv4) : null, '{ "addr": "203.0.113.1", "mask": 24 }');
check('exactly the keys addr and mask, no third key',
	clean ? sprintf('%J', sort(keys(clean.ipv4))) : null, '[ "addr", "mask" ]');

check('a WAN with two errors and no address wires ipv4 null',
	twoErr ? twoErr.ipv4 : 'missing', null);

check('the point-to-point WAN wires addr and mask and drops ptp',
	ptp ? sprintf('%J', ptp.ipv4) : null, '{ "addr": "203.0.113.3", "mask": 32 }');
check('exactly addr and mask on the ptp WAN too, no ptp key',
	ptp ? sprintf('%J', sort(keys(ptp.ipv4))) : null, '[ "addr", "mask" ]');

check('a WAN with no address wires ipv4 null',
	noAddr ? noAddr.ipv4 : 'missing', null);

// ----------------------------------------------------------------------------
// The row's own key set - 2.5.0's, off the archived `wanList()`, which pushes
// exactly these 19 keys onto `out`
// (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/service.uc:6417-6469`
// in the historical implementation). The contract baseline
// (`packages/contract/baseline/2.5.0-replies.frozen.json`) does not list row
// keys for `wans`, only the reply's own top-level keys.
let expectKeys = '[ "bindings", "carrier", "device", "errorCode", "evidence", ' +
	'"holders", "instance", "ipv4", "l3Device", "name", "pending", "pool", ' +
	'"proto", "role", "state", "table", "up", "uptime", "zone" ]';

check('the row key set matches 2.5.0 row exactly',
	clean ? sprintf('%J', sort(keys(clean))) : null, expectKeys);

// A row in the package's own `normalise` shape carries `errorCode` already
// spelled and no `errors` list; the wire answer is that code, not ''.
check('a row with no errors list keeps the code it already carries',
	wansModel.wireError({ name: 'x', errorCode: 'ALREADY_SPELLED' }), 'ALREADY_SPELLED');
check('and one with neither answers the empty string',
	wansModel.wireError({ name: 'x', errorCode: null }), '');

report();
