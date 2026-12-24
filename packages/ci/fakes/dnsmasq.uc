// Realistic dnsmasq on-disk and on-the-wire shapes, for the probes only.
//
// Unlike `ubus.uc`/`shell.uc`, dnsmasq has no ucode binding to stand in for -
// `api/dnsmasq.uc` (§4.12) reads a plain file for `leases()` and another
// plain file for `hookArmed()`, both already reachable through `./fs.uc`'s
// `seed()`. What that leaves unanswered is *what to seed it with*: getting
// the lease-file column order or the hotplug payload's key names wrong would
// make a probe agree with a parser that reads the wrong column, the same
// fault `probes/README` already names as the reason `fs.uc`'s shell exists.
// So this file is a fixture builder, the same role `./netifd.uc` plays for
// `network.interface dump` - it manufactures the text a real dnsmasq/hotplug
// would have produced, cited against what already reads it.
//
// The lease line format and column order are `bm.wanbind.leases.fromFile`'s
// own (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/leases.uc:70-99`,
// ported unchanged into `api/dnsmasq.leases()` per §4.12): `<expiry> <mac>
// <ip> <host> <clientid>`, `*` for no hostname, newest lease per MAC decided
// by expiry then file order. The hook payload's fields are `leases.uc`'s
// `fromEvent` (`:116-136`) - `{action, mac, ip, host}` - which is what
// `bm.wanbind.service.lease()` already receives (`service.uc:1385-1387`) from
// a hotplug script this tree does not carry in ucode; `dhcp-script.sh`'s own
// env array (`openwrt-src/package/network/services/dnsmasq/files/dhcp-script.sh:22-30`,
// `ACTION`/`MACADDR`/`IPADDR`/`HOSTNAME`) is where those four names come from
// and is cited here rather than reimplemented, because nothing in this tree
// parses the raw env array in ucode.

/** dnsmasq's own default, `openwrt-src/package/network/services/dnsmasq/files/dnsmasq.init:1067` `append_parm … "/tmp/dhcp.leases"`. */
export const DEFAULT_LEASE_FILE = '/tmp/dhcp.leases';

/** `--dhcp-script`'s path, `dnsmasq.init:22` `DHCPSCRIPT="/usr/lib/dnsmasq/dhcp-script.sh"`. */
export const DHCP_SCRIPT_PATH = '/usr/lib/dnsmasq/dhcp-script.sh';

/** `BASECONFIGFILE="/var/etc/dnsmasq.conf"`, `dnsmasq.init:14`. */
export const CONF_BASE = '/var/etc/dnsmasq.conf';

/**
 * Where one `config dnsmasq` section's generated config lands:
 * `CONFIGFILE="${BASECONFIGFILE}.${cfg}"` (`dnsmasq.init:918`), moved into
 * place from the temp name at `:1249`.
 */
export function confPath(section) {
	return CONF_BASE + '.' + (length(section) ? section : 'cfg01dhcp');
};

/**
 * And the name that config is BUILT under: `CONFIGFILE_TMP="${CONFIGFILE}.$$"`
 * (`dnsmasq.init:919`), the shell's pid appended.
 *
 * It is here rather than spelled in a probe because it is the trap:
 * `fnmatch("dnsmasq.conf.*")` matches this as happily as it matches the real
 * one, so a reader that filtered with `lsdir`'s own pattern would read a
 * half-written generation and answer confidently from it. A probe seeding this
 * path is testing that the reader refuses it.
 */
export function tmpConfPath(section, pid) {
	return confPath(section) + '.' + sprintf('%d', (type(pid) == 'int') ? pid : 4242);
};

/** One line of `/tmp/dhcp.leases`. `host == ''` writes dnsmasq's own `*`. */
export function leaseLine(expires, mac, ip, host, clientid) {
	return sprintf('%d %s %s %s %s',
		(type(expires) == 'int') ? expires : 0,
		mac,
		ip,
		length(host) ? host : '*',
		length(clientid) ? clientid : '*');
};

/**
 * A whole lease file from `[{expires, mac, ip, host, clientid}]`, in the
 * order given - which is also the file-order tiebreak `leases.uc:88-91`
 * reads, so a probe wanting "two rows, one MAC, later row wins" writes the
 * later expiry second, exactly as a real renewal would append it.
 */
export function leaseFileText(entries) {
	let lines = [];

	for (let one in (type(entries) == 'array') ? entries : [])
		push(lines, leaseLine(one.expires, one.mac, one.ip, one.host, one.clientid));

	return length(lines) ? (join('\n', lines) + '\n') : '';
};

/** One hotplug hook call's args, the shape `bm.wanbind.service.lease()` receives. */
export function hookPayload(action, mac, ip, host) {
	return {
		action: action,
		mac: mac,
		ip: (type(ip) == 'string') ? ip : '',
		host: (type(host) == 'string') ? host : ''
	};
};

/**
 * The generated runtime config dnsmasq writes to `/var/etc/dnsmasq.conf.*`
 * (`dnsmasq.init:1097-1101` appends `--dhcp-script`/`--script-arp`), reduced
 * to the one line `hookArmed()` looks for: `has_handler()` (`:132-140`, a
 * file under `/etc/hotplug.d/dhcp/`
 * present at the moment dnsmasq's config was last generated) is what puts
 * `dhcp-script=$DHCPSCRIPT` in this file, not whether the hotplug file exists
 * *now* - which is the corrected behaviour §4.12 [N8] documents and the whole
 * reason `hookArmed` reads this file rather than `lsdir('/etc/hotplug.d/dhcp')`.
 */
export function confText(withHook) {
	let lines = [
		'dhcp-leasefile=' + DEFAULT_LEASE_FILE,
		'except-interface=lo'
	];

	if (withHook === true)
		push(lines, 'dhcp-script=' + DHCP_SCRIPT_PATH);

	return join('\n', lines) + '\n';
};
