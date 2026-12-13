function count(value, read) {
	return read === true && type(value) == 'int' ? sprintf('%d', value) : 'unknown';
}

/** Print support counts without substituting zero for an unread metric. */
export function printSupport(support, io) {
	if (type(support) != 'object') {
		io.out('\nsupport counts: unknown (this agent has not supplied them)\n');
		return;
	}
	io.out(sprintf('\nsupport target 500 WAN / 1000 LAN IP: %s\n%s\n', support.state, support.reason));
	for (let key in [ 'wan', 'lan' ]) {
		let one = support[key];
		io.out(sprintf('  %s configured %s, active %s (limit %d)\n', key,
			count(one.configured, one.configuredRead), count(one.active, one.activeRead), one.limit));
	}
};
