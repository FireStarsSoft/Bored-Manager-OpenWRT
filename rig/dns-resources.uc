// Read every dnsmasq process, including its ujail supervisor and helpers.
import { glob, readfile, lsdir } from 'fs';
let out = [];
for (let path in glob('/proc/[0-9]*/comm')) {
	if (trim(readfile(path) ?? '') != 'dnsmasq') continue;
	let root = replace(path, /\/comm$/, '');
	let fds = lsdir(root + '/fd');
	push(out, { path: root, cmdline: readfile(root + '/cmdline'),
		status: readfile(root + '/status'), limits: readfile(root + '/limits'),
		fdCount: type(fds) == 'array' ? length(fds) : null });
}
printf('%J\n', out);
