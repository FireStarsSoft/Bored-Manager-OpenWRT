// Process identities/resources only; no service or configuration changes.
import { readfile, glob, lsdir } from 'fs';

let rows = [];
for (let path in glob('/proc/[0-9]*/cmdline')) {
	let cmd = readfile(path);
	if (type(cmd) != 'string') continue;
	let argv = split(cmd, chr(0));
	if (argv[0] != '/usr/bin/ucode' && argv[0] != 'ucode') continue;
	for (let name in [ 'agentd', 'pppoed', 'wanbindd' ]) {
		if (index(argv, '/usr/share/bm/' + name + '.uc') < 0) continue;
		let dir = replace(path, /\/cmdline$/, '');
		let fd = lsdir(dir + '/fd');
		push(rows, { name: name, path: dir, cmdline: join(' ', argv),
			stat: readfile(dir + '/stat'), status: readfile(dir + '/status'),
			limits: readfile(dir + '/limits'), fdCount: type(fd) == 'array' ? length(fd) : null });
	}
}
printf('%J\n', rows);
