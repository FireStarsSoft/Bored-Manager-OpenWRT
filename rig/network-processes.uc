// Read actual netifd/ubusd process identity and resources, without mutations.
import { readfile, glob, lsdir } from 'fs';

let rows = [];
for (let path in glob('/proc/[0-9]*/cmdline')) {
	let raw = readfile(path);
	if (type(raw) != 'string') continue;
	let argv = split(raw, chr(0));
	for (let name in [ 'netifd', 'ubusd' ]) {
		if (argv[0] != '/sbin/' + name) continue;
		let dir = replace(path, /\/cmdline$/, '');
		let fd = lsdir(dir + '/fd');
		push(rows, { name: name, path: dir, cmdline: join(' ', argv),
			stat: readfile(dir + '/stat'), status: readfile(dir + '/status'),
			limits: readfile(dir + '/limits'), fdCount: type(fd) == 'array' ? length(fd) : null });
	}
}
printf('%J\n', rows);
