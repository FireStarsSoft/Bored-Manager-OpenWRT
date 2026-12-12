// Replacement dependencies must differ from the modules imported by default.
// Reusing the default fake cannot expose a broken attach() implementation.
// OWN DOUBLE, NOT THE SHARED FAKE (fs): two separate disks distinguish a replaced dependency from the imported shared fake and expose an attach that retained its previous module.
// OWN DOUBLE, NOT THE SHARED FAKE (rtnl): distinct request recorders and generation-specific route replies prove that attach replaces the dependency used for route dumps.
// OWN DOUBLE, NOT THE SHARED FAKE (uci): separate cursor factories with generation-specific package contents prove that later snapshots use the newly attached module.
import * as fs from 'bm.api.fs';
import * as rtnl from 'bm.api.rtnl';
import * as uci from 'bm.api.uci';
import * as log from 'bm.lib.log';
import { check, report } from 'probe';

log.capture();

function same(label, actual, expected) {
	check(label, sprintf('%J', actual), sprintf('%J', expected));
}

for (let generation in [ 1, 2 ]) {
	let tag = 'replacement ' + generation;
	let seen = [];
	let mode = 0o600;
	let directory = '/tmp/bm-injected.aaaaa' + generation;
	let disk = {
		readfile: (path, limit) => null,
		mkdtemp: (template) => { push(seen, [ 'mkdtemp', template ]); return directory; },
		chmod: (path, wanted) => { push(seen, [ 'chmod', path, wanted ]); mode = wanted; return true; },
		stat: (path) => { push(seen, [ 'stat', path ]); return { mode: mode }; }
	};
	check(tag + ': fs attaches', fs.attach({ fs: disk }), true);
	check(tag + ': temp creation uses the replacement dependency', fs.mkdtemp('injected'), directory);
	same(tag + ': temp request preserves its template', seen[0], [ 'mkdtemp', '/tmp/bm-injected.XXXXXX' ]);
	seen = [];
	check(tag + ': chmod uses the replacement dependency', fs.chmod('/tmp/owned', 0o640), true);
	same(tag + ': chmod writes and reads back on the same replacement', seen,
		[ [ 'chmod', '/tmp/owned', 0o640 ], [ 'stat', '/tmp/owned' ] ]);

	let requests = [];
	let constants = { RTM_GETROUTE: 26, NLM_F_DUMP: 0x300, AF_INET: 2 };
	let netlink = {
		const: constants,
		request: (cmd, flags, payload) => {
			push(requests, [ cmd, flags, payload ]);
			return [ { table: 12000 + generation, dst: '0.0.0.0/0', oif: 'injected' + generation } ];
		},
		error: () => null
	};
	check(tag + ': rtnl attaches', rtnl.attach({ rtnl: netlink }), true);
	let routes = rtnl.routes();
	same(tag + ': routes use the replacement dependency', routes,
		[ { table: 12000 + generation, dst: '', oif: 'injected' + generation, gateway: '', kind: 0, scope: 0, nexthops: [] } ]);
	same(tag + ': route dump uses the replacement constants and IPv4', requests,
		[ [ 26, 0x300, { family: 2 } ] ]);

	let opened = 0;
	let reads = [];
	let config = { cursor: () => {
		opened++;
		return { get_all: (pkg, section) => {
			push(reads, [ pkg, section ]);
			return { lan: { '.type': 'interface', '.index': 0, marker: tag } };
		} };
	} };
	check(tag + ': uci attaches', uci.attach({ uci: config }), true);
	let snapshot = uci.snapshot('network', { fresh: true });
	check(tag + ': snapshot uses the replacement cursor',
		(type(snapshot) == 'object' && type(snapshot.byName) == 'object' && type(snapshot.byName.lan) == 'object')
			? snapshot.byName.lan.options.marker : null, tag);
	check(tag + ': snapshot opens exactly one replacement cursor', opened, 1);
	same(tag + ': snapshot reads the requested package on that cursor', reads, [ [ 'network', null ] ]);
}

report();
