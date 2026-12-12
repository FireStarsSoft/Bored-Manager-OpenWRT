// The rpcd-hosted half of `bm.status` - published by rpcd itself rather than
// by a daemon's own method table, because the whole point of this object is
// to answer while `bm-agent`, `bm-pppoe` and `bm-wanbind` might all be
// stopped. `rpcd-src/ucode.c:35,1084-1102` compiles every file in this
// directory once, at rpcd's own start, and takes its top-level `return` as
// the signature every `ubus call bm.status ...` is validated and dispatched
// against for the rest of that rpcd process's life. `bm-ui`'s postinst runs
// `/etc/init.d/rpcd reload`, a SIGHUP on which rpcd re-executes itself
// (`rpcd-src/main.c:39-44,133-134`), so a fresh script is picked up on install.
//
// WHY A return-STYLE SCRIPT RATHER THAN A MODULE THIS TREE'S OWN LOADER
// COULD IMPORT. Measured on the pinned ucode build: `import * as x from
// "bm_status"` on a file whose body is this file's own fails to compile at
// all - "Syntax error: return must be inside function body" - because a
// module compile forbids a top-level `return` and this file's only job is to
// BE one, the exact value `uc_vm_execute` hands back to rpcd
// (`rpcd-src/ucode.c:994`). So this file cannot be reached by `require()` or
// `import` from anywhere in this tree either, and does not try to be; the one
// road that runs it the way rpcd does is `loadfile()`, and
// `packages/docs/layers.md#table:loadfile` names the one probe allowed to
// take it.
//
// WHY THIS FILE IMPORTS `bm.agent.ctl.status` AND NOTHING ELSE. It is a
// `view` (`packages/docs/layers.md#table:paths`'s row for this path) and a
// view may decode and call, never decide - `sectionsOfType`, the allowlist,
// the password strip and the paging guard all belong to the controller this
// file imports, not here. It carries no FEATURE (the same row), which is the
// whole reason it may import an `agent` controller at all: a `view` inside a
// feature could never reach a different feature's `ctl` this way
// (`packages/docs/layers.md#anchor:no-feature-files`).
import { info, config } from 'bm.agent.ctl.status';

// The signature. `info` takes no arguments - `bm.status info` answers the
// same reply for every caller - and `config`'s two `args` values stay the
// empty STRING literals `packages/contract/bm.status.json` declares
// (`args: {package:"string", type:"string"}`): rpcd builds the ubus policy
// it validates a real call's arguments against from each value's OWN type
// (`rpcd-src/ucode.c:564-641`), never from what the value happens to hold, so
// `''` is not a placeholder here - it is the one spelling of "a string" this
// file may write. `req.args` is the call's arguments verbatim
// (`rpcd-src/ucode.c:407-544`, `req.args` at `:447`).
return {
	'bm.status': {
		info: { call: () => info() },
		config: { args: { package: '', type: '' }, call: (req) => config(req.args.package, req.args.type) }
	}
};
