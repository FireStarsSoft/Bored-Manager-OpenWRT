// The whole of `bmpppoe` now: hand `ARGV` to `bm.pppoe.view.cli.main()` and
// exit with what it answers.
//
// THERE IS NOTHING TO WIRE, AND THAT IS THE DIFFERENCE FROM `bmctl.uc`. That
// shim attaches three api doors because the agent's controllers read the router
// directly and hold no bus until something hands them one. Everything THIS CLI
// prints belongs to the running daemon instead - every session table is in that
// process's memory, filled by a netifd subscription only it holds - so this
// program asks `bm.pppoe` over the bus and reads nothing off the router itself.
// `bm.api.ubus` opens its own connection on first use, so there is no
// `attach()` and no `connect()` here for it either.
//
// The layering is still why this file exists: `bm/pppoe/view/cli.uc` is a
// `view` and may not hold a bus at all (`view -> api` is refused,
// `packages/docs/layers.md#table:edges`), and `bm/pppoe/ctl/daemon.uc` is the
// door in between.
//
// The 409-line dispatcher this file used to be is `bm/pppoe/view/cli.uc` and
// `cli_print.uc` now. `exit()` is called HERE and nowhere else: `main()` returns
// the code, which is what lets a probe drive it with a fake argv and a
// capturing `io` instead of isolating a script with `loadfile()`.
import { main } from 'bm.pppoe.view.cli';

exit(main(ARGV));
