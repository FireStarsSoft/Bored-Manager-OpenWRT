// The whole of `bmwan` now: wire the two things `bm.wanbind.view.cli` cannot
// hold itself, then hand `ARGV` to `bm.wanbind.view.cli.main()` and exit with
// what it answers.
//
// THE TWO THINGS WIRED, AND WHY THEY LIVE HERE AND NOT IN THE VIEW.
// `bm/wanbind/view/cli.uc` is a `view` and `packages/docs/layers.md#table:edges`
// refuses `view -> api` outright, so it cannot open a bus connection or run a
// shell command itself - and `bm/wanbind/ctl/offline.uc` is `ctl` and may not
// import the `ubus` C module directly either (only a `legacy` file may hold one
// - `packages/docs/layers.md#table:edges` again). This file IS that legacy
// file, so it is the one place both can be opened and handed down:
//
//   connect    `ubus.connect`, so `ctl/offline.uc` can read netifd's picture of
//              a LAN's subnet for a named `flush` or an offline `instance
//              delete` - the same thing `bmwan.uc` did with its own `bus()`
//              helper before T64, moved rather than removed.
//   runner     `/etc/init.d/firewall reload`, which every one-to-one binding a
//              no-service `flush` or `instance delete` removes still owes a
//              forwarding for - 2.5.0's own `prepare.attachSystem` call,
//              unchanged.
//
// `exit()` IS CALLED HERE AND NOWHERE ELSE. `main()` returns the code, which is
// what lets a probe drive it with a fake argv and a capturing `io` instead of
// isolating a script with `loadfile()`. The 2177-line dispatcher this file used
// to be is `bm/wanbind/view/cli.uc`, `cli_print.uc`, `cli_instance.uc`,
// `cli_bind.uc`, `cli_seats.uc` and `cli_rules.uc` now.

import { connect } from 'ubus';

import { attach } from 'bm.wanbind.ctl.offline';
import { main } from 'bm.wanbind.view.cli';

attach({ connect: connect, runner: (command, timeout) => system(command, timeout) });

exit(main(ARGV));
