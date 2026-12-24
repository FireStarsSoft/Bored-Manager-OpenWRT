// The service. Started as `ucode -R -S /usr/share/bm/wanbindd.uc` by
// /etc/init.d/bm-wanbind, not through a shebang: the two flags say what this
// file is - raw script, strict mode - rather than depending on which default
// the router's ucode was built with.
//
// A SHIM, AND ONLY A SHIM (T66). Every fact about how this service boots -
// the compatibility gate, connecting to ubus, publishing `bm.wanbind`,
// loading the config and running the first pass, the exception fence around
// both api callbacks, the rejoin wiring on a lost netifd object or a lost
// ubus connection, the pass-trigger fold that replaced the iface hotplug
// hook - is `bm.wanbind.runtime.daemon`'s, not this file's; see that file's
// header for the order and why each step sits where it does. This file's
// only job is the one `main()` cannot do for itself: turn its answer into
// the process's own exit status.

import { main } from 'bm.wanbind.runtime.daemon';

exit(main(null));
