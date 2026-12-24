// The service. Started as `ucode -R -S /usr/share/bm/pppoed.uc` by
// /etc/init.d/bm-pppoe, not through a shebang: the two flags say what this
// file is - raw script, strict mode - rather than depending on which default
// the router's ucode was built with.
//
// A SHIM, AND ONLY A SHIM (T51). Every fact about how this service boots -
// the compatibility gate, connecting to ubus, publishing `bm.pppoe`, loading
// and starting `bm.pppoe.ctl.live`, the exception fence around both api
// callbacks, the re-fill wire on a lost ubus connection - is `bm.pppoe.
// runtime.daemon`'s, not this file's; see that file's header for the order
// and why each step sits where it does. This file's only job is the one
// `main()` cannot do for itself: turn its answer into the process's own exit
// status.

import { main } from 'bm.pppoe.runtime.daemon';

exit(main(null));
