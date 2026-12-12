// The service. Started as `ucode -R -S /usr/share/bm/agentd.uc` by
// /etc/init.d/bm-agent, not through a shebang: the two flags say what this
// file is - raw script, strict mode - rather than depending on which default
// the router's ucode was built with.
//
// A SHIM, AND ONLY A SHIM (T43). Every fact about how this service boots -
// the compatibility gate, connecting to ubus, the serve retry, subscribing
// and filling the interface store, the audit timer, resuming a pending
// update before the loop ever runs - is `bm.agent.runtime.daemon`'s, not
// this file's; see that file's header for the order and why each step sits
// where it does. This file's only job is the one `main()` cannot do for
// itself: turn its answer into the process's own exit status.

import { main } from 'bm.agent.runtime.daemon';

exit(main(null));
