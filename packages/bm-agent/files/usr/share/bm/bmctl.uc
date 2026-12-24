// The whole of `bmctl` now: wire the three api doors that hold no bus until
// something attaches one - there is no `runtime/daemon.uc` here to have done
// it first - then hand `ARGV` to `bm.agent.view.cli.main()`. `netifd` is what
// `interfaces`/`dashboard` fill the agent's own store from; `procd` is what
// `requirements` reads every service's running state through (unattached,
// `procd.running()` answers null for every name, which is why every service
// row used to read "not asked" from this door); `uci`'s BUS half (never its
// own `uci` module, which `bm.api.uci` opens for itself) is what lets a
// `config restore`/`tune` commit made from THIS process broadcast
// `bm.uci.commit` for agentd/pppoed/wanbindd to hear, the same way a commit
// from any of them would. `packages/bm-agent/files/usr/share/ucode/bm/agent/
// view/cli.uc` is a `view` and may not do any of this itself
// (`view -> api` is refused) - this file is legacy and may.
import * as apiUbus from 'bm.api.ubus';
import { attach as attachNetifd } from 'bm.api.netifd';
import { attach as attachProcd } from 'bm.api.procd';
import { attach as attachUci } from 'bm.api.uci';
import { main } from 'bm.agent.view.cli';

attachNetifd({ bus: apiUbus });
attachProcd({ bus: apiUbus });
attachUci({ bus: apiUbus });

exit(main(ARGV));
