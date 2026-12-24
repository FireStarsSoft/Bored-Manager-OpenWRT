# Architecture

Bored Manager has two clients: the desktop OpenWRT module and the React pages inside **LuCI → Services → Bored Manager**. Both use the same router daemons and generated ubus contracts.

## Processes and layers

| Process | Purpose | Entry point |
|---|---|---|
| bm-agent | Snapshots, commit-confirm guard, package updates, readiness and measurements | packages/bm-agent/files/usr/share/bm/agentd.uc |
| bm-pppoe-pool | PPPoE pools, per-member configuration and reconnect policy | packages/bm-pppoe-pool/files/usr/share/bm/pppoed.uc |
| bm-wanbind | DHCP-to-WAN assignment, direct bindings and routing reconciliation | packages/bm-wanbind/files/usr/share/bm/wanbindd.uc |
| bm-guard | Independent countdown, able to restore configuration when the daemons stop answering | packages/bm-agent/files/usr/libexec/bm/guard-timer.sh |

procd supervises the services. Runtime modules attach I/O adapters, construct controllers, publish the generated method tables, and start the event loop. Init scripts and daemon entry points check the persistent data schema before starting.

| Layer | Responsibility |
|---|---|
| lib | Pure helpers: strings, patterns, numbers, IP/MAC parsing, error and size shapes |
| api | OpenWrt primitives: filesystem, UCI, ubus, netifd, rtnetlink, counters, leases, package manager and signature verification |
| model | Pure calculation over data, with no router I/O |
| ctl | Read inputs, ask models for decisions, execute changes and report results |
| view | Decode CLI/ubus arguments and render replies; no business decisions |
| runtime | Bootstrap, timers, listeners and shutdown |

Shared modules ship in bm-agent; feature packages depend on the matching agent. Features communicate through ubus. They do not import one another’s controllers. The binding runtime is in `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/runtime/daemon.uc:146`.

The normative limits and import edges are in `packages/docs/layers.md#table:edges`. `scripts/check-layering.mjs:239` reads that file. Every path must classify, as required by `packages/docs/layers.md#anchor:unrecognised-files`. API exports and their signatures are generated in [api.md](api.md); per-object calls are in [contract/](contract/).

## One request

The desktop module's `openwrt/main/agent/client.ts:348` turns the object,
method and arguments into an SSH ubus call. React uses same-origin
JSON-RPC. A generated view validates arguments, calls a controller and returns
the same reply schema to both clients. CLI commands call those controllers in
process. Guarded mutations use the shared commit-confirm implementation;
clients do not maintain a second countdown.

These source references connect the request path to the event ring and guarded
client methods. The citation checker also verifies their scoped continuations.

| Surface | Source | Behaviour |
|---|---|---|
| Event history | `openwrt/main/wanbind/events.ts:4-10`, `:4-10` | Reads the daemon event ring. |
| Guarded pool creation | `openwrt/main/agent/pppoe.ts:1` | Uses the shared controller guard rather than maintaining a second countdown. |

<!-- cite-default: openwrt/main/agent/pppoe.ts column=Source -->
| Operation | Source |
|---|---|
| PPPoE client methods | `:1` |

## Data integrity

UI table sources send offset, limit, filter and sort to the router. Defaults are 50 rows, with 50/100/500 choices. Projections and eligibility filters run before slicing. Replies preserve total, matching count, capped, read and audit progress. A missing reading is unknown, never a measured zero. Late responses cannot replace a newer scope, and polling stops when the view is hidden or removed. Selection and bulk actions are confined to the current page.

Business scans that need every row still walk complete sources. A capped or failed later page cannot be declared a complete scan. Agent device rows join assignments and direct bindings before pagination. Monitor totals and rule precedence are computed across the complete rule set before returning one visible page.

DHCP lease events check the current indexed WAN facts before selecting an explicit or saved sticky WAN. An available WAN with room remains eligible even when its status changed after the last full reconciliation pass. Incomplete facts defer new assignments; a genuinely unavailable or full WAN still permits fallback. The eligibility refresh uses indexed lookups for the named choices and one fallback candidate, with no router dump or additional WAN scan; the existing pool selection policy still applies. A stale fallback candidate requests a coalesced pass and preserves the waiting queue, existing rule and sticky choice until reconciliation can decide.

Reconciliation derives client ownership from scoped kernel rules and leases. When a current pool WAN is down and netifd omits its routing table, a unique positive configured table from the pass's existing network snapshot can identify its retained rules. This identity does not make the WAN usable or supply a table for new allocation; existing holders still follow the configured error grace. Changed or removed ownership remains excluded, and unread or ambiguous identity defers the instance before rule deletion or reassignment. A client without an existing kernel rule keeps the saved-choice fallback policy.

## Router UI

The LuCI view embeds /bm/ in a same-origin iframe, isolating the React theme from LuCI CSS. LuCI owns navigation and the login. The bridge accepts only the matching window at the exact origin; the session stays in memory and is never put in a URL or browser storage. A top-level /bm/ visit redirects to Services. History, reload, Back/Forward and unsaved changes belong to the outer Services URL. An ACL refusal is checked separately from session expiry; an expired session returns to LuCI authentication.

Semantic colours are defined in [design-tokens.json](../bm-ui/design-tokens.json) and verified against tokens.css. Controls use the copied Radix primitives, accessible names, visible focus, keyboard access and reduced motion. The UI supports 360 px layouts, light/dark themes and density preferences without changing LuCI’s theme. Every mutation describes its consequences and preserves the commit-confirm guard.

React translation keys are extracted from t()/N_() by npm run ui:i18n. Add Vietnamese text in packages/bm-ui/src/i18n/vi.json; ui:check rejects missing or stale keys. The small LuCI host uses LuCI’s _() labels. Retired LuCI page catalogues are not inputs to the React build.

## Native backend and packages

bm.api.fast is the sole loader for the optional bmfast ABI 1 accelerator. ucode owns policy and remains the fallback when the shared object is absent, disabled or has an incompatible ABI. Native write errors are returned without replaying a possibly completed write through ucode. Incomplete kernel dumps remain unread. Performance claims require measurements with machine, backend and load recorded; a fake cannot establish kernel parity.

bm-native builds a target-specific /usr/lib/ucode/bmfast.so. The release policy in packages/native-targets.json lists SDK targets and architectures admitted for default installation. The current admission list is empty: automatic native qualification is disabled, while completed optional artifacts and their guards remain. Further native implementation and unfinished native acceptance are deferred. Schema 2 manifests name every package architecture; an unknown router architecture selects portable packages only. Existing native installations update only their matching variant. Schema 1 bundles and manifests remain readable, while the schema 2 agent floor prevents older online updaters from taking every binary.

Package metadata, installed paths and API versions are checked by packages:check. In particular, `scripts/check-packages.mjs:324` refuses a shipped file with no install operand. Candidate packages must use the firmware’s actual SDK, ABI and architecture. Offline bundles admit only regular files with flat names, valid ustar headers and an exact manifest entry list before extraction. Checksums are verified before selecting the router's install set; unselected variants are excluded from stash. Signed manifests and checksums identify update artifacts; rollback preserves the previous install set and configuration. The [runbook](runbook.md) describes recovery and [packages/README.md](../README.md) describes installation and trust keys.

## Validation

Run npm run check and the real ucode probes in Linux. [packages/ci/README.md](../ci/README.md) documents commands, fake limitations and immutable mutation runs; [rig/README.md](../../rig/README.md) describes isolated router measurements. [acceptance.json](../ci/acceptance.json) names required module checks. [api-coverage.json](../ci/fixtures/api-coverage.json) is a machine-readable call census: a referenced function is not necessarily asserted, and a fake is not evidence of real hardware behaviour.

Keep release evidence, project approvals and progress logs outside this repository. Public documentation must resolve from this checkout and describe current behaviour.
