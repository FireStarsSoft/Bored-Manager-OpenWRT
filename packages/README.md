# Router packages

These packages run on OpenWrt. The desktop module in `openwrt/` is a client of
them; it is packaged and versioned separately. The router keeps managing its
pools and bindings when the app disconnects.

| Package | Interface | Purpose |
|---|---|---|
| `bm-agent` | `bm.agent`, `bmctl` | Readiness, capacity, snapshots, commit-confirm guard, schema migrations, package updates and kernel tuning |
| `bm-pppoe-pool` | `bm.pppoe`, `bmpppoe` | PPPoE pool records, network/firewall configuration, member state, counters and redial watchdog |
| `bm-wanbind` | `bm.wanbind`, `bmwan` | Direct bindings, scoped LAN assignment, DHCP events, sticky choices and rule reconciliation |
| `bm-ui` | React at `/bm/`, rpcd `bm.status` | Router pages and service diagnostics, including when the three daemons are stopped |
| `luci-app-bm` | LuCI Services → Bored Manager | Same-origin iframe, LuCI session and subpage navigation bridge |
| `bm-native` | Optional `bmfast` shared object | Architecture-specific acceleration behind exact firmware/library/ABI checks |

The current source package release is **3.0.0**, with agent API **4**, agent
contract revision **17** and data schema **3**. Check
[`version.json`](version.json) and [the generated contracts](docs/contract/)
for authoritative versions. The current desktop-module floor for these
packages is **3.7.0**. A source version or successful build does not establish
publication or completed acceptance.

## Scope and qualification

The support target is **500 logical WANs and 1,000 managed LAN client IPv4
addresses at once across the router**, counting shared WANs once. Exceeding
the target warns; existing resource, routing-band and per-pool constraints
remain. Capacity heuristics are planning estimates. Unread counts remain
unknown, including during incomplete audits. See the
[support accounting rules](../openwrt/README.md#router-wide-support-target).

Ucode is the default backend. Retain the tested optional native artifact,
compatibility guards and fallback coverage; automatic native qualification
is disabled. Further native implementation and unfinished native A/B/endurance
acceptance are deferred. Completed recovery code and safety undo remain in
place. New or unfinished after-fault, cold-boot and controlled-reconnect
development/acceptance are deferred; failed checks remain limitations.
Ordinary ucode correctness, normal notifications, measurements and 24-hour
resource stability require their own complete evidence.

## Documentation and source layout

| Reference | Purpose |
|---|---|
| [Architecture](docs/architecture.md) | Processes, request flow, data completeness and UI/session boundaries |
| [Layer rules](docs/layers.md) | Machine-read path, size and import rules |
| [Runbook](docs/runbook.md) | Installation semantics, diagnosis, upgrade, guard, restore and firmware compatibility |
| [Contract format](contract/README.md) | Authoritative JSON format and generation workflow |
| [Object references](docs/contract/) / [API index](docs/api.md) | Generated method and source-export references |
| [CI guide](ci/README.md) | Stubs, fakes, real-ucode probes, UI checks and mutation isolation |
| [Rig reference](../rig/README.md) | Isolated target setup, measurement and owned cleanup |
| [Changelog](CHANGELOG.md) | Version history and version-specific upgrade checks |

```text
packages/
  version.json           release, agent API version and data schema
  contract/              authoritative schemas and compatibility baselines
  docs/                  maintained guides and generated references
  ci/                    import stubs, stateful fakes, probes and fixtures
  compat/                separately pinned firmware compatibility artifacts
  bm-agent/              shared ucode layers, agent service, bmctl and migrations
  bm-pppoe-pool/         PPPoE service and bmpppoe
  bm-wanbind/            binding service, bmwan and DHCP hotplug hook
  bm-ui/                 React source, committed bundle, generated ACL and bm.status
  luci-app-bm/            LuCI menu and iframe/session/navigation host
  bm-native/             target-specific bmfast build
```

Package `files/` trees install onto the router; `luci-app-bm` uses OpenWrt's
`root/`/`htdocs/` convention. Shared ucode modules install under
`/usr/share/ucode/bm/`. Runtime entry points in `/usr/share/bm/` run as
`ucode -R -S <file>`. The five portable packages use architecture `all`;
`bm-native` is compiled for one architecture and is not portable.

## Configuration and ownership

| State | Location | Owner and lifetime |
|---|---|---|
| Agent, pool and binding configuration | `/etc/config/bm_agent`, `/etc/config/bm_pppoe`, `/etc/config/bm_wanbind` | User configuration, declared as APK conffiles |
| Managed interfaces and firewall sections | `/etc/config/network`, `/etc/config/firewall` | Daemon-owned sections within otherwise shared files |
| Snapshots, package stash and schema stamp | `/etc/bm/` | Agent state, outside the package payload |
| Installed code | `/usr/share/bm/`, `/usr/share/ucode/bm/` | Replaced by package updates |
| Live assignment, waiting and audit state | Daemon memory/kernel/lease inputs | Read through paginated methods; never inferred from a short page |

`/etc/config/bm_pppoe` contains credentials and must stay mode `0600`.
`/etc/bm/state/meta.json` records the data schema; changing that number by hand
does not migrate data. It is excluded from configuration snapshots so an old
snapshot cannot roll back only the schema stamp.

Defaults for `bm_agent.main.dump_max`, `native` and `guard` live in code and
are absent from the shipped conffile. Their defaults and reload/restart
requirements are documented in the
[runbook](docs/runbook.md#stable-conffiles-and-defaults-in-code). Preserve both
pristine and edited conffiles during upgrade and rollback checks.

### Two daemons, one router

Pool members own their configured routing tables. The binder allocates tables
only for WANs without one and excludes other claimed tables. Pool reservation
windows and the binding allocation band must not overlap. A direct binding
reserves its WAN against instance allocation. Capacity reports these shared
constraints; configuration checks enforce them.

Use `pool_set`/`pool_delete` and `instance_set`/`instance_delete` rather than
removing UCI sections behind the daemons. They check references and remove
owned rules before changing the configuration that identifies those rules.

### Taking rules off before the config stops describing them

Disabling, deleting or moving an instance's LAN/priority scope first removes
its owned rules. Failure refuses the change and reports the applicable
`bmwan flush --instance NAME` operation. A scoped flush uses LAN ownership,
not priority alone; missing or ambiguous ownership cannot justify deleting
another instance's rules. Shared catch-all tables remain while another
enabled instance needs them. A failed reload retains ownership information
for later safe cleanup.

Plan the first direct/inherit change on a shared carrier in a maintenance
window. Netifd may apply IPv6 or MTU settings to the parent and reconnect
other VLAN/PPPoE sessions. Separate names and routing tables do not prevent
that interruption. Preserve the warning and check the affected traffic;
the [runbook](docs/runbook.md#first-directinherit-transition-on-a-shared-carrier)
records the limitation.

## Interfaces and router UI

The desktop app calls ubus over its existing SSH connection. The CLI calls
the same controllers in process. React calls the same generated ubus contract
through same-origin JSON-RPC. Missing or failed methods report their reason;
there is no second shell implementation that rewrites feature configuration.

Open **LuCI → Services → Bored Manager**. LuCI owns login and embeds the React
pages in a same-origin iframe. The bridge validates both origin and source
window. Sessions stay in memory, with no token in a URL or browser storage;
expiry returns to LuCI authentication. Direct `/bm/` visits return to Services.
Reload, Back/Forward, subpages and unsaved-change handling use the outer LuCI
URL. Other rpcd logins need the generated `bm-ui` ACL group. Use HTTPS for
authenticated administration.

Large tables and dynamic choices query the router with pagination, filter and
sort. Preserve total/filtered/capped/read/audit and stale/error state. Bulk
selection belongs to the current page/scope. The UI stops polling hidden or
removed views. A mock sign-in exists only for local development.

### Credentials from a browser

The desktop/CLI pool-file path uses a mode `0600` file so passwords do not
appear in a process command line. Browser `pool_add` sends the spec in the
JSON-RPC body. The browser ACL does not grant `pool_create`, which reads and
unlinks a caller-selected temporary file, or `bm.wanbind lease`, which belongs
to the DHCP event hook. Snapshot downloads use `config_export` and need no
general file-read grant.

The ACL and browser client are generated from the contract. A method's `ui`
and `access` fields control its grant; `contract:check` compares those grants
with actual UI usage. Change the schema and regenerate its outputs together.

## Checking and building

From the repository root:

```sh
npm ci
npm run check
sh scripts/check-ucode.sh
```

The aggregate sequence is in `package.json`. It includes portable package
metadata/import checks, contracts, layering, API documentation, module/UI
tests and bundle verification. `check-ucode.sh` requires Linux and a build
toolchain; it loads modules and runs real-ucode probes with explicit fakes.
Those checks prove the layers they exercise, not live netifd/kernel/traffic
behavior. See [ci/README.md](ci/README.md) for dependencies and isolation.

The router UI uses Vite. `npm run ui:build` updates the committed content-hashed
bundle in `bm-ui/files/www/bm/`; `npm run ui:check` rebuilds and compares bytes,
translations, tokens and transfer budgets. The OpenWrt SDK consumes that built
bundle without Node on the router.

`.github/workflows/packages.yml` builds the packages with the pinned SDKs;
`packages-release.yml` reuses that workflow. Local SDK builds need the matching
firmware, architecture and ABI. For example, after linking a package into an
unpacked SDK:

```sh
ln -s "$PWD/packages/bm-agent" /path/to/sdk/package/bm-agent
cd /path/to/sdk
make defconfig
make package/bm-agent/compile V=s
```

Build the compatible package set, verify the collector's payload metadata,
permissions and checksums, and retain the original install set for rollback.
Firmware compatibility artifacts are separate from the portable manifest and
bundle; their signed profiles and activation checks are in the runbook.

## Versions and signing

`version.json` owns the package release, agent API and persistent data schema.
Makefiles/version sources must agree; schema changes need a complete migration
chain. Each object also has its own `apiVersion` and `contractRev` in
`contract/*.json`; use the [contract rules](contract/README.md) when changing
the served surface. Code refuses data from a newer unsupported schema.

Release tags are `pkg-v<release>`. Network update manifests must verify against
a public key in `/usr/share/bm/keys/`; an absent key or invalid signature
refuses verification. The release workflow requires the publisher secret and
verifies the result before publication. Unsigned local candidate bundles are
test inputs, not signed releases. Key generation and rotation are documented
in [the release-key guide](bm-agent/files/usr/share/bm/keys/README.md).

For service restart, package removal, configuration restoration and
commit-confirm behavior, follow the [runbook](docs/runbook.md#upgrading-a-router).
Keep private profiles, credentials, project plans and run evidence outside
this repository.
