# Runbook

Operational commands and recovery for the package version in packages/version.json. All source paths are relative to this checkout. Consult [packages/README.md](../README.md) for installation and package trust.

## Support counts and capacity estimates

`bmctl capacity` and `ubus call bm.agent capacity` report a separate router-wide
`support` record for the 500 WAN / 1,000 LAN client IPv4 qualification target.
The same record appears in the app Capacity page and LuCI Services → Bored
Manager. `bm.wanbind info {"support":true}` explicitly requests these counters;
ordinary `info` polling avoids the extra configuration/lease scan. Older daemons
that do not advertise `supportAvailable` continue to work with unknown active
counts.

`configuredRead` and `activeRead` govern each metric. Do not convert null to zero,
or use `knownConfigured` / `knownActive` lower bounds as complete totals during an
audit. `exceeded` is a warning; configuration checks still apply the existing
technical and resource limits independently. The counts and qualification scope
are documented in [the module guide](../../openwrt/README.md#router-wide-support-target).
An active lease or binding is not a traffic test. Confirm per-client WAN
forwarding, normal notifications and sustained resource behavior on the measured stack
before declaring its target load supported.

The current release uses ucode by default. Keep the existing native artifact,
compatibility checks and fallback regression coverage, with automatic native
qualification disabled. Further C development, full A/B qualification and
native endurance remain deferred. Current acceptance still
requires normal ucode operation at 500 WANs/1,000 client IPs and 24-hour endurance.
Tested recovery remains active with its regression coverage. New or unfinished
after-fault, cold-boot and controlled-reconnect development/acceptance are
deferred; this does not make an
unpassed recovery check successful or remove the limitations below.
The rtnl interface-name repair remains relevant to ucode correctness even when
native is disabled.

### Observed netifd rule-flush limitation

The tested OpenWrt 25.12.5 `r33051-f5dae5ece4` x86/64 stack, kernel 6.12.94,
with `/sbin/netifd` SHA-256
`295bf6bf57d55738287af7b619951bd96d8c957319cb6b7fe9505e9a9e1bcb08`,
has an unresolved network-restart failure. On an otherwise empty VM, restarting
networking left 280 of 1,000 temporary rules, or 1,060 of 2,500 temporary rules,
and added a duplicate `main` and `default` rule. The zero-rule control retained
exactly the three default rules. No PPP pool or binding instance was active
in that diagnostic.

On the 500-WAN/1,000-client reference VM, the workload and per-client TCP/UDP
forwarding recovered, but the two excess default rules remained. This stack
has not passed the network-recovery gate. Passing latency and forwarding
checks does not establish full support at the target load. The existing rtnl,
network-shell and LuCI compatibility artifacts do not fix this netifd behavior.

Use the isolated [network rule-flush diagnostic](../../rig/README.md#network-restart-recovery)
to capture before/after state and prove restoration on an empty test VM.
Preserve failing evidence and inspect rule ownership before repair; broadly
flushing policy rules can remove unrelated routing decisions. Results for this
pinned stack do not establish the behavior of other firmware builds.

## First direct/inherit transition on a shared carrier

Schedule the first direct/inherit transition on a carrier shared with VLAN or
PPPoE interfaces in a maintenance window. On the tested firmware, introducing
an explicit parent device with the existing IPv6 setting can recreate its VLAN
children and interrupt their connections. Creating the parent in the same
reload does not avoid that interruption. Keep the shared-carrier warning and
confirmation; confirmation does not establish an interruption-free transition.

The current release preserves its IPv6 behavior. An interruption-free first
transition is deferred to a later version. The reproduction kept MTU at 1500;
it does not establish the effect of changing MTU on a shared carrier.

Before applying the change, save configuration and verify a console or restore
path independent of that carrier. Afterwards, check all affected VLANs and WANs,
the applied firewall rules, DHCP/DNS and per-client forwarding. A successful
configuration check or `fw4 print` alone does not prove that those rules were
applied. If these checks fail, retain the evidence and restore the saved
configuration through the independent management path before retrying.

## Firmware-specific rtnl compatibility package

This package is an option, not a requirement. Both `ucode-mod-rtnl` builds that
OpenWrt 25.12 serves (`2026.01.16~85922056` and `2026.07.09~b885dd0f`) return a
policy rule without its `iif` and `oif` names. Rule work continues on them: a
missing name does not make Bored Manager write or remove a rule it would
otherwise leave alone. What changes is text. Lists, `rules.txt` in a snapshot and
the rule monitor may show such a rule without its interface, call an
`iif wg0 lookup main` rule the main-table rule and so say of every binding after
it that it comes after the main table, count a rule bound to one interface as
outranking the bindings, or credit it to netifd. Check such a rule
with `ip rule show`. Install the backport only where those statements matter, or
where native is to be measured.

The two-field interface-name backport is a separate artifact, described by
`bm-rtnl-backport.json` and its detached signature. It is excluded from the
portable packages manifest and offline bundle. Its profile pins OpenWrt
25.12.5 `r33051-f5dae5ece4`, x86/64, x86_64 APKs and the exact original library.
The package changes only the rtnl library and its package file list; it does not
replace netifd, fw4, the interpreter or libucode. ARMv8 remains outside this
compatibility profile until it has its own verified binaries and rollback.

Before applying it in a maintenance window, verify the manifest with the public
keys shipped by bm-agent (`usign -V -p /usr/share/bm/keys/bm-release.pub -m
bm-rtnl-backport.json -x bm-rtnl-backport.json.sig`). Match `ubus call system
board`, `apk --print-arch`, `apk info -v ucode-mod-rtnl` and the SHA-256 of
`/usr/lib/ucode/rtnl.so` to that signed profile. Verify both downloaded APK
checksums against the manifest and retain the rollback APK outside the router
as well as locally. A package name or architecture match alone is insufficient.

Stop if the installed version is not the profile's original version. A router
that carries `2026.07.09~b885dd0f` (r3 or r5, which the 25.12 feed now serves) is
not covered by this profile: installing r91 there is a downgrade, and the
retained rollback APK is not the package that router had. Leave it as it is; rule
work runs on that build, with the same incomplete lists.

Back up configuration and confirm an independent console/restore path before
stopping services. In the maintenance window, install the verified backport APK
with `apk add --allow-untrusted --force-reinstall ./ucode-mod-rtnl-2026.01.16~85922056-r91.apk`.
The explicit APK trust override is permitted only after the detached signature
and artifact digest have been verified. Restart consumers that had the old
library loaded; Bored Manager requires bm-agent, bm-pppoe and bm-wanbind to restart.
Check the installed library digest, backend report and kernel rule/route/address
parity before proceeding with normal traffic or native qualification.

Rollback uses the retained, verified original APK with the same force-reinstall
operation, followed by the affected service restarts and a digest/configuration
comparison. The original library's known interface-name defect returns with it,
and with it the incomplete lists. Do not leave out the restart: a service that
re-checks its libraries while the loaded one differs from the one on disk stops
its rule reads and writes until it is restarted; setup and diagnostics remain
available. A successful backport build or install does not itself qualify native
performance or enable automatic native selection.

For a local build, use `scripts/build-rtnl-backport.py` with a Linux SDK directory,
the pinned original APK and a new output directory. Its recipe in
`packages/compat/ucode-rtnl/recipe.json` pins the SDK archive, ucode source, patch
and package recipe; `--sdk-archive` verifies the original archive when available.
The build report distinguishes that check from validation of an existing SDK's
firmware/target and source recipe. The builder restores the SDK recipe after
success or failure and refuses an existing transaction lock or output directory.
Final CI signs the compatibility manifest separately with the release key.

## Firmware-specific ubusd compatibility APK

The pinned OpenWrt 25.12.5 x86/64 profile has a separate ubusd compatibility
recipe in `packages/compat/ubusd/recipe.json`. It cleans pending messages and
queued commands when a client disconnects. Owned messages whose allocation,
including the private header, reaches 2,048 bytes use zeroed anonymous mappings;
the final reference returns that backing with `munmap`. Smaller allocations
remain on the heap. Shared wrappers retain their borrowed-data semantics and
queued copies own their backing. The wire format, one-MiB message limit and
logical transmit-queue limit remain unchanged.

The compatibility package has release suffix `r95`. It preserves the original
package scripts, dependencies, ownership and package records; its runtime payload
change is `/sbin/ubusd`. The public libubus library is unchanged. Mapping adds
syscalls and page/VMA costs, so build success or flat post-request RSS alone does
not qualify loaded-router resource stability or performance. The default Bored
Manager backend remains ucode and automatic native qualification remains disabled.

Build as a non-root SDK user on a Linux filesystem, with output outside the
source repository:

```sh
python3 scripts/build-ubusd-backport.py --sdk /srv/openwrt-sdk \
  --output /srv/build/ubusd-01 --rollback-apk /srv/original/ubusd-2026.06.28~24864e78-r2.apk \
  --sdk-archive /srv/downloads/openwrt-sdk-25.12.5-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst
```

The builder uses an isolated source/build tree and leaves the SDK recipe intact.
It validates the pinned source, patch and original APK, runs message-lifetime and
allocation-failure tests with the target musl loader, and exercises bounded private
socket children including exact PING echoes and queued large replies. Those local
tests are distinct from target-VM and normal-operation acceptance. They do not
certify every ancillary-FD forwarding path or absence of leaks. Supplying the
optional SDK archive verifies its checksum separately from checking an already
unpacked SDK's firmware/target and source inputs.

Keep `bm-ubusd-backport.json`, its detached signature, the compatibility APK and
the exact original APK together. They are outside the portable bundle and have
no automatic installer. Verify the manifest against a shipped trusted release
key and compare every artifact digest before a separately planned platform update.
An unsigned local build is a test artifact. Recheck the exact firmware revision,
architecture, installed package and running executable; copying or replacing an
APK does not by itself prove that procd is serving the new executable.

Core-daemon activation requires an independent console, configuration backup and
a verified way to restore the original package. Account for its RPC users in the
maintenance procedure. After procd starts the selected executable, verify both
its installed path and `/proc/PID/exe` against the manifest binary digest. The
planned service initialization order for Bored Manager and its HTTP bridge is
`bm-agent`, `bm-pppoe`, `bm-wanbind`, `rpcd`, then `uhttpd`. Verify complete state,
kernel correspondence, WAN device/uptime continuity, client mappings, fresh HTTP
sessions/logout and forwarding before accepting that transition. Restoring the
original package needs the same activation and verification; rollback is not
proof that either version meets the load or resource gates. Hardware qualification
and any cold/fault recovery acceptance remain separate from an ordinary VM run.

## Firmware-specific network shell compatibility files

The matching OpenWrt 25.12.5 x86/64 profile also needs the small `network.sh`
cache fix when the complete interface dump exceeds the shell's argument or
environment limit. The fix keeps the cache in the shell and passes JSON through
standard input. It preserves the complete dump and does not change netifd, fw4,
ubus limits or the DNS process FD limit. A dump beyond ubus's own limit still
requires separate diagnosis.

`bm-network-backport.json`, its detached signature, `original.sh`, `patched.sh`
and `apply-network-backport.sh` form a separate compatibility artifact. They are
excluded from the portable bundle. The files are not an APK: `/lib/functions/network.sh`
remains owned by `base-files`, and removing Bored Manager must not remove it.
The profile pins firmware revision, target, APK architecture, base-files owner
and both original/patched digests. It does not apply to other firmware versions.

Keep these files together, with a copy outside the router. Before running the
installer, verify the manifest with `usign -V -p /usr/share/bm/keys/bm-release.pub -m
bm-network-backport.json -x bm-network-backport.json.sig`, then independently
compare every file's SHA-256 with the signed `files` entries, including the
installer. During key rollover, try the additional shipped `.pub` keys explicitly;
at least one must verify successfully. The usign `-P` directory mode expects
fingerprint filenames, which differs from this package's named `.pub` files.
In a maintenance window with an independent console and config
backup, run `sh apply-network-backport.sh check` followed by
`sh apply-network-backport.sh apply`. The tool repeats signature, payload and
installed-firmware checks, refuses unknown or linked files and replaces the
library atomically while preserving its mode/owner. It does not restart services.
Restart dnsmasq through its init script, then check LAN DNS over TCP/UDP,
upstream DNS, DHCP renewals and forwarding before accepting the change.

`sh apply-network-backport.sh rollback` restores the verified original file;
restart the affected services and verify configuration and operation again.
The original size defect returns after rollback, so a loaded router needs a
previously verified recovery procedure or the preserved firmware/configuration
backup. A successful file rollback alone does not prove service recovery.
Recheck compatibility after a firmware/base-files upgrade; never force a patch
over an unknown digest. The optional trusted-key-directory argument is for an
explicit trust selection, including isolated tests; release verification uses
the public keys shipped with bm-agent.

DNS listeners should cover the managed LAN networks. On the reference rig,
`list interface 'lan'` in its dnsmasq UCI section avoids opening listeners on
every PPP WAN; with multiple LANs, list each intended network and verify its
DHCP/DNS service. Record this configuration with performance results. The
network shell fix does not by itself solve an exhausted DNS socket/FD budget.

Build the artifact with `scripts/build-network-backport.py --sdk PATH --output
NEW_DIRECTORY`; supply the pinned `--sdk-archive` to verify the original SDK
archive as well. The recipe is in `packages/compat/network-shell/recipe.json`.
CI signs its manifest separately at final release. A local unsigned build is
not a production installation artifact.

## Firmware-specific LuCI statistics compatibility files

The pinned OpenWrt 25.12.5 x86/64 profile also has a LuCI statistics defect:
`getOdhcp6cStats` first requests all network-device status. That call can fail
at the reference load and interrupt the netifd publisher. The compatibility
fix discovers published `odhcp6c.*` objects directly, reads only their
statistics and preserves the `result` object keyed by interface name. A
failed object-list read remains a failure; a disappearing publisher is skipped.

`bm-luci-backport.json`, its detached signature, `luci-original.uc`,
`luci-patched.uc` and `apply-luci-backport.sh` are a separate artifact outside
the portable bundle. The rpcd file remains owned by the exact `luci-base`
version in the manifest. Firmware revision, architecture, package owner and
both file digests must match. Never apply it to another LuCI/firmware version.

Before executing the installer, verify the manifest using a shipped trusted
public key, for example `usign -V -p /usr/share/bm/keys/bm-release.pub -m
bm-luci-backport.json -x bm-luci-backport.json.sig`. Independently verify all
three file hashes against its signed `files` entries, including the installer.
Use an approved maintenance window with an independent console, configuration
backup and a preserved copy of the artifact outside the router.

Run `sh apply-luci-backport.sh check`, then `sh apply-luci-backport.sh apply`.
The installer repeats the signature and compatibility checks, compiles the
staged ucode file and replaces it atomically while preserving owner/mode. It
does not restart services. Run `/etc/init.d/rpcd restart` from the management
shell, log in again if required, and verify Overview, Services → Bored Manager,
IPv6 statistics, navigation and the existing network workload.

`sh apply-luci-backport.sh rollback` restores the exact original file; restart
rpcd and verify operation again. The original statistics defect returns after
rollback, so do not use Overview as the sole recovery channel at high load.
The optional trusted-key-directory argument selects explicit trust for lab
checks; temporary lab signatures must never be treated as release signatures.
Recheck compatibility after firmware or LuCI upgrades, without overriding an
unknown checksum. The lab VM checks covered the empty DHCPv6 publisher case;
live IPv6-client traffic still requires target-specific acceptance.

Build with `scripts/build-luci-backport.py --sdk PATH --output NEW_DIRECTORY`;
add `--sdk-archive PATH` to verify the pinned SDK archive. The recipe also pins
the LuCI source commit. Final CI signs this manifest separately. Local builds
without the original SDK archive report `sdkArchiveVerified:false` and remain
preparation evidence, not signed production installation artifacts.

## Upgrading a router

### What each package's install and removal scripts actually do

By the time any of these three packages' own `postinst` runs, OpenWrt has
already done most of the work: apk's `post-install` wraps
`add_group_and_user`, then `default_postinst`, then the package's own body
with its shebang stripped (`openwrt-src/include/package-pack.mk:522-532`;
the same block builds `post-upgrade` from that output for an upgrade,
adding `export PKG_UPGRADE=1` first - `:542-546`). `default_postinst` (`openwrt-src/package/base-files/files/lib/functions.sh:400-410`)
ends by running `enable` (skipped when `PKG_UPGRADE=1`, `:405-407`) and then
unconditionally `start` (`:408`) for every `/etc/init.d/` file the package
ships - so both services are already enabled and already running, on the
files apk just unpacked, before a single line of `postinst` executes. `prerm`
is the mirror image on the way out: `default_prerm` runs first and has
already stopped and disabled the service (`pre-deinstall` only, never on an
upgrade - `package-pack.mk:548-556`), so a package's own `prerm` only has to
take back what it, specifically, put on the router.

| Package | `postinst` (beyond the restart below) | `prerm` (removal only) | `postrm` |
|---|---|---|---|
| `bm-agent` | `bmctl migrate` - a failed migration does not fail the install; the service refusing to start and `bmctl schema` explaining why is a state somebody can act on (`packages/bm-agent/Makefile:282-289`) | `bmctl config forget` - drops an armed guard rather than firing it, because reloading somebody's network as a parting gift on a deliberate uninstall is a surprise, not a safety net (`packages/bm-agent/Makefile:309-318`) | - |
| `bm-wanbind` | `/etc/init.d/dnsmasq reload` - the lease hotplug hook only takes effect once dnsmasq is told to rebuild its command line (`packages/bm-wanbind/Makefile:167-173`) | `bmwan flush` unless `PKG_UPGRADE=1` - takes every ip rule and firewall forwarding this package wrote off the router, because they mean nothing once nothing is left to maintain them (`packages/bm-wanbind/Makefile:188-197`) | `dnsmasq reload` unless `PKG_UPGRADE=1`, so it stops calling a hook that is no longer there (`packages/bm-wanbind/Makefile:202-207`) |
| `bm-pppoe-pool` | `chmod 600 /etc/config/bm_pppoe` - the conffile survives an upgrade with whatever mode it already had (`packages/bm-pppoe-pool/Makefile:147-158`) | nothing at all, deliberately - a pool's sections are the user's own `/etc/config/network`, and netifd dials them with or without a daemon watching (`packages/bm-pppoe-pool/Makefile:160-177`) | - |

Every one of those `postinst` bodies also does one more thing, and it is the
one that actually loads the new code:
`(sleep 3; /etc/init.d/<service> restart) >/dev/null 2>&1 &` - three seconds,
deferred, detached. Without it, `start` on a service already running with the
same command line does nothing (`instance_update`,
`procd-src/service/instance.c:1572-1592`, see below), so the daemon would go
on running the files apk just replaced while `bmctl version` - a fresh
process - reported the new release. It is deferred because an update taken
from the router runs `apk add` from inside that very daemon (`bmctl update`,
or the module's `update_apply`), and killing the daemon before it has
answered would look, to whoever asked for the update, exactly like the update
breaking the router.

### Which package installs first, and why

Install the compatible package set through the bundle installer. Both
`bm-wanbind` and `bm-pppoe-pool` depend on a compatible `bm-agent`, whose
`bmctl` supplies the schema gate all three init scripts run before registering
their procd instance. A schema newer than the installed code prevents startup
and directs the operator to `bmctl schema`; it does not enter a respawn loop.
See the package scripts and `start_service()` in
`packages/bm-agent/files/etc/init.d/bm-agent`,
`packages/bm-wanbind/files/etc/init.d/bm-wanbind` and
`packages/bm-pppoe-pool/files/etc/init.d/bm-pppoe`.

### Reloads, upgrades and rule preservation

All three current init scripts implement `reload_service` and omit
`procd_set_param file`. A configuration reload calls the daemon's ubus
`reload` method; failure to answer falls back to a service restart. Reloading
a binding configuration preserves unchanged instances and removes an old
instance's owned rules before replacing its configuration. Restarting only
`bm-pppoe` leaves its ordinary network sections and netifd sessions intact.

Every package's post-install script schedules a restart after three seconds
so the running process loads the installed code after the installer can reply.
Removing tracked conffiles avoids an additional procd restart caused solely by
changed file hashes; it does not make upgrades restart-free. When upgrading
from an older running instance that still tracks a conffile, the change to an
empty tracked-file list can itself cause one additional procd restart. Check
the source and recovery behavior of the actual old artifact; this mechanism
does not establish acceptance of an unavailable historical runtime version.

`bm-wanbind` normally flushes its owned rules and catch-all after the service
stops. During an APK upgrade, `PKG_UPGRADE=1` suppresses that flush both in
`service_stopped` and the package's `prerm` hook. The deferred restart inherits
that environment; the new daemon can adopt the retained rules. A normal manual
stop or uninstall still removes them. The `skipping flush on upgrade` log
identifies the chosen path, but rule and forwarding checks are still needed to
prove continuity. See `packages/bm-wanbind/files/etc/init.d/bm-wanbind:116-120`
and `packages/bm-wanbind/Makefile:192-205`.

procd's internal restart does not run `service_stopped`; it starts the new
process and invokes the init script's `running` verb. This differs from
`rc.common` stop/start and explains why rules can survive an internal restart.
The underlying behavior is documented beside `bm.api.procd` in
`packages/bm-agent/files/usr/share/ucode/bm/api/procd.uc`.

### Stable conffiles and defaults in code

The current package conffiles keep the established bytes for `bm_agent`,
`bm_wanbind` and `bm_pppoe`. Defaults for the following options live in code
when the option is absent; adding a default does not itself rewrite a user's
configuration. The shipped `bm_agent` has only `enabled` and `update_url`
(`packages/bm-agent/files/etc/config/bm_agent`). Preserve both pristine and
edited conffiles in installation and rollback checks against the actual old
and new artifacts.

| Option | Read at | Default | What it does |
|---|---|---|---|
| `dump_max` | `packages/bm-agent/files/usr/share/ucode/bm/api/netifd.uc:401-412` (`DUMP_MAX` at `packages/bm-agent/files/usr/share/ucode/bm/api/netifd.uc:315`) | `1160` | Above this known or configured interface count, aggregate dumps are refused before RPC, including boot/rejoin; continuous audit fills the views instead |
| `native` | `packages/bm-agent/files/usr/share/ucode/bm/api/fast.uc:151` | `auto` (also when absent) | Auto requires an accepted firmware/architecture/ABI/library profile. Explicit `1` permits a compatible candidate for measurement, while `0` uses ucode. Explicit `1` does not run native on an rtnl library known to drop the interface names of rules, and neither setting lifts the pause on a replaced rtnl library. |
| `guard` | `packages/bm-agent/files/usr/share/ucode/bm/api/guard.uc:189-193` | `auto` (from 3.0.0; `off` through 2.7.0) | Whether a write on the arming verbs takes a commit-confirm snapshot first; through 2.7.0 anything but `auto` read as off, and from 3.0.0 anything but `off` reads as `auto` |

APK records the pristine conffile checksum and uses it to distinguish a
package default from a user's edit. Keeping new defaults in code avoids an
unnecessary conffile change; it does not replace pristine/edited upgrade and
rollback checks. An operator can set an option in `/etc/config/bm_agent`,
commit that configuration, and reload the service. Changing the native binary
or a mapped library instead requires restarting affected services as described
below. The current guard default is `auto`; an explicit `off` disables
automatic commit-confirm snapshots.

### Native compatibility and fallback

`ubus call bm.agent info` reports the backend actually selected, its profile,
automatic qualification, fallback reason and rule-library status. The same
fields appear in the app, LuCI capacity panel and `bmctl capacity`. An older
agent without those fields displays unknown; native availability alone is not
proof of selection or qualification.

The catalogue at `/usr/share/bm/native-compat.json` pins the firmware revision,
architecture, native ABI, rtnl package version and exact hashes of the interpreter
and libraries. Loaded device/inode mappings must match the files checked on disk.
The native binary itself is hashed before loading and its mapping checked after
loading. Startup/reload checks are cached per process, not repeated each pass.
After changing a library, restart all affected Bored Manager services; a reload
cannot replace a library already mapped into a process.

The current x86/64 candidate is compatible but has `autoQualified:false`.
Automatic native qualification and its remaining A/B and sustained-run acceptance
remain deferred; current release acceptance uses ucode. ARMv8 builds are separate
from runtime qualification. Native missing, disabled or incompatible selects
ucode with a reason. A service that finds its loaded rtnl library different from
the one on disk pauses its rule reads/writes until it is restarted. Each service
checks once after a start; only bm-agent checks again, on a reload. bm-wanbind
does not, so after a library is replaced it goes on with the old one, without a
message, until it is restarted. A paused bm-wanbind says in the rule monitor and
in `bmwan verify` that the rules could not be read; a paused bm-agent says so in
the `rules.txt` of its snapshots. The list of bindings does not: it marks every
binding as if its rule were missing, which is no evidence that it is. Setup and
diagnostics remain available. A library known to drop the interface names of
rules does not pause rule work: its status is unknown, the reason says what is
missing, and native is refused. Unknown rule-library qualification is
reported as unknown and is not evidence of acceptance on that firmware.

## Reading a router that isn't doing what it should

### `bmctl info`: is anything listening, and does it agree with what's on disk

`bmctl info` asks the running daemon first: it calls
`bm.agent info` over the bus with a two-second timeout
(`bm.agent.ctl.info.live`,
`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/info.uc:595-607`), and
when something answers, that answer is what gets printed, verbatim, with
`service: running` set beside it - so `started`/`uptime` are the DAEMON's own,
never this short-lived CLI invocation's
(`packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli.uc:202-215`).
When nothing answers, `bmctl info` falls back to the same `info()` the ubus
object itself computes
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/info.uc:454-540`),
prints `service: stopped`, and forces `started` and `uptime` to `null` rather
than inventing a number out of the few milliseconds this CLI process has been
alive - the printing itself is `emitFields`
(`packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli_print.uc:70-83`).

```
$ bmctl info
name         bm-agent
release      3.0.0
apiVersion   4
schema       3
dataSchema   3
started      1699999000
uptime       431
enabled      true
updateUrl    https://github.com/.../bm-packages.json
features     [...]
provides     [...]
guard        {"armed":false}
interfaces   {"complete":true,"auditing":null}
service      running
```

The reply also carries `contractRev`, `methods`, `native`, `limits`,
`backend`, `arch`, `guardPolicy` and `featuresRead`, alongside the existing
fields. They describe the generated contract, actual backend/compatibility,
platform and readable features. See `info()` in
`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/info.uc` for the full
current shape. Additive reply fields increase the contract revision while
preserving the module API version and existing consumers. An example reply is
illustrative, not proof of compatibility with every historical package.

`service` is not part of `info()` at all - it is `cli.uc`'s own answer to "did
the bus call above land", checked separately from the file-backed facts
beside it, precisely so that "the files are installed" and "the service is
answering" read as the two different questions they are. A router where
`service` prints `stopped` has an install; a router where it prints `running`
but `bmwan`/`bmpppoe` cannot reach *their* daemons has a partial one.

The pair worth reading together is `schema` and `dataSchema`: `schema` is
what this build understands, `dataSchema` is what is actually on disk
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/info.uc:477-484`).
Equal is normal. `dataSchema` ahead of `schema` is a downgrade this build
refuses to run against - `bmctl schema` prints the refusal and why
(`packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli_print.uc:86-106`)
- and is exactly the state a `bmctl rollback` to an older release can produce
if the newer release had already migrated the data forward (see Rolling
back, below). `dataSchema` behind `schema` just needs `bmctl migrate`, and
`info`'s `guard` field is the same guard state `bmctl config status` reports
(below) - so `bmctl info` alone tells you whether a countdown is already
running before you go looking for one.

A router where `bmctl migrate` refuses outright with the slug
`migrations-unreadable`, instead of running or reporting a clean empty plan,
is not disagreeing with anything `bmctl info` showed above - it is refusing
to have an opinion. The refusal fires when `/usr/share/bm/migrations` will
not list at all, and it reads that as "this router's chain is unknown"
rather than as "there is nothing to run"
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/migrate.uc:270-276`).
Packages 2.5.0 did not refuse here: its `available()` folded that same
directory-listing failure into an empty array, so a migration directory that
would not open read exactly like a router already at the current schema,
and the router got stamped as migrated with data nothing had actually
converted (`migrate.uc:41-62` is where this file's own header records the
fold it replaced). The refusal is the deliberate fix for that silent
failure, not a regression this build introduced - a router that hits it
needs a person to look at the directory, not a retry. The fix is what the
sentence itself already says: read the permissions on
`/usr/share/bm/migrations`, put them right, and run `bmctl migrate` again.

### `bmwan rules`: why an address is not leaving by the WAN it should

`bmwan rules` asks the daemon for the actual `ip rule` table over ubus - it
needs `bm.wanbind` answering, and says so if it is not (the same
`call()` every `cli_rules.uc` verb routes through:
`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/view/cli.uc:224-246`) -
and prints one line per rule: priority, what it matches, the table it points
into, who wrote it, and whose it is:

```
$ bmwan rules
  PREF MATCHES                    TABLE OWNER     ID
 10000 from 192.0.2.10/32            21 bm-wanbind lan1 (office)
   this client is on lan1's pool, seated on wan2
 20000 to 100.70.1.1/32               31 bm-wanbind direct-pppoe
```

A router whose rules could not be dumped over netlink prints one sentence
instead of a table - "the router's ip rules could not be read, so this is not
a report of what it is doing"
(`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/view/cli_rules.uc:154-155`)
- never an empty table, which on this command would read as "no rules on this
router" (see `result.read` below).

Two things matter more than the table itself. First, a row's `reason` - the
sentence printed under a rule when the daemon has one - is the whole point of
this command over a bare `ip rule show`: it is what says *why* this address
is leaving the wrong way rather than merely that it is (`cli_rules.uc:166-174`
in the same file). Second, `result.read` (not `result.ok`) is what tells a
netlink dump that failed from a router that genuinely has no rules -
printing a table of nothing here would be the most misleading sentence this
command could produce on exactly the router that needed the truth
(`cli_rules.uc:147-156`).

Below the rule table, `bmwan rules` prints the `main` table's default route -
"no default route on `main`" is frequently the whole answer to "a binding
holds but this router is otherwise online" (`cli_rules.uc:190-202`) - and
then, per table, one of three states that read very differently on the wire
but look identical to a bare `ip route show table N`: a real way out (`via ...
dev ...`), a *deliberately* unreachable table (a held address whose WAN is
down, working as designed), or a table with no default route at all, which
stops nothing and means a rule pointing into it is doing nothing
(`cli_rules.uc:204-225`). When the router is large enough that
`--limit`/`--offset` paging kicks in, `bmwan rules --no-reasons` drops the
per-rule sentences to fit more rows, and `bmwan rules --limit 500` (or a
larger `--offset`) is how to see the rest (`cli_rules.uc:177-188`).

`bmwan check` rounds this out without a bus at all: it reads
`/etc/config/bm_wanbind` directly and prints every instance and binding this
build would refuse and why, and it works with the daemon stopped
(`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/view/cli_instance.uc:340-415`).
That is not the only state a flush ever runs in,
though: `bmctl config restore` and every guard expiry call `bmwan flush`
before their reloads with `bm-wanbind` still running
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/restore.uc:88,399-431`),
because a flush reads the configuration and the router rather than asking a
process that may not be answering - the same reason `service_stopped` calls
it (see Upgrading, above).

`bmwan verify` is a different tool for a different state: unlike `check` and
`flush`, it needs `bm.wanbind` answering
(`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/view/cli_rules.uc:249`,
the same refusal `bmwan rules` prints if it is not - `cli.uc:222-244`, the
`call()` both route through), and it compares what the daemon wants against
what the kernel actually holds, printing `missing` (wanted, absent - usually
meaning no pass has run yet, or something else is removing them) and `extra`
(present, unwanted - a section that moved or was deleted behind the daemon) as
two different faults with the same symptom (`cli_rules.uc:259-305`). It is the
command for a daemon that is up but disagrees with the kernel, not a
daemon-down tool like the other two.

### `bmpppoe status`: why a pool member is not up

`bmpppoe status` needs `bm.pppoe` answering (`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/view/cli.uc:93-112`)
and prints one row per pool with a state breakdown - up, dialling, down,
error, stopped - plus throughput:

```
$ bmpppoe status
bm-pppoe-pool 2.5.0 (module API 5), up 4021s

POOL         MODE    CARRIER      MEMBERS   UP DIAL DOWN ERROR STOP         RX         TX
office       multi   eth1              40   38    1    0     1    0    1.2 Mbit/s  340 kbit/s
```

Two follow-on lines matter more than the table for a member that will not
come up. `flow offload: off` under the table names the actual cost of not
having it on a pool past about 64 sessions - without it the kernel walks
every routing rule for every packet, which is what caps a router before
anything else does (`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/view/cli_print.uc:93-97`) - and a `netifd has not answered
the interface dump for Ns` line means every row above it is what netifd's
*events* last said, not a fresh read, and an address in that table may be
stale (`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/view/cli_print.uc:99-103`). `bmpppoe list --pool ID` goes one level down to
the member itself: section, VLAN, device, state, address, table, and the
`errorCode` a stuck member is failing with
(`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/view/cli_print.uc:117-136`). `bmpppoe reconcile` asks the daemon to re-read netifd
and the counters right now rather than waiting for its own timer
(`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/view/cli.uc:243-254`).

### The one log filter that actually works for all three daemons

All three daemons are started the same way - `command /usr/bin/ucode -R -S
<entry>` (`bm-agent:43`, `bm-wanbind:41`, `bm-pppoe:35`) - and procd's own
syslog tag for a service's forwarded stderr is the **basename of argv[0]**,
not the service name: `instance_stdio` builds it as
`basename(command[0])[pid]` and opens syslog with that as the ident
(`procd-src/service/instance.c:712-720`). Since argv[0] is `/usr/bin/ucode`
for every one of these three daemons, procd tags every line from all three
`ucode[PID]:` - never `bm-agent`, `bm-wanbind` or `bm-pppoe`. Filtering
`logread` by any of those three names against that tag finds nothing; what
tells one daemon's lines from another's is the message text underneath it.

The message text carries its own service tag. Every `notice()`/`err()`/`debug()`
call in all three daemons goes through the one shared `bm.lib.log` module,
which renders `<tag>: <level> <message>` and defaults `tag` to the constant
`'bm-agent'` (`DEFAULT_TAG`,
`packages/bm-agent/files/usr/share/ucode/bm/lib/log.uc:39`) until something
in the process calls its exported `prefix(name)`
(`packages/bm-agent/files/usr/share/ucode/bm/lib/log.uc:84-89`). `bm-agent`
never calls it, so its lines still carry the default; `bm-wanbind` and
`bm-pppoe` each call it as the FIRST statement of their own runtime
`main()`, ahead of even the compatibility refusal, so that refusal is
tagged too -
`prefix('bm-wanbind')`
(`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/runtime/daemon.uc:97`)
and
`prefix('bm-pppoe')`
(`packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/runtime/daemon.uc:136`).
So every line either daemon logs from that point on carries `bm-wanbind:` or
`bm-pppoe:` rather than the module's default, and **`logread -e bm-wanbind`
returns `bm-wanbind`'s own daemon lines** - `bm-wanbind`'s own init script
says so in a comment
(`packages/bm-wanbind/files/etc/init.d/bm-wanbind:47-49`: "tagged
`bm-wanbind` ... `logread -e bm-wanbind` is the filter"). Each init script's
own schema-gate line, printed with BusyBox `logger -t <service>` before
procd is even told about the instance (`bm-agent:38`, `bm-wanbind:35`,
`bm-pppoe:29`), carries that service's own name as its syslog tag too - so
`logread -e bm-wanbind` returns the binder's daemon lines and its init
script's, and nothing that belongs to the other two. All three together are
one filter: `logread | grep -E 'bm-(agent|wanbind|pppoe)'`.

One case still reads `bm-agent:` for a `bm-wanbind` or `bm-pppoe` line: a
daemon from an older build without a `prefix()` call still uses the default, so that
process logs everything under `bm.lib.log`'s own default for as long as it
runs. On a router caught mid-upgrade, the OLD `bm-wanbind`/`bm-pppoe`
process's lines are still under `bm-agent` until procd restarts it onto the
new build.

### A daemon command that hangs, and why its own timeout did not save it

`readiness`, `install`'s free-space gate, `snapshot`, `restore` (and
`guard`'s expiry through it), `tune`, `metrics`'s `logread` read and
`selftest` all run their shell work in the daemon's own process rather than
through the job executor `install`'s and `update`'s package steps use.
`readiness` calls `bm.api.shell.available()` directly
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/readiness.uc:104`);
`install`'s space gate calls `bm.api.apk.freeKb({fresh:true})` straight from
the step walk, never through the runner or the executor
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/install.uc:69-87,304`);
`snapshot` reads a package through `bm.api.uci_text.exportPackage`, which is
`shell.capture` underneath
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/snapshot.uc:75`);
`restore` calls `bm.api.shell.run` for its fallback binary and, on every
reload, `bm.api.procd.service` for whichever of `network`/`firewall`/
`dnsmasq`/`bm-wanbind`/`bm-pppoe` the restore touches
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/restore.uc:85-86,477-479`),
and `guard`'s expiry calls into `restore` for exactly that reload
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:95`); `tune`
reloads a service the same way, through `bm.api.procd.service`
(`packages/bm-agent/files/usr/share/ucode/bm/api/procd.uc:134,280`);
`metrics` rereads `logread` on its own cycle through `bm.api.logread.tail`
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/metrics.uc:68`); and
`bm.agent selftest` reads it again on demand, off the same list
(`packages/bm-agent/files/usr/share/ucode/bm/lib/selftest_list.uc:169`).
Every one of those calls carries a `timeoutMs`, and on a router where
nothing else is running, that number bounds the call exactly as its name
promises.

It stops bounding anything the moment an `install` or an `update` job is
outstanding. The daemon runs both jobs' long external work - `apk add`,
`apk update` - in a forked child through `bm.api.loop.task`
(`packages/bm-agent/files/usr/share/ucode/bm/agent/runtime/jobs.uc:1-8`,
`packages/docs/architecture.md`). A `loop.task` child is a CHILD OF THE
DAEMON PROCESS, and `system(argv, ms)` - what every command named above
eventually calls - waits out its timeout with `sigtimedwait` on `SIGCHLD`,
which is satisfied by ANY child of the process ending, not only the one it
spawned. Measured against this tree's own ucode build:

```
control      : status -9 after  501 ms   system(['/bin/sleep','5'], 500)
with sibling : status  0 after 5000 ms   the same call, with one
                                          popen'd `sleep 0.2` outstanding
```

(`packages/bm-agent/files/usr/share/ucode/bm/api/shell.uc:35-55`.) So while a
job is outstanding, a `readiness` check, a `tune` reload, a guard expiry's
restore or any of the others above does not time out at its own `timeoutMs`
at all: it waits for whichever child - the job's or its own - happens to
exit first, and if the job's own child outlives the window, the daemon's
call simply runs to completion instead of being killed.

What this looks like from outside is the daemon going quiet without dying:
it stops answering ubus - `bmctl info` gets no reply and falls back to the
`service: stopped` shape even though the process is still on the router (see
`bmctl info`, above) - while `logread` keeps showing the job's own lines
moving forward, because the job itself is not what is stuck. The fix
available today is the blunt one: find and kill the hung command - the one
that called `system()` and is still waiting on it, not the job - and the
daemon resumes on its own the moment that call returns.

The fix that would remove this instead of working around it is not done:
routing `readiness`, `install`'s gate, `snapshot`, `restore`, `guard`,
`tune`, `metrics`'s `logread` and `selftest` through `bm.api.loop.process`
in place of a synchronous `shell.run`/`shell.capture` call - `process()` is
the one call this file's own header names as the bound that survives a
sibling (`packages/bm-agent/files/usr/share/ucode/bm/api/loop.uc:401-405`),
and `api/procd.uc`'s own header already names the same remedy for
`service()` and says plainly that it is "not written yet"
(`packages/bm-agent/files/usr/share/ucode/bm/api/procd.uc:120-127`). Until
that lands, `timeoutMs` on any of the commands named above is a bound only
in a daemon that has no job outstanding.

### The commit-confirm guard, and getting out of a router that armed one

The guard is `bm-agent`'s own answer to "what if the change I am about to
apply cuts the connection I would use to undo it": arm takes a snapshot and
starts a countdown *before* the change; nobody confirming it in time restores
that snapshot and reloads the network on its own, with nothing on the far
end needed (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:1-24`). It
runs as its own procd service, `bm-guard`, deliberately separate from the
process making the change, so that a hung apply or an `ip rule` that cuts
SSH cannot stop the timer that would put things back
(`packages/bm-agent/files/etc/init.d/bm-guard:1-18`). The record lives at
`/etc/bm/state/guard.json` (`bm-guard:21`); the timer itself
(`/usr/libexec/bm/guard-timer.sh`) is the "dumbest process on the router" by
design - a loop calling `bmctl config expire` every two seconds and acting on
nothing but its exit code
(`packages/bm-agent/files/usr/libexec/bm/guard-timer.sh:1-35`) - so a router that reboots
mid-guard comes back, sees the record, and expires it immediately, which is
correct: a router that rebooted mid-change was never confirmed
(`bm-guard:9-12`).

If you can still reach the router while a guard is armed:

```
$ bmctl config status
guard on guard-update-2.6.0: 87s left (update-2.6.0)

$ bmctl config confirm      # keep the change; stops the timer, keeps the
                             # snapshot only for history
                             # (packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:375-391)
$ bmctl config cancel       # put the pre-change snapshot back right now,
                             # without waiting for the deadline
                             # (packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:443-449)
```

If you cannot reach it - which is the situation the whole feature exists
for - do nothing: at the deadline (`bmctl config guard --timeout N`;
default 120s, bounded 15-3600s -
`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:113,118-119,256-259`) the router
restores that snapshot itself and reloads, in that order, whichever of
`network`, `firewall`, `dnsmasq`, `bm-wanbind` and `bm-pppoe` the restored
packages actually need (a snapshot covering only `bm_agent` reloads nothing on
this list) - netifd before fw4 builds a ruleset against the interfaces that
exist, dnsmasq after netifd has made the bridges it serves, the two Bored
Manager daemons last because their rules describe all three
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/restore.uc:20-24,91-102`).
`bmctl config status` right after that reload shows "no
guard is armed"; a snapshot from the moment things went wrong is taken first
so there is something to read afterwards (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:408-411`).

A second guard cannot be armed while one is already active -
`bmctl config guard`, `bmctl update` and `bmctl rollback` all refuse with "a
guard is already armed - confirm or cancel it first" (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:140`) - so
a wedged automated flow (an `update` that armed a guard and then hung) has to
be resolved with `confirm` or `cancel` before anything else guarded will run.
Uninstalling is the one path that neither confirms nor cancels: `bm-agent`'s
`prerm` runs `bmctl config forget`, which drops the record and stops the
timer without restoring anything, because reloading somebody's network as a
parting gift on a deliberate `apk del` is a surprise, not a safety net
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/guard.uc:481-492,516-525`, `packages/bm-agent/Makefile:296-320`).

### Rolling back: a snapshot, a package set, or both

These are two different commands because they undo two different things.

`bmctl config restore <id>` puts a **snapshot** back - the UCI content of
every package that snapshot covers, `uci import`-ed and committed one
package at a time so a failure part-way leaves the packages that already
went back in place rather than a router half-described by two configurations
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/restore.uc:11-15`). It does not
touch which release is installed. `bmctl config list` shows every snapshot,
newest first, with the baseline marked and never prunable
(`packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli_config.uc:111-134`);
`bmctl config diff <id>` says what restoring it would actually change before
you commit to it (`packages/bm-agent/files/usr/share/ucode/bm/agent/view/cli_config.uc:163-204`).

`bmctl rollback` reinstalls the verified archives held in
`/etc/bm/packages/previous/`. After a successful router update or app install
from a pinned release or bundle, a changed archive set moves the saved
`current/` set to `previous/` and records the new archives in `current/`.
Reinstalling the exact same archive names and SHA-256s preserves both sets,
so a repair install does not erase the older release. A checksum or listing
that cannot be read during this comparison leaves the store unchanged and
reports a stash error; the packages have already been installed at that point.
The app calls `bmctl stash DIR --json` and reports whether a previous set is
actually available; saving the current set alone does not create one.
See `bm/agent/ctl/stash.uc` and `openwrt/main/agent/stage.ts`.

On the first install without a saved current set, the router cannot reconstruct
the old APK archives from installed files. The app reports this limit, and
rollback refuses without installing anything when no previous set exists.
Keep a verified bundle of the earlier release if that first upgrade needs a
package recovery path. Installing an individual APK by path does not stash a
complete package set.

`bmctl rollback` arms its own guard the same way `bmctl update` does, unless
run with `--no-guard`, and there is deliberately no migration step: going
back to an older build cannot move data forward, and if the release being
removed had already migrated the schema, the older daemon refuses to start
and says so via `bmctl schema` (`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/update.uc:1571-1575`, see `bmctl info` above).
**That is the case `bmctl config restore` is for**: the snapshot taken
automatically before the original update (or the guard's own
`guard-*` snapshot, if the update was still inside its countdown) is what
actually undoes a schema move that a plain package rollback cannot.

## Hardware acceptance

<!-- anchor:hardware-checklist -->
The full router checklist is recorded in [acceptance.json](../ci/acceptance.json).
Use the isolated [rig](../../rig/README.md) for the applicable normal-operation
checks, with backups and an independent console/restore path before changes.
Keep unfinished native and after-fault/cold/controlled-reconnect acceptance
explicitly deferred; a checklist entry is neither authorization to start it
nor a passed result. A local probe or VM result does not replace a hardware
result. Record firmware, architecture, backend, simultaneous WAN/client load,
package hashes and missing conditions. Installation, restarts, generated load
and cache dropping require the tool's maintenance mode.

### Writing a migration: what `ctx` carries, and why nothing may run outside `apply`

A migration file returns one object, and the two layers that read it split
validation between the API and model layers. `bm.api.bm_tree.migrations()`
loads the file and enforces what a directory listing can tell on its own -
that the file returned an object with an int `from` and an int `to` - and
drops a bad candidate out of the chain rather than raising
(`packages/bm-agent/files/usr/share/ucode/bm/api/bm_tree.uc:502-553`, the
type check at `:528`). `bm.agent.model.migration.validate()` adds the two
checks only the model may make: that `apply` is a function, and that the hop
moves exactly one schema step, `to == from + 1`
(`packages/bm-agent/files/usr/share/ucode/bm/agent/model/migration.uc:107-121`).
So the shape a migration file must return is `{ from, to, describe, apply }`:
`from` and `to` as integers exactly one schema apart, `apply` as a function,
and `describe` as an optional string - a missing one is quietly read as `''`
rather than refused (`bm_tree.uc:542-548`).

`ctx`, the object `bmctl migrate` hands to `apply`, carries four keys and
nothing else
(`packages/bm-agent/files/usr/share/ucode/bm/agent/ctl/migrate.uc:353`).
`ctx.state` is `bm.api.state`, unchanged in the four names a migration would
call - `read`/`write`/`remove`/`list` - for anything a step needs to
remember about itself outside the schema stamp. `ctx.cursor` is a uci
cursor factory, for a step that has to read or rewrite `/etc/config`
directly. `ctx.notice` and `ctx.debug` are `bm.lib.log`'s functions of the
same names, for the one line a migration is expected to leave in `logread`
when it runs.

`ctx.cursor` takes ONE object, not four positional arguments, and this is
the one substitution a migration author has to know about before reaching
for it. In packages 2.5.0, `ctx.cursor` was the raw `uci.cursor()` factory
itself, callable with up to four positional arguments in the order the C
module defines them: the config directory (default `/etc/config`), the
directory to save delta records in (default `/tmp/.uci`), the override
directory (default `/var/run/uci`), and a parser-flags object
(`ucode-src/lib/uci.c:151-172`). A `ctl` file may not import a C module
directly, so `ctx.cursor` is now `bm.api.uci.open`, which takes a single
options object and reads only its `.strict` field off it - the three
directory arguments are pinned at their defaults and there is no door
through which this call can move them
(`packages/bm-agent/files/usr/share/ucode/bm/api/uci_cursor.uc:188-198`).
Neither migration shipped today calls `ctx.cursor` at all - both
`001-pppoe-pool-v2.uc` and `002-wanbind-scoped-instances.uc` call only
`ctx.notice` - so this substitution is inherited rather than proven, and a
future author who writes `ctx.cursor(dir, dir2, dir3, opts)` on the old
four-argument assumption gets the new defaults back silently, with nothing
to say so: `open(opts)` takes exactly one parameter and every argument after
it is simply not there to receive (`uci_cursor.uc:187`).

Declare at module level, do nothing there. `bmctl selftest` walks the whole
migration chain by calling `bm.api.bm_tree migrations()`
(`packages/bm-agent/files/usr/share/ucode/bm/lib/selftest_list.uc:181`), and
that function reaches every candidate file's `describe` and `apply` through
`loader(path, {raw_mode:true})()` (`bm_tree.uc:520`) - which is `loadfile`
itself on every router; the one seam that can replace it is for a probe
alone and no router ever calls it (`bm_tree.uc:250-253`). Loading a file
this way RUNS everything that file does at module scope, on a real router,
the moment the selftest walks past it. That is deliberate and stays: a
selftest that skipped this read would not be reading what `bmctl migrate`
itself reads. What it asks of a migration author in return is that the
file's only observable effect sit inside the function it hands back as
`apply` - a `return` statement, a small table of constants, a regular
expression at the top of the file are all safe to load a hundred times on a
router that will never run them; a `uci` write, a `system()` call or
anything else with a consequence, sitting outside every function, is not,
because loading the file for its descriptor and running it are now the same
event.

Keep the single options-object contract when writing migrations. Directory
arguments are not supported by this wrapper; passing positional arguments
does not select alternate directories. Use `ctx.cursor({ strict: true })`
where a cursor is needed and keep all writes inside `apply`.
