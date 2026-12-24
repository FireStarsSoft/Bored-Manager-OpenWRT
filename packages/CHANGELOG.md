# Router package changelog

This file records the current source release and combined installation
regressions. Versions are independent of the desktop module: package tags use
`pkg-v<release>`, while module tags use `v<version>`. A source version or build
is not a publication or acceptance result. Older notes are available on
[GitHub Releases](https://github.com/FireStarsSoft/Bored-Manager-OpenWRT/releases).

[`version.json`](version.json) owns the package release, agent API version and
persistent data schema. Each object's contract also records its own API and
contract revision. See [the package guide](README.md) and
[runbook](docs/runbook.md) for current behavior and upgrade requirements.

## 3.0.0

Ucode remains the default backend. The tested optional `bm-native` artifact and
its exact compatibility/fallback checks are retained; no current profile enables
native automatically. Remaining C development, full A/B qualification and native
endurance remain deferred. Current normal-operation acceptance uses
ucode.

Binding reconciliation reuses gaps in rule priorities after reconnect or
restart. An unchanged client population no longer exhausts its priority range
through repeated loss and recovery of rules. Failed rule removals keep their
priorities reserved and are not counted as successful removals.

UI and LuCI data now install with explicit file and directory permissions,
including builds from Windows sources. The SDK collector rejects stale,
missing or changed payloads and incorrect permissions before exporting APKs.

Binding reconciliation reads every enabled dnsmasq lease file, preserves the
newest lease per MAC, and reports unread when any configured source is missing.
Dashboard/history and capacity observations keep unknown device, lease and
binding counts separate from measured zero. Tuning advice keeps its existing
formulas and minimums and identifies an incomplete observed load. The agent
contract revision is 17; its API version remains 4.

Checks on names, addresses and file names read a text with a line break the same
way on the ucode in the OpenWrt 25.12 images and on the newer one its package
feed serves. On the newer one such a text could pass when only one of its lines
was valid.

If the firewall step of a pool change is refused or does not commit, the edits
it had staged are taken back and edits others had staged before it are kept; if
that fails, the log says so. A pool delete does its firewall step first. If that
fails while the firewall configuration still names the pool, or is there and
cannot be read, nothing of the pool is removed, it goes on working, and the
answer says so. The same goes for a network configuration that cannot be read.
If its interfaces cannot be removed after that, the pool stays with its
sessions taken down, its firewall entries are put back, and the answer says
when they could not be. Deleting a pool made by a 1.x release still removes its
interfaces first.
The name of a pool's firewall zone can no longer start with a digit, because
fw4 refuses such a name. A pool an earlier release stored with one is listed
and can be deleted, but it gets no zone, and no other edit is accepted, until
it is moved to another zone; the log says so, and the other pools get theirs.

A new pool or a pool change that `/etc/config/network` does not take is undone:
the pool's record goes back to what it was, so it no longer holds back the
reloads of every other pool, and edits others had staged are kept. The answer
says so, and how many sessions a failed change had taken down. If the network
configuration cannot be read, nothing is written. A pool delete whose record
cannot be removed is no longer reported as done: the pool stays, its interfaces
and firewall entries are put back, and its sessions stay down; of a pool made by
a 1.x release only the record is left, and a second delete removes it. When a
record or interfaces could not be put back, the answer says so, and what ends
that or which command shows what is left.

Rule work continues on routers whose `ucode-mod-rtnl` does not return the
interface names of rules, which is the case for both versions OpenWrt 25.12
serves (`2026.01.16~85922056` and `2026.07.09~b885dd0f`).
The agent reports the rule library's status as unknown with the reason, native
stays refused, and lists may show such a rule without its interface. Rule work
still pauses when a service finds that its loaded library differs from the one
on disk, until that service is restarted. The rule monitor also recognises
netifd's own `iif lo` rule from a library that returns the names. The rtnl
backport is an option, not a requirement, and must not be installed over
`2026.07.09~b885dd0f`.

Two verbs leave the bus, `guard` grows into a string on `bm.agent` the way it
has been on `bm.wanbind` and `bm.pppoe` since 2.6.0, and the guard policy
default flips. `release` moves to **3.0.0** on the five base packages and the
optional architecture-specific native artifact; `bm.agent`'s
`apiVersion` moves to **4**, the number every module-facing change below moves
under; `configSchema` stays at **3** - nothing written to `/etc` changes
shape, so no migration ships with this release.

### Retained WAN identity while down

A down WAN whose netifd facts omit its routing table no longer makes existing
owned client rules stray before the WAN error grace expires. Reconciliation
uses a valid, uniquely owned configured table to identify those kernel rules
for current pool members. That identity does not make the WAN usable for a new
allocation. Unread or conflicting identity proof defers the affected instance;
removed or reconfigured WANs are not retained through an old table. The initial
saved-choice fallback policy is unchanged.

### Serialized network and firewall reloads

PPPoE pool reloads now run asynchronously and in sequence, retaining the
three-second coalescing window. Firewall reload waits for two complete network
readbacks matching the owned interfaces and their configured devices; this
barrier does not require PPP sessions to be up. The administrative budget is
120 seconds, with the existing 30-second service timeout.

An unresolved network request is not repeatedly issued while netifd may still
be applying it. Terminal failures retain pending work and a logged reason for
a later explicit edit or reload. A timed-out or unanswered firewall child does
not trigger an automatic retry. New edits are coalesced into the next
generation after the current operation finishes.

### Unread network configuration

A failed read of `/etc/config/network` preserves the last known PPPoE session
states and reports `read:false` with a recovery reason. The watchdog waits for
both configuration and netifd to be readable. LuCI and the app show the reason;
LuCI hides unavailable state counts until reading recovers, including when the
configuration file's modification time has not changed.

PPPoE startup and configuration rescans now read the network file once per
batch of pools. Each later batch takes a fresh reading, including recovery
after a read failure, while disabled sessions and unowned sections retain
their existing behavior.

### Notification subscriptions

Each subscription delivers a notification once, including after repeated
rejoins. The API replaces its existing registration before joining an object,
avoiding duplicate callbacks on firmware that automatically subscribes matching
objects. Manual subscription remains supported, and a failed detach does not
add another registration.

### Shared carrier changes

Pool preflight warns when a bare PPPoE interface shares a carrier with other
pools or VLANs. Applying IPv6 or MTU settings during reload can reconnect those
other sessions, including when an edit removes the bare member or moves it to
another carrier. LuCI shows this warning before writing and requires the user
to continue; changing the form discards that confirmation. Carrier ownership
and PPPoE IPv6 settings retain their existing behavior.

### Two verbs leave the bus

`bm.agent requirements` and `install_packages` no longer answer over ubus -
`packages/contract/gen.json` records both as retired. Neither question goes
unanswered: `readiness` is the verb that answers what `requirements` used to,
and `install_package` answers one package as a pollable job the way
`install_packages` answered a whole group synchronously. At a console neither
is missed at all - `bmctl requirements` and `bmctl install-group` reach
`bm.agent.ctl.readiness` and `bm.agent.ctl.install` in process, the way any
`bmctl` verb reaches its own controller, and neither command's own behaviour
changes. `done2`, the calling convention `bm/agent/ctl/router.uc` held only
for `install_packages`, leaves with it - three calling conventions (`sync`,
`done`, `job2`) are all the router needs now.

### `guard` is a string on `bm.agent`

From apiVersion 4, `bm.agent`'s arming verbs read the same `guard` argument
`bm.wanbind` and `bm.pppoe` already read: `'off'` runs the write with no net,
`'arm'` takes a snapshot first, a snapshot id joins a guard already standing,
and an absent key or `''` asks the policy. Of the three, `config_restore` is
the one whose behaviour changes along with its type: it really arms now,
through `bm/agent/ctl/guard.uc`'s `restoreGuarded`, which arms outside
`restore.uc` itself so that `cancel` and `expire` - which both call
`restore()` to put a snapshot back - never arm a second guard while undoing
the first.

`update_apply` and `update_rollback` still treat an absent key or `''` as
arm, regardless of the policy and exactly as they have since apiVersion 3:
these two do not follow `bm_agent.main.guard` at all, so the cut-over does not
quietly take away a net a caller never knew it had. What they no longer take
is the BOOL. The argument template says `string` from apiVersion 4, and ubus
checks a call against that template before any handler runs, so `guard: true`
from a module built against apiVersion 3 is refused on the wire and the update
never starts. That is R5's floor seen from the router's side: module 3.7.0 is
the floor for these packages, and an older one fails with a refusal naming the
argument rather than by having its change put back two minutes later. The bool
road inside the daemon survives for `bmctl`, which calls the controllers in
process and never crosses ubus. What is new is what
they refuse: a snapshot id, because both arm a guard of their own, named
after the release they are installing or reinstalling, and cannot run inside
somebody else's - a caller that names one is told to send `guard:"arm"`,
`guard:"off"` or no `guard` key at all instead.

`tune_set` gains the `guard` key too, so a caller can ask for a net around a
scale-limit write for the first time, but the verb stays on the never-arming
list: an absent key is `off` here even under the `auto` policy, because a
sysctl is undone by a second write and a module built before apiVersion 4
cannot know the key exists.

### The guard policy defaults to `auto`

`bm_agent.main.guard` read anything but `auto` as `off` through 2.7.0; from
3.0.0 the fold reverses, and anything but `off` reads as `auto`. Only an
explicit `off` disarms a router now, and the policy reaches every guarded
write on all three daemons, not only `bm.agent`'s own - a plain `ubus call
bm.wanbind bind` with no `guard` key now arms, where it ran bare through
2.7.0. The shipped `/etc/config/bm_agent` does not change: the default lives
in code rather than in the conffile, so a router upgrading from 2.7.0 picks up
the new default without anybody rewriting its configuration.

### Paging loses its legacy road

Every `paging.legacy` value is gone from `packages/contract/*.json`. A
request that sends no `limit` now gets the same page any other request gets,
rather than a road of its own that answered everything or answered a fixed,
unwindowed cap. `bm.wanbind rules` caps at 500 rows, both by default and at
the ceiling - it was a 2000-row default under a 5000-row ceiling. Four more
verbs move from answering every row on an absent `limit` to answering a
500-row page from this release: `bm.wanbind assignments`, `bindings`,
`layout` and `wans`, and `bm.pppoe carriers`.

<!-- anchor:after-installing-3.0.0 -->
### After installing

1. `ubus call bm.agent requirements '{}'` and `ubus call bm.agent
   install_packages '{}'` are both refused - the object no longer declares
   either method; `bmctl requirements` and `bmctl install-group ipfull`
   answer exactly as they did at 2.7.0.
2. `ubus call bm.agent info '{}'` reports `apiVersion: 4`.
3. `ubus call bm.wanbind bind '{"id":"bmd_test1","ip":"<a free LAN
   address>","wan":"<a WAN>"}'`, with no `guard` key at all, now arms a
   commit-confirm guard - `ubus call bm.agent guard_status '{}'` shows one
   standing straight afterwards. `uci set bm_agent.main.guard='off'; uci
   commit bm_agent` goes back to running every such write bare, the way a
   router at 2.7.0 always did.
4. `ubus call bm.agent config_restore '{"id":"<a snapshot>","guard":"arm"}'`
   now arms a guard of its own and restores the router if nobody confirms it
   in time, where the same call ran with no net at all through 2.7.0.
5. `ubus call bm.agent update_apply '{"guard":"<any snapshot id>"}'` is
   refused - the reason names the snapshot and says an update arms one of its
   own; only `guard:"arm"`, `guard:"off"` or no `guard` key at all is
   accepted.
6. `ubus call bm.wanbind assignments '{}'` with no `limit` key answers 500
   rows and `capped:true` on a router carrying more than 500, where a router
   at 2.7.0 answered every one of them unpaged.
7. `ubus call bm.wanbind rules '{}'` answers at most 500 rows.

<!-- anchor:after-installing-2.6.0 -->

8. Exercise a real different package set through app/CLI installation and
   `bmctl stash`, then verify `current`, `previous` and rollback checksums.
   An identical-set reinstall preserves the real previous set; an empty or
   unreadable store refuses rollback. Do not manufacture history by stashing
   the same set twice.
9. On a pristine install, `uci show bm_agent` contains no `guard`, `dump_max`
   or `native` option. `bmctl info` reports the current `auto` guard policy;
   native remains ucode by default. Edited conffiles survive installation and
   rollback. Explicit option changes follow the runbook's reload/restart rules.
10. Walk more than 500 assignments with explicit pages and compare the complete
    MAC/IP/WAN set with the kernel and leases. Preserve `total`, `capped`,
    `offset`, unread and audit state. A default 500-row reply is one page.
11. Snapshot retention keeps at most ten ordinary snapshots, three guard
    snapshots and the separate baseline, subject to the existing byte budget.
    Normal guard confirmation/cancellation leaves no armed guard or stale timer.
12. Verify package dependencies and schema startup gates for the actual old/new
    sets. `bmctl requirements` offers no `ip-full` installation requirement;
    policy routing uses rtnetlink. Unavailable historical artifacts remain a
    missing condition, not a simulated successful upgrade.
13. During a supported APK upgrade, verify that owned binding rules are retained
    while the new daemon starts, with no unintended flush. Record actual service
    identities and traffic continuity. Preserve normal stop/uninstall cleanup;
    do not require an obsolete historical restart count.
14. A configuration reload calls the daemon's reload method and preserves its
    PID when that method succeeds. A new executable or mapped library requires
    the documented restart; a failed reload may take the existing restart path.
15. Compare live object versions and method surfaces with the current generated
    contracts: `bm.agent` API 4, `bm.wanbind` API 4 and `bm.pppoe` API 6. The
    agent reports contract revision 17. Older/absent fields remain unknown.
16. Check current identifier validation through preview and apply, including a
    valid isolated `bmd_test1` binding. Confirm its guard and remove the owned
    test binding with the same safe cleanup. Refused changes preserve existing
    configuration and routing ownership.
17. `/etc/hotplug.d/iface/` has no retired `20-bm-wanbind` hook. Verify ordinary
    interface notification convergence with the existing rig's auxiliary UCI
    interfaces, without restarting services or reconnecting managed WANs.
    Keep full workload, mapping, process continuity and cleanup checks.

Items 8–17 retain the combined regression coverage referenced by `router-67`
in `packages/ci/acceptance.json`. The old 2.6.0 anchor is kept as a stable link;
these expectations describe the current candidate, including the changed guard
and paging defaults. Deferred after-fault/cold/controlled-reconnect cases are
not opened by this list. Record each unrun check and retain failed evidence.

### Separate ubusd compatibility artifact

The pinned OpenWrt 25.12.5 x86/64 ubusd recipe builds suffix `r95` separately
from the portable package set. It cleans queued client state and uses zeroed
anonymous mappings for owned message allocations of at least 2,048 bytes,
returning the mapping on the final reference. The public libubus ABI, wire
format and logical message/queue limits remain unchanged. Small allocations
stay on the heap. This has syscall/page/VMA costs and does not itself establish
24-hour resource stability. Build inputs, signatures, exact firmware matching,
activation and rollback requirements are in the
[runbook](docs/runbook.md#firmware-specific-ubusd-compatibility-apk).
