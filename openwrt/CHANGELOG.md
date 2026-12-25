# Module changelog

This file records the current source version and installation checks still
used by acceptance tooling. A version heading does not establish publication
or completed router acceptance. Older release notes are available on
[GitHub Releases](https://github.com/FireStarsSoft/Bored-Manager-OpenWRT/releases).
For current requirements and behavior, use [the module guide](README.md).

## 3.7.2

**The Router packages table shows the new versions by itself after an install.**
It was read once when the page opened, so it went on showing the old versions
until the page was opened again, although the install had worked. The same was
true after removing the packages. The table is now read again on the module's
refresh interval, like the other tables. With that interval paused it still
changes only when the page is opened again.

When a router has not answered yet, or did not answer the last time it was asked,
that table no longer says its packages are not installed. It says that the router
has not answered yet.

**Remove them now works on a router that started with packages 3.0.0.** It
always failed there and removed nothing, with "No such package:
luci-i18n-bm-vi": that translation package is no longer part of the set, and the
module named it anyway. The module now asks the router whether it is installed.
A router updated from an older set still has it, and it is removed there as
before.

The help for the bundle source said it needs no internet on the router at all.
Nothing is downloaded for a bundle, but a router that lacks an OpenWrt package
still gets that one from its own package feed. The help, the notes on the
Dashboard and Connection pages and the module guide say so now.

## 3.7.1

**Installing the router packages from the default source no longer uses the
router's own downloader.** With **The release this module was built against**
selected under Router packages, the install stopped after about a minute with
"would not download: exit 4". That could happen to anybody using that source:
the downloader in OpenWrt hangs on a long header line GitHub sends with release
files.

The machine Bored Manager runs on downloads the files now, checks each one
against the checksum built into this module, and sends it to the router over the
existing connection. The router checks it again before anything is installed. So
it is that machine that has to reach GitHub; the router uses only its own package
feed, and only for OpenWrt packages it is missing. An offline `.apkbundle` installs
as it did before.

When it does not work, the message says which part failed and what to do: the
download, a file that is not the published one, or the router not taking it.

A check of a package source that ends while an install is already running is now
refused. Before, it could switch that install over to the files of the check.

**Not fixed by this version:** the source **The latest release, fetched by the
router** and the command `bmctl update` still use the router's own downloader and
can fail the same way. Use the default source or an `.apkbundle` instead.

## 3.7.0

This version requires app **0.8.0**, including its router-backed table/select
sources. Search, sorting and pagination run on the router and retain complete
totals, unread/audit state and bounded-page metadata. Router pages remain inside
Services → Bored Manager in LuCI and use its session; reload and browser history
preserve the current query.

PPPoE summaries show the daemon's reason when network configuration cannot be
read, retain known pools, and clear the warning after recovery.

The check of an offline package bundle refuses an entry name with a line break,
and a size or checksum field with one between its digits, on both ucode versions
OpenWrt 25.12 serves, before anything is unpacked.

The table under Router packages shows a package as present only when the
router's agent reports it. The optional `bm-native` has no line there, because
this page does not check whether it is installed.

**One transport.** Every reading and every change now goes through the router's
own daemons over `ubus`; the two shell roads this module kept beside them - the
readiness probe and the collector's fast and slow sweeps - are gone. What is
left of the shell is five things, each of which has to be: the opening round
trip that asks who the login is, what the firmware says it is, which package
database is on disk and what `bm.agent info` answers; the router-package install
and uninstall path, which is how the daemons get onto a router that has none;
the `bmctl stash` that keeps a way back from an install driven from here; the
0600 file a pool spec travels in; and the one-word `true` that a guarded change
sends before confirming it - what that question asks is whether this connection
still carries a command at all, so it is the one question a daemon cannot be
asked to answer.

**This module manages routers with the Bored Manager packages at 2.6.0 or
newer.** Below that there is nothing to drive: an older router - or one with no
packages at all - shows the opening verdict with one row saying to install them
from Router packages, in Module settings, and nothing else is asked of it. An
agent whose module API is *newer* than this build knows is driven rather than
refused, with a row saying the module is the thing to update: with the shell
road gone, refusing it would leave no road at all.

### The router answers the readiness question

`bm.agent readiness` is the whole checklist - the release, the tools, the
services, the package database, the competing rules, the free space - decided
on the router off the router's own facts, and rendered here. The module's own
verdict is what is left when that cannot be asked: the four opening answers,
and the agent row that says why.

`ip-full` is no longer offered or required. Rules have been written over netlink
since packages 2.4.0, and the readiness verdict carries a `policyRouting` fact
read through netlink instead of a package to install.

### The Devices table, the interfaces and the limits are read over ubus

The fast tick is one `bm.agent dashboard` call, as it was from 3.6.0. The table
behind the Devices page is now `bm.agent devices` and `bm.agent interfaces`,
walked a page at a time on the ticks somebody is looking at the module, and the
slow tick is `bm.agent tune_get` for the scale limits and `bm.agent info` for
the router's own clock - which is what a lease's expiry is rebased onto, so a
router whose clock is a year out still shows a lease counting down correctly.
The PPPoE log lines that used to be read with `logread` reach the module as each
interface's own `errorCode`, folded in by the router.

A binding pool is still counted by the port its WANs sit on. Packages 2.7.0 add
`mainDevice` to an interface row for it: while a session is up its `device` is
`pppoe-<name>`, which says nothing about the port it dials on.

### Router limits have one writer

`bm.agent tune_set`, and nothing else. The SSH writer that wrote the same
`/etc/sysctl.d/60-bm-scale.conf` went with the 2.6.0 floor; an apply on a router
with no usable agent is refused with a sentence rather than falling back.

### Installing packages is the router's own job

**Install missing packages** sends one `bm.agent install_package` per package
and follows it with `install_status`: the router refreshes its package index
once, with the first package, runs each install as its own step, retries a
locked package database itself and falls back from `--force-reinstall` on an apk
that has never heard of it. The job can be cancelled between packages, and the
check reads free space off the readiness facts rather than running `df`.

### Router packages: a fifth source, and no `bmctl` over SSH

Fetching the latest release is now `update_check` (which refuses when nothing is
newer, and names the release when there is), then `update_apply` under the
router's own guard, polled through `update_status` until the router says it is
done, then a read-back and `guard_confirm`. A reply that never arrives - the
usual case, since the call answers only when the whole install has finished - is
read as "it started", not as a failure.

**The set this router ran before its last update** is the fifth source. It
drives `update_rollback` through the same three steps, so going back is a choice
on the same form rather than a command somebody has to type at a router shell.

### Five numbers that were never settings

`tableBase`, `rulePrefBase`, `directPrefBase`, `catchAllPrefBase` and
`catchAllTable` are refused by the Rules editor now, in the check and in the
apply. They are the stamps this module's 3.3.x records were written with and the
way it reads its own old rules; the numbers a new instance is built on are the
daemon's, and are edited on Connection, under WAN Binding. A pool created with
the table base left blank sends no `table_base` at all - the router picks its
own rather than being told a number this side merely remembered.

<!-- anchor:after-installing-3.7.0 -->

### After installing

1. Module settings, Router readiness on a router with packages 2.6.0 or newer
   shows the same rows `ubus call bm.agent readiness` prints at a router shell.
2. On a router with older packages, or none, every page shows one row naming
   Router packages, and `logread` shows no long probe command arriving.
3. The Devices table fills in on the Dashboard within a few seconds of opening
   it, and a lease's *Expires* counts down even on a router whose clock is wrong.
4. Module settings, Router limits reads the live conntrack and neighbour values,
   and an Apply lands through the router (`logread -e bm-agent` shows
   `tune_set`); on a router with no agent it is refused in a sentence.
5. Install missing packages installs `dnsmasq` on a router without it, one step
   per package, and Cancel between packages stops the job.
6. Router packages, source **The latest release, fetched by the router**,
   finishes and keeps the change; `bmctl rollback --list` then names the release
   it replaced, and source **The set this router ran before its last update**
   puts that one back.
7. The Rules editor refuses `rulePrefBase` and the four numbers beside it, and
   still saves the sampling interval, the scan interval, the event cap and the
   sticky cap.

## Retained compatibility verification (3.6.0)

The following seven-case list is retained for the `router-75` acceptance
requirement and its `after-installing-3.6.0` anchor. Apply it to the current
candidate. It is a current regression checklist, not a rewritten historical
release claim. The table case reflects current router-backed pagination and
the existing per-pool limit; missing hardware conditions remain unrun.

<!-- anchor:after-installing-3.6.0 -->

### After installing

1. The Dashboard on a router with packages 2.6.0 updates from one `ubus` call
   per tick; `logread -e bm-agent` shows the sampler running only while the page
   is open.
2. The History rail on that router has points at today's date, not at 1970.
3. An instance with more than five hundred seats exposes every assignment
   through the router-backed pages, with complete totals and read/audit state.
   Traverse each page and verify that no row is lost. Check every member of a
   pool within its existing 500-member limit; a larger pool is not required.
   The router-wide 500-WAN/1,000-client support warning remains separate from
   that per-pool technical limit.
4. With `option guard 'auto'` set in `/etc/config/bm_agent`: creating a PPPoE
   pool completes rather than failing part way with *a guard is already armed*.
5. On that same router, saving Daemon settings stays saved two minutes later,
   and a save whose confirm could not get through says so in the event trail.
6. An instance's log names the WAN a device moved off, and shows *held out of
   the queue* for a device taken off its WAN by hand.
7. After installing packages from Module settings, `bmctl rollback --list` on
   the router names the release that was just installed.
