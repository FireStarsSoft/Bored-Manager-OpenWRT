# Router and VM verification

Use this reference to choose a command family, then read its flags, admission
checks, result limits and cleanup. Examples describe reusable tools and fixture
defaults. They do not establish current target state or a completed result.

| Need | Reference |
|---|---|
| Read or diagnose current state | [Observe](#observe), [reusable commands](#reusable-test-commands) |
| Latency / throughput | [Backend measurement](#backend-measurement-and-restoration), [throughput](#throughput-at-a-prepared-wanlan-load) |
| Normal 24-hour operation / resource evidence | [Endurance](#continuous-ucode-endurance), [offline assessment](#offline-resource-observation-assessment) |
| Notify preparation and capture | [Reusable commands](#reusable-test-commands), [ordinary fixture](#idle-ordinary-notify-fixture-qualification) |
| VM setup / exact resume | [Isolated maintenance](#isolated-vm-maintenance), [resume descriptor](#exact-scale-vm-resume-descriptor) |
| Owned client retirement / IPv4 alignment | [Retirement](#explicit-retirement-of-stale-ready-client-fixtures), [alignment](#explicit-address-only-alignment-of-owned-ordinary-client-fixtures) |
| Physical router | [Physical maintenance](#physical-router-maintenance) |

## Shared execution and evidence rules

- The example profiles describe **bm-scale-s500 — 127.0.0.1:2222** (load) and
  **bm-upgrade-acceptance — 127.0.0.1:2223** (upgrade). These loopback endpoints
  are isolated rig defaults. Set credentials and actual target details in a
  private profile, then verify identity and current state before use. Record
  the target and conditions; VM evidence never substitutes for hardware acceptance.
- Follow each command's current identity/jobs/lease/source/ownership guards and
  numeric caps. Maintenance needs authorization, independent console and verified
  backup. Examples/stalePID/success flags grant nothing; offline/plan/local modes
  keep their stated scope and do not acquire a new VM dependency here.
- Freeze inputs; separate mutable test/cache/journal/scratch, use bounded runners
  and qualified runtimes. Keep tracing/resource diagnostics out of performance.
  Preserve failed raw/partial journals and unknown/capped/read fields; unread is
  not zero. A local or collection pass does not establish workload, delivery,
  recovery or performance; later cleanup does not erase a failed operation.
  Public raw output excludes secrets.
- Use only documented owned cleanup. Direct-child exit/host timeout does not prove
  descendant/guest closure; retain unknowns and complete existing safety undo,
  without automatic business retry/adoption/guard waiver.
- The support target is **500 logical WANs and 1,000 managed LAN client IPv4
  addresses simultaneously across the router**, counting shared WANs once.
  Current qualification uses ucode and normal 24-hour operation. Completed
  recovery/native artifacts and safety cleanup remain. Cold/after-fault/
  controlled-reconnect and unfinished native development/acceptance are
  deferred; their recipes remain references. Larger stress fixtures do not
  extend support. Automatic native qualification stays disabled.

### Explicit upgrade fixture handoff

`lab_resume.upgrade_graceful_handoff(owner, destination_profile, report, save)`
is separately authorized normal-fixture preparation, not resume/package rollback/
coldboot acceptance. Origin: exact management-only **bm-upgrade-acceptance —
127.0.0.1:2223**, original successfully preflighted `IdleSession`, console/config
backup and no KIT/staging/arm/package mutation. Finish read-only full baseline,
payload and namespace close while the guest is live under its origin lease.

The existing console schedules one identity/boot/config/native/UCI-guarded
graceful poweroff; ACK proves scheduling only. Observe the same PID/start/argv
for≤180s; uncertainty/reuse/timeout stops without kill/retry. After intent, do
**not** call generic `owner.close()` in `finally`: live SSH close is already
done. Stopped-phase checks cover original lease/source/provider/local pins,
absent PID/listeners, readable image descriptor/mapping census and no loop
attachment; no guest restoration/normal-undo result is invented after shutdown.

Only then hash/copy the offline image within a separate180s to a fresh empty
physical canonical `bm-upgrade-acceptance/work`. Owned paths must be disjoint;
copy uses nofollow/exclusive create/native+body brackets/free-space/fsync.
Retain the original root/image and partial destination on failure; never
remove/adopt/overwrite it. The origin lease does not lock the new root. Later
checkpoint/start needs its own canonical lease, free ports, no image opener
and fresh startup ownership. Explicit owned-endpoint proof/lifetime is required
for retained peer/links/QEMU; this helper starts/tears down nothing. SCALE
poweroff/backup helpers and resume defaults stay unchanged. Local fixtures do
not prove live shutdown/copy/legacy forwarding/restored-package acceptance.

## Reusable test commands

For ordinary initial acquisition with retained fixtures whose configured lease
source no longer contains their pairs, `dhcp --expected-addresses <old-ack.json>
--expected-addresses-sha256 <sha256> --lan 1000` is an explicit opt-in. The pinned
same-boot ACK file supplies expected MAC/IP hints only. All 1,000 ready fixtures
must match before any packet; every accepted ACK must be newly received with a
fresh transaction. A matching NAK or alternate OFFER/ACK stops immediately.
There is no fixture repair, IP/configuration/lease-file write or automatic retry.
Partial server leases are real side effects: keep the durable bounded journal,
raw report and current lease observation, then inspect before another window.

The plan uses a 900-second command ceiling; the original producer deadline and
all other DHCP modes remain unchanged. Run this maintenance operation only in
an approved bounded window with current target/lock/console/backup/pressure
guards (930 seconds plus 5 seconds owned close, CPU 75 seconds, address space
1 GiB, rate 40 packets/s, window 4). These host bounds do not prove guest cleanup.
Forwarding requires all 1,000 new ACKs, current configured active leases and
unchanged fixture/configuration/source bookends; partial acquisition cannot
qualify forwarding. Old lease absence alone does not prove expiry.

`verify-payload-vm.py` compares the installed files of the three portable
backend packages with a sealed source snapshot and the package collector's
generated registry metadata. Validate the inputs offline first:

```sh
python3 -B rig/verify-payload-vm.py \
  --profile /private/scale.json --profile-sha256 PROFILE_SHA \
  --source-manifest /sealed/source-hashes.json --source-manifest-sha256 MANIFEST_SHA \
  --source-report /sealed/result.json --source-report-sha256 FREEZE_REPORT_SHA \
  --out /private/new-payload-plan --plan
```

For a read-only VM run, use a new output directory and omit `--plan`.
Modified backend conffiles additionally require all four pinned flags:
`--config-report`, `--config-report-sha256`, `--config-baseline` and
`--config-baseline-sha256`. The witness must be a normally restored boundary
run or a closed peer activation/rollback, with its linked raw boot/config
reads and source hashes. A state dump alone cannot authorize an override.
Without this witness, only the source defaults are accepted.

The shared target lock covers the reads and provenance checks. The verifier
checks type, mode, owner, bytes and unique installed-file lists, then rereads
all metadata, checksums and lists before the closing identity/config fence.
Unread data or drift fails. The total read window remains 180 seconds with
bounded batches and child cleanup; it is not an atomic filesystem snapshot.
No guest file is uploaded or written, no package is installed and no service
is restarted. `payloadVerified` covers these backend files only; UI, LuCI,
native binaries, firmware and functional workload acceptance remain separate.

### Ordinary interface notification convergence

`notify-converge-vm.py` checks an already prepared 500-WAN/1,000-client
scale VM without down/up operations on any PPPoE WAN. The offline plan does
not contact the guest:

```sh
python3 rig/notify-converge-vm.py --profile /private/scale.json \
  --plan --out /private/notify-plan-01
python3 rig/notify-converge-vm.py --profile /private/scale.json \
  --maintenance --out /private/notify-01
```

The live run requires root, the shared target lock, an owned running VM,
root serial console, no pending UCI changes and no existing `bmn*` sections.
It saves the original network bytes, UCI view, IPv4 rules and full reference
workload. Ten auxiliary UCI bridge interfaces receive 20 seeded toggles,
an all-up burst, an all-down burst and a reload before deletion. Polls are
at least two seconds apart and query only the named netifd statuses, plus
the paginated `bm.agent interfaces` and `bm.wanbind wans` views. A page must
report `read:true`; exact names, up state, layer-3 device and IPv4 must match.
Convergence is bounded by 35 seconds, and deletion by 60 seconds. Timings
retain the observed truth-change interval and its conservative upper bound.

Acceptance additionally requires 500 PPPoE sessions without increased
redials, unchanged session layer-3 devices and nondecreasing uptimes,
continuous module/platform process identities, and the same MAC-to-WAN
mapping for all 1,000 clients. Cleanup always runs, restores the exact
network bytes after verifying the UCI view, and requires the original IPv4
rules. Preserve failed results; `--cleanup-from /private/notify-01/result.json`
retries only that receipt's owned cleanup on the same guest boot, with a
new `--out` directory. Foreign pending changes or a changed boot refuse
cleanup. Inspect a failed cleanup before any new run.

This is a black-box state-convergence check. It does not count delivered
callbacks or qualify interfaces created dynamically outside UCI, real WAN
reconnects, throughput or production operation. Pass-duration counters are
reported separately and do not certify performance. Pure helper tests run
with `python3 -m unittest discover -s rig -p test_notify_converge.py -v`.

For an offline comparison of captured reference states, use:

```sh
python3 -B rig/compare-state.py \
  --before /private/before-state.json --before-sha256 BEFORE_SHA \
  --after /private/after-state.json --after-sha256 AFTER_SHA \
  --wan 500 --lan 1000 --out /private/new-state-comparison
```

Inputs must be pinned regular files within4MiB; links, partial/unread rows and
source/input drift refuse. Output retains raw inputs and every client/WAN
change. `--ready-sessions` plus `--ready-sessions-sha256` can pin one complete,
uncapped WAN page to identify changes after readiness. A completed diff exits0
even when `strictRestored=false`: the cold-boot oracle owns strict restoration;
`configuredRemapKernel` is a separate diagnostic for matching captured policy
and unchanged config. Missing policy/timing is unknown. `acceptance`,
`workloadVerified` and `guestBootQualified` stay false: no live reads or DHCP,
sticky, forwarding or causal acceptance.

When a workload has failed, `diagnose-vm.py --profile /private/scale.json
--out /private/new-diagnostics --samples 3 --interval-seconds 10` retains
info/stats, paginated sessions and assignments, kernel state and logs even
when the expected workload is incomplete. It only reads the isolated scale
or upgrade VM and its owned peer. Up to 32 binding instances and 6,000 rows
per scope are collected; unread/capped pages are recorded explicitly.
`acceptance` stays false: collection completion never proves recovery.
`readComplete` also requires successful reads and readable pages. `readFailures`
includes failed guest commands inside a successful console exchange, partially
collected console blocks, SSH failures and peer command exits. Missing firmware
facilities such as PSI or `wchan` remain explicit failed reads, not zero values.
Use a private evidence directory because logs may contain device identities.
If SSH is unavailable, use the same command with `--console-only --samples 1`.
It sends short read-only commands through the owned VM's serial console and
retains the management addresses, SSH listener, firewall input chains and
logs. The scale VM also records QEMU's network and user-mode forwarding
tables. The shared target lock prevents this from overlapping another
controller's recovery; the boundary controller calls it while holding that
same lock, before attempting rollback after a failure.
The console capture also records infrastructure process wait state, FD/socket
identities, resource limits and the route to the management gateway.
`--fw4-inputs --maintenance --samples 1` instead captures the full netifd dump
and `fw4 print`, retains missing/unread data, and compares active input rules,
configuration, firmware source and boot before/after. It never applies the
rendered ruleset. A dump can expose a firmware fault, so this option is an
isolated-VM maintenance diagnostic with a verified serial path, not normal
observation or an acceptance verdict.
Combined with `--console-only`, the same option retains a rendered ruleset
through serial when SSH is unavailable. The boundary controller also keeps a
separate live syslog stream before mutation so a reconnect storm cannot erase
the triggering messages. That stream never carries control calls or bypasses
checks of new SSH connections.

`trace-vm.py --profile /private/upgrade.json --out /private/new-trace
--strace-bin /private/verified-musl-strace --maintenance` checks the known
diagnostic binary hash and captures ten seconds each for netifd and ubusd.
The guest helper bounds output and detaches with SIGTERM, verifies the original
process survived, and serial transfer keeps checksums and explicit truncation.
It never builds C, restarts a service or changes firmware. Tracing changes
scheduling and must be kept out of the performance acceptance runs.
`support-boundary-window.py` accepts the same optional `--strace-bin`; it stages
the tool while SSH works and captures a failed state through serial before
rollback. Without that option it performs the usual console capture only.

Read-only notify readiness inventory
-----------------------------------

`trace-vm.py --notify-readiness` inventories an isolated VM without installing
or attaching strace, invoking `set_data`, changing UCI or restarting services:

```sh
python3 -B rig/trace-vm.py --notify-readiness --interface wan \
  --profile /private/upgrade.json --out /private/new-notify-readiness
```

Add `--plan` for a local plan with no VM contact. Readiness forbids
`--maintenance` and `--strace-bin`; normal tracing still requires both its
existing binary and maintenance opt-in. Only the exact named scale/upgrade
loopback profiles are admitted. The existing exclusive target lease and host
QEMU ownership are checked before reads and again at closing; an active job's
lock is never bypassed. Do not run against an active scale measurement.

The bounded guest projection pins netifd/ubusd/ucode and selected runtime
libraries, records exact process PID/start/executable/UID and argv digest,
and hashes finite hotplug consumers with fixed token-presence summaries.
Interface status is reduced in the guest to up-state, recognized semantic
metadata key/type entries and an unlisted-key count. Values, arbitrary argv,
UCI configuration and consumer script bodies are not retained. Missing, unread, capped
or changed evidence stays explicit; an absent consumer directory does not
mean a successful empty census. Reads have a shared 90-second host deadline,
30-second command ceiling, 128-KiB stdout/16-KiB stderr caps and a guest
ucode system deadline of 25 seconds with 20-CPU-second/64-MiB limits.
The existing supervisor owns its direct collector child; fixed collector
source is sent on bounded stdin without guest staging or a timeout applet.
The child uses `ucode -- - interface hostname`: the option delimiter precedes
the stdin source operand so the collector receives exactly the two arguments.
Completion requires exactly one supervisor success marker and no additional
stderr. Only private host evidence is written.

This first-stage coarse inventory leaves the candidate actor key unknown.
`complete` describes unchanged readable observations and closed local SSH
process groups. Guest direct-child deadline/resource limits bound collection but do not
independently prove closure of every remote child. It does not prove
binary/source correspondence, hotplug safety or a safe restorable metadata
actor. `safeActor`, `applied`, `liveReady` and acceptance
remain false; sourcePublished, brokerForwarded, sourceToCallbackLatency,
globalBacklog and deliveryDrop remain null. Existing tracing is unchanged.

`trace-vm.py --notify-tracing-readiness` is a separate read-only kernel census:

```sh
python3 -B rig/trace-vm.py --notify-tracing-readiness --plan \
  --profile /private/upgrade.json --out /private/new-tracing-plan
python3 -B rig/trace-vm.py --notify-tracing-readiness \
  --profile /private/upgrade.json --out /private/new-tracing-census
```

It shares the exclusive lease, ownership checks, fixed stdin supervisor and
resource limits above. It forbids `--notify-readiness`, `--interface`,
`--maintenance` and `--strace-bin`. It reads fixed kernel identity/config
flags, selected installed binary hashes, optional tool presence and metadata
from tracefs only when already mounted. It never mounts, registers or attaches
probes, writes tracing controls, reads `trace_pipe`, installs or restarts anything.
Kernel config input is capped at 256 KiB compressed and 1 MiB decompressed;
controls and per-CPU 0/1 statistics/profile summaries have fixed small caps.
Probe names and raw config/mount-table bodies are not retained. Counter values
remain exact decimal strings and may change between snapshots; their path,
state and identity, static controls, binaries and kernel identity must remain
unchanged. Missing optional config/tools/tracefs is explicit inventory evidence,
not capability qualification. Missing required binaries, unread/capped data or
static drift prevents completion. `complete` describes this bounded census;
`capabilityQualified`, `safeActor`, `liveReady` and acceptance stay false and all
five notify metrics stay null. The supervisor attests its direct collector
child only; helper descendant closure and probe/loss/clock/source correspondence
remain unqualified. Use a fresh output and an idle isolated target; an active
scale job's lease cannot be bypassed.

`measure-notify-vm.py` captures an extra diagnostic subscriber to
`network.interface` for up to ten seconds on **bm-scale-s500 —
127.0.0.1:2222**. Use a new private evidence directory:

```sh
python3 -B rig/measure-notify-vm.py --profile /private/scale.json \
  --mode passive --seconds 10 --maintenance --out /private/new-notify
python3 -B rig/measure-notify-vm.py --profile /private/scale.json \
  --mode reconnect --seconds 10 --section r5101 --maintenance \
  --peer-profile /private/closed-peer/result.json --peer-profile-sha256 PEER_SHA \
  --wire-clients /private/current-renew/raw.json --wire-sha256 ACK_SHA \
  --out /private/new-notify-reconnect
```

Add `--plan` for offline input checks. Live execution requires root on POSIX;
controlled reconnect also requires a valid closed managed-peer proof, current
DHCP ACKs and the existing console/configuration backup checks. The observer
arms before the selected WAN's down/up leg under the same controller and
exclusive target lease. Its bounded window need not cover the later full
recovery; existing recovery deadlines, kernel/traffic checks and watchdog
restoration remain in force. Capture or publication failure remains a failure
and retains the original error while cleanup and WAN recovery are attempted.

The retained raw callback payloads, ordered occurrences and monotonic window
prove only what this extra subscriber received. Repeated payloads remain
separate occurrences; payload hashes are not unique wire event identities.
Source-to-product-daemon latency, source/broker delivery loss and backlog
remain unknown (`null`), and `measurementComplete` remains false. History
eviction is not delivery loss. Keep this diagnostic out of performance runs.
Syntax checks and local fixtures do not prove the real VM's ubus/resource
lifecycle or end-to-end notification delivery.

`measure-notify-vm.py --mode backlog` is a separate read-only queue measurement
on either named isolated VM, **bm-upgrade-acceptance — 127.0.0.1:2223** or
**bm-scale-s500 — 127.0.0.1:2222**:

```sh
python3 -B rig/measure-notify-vm.py --profile /private/upgrade.json \
  --mode backlog --queue-probe /private/retained-ubusd-queue-probe \
  --queue-samples 30 --queue-interval-ms 100 --maintenance --plan \
  --out /private/new-queue-plan
```

Remove `--plan` and use a fresh output directory for the live measurement.
Planning contacts no VM. The supplied probe must be the retained 24,088-byte
binary with SHA256 `84b94c57687f42cbd0f1de5ed265497315101ced8c70b79448abd4b73c040330`.
The controller neither builds C nor installs a package. It requires the exact
`/sbin/ubusd` SHA256 `9f81168df31477b241dc47273fc9ebed8dad0e0cbe36fa76c28faa00987499a0`,
the fixed layout, x86_64/kernel 6.12.94, and the platform's UID81 ubusd identity.
It rechecks guest boot, ubusd PID/start ticks/argv/UIDs, executable/configuration/
package-database hashes, local inputs, host/QEMU identity and the shared lease.

Defaults are 30 samples at 100 ms. Limits are 1–100 samples, 10–1,000 ms
intervals, a requested span below ten seconds, and an actual capture duration
including the last read of at most ten seconds. Actual monotonic timestamps and
read costs are retained. The transport supervisor has a separate 25-second
ceiling; a delayed capture exceeding ten seconds remains failed. The controller
has a 180-second outer deadline, 20-second guest CPU/64 MiB address-space limits,
an 8 MiB stdout cap, and a 16 KiB stderr cap. Every sample and the footer must
agree; unstable scans, malformed or capped output, identity drift, and cleanup
failure invalidate the measurement while preserving raw output or its marked
partial prefix.

`queueMeasurement.metric` names `sampledAllClientTxqBytes`, endpoint
`ubusd:all-clients:txq_len`, unit **bytes**. Each sample sums `txq_len` across all
ubusd clients, including zero-length queues; details list only queued clients.
Two matching bounded memory scans per sample are a consistency check. They do
not prove an atomic snapshot or a continuous peak, and sampling adds read cost.
Kernel socket queues remain a separate unread value. `deliveryDrop` stays null
without a source-to-recipient join; `globalNotifyAccepted`, `acceptance`, and
`current500Wan1000LanAccepted` stay false. `measurementComplete` applies only
to this queue scope. A quiet upgrade-VM window cannot qualify the 500 WAN/1,000
LAN workload. Existing subscriber/reconnect modes keep their original guards.

The helper is staged only in the new controller-owned `/tmp/bm-rig-transition-*`
directory. Cleanup verifies directory/file metadata, hash and exclusive contents
before deleting that helper and removing the empty directory. A partial stage,
ambiguous mkdir result or changed ownership is retained with cleanup false and
the exact temporary path in the report; reconcile that evidence and live
ownership before any manual cleanup. The controller does not restart, stop or
ptrace a daemon, change configuration/firmware, or create traffic.

`build-notify-receiver-trace.py` builds an offline, exact-source diagnostic
variant for the actual PPP and WAN binding receivers:

```sh
python3 -B rig/build-notify-receiver-trace.py \
  --source /private/frozen/source --manifest-sha256 SOURCE_MANIFEST_SHA \
  --out /private/new-receiver-variant
```

It preserves the original business function bodies and adds a bounded
monotonic callback/normalize/fold trace. The output pins four original files,
their diagnostic replacements and one owned helper for restoration. The
generator does not install files, restart services or grant a live run. Use
only a controller with the shared target lease and verified original-source
restoration. Receiver traces prove callback-to-fold observations; source
publication, broker delivery, global backlog and permanent loss remain unknown.
Incomplete captures, ambiguous occurrences, typed payload changes and source
drift fail. Keep diagnostic variants out of the portable package set and
untraced performance measurements.

`measure-notify-receiver-vm.py` owns the temporary diagnostic installation and
restoration on **bm-scale-s500 — 127.0.0.1:2222**. Run from a frozen source
with a verified managed peer and current DHCP ACK proof:

```sh
python3 -B rig/measure-notify-receiver-vm.py \
  --profile /private/scale.json --maintenance --mode reconnect --section r5101 \
  --source-manifest-sha256 SOURCE_MANIFEST_SHA \
  --peer-profile /private/closed-peer/result.json --peer-profile-sha256 PEER_SHA \
  --wire-clients /private/current-renew/raw.json --wire-sha256 ACK_SHA \
  --out /private/new-receiver-window
```

The controller verifies the complete original workload, console recovery,
source, identities and target lease. It restores the four original receiver
files and removes only its owned helper, retaining kernel, sticky and client
TCP/UDP evidence before and after. The selected WAN's down/up boundaries must
fall inside both actual ten-second receiver captures. `--mode passive` collects
without the reconnect leg; an empty passive window does not prove zero loss.
`collectionComplete` describes the capture and `complete` also requires verified
restoration and closing publication. Neither establishes full source-to-receiver
delivery, backlog or permanent loss; these stay unknown. Do not run this traced
diagnostic concurrently with a performance measurement.

For an ordinary window on the supported original peer, select the explicit
passive owner instead of a managed activation:

```sh
python3 -B rig/measure-notify-receiver-vm.py \
  --profile /private/scale.json --maintenance --original-peer --mode passive \
  --source-manifest-sha256 SOURCE_MANIFEST_SHA \
  --wire-clients /private/current-renew/raw.json --wire-sha256 ACK_SHA \
  --out /private/new-original-receiver-window
```

This mode requires a fresh original host/QEMU/peer identity and guest boot under
the shared lease, current 1,000-client ACKs, full 500-WAN/1,000-IP state, kernel
and persisted sticky choices, and 2,000 TCP/UDP flows at each functional boundary.
Preparation and restoration restart only PPP/WANbind; agentd, netifd and ubusd
must keep their exact generations. No intentional WAN action, reboot or netifd
restart is admitted. Each receiver has a fixed 4 MiB/4,096-record writer budget,
sharing the existing 8 MiB/8,192-record total, 64 KiB record bound and ten-second
recording limit. Receipts retain both actual windows and their measured overlap;
they do not imply ten seconds of simultaneous coverage. Original files, workload,
watchdog/children and closing publication must all be verified. The managed mode
keeps its existing admission and limits. Source publication, delivery/drop,
global backlog and source-to-callback latency remain unknown with explicit
reasons; this ordinary callback-to-fold diagnostic does not qualify the complete
end-to-end path, endurance or performance.

`wire_producer.py` qualifies the existing pinned strace 6.17 byte output against an
owned local Linux Python socketpair fixture. It uses a new private output
directory, the same frozen candidate's rig helpers and an explicit manifest
beside `source/`. Set the binary and manifest variables to their physical paths
and exact SHA256 pins. Configure `WIRE_PYTHON` as the absolute physical Linux
Python executable in the controlled runtime, and `WIRE_OUT` as a fresh private
output path that does not exist:

```sh
"$WIRE_PYTHON" -B rig/wire_producer.py \
  --strace-bin "$BM_WIRE_STRACE_BIN" \
  --strace-sha256 "$BM_WIRE_STRACE_SHA256" \
  --source-manifest "$BM_WIRE_SOURCE_MANIFEST" \
  --source-manifest-sha256 "$BM_WIRE_SOURCE_MANIFEST_SHA256" \
  --out "$WIRE_OUT"
```

Missing or symlinked inputs refuse execution. The tool does not discover a
binary through PATH, install packages, build dependencies, attach to a supplied
PID or run VM commands. Its named helper pins and manifest are rechecked at
closing; that provenance does not replace the frozen candidate's full gate.

Direct mode requires the tracer's actual ELF interpreter. When an explicit
SDK runtime is needed, append all four paired arguments:

```sh
  --loader "$BM_WIRE_LOADER" --loader-sha256 "$BM_WIRE_LOADER_SHA256" \
  --libgcc "$BM_WIRE_LIBGCC" --libgcc-sha256 "$BM_WIRE_LIBGCC_SHA256"
```

The pinned `libc.so` and `libgcc_s.so.1` originals must be physical regular
siblings. ELF interpreter/dependency checks reject unsupported roles or extra
dependencies. Only those two libraries are copied into the new owned
`runtime/` directory; original and copy pins are rechecked before launch and
at publication. The fixed argv uses the owned loader with `--library-path`
pointing to that directory. Only the owned child loses `LD_*` environment
variables. There is no library discovery or fallback installation. Direct
mode leaves native host dependency pins unread.

The two trace profiles share a ten-second deadline, 8 MiB of encoded capture,
8,192 records and 65,536 encoded bytes per record. Raw trace, fixture receipts
and diagnostic stderr count together; owner control channels are separately
limited to 16 KiB each. Runtime input/copy payload has a separate combined
8 MiB ceiling and staging remains inside the same deadline. The limit flags
can only lower these ceilings. Retained prefixes and partial runtime copies
remain explicitly incomplete. Only the owned process group is signalled and
the existing bounded runner reaps its direct child; these checks are not a
filesystem quota or a guarantee of hard cleanup termination at ten seconds.

The candidate profile uses `-s 65536 -xx -v --trace-fds=198,199`; the legacy
`raw=all` profile must demonstrate byte-parser refusal against the same fixture.
Qualification requires all eight syscall grammars, ordered iovecs, successful
returned prefixes and an actual cross-iovec short return. A pointer in a
successful byte call fails. Ellipsis, truncation, unfinished/resumed records,
missing channels or an incomplete footer fail. Failed calls, including EAGAIN,
retain raw pointer/errno evidence without adopting successful bytes;
zero return is not generic EOF proof. Unknown channel totals remain null with
their known subtotal and unread channel names.

Use the bounded local test runner for `test_wire_producer`,
`test_wire_producer_lifecycle` and `test_wire_producer_runtime`. Parser replay,
artificial ELF inputs and fake child transport verify their own layers only.
The separate real-binary gate is mandatory and outside default discovery.
From `rig/` in the controlled Linux runtime, export the four binary/manifest
variables above and explicitly invoke it under the bounded gate:

```sh
"$WIRE_PYTHON" -B -m unittest wire_producer_integration_test -v
```

For owned SDK runtime, also export all four `BM_WIRE_LOADER`,
`BM_WIRE_LOADER_SHA256`, `BM_WIRE_LIBGCC` and `BM_WIRE_LIBGCC_SHA256` variables.
Missing runtime or pins is a failure, never a skip. A saved true result requires
its matching `result.closed.json` receipt and actual process exit zero.
Publication and subsequent source/runtime/raw/deadline checks retain the first
failure, quarantine only this run's unclosed candidate/receipt, and attempt a
durable false result. Keep failed raw and closure evidence.

Scope: local profile byte mechanics only. FD epochs, framing, subscriber census,
delivery/drop/backlog, clock alignment, live readiness and VM/performance
acceptance remain unqualified; timestamp text stays raw evidence. See the
[shared evidence rules](#shared-execution-and-evidence-rules).

The receiver owner prepares an identity/hash-pinned batch script before the
critical span. One bounded owned command writes the arm file and returns both
exact active receiver statuses with guest `CLOCK_MONOTONIC` write brackets and
receipt time. The arm budget remains two seconds; each capture remains ten
seconds. PID/start, argv, root/run token, source/control/module/runtime bytes,
raw sink identities, status schema/census and the shared target lease must agree.
Missing, malformed or late receipts refuse the WAN action.

The existing one-cycle reconnect call remains the only admission seam. Its
fixed `rig500` action for the selected `r5101..r5600` WAN is checked against the
exact command envelope and sent in-process through libubus after a fresh guest
window fence. Actual before/after guest clocks surround the action; imported
reports or caller-supplied commands cannot authorize it. Full preparation,
closing and final source/artifact inventories remain mandatory. During the
critical span, every transport immediately retains both bounded raw channels
and conservatively reserves their maximum failure prefixes; JSON publication
and full directory discovery wait until closing. Untracked files, encoded
report expansion, missing paths or closing drift fail the diagnostic.

Critical source checks rehash the sealed executed/import closure, including
runpy scripts, tool aliases and fixed subprocess inputs. These and the guest
identity/module/runtime/owner/control checks are sequential brackets, not an
atomic filesystem snapshot. An unrelated full-tool source drift may use the
still-verified prepared closure for exact original restoration, while the final
verdict remains failed. Executed-source or identity drift refuses that foreground
route and retains the independent watchdog recovery state. Host monotonic
checkpoints record guard, inventory, put, status, save and batched transport
costs; unfinished checkpoints remain unknown. They do not assign causality.

`ubus_wire.py` supplies the offline decoder for full ubus/blobmsg frames and a
bounded `Reassembler` for explicitly identified socket streams. Use
`decode_frame()` for one exact frame and `ucode_projection()` only when its typed
payload has no ambiguous names or values. Preserve the original bytes and every
ordered occurrence, including duplicates. A stream's boot, process start, FD-table
generation, socket inode/epoch and direction must come from separate capture
proof; the codec does not discover them or grant a live capture. Opposite read
and write directions may share an active FD only with the same proved generation.
Framing completion is separate from delivery, clock alignment and subscriber
census. Missing bytes, censored streams or repeated sequence candidates must
remain incomplete or ambiguous. Run its local regression suite with
`python3 -B -m unittest test_ubus_wire -v` from `rig/` using the bounded test runner
for candidate verification.


Offline notify candidate composition
------------------------------------

`notify_wire_path.py` replays retained complete syscall records and compares
source, broker and actual receiver occurrences. It writes only a new private
output directory. It never launches a process, attaches a tracer, contacts a
VM, mutates a WAN, builds C, installs code or grants a live run.

Place this helper and its regression file beside the exact existing
`wire_producer.py`, `ubus_wire.py`, `notify_receiver_trace.py` and their existing
dependencies in a separately frozen candidate. V1 modifies none of those
helpers. Run with the pinned physical Python executable under the existing
bounded local runner; do not use an actively mutated source or the source of
an active measurement:

```sh
"$PINNED_PYTHON" -B rig/notify_wire_path.py \
  --request /private/request.json --request-sha256 REQUEST_SHA256 \
  --out /private/new-notify-path
```

The request has exactly `schema:1`, `streams:[]` and `receivers:[]`.
Each stream has exactly `id`, `role`, `key`, `aligned` and `raw`.
`raw` has exactly `path` (absolute physical regular file) and `sha256`.
The `key` fields are the codec's `StreamKey`: `boot`, `pid`, `start_ticks`,
`fd_table_generation`, `fd`, `socket_inode`, `socket_epoch`, `direction`.
Canonical stream IDs start with a lower-case letter and contain at most
64 lower-case letters, digits or hyphens.

Fixed roles and directions are:

| Role | Direction |
| --- | --- |
| source | write |
| broker-ingress | read |
| broker-egress | write |
| pppoe-ingress | read |
| wanbind-ingress | read |
| agentd-ingress | read |

Roles and stream keys are caller declarations, not an independently qualified
netifd/ubusd/module census. `aligned:true` permits candidate decoding from byte
zero but proves no prewindow alignment. `aligned:false` retains the successful
byte digest and censorship without searching for a plausible frame header.
Duplicate epochs and simultaneous PID/FD rebinding declarations refuse.
Different boots cannot produce candidate edges.

Each receiver has exactly `role` (`pppoe` or `wanbind`), `raw`, `status`,
`runId`, `pins`, `generation`, `limits`. Raw and status use the same
path/SHA256 pair. Other fields are the exact existing receiver analyzer
contract. V1 calls that analyzer before exporting callback entry occurrences;
tokens, raw payloads, monotonic entry times and its existing fold links remain
associated. A receiver ingress declaration must match the validated callback
boot/PID/start generation before becoming a candidate. Agentd has no invented
callback/fold trace.

Caps stay at 8 MiB shared retained input, 8,192 trace/receiver records,
65,536 encoded bytes per syscall record, 32 streams, 8,192 candidate edges
and 8 MiB per output JSON. Receiver limits are the exact existing fixed
profiles; status is at most 16 KiB each. The replay uses `parse_record()`;
the socketpair qualifier's `parse_capture()` and FD 198/199 filter remain
unchanged. Short writes contribute only their successful returned prefix;
EAGAIN contributes no successful bytes, and zero write never establishes EOF.
A malformed record taints the remaining stream; no suffix resynchronization
is attempted. Previously decoded occurrences and every raw ordinal/refusal
remain retained.

`OFFLINE_CANDIDATE_LINKS` compare complete frame bytes for source→broker ingress
and broker egress→receiver ingress. The broker remap candidate uses sequence,
method and exact typed callback projection; observed peer/object IDs remain
in the frame evidence, and this comparison does not prove their mapping.
Receiver ingress→callback candidates compare object ID, method and typed
payload in the same declared/validated process generation. Repeated
sequence/payload candidates remain distinct and ambiguous. No nearest-time,
greedy matching or payload deduplication is used. Scalar types, signed zero,
array order and exact double bits are preserved; table field order has no
callback meaning. Unsupported notification projections remain retained with
their error and do not produce guessed edges.

Every edge has `qualified:false`. Syscall timestamp/duration text remains raw,
uncalibrated evidence; no realtime-to-monotonic conversion or latency estimate
is performed. Socket closing always uses `observed_eof:false`: each active
stream stays right-censored under the existing codec contract. A quiet file
can have zero observed frames; a validated quiet receiver can have zero
callbacks. Neither proves zero source publication, loss or queue depth.

All five full-path metrics are unconditionally null in V1: `sourcePublished`,
`brokerForwarded`, `sourceToCallbackLatency`, `globalBacklog`, `deliveryDrop`.
Missing prerequisites and reasons remain explicit. Source/broker metrics need
independent full-window producer/epoch/alignment/census proof; clock latency
also needs independent clock calibration and uniquely proved lineage.
Global backlog/drop require independent queue and drain evidence. User-supplied `qualified` booleans are not an accepted schema.

`complete:true` means offline processing completed without a retained error.
It grants no complete socket stream, live readiness, delivery measurement or
acceptance. `acceptance`, `liveReady`, `measurementComplete` and `VMContacted`
are always false. Original raw files remain referenced by physical identity,
size and SHA256 pins, with opening/closing reads. Four named source modules
are fenced; this is not the full import closure or a substitute for the frozen
candidate gate. Candidate occurrences retain exact byte spans and the raw
syscall ordinals that contributed those spans.

Only adopt an offline result with its matching `result.closed.json`, exact
result hash, successful process exit and no `result.failed.json` marker. The result body is immutable after
its first publication; `publicationClosed:false` in that body is provisional.
The closure receipt establishes closing publication. Postpublication drift
keeps a false receipt with `resultMustNotBeAdopted:true` and the original first
error, even if the earlier provisional body said offline processing completed.
Closing failures never become success through later checks. Failed prefixes
and receipts are preserved. Drift during closure-receipt publication creates
the separate durable `result.failed.json` marker and returns a failed exit;
the earlier receipt remains immutable and cannot be adopted.

`test_notify_wire_path` checks offline frame/syscall/callback composition and
physical publication: ambiguity, partial IOV/writes, censoring, malformed/typed
payloads, clock/generation, quiet/cap/hash/symlink refusal and postpublication
drift. Under the shared evidence rules, real-binary qualification, realucode,
frozen whole gate and independent live proof remain separate.


`restore-mappings.py --profile /private/scale.json --maintenance
--before /private/failed-case/before-0-state.json --before-sha256 <saved-sha256>
--wire-clients /private/current-renew/raw.json --out /private/new-recovery`
is an explicit manual repair for **bm-scale-s500 — 127.0.0.1:2222**. It checks
the reference configuration, packages, firmware and all client/WAN identities,
backs up the current configuration and state, and uses the existing
`unassign`/`pin` methods for only the clients whose WAN changed. It frees those
seats before pinning them so that correctly mapped clients are not evicted.
Every hold intent receives a corresponding pin attempt even if a later call
fails. It verifies the kernel, persisted choices and every client's TCP/UDP
traffic afterwards. It never rewrites a lease/state file or fabricates kernel
rules. A failed test remains failed: manual repair is not proof of automatic
rollback, and an incomplete repair keeps its raw evidence and pending work.

`forwarding-diagnostic.py --profile /private/scale.json --out /private/new-diagnostic
--wire-clients /private/current-renew/raw.json --maintenance` samples daemon
pass timing, RPC cost, CPU, memory, process identity and FD counts while the
existing 1,000-client forwarding case runs. The guest observer stops after
900 seconds or an explicit controller marker. Guest and host observations
are retained as JSONL. A single completed pass between samples can yield an
exact duration and phase timing; multiple passes cannot identify which one
was slow. Collection completion is separate from acceptance, and diagnostic
polling overhead must not be mixed into the main performance benchmark.
`--rounds 2` or `--rounds 3` repeats the same flow sweep under one observer.
The 900-second bound remains fixed; observer expiry before the last flow
finishes is an incomplete collection. Kernel policy, client mapping and
configuration are compared before and after the sweeps.
Use `summarize-observer.py --run /private/finished-diagnostic --out
/private/new-resource-context.json` to correlate recorded slow passes with
neighboring guest and host samples. CPU counters precede RPC reads; process
counters follow them, so the report retains separate window durations. Host
alignment uses approximate wall time, missing pressure data stays unread, and
CPU ticks are not converted using an assumed frequency. This analysis cannot
attribute a resource interval to one pass or remove the original failure.

Add `--passive-seconds 120` (120..840 seconds) to `forwarding-diagnostic.py`
to observe existing passes without starting a forwarding sweep or capture.
It keeps one target lease, the same source/workload/kernel bookends and the
existing bounded pass/host resource observers. The default `0` keeps the
forwarding behavior. Passive mode rejects multiple rounds, capture flags and
reverse client order; it needs no temporary host forwarding rules. A completed
passive collection proves diagnostic correlation only. Guest CPU counters and
RPC/process reads cover different intervals, host clock alignment is approximate,
and CPU ticks must not be converted using an assumed frequency. It cannot prove
the cause of an earlier outlier or supply performance or endurance acceptance.

For a TCP forwarding failure, `forwarding-diagnostic.py --capture-clients
988,998,999,1000` additionally observes IPv4/TCP headers for those client
indices on the owned LAN tap and their independently verified PPP peer links.
All 1,000 clients still participate in the forwarding sweep. The collector uses
Linux [packet sockets](https://man7.org/linux/man-pages/man7/packet.7.html),
without promiscuous membership or packet injection. It stores sequence numbers,
flags and addresses, never payload, and stops at 900 seconds or 16 MiB.
Socket drops, truncation, interface replacement, empty captures and budget
expiry prevent a complete capture verdict. Expected-link captures can locate a
missing handshake segment but cannot exclude traffic on an unobserved wrong
interface. The output remains diagnostic; a failed sweep remains failed.
With `--capture-all-links`, the same verified private client/WAN-to-peer IP
pairs are observed across links and their actual interface names are retained,
including unexpected ones. Unmatched packets are discarded without recording.
An address/protocol [socket filter](https://www.kernel.org/doc/html/latest/networking/filter.html)
discards other traffic before queueing on this observer's socket; it does not
change any shared network hook or interface.
This can identify a reply on a different link; the same byte/time/drop bounds
apply, and no payload is saved.
`--client-order reverse` reverses submission of the same 1,000 verified clients
to distinguish an address-specific failure from one near the end of a batch.
The concurrency, timeout and exact client/WAN oracle remain unchanged; the
chosen order is recorded and the default is `forward`.

Add `--capture-process` to sample the forwarding child and its own children
every 250 ms using `/proc`: verified PID/start time, thread wait channels,
kernel stacks and the private listener's TCP queues. The observer is bounded
to 900 seconds/4 MiB, 64 threads and 16 children, and stops with the owned
process. Missing permissions, identity changes and limits stay visible as
incomplete collection. It never attaches ptrace or changes shared-host tracing,
firewall or socket settings. Use this only for diagnosis, not performance gates.
TIME_WAIT rows are counted separately; other socket states retain their queues
and timers so completed connections do not consume the observation budget.

The host's IPv4 neighbor table is shared by the rig's network namespaces.
`forwarding-diagnostic.py` records host thresholds, global entry-gauge ranges
and per-CPU overflow/forced-GC deltas, separately from the VM's resource gates.
Host overflow makes the diagnostic incomplete even if all flows eventually pass.
The TCP/UDP forwarding runners, topology batches and throughput runner also
check this before traffic and retain before/after counters on failure. They
require the host's second threshold above the observed entries plus one possible
gateway entry per configured client and 64 spare host entries. This deliberately
conservative rig prerequisite can count existing client entries twice; it is not
an estimate of router capacity. The raw Ethernet/ICMP runner reserves only the
64 host entries because its clients do not allocate namespace neighbors. A read
failure, host/limit change, overflow or unresolved-packet discard invalidates the
run, including otherwise successful payloads. These shared counters cannot
attribute the event to the router. No runner changes host thresholds, flushes
entries, reduces the client count or increases a transaction timeout.
Use `host-neighbors.py --phase prepare --profile ... --out ...` to record a
read-only, boot-pinned proposal for the 500-WAN/1,000-client reference rig:
2048/4096/8192, retaining any larger pre-existing threshold. Obtain shared-host
approval before `--phase enable --shared-host-approved --proof ...
--proof-sha256 ...`. Enable verifies raise/restore/raise before leaving the
temporary values active. `--phase restore` uses the pinned enable report,
refuses a changed boot/namespace or unrelated values, and requires the global
table below the original second threshold. Partial attempts retain their write
journal and can be restored only from exact old/new values. No persistent
sysctl files, neighbor flush, firmware change or service restart is involved.

`host-bridge-firewall.py --profile ... --out ... --forwarding-proof <raw.json>
--forwarding-proof-sha256 <sha256>` observes the current reference host's filter
table, counters and bridge identities. The default makes no firewall change.
The pinned forwarding report supplies the 1,000 client creation identities;
failed traffic remains failed. Fresh ready markers, typed links, ifindices,
MACs, peer edges and complete port sets must match the owned four-bridge tree.
To create or verify fixtures before sending the first forwarding probe, use
`bm-test.py run forwarding --prepare-only --lan 1000 --profile ...
--wire-clients <current-dhcp/raw.json> --out <fresh-directory> --maintenance`.
Preparation supports the transport tool's existing 1..1,000 client range,
requires current DHCP leases, bindings and owned fixture identities, and keeps
the same peer, resource, boot and neighbor closing checks. It starts no TCP/UDP
listeners or client transactions. Its distinct `TCP/UDP fixture preparation`
report records the actual selected count and current source hashes; completion
qualifies fixture preparation only. The firewall observer accepts this report
only for exactly 1,000 selected fixtures after successful source and neighbor
closure, with no traffic results or observations. It still rechecks the full
live owned topology; preparation never authorizes firewall writes or adopts
stale/unowned namespaces. Normal forwarding without `--prepare-only` retains
its existing traffic behavior. Changed DHCP addresses require the separately
pinned owned-fixture retirement plan described below, rather than silent reuse.
After reviewing the blocked path, `--phase enable --shared-host-approved
--proof <observation/result.json> --proof-sha256 ...` may insert at most four
nonce-commented IPv4 ACCEPT rules: same input/output `bmr-s5l1`, `bmr-s5l2`,
`bmr-s5l3` or `bmr-lan`,
with `--physdev-is-bridged`. It preserves policies, sysctls and Docker chains.
Use `--phase restore` with the pinned enable attempt to delete only its exact
journaled rules; unrelated intervening rules are preserved. Changed ownership,
unknown/duplicate nonce rules or ambiguous commands refuse completion.
Observe, enable and restore each hold the scale target lease and use the
existing 180-second/10-second-per-command/32-MiB bounded host reader. These
limits also retain each configured per-read output reserve. Before insertion and
each write, an explicit budget projection uses maximum observed sizes for the
27 fixed snapshot commands and refuses insufficient remaining raw/reserve
space. The fixed dev/master/address selectors retain all 1,011 owned link
identities and complete member sets, including a refusal if a selector is
ignored. Later growth remains subject to the configured actual read caps. These
sequential fences are not an atomic firewall transaction. Keep partial journals
and verify one client with `bm-test.py run forwarding --lan 1` and the current
1,000-ACK `--wire-clients` proof before attempting full forwarding again.

For local module/UI or app gates, freeze the uncommitted source with
`freeze-source.mjs`, make its locked dependencies available, then run:

```sh
node rig/check-candidate.mjs --snapshot /private/module-candidate \
  --kind module --out /private/module-checks
node rig/check-candidate.mjs --snapshot /private/app-candidate \
  --kind app --out /private/app-checks
```

The runner checks the source manifest before and after, records each gate's
log/hash and installed dependency lock, and runs serially with one Vitest
worker and a 3 GiB Node heap per process. `--workers` permits 1–2 and
`--heap-mib` permits 1024–4096. The shell tests require real `sh` and `awk`;
on Windows, add `--posix-bin "C:/Program Files/Git/usr/bin"` when they are
not already on PATH. A missing shell fails preflight instead of silently
accepting skipped tests. Results are local gates only: real ucode,
package/SDK builds, mutation testing, firmware compatibility and VM/router
acceptance still require their own evidence. This command does not commit,
publish, deploy, change release pins or build native C.

Run the complete mutation matrix on a separate frozen copy, never on a
checkout being edited or a snapshot used by an active VM run:

```sh
  node rig/check-mutations.mjs --snapshot /private/mutation-candidate \
  --out /private/mutation-results --ucode-work /pinned/bm-ucode
```

The existing mutation journal restores each planted change. Each case must
be selected explicitly when using repeatable `--probe <repository-relative-file>`;
that option runs every declared case for the named probes and records a subset,
not a completed full matrix. Concurrent snapshots need separate journal and
ucode scratch directories. An all-ucode subset uses the existing interpreter
and Node builtins; it does not need or claim installed Node test dependencies.
Without `--probe`, the existing default still selects every declared case.
Each selected case must
first pass its unmodified assertion and then fail at the named assertion in
all three runs. `cases.jsonl` retains every verdict and `result.json` tracks
progress, failures, source/dependency hashes and final restoration. Vitest
uses one worker with a 3 GiB heap. The ucode interpreter must already exist;
the runner does not build it. Windows also accepts `--wsl-distro Ubuntu`
and the same `--posix-bin` option. `--kinds gate,vitest,ucode` selects scopes;
a subset never counts as the full matrix. Do not run two matrices sharing
the same dependency cache/journal concurrently.

If a completed full run has only infrastructure (`harness`) failures, use
`--retry-harness-from /private/mutation-results` with the same `--snapshot`
and a new output directory. The runner checks the original log checksum,
every case identity, source, dependency and interpreter hashes before rerunning
only the missing verdicts three times. It refuses unfinished runs, changed
inputs and actual mutation failures. Original failures remain intact; the
retry reports their provenance and `reconciledMatrixComplete` separately.

Use `bm-test.py` to plan and run a named case with explicit load and target.

`topology-plan.py --variant multi|mixed|over-support --out /private/new-plan`
declares every logical WAN and client identity for the remaining VLAN LAN
workloads. `multi` has two pools and two LANs at 500/1,000; `mixed` has
480 PPPoE plus 20 ordinary WANs, 800 DHCP plus 200 static/direct clients;
`over-support` has 501 WAN across two pools and 1,001 clients. The two logical
PPPoE carriers share one private physical test wire. Plans are not applied
and `acceptance` stays false until the actual VM work is verified.
For an already prepared VLAN LAN, `dhcp-wire-vm.py` accepts
`--topology /private/plan/topology.json --lan-name rig_lan1` with the exact
declared DHCP count. It uses that LAN's isolated bridge and lease file,
requires actual ACKs matching its reservations, and preserves global MAC
identities across LANs. It never promotes a static client to a DHCP result.

`host_topology.py` provides journaled host VLAN/bridge preparation and exact
cleanup for a controller holding the scale-VM lock. Its kernel test creates
all links inside a separate network namespace, exercises all three plans,
and verifies restoration and refusal of pre-existing or changed objects:

```sh
sudo env BM_TOPOLOGY_NETNS_TEST=1 python3 -m unittest discover -s rig -p test_host_topology.py -v
```

The multi-LAN client identities use separate namespaces and leaves of at most
300 clients. These primitives do not by themselves configure or qualify the
guest workload; a complete run must also prepare and restore the VM.

`support-boundary-window.py --profile /private/scale.json --out /private/new-boundary
--wire-clients /private/current-renew/raw.json --maintenance` adds one WAN in
a second pool and one static/direct client for a reversible 500/1,000 to
501/1,001 boundary case. Add `--plan` for an offline plan. The strict capacity
oracle requires complete configured and active counts, a router-wide warning
policy and unchanged thresholds. Both write preflights must warn and accept.
All 501 sessions and 1,001 bindings are read in pages, original mappings and
kernel rules are preserved, and every client sends real TCP/UDP to its expected
WAN. The additional static client is never counted as a DHCP result.
The controller verifies the console, stores a private configuration backup and
arms a guest watchdog before mutation. Normal cleanup uses the module APIs;
original file formatting is restored only after configuration semantics match.
Pool removal applies its network/firewall reload asynchronously. The restoration
phase retains the existing 180-second bound and accepts only the exact original
`nft -s` ruleset. Only the ten known `pppoe-rxb*` fixture additions, in their
original positions with every baseline line unchanged, may remain pending.
Configuration semantics, original mappings, kernel state and other stable fields
must already pass; missing, altered, duplicated or unrelated rules fail.
The static client records its identity and both link indices in
`static-client.json` before deletion, then reuses the ten-second bounded veth
unregister wait. A changed index or a namespace containing a process fails;
the ownership marker remains until both namespace and veth are absent.
Emergency recovery restores the backup and reboots this isolated VM; its use
always fails the case. A completed plan or unit tests are not VM acceptance.
Select `--carrier-mode vlan` to add unused tag601, or `--carrier-mode direct`
(the existing default) to add slot1 on the bare shared carrier. Every report
records the selection. Direct mode can reconfigure the default parent device
when PPP IPv6/MTU settings differ, interrupting sibling VLANs; its preflight
warning still applies in the lab. A passing VLAN boundary case does not qualify
that direct/shared-parent transition or replace a failed direct run.
For the first approved disruptive direct/inherit maintenance transition,
explicitly add `--allow-reference-reconnect`. This permits PPP addresses and
ifindices to change while preserving all 500 WAN identities and 1,000 client
IP/MAC/WAN/table mappings. Automatic DHCP priorities may be reassigned after
the configured error grace releases a client: this mode requires the same
1,000 unique integer priorities and exact current kernel `/32` lookup rules.
Every foreign rule retains its bytes and order. A priority change fails if it
crosses or ties any non-client policy rule; foreign ties and unknown selectors
also fail the conservative proof. Manual binding priorities remain exact.
Current addresses must remain unique and match assignments; the kernel proof
accounts for only the exact added WAN and binding, preserving foreign routes,
VLANs and other link attributes. Cleanup reads the kernel before pool removal,
and restoration and the final recheck repeat the semantic priority proof.
The flag is refused in VLAN mode. Defaults remain strict; traffic and restoration
checks are unchanged, and this mode does not qualify interruption-free changes.
Only this explicit direct reconnect mode may wait for a temporarily smaller
assignment cohort. Every page of the declared actual total must be readable and
consistent. Present clients must be a unique exact subset of the original
IP/MAC/WAN/table mappings, with valid current WAN addresses and priorities from
the original set. The report retains each missing identity; no rows are invented.
A partial cohort never reaches peer convergence or traffic. All 1,000 clients
and the strict current kernel proof are required before readiness can pass.
During restoration, a published wanbind audit may also remain pending only with
`read=false`, `complete=false` and exact integer `done/total/sweep` metadata for
505 interfaces, after full bound rows, stable state and kernel checks pass.
Unknown or inconsistent audit metadata fails. Both waits retain the same phase
deadline and byte budget; expired or failed runs remain failed evidence.
Before traffic the controller separately waits for validated reference assignment
statuses to become bound and for the owned peer's exact old observed rows to
drain. Each phase has one 180-second/32-MiB bound and five-second polling; all raw
reads, known pending statuses and cohort changes are retained. Healthy501 peer
rows are pinned again before cleanup so removal of the fixture is accounted for.
Missing current sessions, unknown rows, duplicate/empty addresses or changed
peer identity fail. A fresh DUT/kernel proof follows peer convergence, then the
unchanged strict forwarding validator runs once. This wait does not fix or
qualify PPP reconnect churn.
The controller also checks the isolated WSL peer listener. If the exact private
link has no listener, it records an intent and adds that listener through the
existing accel CLI, without restarting/reloading the peer. Cleanup removes only
the listener it added, after its sessions are gone, and verifies the original
listener table. A pre-existing listener is reused and retained.

For a closed legacy boundary run that failed with `boundary namespace cleanup
was incomplete`, `python3 rig/boundary_transport.py --profile <scale-profile>
--failed-result <failed-run>/result.json --failed-sha256 <SHA256> --out
<new-evidence-directory> --maintenance` can retire its exact ready marker after
fresh checks prove the named namespace and host veth are both absent. It holds
the shared target lock, preserves the failed report, and never deletes a live
object whose indices were not journaled. This result proves only host marker
retirement; guest recovery and forwarding require their own evidence.

If cleanup remains pending, run `python3 rig/peer_listener.py --profile
<scale-profile> --state <failed-run>/peer-listener.json --state-sha256 <SHA256>
--out <new-private-recovery-directory> --maintenance`. This acquires the same
target lock and checks the current owned QEMU, saved peer, private link and
original listener table. A recovered guest boot is allowed.
It removes only the recorded addition after zero connections; it never kills
sessions or restarts the peer. The original state stays unchanged. Recovery is
reported separately and does not turn the failed boundary case into a pass.

`verify-reference-restore.py` compares a recovered workload with a saved
`ReferenceState` and its required `--before-sha256`. It checks configuration,
packages, firmware and independent kernel state; `--rebooted` requires a new
kernel boot and unchanged client mapping. Numerical ifindices may be reused
across boots. It only reads and does not itself prove traffic.

After an emergency lab boot, existing namespaces still hold their addresses.
Use `dhcp-boot-vm.py --phase renew` with the pinned historical capture;
starting new DISCOVER handshakes may conflict with those addresses. If an
incomplete acquisition already changed the volatile lease state,
`recover-dhcp-workload.py` requires the failed acquisition, historical DHCP
capture and original reference, each pinned by SHA-256. It refuses foreign
leases or changed configuration, retains the failed state, reboots only the
scale VM, renews the old addresses and verifies kernel state and forwarding.
This is preparation recovery, never credit for the failed acceptance case.

If the host itself restarted and its synthetic client namespaces disappeared,
use a fresh DHCP acquisition with `bm-test.py run dhcp --lan 1000
--cached-addresses /private/before-boot.json --cached-addresses-sha256 <sha256>`
and the usual scale `--profile`, new `--out` and `--maintenance` arguments.
The verified historical capture supplies address hints in DISCOVER only; it
does not supply current ACKs. All clients must receive new OFFER/ACK packets
for the exact old MAC/IP pairs, and the current server leases must agree.
An expired historical lease can be a hint but cannot be renewed or used as
forwarding evidence. The mechanism follows [RFC 2131 section 3.5](https://www.rfc-editor.org/rfc/rfc2131.html#section-3.5).
Conflicting current leases or a different offered address fail recovery;
configuration, lease files and the original comparison are never rewritten.
Run the reference comparison and real forwarding separately afterwards.

For the original 1,000-client scale fixture after a guest boot, explicitly add
`--wait-expected-cached-offer` to the cached-addresses DHCP case when a valid
alternative OFFER arrives before the requested address. This option requires
the pinned historical capture and the original LAN in maintenance mode. It
records and rejects usable alternative offers from the verified server, then
waits for the exact old IP within the existing eight tries and deadline. Wrong
servers, unusable addresses, changed inputs/configuration/boot, stale transaction
IDs or missing current leases fail. No alternative IP is requested or counted;
all 1,000 ACKs must be new. Without the option, cached acquisition remains strict.

If a completed fresh acquisition already changed IPs, the recovery controller
also accepts `--reacquire-after-host-restart --current-wire <raw.json>
--current-wire-sha256 <sha256>`. In that mode `--failed` must be the pinned
failed reference comparison for changed client identities. It requires absent
client namespaces/ownership records, verifies the current acquisition and all
leases, then reboots only the scale VM and performs the cached fresh acquisition
before checking the original kernel state and forwarding. This mode does not
relax the existing renewal path or turn a failed acceptance case into a pass.

Run `bm-test.py` inside Linux/WSL; `cases` and `plan` also work offline. Copy a profile
from `rig/profiles/` to a private directory and set its absolute `rigRoot`,
SSH identity and pinned known-hosts paths. Profiles contain no passwords.
The examples name **bm-scale-s500 — 127.0.0.1:2222** and
**bm-upgrade-acceptance — 127.0.0.1:2223** separately. The `router` profile
permits only inventory through this runner. Its example uses the documentation
address `192.0.2.1`; replace the name/address in your private copy. Keep actual
service-router addresses, SSH credentials and results outside the repository.

```sh
python3 rig/bm-test.py cases
python3 rig/bm-test.py plan latency --profile /private/scale.json \
  --wan 500 --lan 1000 --backend ucode --out /private/evidence/latency-01
python3 rig/bm-test.py run inventory --profile /private/scale.json \
  --out /private/evidence/inventory-01
python3 rig/bm-test.py run latency --profile /private/scale.json \
  --wan 500 --lan 1000 --backend ucode --samples 20 --interval-seconds 5 \
  --out /private/evidence/latency-01
python3 rig/bm-test.py summary /private/evidence/latency-01/raw.json
```

`--wan` counts logical PPPoE interfaces; `--lan` counts client IP addresses.
The latency case measures an **already prepared** workload and checks the
current backend; it never creates clients, changes native settings or restarts
daemons. Its current topology is the isolated PPPoE peer plus the `rig_clients`
instance on LAN `10.10.0.1`, not arbitrary multi-LAN or mixed-WAN configurations.
Requested counts must match complete paginated inventories before and after
the measurement. Incomplete/unread values are not replaced with zero.

| Case | Purpose | Required state/input |
| --- | --- | --- |
| `inventory` | Read firmware, packages, agent and resources | Verified SSH identity and host key |
| `wan-create` | Create new VLAN PPPoE pools | Prepared private peer/carrier, unused pool IDs, `--wan` |
| `wan-grow` | Grow `rig500` without replay or shrinking | Exact `--previous-wan`, larger `--wan` up to 500 |
| `dhcp` | Acquire real DHCP ACKs | Private LAN/DHCP prepared, `--lan` |
| `dhcp-renew` | Renew through existing client UDP sockets; verify new ACKs and longer server lease expiry | Current `--wire-clients`, owned ready namespaces, `--lan` up to 1000 |
| `bindings-check` | Verify leases and check binding configuration | `--wire-clients`, `--lan`, `--clients-per-wan` |
| `bindings-apply` | Check then set the reference binding instance | Same as check, explicit maintenance mode |
| `forwarding` | Verify each IP's TCP/UDP flow against the actual WAN source | Current `--wire-clients`, settled bindings, `--lan` up to 1000 |
| `latency` | Guest pass/RPC and resource measurement | Settled `--wan`/`--lan`, explicit expected `--backend` |

Load and forwarding cases require root and `--maintenance`, and only accept
the scale VM profile. They use the same existing checked primitives described
below. Creation/growth/configuration success is not a connection or forwarding
pass. After preparing a new VM, an explicit sequence is:

```sh
python3 rig/bm-test.py run wan-create --profile /private/scale.json --maintenance \
  --wan 50 --out /private/evidence/create-50
python3 rig/bm-test.py run dhcp --profile /private/scale.json --maintenance \
  --lan 100 --out /private/evidence/dhcp-100
python3 rig/bm-test.py run bindings-apply --profile /private/scale.json --maintenance \
  --lan 100 --clients-per-wan 2 --wire-clients /private/evidence/dhcp-100/raw.json \
  --out /private/evidence/bind-100
python3 rig/bm-test.py run forwarding --profile /private/scale.json --maintenance \
  --lan 100 --wire-clients /private/evidence/dhcp-100/raw.json \
  --out /private/evidence/forwarding-100
```

Wait for the configured workload to settle before measuring. Grow a verified
50-WAN pool with `wan-grow --previous-wan 50 --wan 250`, acquire 500 real leases,
then verify binding/forwarding again; repeat for 500/1000. The runner never
automatically shrinks or replays an uncertain change. A DHCP report is tied
to the VM boot and current active leases; an old report is not proof of renew.
Existing namespace ownership/IP checks can require reconciliation after an IP
changes; inspect the failed report before modifying those clients.

For sustained ucode tests, renew while leases are still active:

```sh
python3 rig/bm-test.py run dhcp-renew --profile /private/scale.json --maintenance \
  --lan 1000 --wire-clients /private/evidence/dhcp-1000/raw.json \
  --out /private/evidence/renew-1000-01
```

The case uses Python 3.12+ on Linux/WSL and unicast DHCPREQUEST from port 68
inside each already owned client namespace. It follows the RENEWING exchange
in [RFC 2131 section 4.4.5](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5),
including `ciaddr` and fresh transaction IDs. It never sends DISCOVER, creates
namespaces, repairs addresses or counts cached ACKs as renewals. The VM lease
file must show a strictly later expiration for every client; NAK, timeout,
expired/reassigned lease or a changed configuration fails the run. Its new
`raw.json` can supply `--wire-clients` for the next renewal or forwarding case.
Closing each UDP socket also releases port 68; the host namespace is restored
even when binding fails. A successful renewal alone is not endurance acceptance.

```sh
python3 -m unittest discover -s rig -p test_dhcp_renew.py -v
sudo env BM_RENEW_NETNS_TEST=1 python3 -m unittest discover -s rig -p test_dhcp_renew.py -v
```

The second command exercises real UDP in two newly created isolated namespaces
and removes them afterwards. It does not contact either VM or the router.

Each invocation reserves a new directory outside the public repository with
`result.json`, raw evidence and separate stdout/stderr logs. Latency also writes
`summary.json`: distinct observed and cumulative passes, median/p95/max,
over-budget intervals, CPU, RSS/FD, RPC sizes/times and RAM reserve. Summaries
remain available on failures. A censored overflow duration stays unknown;
the count of every overrun is retained. A short polling run does not provide
100 distinct binding passes and does not qualify as A/B or 24-hour endurance.
For a window requiring 100 distinct passes use, for example, `--samples 110
--interval-seconds 32 --minimum-passes 100`; the gate checks the actual distinct
passes. Current release acceptance runs ucode. Separate backend preparation
and restoration remain necessary for any later A/B comparison.

Source/profile/input hashes and target identity accompany each result.
Concurrent `bm-test.py` invocations for one rig root share a kernel lock;
direct primitive invocations do not participate in that lock. Avoid concurrent
external tests or configuration changes during a measurement. Interruptions,
missing output, changed source and nonzero exit status cannot pass, and an
existing evidence directory is never reused. An interrupted write can have
taken effect remotely: inspect the retained evidence and console before retrying.

```sh
python3 -m unittest discover -s rig -p test_rig_tools.py -v
```

### Backend measurement and restoration

`backend-window.py` measures one explicitly selected backend on
**bm-scale-s500 — 127.0.0.1:2222**, using the prepared reference workload.
It requires Linux root, maintenance mode, native initially disabled, the
compatible firmware/library stack and current real DHCP evidence. The upgrade
VM and production router are refused. Validate inputs offline with `--plan`.

Pair `--peer-profile` with `--peer-profile-sha256` to pin a CLOSED managed
activation proof. `backend-window.py` checks peer/config/module identity,
host/QEMU identity and the proved guest boot under the existing target lock.
Its managed latency child uses `measure-vm.py` in the same process and verified
lease, retaining the normal child wall deadline and at most 120 seconds for
final evidence cleanup. The scoped `RIG_TARGET`/`RIG_MODE` environment is restored
on exit. Unsupported POSIX deadline contexts or an active process alarm refuse
before contact. Standalone managed `measure-vm.py` also requires `--profile`;
its identity, known-hosts and peer-work paths must match that scale profile.
Guard failures remain failures even after owned restoration. Omit both flags
for the existing mode.

```sh
python3 rig/backend-window.py --profile /private/scale.json --maintenance \
  --backend ucode --wan 500 --lan 1000 --samples 20 --interval-seconds 5 \
  --wire-clients /private/evidence/dhcp-1000/raw.json \
  --out /private/evidence/backend-window-01
```

The command verifies the console and saves the original agent configuration
before changing only its native flag. All three daemon restarts use the package
upgrade path to preserve rules. An independent guest watchdog and the final
console recovery restore the original configuration; recovery retries daemon
restarts even when an earlier attempt already restored the file. Foreign
configuration changes or modified backup files stop the switch.

TCP/UDP forwarding for every client is checked before and after measurement,
and again after restoring ucode. Configuration, packages, firmware, native/UI
payloads, kernel state and IP/WAN mappings must remain intact. Each child keeps
its raw report and logs. A failed measurement remains failed even if recovery
passes; recovery failures remain explicit. No automatic native qualification
or calibrated constants are written.

At `--backend ucode --wan 500 --lan 1000`, six boundary reads also verify the
full paginated inventory, kernel rules/routes/devices and every saved client
IP/MAC/WAN/assignment-time tuple. These reads cover the initial workload,
measurement boundaries, traffic completion and restored workload. Unread,
partial or lagging cache data fails; the tool does not repair it or retry it
into a pass. Boundary checks do not prove uninterrupted state between reads.

The optional `--backend bmfast` path remains for retained native regression
tests and future qualification; further native development and full A/B are
deferred to the next version. A longer ucode window can request `--samples 110
--interval-seconds 32 --minimum-passes 100`; actual distinct passes determine
acceptance. One window does not prove other topologies, 24-hour endurance,
recovery cycles or production-router acceptance. Do not change source or
workload while it runs.

### SDK consumer compatibility

Before changing a shared SDK, verify other existing modules against the actual
candidate app with `check-sdk-consumers.mjs`. Freeze the app and each consumer
repository using `freeze-source.mjs`, provide locked dependencies for the app,
then run:

```sh
node rig/check-sdk-consumers.mjs --app-snapshot /private/app-candidate \
  --consumer /private/disk-candidate --consumer /private/network-candidate \
  --out /private/sdk-consumers-result
```

Each consumer is checked in a separate bounded process by the existing app
tool `scripts/check-module-consumers.mjs` (`npm run modules:consumers`). This
wrapper verifies frozen inputs and limits each process to 3 GiB and 180 seconds;
it does not duplicate the app's validators. The current app's manifest/UI
validators, guarded compiler and TypeScript SDK are used; vendored
SDKs are not substituted for the candidate. Original repositories and frozen
sources remain unchanged, and generated bundles/logs stay in the evidence
directory. Module handlers and device commands are never executed. This proves
static compatibility, not hardware behavior or renderer interaction coverage.

### Exact scale VM resume descriptor

`vm-boot-state.py --phase capture` reads the existing QEMU process on the
Linux host. It pins the **bm-scale-s500 — 127.0.0.1:2222** command, executable
checksum, image identity, 2 vCPU/2 GiB, NIC MACs, taps, serial socket and HTTP
port 18080. It neither contacts nor stops the guest:

```sh
python3 rig/vm-boot-state.py --profile /private/scale.json --phase capture \
  --output /private/evidence/vm-launch.json
VM_LAUNCH_SHA256=$(sha256sum /private/evidence/vm-launch.json | cut -d ' ' -f1)
```

The recovery primitive below starts that exact stopped VM. A matching running
VM is a no-op. It refuses a changed executable/image/command, a foreign saved
PID, symlinked controls, or another process holding the image open (including
a backup reader). It never kills a process, removes a pidfile, restores an
image, recreates a bridge or refreshes an SSH host key:

```sh
python3 rig/vm-boot-state.py --profile /private/scale.json --maintenance \
  --phase resume --descriptor /private/evidence/vm-launch.json \
  --descriptor-sha256 "$VM_LAUNCH_SHA256" \
  --output /private/evidence/vm-resume.json
python3 -m unittest discover -s rig -p test_vm_boot.py -v
```

Capture the descriptor before a separately controlled shutdown and image
backup. Resume success proves only the host process identity; SSH, guest boot,
DHCP, kernel state and traffic still require their own checks. The resume
primitive is usable independently after a failed controller exits. Inspecting
a matching running VM is read-only. Starting a stopped VM takes the shared
target lock, checks ownership again, and refuses an image still open by a
controller or backup operation.

### Local rig suite with real ucode dependencies

Use the existing pinned ucode runtime with its filesystem module. The wrapper
exports the shipped bundle validator directly from the TypeScript source,
runs the Python suite and retains tool/runtime hashes and failures:

```sh
node --import tsx rig/check-local-tests.mjs --out /private/evidence/rig-tests-01 \
  --ucode-bin /private/runtime/ucode --ucode-fs-dir /private/runtime \
  --guard-uci-runtime /private/guard-musl-runtime \
  --uninstall-node /pinned/posix-node --uninstall-node-sha256 NODE_SHA \
  --uninstall-node-providers /private/node-providers.json \
  --uninstall-node-providers-sha256 PROVIDERS_SHA \
  --uninstall-runtime /private/uninstall-runtime/runtime.json \
  --uninstall-runtime-sha256 RUNTIME_SHA
```

On Windows use an absolute Windows output path, Linux runtime paths and
`--wsl-distro Ubuntu`. The wrapper does not build C, install packages, contact
a VM or turn missing runtime support into a skipped test. The separate
privileged DHCP namespace test remains opt-in (`BM_RENEW_NETNS_TEST=1` in its
documented standalone command); the general suite keeps it disabled. A local
suite pass is distinct from live VM or production acceptance.

### Throughput at a prepared WAN/LAN load

`throughput-vm.py` measures TCP or UDP using host-installed `iperf3` (validated
with 3.16). It only targets **bm-scale-s500 — 127.0.0.1:2222** and the private
PPP peer `10.64.0.1`. The guest receives no package or configuration changes.

For an already verified managed peer, pair `--peer-profile` with
`--peer-profile-sha256` to pin its CLOSED activation proof. The offline plan
validates that proof without contacting the VM. Under the existing target lock,
the live run checks the exact peer/config/module, host, QEMU and guest boot
before traffic, before/after each round and on failure/cleanup. These sequential
identity brackets and their errors are retained in `peerProfile`; drift keeps
the result failed without replacing the original workload error. The activation
hash joins the input checks, and guard sources remain pinned by `toolHashes`.
This option does not activate or restore a profile, change pacing/deadlines, or
make a diagnostic run performance acceptance. Omit both flags for normal mode.

For a declared TCP load, add `--tcp-mbps 10` (per stream, 1–100 Mbps).
Omitting it permits unpaced TCP; UDP uses `--udp-mbps` (per stream, 1–20 Mbps).
`--capture-log` retains a continuous guest log stream for diagnosis, bounded
to 16 MiB in its own SSH process. The process is stopped with the test; it
does not change the guest's logging configuration. Report these conditions
alongside bandwidth, loss, CPU and memory.

`--capture-resources` adds a diagnostic observer to each throughput round:
guest and WSL CPU counters per core, softnet counters, raw interface counters,
memory/PSI and owned QEMU/PPP-peer process/thread counters. It samples about
once per second, with a 120-second guest deadline and a 32-MiB bound per
output file. It performs no RPC calls, firmware changes or counter resets.
The controller stops its own collectors even if traffic verification fails.
Raw JSONL and `resources-summary.json` remain beside each round. Missing PSI,
unknown softnet layouts, CPU hotplug and counter resets stay unread; they do
not become zero. CPU intervals and sampling gaps are context, not precise
peaks or proof of a causal bottleneck. Interface/thread counters are retained
raw for inspection without adding parent and child CPU usage together.
Host intervals use `CLOCK_MONOTONIC_RAW` and the recorded `SC_CLK_TCK` value.
Process and thread CPU are reported separately as a percentage of one logical
CPU; a multithreaded process can exceed 100%. Missing/reused threads and reset
counters remain unread rather than being counted as idle time.
Runs with either capture option are diagnostics; repeat performance acceptance
without observers. Softnet field meaning follows Linux `net/core/net-procfs.c`;
PSI interpretation follows the [kernel PSI documentation](https://docs.kernel.org/accounting/psi.html).

For an ordinary unpaced throughput diagnosis, `--capture-lcp --lcp-wans
r5395,r5504` starts the existing header-only LCP observer before traffic and
stops it after the round's workload checks, including the failure path. This
requires the full 500-WAN/1,000-client workload and an explicit selection of
1–8 existing WAN sections. Each round retains `lcp.jsonl` under the unchanged
120-second/16-MiB observer bounds; both capture points, interface identities,
socket drops and owned socket closure must qualify. Incomplete capture makes
the diagnostic fail while retaining its raw prefix and original workload error.
No cold cycle, reconnect, pacing or keepalive change is introduced.

Read it from the same frozen source with `python3 rig/summarize-lcp.py --run
/private/run --out /private/new-summary.json`. The reader
checks the actual throughput report, exact round artifact names, source pins,
header schema and closing bounds. A failed throughput parent can retain a
complete LCP observation; the summary preserves that failed verdict. Selected
headers and host-read timestamps do not prove packet loss, ingress time, RTT
or causality. Requests before capture are left censored, unselected WANs remain
unknown, and these observer runs are not performance acceptance.

On the reference 2-vCPU/2-GiB QEMU workload with 500 PPPoE WANs and 1,000
clients, unpaced 16-client TCP caused PPP LCP echo timeouts and temporarily
reduced the number of bound clients. Those runs failed the workload check.
Three 20-second runs at 16 × 10 Mbps TCP preserved the workload; this is a
limited observation, not a maximum supported bandwidth or endurance result.
Do not suppress a failed run or increase keepalive/pass thresholds to accept
it. Diagnose CPU, queues and the private peer before claiming higher rates.

```sh
python3 rig/throughput-vm.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --clients 16 --streams 1 --seconds 20 --repeats 3 \
  --protocol tcp --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/tcp-throughput-plan-01 --plan
python3 rig/throughput-vm.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --clients 16 --streams 1 --seconds 20 --repeats 3 \
  --protocol udp --udp-mbps 1 --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/udp-throughput-01
python3 -m unittest discover -s rig -p test_throughput.py -v
```

Omit `--plan` for an actual TCP run. `--wan`/`--lan` verify the complete
background configuration; `--clients` is the subset generating traffic
(1..64), chosen across different WANs first. `--streams` is 1..4 per client.
UDP offered rate is 1..20 Mbps **per stream**. These safety bounds on the test
generator do not limit the module's supported configuration. Use the separate
functional forwarding case to exercise all 1,000 clients.

Each temporary server binds only the peer address, runs once and is checked
by its socket inode. The raw client/server JSON must agree on scope, duration
and actual NAT/WAN addresses. Receiver `sum_received` supplies delivered bytes;
sender rates or iperf3's legacy UDP `sum` never substitute for them. Low rates,
retransmits and UDP loss remain in the report, without an invented bandwidth
pass threshold. Both the sum of receiver interval rates and a conservative
whole-round goodput are reported, since client intervals may start at slightly
different times.

Guest system/daemon CPU, host CPU/RAM and guest memory/connection observations
are kept with the round. Before/midpoint/after observations are not claimed as
instantaneous peaks. Full kernel policy, configuration and client mapping must
remain unchanged after every round. Cleanup stops only child process groups
created by that run; raw failures are retained. Results describe this VM,
firmware, background load, generator and traffic pattern, not a universal
Gbit/s guarantee. The tests include real loopback TCP/UDP when iperf3 is present;
set `BM_IPERF_FIXTURE_OUT` to a new external directory to retain those JSON files.

### Continuous ucode endurance

Use `--operation-mode normal-operation` for ordinary operation without
intentional reconnects, outages, cold boots, restarts or fault injection.
`--operation-mode recovery` is the default and retains the initial and
six-hour one-WAN reconnect schedule. The mode is recorded in job status,
window results and the final verdict. Normal mode rejects reconnect,
unknown activity and fault/recovery-gap evidence, keeps ordinary forwarding,
DHCP renewals and LuCI interactions, and reports `afterFaultAcceptance=false`.

For a fresh resource diagnostic, add `--observe-budget-failures` together with
`--operation-mode normal-operation` to `endurance-window.py` or
`endurance-job.py start`. Default runs still stop at the first failed gate.
The opt-in run may continue only after the existing raw-window validators and
cumulative monotonic counters prove pass durations above 3,000 ms. Failed raw
windows, summaries, original problems and counter intervals remain failed;
`budgetObservations` retains their hashes, observed timestamps, exact observed
overruns and censored interval counts. `overBudgetWindowCount` counts affected
measurement windows; cumulative metrics also retain overruns between windows
and around activities. No exact duration is invented for a censored pass.

Unread/partial evidence, clock or counter errors, source/boot/process drift,
resource limits, forwarding, peer checks and cleanup failures still stop the
run. The same target lock, ordinary activities and cleanup apply. This option
always reports `diagnosticOnly=true`, `complete=false`,
`enduranceAccepted=false` and `performanceAccepted=false`, even if every pass
meets its budget. `observationComplete` only records completion of the requested
diagnostic observation with its other guards intact; the controller exits 1.
Use a new output/job directory and frozen source. It never resumes a stopped
job, combines earlier hours, or changes the pass budget or acceptance policy.
Ordinary 24-hour acceptance does not qualify recovery after faults.

For a fresh normal-operation run that should retain resource coverage after a
proved duration-only failure, use `--continue-latency-only-failures` instead.
It is mutually exclusive with `--observe-budget-failures`. The raw validators,
counters and remaining stop conditions above still apply. An all-pass run uses
the original strict verdict; any latency failure keeps `complete=false`,
`enduranceAccepted=false` and `performanceAccepted=false`, with exit 1.
`observationComplete` records separate coverage, never acceptance. This policy
is pinned at job creation; it cannot be added to an existing job or used to
promote old evidence.

A prospective bounded resource review can additionally select
`--resource-review-policy PATH --resource-review-policy-sha256 SHA256` in
normal-operation mode. The policy lives outside the source tree and pins a
single odhcpd boot/PID/start/executable identity, memory/FD caps and the
permitted RSS trend slack. Every window retains executable bookends and
readable process samples using the same unadjusted guest clock. A changed
pin or identity, missing or duplicate field, or exceeded cap fails the
resource review. Continuation runs stop at that window; diagnostics retain
the stopping predicates in shadow mode. Strict metrics, flags and verdicts
remain unchanged; `policyResourceVerdict` records the separate result.
Every cumulative prefix must satisfy the selected policy. A historical
window without its original bookends cannot acquire qualification by replay.

For a run that should survive closing the invoking terminal, use the job
controller after a successful smoke run. It launches the same test from a
verified `freeze-source.mjs` snapshot, keeps its logs and result under `run/`,
and records the Linux boot/PID/starttime/argv identity:

```sh
python3 rig/endurance-job.py start --snapshot /private/frozen-candidate \
  --job /private/endurance-job-01 --profile /private/scale.json --maintenance \
  --wire-clients /private/evidence/renew-1000-02/raw.json \
  --node /usr/bin/node --browser /usr/bin/chromium --operation-mode normal-operation --contract-rev 17 --hours 24
python3 rig/endurance-job.py status --job /private/endurance-job-01
python3 rig/endurance-job.py stop --job /private/endurance-job-01
```

`start` requires root Linux/WSL and always uses 500 WAN/1,000 IP on the scale
VM. These examples pass `--contract-rev 17` for the current agent contract;
verify the installed revision before starting. Omitting the flag preserves the
legacy revision 16 default. The job forwards this positive integer to
the frozen endurance controller and records it as `contractRevision` in its
descriptor and status. This is the expected revision, not a runtime verdict.
Legacy descriptors without the field or option retain revision16; a mismatch
between recorded revision and controller arguments refuses status/stop.

When results live on a Windows filesystem, run the status command in WSL or
read active JSON with a Linux process. Windows readers such as PowerShell
`Get-Content` can hold a handle that blocks the controller's atomic file
replacement. Use those readers for closed results or separate evidence copies.

Host forwarding rules are off by default. When the isolated scale host needs
bridge forwarding exceptions, supply both `--host-forwarding-request PATH`
and `--host-forwarding-request-sha256 SHA256` with explicit
`--operation-mode normal-operation`. The typed request pins the profile,
four owned bridge IDs, protected host observation, forwarding creation proof,
source and executable providers, and a separate finite shared-host authority.
Each forwarding or DHCP-renew activity gets a fresh nonce and journal under
the endurance controller's existing target lock. The original bridge helper
inserts at most four exact rules and removes the attempted prefix in reverse
order before the next observation or activity. Each context has one shared
2,365-second budget including host cleanup; rules are never held for the
24-hour run. Latency and browser observations use no forwarding context.
Business failure still requires the exact host inverse when host ownership
and mutator closure are proved. Unknown host mutation/restore, or protected
state drift, fails endurance and retains the journal for the original manual
cleanup procedure; it does not prove a clean host or a successful time cap.
The private context body remains pending until final publication and readback
close. Its parent endurance activity records the resulting endcap; a body-only
receipt never proves total-window closure.

`stop` sends SIGINT through a pidfd to the verified controller so its
helpers can clean up; poll `status` to confirm exit. It never signals QEMU or
unrelated processes, and a recycled PID is refused. A lost host boot or a
partial run cannot be resumed as continuous evidence. Neither `started` nor
`running` means acceptance; only the final report can establish that.

`endurance-window.py` runs on **bm-scale-s500 — 127.0.0.1:2222** with its
existing reference workload. Freeze the source, install the pinned Node
dependencies for the browser case, and complete a smoke run before 24 hours:

```sh
python3 rig/endurance-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --wire-clients /private/evidence/renew-1000-01/raw.json \
  --node /usr/bin/node --browser /usr/bin/chromium --operation-mode normal-operation --contract-rev 17 \
  --out /private/evidence/endurance-plan-01 --plan
python3 rig/endurance-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --wire-clients /private/evidence/renew-1000-01/raw.json \
  --node /usr/bin/node --browser /usr/bin/chromium --operation-mode normal-operation --contract-rev 17 --smoke-minutes 1 --interval-seconds 1 \
  --out /private/evidence/endurance-smoke-01
python3 rig/endurance-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --wire-clients /private/evidence/renew-1000-02/raw.json \
  --node /usr/bin/node --browser /usr/bin/chromium --operation-mode normal-operation --contract-rev 17 --hours 24 \
  --out /private/evidence/endurance-24h-01
python3 -m unittest discover -s rig -p test_endurance.py -v
```

For an already activated managed peer, pass `--peer-profile
/private/managed-peer/result.json --peer-profile-sha256 <sha256>` together to
either endurance controller. The immutable closed activation proof must identify
the tested peer configuration and module. The job records and forwards both pins;
the window verifies the exact peer, host and VM identities before changes, at
window/activity boundaries and at completion. Missing, invalid or drifted pins
fail the run. Endurance does not activate or restore the managed peer; its owning
controller handles that lifecycle separately. Without these options, ordinary
endurance behavior is unchanged.

At every endurance state boundary, the controller retains a bounded raw
sticky-cache read between complete current state reads, then rereads the
cache checksum. It checks the full kernel policy and exact current IP/WAN
and `assignedAt` choices for all clients. These are sequential brackets,
not an atomic snapshot. Unread, malformed or changed cache/state evidence
fails the interval; the controller does not flush, repair or wait away a
failed sticky witness. The additional reads count toward the existing elapsed
window and pass checkpoints. A smoke run checks execution and cleanup only;
it does not establish the required 24-hour endurance result.

For Windows Chrome driven from WSL, `--node` can point to the mounted
`node.exe`; supply the Windows Chrome path and `--wsl-distro Ubuntu`. The
private root password stays in the rig's `.secrets/root-password`. Browser
authentication and cleanup use the existing LuCI test, including real
pagination, navigation and the 1,024 KiB first-load gate.

When Windows Node is used, keep the frozen source and its dependencies readable
from Windows, and place `--job` on a Windows filesystem path mounted in WSL.
Verify the existing browser preflight and output-file checks on that path before
starting the job; directory permissions and native identity guards still apply.


On the pinned firmware with the known `getOdhcp6cStats` aggregate-read
failure, use the reviewed separate LuCI artifact during this VM test:
add `--luci-preparation /private/preparation/result.json`,
`--luci-artifact /private/luci-artifact` and `--usign /path/to/usign` to
either controller. All three options are required together. The window
verifies the original, applies the exact signed artifact with temporary lab
trust, and restores the original through the console after the measurement,
including on failure or interruption. A guest watchdog also restores after
the requested duration plus two hours if the host disappears. Its intervention
fails acceptance. Original/patched hashes, metadata, full workload, kernel,
configuration and other firmware are checked; the temporary key is removed.
This does not authorize a production deployment. Without these options the
tool changes no firmware, and it keeps any original-firmware browser failure.

The controller holds the target lock and retains at most one 20-observation
raw window in memory. It never switches backend or restarts daemons to reset
counters. Each window is saved separately on the host; keep at least 5 GiB
free. PID/starttime, boot, source, configuration, full kernel policy and every
client remain checked. Cumulative pass counters cover the gaps between
windows, including failures and overruns. Expected unread attempts during a
**successfully verified** one-WAN reconnect in recovery mode are retained and
labeled as recovery; normal mode allows no recovery gap, and all other unread attempts fail. Recovery errors and overruns fail.

Each window is followed by identified TCP/UDP flows from all clients. Real
DHCP renewals run initially and every four hours, and real browser interactions
run initially and every six hours. Recovery mode also schedules a one-WAN
reconnect initially and every six hours; normal mode never schedules it. The final
measurement covers the last activity. Duration is conservatively bounded by
the last window's start minus the first window's finish. A smoke run may take
longer than its requested minimum while these operations complete.

`activityMetrics` also records cumulative pass boundaries before and after
renewal, reconnect, browser and forwarding activities. It retains every
overrun, including a slow pass followed by a fast cached pass, and labels
the interval where it completed. These checkpoints locate a slowdown; they
do not establish its cause or reset the daemon's counters. Raw stats replies
are saved alongside the report. Any activity overrun still fails the 3,000 ms
gate; only unread passes during a verified reconnect have a recovery exemption.

Before applying a compatibility artifact or starting workload activities, the
controller runs `browser-preflight.mjs` from the same snapshot. This verifies
the installed Playwright version against the lock, records dependency/Node/
browser hashes, checks the private credential file and opens only `about:blank`.
It never contacts the router. A frozen source copy needs its matching installed
dependencies; a missing `playwright-core` fails preparation before VM changes.

`complete` describes successful execution of the requested interval.
`enduranceAccepted` additionally requires at least 24 observed hours at
500/1,000, the selected mode's required activity classes and at least 100 passes.
Normal mode requires forwarding, DHCP renewals and browser interactions;
recovery mode additionally requires at least three verified reconnects. Rising final RSS/FD
plateaus require review, even below absolute resource limits; all per-window
medians/maxima remain available. A finite run is evidence for that workload,
not a proof that no leak can ever occur. Other topologies, network restart
and production acceptance remain separate gates. A known firmware failure
is not waived by a successful soak.

### Graceful cold-boot recovery

> Retained recovery reference: unfinished cold/after-fault acceptance is deferred.
> Existing safety undo still applies. See [scope rules](#shared-execution-and-evidence-rules).

`cold-boot-window.py` composes the launch descriptor, stopped-image backup,
complete workload reader and DHCP recovery on **bm-scale-s500 — 127.0.0.1:2222**:

At the500/1,000 reference load the cold controller pins the owned peer and its
complete table before poweroff. After guest readiness it uses the same bounded
dependency wait described above, followed by a fresh guest/kernel proof before
traffic. `workloadReadyClock` still records guest readiness;
`peerDependencyReadyClock` includes the separate dependency delay and the total
elapsed recovery time. Failed samples remain failed evidence; forwarding has no
internal waiting or retry and its strict peer/kernel predicate is unchanged.

After every successful forwarding phase, the controller rereads the complete
paginated workload and kernel state, then the persisted sticky choices and
closing boot ID within the existing deadline. Both states and their raw reads
are pinned. Client/WAN identity, assignments and kernel state must stay stable;
uptime must not decrease. Required Rx/Tx rates must be finite nonnegative
numbers and may change through traffic. New evidence declares
`trafficClosureVersion: 1`; missing or changed closing evidence fails the gate.
Historical reports without this contract remain usable for their preparation
scope and do not prove the new after-traffic checks.

Add `--capture-log` to diagnose a boot that changes client mappings. It also
records the binding daemon's info, stats and complete paginated WAN view before
DHCP, keeping unread pages explicit. This observes its separate allocation
cache without waiting for it, triggering a pass or changing the sticky oracle.
After WAN
startup and before DHCP renewal, it captures `logread -f` history and live
output, bounded to 16 MiB, with a separate file per cycle. It also reads the
persisted sticky choices before DHCP and after successful verification. On a
failure it also reads sticky state immediately and after the recovery attempt,
retaining separate read errors and keeping the bounded log child running through
recovery and cleanup. Recovery failure or interruption still stops that owned
child, and failed sticky reads make diagnostic collection incomplete. The
controller stops only its own SSH child; early exit, stderr, forced kill or a
file reaching the ceiling makes collection incomplete. Guest log history can
already have rotated, so absence of an event is not proof it never happened.
These runs are labeled diagnostic; mapping and kernel checks remain unchanged.

Use `--capture-log-only` instead when the extra binding snapshot could change
the timing of a failure. It starts the same bounded log stream but performs no
synchronous binding or sticky reads before DHCP. It retains sticky reads after
success or failure and through recovery. The two capture options are mutually
exclusive, and `captureMode` records the choice. Log-only remains diagnostic:
the observer can still affect scheduling and does not replace ordinary cold-boot
acceptance. Neither option adds a settling delay or changes WAN readiness.

For PPP echo failures on the 500-WAN/1,000-client reference workload, use
`--capture-lcp` alone for a host-only wire diagnostic, or add it to
`--capture-log-only` to also record guest logs. The standalone mode records
`diagnostic=true` and `captureMode=lcp-only`; it starts no guest log, binding,
peer-process or session-table observer. Combining LCP with peer observers still
requires `--capture-log-only`. Neither mode grants ordinary cold acceptance or
changes the mapping, kernel or forwarding checks. This passive observer starts before
poweroff on the isolated WAN bridge and tap and remains active through recovery.
It records only selected PPPoE/LCP control headers, including MAC/VLAN/session
identity, Echo-Request/Reply identifiers, termination and PADS/PADT headers.
The full 500-WAN inventory is verified, but capture is limited to 1–8 selected
WANs. `--lcp-wans r5101,r5111,r5236` names the default observation points;
choose other reference sections explicitly when investigating another failure.
This keeps the 16 MiB budget useful through recovery without collecting every
WAN's repeated control headers. Absence on selected WANs proves nothing about
unselected WANs.
Authentication, discovery tags and data payload are excluded. Socket filters
apply only to the observer; it never injects packets or changes shared network
settings. Each cycle is bounded to 1,800 seconds and 16 MiB. Drops, changed link
identity, premature expiry or truncation keep the capture incomplete. These
host observation points cannot alone prove where processing inside the guest
or peer daemon failed; correlate their timestamps with guest and peer evidence.

After the controller has finished, use `summarize-lcp.py --run
/private/finished-cold --out /private/new-lcp-summary.json` to verify the report
and capture checksums and summarize each selected WAN, host point and session.
The reader accepts at most 16 MiB and 64,000 rows per capture. It correlates
opposite-direction echo identifiers within 60 seconds and reports repeated
identifiers, ambiguous pairs and unmatched records. Each endpoint has its own
LCP magic number; request/reply magic equality is not a matching condition.
Counts from the bridge and tap are separate observations of the same traffic.
Incomplete captures remain explicitly incomplete, and matching headers do not
prove that either endpoint processed a packet or that an unobserved packet was
lost. The original cold result is retained without granting acceptance.
The summary carries the parent capture mode and provenance. Missing mode fields
in historical reports remain unknown; a standalone report with hidden guest or
peer observers is rejected.

Add `--capture-peer` to `--capture-log-only` when investigating whether the owned
host PPP peer stalls during reconnect or old-session cleanup. The process
observer samples only that peer's `/proc` state: CPU and scheduling counters,
thread wait channels/stacks, FD counts and limits, plus host pressure. It pins
the process, executable, configuration and host boot identity. It does not
attach a tracer, send signals, read FD contents or change the peer. Capture is
bounded to 32 MiB and 1,800 seconds; missing reads, identity changes, sampling
gaps, expiry and incomplete cleanup remain explicit. A wait channel sampled
after a failure does not establish its cause. Keep this observer out of normal
acceptance and performance runs. Packet capture is optional: omit `--capture-lcp`
to observe the peer without opening packet sockets, or select one relevant LCP
WAN when wire correlation is needed. Both modes require the reference
500-WAN/1,000-client workload and remain diagnostic.

Use `--capture-peer` alone for a host-only diagnostic: `captureMode` is
`peer-only`, with no guest log stream, binding snapshot or packet observer.
Adding `--capture-log-only` selects `captureMode=log-only` and also reads guest
logs; these modes are distinct. All runs with peer capture remain diagnostic,
including when no guest collector is selected. The sampler itself can still
affect timing, so a passing host-only run does not explain an ordinary failure.

Add `--capture-peer-sessions` to `--capture-peer` to observe old and newly
connected peer session cohorts. This option also works with
`--capture-log-only`; it requires the 500-WAN/1,000-client workload and remains
diagnostic. The host-only form adds no guest log, binding or packet observer.
It takes one synchronous baseline before poweroff, then reads every five seconds
through verification, recovery and cleanup. It adds no settling delay and keeps
the guest WAN-ready, DHCP, mapping and forwarding criteria unchanged.

`peer_sessions.py` runs only the owned
`work/accel-ppp/build/accel-cmd/accel-cmd` binary with the fixed read-only command
`-4 -n -H 127.0.0.1 -p 2001 -t 1500ms show sessions`. It pins the CLI path,
file identity and SHA-256, reuses the process observer's peer PID/start,
executable/configuration and host boot checks, and verifies that the sole
loopback TCP listener belongs to that peer in the collector's network namespace.
Only its own CLI children receive cleanup signals; it sends no signal, reload
or configuration write to the peer. Failed startup or finish preserves the
original cold-boot error and reports collector failures separately.

Each `cycle-N-peer-sessions.jsonl` is bounded to 1,800 seconds and 32 MiB.
Its report records the observer source hash, start/final identity, limits,
artifact samples/bytes/SHA-256 and child cleanup status. Rows distinguish the
synchronous `baseline` phase from later `background` observations.
Every read has a three-second host timeout, 256 KiB stdout, 16 KiB stderr and
2,000-row bounds. Absolute elapsed-clock readings, wall-clock nanoseconds,
intervals, CLI exits/stderr, identity errors and gaps over six seconds stay
explicit. The writer reserves a worst-case bounded row before each CLI read;
if the remaining budget is too small, it stops incomplete before acquiring
another sample. It retains every acquired bounded row, including failed reads;
output-limit failures retain the bounded raw prefix and explicitly mark it
unread. Ordinary CLI errors remain visible while subsequent recovery samples
continue; an identity change or pending child cleanup ends observation.

Successful tables preserve every parsed column and cell, including empty tables
and sessions still starting. Schema 1 stores `columns` once per table and uses
`encoding=zlib-base64-json-rows` for the ordered cell arrays in `data`, with
`rows`, `decodedBytes` and `decodedSha256`. The offline helper
`peer_sessions.decode_session_table(table)` returns the same dictionaries as
`peer_state.parse_sessions`. It bounds encoded input and decompression to 2 MiB,
checks hash/size/row count and rejects malformed or duplicate columns, cells and
trailing compressed data. Verify the capture artifact checksum recorded in
`peerSessionsCapture.artifact` before offline cohort analysis. Session
`ifname`, `calling-sid`, IP and uptime observations can be correlated with the
process capture's timestamps; they alone establish neither packet processing,
absence nor the cause of a mapping change, and never grant cold-boot acceptance.

For a **closed** session capture, run `summarize-peer-sessions.py --run
/private/finished-cold --out /private/new-session-summary.json`. The reader
requires a finished diagnostic cold report, stopped/reaped collectors, the
isolated reference target and matching proc/session peer identities. It verifies
report/artifact hashes, source correspondence and input stability. A closed
incomplete capture can be analyzed, with its missing reads, errors and incomplete
window explicit; an active writer or pending child is refused. The original
cold result is retained and summary `complete`, `acceptance`, `causalityProof`
and `absenceProof` remain false.
Capture start/finish, the retained samples and the six-second tail bound are
checked together. Impossible complete windows are refused; contradictions in
closed incomplete captures remain explicit in `captureWindow.errors`.

Schema 1 records `keyFields` for calling-sid/interface/IP and
`observationFields` for compact timeline arrays. Each sample keeps absolute
elapsed-clock and wall timestamps, CLI read/error metadata, counts and all
observed keys/uptimes. `rawLine` names the one-based line in the checksum-pinned
input; each observation's `rawRow` names its zero-based decoded table row,
including extra original columns. A cohort means consecutive comparable
observations with the same key and parsed uptime progressing within two seconds
of elapsed time. Gaps, unread rows, duplicate keys, resets or reappearance start
another segment. This grouping never establishes that an IP or tuple belongs to
the same PPP session. Only `HH:MM:SS` uptime is parsed; other text remains raw.
An unread baseline stays unknown rather than becoming an empty inventory.

If the collector later received an identity-only fix, pass `--capture-source
/private/pinned-source/rig/peer_sessions.py` for the original frozen source.
The reader verifies that file's full SHA-256 against the capture, then compares
the exact AST of `checked_columns`, `decode_session_table`, their referenced
literal bounds and standard imports with its current decoder. The entire
module AST must also match, permitting only the registered collector namespace
`os.readlink` path literal change from `self/ns/net` to `thread-self/ns/net`.
It never imports or executes the old source. Other changes, including dependency
rebinding or bound mutation, are refused;
both source hashes and the correspondence basis are recorded. Source paths must
be regular files without symlinks and remain unchanged throughout analysis.

The reader bounds each input/output to 32 MiB, each source to 1 MiB, each table
to 2 MiB decoded/2,000 rows, aggregate decoded tables to 32 MiB, samples to 361
per cycle and observation segments to 10,000 per cycle, with at most three
cycles. It checks aggregate limits before decoding another table and bounds
serialization as it grows. Exceeding a bound fails without truncating rows or
publishing a partial summary. Output must be a new private file outside the
source and input run. Correlate this timeline with proc and guest evidence;
these sampled CLI observations alone do not explain a cold-boot failure.

For a finished peer capture, run `summarize-peer.py --run /private/finished-cold
--out /private/new-peer-summary.json`. It checks report identity, artifact
checksums and input stability before writing a bounded offline timeline of FD,
RSS pages, CPU, scheduling counters and sampled kernel waits. Process and thread
CPU overlap and must not be added together. `captureComplete` and
`analysisComplete` are separate from acceptance; missing/reset intervals remain
explicit, and sampled waits do not prove a cause. This reader also accepts a
peer-only diagnostic without an LCP artifact. Read summary fields selectively;
the full timeline is retained for timestamp correlation.
Schema 2 stores repeated CPU scope/timing descriptions once in
`intervalDefinitions`; raw counters, every timeline row and its errors remain.
Each `rawLine` identifies the one-based JSONL line in that cycle's checksum-pinned
`input` artifact. The same compact UTF-8 serialization, including provenance and
the final newline, enforces the 32 MiB output limit; each input keeps its 32 MiB cap.

```sh
python3 rig/cold-boot-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --cycles 3 \
  --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/cold-boot-plan-01 --plan
python3 rig/cold-boot-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --cycles 3 \
  --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/cold-boot-01
python3 -m unittest discover -s rig -p test_cold_boot.py -v
```

Freeze the source and retain preceding network-recovery results first.
Each cycle verifies the saved sticky choices, configuration/state backup and
serial console before requesting a normal guest poweroff. The previous QEMU
process must exit without a hard kill. The tool then copies the stopped image
to a new private file under the rig's `recovery` directory and checks both
hashes before starting the exact pinned command. It never overwrites an image.
Keep these private backups outside the published evidence bundle.

A separate `vm-resume-watchdog.py` retains the pinned descriptor. If the
controller exits unexpectedly, the watchdog takes the shared target lock and
resumes that same stopped VM. It does not terminate a running VM or change
its network. An intervention keeps the test failed. The controller also
attempts recovery in its error path and preserves the original failure.

Every cycle requires a new guest boot ID and QEMU identity, all WANs ready,
fresh DHCPREQUEST/ACK exchanges, unchanged client-to-WAN choices, independent
kernel checks and TCP/UDP forwarding for every client. DHCP requests are sent
**after all WANs are ready**, so this case tests persisted sticky state under
that ordering. It does not cover early client renewal while WANs are starting.
The reader rejects unread/audit state, missing pages, exhausted FDs, binding
RSS over 40,000 KiB and RAM reserve below `max(15%, 64 MiB)`. Reported readiness
times include the probes and DHCP work; they are not daemon-pass timings.

If the preceding network restart left exactly two copies each of the plain
`main` and `default` rules, preserve that failure and all raw kernel snapshots.
A separate preparatory run can establish a new baseline by normal poweroff,
stopped-image backup and boot. Add `--cycles 1 --establish-baseline-from
/private/evidence/network-01/result.json --failure-sha256 <exact-sha256>`.
It does not delete rules or patch firmware. Only the two identical default-rule
copies may disappear; other kernel state, client mapping, configuration and
packages must pass the usual proof. Its case is
`baseline-after-failed-network-restart`, with `networkRecoveryAccepted:false`
and `restored:false`. `complete:true` means preparation finished, not that the
failed recovery passed. Run the three ordinary cold-boot cycles separately
from the new baseline. That firmware failure remains an independent open gate.

### DHCP continuity across a VM boot

`dhcp-boot-vm.py` separates historical client identity from new-boot DHCP
evidence on **bm-scale-s500 — 127.0.0.1:2222**. It uses existing owned client
namespaces and does not boot the VM itself. Before a separately controlled boot:

```sh
python3 rig/dhcp-boot-vm.py --profile /private/scale.json --maintenance \
  --phase capture --clients 1000 \
  --input /private/evidence/renew-1000-01/raw.json \
  --output /private/evidence/dhcp-before-boot.json
BEFORE_BOOT_SHA256=$(sha256sum /private/evidence/dhcp-before-boot.json | cut -d ' ' -f1)
```

After the VM has a different boot ID and its unchanged LAN is ready:

```sh
python3 rig/dhcp-boot-vm.py --profile /private/scale.json --maintenance \
  --phase renew --clients 1000 \
  --input /private/evidence/dhcp-before-boot.json \
  --input-sha256 "$BEFORE_BOOT_SHA256" \
  --output /private/evidence/dhcp-after-boot.json
python3 -m unittest discover -s rig -p test_dhcp_boot.py -v
```

Keep the source frozen through both phases. The capture checks actual server
leases and every existing namespace, without sending packets. The renew phase
requires unexpired historical leases, unchanged configuration and a new boot;
it refuses conflicting current leases or a clock earlier than the capture.
It sends fresh DHCPREQUEST transactions through each client stack, checks every
ACK and the new dnsmasq lease file, then emits a new forwarding input. The
ordinary renew tool shares this socket exchange and retains its strict lease
extension checks. Neither phase restores a lease file, rewrites a client IP,
reuses an ACK or silently switches to DISCOVER after a NAK. A successful DHCP
result alone does not establish cold-boot, mapping or forwarding acceptance.

### One-WAN reconnect and recovery

`reconnect-window.py` exercises one connected `rig500` WAN on
**bm-scale-s500 — 127.0.0.1:2222**, with ucode and the existing reference LAN.
It requires the same private profile, current DHCP evidence, root and explicit
maintenance mode. `--plan` validates inputs without VM contact.

```sh
python3 rig/reconnect-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --section r5101 --cycles 3 \
  --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/reconnect-01
python3 -m unittest discover -s rig -p test_reconnect_window.py -v
```

The runner confirms ownership, console and a private configuration backup
before calling the module's down/up actions. Each cycle must observe netifd's
actual down state, recover the complete workload, and pass every client's
TCP/UDP flow against the private peer. An acknowledgement alone cannot pass.
The selected WAN's negotiated IP and kernel ifindex may change. Its netifd
source, destination and loopback policies must match those new kernel facts;
stale policies fail the check. Client-to-WAN mapping, other WANs, foreign rule
order and unrelated routes must survive. Binding priorities on this WAN may
reuse holes, but their peak cannot grow between cycles and every client must
have exactly one matching kernel rule.
Observed transient replies and partial failures remain in the evidence.

An independent watchdog and console recovery can bring only the selected WAN
up after checking boot identity and unchanged configuration hashes. They do
not disable/enable WANs, persist settings or replay an uncertain down action.
The shared target lock excludes overlapping measurement runs. A successful
one-WAN reconnect does not establish an all-WAN outage, cold boot, daemon or
network restart, other topologies, or 24-hour endurance.

### Module daemon restart recovery

`daemon-window.py` uses the same reference workload, pinned VM profile and
real DHCP evidence. It restarts `bm-agent`, `bm-pppoe` and `bm-wanbind` in up
to three separate cycles on **bm-scale-s500 — 127.0.0.1:2222**:

```sh
python3 rig/daemon-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --cycles 3 \
  --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/daemon-recovery-01
python3 -m unittest discover -s rig -p test_daemon_window.py -v
```

Use `--plan` for an offline plan. A successful run requires a new PID/start
identity for each daemon, complete workload recovery, preserved kernel rules,
routes, priorities and client-to-WAN mappings, and all TCP/UDP forwarding
checks before and after each cycle. Read/audit replies during recovery remain
in the evidence. Reported recovery time includes the restart command and RPC
readiness checks; it is not a pure daemon execution-time measurement.

Configuration, packages, firmware and the kernel networking daemons remain
unchanged. An independent watchdog and console can start missing module
services after checking boot and configuration identity; recovery does not
restart services already running. This case does not establish network
restart, cold-boot or 24-hour endurance acceptance.

### Network restart recovery

`build-netifd-flush.py` builds an isolated trial of the upstream netifd
[deferred-delete fix](https://github.com/openwrt/netifd/commit/6c0a837f10fc37132110c146c70c0e14cfad1df3)
against firmware 25.12.5's pinned source. Supply the existing clean source
repository, x86/64 SDK, verified udebug source archive and downloaded upstream
patch. It builds an unmodified control and two independent patched binaries
as a non-root user in a new Linux directory. The SDK feeds are not edited.
Only `system-linux.c` differs; the deferred large-dump work is not included.

```sh
python3 rig/build-netifd-flush.py --reference /pinned/netifd-src \
  --sdk /pinned/sdk --udebug-archive /pinned/udebug-2026.01.16~875e1a7a.tar.zst \
  --upstream-patch /private/upstream.patch --work /private/linux-build-01 \
  --out /private/evidence/netifd-build-01
python3 rig/netifd-flush-vm.py --profile /private/upgrade.json \
  --build /private/evidence/netifd-build-01/result.json --maintenance --plan \
  --out /private/evidence/netifd-transition-plan-01
```

After explicit firmware-trial authorization, omit `--plan` to check the empty
**bm-upgrade-acceptance — 127.0.0.1:2223**. The runner holds one target lock,
checks original → rebuilt control → patched → original, repeats 1,000/2,500
rule cases three times on the patch, and proves both restored bytes and
running process identity. It uses the rule diagnostic below, a private
backup, serial console and independent rollback watchdog. Results preserve
the original firmware's failed flush. `trialOnly:true` artifacts are not
packages or distribution approval. Run local guards with
`python3 -m unittest discover -s rig -p test_netifd_flush.py -v`.

For the separately authorized loaded-VM trial, `netifd-flush-scale.py` requires
the complete upgrade result and checks all 15 unchanged child reports before
contacting **bm-scale-s500 — 127.0.0.1:2222**:

```sh
python3 rig/netifd-flush-scale.py --profile /private/scale.json \
  --build /private/evidence/netifd-build-01/result.json \
  --upgrade-result /private/evidence/netifd-upgrade-01/result.json \
  --wire-clients /private/evidence/fresh-reference-dhcp.json \
  --out /private/evidence/netifd-scale-plan-01 --maintenance --plan
```

After other target jobs have restored their state and released the lock,
omit `--plan`. The trial runs three existing network-recovery cycles with
full kernel and TCP/UDP checks. Rollback stages the original binary and uses
the existing graceful cold-boot controller, including a stopped-image backup,
fresh DHCP ACKs and traffic checks. It does not restart the known-broken
original into a loaded rule table. A persistent guest kit and independent
host watchdog restore the original and request a reboot if the controller
disappears; that emergency outcome still requires DHCP/forwarding review and
does not pass acceptance. The trial ends with the original firmware restored.

For an independent firmware rule-flush diagnosis on the empty
**bm-upgrade-acceptance — 127.0.0.1:2223**, use `network-default-probe.py`:

```sh
python3 rig/network-default-probe.py --profile /private/upgrade.json \
  --maintenance --rules 1000 --out /private/evidence/default-rule-plan-01 --plan
python3 rig/network-default-probe.py --profile /private/upgrade.json \
  --maintenance --rules 1000 --out /private/evidence/default-rule-probe-01
python3 -m unittest discover -s rig -p test_default_rules.py -v
```

The VM must have no PPP pool or binding instance and exactly the three
initial IPv4 default rules. Choose `--rules 0`, `1000` or `2500`. The tool
creates temporary source rules for `192.0.2.42/32`, table `200`, in the
previously empty priority range `20000..22499`. It restarts the installed
network service and records every remaining fixture rule and excess/missing
default rule before cleanup. A console, private backup and watchdog protect
the experiment. Cleanup restores the original three-rule baseline only on
this empty upgrade VM and refuses unexpected selectors. All raw failures
remain in the evidence directory.

For this diagnostic, `complete:true` means the experiment and restoration
finished. `reproduced:true` identifies failed firmware flushing; it is never
a firmware or workload acceptance result. The tool changes no firmware,
module source or C binary, and does not touch the scale VM's failed state.

`network-window.py` restarts the installed network service on
**bm-scale-s500 — 127.0.0.1:2222**, with its reference `rig500` pool and
`rig_clients` LAN. It accepts the same verified DHCP input:

```sh
python3 rig/network-window.py --profile /private/scale.json --maintenance \
  --wan 500 --lan 1000 --cycles 3 \
  --wire-clients /private/evidence/renew-1000-01/raw.json \
  --out /private/evidence/network-recovery-01
python3 -m unittest discover -s rig -p test_network_window.py -v
```

Run `--plan` first; it contacts no VM. Freeze the tool source and let other
measurement windows finish before execution. A serial console starts each
restart independently of SSH. Recovery checks require a new netifd process,
the same ubusd process, every PPP link recreated, preserved client MAC/IP
identities and TCP/UDP traffic through each expected WAN. The automatic
fixture permits at most two clients per WAN and no manual bindings. With
`remap` enabled in the captured configuration, clients may move to another
eligible WAN after an outage; every move is recorded. With `remap` disabled,
the original WAN/table mapping must also be preserved.
The kernel oracle validates each new PPP address, ifindex, route and rule,
each VLAN's parent/tag/MAC, foreign rule order and unrelated routes. It rejects
duplicate or stale entries and an increasing binding priority peak.
It uses BusyBox-compatible `ip -o link` and `/proc/net/vlan/config` for
independent kernel evidence, without installing another `ip` implementation.

The installed init script, limits, firewall, firmware, packages and configuration
are preserved. Read/audit replies and pending recovery observations remain in
the report. Recovery time uses `CLOCK_MONOTONIC_RAW` and includes console,
RPC and kernel checks; it does not measure a daemon pass or calibrate its budget.
The 600-second recovery observation timeout leaves room for an independent
780-second watchdog. A watchdog intervention or console repair keeps the run
failed even if the workload subsequently recovers. Private configuration backups
stay under the Linux rig root. This tool neither changes the large-load FD limits
nor stops background services, and does not establish cold-boot or endurance
acceptance.

Topology acquisition uses one active DHCP handshake at a time, retaining the
same retry/NAK budget. It is paced setup, not a simultaneous DHCP storm test.
The plan fixes each client's MAC and LAN; dnsmasq chooses its dynamic address.
ACKs and current leases must agree, include every expected MAC exactly once
and have unique IPs inside that LAN's pool. Only static/direct client IPs are
fixed by the plan. Namespace creation and forwarding use actual DHCP IPs.

### LuCI browser case

After `npm ci`, `luci-browser.mjs` uses pinned `playwright-core` with an existing
Chrome/Chromium executable. It accepts the same lab profile plus a private
password file, binding source and expected client count. It does not install a
browser or print passwords, cookies or ubus session IDs.

```sh
node rig/luci-browser.mjs --profile /private/scale.json --out /private/evidence/ui-01 \
  --lan 1000 --source rig_clients --password-file /private/root-password \
  --browser /usr/bin/chromium --contract-rev 16
node --test rig/luci_case.test.mjs
```

The case verifies the selected VM's board over HTTP, Services embedding, the
LuCI session, complete paginated IDs/IPs/MACs, sizes, keyboard sorting, filtering,
reload/Back/Forward, mobile overflow, polling after navigation and the existing
1,024 KiB first-load budget. It records the host LuCI resource bytes separately.
Browser errors, raw BM responses, screenshots and a failed assertion remain in
the private output directory. Identical errors reproduced on an independent
unauthenticated LuCI overview page are recorded as upstream login errors;
other runtime and BM RPC errors still fail. This is not the entire UI matrix
or a production LAN/Wi-Fi measurement.

`--navigation-mode rapid` is the default: Back/Forward and leaving Services
can overlap in-flight reads. `--navigation-mode settled` additionally waits
for each Maintenance capacity response before navigating. Keep these as
separate results; a settled pass cannot replace a failed rapid transition.
Response-body reads and browser shutdown have a 15-second deadline. A private
Chromium network trace records RPC names, framing, byte counts and completion
or cancellation, excluding request authentication data.

The collector records a read-only Maintenance batch as abandoned when the
exact iframe is removed by the planned departure from Services before the
deadline. Such a body is not an RPC reply or a successful data sample. A URL
change, unrelated frame removal, write operation, previous error or timeout
in a visible frame cannot take this path. The Overview batch must finish in
the new document. Exercise this distinction with a real local browser/server:

```sh
node rig/test-browser-lifecycle.mjs --browser /usr/bin/chromium \
  --out /private/evidence/browser-lifecycle-01
```

For Chrome running on Windows with credentials in WSL, add `--wsl-distro Ubuntu`
and supply the absolute Linux path to `--password-file`. The runner reads the
file directly through `wsl.exe` into memory, avoiding UNC permissions and a
second plaintext copy. A Windows executable path is passed to `--browser`.
Use a new `--out` for every attempt, including attempts that fail before login.

### Direct HTTP RPC checks

Use `rpc-http.mjs` to compare the same VM's HTTP transport independently of
Chrome. It logs in through LuCI, verifies the HTTP board identity, and reads
agent info/capacity, DHCP leases and the Maintenance methods. It checks each
call separately, both batches and three pairs of overlapping Maintenance
batches. This verifies HTTP/JSON-RPC completeness, not forwarding or capacity.

```sh
node rig/rpc-http.mjs --profile /private/scale.json --out /private/evidence/http-01 \
  --password-file /private/root-password
node --test rig/luci_case.test.mjs rig/http_rpc.test.mjs
```

The same `--wsl-distro Ubuntu` option reads private Linux credentials for a
Windows invocation. The tool keeps the session in memory, logs no credential
values and logs out through LuCI, then verifies that the old session is denied.
Missing/duplicate RPC IDs, errors, malformed/truncated JSON, bodies above
2 MiB, requests exceeding 15 seconds and failed logout prevent completion.
Raw read replies, timings, sizes, hashes and restricted framing headers remain
in the new private evidence directory.

### Pinned LuCI IPv6 statistics repair

On the pinned OpenWrt 25.12.5 image, LuCI's `getOdhcp6cStats` reads an
aggregate network-device status before discovering DHCPv6 publishers. The
repair queries only published `odhcp6c.*` objects. Preparation checks the
exact original checksum and exercises the real ucode method with fixed error
fixtures and mutations; it never contacts or changes a VM.

```sh
python3 rig/prepare-luci-stats.py --source /private/original-luci \
  --ucode /tmp/bm-ucode/build/ucode --out /private/evidence/luci-prepared-01
python3 rig/luci-stats-vm.py --profile /private/upgrade.json --maintenance \
  --preparation /private/evidence/luci-prepared-01/result.json \
  --node /usr/bin/node --password-file /private/upgrade-password \
  --out /private/evidence/luci-upgrade-01
python3 rig/luci-stats-vm.py --profile /private/scale.json --maintenance \
  --preparation /private/evidence/luci-prepared-01/result.json \
  --node /usr/bin/node --browser /usr/bin/chromium --wan 500 --lan 1000 \
  --contract-rev 16 --password-file /private/scale-password \
  --out /private/evidence/luci-scale-01
```

Run the upgrade VM first. Each run verifies owned QEMU, SSH and root serial
console, backs up the original file and configuration, then arms a 15-minute
guest recovery watchdog. It changes only `/usr/share/rpcd/ucode/luci`,
restarts rpcd, checks the method and existing HTTP cases, and restores the
original through serial even when a test fails. Recovery refuses unknown
file hashes or a changed VM boot. Configuration, packages, module payload,
kernel state, network publisher PIDs and the scale workload must survive.
The scale run additionally executes both rapid and settled browser cases;
it does not retain the patch or approve production use/distribution.

Add `--plan` to validate local inputs without VM contact. When running
Windows Node from WSL, use `--windows-node --wsl-distro Ubuntu`, a Linux
path to `node.exe`, and a Windows path to Chrome. All tools share the
target lock; do not edit the tool sources while a case is running. Original
stats are not replayed on the loaded VM because that aggregate call is known
to interrupt its network publisher. An empty IPv6 publisher list proves the
empty case only; it does not establish live DHCPv6 traffic compatibility.

To verify a built compatibility artifact through the same VM recovery case,
add `--artifact /private/luci-artifact --usign /path/to/host/usign`. The tool
checks the artifact against the reviewed recipe and derives the expected
installer independently, then uses temporary signing keys for positive and
negative signature/payload/profile checks. It exercises signed apply, rollback
and idempotent repeats before the HTTP/browser cases, and still restores the
original through serial. Private signing keys are removed immediately after
the signature checks; guest test trust is removed at the end. Public test keys
and signatures remain only as evidence. This does not sign or publish a release.

### Sealed candidate builds

Build the UI with `npm run ui:build`, verify it with `npm run ui:check`, then capture the current working
source (including uncommitted and non-ignored new files):
Set `SDK_BASE` and `BUILD_USER` to the prepared SDK directory and its Linux
build account before running the example.

```sh
node rig/freeze-source.mjs --source /path/to/BoredManager-OpenWRT --out /private/candidate-01
python3 rig/build-candidate.py --source /private/candidate-01/source \
  --manifest /private/candidate-01/source-hashes.json --sdk-base "$SDK_BASE" \
  --target x86/64 --firmware 25.12.5 --build-user "$BUILD_USER" --jobs 2 \
  --retain-native-build /private/evidence/previous-tested-x86/result.json \
  --out /private/evidence/build-x86-01
```

Use the matching pinned SDK base and `--target armsr/armv8` for the ARM build.
The SDK and its feeds must already be prepared and reside on the Linux
filesystem. The tool checks the SDK, copies only into its validated dedicated
feed and uses the payload collector. For the current ucode release, pass
`--retain-native-build` with the complete earlier build for the same target
and firmware. It checks the source manifest, unchanged native source/version/
compatibility, architecture and APK payload, builds the five portable packages
and copies the exact existing native APK. No native clean or compile is run.
The report records both provenance chains and verifies the retained input
again after the build. Omitting this option rebuilds all six packages; that
mode remains available for future native development.
It does not update external feeds, install anything on a VM, sign or release.
It keeps configuration snapshots, logs, APK hashes and before/after source
verification in a new evidence directory. Extra unsealed package/rig inputs,
source changes, redirected feeds or failed subprocesses prevent completion.
The build shares the rig-root lock with `bm-test.py`. Keep SDK jobs bounded;
the default is two, independent of the host CPU count.

### Loaded package transition and console rollback

Use the dedicated `package-transition.py` case from a sealed source tree in
root Linux/WSL. It takes the two build reports, verifies their APK checksums
and payloads, and proves **old → candidate → old through serial → candidate**.
Run `--plan` first to check artifacts without contacting the VM, then run
without `--plan` into a different output directory:

```sh
python3 rig/package-transition.py --profile /private/scale.json --maintenance \
  --before-build /private/evidence/build-before/result.json \
  --after-build /private/evidence/build-after/result.json \
  --before-revision 15 --after-revision 16 --wan 500 --lan 1000 \
  --plan --out /private/evidence/package-plan-01
```

This case currently accepts only the pinned OpenWrt 25.12.5
`r33051-f5dae5ece4` x86/64 **bm-scale-s500 — 127.0.0.1:2222**, 2 vCPU/2 GiB,
one PPPoE pool and `rig_clients`. Both builds must contain all six packages
at 3.0.0-r1, with native installed but explicitly disabled. It checks actual
requested WAN/client counts, current DHCP leases and the owned PPPoE peer.
The existing `work/console-control.sock` must have a root prompt.

Before installation it saves configurations and both APK sets, verifies a
serial recovery command and arms a 30-minute guest rollback watchdog. Success
requires package payloads, configurations, firmware, complete kernel rule
priorities/routes, foreign rule order, IP-to-WAN mappings, DNS over TCP/UDP and
the reference dnsmasq FD gate. Supplemental service restarts retain the package
upgrade context. Reports distinguish successful console rollback from failure
recovery; a failed recovery leaves the watchdog armed and records the error.
Backups remain private for later recovery. The tool shares the rig-root lock
and never accepts the production profile.

It is a loaded package transition check, not a cold boot, normal service
restart, native fallback or forwarding/endurance qualification. Run those
cases separately and retain failed attempts.

```sh
python3 -m unittest discover -s rig -p test_candidate_build.py -v
python3 -m unittest discover -s rig -p test_package_transition.py -v
```

## Observe

`observe.py` uses fixed read-only commands. It never installs packages,
restarts services, drops caches or creates sessions. SSH requires a verified
host key and non-interactive credentials. Supply `--identity` and
`--known-hosts` when needed.

```sh
python3 rig/bm-test.py plan inventory --profile /private/router.json \
  --out /private/evidence/router-inventory
python3 rig/bm-test.py run inventory --profile /private/router.json \
  --out /private/evidence/router-inventory
python3 rig/observe.py --target vm --identity rig/.secrets/id_rig \
  --known-hosts rig/.secrets/known_hosts --measure --samples 20 \
  --output /private/evidence/vm-observation.json
python3 -m unittest discover -s rig -p test_observe.py
```

Direct `observe.py --target router` also requires an explicit `--host` IPv4
address; it has no production default. A profile or a plan selects a target,
not authorization to access it. VM endpoints and all maintenance restrictions
remain fixed; production observations cannot create load or restart services.

Output includes firmware, target, APK architecture, package versions, memory,
flash and raw repeated reads. Timings include SSH setup; they are not daemon
pass latency. Failed readings remain missing. p95 requires 20 valid samples.
Observation never sets `calibrated:true` or claims hardware acceptance.
Evidence files are created exclusively and belong outside release files.
Aggregate `network.interface dump` is excluded: an oversized reply can
disconnect netifd from ubusd even though the operation only reads data.

Host elapsed measurements and packet pacing use `CLOCK_MONOTONIC_RAW` on
Linux/WSL and the performance counter on Windows. Reports name this clock;
wall timestamps identify the run and do not measure its duration. The native
probe also records raw, adjusted-monotonic and wall intervals to expose clock
adjustments. A missing supported clock fails the observation instead of
silently switching clocks. Run `python3 -m unittest discover -s rig -p test_elapsed_clock.py`
to check clock selection and observation handling.

Guest pass/RPC timings use the guest's monotonic clock and exclude host SSH
overhead. Keep those timings separate from host durations. Older reports
without an elapsed-clock label may have used adjusted host time; retain that
limitation, do not rescale their values using a later clock sample, and do not
combine them with labelled samples. Subprocess timeouts remain operational
limits; the native probe's watchdog enforces its deadline inside the guest.

## Isolated VM maintenance

Linux networking requires root or non-interactive sudo. WSL can run setup as
root directly. SDK builds belong on the Linux filesystem; set `RIG_BUILD` to
a dedicated Linux build directory such as `/path/to/rig-build`.

```sh
RIG_TARGET=vm RIG_MODE=maintenance bash rig/up.sh --vm-only
RIG_TARGET=vm RIG_MODE=maintenance bash rig/verify.sh
RIG_TARGET=vm RIG_MODE=maintenance bash rig/down.sh
```

Omit `--vm-only` to prepare the isolated PPPoE server and DHCP clients.
Bridges, VLANs, namespaces and taps begin with `bmr-`. No physical adapter is
attached to them. Cleanup validates PID ownership before stopping QEMU or
accel-ppp. No global accel-ppp kill is allowed.

`build-packages.sh` builds without installing by default. `--install-vm`
requires maintenance mode and installs only on loopback, checking transfer
hashes first. Local candidate APKs use the VM's explicit untrusted-package
option; they are not signed public releases. SDKs and images are verified
against official checksums. Cached SDKs must match firmware and target.
Never use the VM SDK for a router merely because both run OpenWrt.

The package collector verifies every APK before writing the output set: exact
file names, source bytes (after the SDK's LuCI minifier), root ownership and
installed permissions. It also extracts locally to check archive integrity and
the installed-file list. Old hashed UI assets or missing/changed files fail the
build. Run its regression checks with
`python3 -m unittest discover -s rig -p test_collect_packages.py -v`.

The default VM is x86/64, OpenWrt 25.12.5, 2 CPUs and 2 GiB RAM. Management
ports bind to loopback. Passwords and keys stay in `$RIG_BUILD/.secrets/` and are
not printed in build logs. Work directories are ignored by Git. Keep
credentials and host keys out of public evidence.

After a host restart, use `resume-lab.py` for the named scale and upgrade VMs.
It requires both existing profiles, empty task networking, free loopback
ports, exclusive target locks and the original pinned SSH identities. First
checkpoint the stopped disks using the successful peer build report and a
saved `ip -j -d link show` underlay inventory:

```sh
python3 rig/resume-lab.py --phase checkpoint --maintenance \
  --profile /private/scale.json --profile /private/upgrade.json \
  --peer-proof /private/peer/result.json --peer-proof-sha256 <sha256> \
  --underlay /private/hostLinks.json --underlay-sha256 <sha256> \
  --out /private/new-checkpoint
python3 rig/resume-lab.py --phase start --maintenance \
  --profile /private/scale.json --profile /private/upgrade.json \
  --checkpoint /private/new-checkpoint/result.json --checkpoint-sha256 <sha256> \
  --out /private/new-start
```

The checkpoint saves and hashes each disk under its private rig backup root.
Start verifies those hashes on the same host boot, retains stale sockets/PID
files and vanished client ownership records, recreates only the pinned private
underlay, and launches the existing PPP peer and images. It never kills a
process, changes a guest image/configuration, rebuilds C or installs packages.
The host needs KVM and kernel PPPoE support. Start accepts a live `pppoe` module
or loads the installed one, then probes an unconnected PPPoE socket before
changing control files or links. Missing support fails with the kernel version
and module/socket error. Its report records the live module's build ID note
hash when readable. It never builds or replaces the host kernel.
An incomplete start retains its journal; inspect it rather than replaying it.
For a WSL host that lacks PPPoE, `build-host-pppoe.py` prepares the four PPP
modules from its pinned Microsoft kernel source using the running configuration.
Use a new Linux `--work` directory, external `--out`, and at most eight `--jobs`
(four by default). GCC 13.2.0 must match the pinned kernel; `--cross-compile`
accepts an absolute compiler prefix when the system GCC differs. For the
kernel.org nolibc toolchain, `--native-libc` supplies the host x86_64 headers and
libraries for Kconfig's userspace link probe; kernel compilation retains
`-nostdinc`. The builder records these inputs and uses a controlled environment
without inherited compiler or loader overrides. It builds
with empty `LOCALVERSION` to suppress Git's extra `+` for the Microsoft tag;
the source commit and complete resulting kernel release must still match.
It builds `vmlinux` for MODVERSIONS, records allowed config
changes, verifies vermagic and compares imported symbol CRCs with stock modules
and the new cohort. Unmatched symbols remain explicit; preparation is not a
successful load test. It never installs/loads modules or replaces a kernel.
Changing the shared host requires a separate reviewed load/rollback step.
`host-pppoe.py --phase trial --maintenance --build-proof <result.json>
--build-sha256 <sha256> --out <new-directory>` performs a temporary load,
opens an unconnected PPPoE socket, and unloads in reverse dependency order.
After approval, `--phase enable` first proves that same cycle and then leaves
the modules active for the peer; it does not install files or autoload rules.
Use `--phase rollback` with the same build arguments plus `--activation-proof`
and `--activation-sha256` to remove them after the lab stops. Rollback requires
the same host boot, module build IDs, no holders and zero references; it records
state and waits at most five seconds for a live module's references to drain.
Changed identity or a remaining reference blocks removal; it never forces an
unload. Keep incomplete reports for recovery. A socket probe proves
registration only; the VM workload still needs DHCP, kernel and traffic checks.
The independent serial sockets and logs remain in each rig's `work` directory.
Startup/SSH success does not establish console, firmware, workload or traffic
acceptance. Recheck those and obtain fresh DHCP evidence before measuring.
The older `up.sh --resume-vm` is for its generic bootstrap layout; it does not
preserve the named scale VM's fixed MAC addresses and management port layout.

`host-underlay.py` provides an offline plan and a read-only preparation for
the historical scale fixture of 2,000 host VLANs. It preserves VLANs 101..601
and 1801..1820, both bridges and taps, and every client, topology and unrelated
link. Its exact proposed surplus is 602..1800 and 1821..2100 (1,479 VLANs).
There is no apply or restore command in this version:

```sh
python3 rig/host-underlay.py --phase plan --profile /private/scale.json \
  --creation-proof /private/closed-start/result.json --creation-sha256 <sha256> \
  --out /private/new-underlay-plan
sudo python3 rig/host-underlay.py --phase prepare --profile /private/scale.json \
  --creation-proof /private/closed-start/result.json --creation-sha256 <sha256> \
  --out /private/new-underlay-preparation
```

Plan reads only the pinned completed creation journal and profile. Preparation
acquires the scale controller's target lock, checks the same WSL boot and initial
thread network namespace, and pins the reference QEMU, peer process/config/CLI,
owned loopback CLI socket, parent and every exact VLAN name/id/ifindex. It retains
complete bounded link, IPv4/IPv6 address, all-table route, rule, qdisc, listener,
session and kernel PPPoE carrier inventories, plus sysfs upper dependencies.
Session interface names alone do not identify the PPPoE carrier. The historical
creation journal has no original ifindex pins; the current manifest records
that limitation rather than asserting uninterrupted historical identity.

Any address (including automatic IPv6 link-local), route, rule, dependent,
PPPoE carrier or unsupported attribute on a surplus link is a visible blocker.
The conservative attribute assessment does not assume unfamiliar kernel fields
are default or recreatable. Complete means the read-only preparation finished
with unchanged source/input and pinned identities; it can still contain blockers.
`mutationEligible` and `acceptance` always remain false. No host networking,
peer configuration, module, sysctl or guest command is changed, and no cold
failure causality or forwarding acceptance follows from this inventory.

Each owned read child has a ten-second deadline, at most 8 MiB stdout and
16 KiB stderr (inventory calls use smaller caps); cleanup retains a pending
child until reaped. Preparation is bounded to 180 seconds, 32 MiB total raw
artifacts and a separate 32 MiB report, with explicit row limits. Failed reads,
caps, stderr, identity changes and cleanup errors remain failed evidence.
Raw artifact timestamps, byte counts, SHA256, binary and source hashes are
recorded. A new output directory is required; reports are atomically saved.

An optional `--recovery-proof <closed-manual-recovery-result> --recovery-sha256
<sha256>` pins the existing `restore-mappings.py` report and exposes its known
identity fields. It does not prove a current guest boot, console or backup by
itself. Root must separately establish the current workload, recovery kit and
before/after forwarding before any later, separately reviewed mutation phase.
Run `PYTHONPATH=rig python3 -m unittest test_host_underlay -v` for synthetic
fixtures and bounded local child tests; they perform no host inventory or VM
contact.

`build-host-peer.py` builds the pinned load generator's PPPoE session-ID fix
without installing it or contacting a peer or VM:

```sh
python3 rig/build-host-peer.py --source /private/accel-ppp-source \
  --original-build /private/lab/work/accel-ppp/build \
  --work "$PEER_BUILD_WORK" --out /private/new-peer-build-evidence --jobs 1
```

Set `PEER_BUILD_WORK` and evidence paths to fresh Linux directories. The builder
pins source commit, original module/compiler, builds only the PPPoE module and
its private dependency, and retains original/control/patched/repeat binaries.
Original builds stay unchanged; ELF dependencies, symbols, RUNPATH and repeat
candidate bytes must match. A realC harness exercises allocator source, all
bitmap positions, capacity and repeated allocate/release; it does not qualify
the full peer/kernel/forwarding/recovery path. Include the pinned source test:
`BM_HOST_PEER_BUILD_SOURCE=/private/accel-ppp-source PYTHONPATH=rig python3 -m unittest test_host_peer_build -v`.
Installation/trial needs separate controlled authorization and restoration.

`host-peer.py` provides that isolated startup trial for the scale peer. Freeze
the reviewed tools first, and use a new evidence directory for each phase:

```sh
python3 rig/host-peer.py --phase plan --profile /private/scale.json \
  --build-proof /private/peer-build/result.json --build-sha256 <sha256> \
  --out /private/new-peer-plan
sudo python3 rig/host-peer.py --phase prepare --profile /private/scale.json \
  --build-proof /private/peer-build/result.json --build-sha256 <sha256> \
  --manual-recovery /private/mapping-recovery/result.json --manual-sha256 <sha256> \
  --baseline-forwarding /private/mapping-recovery/forwarding/result.json --forwarding-sha256 <sha256> \
  --cold-proof /private/closed-cold/result.json --cold-sha256 <sha256> \
  --out /private/new-peer-preparation
sudo python3 rig/host-peer.py --phase trial --profile /private/scale.json \
  --build-proof /private/peer-build/result.json --build-sha256 <sha256> \
  --prepare-proof /private/new-peer-preparation/result.json --prepare-sha256 <sha256> \
  --out /private/new-peer-trial
```

Plan checks the pinned build artifacts. Preparation is read-only: it pins the
host boot, thread network namespace, QEMU, peer generation, configuration,
loaded module, listener and CLI, and verifies the current guest boot through
the independent console. Closed mapping/forwarding and stopped-image proofs
must match this target and workload. A later completed cold diagnostic can
supply the current boot and strict restored-state/forwarding witnesses; an
older manual recovery remains a historical reference. A stopped-image backup
is labeled historical rather than claimed to contain the current workload.
Fresh preparation can use `--current-owned-rollback` and its SHA-256 for a
closed ordinary rollback or an explicitly proved owned reboot rollback. An
ordinary rollback preserves the activation's boot/source pins and supplies its
own renewed ACKs, full state, kernel and forwarding proof. Its same-boot proof
never counts as a cold boot; the current host, VM, peer and file identities are
still rechecked before preparation succeeds.

Trial holds the shared target lock and rechecks the preparation. It saves the
original module, an immutable recovery descriptor and durable mutation intents,
stops only the verified peer through a pidfd, atomically exchanges only
`libpppoe.so`, checks the patched server's 500 listeners, and restores the
original module and server. Configuration and other peer modules stay pinned.
A bounded independent watchdog can restore after controller exit; unknown
process generations, files or ownership remain explicit recovery-pending
conditions, with no forced kill or overwrite fallback.

For the owned scale peer, append these options to each plan, preparation and
trial command to test the existing `[ppp] unit-cache=500` option:

```sh
--unit-cache-500 --unit-cache-config /private/original-accel-ppp.conf \
  --unit-cache-config-sha256 <sha256>
```

This distinct config mode requires the running original PPPoE module
and a pinned copy of the current configuration. It adds exactly one line;
four workers, the 30-second echo interval, three echo failures and every other
config byte stay unchanged. It refuses existing cache/echo-timeout overrides
or ambiguous tuning. Only the fixed rig config is exchanged, with its original
inode, bytes, mode and ownership restored. Binary-trial preparations cannot be
used for config trials. The same target lock, pidfd stop, independent watchdog,
startup and artifact/deadline bounds apply. `--verify-workload` checks strict
mapping/kernel/sticky state and 2,000 flows before, during and after the trial;
the existing `--cold-cycles` composition keeps its separate cold limits and
restoration contract. Configuration startup alone does not prove workload or
cold acceptance. The experiment makes no assumption that caching fixes an
observed failure and changes no peer binary or kernel setting.

For an automatic binding fixture that permits remapping, explicitly add
`--mapping-policy configured` to its read-only preparation and full functional
peer phases, including rollback. The default remains `strict`. The configured
mode reads the actual sticky/remap policy and the empty manual-binding page,
fences unchanged configuration, and seals those raw witnesses into the
preparation, descriptor and report. A missing, changed or unread policy cannot
authorize remapping. This option changes the rig's comparison scope, not the
router's allocation configuration.

Configured remapping is considered only across the controlled outage. Each
ready traffic phase pins its current 500-WAN/1,000-client map before testing;
all 2,000 TCP/UDP results and the following state must match that phase exactly.
Client identities, per-WAN capacity, kernel rules/routes, sticky persistence,
foreign-state protection, boot/ACK lineage and resource limits still apply.
During a configured controlled outage, a readable saved binding cache can lag
the current assignments while the product batches writes to flash. Only exact
proved baseline/current tuples may remain pending within the existing phase
deadline. Qualification requires every saved WAN and assignment time to match
the current full cohort before traffic starts; unread, malformed, foreign or
unproved cache records still fail. Strict and same-phase checks stay unchanged.
A recovered current map does not prove that every move respected the error
grace timer, and does not turn an earlier failed strict run into a pass.

An explicitly managed scale profile can keep this exact, qualified config
active for the normal endurance job. It requires a pinned CLOSED successful
three-cold config trial (including strict 500/1,000 kernel/mapping and 2,000
flows), a fresh same-source config preparation, and current reference/ACK
inputs. Use the preparation/build/config options above with:

```sh
sudo python3 rig/host-peer.py --phase activate --profile /private/scale.json \
  --build-proof /private/peer-build/result.json --build-sha256 <sha256> \
  --prepare-proof /private/fresh-config-preparation/result.json --prepare-sha256 <sha256> \
  --unit-cache-500 --unit-cache-config /private/original-accel-ppp.conf \
  --unit-cache-config-sha256 <sha256> \
  --qualification-proof /private/closed-config-cold-trial/result.json --qualification-sha256 <sha256> \
  --verify-workload --before /private/current-state.json --before-sha256 <sha256> \
  --wire-clients /private/current-dhcp.json --wire-sha256 <sha256> \
  --out /private/new-peer-activation
sudo python3 rig/host-peer.py --phase rollback --profile /private/scale.json \
  --unit-cache-500 --peer-profile /private/new-peer-activation/result.json --peer-profile-sha256 <sha256> \
  --verify-workload --before /private/current-state.json --before-sha256 <sha256> \
  --wire-clients /private/current-dhcp.json --wire-sha256 <sha256> \
  --out /private/new-peer-rollback
```

Activation keeps the original binary and retains the exact original config
inode in its private swap slot. It publishes managed-active only after full
state/sticky/kernel and 2,000-flow proof and transition cleanup. The short
watchdog covers partial activation; it is disarmed after the managed fixture
is proved, rather than nested around a long endurance job. Rollback uses a new
report/watchdog directory and leaves the pinned activation report immutable;
it verifies the original inode, server, mapping/kernel and 2,000 flows. Foreign
file/process/host/VM identity changes refuse mutation. A failed final save can
leave a durable running activation journal: the explicit rollback command can
consume that exact pin for recovery only after proving its controller ended
and transition watchdog disarmed. Endurance refuses any incomplete activation.
This lifecycle is an isolated rig fixture, not cold, endurance or production
acceptance; it changes no bootstrap template or global host setting.

When a failed topology reboot has no qualified guest-boot continuation,
`recover-peer.py` can restore only the exact host-peer objects from its pinned
activation. It uses the immutable original controller source and a new sealed
journal and independent watchdog. Existing reports, disarm tokens and ordinary
rollback boot checks remain intact.

```sh
sudo python3 rig/recover-peer.py --maintenance --profile /private/scale.json \
  --activation /private/peer-activation/result.json --activation-sha256 <sha256> \
  --failed-topology /private/failed-topology/result.json --failed-topology-sha256 <sha256> \
  --controller-manifest /private/original-controller/source-hashes.json \
  --controller-manifest-sha256 <sha256> --out /private/new-host-recovery
```

`hostRestoreComplete` covers original host files, server readiness and cleanup.
The recovery journal retains `complete:false`, `workloadVerified:false`,
`acceptance:false` and an unqualified guest boot. The original watchdog's
completion describes only its host guard task. Verify DHCP, kernel, mappings
and every client's forwarding separately; this journal cannot serve as a
successful ordinary rollback or fresh preparation witness.

The default trial checks startup only. `originalServerReady` proves server
startup, while `workloadVerified` remains false. To verify the full workload,
append these options to the plan and trial commands (preparation is unchanged):

```sh
--verify-workload --before /private/reference-state.json --before-sha256 <sha256> \
  --wire-clients /private/same-boot-dhcp-acks.json --wire-sha256 <sha256>
```

This mode checks all 500 WANs and 1,000 clients, strict mapping/kernel/sticky
state and 2,000 TCP/UDP flows before changing the peer, with the candidate peer,
and after restoring the original peer. It reuses the shared target lock and
pins the same guest boot, peer generation, configuration and DHCP identities.
Known assignment recovery statuses (`error`, `warning`, `dialing`) remain
pending within the existing readiness deadline only when the entire paged
inventory passes the other identity, address, table and priority checks.
Unknown states and corrupt or duplicate rows fail immediately. Pending rows
are retained in raw evidence and never saved as a ready reference snapshot;
all rows must return to `bound` before kernel, sticky and forwarding proof.
The functional peer trial saves complete state snapshots as compact JSON;
all fields and separate raw stdout/stderr remain available. This reduces
formatting overhead without changing the shared artifact limits or the
forwarding reserve. Additional retries can still exhaust the fixed budget
and leave the trial incomplete.

For the isolated scale peer, append `--cold-cycles 3` to the functional plan
and trial to run three continuous ordinary cold boots with the same candidate
peer. This opt-in mode borrows the existing target lease and preserves the
cold controller's strict mapping, kernel, DHCP, peer and traffic predicates.
The outer trial is bounded to 2,400 seconds, with a 2,700-second independent
watchdog and 600 seconds reserved for recovery; ordinary trial limits remain
900/1,200 seconds. Each cold phase retains its existing 180-second peer
readiness limit. Linked cold forwarding artifacts have a separate 28 MiB
bound, with 8 MiB per run; host trial artifacts retain their existing limits.
Durable VM events pin each shutdown and verified resume. A different launch,
unrecorded QEMU generation or uncertain startup remains recovery-pending.
Original-peer workload verification requires the latest proved guest boot
and fresh DHCP ACKs while preserving the initial logical mapping. A closed
failed cold report may supply independently verified restoration evidence;
its failure remains unchanged. Failures retain an immediate bounded guest
log read before automatic recovery. `acceptance` and `coldAccepted` remain
false in the peer trial; individual cold verdicts are recorded separately.
The ordinary same-boot 900-second trial reserves 120 seconds for host rollback, with a separate
1,200-second watchdog and bounded child output. It does not renew leases,
repair guest configuration; cold composition requires the explicit opt-in above. `patchedWorkloadVerified`
and `originalWorkloadRestored` are separate from file/server restoration;
`acceptance` and `coldAccepted` remain false. After a failure, retain that
report and use the existing recovery controller separately if needed.

Focused tests are `PYTHONPATH=rig python3 -m unittest test_host_peer -v`;
they use isolated fixtures and owned local children, without contacting a VM.

For an unresolved sticky allocation or error-remap failure, `build-sticky-trace.py`
creates a separate diagnostic source tree from an explicitly pinned frozen tree:

```sh
python3 rig/build-sticky-trace.py --base /private/closed-source \
  --manifest-sha256 <sha256> --result-sha256 <sha256> \
  --out /private/new-decision-source
```

The builder accepts only the supported controller preimages, modifies three
controller files and adds one observer helper. It never edits the original
tree or installs a package. Build the variant with `build-candidate.py` and
`--retain-native-build` pointing to the closed original build. Then use
`assemble-decision-build.py` to retain the original five APKs alongside the
diagnostic `bm-wanbind`. It takes `--original-build`, `--diagnostic-build`,
`--apk-tool`, `--variant-report`, `--base-manifest`, `--original-manifest`,
the corresponding `--<name>-sha256` flags, and a new `--out` directory.
Discarded rebuilt packages may differ only by explicitly recorded mtimes and
their content digest; code, scripts and permissions must match. The new report
identifies artifact assembly and retains both parent build reports.
Inspection requires the selected five APKs, including native, to be
byte-identical to the originals. The `bm-wanbind` delta contains those four
source files plus the generated installed-file list, whose only added entry
must name the observer helper. No other generated-file change is accepted.

The observer runs only in the scale VM's `wanbindd` process. It records copied
inputs at bind, sticky adoption, timer changes and error remap, with the caller's
policy time and an independent monotonic timestamp. It does not add bus/kernel
reads or change allocation decisions. Each daemon generation has its own owned
directory, with caps of 8,192 records, 8 MiB, 64 KiB per record and 1,800 seconds.
Dropped records, incomplete snapshots, write errors and cap termination remain
visible; an incomplete capture cannot prove absence of a decision.
It also records rejected owned rules with their removal result, and a previous
holder that becomes unbound during adoption. These distinguish an absent scoped
input rule from a rejected observed rule; they do not establish that a kernel
rule was continuously present between reads. Unchanged successful adoptions
are not emitted on every pass. Error-remap records include the client's rule
identity before unbinding, alongside the original grace clock.
`ruleSource=pass-scoped-rule` identifies the pass input; `cached-adopted-device`
identifies the controller's cached holder. The `kernel-rule-stray` and
`kernel-ownership-loss` events describe those inputs and decisions, not an
independent kernel continuity check or an acceptance verdict.

`decision-window.py` composes the existing peer trial with a same-boot diagnostic
package session. Its input is a sealed JSON object with `schema: 1`, the exact
frozen `toolHashes`, and `inputs` entries containing `path` and `sha256`:

| Input | Closed artifact or pinned file |
|---|---|
| `profile`, `apkTool` | Scale profile and SDK APK inspector |
| `originalBuild`, `diagnosticBuild` | Original and diagnostic six-APK build reports |
| `variantProof`, `baseManifest`, `originalManifest` | Variant report, its base source manifest and original candidate manifest |
| `before`, `wireClients` | Strict original reference state and same-boot DHCP ACK evidence |
| `hostPeerBuild` | Reproducible peer SID build report |
| `manualRecovery`, `baselineForwarding`, `coldProof` | Closed mapping restoration, forwarding and saved-image recovery evidence |

```sh
python3 rig/decision-window.py --phase plan \
  --input /private/decision-input.json --input-sha256 <sha256> \
  --out /private/new-decision-plan
sudo python3 rig/decision-window.py --phase run --maintenance \
  --input /private/decision-input.json --input-sha256 <sha256> \
  --out /private/new-decision-run
```

The outer controller owns one lock through install/peertrial/trace/restore; the
inner peer controller borrows it. Console, exact config/firmware/APK checks,
original-package backup and independent module watchdog precede installation.
Install/restore skip maintainer scripts/network access, then explicitly restart
`bm-wanbind`. Direct APK/init timeouts do not prove descendant closure; retain
that uncertainty/watchdog. Child status stays on stderr so PID/data stdout is
parseable. BusyBox `flock` uses at most ten1s nonblocking retries; ucode
`fs.lstat` checks owner/mode/linkcount/size without a `stat` binary. The watchdog
uses inherited ignoredSIGHUP and its checked script, not `nohup`. Only the
original package is reinstalled; saved sticky state is never copied back to
manufacture recovery. Package/peer restore, strict mapping/forwarding and trace
completeness have separate verdicts. Failed workload restoration needs its
existing recovery controller/report. Budgets: outer1800s/reserve480s for restore,
innerpeer900s. No coldboot or ordinary recovery/performance acceptance. Offline
tests: `PYTHONPATH=rig python3 -m unittest test_sticky_trace test_decision_session test_decision_window -v`
with pinned real `UCODE_BIN`/`UCODE_FS_DIR`.

After the window report closes, inspect its recorded decisions without accessing
the VM:

```sh
python3 rig/analyze-decision-trace.py --report /private/closed-window/result.json \
  --report-sha256 <sha256> --out /private/new-analysis.json --with-baseline
```

The reader checks linked raw artifacts and the matching decoder before counting
observations. It retains missing captures, loss counters and failed verdicts;
unread row counts remain null. Choices and recorded cause links describe the
controller's observations, not proof of kernel continuity or causality. This
analysis does not grant recovery or performance acceptance.

DHCP clients use at most 500 ports per host bridge. Additional bridges connect
to the isolated LAN through one veth uplink each, avoiding the Linux bridge
port ceiling. Re-running `up.sh --clients-only` repairs partially created
namespaces and migrates the earlier flat topology. A namespace count does not
prove an active workload: verify addresses, DHCP leases and bound assignments.

`build-native.sh` creates a candidate APK in rig/out-native without installing
it. `native-test.sh` compiles against the pinned ucode source, injects malformed
netlink responses, then exercises real kernel writes in a separate network
namespace. Set BM_NATIVE_SANITIZE=1 for ASan/UBSan and use a separate Linux
RIG_NATIVE_WORK directory for that build.

`native-vm.py` requires VM maintenance mode and checks the QEMU identity before
transferring the shared object into a private /tmp directory. It runs
native-parity.uc against real OpenWrt/musl data, removes its temporary files,
and verifies that the agent still reports ucode. A failed parity is a failed
result even when other checks pass; compare mismatches with independent kernel
evidence before deciding which implementation needs correction.
The report records SHA-256 and byte length for the module and probe, and verifies
both transfers before execution. Use the shared object extracted from the candidate
APK when comparing parity with the installed daemon backend.
The exhaustive accessor comparisons revisit whole snapshots for many queries;
their duration is not a daemon pass budget. `--probe-timeout` accepts 120..900
seconds (default 120). A fresh ucode supervisor runs the probe as its only direct
child and enforces the deadline on the VM with `system(argv, milliseconds)`;
the host allows 20 extra seconds for the status to return. No shell or daemon
is in that child chain. Stage timings, child signal and partial stderr are
retained; a timeout never counts as a parity result.

To go beyond one carrier's VLAN range, `load-direct-vm.py` can create or grow
six private direct/inherit pools, 500 members each, on eth2. Their logical slots
are unique across pools (1..3000); they are not wire VLAN tags. The rig's
accel-ppp server must have an untagged listener on bmr-wan, and a small real
connection trial must precede the full load. `--previous-count` verifies the
exact preceding pool before growth; uncertain writes are never replayed.
At large interface counts, use `resize-vm-lan.py --defer-dhcp` and then
`refresh-vm-dhcp.py` so DHCP initialization uses explicit interface snapshots.
The first report proves LAN/config preparation only; current DHCP leases and
forwarding require their separate wire tests.

`native-benchmark.uc` measures individual readers on a prepared OpenWrt VM.
Set `BM_BENCH_BACKEND=ucode` or `native`, point `BM_NATIVE_LEASES` to a private
`/tmp/bm-native-XXXXXX/leases` fixture, and load the candidate with ucode's
`-L '/tmp/bm-native-XXXXXX/*.so'` option. The script performs a warm-up and 30
timed reads of rules, routes, addresses, link counters and leases, excluding
SSH and interpreter startup. It records complete snapshots, counts, RSS,
peak RSS, process statistics and descriptor counts after warm-up. A failed
read, changing count or descriptor growth fails the run.

The caller must verify fixtures against the kernel independently, compare
both complete snapshots, repeat at least three times with alternating backend
order, record host/guest identity and artifact hashes, and restore its test
state. Report the actual address/link count separately when only rules,
routes and lease files were enlarged. Component timings do not establish
daemon pass budgets, connected PPPoE capacity or production-router acceptance.

`dhcp-wire-vm.py` acquires leases for distinct emulated MACs through the isolated
VM's real DHCP server. It uses one AF_PACKET socket on `bmr-lan`, checks bridge
ownership, limits concurrent acquisitions and packet rate, and matches each
ACK to its transaction, offered address, subnet and active server lease. Run
with `RIG_TARGET=vm RIG_MODE=maintenance`, the rig's `--identity` and
`--known-hosts`, an unused `--output` path and `--clients 1`, then 10 and larger
counts only after the smaller run succeeds. `--window` defaults to 4 and
`--rate` to 40 packets/second. The server's duplicate-address checks can make
new acquisitions slow; they are left enabled. These are DHCP clients emulated
on the wire, not independent Linux network stacks. Verify forwarding and
PPPoE connectivity separately before treating leases as traffic-load evidence.

To continue an interrupted acquisition, add `--resume /private/previous.json`
with the same client count and a new output path. The rig validates the VM,
boot, LAN, unique identities and current server leases before reusing saved
ACKs. Unfinished clients start fresh transactions; expired or inconsistent
saved ACKs stop resumption. The new report records the previous file's hash
and outcome, inherited and newly acquired ACK counts, and the new run's elapsed
time. Preserve the earlier report: resumed acquisition records work across
runs and must be described that way when preparing a workload.

After a long idle interval on the same scale VM boot, use the explicit
expired-only reacquisition path through the shared-lock controller:

```sh
python3 rig/bm-test.py run dhcp --profile /private/scale.json \
  --out /private/new-reacquisition --maintenance --lan 1000 \
  --reacquire-addresses /private/closed-renewal/raw.json \
  --reacquire-addresses-sha256 <saved-sha256>
```

The input must be a closed successful 1,000-client `dhcp-renew` wire report
from **bm-scale-s500 — 127.0.0.1:2222**, with the same boot, original LAN,
configuration hashes and DHCP server MAC. Every recorded `leaseAfter` must
now be expired; incomplete, partially expired, conflicting or malformed proof
is refused. This mode cannot overlap cached-before-boot, resume or other
address inputs. Old MAC/IP pairs supply DISCOVER hints only. All new
transactions, including NAK retries, avoid both historical renewal and previous
transaction IDs. An alternative usable OFFER is recorded and never selected;
this mode keeps waiting for the expected IP within the original retry/deadline.
Only alternative offers, an unusable address or a different server identity
cannot complete the run. Cached-before-boot acquisition keeps its strict OFFER
behavior.
Completion requires 1,000 fresh ACKs and matching finite current server leases,
with the input, configuration, boot, source and server identity unchanged.
The raw report retains pre/post lease observations, independent guest times,
zero reused ACKs and the new ACK count. No lease file, namespace or client
address is written. Run the reference comparison, kernel/mapping checks and
real forwarding separately; renewal, interrupted resume and cached-before-boot
retain their existing strict rules.

The rig's HTTP forward defaults to `127.0.0.1:8080`; set `RIG_HTTP_PORT` when
that port is already occupied. Report the actual selected port with results.
SSH/SCP use the saved `known_hosts` file. First boot records a key only after
checking the rig owns the QEMU process and image; an existing pin is never
replaced by a fresh network scan. A changed or missing pin blocks maintenance.

`measure.uc` records target-side timings, raw process statistics and memory,
with 20 read samples per run. Keep ucode/native runs on the same topology and
record the exact machine and load. A session workload alone does not establish
an equally sized binding workload.

`grow-vlan-vm.py --previous-count 50 --count 250` extends the reference
`rig500` pool after the initial workload passes, followed by 250 → 500. It
requires the exact previous credentials, carrier, VLANs and settings, a complete
connected inventory, and successful `pool_check` before one `pool_set` call.
An uncertain write is retained for inspection, never retried. This helper's
500-member reference limit is not a new product limit. Check connection counts,
DHCP leases, bindings and forwarding separately after growth.

For the 500 WAN / 1,000 client profile, pass `--clients 1000 --clients-per-wan 2`
to `bind-load-vm.py`. The default remains one client per WAN. The same share
setting goes through `instance_check` and `instance_set`; the module still
checks its technical limits. Verify current leases, assignments and traffic
separately. A larger DHCP subnet is space for leases, not evidence of clients.

`transport-vm.py` verifies TCP and UDP using real Linux sockets in owned client
namespaces, retaining the MAC/IP from a successful DHCP wire report. Start with
`--clients 1`, then 10 and the full workload. Its echo service binds only the
private PPP peer `10.64.0.1`; each nonce is matched with the WAN source address
the server actually received. This reference harness currently uses the
`bm-scale-s500` VM at `127.0.0.1:2222`, LAN `10.10.0.1/21`, and the `rig_clients`
instance. It does not change router configuration or prove throughput.
Namespace/bridge names start with `bmr-s5`; ownership lives under
`$RIG_BUILD/work/transport-clients`, and each leaf has at most 400 clients.
They remain for subsequent measurements. Interrupted or mismatching ownership
blocks reuse until inspected. Test its evidence checks with
`python3 -m unittest discover -s rig -p test_transport.py -v`.

Add `--existing-clients-only` to require already-ready owned fixtures matching
the current DHCP proof. This mode reads the retained client/leaf markers,
namespace ownership and PIDs, bridge membership, reciprocal veth peers, IP,
MAC and default route before use. Missing, unsafe, unread or changed state
fails closed with the fixture name; it never creates, adopts or repairs a
fixture. The default creation behavior is unchanged. Combine with
`--prepare-only` for fixture validation without TCP/UDP listeners or traffic;
`existingClientsOnly: true` identifies this mode in the usual producer report.
A successful validation is not forwarding evidence. Normal forwarding with
this flag still requires its separately authorized traffic/host firewall
window and proves only the current selected DHCP identities.
The standard `bm-test.py plan forwarding` and `bm-test.py run forwarding`
commands accept the same flag (and optional `--prepare-only`) and pass it to
the existing transport producer. Other cases reject this forwarding-only mode.

Before and after forwarding, the existing peer inspection retains a private
JSON artifact beside the report, with expected guest PPP addresses, the raw and
parsed peer sessions/kernel addresses/routes already read, stage, time and source
checksum. `peerEvidence` links its checksum or separate write error, including
failed preflight and command/parse failures. Files are capped at 4 MiB; an
oversized section keeps a prefix/checksum and explicitly marks collection
incomplete. These reads add no retries, waits or commands and preserve the
original peer validation failure. Other `read_peer_state` callers can opt in
with `evidence={path, stage}`.

`measure-vm.py` verifies workload totals, read completeness, stable daemon PIDs
and installed source/configuration hashes before accepting a run. Select
`--backend ucode` (default) or `--backend bmfast`; both the agent and the
measurement process must report the selected backend. Native binary and
installed package hashes are checked before/after; switching a flag between
samples cannot produce an accepted run. The runner does not install native
or change flags itself. It records
live ubusd/netifd/odhcpd/dnsmasq limits and whether each is running. Raw aggregate
dumps require `--include-dump` in VM maintenance mode; by default they are
recorded as unmeasured. Run potentially disruptive dump tests separately from
steady-state latency tests. `summarize-measurements.py`
combines matching runs, reports RPC median/p95 and CPU as a share of all VM
CPUs, and deduplicates repeated observations of the same daemon pass. It leaves
p95 absent until at least 20 independent samples exist. Neither script marks
isolated VM measurements as production-router calibration.
For schema 4 the combined summary rechecks the same workload, backend,
resource and pass gates as the individual summary, independently of the saved
`complete` flag. Boolean/nonfinite/negative measurements remain missing.
Legacy schemas can still be read for diagnostics and carry an explicit label;
they do not become current acceptance evidence.
The default is 20 observations at five-second intervals. Use
`--interval-seconds` to select 1–60 seconds and `--minimum-passes` to require
enough new passes per daemon (100 for each A/B run). A cached response and the
first boundary pass do not count. The report preserves all observations and
fails when it cannot meet the requested count; polling frequency alone never
proves independent passes. Measurement schemas 3 and 4 use each daemon's tick counter;
binding's wall timestamp has only second resolution and cannot identify two
passes in the same second. Observation timestamps must not be presented as
execution timestamps. Schema 2 reports retain their original timestamp identity.
Firmware provenance includes `/lib/functions/network.sh` as well as the daemon
init scripts and rtnl library.
Each observation reads actual `/proc/PID/fd` entries, process start times,
RSS and memory reserve. Unread/reused PIDs, exhausted FD limits, observed
passes over 3,000 ms or RAM reserve below `max(15%, 64 MiB)` fail the run.
Schema 4 additionally reads cumulative `passTotals` from both daemons. Every
scheduled or synchronous reconciliation attempt contributes, including errors
between polls. Exact millisecond buckets through 3,000 ms and a single overflow
bucket bound storage to 3,002 keys. The first snapshot is the window boundary;
startup history remains in the raw report. Reset, decreasing/inconsistent
counters, unread attempts, clock failures, errors and any over-budget delta
fail the steady-state run. Summaries use histogram deltas for all-pass
median/p95/max and retain polled timings as `observedPasses`; old schemas keep
their observed-only meaning. An overflow bucket cannot supply an exact quantile
or a window maximum when the lifetime maximum predates the window.
Polling still cannot establish peak resources. Keep recovery/transient
measurements separate from a steady baseline and use the same sampling
conditions for both backends. Timing instrumentation has no file I/O or tracing;
its overhead must be measured before accepting A/B results.
Runtime conntrack and ARP neighbor thresholds, plus the presence/hash of the
module's sysctl drop-in, are recorded and must stay unchanged. Wire forwarding
refuses thresholds too small for its client count and any increase in the
kernel's ARP overflow counter. Review `bmctl tune` before increasing load;
these test conditions do not replace the module's full capacity advice.
Host kernel, CPU model/affinity, total RAM and host/guest boot IDs are recorded.
The summary refuses missing context or runs from different boots; old reports
without these fields remain historical evidence and need a fresh measurement.

`up.sh --clients-only` adds DHCP clients to an existing VM without rebuilding
or restarting it. Each client runs udhcpc inside its own namespace and uses a
hook that refuses the host namespace. `bind-load-vm.py` matches every client's
actual IP/MAC to a current VM DHCP lease, checks the address and prefix against
the live LAN, and runs instance preflight; `--apply` then
creates the `rig_clients` instance. This requires VM maintenance mode. Read the
resulting assignments and kernel rules before claiming the binding load is
active; successful instance creation alone does not establish that claim.

`traffic-wire-vm.py --wire-clients /private/dhcp.json --clients 500 --rounds 3`
checks DHCP wire clients after binding. It requires the same SSH identity and
known-host arguments as `dhcp-wire-vm.py`, plus an exclusive `--output` path.
Forwarding and backend measurements also check the owned accel-ppp process,
every peer interface/address and its kernel return route before and after
the run. An `active` CLI row alone is insufficient. The peer work directory
defaults to `work` beside the identity's `.secrets` directory; use `--peer-work`
when the identity is elsewhere. Failed probes retain four sends and the final
three-second reply window; exhausted retries end with the failure evidence.
It rechecks saved ACKs against the current boot and active lease file, then
sends at most 50 ICMP probes/second to the private PPPoE peer `10.64.0.1`.
Each accepted probe needs a PPPoE WAN capture with the assigned NAT address,
decremented TTL and the encapsulation required by its actual pool: the VLAN
tag for a VLAN pool, or no VLAN tag for a direct/inherit pool. The echo reply
must address the original LAN IP/MAC. It answers ARP only for those clients
to the verified router gateway.
Start at 1, then 10 clients before a larger run.
For a newly added pool, pass `--pool POOL_ID` to select clients assigned to that
pool from the live assignment/session inventory; an insufficient selection
fails before sending. This avoids testing old sticky VLAN assignments when
the intended small trial is a new direct pool.
Socket-scoped promiscuous
membership receives their unicast replies and disappears when the socket
closes; no host route, IP, firewall rule or namespace is changed. Packet
formats follow RFC 826, RFC 792 and RFC 2516. Capture drops and retries are
reported. Successful probes establish forwarding, not throughput, TCP/DNS
coverage or independent client operating systems.

The DHCP emulator restarts acquisition after a matching NAK, as required by
[RFC 2131 section 3.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-3.1).
It permits at most three NAK restarts per client, records their messages and
uses a new transaction with a randomized 1–10 second delay. A late ACK from
the rejected transaction cannot grant a lease. Duplicate offers can occur
before an address is committed; success still requires distinct ACK addresses
and every identity in the current server lease file. A failed run remains
failed evidence even if a later run succeeds.

`up.sh --sessions-only` adds the VLANs requested by `RIG_SESSIONS` to the
existing isolated carrier and restarts the owned PPPoE server to register the
new interfaces (existing VM sessions disconnect). It refuses
counts outside one carrier's VLAN capacity. `load-vm.py --count N --vlan-from V`
then creates pools of at most 500 on nonoverlapping VLAN ranges. Restart/creation
success is not a connected-session count; verify every page before measuring.
The loader keeps an already enabled offload setting without calling its setter:
reapplying that value reloads fw4 and can disrupt a large existing workload.
An unread prerequisite stops creation before mutation.

`raise-vm-limits.py` temporarily raises live ubusd/netifd descriptor limits in
VM maintenance mode without editing firmware defaults. `resize-vm-lan.py`
backs up configuration on the private Linux filesystem, then enlarges only
the VM's dedicated test LAN. Any stopped firmware service or resource-limit
change must be recorded with the results; it does not establish support on an
unmodified production router.
Measurements hash the firewall configuration and firmware init/fw4/rtnl files
before and after sampling. Summaries refuse runs with different recorded hashes.

Pass `--include-dnsmasq` when its per-interface sockets exhaust the default FD
limit. This changes only the live VM processes and is lost on service restart.
Measurements record limits for every dnsmasq process as well as ubusd, netifd
and odhcpd, so runs with different platform conditions cannot be combined.

After resizing, wait for the LAN's runtime address before restarting DHCP.
At a large PPPoE load, the firmware's network shell helpers can themselves
request an oversized aggregate dump. `refresh-vm-dhcp.py` gathers the configured
DHCP interfaces individually and supplies their live status as an init cache
for that invocation. It accepts a DNS `interface` filter naming only `lan`,
and still includes every configured DHCP network in the cache. Other DNS
filters or instance selectors are refused. Such a LAN filter confines DNS
listeners to the isolated client network; record it as a rig condition when
comparing runs. The helper does not add the filter itself.
`--prepare-limits --backup-dir /private/rig-backups` also backs up the VM's
dnsmasq init and gives its next process a 16,384 FD limit. This VM init change
persists; it is not a production installer policy. Verify DHCP leases and
client addresses separately from successful init. These conditions must be
included with any measurement and do not establish stock-firmware support.

If an earlier FD exhaustion left netifd partly registered, use
`recover-vm-network.py` in VM maintenance mode. It privately backs up the
network init script, adds a 16,384 FD limit to the VM's netifd instance and
restarts it through the verified `setsid` launcher. The VM init change persists
across restarts; its original bytes and checksum are in the backup report.
Keep odhcpd stopped for this IPv4 scale experiment until its aggregate-dump
behavior is resolved. The recovery result is separate from workload readiness:
wait for all interfaces and bindings before collecting a baseline.

If that restart leaves rig VLANs with `DEVICE_CLAIM_FAILED`,
`repair-vm-vlans.py` checks their pool configuration, kernel parent and VLAN ID
before deleting each orphaned VLAN and retrying its interface. It only accepts
the isolated QEMU VM and skips interfaces already up or pending. Its successful
result means retries were issued; verify connected sessions separately. Keep
the QEMU monitor and serial console available independently of guest SSH.

`http-vm.py` checks the real LuCI login/logout, anonymous and expired-session
refusals, the SDK-minified Services bridge and production entry assets over
HTTP. It takes the private rig password file and SDK jsmin path as arguments;
tokens and credentials never enter its report. Browser navigation and keyboard
checks remain separate.

The default `--vm-name scale-test` uses SSH `127.0.0.1:2222` and HTTP
`127.0.0.1:8080`. A separate upgrade VM named `bm-upgrade-acceptance` uses SSH
`127.0.0.1:2223` and HTTP `127.0.0.1:18081`; select it with
`--vm-name bm-upgrade-acceptance` and its own identity, known-hosts and password
files. The runner verifies its hostname and records both endpoints. This VM
uses only QEMU user-mode NAT and exercises package transitions without the
scale workload. Its results do not replace service-router acceptance.
When the scale VM uses `RIG_HTTP_PORT`, pass that same port explicitly as
`http-vm.py --http-port PORT`. The HTTP runner compares the authenticated
system board with the board read over pinned SSH before accepting results.

## Physical router maintenance

Shell setup/cleanup refuses `RIG_TARGET=router`. Disruptive work requires an
approved maintenance window and a verified independent recovery connection.
Prepare configuration backups, installed packages, checksums, restore commands
and a firmware/ABI-matched SDK first. Reachability through the service being
tested does not establish an independent recovery path.

Use a dedicated test carrier, never the liveISP. The shared500WAN/1,000IP target
requires sufficient addresses, carrier/VLAN capacity, RAM andFDs. Larger2,000/
5,000 stress fixtures do not extend support; the single-carrier rig cannot
provide5,000VLANs. Record missing conditions, never silently reduce the workload.

The [shared scope rules](#shared-execution-and-evidence-rules) apply: current
ucode/fullworkload/normal24h acceptance is required. Tested recovery/native code
is retained; unfinished after-fault work and new nativeA/B/endurance are deferred.
Keep failed reports/unproven scope and automatic native qualification disabled.

Run [acceptance.json](../packages/ci/acceptance.json), linking each result to
firmware, backend, load, package hashes and recovery outcome. Compare ucode
and native for future qualification on identical data in at least three
independent alternating pairs, with at least 100 distinct passes per leg. For
the current ucode baseline, retain enough independent samples for median/p95.
Record CPU/RSS of all three daemons, pass latency,
dump bytes/latency, notify backlog, reconnect, audit completion and startup
configuration reads. Measure before changing calibrated constants or defaults.

To isolate a network configuration writer from netifd reload behavior, use
`check-network-reconcile-vm.py --profile <lab-profile> --network <saved-network>
--network-sha256 <digest> --out <new-evidence-directory>`. It runs the current
reconciler with real libuci against isolated config, delta and override
directories. It checks every old section, ordering and a second idempotent
reconcile, then verifies the live config, boot and service identities. It does
not attach a bus, reload a service or change the live network. Section names
and checksums are reported; credentials are not printed. A failed temporary
cleanup can be recovered with `--cleanup-from <old-result.json>` only when its
VM, source bundle and saved input match. The old result remains unchanged.

`profile-context-vm.py --profile <scale-profile> --wan 500 --lan 1000
--samples 20 --runs 3 --maintenance --out <new-directory>` times individual
ucode context reads with wall time and process CPU ticks. It instruments a
private source copy, verifies it matches the installed version, and never
replaces daemon code or restarts services. Counts, kernel state and original
mapping must match before and after. These are instrumented reads in a separate
process, not timings of the live daemon's full pass; use them to choose further
diagnostics, not to close the pass budget gate.

For phases inside the running daemon, `profile-daemon-vm.py --profile
<scale-profile> --wire-clients <current-DHCP-proof> --rounds 2 --maintenance
--out <new-directory>` is restricted to **bm-scale-s500 — 127.0.0.1:2222**.
It checks exact installed source and metadata, compiles temporary instrumentation,
backs up all three ucode files and arms a 25-minute guest watchdog before restarting
only the binding daemon. Context, instance phases and full pass timings are
recorded during real forwarding. The adoption breakdown separates table/device
indexes, rule scope, sorting, assignments, stray removal and priority rebuilding.
Restoration uses the console, checks original
code, config, mappings and kernel state, and disarms the watchdog only after
the original code is restored. Startup/crossing records remain in the raw logs;
unread phases, missing calls and truncated logs cannot pass the measured window.
Instrumentation overhead means this is diagnostic evidence, not the unmodified
ucode pass-budget or endurance gate. It neither builds C nor changes firmware.

`--pass-attribution` opts into schema 2. The default schema 1 generator is
unchanged. Schema 2 records explicit pass, context, instance and adoption
entries and terminals with call-local parent tokens and the actual guest
boot/PID/start epoch. It joins identities rather than overlapping timestamps,
retains the product timings beside measured spans, and brackets table identity,
the original short-circuit safety expression, lease/reservation preparation and
device refresh separately. Startup, crossing, orphan, unread and early-return
evidence remains raw; pending calls, errors, missing records, process changes,
collector markers or invalid joins refuse collection. The 3,000 ms budget is
reported without subtracting instrumentation overhead. Each log retains its
physical 2 MiB cap, with space reserved for terminals.

PPP phase diagnostics opt in with `--pass-attribution --ppp-pass-attribution`
on that same standalone scale profile, current DHCP proof and maintenance route.
Only the exact installed `bm.pppoe.ctl.live` source is temporarily instrumented;
the PPP service restarts with the existing scoped environment, backup, console,
watchdog and normal restoration guards. The binding and agent daemon identities
must remain unchanged. Default generators, binding attribution and managed
topology profiling retain their existing behavior.

The separate schema 3 `ppp.jsonl` ledger records every entered/closed call,
including errors, unread outcomes and passes over 3,000 ms. Explicit nested
tokens preserve reentrant calls. Call-local intervals cover config/carrier,
meter, watchdog, trace/tail and final accounting, with actual guest monotonic
times, boot/PID/start epoch and cumulative CPU ticks. The terminal retains the
product pass and bounded pass-total snapshots before a later pass can overwrite
them. Error snapshots are explicitly incomplete. Nested durations are inclusive;
CPU ticks are not milliseconds without a separately proved CLK_TCK. Instrumentation
and scheduling overhead remain included, so this is diagnostic evidence only.

Logs keep the existing 2 MiB file and 64 KiB record limits and reserve space for
terminals. Missing calls, epoch drift, collector markers and invalid counters
refuse collection; raw failed calls stay available and prevent a successful
controller result. The existing 1,320 s active, 120 s closing and 1,500 s guest
watchdog bounds remain. Forwarding rounds remain 1–2; this short diagnostic is
not a strict untraced latency run, a guarantee of reproducing a rare overrun,
or a 24-hour stability result. No C build or product policy changes occur.

Standalone attribution optionally accepts `--current-guard <data.json>
--current-guard-sha256 <digest>`. The capped, pinned data has exactly
`schema:1`, `target:"bm-scale-s500"`, `expected` and `passiveProof`; each latter
pin has only `path`, `bytes` and `sha256`. It never loads executable code from
data. `expected` selects the installed boot, 23 known original hashes, exact
configuration membership/native-off state and five explicitly unbound original
hook/runtime hashes. All five still require complete equal current typed file
snapshots. `passiveProof` selects a closed host inventory with no unknowns;
QEMU/control/backup metadata and known host helpers are checked again currently.
Historical backup hashes are distinguished from fresh metadata reads.

The guard sends five bounded read-only console calls before apply and after
normal restore/watchdog exit, using the profiler's same lease and absolute
budget. Phase labels retain distinct raw files. Unknown helpers, unread or
changed inputs, malformed/partial raw output, lost lease and expired budgets
refuse. `currentOnlyLiveAttributionAdmission` becomes true only with both guard
phases, normal profiler completion and successful final publication/reread;
consumers must also require the controller's closed successful exit. Restored
known files compare hashes across atomic replacement; the five unbound files
compare full current typed metadata and hashes. Historical originals, arbitrary
FD-only users, universal namespace closure, general admission and performance
acceptance remain unknown or false. The option requires standalone schema2;
default schema1 and managed topology behavior remain unchanged.

For MULTI/MIXED, use `topology-window.py --daemon-pass-attribution
--daemon-profile-rounds 1` with its existing preparation, maintenance, input and
measurement arguments. Rounds remain limited to 1–2. The hook runs in process
under the current qualified owner, target lease and prepared client journal;
forwarding uses the current topology clients through `flow_batch`. It scopes
diagnostic evidence and temporary names on the same session, verifies a fresh
instrumented epoch after the planned restart, refuses a restart within the
window, and verifies full topology and normal restoration. Paired topology and
per-LAN proofs retain MIXED's 800 DHCP and 200 static clients. Standalone
`--topology/--wire-directory` invocation without that current owner is refused.
These reports always keep diagnostic, performance and endurance acceptance
false; the caller's existing cleanup and watchdog remain required.

`benchmark-subnet-vm.py --profile <lab-profile> --baseline <frozen-wans_net.uc>
--baseline-sha256 <digest> --lan 1000 --rounds 3 --out <new-directory>` compares
the raw subnet reader against a prepared per-batch predicate. The VM executes
private copies; installed modules, config, boot and service identities stay
unchanged. Preparation is included, order alternates, and every batch must
return the expected count. This microbenchmark helps select an optimization;
it does not prove full-pass performance, forwarding or endurance.

`prepare-topology-vm.py --profile <upgrade-profile> --backup <reference-config.tar>
--backup-sha256 <digest> --variant multi --out <new-directory>` renders the
declared `multi`, `mixed` or `over-support` topology with real libuci on
**bm-upgrade-acceptance — 127.0.0.1:2223**. Only private config/delta/override
directories are written. The original 500-WAN pool must match, management
interfaces and firewall rules stay unchanged, and the product validates the
new pool/instance/direct records. The output includes configuration checksums
and the exact plan. A successful render is preparation only: no topology has
been applied and no forwarding, recovery or capacity gate has been proved.

The same renderer accepts `single-50` (50 PPP WANs/100 DHCP client IPs) and
`single-250` (250 PPP WANs/500 DHCP client IPs), each with one pool and one
LAN. For example:

```sh
python3 -B rig/prepare-topology-vm.py --profile /private/upgrade.json \
  --backup /private/reference-config.tar --backup-sha256 BACKUP_SHA \
  --variant single-50 --out /private/new-single-50-render
python3 -B rig/topology-window.py --profile /private/scale.json \
  --prepared /private/new-single-50-render \
  --wire-clients /private/current-reference-renew/raw.json \
  --peer-profile /private/closed-peer/result.json --peer-profile-sha256 PEER_SHA \
  --maintenance --out /private/new-single-50-window
```

For the second stage, use `--variant single-250` and new render/run directories.
Staged execution requires a pinned closed managed peer and the same-process
owned-boot controller with a freshly validated original 500-WAN/1,000-client
reference baseline. The candidate configuration, paginated inventory, kernel
and every staged client's TCP/UDP WAN-source flow must agree with the sealed
stage; lowering an expected count or slicing rows is insufficient.
`measure-topology-vm.py` receives that original baseline only from the owning
controller under its existing lease; standalone staged measurements refuse
without it. The existing `--measure-samples`, interval and pass-budget checks
apply unchanged.

The staged absence check uses exact original rule tuples, devices and routes
from the validated baseline and canonical source ownership. A numeric table
interval alone never establishes ownership or authorizes foreign cleanup.
Original restoration and paired peer rollback still require the complete
500/1,000 kernel, sticky and TCP/UDP proof. `multi` and `mixed` retain their
full 500/1,000 scope; a staged render or short round trip does not qualify
those workloads or their performance.

Measured `multi` and `mixed` windows also capture current persisted DHCP choices
for every binding instance. The parent enables this after full readiness and
adds `--verify-topology-sticky` when calling `measure-topology-vm.py`; direct
calls to that measurement tool require the same flag for these two variants.
Each read brackets raw instance caches with complete paginated state, kernel,
configuration, boot and closing cache hashes. All applicable IP/MAC/WAN and
`assignedAt` tuples must agree. The mixed fixture checks 800 DHCP choices and
200 static/direct bindings; static/direct clients have no invented sticky
cache timestamp. Typed age telemetry may only advance; finite nonnegative
rate samples may vary. Identities, forwarding policy and foreign kernel scope
remain unchanged.
Unread, changed or missing evidence fails the window and remains retained;
readiness retries do not retry a failed sticky bracket. These additional reads
share the existing measurement and recovery deadlines. A local fixture pass
still needs the corresponding VM workload, traffic and restoration evidence.

During multi/mixed setup, the remaining original 180-second preparation budget
also bounds read-only persistence readiness before the first mandatory sticky
bracket. A typed cache with no holds or foreign keys may be pending only when
both maps have the same subset of the exact current DHCP cohort and every
stored WAN/time tuple matches. Pending observations earn no functional or
performance credit. Source, lease, boot, configuration, full state/kernel and
clock drift or malformed data fail safely. The complete cohort must become
durable before the unchanged mandatory bracket; failed brackets are never
retried. This does not force writes or change the product's 60-second persistence
policy, the 3,000 ms performance gate, or the 110-poll/minimum-100 measurement.
Setup evidence is retained separately as `topologyPublicationReadiness`.

`topology-window.py --profile <scale-profile> --prepared <successful-render-directory>
--wire-clients <current-reference-DHCP-proof> --maintenance --out <new-directory>`
is restricted to **bm-scale-s500 — 127.0.0.1:2222**. Use `--plan` for offline
input checks. Execution first proves the original 500/1,000 workload, saves
config and sticky state, and checks a persistent recovery kit through the
console. A host watchdog can restore the pinned original config if the
controller exits, including after guest reboot. Emergency recovery does not
count as a successful test; host clients and forwarding must still be checked.

`measure-topology-vm.py` accepts paired `--peer-profile` and
`--peer-profile-sha256` pins for an already prepared workload with the same
proved guest boot. `topology-window.py` accepts the same pair and validates
plans offline; a plan proves no reboot continuation. Execution keeps one
cooperative exclusive target lease and the same controller/source, pins
console bytes and host/QEMU/peer/config/module/backup identities, checks the
old boot and exact phase hashes immediately before a fresh serial receipt,
and requests each reboot in the foreground. It requires exactly one ordered
shutdown and Linux boot banner, independent new console/SSH boot agreement,
fresh DHCP ACKs, strict current kernel/mapping and every client TCP/UDP
WAN-source flow before qualifying either phase.
The serial parser accepts one leading carriage return before a kernel banner
from GRUB's LF/CR framing; duplicate banners and out-of-order receipts still fail.
Measurements receive only that same-process qualified witness; imported reports and changed or
ambiguous boots are refused. These observations prove a controller-requested
transition under exclusive rig use, not sole causation against an invisible
privileged actor. Any error keeps the failed verdict; independent pinned
console/watchdog restoration stays armed until strict original workload
proof, and emergency recovery grants no acceptance.

After the original phase qualifies, the same controller and lease pass the
sealed runtime owner to explicit peer rollback. The original activation
remains immutable. A new rollback descriptor, journal and watchdog retain
its host/QEMU/peer/config/module/slot/backup pins and the current state,
fresh ACK and serial evidence. The new watchdog must acknowledge the exact
descriptor and controller before the owner is consumed; the old watchdog
must exit with its transfer-bound disarm receipt before host mutation.
Normal closure requires the strict original workload, expected console
boot, original config hashes and continuous serial chain before disarming
the new watchdog. A transfer or closing-fence failure keeps recovery pending
and preserves the original verdict. Parent-death recovery restores only
the exact host objects; it cannot claim workload acceptance or become a
fresh preparation witness. Use only the resulting CLOSED rollback journal
and SHA with `--phase prepare --current-owned-rollback` before a new
same-source activation. Importing a runtime grant is not supported.

The rollback closing command sends its boot, no-symlink and six config-hash
checks on short physical console lines joined by `&&`. A failed check stops
the chain; closure still requires the exact boot marker, zero completion
marker and unchanged serial, source, controller and target-lease proofs.

The short topology window creates only declared private VLAN/bridge/client
objects, reboots into the prepared config, acquires real per-LAN DHCP ACKs,
and checks both pools, every instance, ordinary WANs and static bindings.
DHCP MACs and pool ranges are fixed; actual client addresses come from current
ACKs and leases. Every client sends correlated TCP and UDP to the fixed lab
peer; its observed source must match the expected WAN. Kernel rules/routes
are checked independently. Owned client stacks and host VLAN changes are
removed, the original config/state is restored through the console, and a
new boot, real DHCP renewal and original forwarding prove recovery. Foreign
or incomplete ownership is an inspection condition, never a deletion target.
This is a functional round trip, not a 100-pass performance result, a network
restart test, early-client startup test or 24-hour endurance qualification.

Client deletion is journaled before `ip netns delete`; the controller waits up
to ten seconds for the same veth to disappear, since kernel unregister can
finish after the namespace name is removed. It refuses a changed link index or
a namespace containing a process. If a named lookup races with kernel removal
and returns `ENODEV`, the helper checks a complete link dump in the same
namespace before declaring absence. A recreated name still goes through the
index check; permission errors and incomplete inventories remain failures.
If a finished topology run restored the guest
but failed only during host cleanup, use the separate recovery controller:

```sh
python3 rig/topology-cleanup.py --profile /private/scale.json \
  --failed-result /private/failed-topology/result.json \
  --out /private/new-cleanup-evidence --maintenance
```

It acquires the same target lock, verifies the live reference workload and
console, resumes only the recorded client/leaf/VLAN removals, and verifies the
kernel and all 2,000 reference TCP/UDP flows afterwards. The previous failed
report is preserved. An interrupted legacy check immediately after a successful
delete can reconcile only its last attempted client when both namespace and
veth are already absent; other missing or changed objects require inspection.

Add `--measure-samples 110 --interval-seconds 32 --minimum-passes 100` to
measure after forwarding and before restoration. The shared `measure.uc`
collector reads assignments across both instances and retains all daemon
pass counters, failures, CPU, RSS and FD samples. `measure-topology-vm.py`
also checks the complete topology, kernel and current DHCP evidence before
and after; static clients remain separate from DHCP counts. The summary
re-evaluates both instance counts and the unchanged 3,000 ms/resource gates.
Failed windows and short runs do not become performance qualification.

For a slow pass that needs guest/host context, use the same topology window
with `--diagnostic-passes --measure-samples 26 --interval-seconds 32
--minimum-passes 0`. The existing pass observer runs only around measurement,
with a 900-second guest deadline, at most 840 scheduled measurement seconds
and 32 MiB per raw file. Expiry, missing stats, process changes and truncated
output remain failures. Cleanup stops only the owned observer; the enclosing
topology controller still restores the guest and host network on failure.

Raw and summary measurements retain `diagnosticOnly:true`, even when their
numeric gates pass. These samples include observer overhead and cannot replace
the main performance run. `pass-diagnostic/` contains guest phases, CPU, memory,
FD and host per-core/QEMU-thread counters with the recorded RAW clock and tick
frequency. The long host stream omits the full per-client veth counter table;
the shorter throughput observer retains it. Run `summarize-observer.py --run <run>/pass-diagnostic --out
<new-private-analysis.json>` to correlate failures with neighboring intervals.
An interval can include several passes and other work; it is not causal proof.

`BM_TOPOLOGY_NETNS_TEST=1 python3 -m unittest discover -s rig
-p test_topology_clients.py -v` runs the flow engine and cleanup checks in a
new empty Linux network namespace. It checks a real source mismatch and
refuses cleanup while a client process remains. No router VM is contacted.

Full `check-mutations.mjs` runs check package bindings, generated API docs,
API coverage and case definitions before any mutation. If an owned runner
was interrupted, `recover-mutation-snapshot.mjs --result <original-result.json>
--out <new-recovery.json>` refuses a live PID, verifies the journal implementation,
recovers only its journal and checks every snapshot hash. It preserves the
original report; recovery success is not matrix completion.


Measured MULTI/MIXED topology windows may use the ready original PPPoE server
by omitting both `--peer-profile` arguments. The controller captures a fresh
original-peer owner under the target lease; it requires the full current
500-WAN/1,000-client reference, persisted sticky choices, live DHCP ACKs and
2,000 TCP/UDP flows before the topology switch. The existing owned serial token,
console watchdog and exact current topology qualification protect the candidate
boot. This route neither activates a managed peer nor accepts an old report as
current admission. Functional-only no-profile runs retain their existing scope.

Use the existing `topology-window.py --maintenance` command with a current scale
profile, successful `--prepared` directory, current `--wire-clients` evidence and
a fresh private `--out`. Acceptance retains `--measure-samples 110
--interval-seconds 32 --minimum-passes 100`: sequential same-process scopes
bound BEFORE to 180 seconds, the collector to its unchanged 3,910 seconds, and
AFTER to 180 seconds. A 20-sample/one-second collector retains 140 seconds.
BEFORE/AFTER are intentional bounded-refusal policies, not promises that every
per-command maximum fits. AFTER includes retained raw verification, current
owner checks, decoding, closing sticky/state checks and result publication.
Child raw/summary phase metadata is an incomplete snapshot at publication;
the enclosing parent owns final phase closure and the post-publication owner check.
Any expired phase stays failed; failure evidence has one 120-second reserve
which repeated errors cannot refresh. Preparation retains its original
180-second deadline. These timers do not describe the complete outer topology
switch and normal restoration lifecycle. Diagnostic `--diagnostic-passes
--measure-samples 26 --interval-seconds 32 --minimum-passes 0` remains separate
from performance acceptance (970-second child/900-second observer).

All kernel, per-instance sticky/WAN/assignedAt, traffic, source/input, peer
generation, lease, 3,000-ms pass, RSS/FD and RAM gates remain mandatory. Missing,
unread, changed or late evidence fails; neither route repairs or retries a
failed terminal measurement proof.


Topology measurement stdout capture
-----------------------------------

The topology collector uses an opt-in file-backed LabSession capture on Linux.
It preserves stdout and stderr bytes in exclusive regular files, with a 64 MiB
stdout cap and a 1 MiB stderr cap. Its current owner guard runs after transport
closure and before loading the collector JSON; the response object retains file
hashes and physical identities instead of the stdout buffer. Closing checks
reject byte, inode, link, ancestry or deadline drift. An over-cap or interrupted
capture retains a marked incomplete prefix and closes its owned SSH child; that
prefix cannot become a complete collector result.

JSON loading still allocates the full decoded graph. Qualify the complete
capture/guard/decode path with the actual retained payload under the same host
address-space limit and representative guard/thread headroom before a fresh VM
window. File capture alone does not prove memory fit or performance acceptance.
The guest pass, sample, RSS, FD and timing gates remain unchanged, as do the
separate diagnostic observer limits and mandatory closing kernel/sticky/flow
proofs. Other LabSession calls retain their existing byte-returning behavior.

Host phase observations record monotonic time and current host VmSize, VmPeak,
VmRSS and thread count around capture, owner guards, decoding and final saves.
Unavailable readings remain null with an error. These are host diagnostics,
not guest resource measurements. The local eight-worker fixture is a lower
headroom check; it does not reproduce every prior flow listener/connection
thread or replace a fresh VM run.

On glibc Linux, allocator arenas can reserve address space after worker threads
exit even when resident memory is modest. Record the host allocator environment
alongside the process's address-space limit. For bounded topology controllers,
prefix the existing command with `env PYTHONDONTWRITEBYTECODE=1
MALLOC_ARENA_MAX=2`; these settings apply to that launch and its Linux children.
Keep the existing address-space, CPU, capture and guest resource limits. Qualify
the complete capture/guard/decode path and normal cleanup with this environment;
a fixture or successful run under these settings does not qualify a launch with
the default allocator environment. Host VmSize/VmPeak and RSS describe different
resources and must be reported separately. This does not change the router's
allocator settings or the product's default backend.
## Idle ordinary notify fixture qualification

`measure-notify-vm.py --mode ordinary-actor` uses the existing target lease and
LabSession on the exact isolated `bm-upgrade-acceptance` profile. It is a finite
five-interface `proto:none` fixture on an empty, portless `bm-n1g` bridge. It does
not establish 500 WAN/1,000 client correctness, product callback delivery, loss,
global notify acceptance or production readiness. Unknown metrics remain null.

Use `--maintenance --plan` for an offline plan. Use `--maintenance
--actor-preflight` for bounded read-only inventory, a fresh independent console
receipt, a hash-verified configuration backup, and retained full bodies of
`/etc/hotplug.d/iface/00-netstate`, `20-firewall`, and `/etc/hotplug.json`.
Preflight creates no guest helper or fixture and does not qualify the actor.
Add `--actor-inspect-kit /tmp/bm-rig-transition-<stamp>` only with read-only
preflight to retain actual modes, inode/device identities and hashes of the six
fixed helper names in an older retained kit. This never adopts or removes it.

Before mutation, supply `--actor-hotplug-audit FILE
--actor-hotplug-audit-sha256 SHA256`. The reviewed JSON must contain exactly
`schema:1`, `target:"bm-upgrade-acceptance"`, `paths` mapping those three absolute
paths to their reviewed body SHA256 values, and `behaviors` with exactly
`netstateOwnedVolatileWrites`, `firewallRequiresMatchingZone`, and
`dispatcherOrdinaryIfaceOnly`, all boolean true. A hash match alone is not body
review. The fixed preflight reads must agree with this input on the current boot.

The owner pins source and local inputs, host/QEMU and guest boot, all five daemon
PID/start/executable identities, configuration/firmware/package census, complete
registry/link/status and network invariant planes. It refuses active jobs,
managed WAN sessions or client bindings, existing fixture names, firewall zones
matching the fixture, unread or capped data and changed ownership. The exact
actor, observer and normal-undo source compile with the installed guest ucode and
real native modules before any bridge or object creation. The bridge alone has
IPv6 disabled before it is brought up, avoiding automatic link-local addresses.
Each compile has a durable intent and guest proof of absent output, same0700
directory and exact source, successful native compiler return, then new output
identity/hash. The owner normalizes compiled output to0600 and verifies it.
Only a successful compiler creation receipt can qualify a known partial output
for normal helper undo if later mode normalization fails. Failed compilation,
unknown files or ambiguous ownership retain the kit; path/hash alone never
adopts legacy partial files.

Down `proto:none` statuses must match the native eight-key idle shape exactly.
Netifd emits address/route/inactive arrays only for up interfaces; omitted down
fields do not replace independent full kernel-plane checks. Arbitrary omissions,
extra/present fields, malformed data and nonempty address/zone/route state refuse.
Up status retains its full explicit empty-array and inactive-object checks.

`run_owner(..., collector_factory=None)` preserves the default observer path.
An optional factory runs after owner staging; its returned collector is assigned
to the owner before `prepare()` so owner closing also covers preparation
failures. The factory must construct without side effects, and its collector
must implement `prepare`, `arm`, `before_up`, `finish`, and idempotent `close`
with the existing guest recording-window proof contract. No source collector
or new CLI mode is selected by this seam alone.

Create uses `auto:false`; explicit up is expected to report `autostart:true`.
The extra diagnostic observer arms before up. Every actual up RPC bracket must
fall inside its half-open 10-second guest monotonic recording window. All five
up notifications must actually be observed; a quiet window is insufficient.
`BM_NOTIFY_TARGET` is an exact scale/upgrade whitelist; its unset default and
default scale header remain compatible with the existing scale-only capture.
The ordinary owner explicitly selects and validates the upgrade target/header.

Finally, the existing publisher must remain available; fixed owned objects must
be removed and independently absent, hotplug children must drain for five
seconds, and absence/publisher/empty bridge ownership must be rechecked before
bridge deletion. Only an exact owned volatile-state delta is restored by a
metadata/content compare, preserving original file absence. Only pinned owned
helpers are deleted. Any incomplete undo, child closure or final publication
fence leaves a failed/pending result and retains ambiguous state for inspection.
The default owner performs no daemon restart or package installation. Receiver
diagnostics use the explicit hook lifecycle described below.


`measure-notify-vm.py --mode ordinary-actor --actor-all-receivers` is an
explicit diagnostic on **bm-upgrade-acceptance — 127.0.0.1:2223**. It requires
the reviewed hotplug audit for mutation and a frozen source/manifest beside the
CLI; no source-directory override is accepted. It is incompatible with actor
preflight, subscriber census and retained-kit inspection.
`--plan` is offline. Optional `--actor-source-tracer` composes the existing
source diagnostic inside the three-product-receiver collector.

The existing three-receiver lifecycle prepares exact diagnostic hooks and
restarts before the ordinary owner's fresh five-process baseline; it restores
hooks and restarts only after ordinary fixture/collector cleanup. The default
two-receiver scale path and single-owner CLI routing remain unchanged. Separate
receiver collection, positive five-UP callback/fold cohort, common recording
intersection, joint raw accounting and normal hook restoration must close.
Closing source/raw/publication failures demote the result. These diagnostic
flags do not qualify source completeness, peer identity, an exclusive writer,
global backlog, delivery loss, 500/1,000 performance or endurance; those metrics
remain unknown. Actual guest compilation/current epochs and complete normal
restoration remain mandatory before a native result can be admitted.


Read-only sampled diagnostics
-----------------------------

Use `--actor-preflight --actor-subscriber-census` for two bounded ubusd graph
samples. The result preserves subscription multiplicity and sampling intervals;
it does not prove graph continuity, absence of ABA, exclusive writers or delivery.
The paired reader permits 32,768 uncached memory reads and 3 MiB of transcript
for the current 500-WAN reference graph. Its per-scan cache resets between the
two independent samples; subscription traversal still permits 20,000 steps.
The 512 KiB memory, object/client/string, record-size and two-second limits remain
strict. These finite bounds do not guarantee every maximum-sized legal graph
fits. A refused, partial or changed sample stays censored, with no delivery zero.

Use `--actor-preflight --actor-netifd-context` with paired
`--actor-netifd-executable FILE --actor-netifd-library FILE` for the fixed,
hash-pinned netifd projection. `--actor-netifd-context-join` explicitly adds a
fresh census under the same owner and five daemon epochs. The sampled join
retains its time gap and remains separate from continuous or source identity.
Local ELF bytes and current input pins must match before and after collection.
Standalone context, census and probe flags refuse incompatible actor options
before owner I/O. Offline plans do not contact a guest.

`--actor-preflight --actor-signal-probe` and
`--actor-preflight --actor-timeout-probe` select separate bounded diagnostics.
Capability, raw collection, signal behavior, callback behavior and launcher
qualification are distinct fields. A complete transcript cannot substitute for
a missing component proof; closing/publication failures demote dependent fields.
Their exact guest process, runtime, epoch and closure checks remain mandatory.

Owned source diagnostics retain two distinct transport streams. The watcher
and its synchronous signal child write stderr; the waited target, coordinator
and cancel helper write stdout. The signal fixture sends its receipts on
stderr. Decoding checks fixed stream roles, complete records, identities and
monotonic joins without inventing a total order between streams. Both live
prefixes and final raw files are retained. Their shared caps remain 81,920 bytes
for the probe and 64,512 bytes for source status/transport; the source trace's
existing 8 MiB accounting and reservation stay unchanged. Unknown stderr,
partial final records, duplicates and shared-cap overflow refuse qualification.

Finite ordinary composition
---------------------------

`--actor-all-receivers --actor-source-tracer FILE --actor-p2-probe FILE` composes
the existing collectors. Add `--actor-ordinary-context` with the pinned ELF pair
to sample protocol identity after hook setup and before actor staging. Add
`--actor-finite-delivery` only with all of those options. Frozen source/manifest,
exact retained executable hashes, audited hotplug bodies and current owner
fences are required; these flags never alter the default scale capture.

The finite assessor considers the five selected UP events and all three intended
product receivers. It requires full typed data and an unambiguous candidate
join, a distinct final barrier, complete folds, common guest monotonic recording
windows and closed raw/component receipts. Missing data, candidate collisions,
partial P2 data, unfinished folds or a censored deadline remain unknown or fail;
they are not zero drops. Offline fixtures qualify only parser and composition
behavior. General delivery/source/global flags remain unqualified until actual
controller evidence supplies their independent proofs.

The composition accounts for all source, observer, P2 and receiver raw/status/
stderr channels against its joint cap, preserving bytes on refusal. Component
caps do not establish a combined cap. Sampled all-client queued bytes are a
separate backlog metric; kernel queues, continuous peaks, unrelated traffic,
500-WAN performance and endurance are separate obligations. Normal actor/
collector close and hook restoration must finish even after collection failure.
Ambiguous state is retained, and publication/closing drift demotes the result.


Full monitor and selected socket ledger
---------------------------------------

Add `--actor-p2-full-input` to the existing ordinary all-receiver, source-tracer
and P2 composition to retain the owned monitor's receive bytes from birth. The
decoder checks complete typed DATA, framing, padding, lengths, initial HELLO,
prefix/frame correspondence, footer counts and the bounded clock mapping.
Missing, truncated, ambiguous or mismatching raw input refuses the join; a
projection alone cannot stand in for the full retained input. Existing arm,
capture, raw, joint-channel and owner bounds still apply.

`--actor-selected-socket-ledger` additionally requires `--actor-source-forks`,
`--actor-p2-full-input`, `--actor-ordinary-context`, `--actor-all-receivers`,
`--actor-source-tracer FILE` and `--actor-p2-probe FILE`, with their existing
profile, audit, pinned ELF pair and maintenance arguments. This explicit
composition may also request `--actor-finite-delivery`. It replays bounded
selected-socket descriptor/alias history and full monitor/source correspondence;
it does not establish universal descriptor history or continuous/exclusive
writer attribution. Unknown aliases, unsupported operations, missing holders,
epoch drift or closing/publication failure refuse or demote dependent fields.

When supplying native evidence, provide all four options together:
`--actor-selected-native-profile FILE`,
`--actor-selected-native-profile-sha256 SHA256`,
`--actor-selected-native-bookends FILE` and
`--actor-selected-native-bookends-sha256 SHA256`. Checksums must be lowercase
SHA256. The assessor rereads the pinned raw inputs and verifies exact source,
runtime, namespace and normal closure; a stored success boolean is insufficient.
Local native evidence is separate from a causal guest delivery observation.
These local replay and diagnostic reports keep `deliveryDrop` null and general
delivery/source/global, performance and endurance flags false. They do not
replace the separately required causal live selected-delivery outcome.

Sampled named backlog
---------------------

`measure-notify-vm.py --mode backlog --queue-probe FILE` uses the existing
reviewed probe and isolated maintenance/profile arguments. `--queue-samples`
defaults to 30 (range 1–100); `--queue-interval-ms` defaults to 100 (range
10–1,000), with the requested sample span strictly below 10 seconds. The named
value is the maximum observed sum of all ubusd client `txq_len` bytes across
valid samples. Evidence retains sample timestamps, read costs, requested
interval, daemon epoch, raw pins and current target/owner identity.

Publication requires the actual collect, normal close and guard path plus raw
reread/replay and unchanged provenance. Offline replay, a plan or a supplied
boolean cannot publish a live-origin value. Closing or publication failure
demotes the sampled value and qualifier while retaining raw evidence and owned
failed publication prefixes; unsafe foreign/link/collision state refuses
recovery writes. This is non-atomic sampling, not a continuous peak. Kernel
queue values remain unread/null; unrelated target delivery, general notify,
performance and endurance remain unqualified. This backlog diagnostic keeps
`deliveryDrop` null; the separate causal live selected-delivery outcome remains
an open obligation.


P2 diagnostic source and strict local inputs
-----------------------------------------

`n1gp2-ubus-trace.c` is the existing passive diagnostic source, with its per-file
MIT SPDX declaration. Its SHA256 is
`ac4dd19d2f73fa8ecdb3bc0aae5bc8cbcfc113861b55ce0851f9d711d4881ae5`.
It is not a firmware or portable-package component. The rig does not distribute
or install the compiled monitor.

The original build used the x86_64 musl OpenWrt SDK, GCC 14.3.0 with version
string `r33051-f5dae5ece4`. Set `SDK` to the matching SDK directory and run from
an independent build directory containing a byte-exact copy named `trace.c`:

```sh
export STAGING_DIR="$SDK/staging_dir"
"$SDK/staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl-gcc" \
  -std=gnu11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 \
  -fstack-protector-strong -I"$SDK/staging_dir/target-x86_64_musl/usr/include" \
  trace.c -L"$SDK/staging_dir/target-x86_64_musl/usr/lib" \
  -Wl,-rpath-link,"$SDK/staging_dir/target-x86_64_musl/usr/lib" \
  -lubus -lubox -lblobmsg_json -o n1go-ubus-trace
```

Selected original inputs are pinned below. These pins and the recipe describe a
build attempt; they do not pin all transitive toolchain inputs or guarantee a
byte-identical SDK rebuild. The output must independently match 25,096 bytes and
SHA256 `4bf8ad1eef792fe563efbfcd8ec2d16ef7850931fae0bc64ff68e59f444320f0`.
A mismatching build is refused; do not update the expected hash automatically.

| Input | SHA256 |
| --- | --- |
| GCC executable | `6dae5eadea782f2c9b3900588ebd1018a1bf1e875846fb3140254f6f3a24dbe0` |
| ubus-2026.06.28~24864e78.tar.zst | `33072c12e6d9a1fd59e3774f029575df61393b5a465486726609ff59314b8a84` |
| libubus.h | `8daa240352b5e136e7cff2bb31f7f29b13f3e6f24ea65a122acf3c6b30b64dd9` |
| ubusmsg.h | `23638ca92417eb8bf9a58b88a86a28d0353a5c329d8f76df778810091138adde` |
| libubox/blob.h | `115ad0e346735e26ca4c118bc08807b5544c8a456a21f3f627b23dafa0d39ec4` |
| libubox/blobmsg.h | `affec80432f30d42324694be6c4261ad97d34c222c5aed80ba20de7ec3823c60` |
| libubox/blobmsg_json.h | `eb2e141a9e64007206c75e9161fb63da27ee72bdd5e90a286495c5ff9496fbd7` |
| SDK libubus.so | `02dee79e1b0a09d3af22f920e5310133f3aab3355ec7d12f885e570949fc534c` |
| SDK libubox.so | `83632f8d8c59608601611aa27a9e3ebf07bbf948f6e46ba0fc51257548f52aba` |
| SDK libblobmsg_json.so | `f2c94d5a1507377f8df3e906dceebf8b330f7741e635d4fa3817e23df726f1c9` |

Export the verified monitor path as `BM_RIG_P2_BINARY`. Export the exact
installed-form libubus ELF path as `BM_RIG_P2_LIBUBUS`: 28,874 bytes, SHA256
`08e2db53e069e9248c5a495543ce34367f53838a9855ffbaa25fc277a87f9206`.
This installed-form ELF differs from the SDK library above; a generic strip
command is not a supported producer. Supply a separately verified matching file.
Both inputs are read-only. Missing inputs, size mismatches and hash mismatches
fail the tests and never trigger a skip or fallback.

Prefer running the bounded local runner within Linux with these variables
exported alongside `UCODE_BIN`, `UCODE_FS_DIR` and the explicit runtime pin
`UCODE_SHA256`. The tested native runtime SHA256 is
`10f3f8b619cb87ca09e190922d7b3a230e6d82ccc085e91cb677aecaaba9220e`;
verify the selected executable against that pin before running the suite:

```sh
export UCODE_SHA256=10f3f8b619cb87ca09e190922d7b3a230e6d82ccc085e91cb677aecaaba9220e
```

For its Windows-to-WSL entry point, use Linux-visible input paths and add
`BM_RIG_P2_BINARY:BM_RIG_P2_LIBUBUS:UCODE_SHA256` to the existing `WSLENV`
value. A missing runtime pin fails the native checks. Native tests
prove local filesystem and parser behavior; guest collection, finite delivery,
performance and endurance remain separate gates.

### Setup pass diagnostic

Add `--setup-pass-diagnostic` to an existing measured `topology-window.py`
invocation only for the `multi` or `mixed` ordinary topology. Use its existing
`--plan` first. The option requires a nonzero `--measure-samples` count and
the same maintenance, source, workload, target lease and owner prerequisites.
It opens a separate 120-second setup observer under the current boot and three
daemon identities. Initial lifetime is left-censored, so the diagnostic cannot
attribute an already-running pass to a precise setup instant.

The setup summary is separate from the ordinary measurement. Its pass count
contributes zero toward the measurement's minimum-pass requirement. The
controller passes the compact `setup-reference.json` and its exact pin to
`measure-topology-vm.py` through `--setup-diagnostic` and
`--setup-diagnostic-sha256`, together with `--diagnostic-observer`. Keep this
reference beside its unchanged full `summary.json`, `guest.jsonl`, `host.jsonl`
and `guest.stderr`; the consumer streams and verifies all four artifact pins.
The reference decode remains limited to 1 MiB and each full artifact to 32 MiB.
Existing direct summaries at most 1 MiB remain supported. Source, observer,
boot and complete collection must match. Setup diagnostics remain uncalibrated,
contribute no measurement passes and do not grant performance or endurance
acceptance. Failed collection or owner/cleanup checks stay failed.

### Ordinary guard policy settings check

The exclusive `--idle-upgrade --ordinary-guard-policy` workflow uses the same
zero-load `bm-upgrade-acceptance` owner, lock, source/payload checks, console,
configuration backup, staged KIT, 900-second watchdog and normal cleanup. Both
build arguments must name the identical current-six build and exact revision16
or17. It changes only `bm_agent.main.guard` (off, auto, then genuinely absent)
and one bounded `bm_pppoe.main.counter_interval` value derived from the actual
initial setting. Its ordinary `bm.pppoe.settings_set` request omits `guard`.

```sh
python3 -B rig/package-transition.py --idle-upgrade --ordinary-guard-policy \
  --profile /private/upgrade.json --maintenance --wan 0 --lan 0 \
  --before-build /private/current/result.json --before-build-sha256 BUILD_SHA \
  --after-build /private/current/result.json --after-build-sha256 BUILD_SHA \
  --source-manifest-sha256 SOURCE_SHA --before-revision 17 --after-revision 17 \
  --plan --out /private/fresh-ordinary-guard-plan
```

Plan mode inspects offline artifacts only. Live use additionally needs current
authorization for this target and all inherited owner guards. It requires the
existing protected baseline snapshot. The first read-only inspection captures
the complete bounded history once; every later operation preserves that same
baseline and the last acknowledged full native state. Other snapshot trees are
never adopted for deletion. Only the exact newly owned snapshot may be added,
confirmed and deleted; all pre-existing rows retain their bodies and native
identities. The history root keeps its stable identity while its timestamps and
membership metadata may change for that proved add/remove operation. Its
auto/absent admission uses the product's pure retention model with a
conservative new-snapshot reserve and refuses before writes if any original
history would be pruned. This test-fixture restriction leaves product retention
unchanged; use an isolated fixture with sufficient history headroom. The
real-UCI preview uses distinct exclusive config,
save and override directories inside the new KIT; it closes those directories
before staging continues. Only the exact serializer hashes for the two intended
configuration files extend the existing restore allowlist. Unknown file names,
nonempty deltas, source drift and ambiguous child/write results refuse and keep
the diagnostic KIT. Existing empty committed UCI deltas are preserved; only a
new empty delta created by this ordinary setter may be removed by exact CAS.

Auto and absent-policy checks require the actual reply, raw guard record, live
timer/procd instance and one new snapshot whose complete UCI exports match the
pre-write exports. Confirm must name that same snapshot, leave the new setting
in place, remove guard.json and stop every guard timer. Only that proved owned
snapshot is deleted through `config_delete`. Each phase restores the full
original configuration through the existing `config.uc` and reloads the PPPoE
settings without restarting its daemon. The original 600-second action and
240-second cleanup budgets remain; insufficient reserve refuses before mutation.
This is ordinary correctness, not fault recovery, load or native qualification.

The mandatory local guard tests need a separate ABI-matched musl UCI bundle:
`ucode`, `fs.so`, `uci.so`, `libc.so` (the musl loader),
`libucode.so.20230711`, `libjson-c.so.5`, `libgcc_s.so.1`,
`libuci.so.20250120`, and `libubox.so.20260213`. The tests verify all nine body
pins before and after use. Pass its native absolute directory through
`check-local-tests.mjs --guard-uci-runtime /pinned/guard-musl-bundle`; the runner
sets `GUARD_UCI_RUNTIME` and a private `GUARD_CASE_RECORDS` directory. Existing
`UCODE_BIN`, `UCODE_FS_DIR` and validator settings remain unchanged for the other
rig tests. Only guard-test subprocesses invoke the separate musl loader with
its own library path. Real UCI lock/save fixtures run under Linux `/tmp`, never
DrvFS. Their bus and export modules are explicitly named fixture modules; they
never connect to a host or VM bus. Missing providers fail rather than skip.
Local real-UCI/filesystem success is not live automatic-guard acceptance.

### Ordinary app uninstall and normal restore

The exclusive `--idle-upgrade --ordinary-uninstall` case activates the actual
compiled app module in a fixed headless SDK host. It invokes the registered
uninstall CHECK and APPLY handlers, carries their single-use token, repeats
the actual blocker and optional-native inventory checks, and waits for the
real ordered snapshot/removal/readback job. Only the fixed product exec
commands cross its JSONL transport. Pollers are registered without scheduling;
streams, background history sampling and external SDK storage are disabled.

Prepare its actual module and host JavaScript from the frozen candidate using
the installed SDK compiler. Run this from the candidate's `source/` directory:

```sh
node --import tsx rig/prepare-uninstall-module.mjs \
  --snapshot /private/frozen-candidate --manifest-sha256 SOURCE_SHA \
  --out /private/uninstall-runtime
```

The preparation receipt pins the complete frozen source manifest, actual
compiler providers and both emitted files. The POSIX bridge needs no runtime
TypeScript compiler. Supply an explicitly qualified POSIX Node 22 executable
and its pinned receipt containing eight equal `providerOpening` and
`providerClosing` rows for Node and its mapped loader/ABI files. The owner
checks fresh provider bodies and the actual bridge mapping set at both ends.
Changed source requires fresh preparation.

```sh
python3 -B rig/package-transition.py --idle-upgrade --ordinary-uninstall \
  --profile /private/upgrade.json --maintenance --wan 0 --lan 0 \
  --before-build /private/current/result.json --before-build-sha256 BUILD_SHA \
  --after-build /private/current/result.json --after-build-sha256 BUILD_SHA \
  --source-manifest-sha256 SOURCE_SHA --before-revision 17 --after-revision 17 \
  --uninstall-translation-manifest /private/genuine-legacy/manifest.json \
  --uninstall-translation-source-manifest /private/genuine-legacy/source-hashes.json \
  --uninstall-node /pinned/posix-node --uninstall-node-sha256 NODE_SHA \
  --uninstall-node-providers /private/node-providers.json \
  --uninstall-node-providers-sha256 PROVIDERS_SHA \
  --uninstall-runtime /private/uninstall-runtime/runtime.json \
  --uninstall-runtime-sha256 RUNTIME_SHA \
  --plan --out /private/fresh-uninstall-plan
```

Plan mode inspects offline inputs. A live run needs fresh authorization and
every original idle owner, target-lock, console, backup and watchdog check.
The case admits only the exact current-six installed baseline plus the genuine
installed legacy translation asset. It stages that exact translation APK for
normal restore; an unavailable or mismatching asset refuses. No purge is used.
The complete declared package set and three BM services must become absent;
partial removal is unknown. All other package records, publisher generations,
libraries and idle kernel state remain fenced. The only temporary config
absence allowed is an owned BM conffile whose original body/mode/owner matched
its installed package default, following APK's unmodified protected-file
policy. Modified owned configs and every foreign config remain exact.

A finite read-only observer starts before the actual removal command and
records service/hook transitions and sampled kernel state. The retained APK
transcript separately proves package pre-deinstall invocation. Samples do not
prove continuous absence between reads. The original serial normal reinstall
restores the full config and package/payload set. Translation file timestamps
may change during its declared reinstall; body, mode, owner and package
identity must match. Only the returned owned snapshot ID can be deleted after
full baseline-history and pre-write-export checks. Unknown acknowledgements,
foreign drift or incomplete child closure retain the diagnostic KIT.

The complete local Python runner requires the explicit Node/provider/runtime
flags above, alongside its existing ucode and separate guard-UCI runtime
flags. It discovers `test_ordinary_uninstall.py` without skips and creates
explicitly named fake RPC replies from the existing typed test helpers.
Compiled module/token/Jobs and JSONL tests prove local integration; SDK
filesystem tests prove isolated helper behavior. They never run a guest APK
command, contact a host bus or prove live uninstall acceptance.

`package-transition.py --idle-upgrade` selects the separate zero-load
`bm-upgrade-acceptance` case. Supply `--wan 0 --lan 0 --maintenance`, exact
before/after build-report hashes and the frozen source-manifest hash. Check the
artifacts offline in a new output directory first:

```sh
python3 -B rig/package-transition.py --idle-upgrade \
  --profile /private/upgrade.json --maintenance --wan 0 --lan 0 \
  --before-build /private/old-build/result.json --before-build-sha256 OLD_SHA \
  --after-build /private/new-build/result.json --after-build-sha256 NEW_SHA \
  --source-manifest-sha256 SOURCE_SHA --before-revision 12 --after-revision 16 \
  --plan --out /private/fresh-idle-plan
```

The revision12 example applies only to the exact supported old-five artifact
set. Its build report, contract/native-source bodies, native absence and native
configuration-off state must match the compatibility pins. Its missing modern
`rulesSafe` and `autoQualified` values remain unknown. The current six-package
artifact in this pair has revision16 and retains its modern native safety,
ucode-backend, guard-off and complete idle-inventory requirements. CLI revision
values must agree with the inspected APK contract; a label does not qualify an
artifact. Wrong revisions or missing modern fields refuse.

For correspondence inventory without staging, replace `--plan` with
`--inventory-only` and use another fresh output directory on the idle isolated
target. A live transition additionally requires current identity/lock checks,
independent console, verified backup and the existing rollback/watchdog proof.
The SDK inspector is located at
`Path(profile["rigRoot"]).parent / "bm-rig/sdk/staging_dir/host"`; its exact
`bin/apk`, `bin/.apk.bin`, `lib/ld-linux-x86-64.so.2` and `lib/runas.so`
pins are checked before and after use. The case does not download or build these
tools. Inventory, package installation, serial rollback, normal cleanup and
workload acceptance remain separate results. This idle case does not qualify a
loaded scale workload, fault recovery, native C behavior, firmware or release.

For a same-version signed-feed check, add the paired
`--signature-check-inputs /private/check.json` and
`--signature-check-inputs-sha256 REQUEST_SHA` flags. Supply the identical
current-six build and revision16 or revision17 before and after; this workflow
is exclusive with inventory, UI and historical/functional transitions. Its
schema1 request contains a fresh 32-character lowercase hexadecimal `nonce`,
the expected 16-character lowercase hexadecimal public `expectedKeyId`,
and `manifest`, `signature`, `publicKey` descriptors, each with an absolute
`path`, exact `bytes` and `sha256`. The manifest must describe the same five
portable 3.0.0 APKs already proved by the current-six input. No signing key is
accepted or generated. Run `--plan` first with a fresh output directory.

The live CHECK uses the idle owner's current target lock, source/body pins,
zero-load/native-off checks, independent console, verified configuration and
package backup, watchdog and bounded commands. It temporarily installs one
owned public key and changes only `bm_agent.main.update_url` to its bounded
loopback mirror. It invokes the genuine `bmctl check-update --json` and requires
`ok: true`, equal current/latest 3.0.0, `newer: false`, `comparable: true`, the
exact key/URL/five package rows and fetched manifest/signature bytes joined to
the mirror receipts. It does not invoke apply or change historical package
stashes or snapshots. The URL and public key must be restored and their full
known-state closing receipt proved before the inherited owner closes its KIT.
Unknown setup/restore outcomes remain failed and cannot establish restoration.
This signature verdict is separate from an ordinary APK transition's retained
revision and from load acceptance; raw `apk --allow-untrusted` cycles do not
prove detached-signature verification.

The separate signed-refusal mode uses `--idle-upgrade` with
`--signed-negative-inputs /private/negative-request.json`, its paired
`--signed-negative-inputs-sha256 REQUEST_SHA`, and `--signed-negative-part`.
Run `first5` and `last4-staging` as two separate invocations, each with fresh
output and nonce, identical current-six build hashes, revision17 before and
after, explicit maintenance, and zero WANs/clients. Each retains the original
600-second operation, 240-second cleanup and 900-second watchdog allowances;
the outer runner must retain its 930-second plus cleanup termination bound.
Use `--plan` first. An offline plan validates inputs only; installed revision,
native-off state, full current census, guard capacity, console and backup
remain mandatory live prerequisites.

The schema1 request has exactly `schema`, `nonce`, `part`, `expectedKeyId`,
`assets`, `baselineBuildSha256`, and optionally `guardWitness`. File descriptors
contain absolute `path`, exact `bytes` and `sha256`. The assets catalog contains
`schema`, `publicKey`, `usign`, `providerPins`, one `positive` feed and nine
ordered `negatives`; each case supplies its fixed name, method, empty arguments,
reason marker and complete file descriptors. Public keys must be Ed42 packets;
every present signature must be a canonical Ed74 packet with its fixed trusted
or untrusted role ID. Missing signature is an absent HTTP artifact, not a
malformed signing packet. Private signing keys are never accepted.

`first5` checks same version, missing signature, untrusted key, manifest tamper
and artifact hash. `last4-staging` checks missing artifact, schema downgrade,
minimum-agent version and architecture, then the genuine staged-file refusal
with guard arm/confirm. The latter requires a newer signed portable-five feed;
a same-version feed cannot prove staging. Every case requires the intended
product refusal, unchanged installed payload and native state, and stopped
guard procd instances and timer processes before and after. Successful apply
is a failure and cannot be adopted as a new baseline.

Guard limits remain three guards and 2MiB. If capacity is full, the optional
`guardWitness` must identify one exact guard and its qualified read-only source
descriptor; live full subtree identity must still match. Ordinary snapshots
cannot be moved to make room. Cleanup removes only the nonce fault and actual
returned snapshot, restores URL/key while preserving the held guard, returns
that guard last, and proves the full original baseline before owner disarm or
KIT unlink. Unknown child/CAS results retain failure and block those inverses.
The original watchdog restores its known package/configuration inputs; it does
not prove restoration of an unknown held guard or unexpected newer install.
The owned mirror bounds sockets and closes its accepted connection before its
five-second thread join. Results prove only this standalone part and its normal
cleanup; they do not accept another signed-flow aggregate or loaded behavior.

For an exact UI-only phase, add `--ui-phase reinstall` or `--ui-phase
luci260` to `--idle-upgrade`. Both require `--wan 0 --lan 0`, the identical
current six-package 3.0.0 build report before and after, and contract revision16
on both sides. `reinstall` reinstalls the current UI; `luci260` additionally
requires `--legacy-luci-apk /private/luci-app-bm-2.6.0-r1.apk` and
`--legacy-luci-sha256 EXACT_RETAINED_SHA` for the supported retained artifact.
The original current-six UI is restored by normal undo. For example, verify the
identical build and UI inputs offline before a live run:

```sh
python3 -B rig/package-transition.py --idle-upgrade --ui-phase reinstall \
  --profile /private/upgrade.json --maintenance --wan 0 --lan 0 \
  --before-build /private/current-build/result.json --before-build-sha256 BUILD_SHA \
  --after-build /private/current-build/result.json --after-build-sha256 BUILD_SHA \
  --source-manifest-sha256 SOURCE_SHA --before-revision 16 --after-revision 16 \
  --ui-password-file /private/root-password --ui-http-port 18081 \
  --plan --out /private/fresh-ui-plan
```

A live phase needs a fresh output directory and the existing identity, lock,
console, backup and watchdog checks. The private `--ui-password-file` supplies
bounded authenticated HTTP observations through the exact isolated QEMU
loopback forward on port18081. Same-origin checks, session expiry and owned
logout remain required; failure logout uses the existing 240-second cleanup
allowance with its own 15-second request bound. The phase preserves the current
core and its service epochs without a manual BoredManager restart. This checks
the retained 2.6 UI against the current runtime; it does not qualify a 2.6
runtime, genuine 2.4 behavior or full browser acceptance.

For the supported genuine 2.4.1 runtime transition, supply both
`--genuine241-manifest` and `--genuine241-source-manifest` to `--idle-upgrade`.
The first points to the exact retained signed five-APK manifest with its
detached signature, release key and retained verification receipt alongside
it. The second points to the frozen `pkg-v2.4.1` source manifest with physical
source bodies in the adjacent `source` directory. The inspector matches the
APK digests, versions, payloads and source bytes; it reports the retained
signature proof separately from fresh cryptographic verification. Both build
arguments must name the identical current six-package revision16 or revision17
build, with both revision arguments matching that build's actual contract.
That exact build remains the normal-undo target; mixed or unknown revisions
and changed APK/payload bytes refuse. For a revision17 restore target, use
`--before-revision 17 --after-revision 17` in the same command:

```sh
python3 -B rig/package-transition.py --idle-upgrade \
  --profile /private/upgrade.json --maintenance --wan 0 --lan 0 \
  --before-build /private/current-build/result.json --before-build-sha256 BUILD_SHA \
  --after-build /private/current-build/result.json --after-build-sha256 BUILD_SHA \
  --source-manifest-sha256 SOURCE_SHA --before-revision 16 --after-revision 16 \
  --genuine241-manifest /private/legacy241/bm-packages.json \
  --genuine241-source-manifest /private/legacy241-tag/source-hashes.json \
  --plan --out /private/fresh-genuine241-plan
```

The live zero-load case validates the already installed translation against
the retained 2.4.1 content ID and payload before applying anything. It preserves
that foreign package, transitions through the genuine legacy core, upgrades
and identically reinstalls the current core using shipped hooks, then restores
the original current packages and configuration through existing normal undo.
Readiness follows each release's real API; unavailable legacy native/backend
fields remain unknown. Existing schema3 and a no-op migration plan are required;
the tool never changes a schema stamp to manufacture an upgrade case. Actual
RPC replies, service definitions, process generations, package logs and kernel
planes are retained. This case requires the same live identity, target lock,
console, backup and watchdog gates as other idle transitions. It does not by
itself qualify browser behavior, policy writes, signed local update jobs,
continuous restart counts, a missing 2.6 runtime or production acceptance.

The separate `--genuine241-functional` opt-in verifies a small binding and
forwarding window in the first proved legacy epoch, then restores the original
current packages. It does not repeat the later current upgrade cycles and
continues to report `fullHistoricalAcceptance=false`. The profile must include
the exact `dataPlane` descriptor produced by `upgrade_fixture.environment()`;
the launcher accepts it only with `resume-lab.py --upgrade-data-plane` for a
single stopped upgrade VM. Its two dedicated Ethernet paths, two VLANs, peer
and two client namespaces use disjoint names and addresses. Management,
console, image and the scale fixture retain their existing definitions.
Pass the complete pinned startup receipt through `--genuine241-startup` and
`--genuine241-startup-sha256` in addition to the existing package inputs.

The window uses the legacy release's actual stats, sessions and instance
assignment APIs. Missing methods, incomplete reads, unknown native objects and
foreign configuration differences refuse; none are treated as zero load.
TCP and UDP observations must agree with the current kernel WAN/NAT mapping
and actual peer in the same installed package epoch. Traffic acceptance must
finish within the original forward deadline.

Every guest mutation is preceded by a durable, fixed owned intent and uses the
existing phase lock. The opt-in staged restore entry removes only a verified
declared prefix, invokes the original configuration restore, restores original
volatile bytes and permissions with an explicit new native epoch, then runs
the unchanged idle guard before normal package undo. Default guard and restore
paths retain their strict behavior. Partial or foreign journal/state data keeps
the KIT and blocks destructive close. Guest watchdog completion does not prove
host namespace or process cleanup: the existing client ownership journal,
native identities, no-process check and bounded removal must also close.
Real ucode, kernel, watchdog and full normal-undo evidence is required before a
live functional run; local descriptor and HOST tests prove their own layers.

If the guest has finished its original current-package undo but the functional
controller could not remove its two host clients, the existing cleanup command
has an explicit upgrade profile:

```sh
python3 rig/topology-cleanup.py --profile /private/upgrade.json \
  --upgrade241-fixture --maintenance \
  --failed-result /private/failed-functional/result.json \
  --failed-result-sha256 "$FAILED_SHA256" \
  --guest-closure /private/closed-guest-proof.json \
  --guest-closure-sha256 "$CLOSURE_SHA256" \
  --out /private/new-host-cleanup-evidence
```

The closure proof must join this exact transaction's final census/state raw
records and complete current-package correspondence. A dead parent's success
flags are not required when the separately named watchdog completion proof
joins its original immutable staged sources, identity, complete restore log,
durable volatile journal and fresh full process/FD and final guest records.
Neither form authorizes closing a retained guest KIT: the unchanged guest
preflight, console, backup and idle proof must pass before host cleanup.

Only a complete original creation journal is accepted. It must contain both
clients' creation-time nsfs identities, reciprocal link indices and the original
source-bound creator. Current namespaces, all namespace FDs, related children,
ready markers and complete leaf memberships are checked before the unchanged
restore call. Missing or replaced ready resources, incomplete creation,
foreign state and unread observations refuse without creating or adopting
objects. The original ten-second removal wait remains in force. This command
changes no guest state and grants no forwarding or historical acceptance;
the default scale cleanup still requires its original full forwarding proof.

### Exact local runtime inputs

Use physical, read-only local files for native tests. Select `UCODE_BIN` and
`UCODE_FS_DIR` from one verified runtime, set `UCODE_SHA256` explicitly, and
set `LD_LIBRARY_PATH` to that runtime directory. The locally tested runtime
files have these hashes; these pins describe this runtime rather than every
valid ucode build:

| File | SHA256 |
| --- | --- |
| ucode | `10f3f8b619cb87ca09e190922d7b3a230e6d82ccc085e91cb677aecaaba9220e` |
| fs.so | `1ad475677038a3cbb6856f9a89cde7e8898021b73143efaf2e060d9706bc70a4` |
| libucode.so.0 | `8bd64cf9ee6863c2cb27b21316d1880ad0b4746abbaccbbdb191fa928b421b52` |

Supply the exact `BM_RIG_P2_BINARY` and installed-form
`BM_RIG_P2_LIBUBUS` inputs described above. Their expected sizes and hashes
remain mandatory; the SDK libubus library cannot substitute for the
installed-form ELF. Verify executable, native module, loader resolution and
loaded system-library identities at opening and closing. A selected-input build
recipe is not a guarantee of a byte-identical rebuild with unpinned transitive
SDK inputs; mismatches fail without changing the expected pins.

Run `rig/check-local-tests.mjs` from a frozen source with physical dependencies,
a new private output and separate cache/scratch. Start with one worker and a
1-GiB process budget inside a bounded outer runner. Native input variables must
reach the Python process. Prefer running within Linux; for Windows-to-WSL,
append the provider/runtime variables to the existing `WSLENV` and use
Linux-visible values. Local native/parser success does not qualify guest
collection, source completeness, finite delivery, global backlog, performance
or endurance.

### Offline resource observation assessment

`assess-resource-observation.py --request /private/request.json --request-sha256 SHA --out /private/fresh-assessment`
replays a sealed closed diagnostic capsule without network/process-control/VM
operations or rewriting evidence. Pin artifact manifest, original run root and
full frozen source. The capsule contains `job.json`, `closure.json`,
`profile.json`, `wire.json` and `run/`; absolute original paths map only under
its declared `run/` prefix. Closure must independently join actual job/result/
controller identity, diagnostic exit1, `running=false`,
`ownedChildrenClosed=true` and empty unread/matches. `finishedAt` alone is not
closure evidence.

| Input / bound | Required contract |
|---|---|
| Request | schema1, exactly `capsuleRoot`, `manifest`, `manifestSha256`, `originalRunRoot`, `sourceRoot`, `sourceManifest`, `sourceManifestSha256`, `runtimePins`, `assessorSourcePins` |
| Runtime pins | Absolute physical path→SHA256 for Python and every loaded native extension; maximum128 |
| Assessor pins | Exactly `resource_assessment.py` and `assess-resource-observation.py` |
| Manifests | Artifact relativePOSIXpath→bytes/SHA256; source relativepath→SHA256. Check physical identities, every helper/body and pins at opening+closing |
| Refuse | Symlink/hardlink/traversal/foreign reference/missing pin/drift; linked output parents or existing output |
| Counts | 256windows,4096activity/checkpoint rows,16384command receipts,65536artifacts |
| Bytes | 16MiBmanifest,64MiBindividual JSON/raw,16GiBaggregate; SHA streams1MiBchunks, windows parsed individually |
| Runtime/output | Serial bounded runner, fresh evidence copy,1GiBAS/1800sCPU/2400swall; existing physical output parent, new isolated directory through directoryFD |

Renew/browser scheduling is the frozen controller's due-at-next-window loop at
4h/6h after prior completion. Paired raw receipts, ordered checkpoints and the
pinned controller bound decisions/completions between preceding-window-finish
and following-window-start. Refuse missing/inconsistent/definitely early/late
schedules; report feasible intervals/conservative lateness from actual spans.
Exact activity times remain unknown: no wall→monotonic conversion/backfill or
new activity-latency threshold. Nonzero commands are accepted only for exact
signed-installer negatives joined to unchanged-live-file receipts; others refuse.

Qualification needs ONE original86400s normal500WAN/1000LAN interval, all strict
raw/pass/read/resource/source/function gates, gap/activity counter intervals,
original resource trends and complete original restoration. Keep
`diagnosticOnly=true` and original `complete/enduranceAccepted/performanceAccepted=false`.
The separate sampled-resource verdict does not close endurance/performance/
recovery/production. Never stitch hours, omit failures or infer PASS from zero
affected-window count.

Finite fork source diagnostic
-----------------------------

`measure-notify-vm.py --mode ordinary-actor --actor-source-tracer <pinned-strace>
--actor-source-forks` opts into a separate follow-fork diagnostic. Use its
existing isolated profile, reviewed hotplug audit, maintenance, output and
source-input arguments. The basic fork profile requires the source tracer and refuses finite-delivery
assessment, preflight, inspection and incompatible probes before reading inputs
or acquiring a lease. The explicit selected-ledger composition described above
is the sole exception to this fork/finite-delivery conflict. The default source tracer and
passive, reconnect, backlog and ordinary-actor modes retain their behavior.

The fixed trace profile follows children and retains physical rows, per-task
unfinished/resumed pairs, birth lineage, terminal records and write attempts.
Its task cap is 64 including the root (at most 63 descendants); raw capture
remains limited to 8 MiB and 8,192 records. Existing source/tracer/owned/remote/
local bounds remain 7/10/17/18/20 seconds. Missing birth, unsupported clone
flags, PID reuse, orphan parents, malformed or unclosed calls, missing terminal
records, and any cap or timeout censor qualification while retaining raw data.
The exact kernel `ERESTARTNOINTR` birth restart creates no child token; it
requires the matching completed call of that task and retains both raw rows.

Child task tokens describe observations in that run; they never authorize
signals, adoption or cleanup. In the basic fork profile, descriptor history,
selected-socket aliases, CLONE_FILES and asynchronous operations remain unknown. Child writes remain
child attempts and cannot establish root or exclusive-writer attribution.
Descriptor history, descendant noninterference, source completeness, peer
socket, exclusive-writer and acceptance stay false. Selected descendant
attempts, delivery drop and global backlog stay null. This diagnostic does
not qualify finite delivery, performance or endurance; normal owner cleanup
and watchdog obligations remain mandatory.


The ordinary topology window retains the same strict sticky reader through an
optional daemon pass-attribution child. Its required ordered boundary list
includes the child's before, profile-ready, each configured round's before/after,
and restored brackets between the parent's workload and measurement brackets.
Only validated one- or two-round diagnostics select these fixed labels. Missing,
duplicate, reordered, incomplete, changed-source or changed-artifact witnesses
still refuse completion; diagnostic tracing does not grant performance acceptance.

Temporary owned bridge rules require complete ordered native nftables and iptables crossviews. Preserve native objects, handles, policies and opaque expressions; only typed packet/byte counters may vary. Exact nonce, same bridge input/output, physdev and ACCEPT correspondence must agree before any rule is qualified. Missing, conflicting or unread views refuse; native rules are never written by this tool.


The ordinary managed-peer `host-peer.py --phase qualify-current` path qualifies
an already running fixed unit-cache=500 peer after an external VM resume. It
requires a separately pinned original config body and verifies its exact managed
derivation, fresh host/QEMU/peer/guest identity, current jobs review, independent
console and backup checks, and an explicit root-approved request. It creates a
fresh private ordinary undo pair without restarting the peer or writing its live
config/module, then runs the existing full 500-WAN/1,000-client kernel/sticky and
2,000 TCP/UDP flow checks. The caller separately owns the existing four-rule host
forwarding window and its restoration. The CLOSED proof may be supplied to the
existing `--peer-profile` ordinary measurement/topology guard and explicit normal
rollback; it is neither a cold qualification nor an activation/recovery grant.
Old activation/cold proof loaders remain strict. New evidence, undo files and
cache must remain outside the immutable source.

For the unchanged original peer, `host-peer.py --phase qualify-original`
uses a distinct `current-original` ordinary profile. Require `--verify-workload`,
strict mapping, the pinned build/reference/ACK inputs and an explicit original
current request; do not pass `--unit-cache-500`. It verifies the exact original
config/module and current host, QEMU, peer and guest epochs, console/backups,
then retains independent private config/module undo copies and runs the same
full kernel, sticky, 1,000-client and 2,000-flow checks. It never restarts the
peer or exchanges its live files. The caller owns the temporary four-rule
forwarding window and its normal restoration. Only the new ordinary loader
accepts this CLOSED profile; managed activation, rollback, reconnect, cold and
recovery loaders remain unchanged. Ordinary notify, throughput, latency and
explicit `normal-operation` endurance recheck the saved identities and undo
copies at their existing boundaries. No profile lifetime replaces those checks,
and normal DHCP renewal must still preserve the measured mapping or fail.


Current original-peer preparation: --phase prepare --unit-cache-500
--current-original-readiness is an explicit read-only boot witness for ordinary
setup after an intentional host restart. It requires the exact retained original
configuration and original loaded module, unchanged host/QEMU/peer identities,
independent console/SSH boot agreement, closing boot and physical-file checks,
and verified configuration and stopped-image backups. Historical manual/cold
proofs remain separately pinned and dated; this grants no cold or rollback
acceptance. Default prepare is unchanged. Managed activation still requires
historical successful three-cold qualification and fresh same-source preparation.
Its existing full 500-WAN/1,000-client kernel/sticky/ACK and 2,000-flow checks run
before stopping the original peer or exchanging its configuration. Current target
lease, job review, backup/console authorization and scoped host-firewall
restoration remain mandatory.


For an explicitly approved MULTI/MIXED host window, add
`--shared-host-bridge-approved` to the existing `topology-window.py` command.
It derives exactly six MULTI or seven MIXED candidate bridges from the declared
plan and joins their full port membership to the current host creator journal,
1,000 ready client markers, namespace/veth identities and complete topology
state. The original four SINGLE bridge rules and every other native/filter
object remain protected. Without a lifecycle policy, each opening/closing transaction retains the
180-second and 32-MiB limits. The validated `--lifecycle-budget-json` policy
selects 1,800 seconds for each candidate HOST transaction and a 96-MiB
`toolEvidenceBytes` envelope for each transaction raw aggregate, the complete
candidate report, and parent report publication/reading. These are separate
evidence domains, not per-command allowances. Reference HOST limits and every
per-read/product gate stay unchanged; legacy parent publication stays uncapped.
The separate `--compact-tool-report` flag selects one-shot compact UTF-8 only
for the validated lifecycle's parent report. It preserves fields and every
publication checkpoint, while changing whitespace and file SHA256. Default,
legacy, candidate and reference formatting stay unchanged. The actual encoded
bytes including the final newline must fit 96 MiB; encoding also remains
subject to the existing memory/CPU limits and can refuse before that ceiling.
The derived policy rejects altered totals. Observed-size/time projections
refuse before mutation when the remaining complete reads and writes do not fit;
the selected ceilings never guarantee future size, duration or cleanup success. Every insertion
attempt is journaled before dispatch, and normal undo deletes only the reverse
attempted prefix before client or host-link teardown, including a failed first
insert. A firewall cleanup refusal retains those links for inspection; it does
not authorize adoption, policy/sysctl/Docker changes or recovery. Default
commands without this flag retain their existing behavior.

The separate `--reference-host-bridge-approved` option brackets each original
reference forwarding oracle with permits for exactly `bmr-s5l1`, `bmr-s5l2`,
`bmr-s5l3` and `bmr-lan`. It does not extend the candidate flag's scope. Each
reference phase first validates all 1,000 existing clients with the original
`--prepare-only --existing-clients-only` transport, then uses a fresh current-boot
observation and nonce under the topology owner's held lease. Exact reverse
normal undo finishes before topology staging/switching; the restored reference
phase requires a new preparation, observation and nonce for its current boot.
No rule spans a topology switch. Default commands remain unchanged.

This option also requires `--reference-whole-deadline-monotonic` with the original
caller's absolute `CLOCK_MONOTONIC` deadline. Compute it immediately before the
existing whole-window `rig_runner.execute` call, whose independent timeout must
still be at most 7,200 seconds. Passing a fresh relative duration inside the child
is insufficient. Each reference window is at most 2,365 seconds: preparation180,
host enable180, original oracle at most1,800, inverse185 and final closing20.
Remaining time is checked before writes and reserves the original inverse;
these are refusal bounds, not evidence that a particular workload fits. Provider,
source, full protected firewall/topology and owned-child closing checks remain
mandatory. Unknown child closure retains failed/pending cleanup state instead of
racing the inverse or claiming the whole topology restored. No global policy,
Docker-chain, sysctl or production-router changes are authorized by either flag.

The selected-socket capture uses the fixed `all-minus-epoll_pwait` profile
(`trace=!epoll_pwait`); historical replay and basic fork capture default to `all`.
Both profiles retain every other syscall, including unknown operations. The
actual profile is bound through the staged supervisor, replay, native probe argv
and current source witness. A profile label never qualifies holder fences or
delivery/backlog metrics. Pending records, unknown operations, partial selected
writes, holder/task/epoch drift and failed closure continue to refuse.

Holder output stays at 64 KiB by default. Only an authenticated watchdog
context selects the bounded 512 KiB census receipt; every consumer replays its
full schema, identity and context, then charges all bytes and one JSON record
against the shared 8 MiB/8,192-record budget. P2 normal-close receipts retain
complete matching process/FD scans within their separate 1 MiB identity,
2 MiB scan-read and 4 MiB output bounds. These diagnostic allowances preserve
the original timing, resource, ownership and delivery acceptance checks.


The ordinary selected source/P2/three-receiver composition retains the default
idle upgrade target. An explicit `--actor-scale` selects only the isolated
scale profile and requires the existing current `--peer-profile` and pinned
`--wire-clients` evidence. The same owner and target lease cover full existing
ReferenceState/FunctionalWorkload checks before actor staging and after normal
undo. Those checks include the complete 500 WAN/1,000 client mapping, current
ACK identities and all per-client TCP/UDP forwarding, outside the ARM/P2 span.
The scale mode preserves every background link and uses an explicit bounded
full-link projection with sysfs membership/parent and closing checks. Its
link raw allowance is 256 KiB and IPv4/IPv6 rules are 128 KiB each; all other
plane allowances and the idle branch remain unchanged. The shared raw planes
and final UTF-8 JSON including its newline are each limited to 2 MiB. Overflow,
incomplete membership, stale ACK/mapping or failed normal undo refuses the run.
These finite limits do not assert that a topology fits or that a capture meets
its existing timing budgets. Native profile, complete live capture and delivery
qualification remain separate required evidence. Backlog uses its existing
separate sampled queue mode and does not imply a continuous peak.

Full P2 process observations have a five-second guest command bound, including
the pre-apply capability and final before-UP proof. Startup retains a two-second
header deadline. Its combined process-proof plus READY command has a six-second
total bound; the nested READY child still has its one-second bound. Positive
monitor readiness must arrive before an absolute eight seconds from dispatch,
without resetting that clock. The monitor still records nine seconds and its
transport is bounded at fifteen seconds. All post-arm, before-UP and dispatch
liveness/expiry checks remain mandatory: observational allowance does not extend
capture coverage or the product's 3,000 ms pass budget. A slow setup can still
expire the capture and must refuse or retain a censored result.
## Explicit retirement of stale ready client fixtures

`transport_clients.py` also provides a read-only retirement plan for the fixed
scale target. Supply the frozen source manifest hash, current DHCP wire receipt,
verified private backup receipt and their hashes, the scale profile, a fresh
private output directory, and `--maintenance`. This operation requires the
existing shared target lease, console verification, current idle jobs, default
ucode backend, full 500-WAN/1,000-assignment kernel correspondence and valid
current DHCP ACKs. It does not require a successful traffic run beforehand.

Execution additionally requires `--execute`, `--retirement-plan` and its
`--retirement-plan-sha256`. Only complete trusted schema-1 ready fixtures whose
sole identity change is the freshly acknowledged IP are eligible. Every old
namespace, reciprocal veth, MAC, address, route and empty process set must match;
unknown ownership, extra objects and drift refuse. All affected old fixtures
are removed and proved absent before any fresh fixture is created, so DHCP
address permutations cannot collide with a remaining old client. Exact old
markers move to the private same-filesystem archive only after absence proof.

An optional dynamic IPv6 ULA must match the current LAN RA server, its observed
/64 route within the assigned prefix, and the client MAC-derived EUI-64. Static,
foreign, temporary, duplicate or unstable IPv6 addresses and unknown routes
refuse. Complete native rows remain in private evidence. Comparisons allow
only validated finite SLAAC lifetime and connected-route expiry countdowns to
vary; address membership, prefixes, routes, native identities and configuration
remain strict. A newly created IPv4 fixture need not have acquired a ULA.

The operation preserves the original removal wait, creation helper, command,
memory, wall-time and evidence limits. Full tree snapshots fence the phases;
each deletion rechecks complete bridge membership and link indices, protected
leaf identities and its exact old namespace/veth tuple. The first uncertainty
stops with the action journal retained. There is no automatic retry, adoption,
repair, broad namespace deletion, process kill, guest configuration change or
traffic acceptance claim. Run the original complete forwarding check after
successful retirement and recreation. Private output may contain workload and
backup identities and must not be published as public raw evidence.

Retirement plans and their before/after journal snapshots store repeated full
IPv6 provenance once in a content-addressed pool. Each client and the current
context bind that same canonical SHA. Reads reject missing, unused, mixed or
tampered references and duplicate JSON keys, and check a finite expansion
budget before making independent per-client copies. The plain prepare/execute
API, legacy plain journal bytes, complete raw/native rows, physical per-file
8 MiB limit and cumulative 32 MiB limit remain unchanged. A compact plan still
needs a successful complete current read-only capture before execution.

### Explicit ordinary OLD-fixture test undo

After creating an owned client, both ordinary recreation and OLD-fixture undo
allow at most ten seconds and 51 complete samples, within the original command
deadline, for its exact MAC-derived link-local or declared dynamic SLAAC address
to finish tentative DAD. Every sample retains the original marker, namespace and
host-veth identity checks. A private tentative-only validation projection checks
all other predicates; it is never accepted as proof. An exact original kernel
on-link prefix route sampled before its SLAAC address may likewise request a
complete resample under the same bounds; foreign, malformed or extra route
fields remain ineligible. A persistent mismatch times out. The unchanged full oracle
must accept the original stable sample. Other permanent address, route or process
failures stop immediately; settling does not disable IPv6 or require an arbitrary
SLAAC address to arrive.

`ordinary_fixture_undo.py` can plan the restoration of an explicitly selected,
archived OLD fixture set after a stopped retirement that recreated nothing.
Supply the scale profile, frozen source manifest hash, current wire and verified
backup receipts with their hashes, the complete original `--before` snapshot
and hash, its `--retirement-directory`, sorted `--retired-indices`, a fresh
private `--out` and `--maintenance`. The default only writes a read-only plan.
Execution additionally requires `--execute --undo-plan PLAN
--undo-plan-sha256 SHA`; never substitute a shortened or fabricated DHCP receipt.

The caller binds every retained action/archive and the full surviving fixture
census, proves exact target absence and empty namespace process sets, and checks
all protected marker, namespace, bridge and port identities. Each action checks
native/PID/membership guards and its durable intent before calling the unchanged
`ensure_client` with the OLD identity. Each created client receives a full
address/route/reciprocal-link check; the closing census checks all 1,000 clients.
Uncertainty stops without adoption, automatic replay, deletion or repair. Archives
remain unchanged. Owned-command cleanup and full source closing must succeed
before the durable result becomes complete. New native IDs invalidate the old
retirement plan: capture a new full plan before any later IP alignment. Restored
OLD IPs do not constitute current DHCP or forwarding acceptance.

Both fixture CLIs retain a default CPU ceiling of 75 seconds. The explicit
`--cpu-seconds 300` option requires an inherited hard limit that permits 300;
otherwise it refuses. An approved 300-second invocation must bind the outer
process, bounded child and CLI to 300, rather than leave a hidden 75-second clamp.
The address-space ceiling remains 1 GiB and the operation deadline 1,800 seconds.
The setup helper issues 16 bounded IP commands per restored client, in addition
to opening/closing full client checks, immediate created-client checks and
per-action native/PID/topology guards. Runtime fit must be observed; command
counts alone do not establish that the operation fits its resource limits.

### Optional owned-command resource evidence

`decision_session.bounded_command(..., resource_telemetry=True)` records resources for its own child without changing the command deadline, output limits or process-group cleanup. The default remains `False` and retains the existing return and record shape.

The opt-in record binds the PID and start ticks, samples bounded `/proc` CPU, RSS, high-water RSS and limits at most once per second, and retains the actual native return code. A negative return identifies a signal; its cause remains unknown. Missing, changed, partial or capped observations are explicit and never become zero. Samples are limited to 2 MiB and 1,802 entries; they do not prove continuous observation or a full-window peak. Existing enclosing artifact budgets still apply.

`RUSAGE_CHILDREN` deltas cover aggregate reaped children/descendants, never exact
main-only CPU/RSS. Check telemetry completeness and command/cleanup verdicts
separately under the [shared evidence rules](#shared-execution-and-evidence-rules).

### HOST-only retirement bookkeeping diagnosis

`diagnose_retirement_bookkeeping.py` reads an explicitly hashed, complete CLOSED retirement plan and frozen source manifest. It decodes the full 1,000-slot plan once, then measures 1, 10 and 100 repetitions of the original full source guard and full-plan copy/equality bookkeeping. It does not prepare or execute retirement, inspect client namespaces, contact a VM, renew leases or generate traffic. The source must include the tool itself and retain exact file/directory membership without bytecode caches.

Run it with an isolated Linux interpreter and an outer bound of 110 seconds plus owned cleanup: `python3 -I -B SOURCE/rig/diagnose_retirement_bookkeeping.py --source-root SOURCE --manifest SOURCE_PARENT/source-hashes.json --manifest-sha256 SHA --plan CLOSED_PLAN --plan-sha256 PLAN_SHA --out FRESH_PRIVATE_OUTPUT --iterations 1 10 100`. The tool retains the 100-second operation fence, 30-second CPU and 1-GiB address-space ceilings, original owned-child cleanup, 8-MiB artifact and 32-MiB aggregate retention limits. Explicit `--iterations 1` or `--iterations 1 10` uses the same full input rather than a shortened executable plan.

Results retain actual child return/signal, sampled CPU/RSS/limits, incomplete
resource evidence, source/plan closing and completed iteration counts even on
failure. A signal identifies neither its sender nor an older failure's cause.
Synchronous observation may delay timeout detection without extending its
budget; bookkeeping costs are filesystem-specific diagnostic evidence.

### One bounded command

`bounded-command.py` runs one explicitly hashed JSON argv specification through
`decision_session.bounded_command`. Use an isolated Linux interpreter with
`-I -B`, a complete frozen source manifest, the interpreter SHA and a fresh
private output directory. The default spec contains exactly `schema: 1`, an absolute
`argv` array, `timeout`, `stdout_cap`, `stderr_cap`, `aggregate_cap` and the
explicit boolean `resource_telemetry`. No shell command string is accepted.
An optional `cpu_seconds` integer sets the host controller CPU budget from 1
through 300; an omitted field retains the original 75 seconds.


`hard_output` is an optional exact boolean, independent of `cpu_seconds`.
Absent or `false` retains the original backend and call shape. `true` also
requires `python_script` and `controller_output_caps`; these fields are refused
in the default mode. `python_script` is a canonical relative `.py` member of the
frozen manifest. Its observed body/hash/native identity must match that opening.
The child argv must start with the literal resolved, SHA-qualified interpreter
followed immediately by that exact frozen script path. Interpreter flags, `-c`,
`-m`, aliases and nonmember entries are refused; arguments after the script are
unchanged. This correspondence does not attest import resolution or executable
image identity after launch.

`controller_output_caps` has exactly positive integer (not boolean) fields
`command` (C), `result` (R) and `aggregate` (B). C and R cannot exceed the existing
8 MiB per-file bound; `3*C+R <= B` must fit the existing controller reservation.
The extra reservation is not another physical output file. The opt-in publishes
at most these exclusive, immutable roles: `command-spawn-intent.json`,
`command-running.json`, `command.json` (finished), and final `result.json`.
Missing command stages are not invented. Unknown or repeated roles are refused.

The local opt-in publisher writes the bounded codec's exact UTF-8/LF bytes,
reserves the full role slot before encoding/birth, checks returned write counts,
and poisons uncertain/short writes without retrying a tail. It anchors writes
to the directory identity captured immediately after its own creation; replacement
before the first or any later publication is refused. It verifies the directory
FD against that pin and full file native identity/body/SHA/EOF, syncs the
file and directory, and attempts both owned closes independently. Failed
prefixes and occupied files remain; there is no generic Writer, `.tmp`, rewrite
or truncation fallback. Prior sealed attachments are checked before another
publication. `result.json` is born only after the business closing checks; its
own seal is external to its JSON rather than a recursive self-hash. A failure
can leave an incomplete output directory with no final result.

The PIPE backend bounds retained child output to `min(S+E,A)+1` using one shared
detector byte. Adding controller files yields that amount plus `3*C+R`; this
is not a whole-process/filesystem quota. Empty stdin temporary storage, parent
capture, source/runtime reads, codec allocations, unknown failed writes,
catchable outer wall time and descendants that create new sessions still need
their own qualification. CPU remains per process; this change adds no FSIZE,
NOFILE, cgroup or whole-tree hard-wall policy and does not change
`physicalJoint8MiBCap=False`. Windows-skipped POSIX tests provide no Linux
integration or runtime acceptance.

Pass `--source-root SOURCE --source-manifest-sha256 SHA --command-spec SPEC
--command-spec-sha256 SPEC_SHA --runtime-sha256 PYTHON_SHA --out OUTPUT`.
The optional `--cpu-seconds N` argument defaults to 75 and must equal the hashed
spec's `cpu_seconds` (or 75 when absent). Both must be explicit for a larger
budget. The launcher refuses a requested value above its inherited hard CPU
limit, sets its own soft and hard limits to the chosen value, and records the
inherited and actually applied supervisor limits. Child processes initially
inherit this per-process limit; a privileged payload can change its own limits.
It is not an aggregate CPU allowance for a process tree. An explicit payload
wrapper such as `prlimit --cpu=75` still imposes
that lower child limit. A caller choosing 300 must separately pin and verify
the enclosing limit, launcher argument, spec field and payload wrapper.
The launcher does not interpret arbitrary argv wrappers or claim their actual
limits from the spec; requested resource telemetry retains native child limits.

Command limits remain at most 1,800 seconds, 300 CPU seconds, 1 GiB address
space, 8 MiB stdout and 16 KiB stderr, with 32 MiB total artifact reservation.
Allow the original 1,830-second outer fence plus owned cleanup. Source, spec,
interpreter and retained output checks are attempted independently on failure.
Unavailable opening identities stay unknown. Requested but incomplete resource
observations cannot produce a complete launcher result. Raw output is retained
without interpreting JSON, stderr notices or the command's business outcome.


### Explicit address-only alignment of owned ordinary client fixtures

`align_fixture_addresses.py` is a separate maintenance command for a closed
IPv4 permutation after genuine current-boot DHCP ACKs. It keeps namespaces,
veth devices, MACs, IPv6 and bridge membership. It does not call the retirement
creator/deleter or accept traffic. The existing retirement backup-kit contract
remains unchanged; this command captures a fresh independent console receipt
and verifies a private gzip configuration backup with the ordinary verifier.

Run from a sealed source tree as Linux root. Supply `--profile`,
`--source-manifest-sha256`, `--wire-clients` and its SHA256,
`--historical-wire` and its SHA256, `--affected-indices` (sorted comma-separated
indices), `--maintenance` and a new private `--out`. The default captures a
read-only full-1,000-fixture plan; it does not change fixture addresses.
Execution additionally requires `--execute --plan PATH --plan-sha256 SHA`.
All current ACKs/leases, the old full MAC/IP identity oracle, current 500/1,000
kernel correspondence, source/native pins, target lease, QEMU epoch, idle
jobs and ownership must still match. A historical wire boot never authenticates
the current boot. No WAN or router configuration is written.

Execution preserves exact old marker bytes, marks affected fixtures non-ready,
removes every admitted old IPv4 address before adding any new address, then
restores only each captured plain static default route after its new address.
The sole-address deletion removes that default; address addition does not
restore it. Each route restoration has its own durable intent and strict
full-row verification. Ready markers follow strict new kernel identity checks. The
phase journal is durable before each action. Unknown route/address shapes,
multihoming, explicit default preferred sources, ownership drift, command
uncertainty or partial publication stop the operation. There is no automatic
rollback, retry, unknown-object adoption or namespace/veth recreation. Retain
the journal and non-ready markers after interruption. Full original command
ledgers are retained in bounded chunks with ordered-byte/count/hash checks;
partial retention is explicit and cannot qualify the operation. A completed operation
also requires full source/owned-child closing; forwarding remains a separate
original check.

After a closed attempt has published every admitted ready marker but failed its
final evidence census, `--verify-completed` can collect a separate read-only
completion proof. Supply the same identity inputs plus `--plan PATH
--plan-sha256 SHA`, where PATH is the actual execution's saved `before.json`,
not an earlier planning capture. Also supply each exact retained lineage input
and its SHA256: `--marker-proof`, `--prior-result` and
`--previous-source-manifest`. The failed result must bind that saved-before
hash and all admitted published indices; the marker proof must bind the same
QEMU epoch and all 1,000 client plus three bridge marker files. Source changes
are limited to the explicitly checked CLI/test successor. This mode is mutually
exclusive with `--execute`. It never calls address, route or marker mutators,
rewrites an old failed result, resumes a partial operation or accepts traffic.
It must independently verify all current clients, protected native objects,
IPv6, routes, peer/source correspondence and owned-child closing. The current
completion result and prior failed result retain their separate meanings.

The operation retains the 1,800-second absolute deadline, 1-GiB address-space
ceiling and 2-GiB HOST available-memory floor. Only this command's owned HOST
reader uses a fixed 48-MiB aggregate raw-evidence budget; the shared reader's
32-MiB default, individual read/stderr limits, cleanup and deadline behavior
remain unchanged. The journal retains its separate 8-MiB artifact and 32-MiB
aggregate limits. All evidence must fit these hard bounds; larger or incomplete
inventories refuse rather than truncate or discard records. CPU defaults to 75 seconds; only the existing explicit
`--cpu-seconds 300` alternative is accepted with a matching enclosing bound.
This is per-controller CPU, not aggregate process-tree accounting.
