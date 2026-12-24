# Stubs, probes and UI checks

This directory contains the test inputs used by the repository's package and
router-UI checks. Run commands from the repository root. These checks exercise
source and controlled test doubles; real router I/O, packet delivery, load and
endurance need the separate [rig](../../rig/README.md).

| Layer | What it establishes | What it does not establish |
|---|---|---|
| Static package/contract/layer checks | Declared versions, imports, generated outputs and structural rules agree | Runtime behavior |
| Real-ucode load/compile checks | Code loads or compiles on the pinned interpreter with the supplied imports | Real ubus/UCI/netlink behavior |
| Stateful probes and unit/UI tests | Assertions about the exercised source paths and fixtures | Hardware, traffic or sustained-load acceptance |
| Mutation tests | A named assertion detects the planted change | All possible faults or unexercised branches |
| `acceptance.json` validation | Required checks have valid identifiers and referenced automated paths | A router check has passed |

## Real ucode and import stubs

On Linux, `sh scripts/check-ucode.sh` builds the pinned host interpreter,
loads modules, compiles entry points, syntax-checks shell scripts and runs the
probes below. It needs `git`, `cmake`, `build-essential`, `pkg-config` and
`libjson-c-dev` on Debian/Ubuntu. The pin and complete behavior are in
[`scripts/check-ucode.sh`](../../scripts/check-ucode.sh).

There are two pins. The OpenWrt 25.12 images ship one ucode and the package feed
of the same release serves a newer one, which reads a pattern differently on a
text with a line break in it. `UCODE_ENGINE=image` (the default) or `feed`
chooses; each needs a `UCODE_WORK` of its own, and a folder built for the other
engine is refused. CI runs the whole check on both and the mutation tests on the
image's. A shipped file that uses a pattern imports `matchText as match`,
`replaceText as replace` or `splitText as split` from `bm.lib.pattern`, and
`npm run layering` refuses one that does not.

`stubs/` provides inert ucode modules for imports normally supplied by OpenWrt
C modules. They allow loading without a live ubus/UCI installation and prevent
those reads from changing the developer's machine. A stub is an import seam,
not an OpenWrt specification: adding an export does not prove the real module
provides it. Check the pinned upstream API when changing these files.

Do not run two `check-ucode.sh` jobs at once. `UCODE_WORK` must be a writable
Linux path, including under WSL; a Windows drive path is refused. Independent
candidate and mutation work needs separate source, work, cache and output
directories. On Windows, `teeth.mjs` uses the default WSL distribution unless
`UCODE_WSL_DISTRO` selects one explicitly.

## `probes/`

Probes execute the real daemon modules against explicit fakes. `fakes/` holds
stateful implementations such as UCI storage, a seeded filesystem and a kernel
rule/route model; these are separate from inert import stubs. A probe can prove
a derivation, refusal, write/readback or controller path it actually asserts.
It cannot establish that real netifd, dnsmasq or the kernel behaves like the fake.

The runner discovers probes recursively under `probes/`. Each successful probe
must finish with `bm-probe-ok`; exit status alone is insufficient because an
uncaught ucode exception can exit zero. Run one probe with:

```sh
sh scripts/check-ucode.sh --probe packages/ci/probes/<file>.uc --show-assertions
```

This skips the full module/entry-point pass and therefore does not establish a
full gate pass. `--show-assertions` exposes the named passing assertions used by
the mutation runner before it plants a change.

Probe fixture output is also used for contract compatibility. The authoritative
JSON format, immutable compatibility floors and generated outputs are described
in [the contract guide](../contract/README.md).

## The teeth matrix

`packages/ci/teeth/*.json` defines the mutations. A case contains
`{ label, file, find, replace, probe, expect }`. The runner validates the clean
assertion, plants the change, requires the expected failure on three runs and
restores the source on exit. Run it in a fixed, separate source copy: restoration
is not a substitute for isolating a measured candidate.

| Command | Scope |
|---|---|
| `npm run teeth:check` | Validate case definitions without executing mutations |
| `npm run teeth:gates` | Run gate-script mutations; also included in `npm run check` |
| `npm run teeth` | Run the selected/full matrix, including real ucode and Vitest cases |
| `npm run acceptance:check` | Validate `acceptance.json`; record actual outcomes externally |
| `npm run api:coverage:check` | Verify the generated export-to-reference census |

The package CI workflow runs every case in its `teeth` job, split by `--kinds`
value (`ucode`, `vitest`, `gate`) and, within a kind, by `--shard I/N`. A shard
takes every Nth case of the list sorted by probe, so the shards of a kind hold
the same number of cases, give or take one, and share each slow probe between
them. A shard with nothing to run fails. `tests/unit/teeth-shards.test.ts` reads
the workflow and the case files and fails when a case belongs to no job or to
two, so a new case file needs no workflow change and a new kind does. To run one
shard: `node scripts/teeth.mjs --kinds gate --shard 2/60`. The package build does
not wait for the `teeth` job; a package release does.

Record failed results and source identity. A passing subset does not replace a
complete required run. A mutation whose `file` equals `probe` tests the test's
own assertion rather than production behavior; keep that limitation explicit.

| Probe path | Runner | `expect` identifies |
|---|---|---|
| `packages/ci/probes/*.uc`, including nested paths | `check-ucode.sh --probe` | The `WRONG <expect>:` assertion |
| `tests/unit/*.test.ts` | Vitest JSON reporter | Exactly one test name in that file |
| `scripts/*.mjs` | The gate script | A substring of a printed `FAIL` line |

`api:coverage` regenerates `fixtures/api-coverage.json` and returns failure
while uncovered exports remain. A static reference in this census does not
prove an assertion executed. `acceptance.json` retains hardware requirements;
record firmware, architecture, package hashes, commands and missing conditions
in external evidence rather than marking the schema itself as a passed run.

## `ui/`

The router UI is the Vite/React app in `packages/bm-ui`, embedded in LuCI
Services. Its local mock and static readers serve different checks:

| File | Purpose |
|---|---|
| `program.mjs` | TypeScript program using `tsconfig.ui.json`; excludes test-only references |
| `usage.mjs` | Resolves generated-client usage for contract/ACL checks, including aliases and destructuring; unresolved computed access is reported |
| `i18n-keys.mjs` | Extracts literal `t()`/`N_()` keys for the Vietnamese catalogue check |
| `fake-rpc.mjs` | JSON-RPC/session/ACL behavior for the mock router; validates answers against the method's contract |
| `mock-answers.mjs` and `mock-*.mjs` | Per-router state and method answers for daemon, guard, maintenance and service-status fixtures |
| `mock-router.mjs` | Vite plugin serving `/ubus` for UI development and preview |
| `confirm-props.test.mjs` | Compile-time check that confirmations include a consequence sentence |
| `*.test.mjs` | Node tests for the readers, mock router and UI gate |

`fake-rpc.mjs` implements the relevant uhttpd error shapes, rpcd idle expiry and
generated ACL for every mock login. The null session can query access/sign in;
normal sessions expire after five idle minutes. This deliberately exercises
ACL grants even for the mock root login. It still remains a controlled model,
not a substitute for real authentication or transport acceptance.

Run `npm run ui:dev` or `npm run ui:preview` and choose
`?scenario=default|stopped|5000|refusals|slow|expired`. The scenarios cover absent
daemons with `bm.status` still available, large paged data, mutation refusals,
transport timeout and short-lived sessions. The `5000` fixture checks rendering
and pagination beyond the support target; it does not qualify 5,000 real WANs.
The Services fixture uses the real LuCI host view with a fake session. A
standalone development page accepts `root` / `mock`; production has no separate
Bored Manager sign-in and uses the LuCI session bridge.

`npm run ui:test` uses `vitest.ui.config.ts` for these Node tests and the React
component/page tests in jsdom. `npm test` uses the separate module/tooling
configuration. Both run in `npm run check`, followed by `npm run ui:check`.
Start constrained local Vitest runs with one worker, for example
`npm run ui:test -- --maxWorkers=1`.

Keep current UI keys in `packages/bm-ui/src/i18n/vi.json` and refresh extracted
keys with `npm run ui:i18n`. The generated client, ACL and vocabulary come from
`packages/contract/*.json`; edit the source schema and regenerate together.
