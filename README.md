# Bored Manager — OpenWRT

This repository contains the OpenWRT module for
[Bored Manager](https://github.com/FireStarsSoft/Bored-Manager) and its companion
router packages. The desktop module uses the app's existing SSH connection.
The router packages also work independently through their CLIs and the React
UI embedded in **LuCI → Services → Bored Manager**.

The current source versions are module **3.7.2** and router packages **3.0.0**.
Source versions describe this checkout; they do not establish that a release
has been published or that target-load acceptance is complete.

## Documentation

| Need | Read |
|---|---|
| Install and use the desktop module | [Module guide](openwrt/README.md) |
| Understand router packages and configuration ownership | [Package guide](packages/README.md) |
| Diagnose, upgrade or restore a router | [Runbook](packages/docs/runbook.md) |
| Change the implementation | [Architecture](packages/docs/architecture.md), [layer rules](packages/docs/layers.md) |
| Change ubus arguments, replies, paging or permissions | [Contract format](packages/contract/README.md), [generated object references](packages/docs/contract/) |
| Find a ucode export | [Generated API index](packages/docs/api.md) |
| Run probes, UI checks or mutation tests | [CI guide](packages/ci/README.md) |
| Measure an isolated router or VM | [Rig reference](rig/README.md) |
| Review version history and upgrade cases | [Module changelog](openwrt/CHANGELOG.md), [package changelog](packages/CHANGELOG.md) |

The support target is **500 logical WANs and 1,000 managed LAN client IPv4
addresses simultaneously across the router**, counting a shared WAN once.
Capacity estimates and warnings do not certify a hardware profile. Missing or
incomplete readings remain unknown. The current default backend is ucode;
the retained optional native artifact is subject to explicit compatibility
checks, with automatic qualification disabled. See the
[qualification limits](openwrt/README.md#router-wide-support-target).

## Installing

In Bored Manager, open **Settings → Modules** and install **OpenWRT** from the
catalog, the repository `FireStarsSoft/Bored-Manager-OpenWRT`, a release ZIP URL
or a local ZIP. Published archives are attached to
[module releases](https://github.com/FireStarsSoft/Bored-Manager-OpenWRT/releases).
The module installs disabled; enable it on the same page.

Module 3.7.0 or newer requires Bored Manager **0.8.0** and an **apk-based OpenWrt 25.12
or newer** router. Its management methods require router packages **2.6.0 or
newer**. The current 3.0.0 package API requires module **3.7.0 or newer**.
The [module guide](openwrt/README.md#requirements) explains feature requirements,
readiness refusals and package installation. **Check for updates** on the
Modules page enables the module's Update action when a newer release exists.

## Repository layout

```text
openwrt/            desktop module; this directory becomes the release ZIP
  module.json       manifest, minimum app version and declared surfaces
  main/             TypeScript runtime, collectors and router API clients
  ui/               JSON page/widget specifications rendered by the app
packages/           router daemons, optional native companion and LuCI/React UI
  contract/         authoritative ubus schemas and compatibility baselines
  docs/             architecture, runbook and generated API/contract references
  ci/               stubs, stateful fakes, real-ucode probes and UI fixtures
  compat/           separately pinned firmware compatibility artifacts
rig/                isolated target preparation, measurements and owned cleanup
shared/             pinned copy of the app's shared SDK
vendor/             pinned module compiler and local host shims
scripts/            validation, generation, packaging and SDK synchronization
tests/              desktop-module and tooling tests
.github/workflows/  checks, SDK builds and separately triggered releases
sdk.lock.json       app revision and hashes for the vendored SDK
```

`openwrt/` is hashed byte for byte by the app installer. Keep its contents
limited to the module; `.gitattributes` pins LF. Folder barrels and import
direction are enforced by `npm run size`; the module's
[code map](openwrt/README.md#code-map) explains the boundaries.

## Development and validation

Use the repository root for these commands:

```sh
npm ci
npm run check
```

`package.json` defines the aggregate check sequence. It includes SDK drift,
contract verification, layer/documentation/acceptance checks, API indexing,
mutation-gate checks, type checks, module and UI tests, UI bundle verification,
specs, package checks and module compilation. A passing local aggregate does
not substitute for SDK builds, real-ucode probes or router acceptance.

| Command | Purpose |
|---|---|
| `npm run ui:dev` | Vite development UI with the local mock router |
| `npm run ui:build` / `npm run ui:check` | Build or verify the committed router UI bundle |
| `npm run contract:gen` / `npm run contract:check` | Generate or verify derived contracts, clients and ACL |
| `npm run api:docs` / `npm run api:check` | Generate or verify the source-header export index |
| `npm run docs` | Check source citations; it does not verify their meaning |
| `npm run packages:ucode` | Run the Linux compiler/load/probe check |
| `npm run pack` | Build `dist/openwrt-<version>.zip` and its checksum |
| `npm run pack:packages -- <dir>` | Build a package manifest and offline bundle from APKs |
| `npm run sdk:check` | Verify the vendored SDK offline |
| `npm run sdk:drift` | Compare the pin with the app's current main branch online |

Start local Vitest work with one worker on constrained hosts. Mutation runs
need their own source copy, cache and scratch directory; never mutate a
candidate being measured. Freeze measured inputs with `rig/freeze-source.mjs`
and follow the [rig execution rules](rig/README.md#shared-execution-and-evidence-rules).

`shared/` and the compiler files in `vendor/` are pinned copies. Fix SDK source
in the app repository, then update the pin with
`node scripts/sync-sdk.mjs --ref <tag>` and rerun the checks. Only
`vendor/store.ts` and `vendor/modules-host.ts` are local compiler host shims.

## Publishing

Publication is a separate operation from implementation and verification.
The module and router packages version independently:

| Artifact | Version source | Tag |
|---|---|---|
| Desktop module | `openwrt/module.json` | `v<version>` |
| Router package set | `packages/version.json` | `pkg-v<release>` |

For a router-package release, update the matching Makefiles/version sources,
document changes in `packages/CHANGELOG.md` and run the required checks and SDK
builds. `packages-release.yml` requires `BM_RELEASE_SECKEY` and verifies the
manifest against shipped public keys before publishing APKs, the manifest,
signature and offline bundle. See [release keys](packages/bm-agent/files/usr/share/bm/keys/README.md).

Before publishing a module, publish and verify its matching router-package
release, then pin the published manifest with
`npm run pin:packages -- --release <package-release>` and run `npm run pin:check`.
A local candidate manifest does not prove that public assets exist. Update the
module changelog, run `npm run check` and `npm run pack`, and publish the matching
module tag. Attach exactly one module ZIP: the app refuses ambiguous archives.
Update the app's
[catalog entry](https://github.com/FireStarsSoft/Bored-Manager/blob/main/registry/modules.json)
with the release URL, version, checksum and review metadata.

## Contributing and licence

The app's [module rules](https://github.com/FireStarsSoft/Bored-Manager/blob/main/docs/MODULE-RULESET.md),
[SDK guide](https://github.com/FireStarsSoft/Bored-Manager/blob/main/docs/MODULES.md)
and [repository guide](https://github.com/FireStarsSoft/Bored-Manager/blob/main/docs/MODULE-REPO.md)
define lifecycle, specification and distribution requirements. Keep public
product instructions here; keep credentials, private profiles, run evidence
and project progress logs outside the repository.

Apache-2.0. See [LICENSE](LICENSE).
