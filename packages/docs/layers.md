# Layer rules

`node scripts/check-layering.mjs` enforces the tables in this document. Changes to limits, paths or edges must update the corresponding regression and mutation tests.

References use `packages/docs/layers.md#table:edges` or `#anchor:refusals`.

<!-- anchor:counting-lines -->
For ucode, count executable physical lines, including multiline literal contents. Blank lines and proven comments do not count. JavaScript and TypeScript use physical lines. A lexer ambiguity must fail or count conservatively.

<!-- anchor:api-independence -->
API modules wrap individual OpenWrt primitives and return facts or explicit errors. They do not coordinate another API module or select a business policy; controllers do that.

<!-- anchor:api-answers -->
Unread state is explicit, never converted to an empty successful read. Per-operation failures carry their errno/reason. Callers must preserve completeness and audit progress.

<!-- anchor:legacy-files -->
Only the explicit compatibility path patterns below are classified as legacy. New runtime code belongs in a named layer.

<!-- anchor:unrecognised-files -->
Every shipped ucode path must match one classification. An unmatched path is refused, not silently skipped.

<!-- anchor:overrun-declaration -->
An over-ceiling ucode file must declare one coherent group in its header with a specific reason that splitting would obscure that operation. The checker validates the declaration; JavaScript requires a split or a bounded exception.

<!-- anchor:absent-pairs -->
An edge absent from the table is refused. Allowed edges do not exempt feature scoping.

<!-- anchor:feature-scoping -->
Controllers, views and runtimes can import within their own feature only. Features communicate through ubus rather than importing one another’s controllers.

<!-- anchor:no-feature-files -->
Shared modules, fakes/probes and the rpcd view have no feature name. Their imports still obey the edge table.

<!-- anchor:shared-ctl -->
Shared controllers coordinate reusable operations such as guarded writes. They contain no feature-specific policy.

<!-- anchor:refusals -->
The gate rejects forbidden imports, shell/process I/O outside API wrappers, runtime work at module scope, unbounded exceptions, unsupported source syntax and direct built-in access that hides from the layer graph. Test doubles must attach through the API seam.

<!-- anchor:own-double -->
A probe may use the registered fake for its API seam. A local double must explicitly describe its narrow purpose; it cannot silently substitute for the shared fake.

<!-- anchor:loadfile -->
Only the paths in the loadfile table may execute a source file dynamically. All other modules use statically checkable imports.

## layers

<!-- table:layers -->
| layer | path | ceiling | why |
|---|---|---|---|
| lib | `bm/lib/` (+ `bm/version.uc`, named exception below) | 200 | Pure values and helpers |
| api | `bm/api/` | 300 | OpenWrt primitives and I/O |
| model | `bm/model/` (shared) and `bm/<feature>/model/` | 500 | Pure decisions over data |
| ctl | `bm/<feature>/ctl/` | 700 | Coordinate reads, models and writes |
| view | `bm/<feature>/view/`, `packages/*/files/usr/share/rpcd/ucode/*.uc` | see "View ceiling by basename" | Decode and render calls |
| runtime | `bm/<feature>/runtime/` + `/usr/share/bm/*d.uc` (§1.1's second runtime path: the daemon entry point) | 150 | Bootstrap and event loop |
| fakes | `packages/ci/fakes/` | 450 | Stateful test doubles |
| probes | `packages/ci/probes/` | none | Executable behaviour checks |
| stubs | `packages/ci/stubs/` | none | Inert import placeholders |
| legacy | `packages/*/files/usr/share/ucode/bm/*.uc` (flat), `bm/*/*.uc` (per-feature flat, no layer subdirectory) | none | Explicit compatibility paths |
| view-js | `packages/luci-app-bm/htdocs/**/*.js` | 600 | LuCI session and navigation host |
| ui-ts | `packages/bm-ui/src/**/*.{ts,tsx}` (tests and `src/test/` aside) | 400 | React application source |
| ui-copied | `packages/bm-ui/src/components/ui/**`, `packages/bm-ui/src/lib/utils.ts` | none | Copied component primitives |
| ui-gen | `packages/bm-ui/src/**/*.gen.ts` | 600 | Generated browser contract |

## view-ceilings

<!-- table:view-ceilings -->
| pattern | ceiling | why |
|---|---|---|
| `cli_print.uc` | 400 | print helpers only, no dispatch - grouped with the ubus/print files, not with `cli_*.uc` |
| `ubus*.uc` | 400 | generated method table + the binder that imports each controller itself, so the generated file loads cleanly whether or not a controller exists yet [F29] |
| `methods_gen.uc` | 600 | pure data table with no imports, emitted by `scripts/gen-contract.mjs` (§1.3); 600 and not the 400 of the files that decode or print, because it grows one line per ARGUMENT and has no seam a hand could split along - `bm.wanbind`'s 29 methods, four of them carrying 12 to 17 typed arguments, are 420 code lines of one generated table (T64), and the header declaration that would otherwise carry it may not be generated |
| `cli.uc` | 600 | verb dispatch; `bmctl.uc` is 688 lines today (`packages/bm-agent/files/usr/share/bm/bmctl.uc`), so the agent's `cli.uc` needs the same room wanbind's does |
| `cli_*.uc` | 600 | verb bodies split by subcommand; `bmwan.uc` WAS 2177 lines of verb bodies (`packages/bm-wanbind/files/usr/share/bm/bmwan.uc`), the reason T64 split the wanbind view into six files [U9] |

## paths

<!-- table:paths -->
| pattern | layer | why |
|---|---|---|
| `packages/*/files/usr/share/ucode/bm/version.uc` | lib | |
| `packages/*/files/usr/share/ucode/bm/lib/**/*.uc` | lib | |
| `packages/*/files/usr/share/ucode/bm/api/**/*.uc` | api | |
| `packages/*/files/usr/share/ucode/bm/model/**/*.uc` | model | |
| `packages/*/files/usr/share/ucode/bm/*/model/**/*.uc` | model | |
| `packages/*/files/usr/share/ucode/bm/ctl/**/*.uc` | ctl | |
| `packages/*/files/usr/share/ucode/bm/*/ctl/**/*.uc` | ctl | |
| `packages/*/files/usr/share/ucode/bm/*/view/**/*.uc` | view | |
| `packages/*/files/usr/share/ucode/bm/*/runtime/**/*.uc` | runtime | |
| `packages/*/files/usr/share/bm/*d.uc` | runtime | |
| `packages/*/files/usr/share/rpcd/ucode/*.uc` | view | |
| `packages/ci/fakes/**/*.uc` | fakes | |
| `packages/ci/probes/**/*.uc` | probes | |
| `packages/ci/stubs/**/*.uc` | stubs | |
| `packages/bm-agent/files/usr/share/bm/bmctl.uc` | legacy | |
| `packages/bm-wanbind/files/usr/share/bm/bmwan.uc` | legacy | |
| `packages/bm-pppoe-pool/files/usr/share/bm/bmpppoe.uc` | legacy | |
| `packages/bm-agent/files/usr/share/bm/migrations/*.uc` | legacy | |
| `packages/luci-app-bm/htdocs/**/*.js` | view-js | |
| `packages/bm-ui/src/components/ui/**/*.tsx` | ui-copied | |
| `packages/bm-ui/src/components/ui/**/*.ts` | ui-copied | |
| `packages/bm-ui/src/lib/utils.ts` | ui-copied | |
| `packages/bm-ui/src/**/*.gen.ts` | ui-gen | |
| `packages/bm-ui/src/**/*.ts` | ui-ts | |
| `packages/bm-ui/src/**/*.tsx` | ui-ts | |

## edges

<!-- table:edges -->
| from | to | allowed | why |
|---|---|---|---|
| runtime | view | yes | |
| runtime | ctl | yes | |
| runtime | api | yes | |
| runtime | model | yes | |
| runtime | lib | yes | |
| runtime | runtime | yes | |
| view | ctl | yes | |
| view | model | yes | |
| view | lib | yes | |
| view | view | yes | |
| view | api | no | |
| ctl | api | yes | |
| ctl | model | yes | |
| ctl | lib | yes | |
| ctl | ctl | yes | |
| model | model | yes | |
| model | lib | yes | |
| model | api | no | |
| api | api | yes | |
| api | lib | yes | |
| api | model | no | |
| lib | lib | yes | |
| fakes | fakes | yes | |
| probes | fakes | yes | |
| probes | api | yes | |
| probes | model | yes | |
| probes | ctl | yes | |
| probes | view | yes | |
| probes | runtime | yes | |
| probes | lib | yes | |
| probes | probes | yes | |

## loadfile

<!-- table:loadfile -->
| path | why |
|---|---|
| `packages/bm-agent/files/usr/share/ucode/bm/api/bm_tree.uc` | Load numbered migration scripts through the API seam. |
| `packages/ci/probes/view/status.uc` | Execute the rpcd top-level return in the probe. |

## allowlist

There are no accepted exceptions. A new exception requires a bounded count, a reason and a retirement identifier; unreadable files cannot be exempted.

<!-- allowlist-rows: 0 -->
<!-- table:allowlist -->
| path | rule | why | retire-by |
|---|---|---|---|
