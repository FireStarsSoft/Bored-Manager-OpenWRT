# The contract

`packages/contract/*.json` is the authoritative ubus method/vocabulary schema.
Edit it once, run `scripts/gen-contract.mjs`, then check the derived files with
`scripts/check-contract.mjs`; generated outputs are never edited separately.

| Derived output | Source |
|---|---|
| `packages/docs/contract/*.md` and installed `contract/<object>.json` | Whole object contract |
| `openwrt/main/agent/contract/*.gen.ts` | Arguments, replies, records, conditions, enums and paging/guard API floors |
| Feature `view/methods_gen.uc` | Arguments, access, controller, paging and guard |
| `packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json` | `ui` and `access`; description comes from `ACL_DESCRIPTION` |
| `packages/bm-ui/src/api/client.gen.ts` | Typed functions for `ui:true`, plus `ARGS`, `PAGING`, `GUARD` and `SINCE` |
| `packages/bm-ui/src/i18n/vocab.gen.ts` | Enum labels |

The router UI, CLI (`bmctl`/`bmwan`/`bmpppoe`) and desktop app share this schema. Gates reject generated
output drift and declarations that disagree with the method surface.

## Files

| File | Owner / purpose |
|---|---|
| `bm.agent.json`, `bm.wanbind.json`, `bm.pppoe.json` | Hand-maintained daemon contracts; methods bind generated view tables to controller exports |
| `bm.status.json` | Hand-maintained contract for the `bm_status.uc` rpcd object shipped by `bm-ui`; it publishes directly without a daemon table |
| `enums.json` | Frozen request/reply vocabularies and citations |
| `baseline/2.5.0-replies.json` | Frozen reply-key compatibility floor, originally recorded from 2.5.0 handlers; source-derived additions are explicitly marked `handTranscribed` |
| `baseline/2.5.0-cli.json` | Probe-recorded `bmctl version --json` and `bmctl info --json` shapes |
| `gen.json` | Enabled emitters, cutover and explicitly retired methods |

Use tabs, LF, one key per line and no trailing whitespace, matching generated
`packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json`. JSON has no comments;
explanations belong in `note`, which only the documentation emitter renders.

## What a contract file states, and what it does not

It states the checked current method surface, not a speculative implementation.
`args`, `reply`, `paging`, filter fields and sort keys must describe what the
method actually accepts or emits. Add a declaration with the implementation
that makes it true, and revise the contract version as described below.

The immutable2.5.0 recordings are compatibility floors, not the current schema.
`guard`/`guardSince` record the closed arming policy and protocol API floor;
per-method paging/filter/sort declarations are already part of the contracts.
Keep unknown or unimplemented behavior out of machine-readable declarations.

## The file, top to bottom

Key order is fixed and is part of the format, because T03 emits deterministically
and T04 diffs the emission byte for byte. A file whose keys are in another order
is a file whose diff nobody can read.

| # | Key | Type | Meaning |
|---|---|---|---|
| 1 | `object` | string | the ubus object name: `bm.agent`, `bm.wanbind`, `bm.pppoe`, `bm.status` (T74) |
| 2 | `apiVersion` | int | the protocol version served by this object; generated object docs and the checked version sources state its current value |
| 3 | `contractRev` | int | Served-surface revision, starting at1. Bump for a method/argument/reply-key/type/record change; not for `ui`, `app`, `access` or notes alone. `info` reports it, distinguishing daemons sharing one apiVersion |
| 4 | `feature` | string | the package that ships the object: `bm-agent`, `bm-wanbind`, `bm-pppoe-pool` - or, for `bm.status` (T74), `bm-ui` since T75 (`luci-app-bm` before), the package whose own `files/usr/share/rpcd/ucode/bm_status.uc` publishes it directly, no daemon involved. It is the package directory name, not the `bm/<feature>/` path segment of §1.1 (`wanbind`, `pppoe`, `agent`) - the emitters need to know which Makefile installs the thing |
| 5 | `citedFiles` | object | basename → repo-relative path, for every file the `note` fields below cite by bare basename. Alphabetical by basename. See "`citedFiles`" below | 
| 6 | `methods` | object | method name → the method object below, **in the order the daemon's method table declares them** |
| 7 | `records` | object | optional (T70). Record name → the record object below (see "`records`"), in whatever order groups them for a reader - not gated on being alphabetical, unlike `enums` |
| 8 | `enums` | object | the vocabularies this object's replies use: name → member array, copied verbatim from `enums.json`. Alphabetical by name |

`apiVersion` moves when an argument set changes (an added
optional key included: `ubus.c:1489-1501` refuses the whole call), a reply key
changes meaning or type, or a method is removed. Adding a method or adding reply
keys moves `contractRev` alone.

**Rebase and bump again when another change lands first.** Two independent
method changes must not ship the same `contractRev`. Coordinate contract edits;
revision numbers describe the served surface, not concurrent tasks.
### `citedFiles`

Map every bare basename cited by a `note` to its repo-relative path, sorted by
basename. `emitDocs` renders the map once so `scripts/check-docs.mjs` resolves
citations from the document itself, never by guessing from a tree-wide index.

`validateContract` requires the value to end in `/<basename>`. `npm run docs`
opens every path and checks cited line numbers. Review this explicit mapping
when files move; an inferred unique filename is not a substitute for a declared
citation. Methods follow daemon table order, enums are alphabetical, and records
may be grouped for readers; `emitRepliesTs` sorts its record output itself.

## A method

| # | Key | Type | Present |
|---|---|---|---|
| 1 | `access` | `"read"` \| `"write"` \| `"none"` | always |
| 2 | `since` | int | always |
| 3 | `ui` | bool | always; retired `luci`/`luciName` are refused |
| 4 | `app` | bool | always |
| 5 | `guard` | `"never"` \| `"arm"` | always |
| 6 | `guardSince` | int | if and only if `guard` is `"arm"` |
| 7 | `args` | object | always, `{}` when the template is empty |
| 8 | `required` | string[] | always, `[]` when the handler refuses on no absent key |
| 9 | `requiredOneOf` | string[][] | always, `[]` when there is no such choice |
| 10 | `when` | object | only when the method carries at least one conditional requirement or exclusion (below) |
| 11 | `paging` | object | only when the method answers a list (below) |
| 12 | `reply` | object | always |
| 13 | `controller` | string | always |
| 14 | `note` | string | optional |

### `access`

The generated ACL bucket for a method when `ui:true`; `ui` determines whether
it is granted. `access` is not a statement that the handler mutates state:
`bind_check`, `instance_check`, `pool_check` and `update_check` are nonmutating
but use the write bucket because they gate Save. `access:"none"` implies
`ui:false`. Check8 in `scripts/check-contract.mjs` compares ACL/client usage
against actual router-UI references.

The no-grant methods are `bm.wanbind lease/reload`, `bm.pppoe pool_create/reload`
and `bm.agent contract/devices/interfaces/selftest/reload`. Hotplug, init, local
CLI or root-file consumers do not justify a browser grant. The generated ACL
follows actual pages, including helper call sites. `selftest` is exposed locally
as `bmctl selftest --json`, not through a browser grant.

#### The part of the ACL this file does not state

`description` comes from `emitAcl`'s `ACL_DESCRIPTION`, not a contract field.
Keep it consistent with `CREDENTIAL:` notes: `bm.pppoe info/sessions` return
account names, and `pool_add/pool_set` accept credentials. Passwords are never
emitted; `cfg.toSpec` uses `hasPassword`. Pages do not render those credentials.

There is no direct `read.uci` grant. The router UI reads configuration through
`bm.status config`, whose fixed section types strip credentials; no contract
field stands in for the removed direct-UCI bucket.

### `since`

The object's apiVersion when the method was introduced, derived from the
history-backed `sinceApi` recording in `since.json`; callers compare with `>=`.
It is not the release version. For example, the original22 `bm.agent` methods
record API3 because it was already3 at their oldest tag. Release history stays
in `since.json`; current notes are in `packages/CHANGELOG.md` and older notes
are on [GitHub Releases](https://github.com/FireStarsSoft/Bored-Manager-OpenWRT/releases).

### `ui` and `app`

- `ui`: current router-UI code references the generated client function, including
  calls through helpers. `emitAcl` and `emitClientTs` emit only these methods;
  check8 uses `packages/ci/ui/usage.mjs` and the TypeScript checker to reconcile
  usage in both directions. No `ui:true` means no client function or rpcd grant.
- `app`: production code under `openwrt/main` actually issues the call. An unused
  wrapper stays `app:false` with a note naming it. Embedded raw `ubus -S call …`
  bootstrap commands count when their replies are parsed, just like wrappers.

The flags identify consumers for parity/ACL checks; neither is permission by
itself. Retired LuCI call-site and unused-grant inventories are not current UI
requirements.

### Names in the router UI's client

Every name is `camelCase(method)` inside the object's namespace, for example
`agent.configList`, `pppoe.poolAdd` and `wanbind.bindCheck`. `validateContract`
rejects collisions within an object and rejects retired `luci`/`luciName`
fields; there is no per-method name override.

### `guard` and `guardSince`

`guard` is the closed policy for arming the commit-confirm guard: `"arm"` on
these15methods and `"never"` on every other method.

| Object | Methods | `guardSince` |
|---|---|---|
| `bm.wanbind` | `bind`, `bind_many`, `unbind`, `unbind_many`, `instance_set`, `instance_delete`, `settings_set` | 4 |
| `bm.pppoe` | `pool_create`, `pool_add`, `pool_set`, `pool_delete`, `settings_set` | 6 |
| `bm.agent` | `config_restore`, `update_apply`, `update_rollback` | 4 |

The `"never"` set includes `tune_set`, `lease`, `reconcile`, `reload`, `flush`,
`pin`, `reassign`, `unassign`, `release`, `action`, `guard_*`, `config_snapshot`,
`config_delete` and all other methods outside the table.

`guardSince` is the object's API at which the string `guard:''` argument is
declared: WANbind3→4/PPPoE5→6 in2.6.0, agent3→4 in3.0.0. The emitter derives
`<SHORT>_GUARD_API` from arming methods carrying that field; it is independent
of `<SHORT>_PAGING_API`. An object with no arming method emits a comment instead
of a guard constant, not an error. Callers must honor the floor: ubus refuses
the whole call for an undeclared argument.

The policy word and argument are distinct. Before the string API, arming
policy could already be recorded while `args` had no such key. The2.5.0
`update_apply/update_rollback` templates instead carried a default-on bool;
the [compatibility decision](#guard-compatibility-decisions) explains its API4
cutover. Conversely, `tune_set` is policy `"never"` but accepts the3.0.0
`guard:''` argument for an explicitly requested guard. Presence of a key alone
does not determine the method's policy.
### `args`

The `method({ … })` template, **transcribed key for key, in template order**. The
type is decided by the literal in the template and by nothing else, because that
literal is what ucode's policy builder turns into a blob type and what ubus
checks an incoming call against before the handler runs:

| Template literal | `args` type | ucode |
|---|---|---|
| `''` | `"string"` | `ucode-src/lib/ubus.c:1742-1800` |
| `0` | `"int"` | same (8/16/64 select a width; the compatibility templates use the default32) |
| `false` | `"bool"` | same |
| `[]` | `"array"` | same |
| `{}` | `"object"` | same |

`ubus_rpc_session` is never in `args`. The daemons add it to every template
themselves and strip it before the handler runs (since T64, `bm.wanbind`'s own
copy of this is `wanbind/view/ubus.uc:114`, `:148`), because LuCI's dispatcher
appends it; the generated method table adds it back the same way (§6a). Putting it in the contract would make it look like an
argument a caller chooses.

A method with an empty template gets `"args": {}`, never a missing key.

### `required` and `requiredOneOf`

**At the ubus protocol level every key in `args` is optional.** The template
declares the shape and the types; nothing in it says a key must be sent, and a
call that omits one arrives at the handler with the key simply absent. What
happens next is the handler's decision, and the three daemons make it three
different ways:

- **it refuses.** `bm.wanbind bind` without `id` answers `{ ok: false, reason:
  "name the binding…" }` (`wanbind/model/bind_plan.uc:339-341`).
- **it treats absence as "leave it as it is".** `bm.agent tune_set` copies only
  the keys the caller actually sent into the allowlist (`agent.uc:255-263`);
  `bm.wanbind instance_set` carries every absent key forward from the standing
  section, which the daemon's own template comment says in as many words
  (`service.uc:7156-7158`).
- **it treats absence as a filter that matches everything.** `bm.wanbind
  bindings` with no `id` lists them all.

So the honest emission is: **every argument optional in the TypeScript**, and
the real requirement recorded here as data.

`required` is the list of keys the handler will not proceed without,
**unconditionally**. `[]` is the common case and is written out rather than
omitted, because "this method requires nothing" and "nobody has looked yet" must
not read the same. Every non-empty entry cites the refusing line in the method's
`note`, prefixed `REQUIRED` so it can be grepped; a requirement nobody read is a
requirement that must not be written down.

`requiredOneOf` is a list of **groups**, each a choice: the handler refuses
unless at least one key of the group is present. `bm.wanbind bind` and
`bind_check` carry `[["ip", "mac"]]` - a binding follows an address or a device
and refuses without either (`service.uc:3588-3589`) - and `bm.pppoe action`
carries `[["sections", "id"]]`, because naming the pool fills the section list
from the pool itself (`pppoe/service.uc:1282-1295, 1313-1314`).

**TypeScript cannot express a choice.** "`ip` or `mac`" is a union of two
interfaces, and generating one would rename the type every call site already
imports; so the emitter leaves both keys optional, says the rule in the
interface's doc comment, and `packages/docs/contract/*.md` states it in prose
under the args table. `required` is the only half the type system carries.

Three things these two arrays deliberately do **not** carry, because they are
conditions rather than key sets. Since O06 (T42) each is written out in the
method's `when` instead - before, with nowhere machine-readable to go, they
lived in the method's `note`:

| Not recorded | Example | Where it lives |
|---|---|---|
| a requirement that depends on the router | `bm.wanbind pin` needs `instance` only when the router has more than one; `instanceFor('')` answers the single instance (`service.uc:870-878`) | `when` |
| a requirement that depends on another argument | `bm.pppoe pool_add` needs `username`/`password` only in mode `multi` (`pppoe/config.uc:1110-1115`) | `when` |
| a **mutual exclusion** | `bm.wanbind bind` refuses `ip` **and** `mac` together (`service.uc:3585-3586`) - `requiredOneOf` says "at least one", never "exactly one" | `when` |

The generator refuses the whole run if `required` or `requiredOneOf` names a key
that is not in that method's `args`: a name that marks nothing would leave the
emitted interface all-optional and the contract reading as though it had been
checked. `when` is refused the same way - see "`when`" below.

### `when`

O06 (T42). A condition `required`/`requiredOneOf` cannot state at all, because
it is not "must this key be present" but "present only under this OTHER
circumstance", or "never together with this other key". Arg name → **one**
condition, from a closed vocabulary of three shapes:

```json
"when": {
	"username": { "requiredIf": { "arg": "mode", "equals": "multi" } },
	"instance": { "requiredIf": { "router": "instances>1" } },
	"ip": { "excludes": ["mac"] }
}
```

- `{ "requiredIf": { "arg": "<other arg>", "equals": <string|int|bool> } }` -
  required only when another argument of the SAME call equals a value
  (`bm.pppoe pool_add`'s `username`/`password`, only in mode `multi`).
- `{ "requiredIf": { "router": "instances>1" } }` - required only under a fact
  about the router itself, not about the call. `"instances>1"` is the only
  router fact in the closed list today (`bm.wanbind pin`/`reassign`/`unassign`/
  `release` all need `instance` only when more than one exists -
  `instanceFor('')` answers the single instance otherwise, `service.uc:870-878`;
  each method's own refusal is `pin` `:1495-1496`, `reassign` `:1668-1669`,
  `unassign` `:1754-1755`, `release` `:1778-1779`).
- `{ "excludes": ["<other arg>", ...] }` - refused if sent together with any
  named arg (`bm.wanbind bind`'s `ip` and `mac`, `service.uc:3585-3586`).

`validateContract` (`scripts/gen-contract.mjs`) refuses the whole run for: a
`when` key, or an arg a condition names, that is not in that method's `args`;
a condition object naming zero or two of `requiredIf`/`excludes` at once; an
`requiredIf.router` outside the closed list; an `excludes` that is empty or
names the arg it hangs off (an arg cannot exclude itself).

`emitDocs` renders one sentence per condition under the args table -
"`username` is required when `mode` is `multi`.", "`instance` is required
when the router has more than one instance.", "`ip` cannot be sent together
with `mac`." - and `emitArgsTs` appends the identical sentence to the args
interface's doc comment, so the two prose surfaces are generated from one
function (`whenSentences`) and can never disagree about what a condition says.

Nothing about `when`'s SHAPE proves a daemon actually enforces the condition
it states - that is what the recording below is for.

### `paging`

Present only when the method answers a list. It records what the daemon does
**today**: the window every request is held to, and the two lists a `filter`
and a `sort` may name.

| # | Key | Type | Meaning |
|---|---|---|---|
| 1 | `rows` | string | the reply key holding the list (`"waiting"`, `"rules"`, `"sessions"`, `"bindings"`) |
| 2 | `default` | int | rows returned when `limit` is absent or 0. Omitted when the daemon does not window at all |
| 3 | `max` | int | the hard cap a caller cannot raise. Omitted with `default` |
| 4 | ~~`legacy`~~ | - | **Retired at 3.0.0 (T84).** It recorded what a request carrying no `limit` key got before the cut-over - a number, or `"unbounded"` for a verb with no window in the 2.5.0 code at all - so that LuCI 2.5.0 and module 3.5.0 kept their exact replies. From 3.0.0 an absent `limit` is the default page like any other window, the key is gone from every file, and `bm/model/paging.uc`'s "no legacy value" road is the only one left |
| 5 | `filterFields` | string[] | added by the task that adds `filter` to `args` |
| 6 | `sortKeys` | string[] | added by the task that adds `sort` to `args` |
| 7 | `pagingSince` | int | the object apiVersion that first declares the paged key set. Added with keys 5 and 6; absent at 2.5.0 |
| 8 | `declaredBefore` | string[] | paging keys (a subset of `offset`/`limit`/`filter`/`sort`) this method has accepted since its own `since`, older than `pagingSince`. Absent everywhere except the three methods below |

`default`/`max` are now stated by every paged verb, `assignments`, `bindings`,
`wans`, `layout` and `bm.pppoe carriers` included. They omitted both while
`legacy: "unbounded"` stood, because the omission WAS the record - those five
took no window at all for a request that named nothing. Their controllers
dropped that road at the cut-over, so the number a caller is held to belongs
here, in the file the generator, the gate and the daemon all read, rather than
in a fallback constant inside `paging.uc`.

A cap on the **input** is not paging. `bind_many`/`unbind_many` refuse more than
200 ids and `bm.pppoe action` refuses more than 500 sections; those are refusals
with a sentence, they window nothing, and they belong in `note`.

`pagingSince` is what the TS emitter turns into `<SHORT>_PAGING_API` - one
constant per object with at least one method that carries `paging.pagingSince`
(`pagingApiConstant` in `scripts/gen-contract.mjs`; T70) - `AGENT_PAGING_API`,
`WANBIND_PAGING_API` and `PPPOE_PAGING_API` today, the constants module 3.6.0
gates every paged call on. Independent of that object's own `<SHORT>_GUARD_API`
- see "guard and guardSince" above.

`declaredBefore` (T70) exists because `pagingSince` states when the WHOLE
paged key set first landed, and for three methods that is not true of every
key in it: `bm.wanbind waiting` and `rules`, and `bm.pppoe sessions`, already
declared part of that set in their 2.5.0 method tables, older than the
`pagingSince: 4`/`6` recorded above them - `waiting { instance, limit, offset,
include_reserved }` and `rules { limit, offset, reasons, collapse }`
(`git show 8378ad0:packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/service.uc:4859`,
`:5019`) and `sessions { id, scope, offset }`
(`git show 8378ad0:packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/service.uc:1474`).
`waiting`/`rules` carry `declaredBefore: ["limit", "offset"]`, `sessions`
carries `declaredBefore: ["offset"]`. A caller (or the module's own
`*_PAGING_API` gate) that refused every one of `offset`/`limit`/`filter`/
`sort` below `pagingSince` would refuse a call one of these routers has always
accepted; instead, a key named in `declaredBefore` is gated by the METHOD's
own `since`, and only the keys it does not name still wait for `pagingSince`.

### `reply`

Reply key → type name, for the union of keys across **every** branch of the
handler, not just the happy one. A method whose refusal branch carries
`{ok, reason}` and whose success branch carries `{ok, id, removed}` has all four.

Order: the success branch's keys in source order first, then keys only another
branch carries, in source order. T04 compares membership and not order, so this
rule is for the person reading the diff and for the generated interfaces.

Where a handler's branches genuinely disagree about a key - `bm.agent
config_restore` carries `dryRun` on the dry-run branch and not on the real one,
`bm.wanbind instance_delete` has one branch out of seven that drops `id` and
`forwardings` and adds `instance` (`wanbind/ctl/instance_set.uc:586-593`) - the key is
still recorded once, and the disagreement goes in `note`. The contract records
the surface; the baseline below records what actually came back.

### The type vocabulary

Five primitives, in `args`, `reply` and `records.*.fields` alike:

`"string"`, `"int"`, `"bool"`, `"array"`, `"object"`

`args` never goes further than that - see "`args` never names a type" below.
`reply` and `records.*.fields` share exactly one wider vocabulary (T70
widened `reply` to match `records` - before that the two differed, and
`records`'s extra forms were refused on a `reply` key; nothing left in this
vocabulary is records-only). On top of the five primitives, either may name:

- **`"double"`** - a fractional number, TS `number` (`PoolRate.rxBps`/`txBps`
  are bytes-per-second and the one place this exists).
- **a trailing `?` on a primitive or on a record name** - "may be `null`"
  (`"int?"`, `"InstanceRange?"`).
- **a primitive ARRAY** - `"string[]"`/`"int[]"`/`"double[]"`/`"bool[]"` - a
  typed list, distinct from the bare `"array"` primitive (which stays the word
  for "a list with nothing more to say about its members").
- **lowercase** - an **enum**, and it must be a key of `enums.json` with
  direction `"reply"` or `"both"` (`"state": "bindingState"`, `"owner":
  "ruleOwner"`). `name[]` is an array of it. The docs emitter renders the
  member list, the TS emitter renders a union, `vocab.gen.ts` renders the
  labels as `N_('…')` catalogue keys. A lowercase type name that is not a registered enum, or
  is one with direction `"request"`, is an error, not a new type.
- **`"enumName|''"`** - the enum's members or the empty string, for a field
  that is one of them until nothing has produced a value yet (`Binding.state`
  is `bindingState` this way: `''` before any pass has reached the row).
- **Uppercase** - a **record**: one row of a list or one nested object
  (`"Binding[]"`, `"Band"`, `"PoolRow[]"`, `"Finding[]"`, `"MainRoute?"`). A
  trailing `[]` means an array of them, a trailing `?` means the value may be
  `null`. Use one where the name carries meaning a reader needs; use
  `"array"`/`"object"` where it does not, and do not invent a record name for
  a shape nobody has written down. A `reply` key naming an Uppercase type an
  object's own `records` block does not define still gets the untyped stub
  below; one it does define gets the real shape - see "`records`" just below.

### `records`

T70. An OPTIONAL top-level key (`bm.wanbind.json`, `bm.pppoe.json` and `bm.agent.json`
carry one; `bm.status.json` does not) naming every record this object's `reply` maps or ITS OWN
fields reference by an Uppercase name - the structure the type vocabulary above
gave none of at 2.5.0. Record name → object. An object that carries this key
gets its own `<slug>.records.gen.ts` holding a real `export
interface` per record; `<slug>.replies.gen.ts` imports the names its own
reply keys use from it (a same-folder import, which `scripts/check-size.mjs`'s
barrel rule allows outright). An object with no `records` key writes no such
file:

```json
"records": {
	"Binding": {
		"builtBy": ["…/direct_plan.uc:250-309 (a pass row)", "…/bind.uc:1068-1116 derivedBindings()"],
		"fields": { "id": "string", "verified": "bool", "instance": "string", "since": "int" },
		"optional": ["instance"],
		"note": "instance exists only on an instance's seated client (source is the instance id)."
	}
}
```

- **`builtBy`** - a non-empty array of citations, one per function that can
  produce a row of this shape: a `file:line` token, then optionally a space
  and a plain-text description (a function name, a parenthetical -
  `"…/bind.uc:1068-1116 derivedBindings()"`). Rendered by both `emitDocs`
  (a `built by:` line) and the TS doc comment through `builtByCitation`,
  which backticks only the `file:line` token and leaves the rest as plain
  text (the WHOLE entry in one backtick span is citation-shaped to
  `scripts/check-docs.mjs` but never matches its anchored citation regex once
  a description follows the line numbers, so it was set aside and never
  actually checked - splitting the span is what lets that gate check it at
  all).
- **`fields`** - a non-empty object, key → type, in the type vocabulary above
  ("The type vocabulary" - `reply` and `records.*.fields` share it exactly).
- **`optional`** - the keys a row may omit; **every key NOT listed here is
  always present** on every row this object can produce - the opposite
  default from a `reply` interface, which is all-optional because the
  contract does not record which branch contributes which key (see "`reply`"
  above). A record has no branches: it is one function's own output shape (or
  a few functions that agree, per `builtBy`), so presence is a fact the
  emitter can state rather than a union it has to hedge.
- **`note`** - optional prose, the same free-text field a method carries.

Two refusals only a `records` block enables (`validateRecords`), both before any emitter runs:

- **a record name referenced - by a field of another record, or by a method's
  `reply` - that this object's `records` does not define.** A dangling
  Uppercase name would be a shape a reader is pointed at and cannot find.
- **a defined record that nothing references**, neither a field nor a `reply`
  key. An unused record is a shape nobody reads, and the rule above already
  says not to invent one nobody has written down.

An object that carries no `records` key at all is unaffected by either rule:
a `reply` key naming an Uppercase type still gets the pre-T70 untyped
`Record<string, unknown>` stub (`emitRepliesTs`), and nothing here is checked
for it. The current daemon objects all define records; `bm.status` does not.

`args` never names a type. Every argument is one of the five literals the
template declares - an enum reaches an argument as a `"string"` the daemon
refuses by name (`bm.pppoe action`, `bm.wanbind when_down`), and `enums.json`
records those with `"direction": "request"` so a form can still be generated from
them.

### `controller`

The dotted controller export, for example `bm.wanbind.ctl.bind.list`.
`view/ubus.uc` imports and binds it; `methods_gen.uc` carries the name as data.

A disabled object's future mapping may use a staging placeholder:

```
"controller": "pending:bm.wanbind.ctl.seats.waiting"
```

`pending:` cannot resolve as a ucode export: dotted imports accept only the
legal module-name characters. The export check is skipped only while
`gen.json.methods` disables that object. Enabling it requires every controller
to be real and present; the checker then refuses any remaining placeholder.
Current `gen.json.methods` enables all three daemon objects.

### `gen.json.methods` is per object (D174)

Supported forms are `false` (none), `true` (all), or an array of exact contract
object names. `methodsEnabledObjects` in `scripts/gen-contract.mjs` validates
the selection; `scripts/check-contract.mjs` uses the same function, so unknown
object/emitter names are refused consistently. Per-object selection allows an
object to remain disabled until its controller exports exist.

### `gen.json.retired` names what left the bus (T84)

`gen.json.cutover` is the 3.0.0 switch that lifts the 2.5.0 reply-surface floor:
before it, a reply key the anchor recorded may not leave the contract. That
alone would not let a whole METHOD go, and turning the three anchor checks off
so one could would leave a gate with no teeth - a method deleted by a typo would
pass exactly as a retirement does.

So a retirement is named. `retired` maps an object name to the method names
2.5.0 answered and this release deliberately does not:

```json
"retired": { "bm.agent": ["install_packages", "requirements"] }
```

The baseline recording, the frozen key list and the aggregate floors all answer
`info` for a name on this list and still fail for every other absence. The
anchor file itself is unchanged and its keys still count toward the floors -
what 2.5.0 answered is not less true for this release having stopped answering
it. The list is read only when `cutover` is set, so a name written here early
has no effect and the check that would have caught it still does.

### `note`

Free prose, one string. For what the schema cannot hold: a branch that disagrees
with its siblings, an input cap, a wrapper the app defines but never calls, a
credential that travels through this method. Every emitter ignores it except the
docs one.

## `enums.json`

The registry. An object file repeats the member list of the vocabularies it uses,
the way §6a's excerpt does; `enums.json` is what those copies are checked
against, and it carries the provenance a copy cannot:

```json
{
	"about": "…",
	"enums": {
		"bindingState": {
			"members": ["bound", "held", "…"],
			"direction": "reply",
			"describes": "bm.wanbind bindings -> bindings[].state",
			"emittedBy": ["…file:line…"],
			"renderedBy": ["…file:line…"],
			"labelClasses": "bmui.dot (ok, busy, bad, idle - bm/ui.js:24-26)",
			"labels": {
				"bound": {
					"label": "on its WAN",
					"class": "ok",
					"from": "…/view/bm/wanbind.js:60"
				}
			},
			"notes": ["…"]
		}
	}
}
```

Rules:

- Names are lowerCamelCase and alphabetical. Entry keys are in the order above;
  `notes` is omitted when there is nothing to say. `renderedBy` is always
  present, and an empty list is a fact worth stating - `forwardingState` has one.
- `direction` is `"reply"`, `"request"` or `"both"`.
- **Member order** is the order the surfaces present them: the frozen list in the
  view where there is one (`STATES`, `OWNERS`, `TABLE_ROLES`, the finding levels
  in `bm/ui.js:181`), otherwise the daemon's own source order. That is the order
  §6a's excerpt uses for `bindingState`, and it is the order `vocab.gen.ts`
  emits, which is the order a dropdown ends up in.
- **The empty string is never a member.** Several of these fields carry `''` to
  mean "not decided yet" or "nothing to say"; that is recorded in `notes`, with
  the line that handles it.
- **A word one side knows and the other does not is recorded, never
  harmonised.** Both directions occur today and both are in `notes`: the daemon
  can emit `counts.byState` key `pending` that no view reads, and the app
  declares `forwarding: 'wrong'` and `parkedBy: 'hold-table'` that no daemon path
  can produce. Deleting either would hide a real disagreement between two
  surfaces; the gate's job is to keep it visible until somebody decides.
- Only `"reply"`/`"both"` enums may be named as a type in a `reply` map. A
  `"request"` enum appears in no object file's `enums` block, so the check that
  every name in an object's `enums` is in `enums.json` runs one way only.

### `labels` and `labelClasses`

**A page never renders the token.** The retired `wanbind.js`'s `STATES` map
turned `bound` into "on its WAN" and paired it with the colour `ok`; `OWNERS`
turned `netifd` into "the router itself"; `pppoe.js`'s `stateDot()` ladder did
the same for session status. That was deliberate and the comment above `STATES`
(`wanbind.js:43-57`) argued it at length: `stranded`, `shadowed`, `fallback` and
`refused` are precise inside the daemon and are jargon on a screen. The router
UI keeps the sentences.

It is also what ties this file to the router UI's catalogue. The catalogue's
keys are the English sentences a page shows (`packages/bm-ui/src/i18n/vi.json`,
D438), so it carries **the sentences and never the tokens**. `labels` is what
makes that work: `vocab.gen.ts` keys each member on its token and marks its
**label** with `N_('…')`, so every label is a catalogue key, `label()` translates
it at render time, and check 7 (`scripts/check-contract.mjs`) and
`scripts/check-ui.mjs` both hold `vi.json` to the set.

- `labels` maps member → `{ label, class, from }`. Every member of the enum is
  present when the enum has the field at all, so a reader never has to guess
  whether a missing member means "no label" or "not looked at".
- `label` is the sentence **verbatim** as the 2.5.0 view wrote it, apostrophes
  and dashes included, wherever a view wrote one. Where none did - an enum no
  LuCI view rendered, and `findingLevel`, which the view printed uppercased as a
  token (`bm/ui.js:187`) - the sentence was written for the router UI at T76,
  when O07 was decided: every member a page shows gets a label, so no member
  reads as its wire token any more.
- `class` is the severity word the view paired with the label, or absent where
  it paired none. **`labelClasses` names the vocabulary it is in**, because
  there were two: `bmui.dot` took `ok|busy|bad|idle` and `bmui.pill` took
  `ok|warn|bad|idle` (`bm/ui.js:24-26`, `:34-36`), so `warn` and `busy` were the
  same idea in two different maps. `vocab.gen.ts` does **not** emit the class:
  the router UI maps a state to a design-system token
  (`packages/bm-ui/design-tokens.json`), not to a word read off this file - which is
  also why the labels written at T76 carry no class at all.
- `from` is the `file:line` the pair was read at, one line per member - or, for
  a label written at T76, the words "O07, decided at T76" instead of a line
  nobody could open.
- Check 7 holds every label to `vi.json`: 88 labelled members today, none left
  to fall back to its token.
- A label keyed on a member the enum does not have refuses the generator run:
  it is a sentence that would never be emitted, sitting in the file as though it
  had been.

## The recorded baseline

`baseline/2.5.0-replies.json` is **recorded by running the 2.5.0 handlers**
(`probes/baseline-2-5-0.uc`, moved to `probes/contract/baseline_2_5_0.uc` at
T07), never transcribed. A hand-written list of reply keys is a list of the keys
somebody noticed; T04 needs the list of keys the router actually sends, because
what it gates is that the surface never **shrinks** silently.

The shape, exactly as the probe emits it - one entry of each of the two kinds:

```json
{
	"bm.agent": {
		"update_rollback": {
			"keys": ["guard", "migrated", "ok", "packages", "reason"],
			"handTranscribed": ["guard", "migrated", "packages"],
			"source": "a real `apk add` of a previous package set - update.uc:553-561"
		}
	},
	"bm.wanbind": {
		"unbind": {
			"keys": ["id", "ok", "reason", "removed", "swept"]
		}
	}
}
```

- Nested by object; **every** method an object with `keys`, never a bare array,
  so T04 has one branch and not two.
- Objects and methods alphabetical, `keys` sorted, and the file is written
  indented rather than as the one line `%J` prints. All three exist for the same
  reader: the `git diff` teeth of T02 are read exactly once, on the day a key
  stops being answered, and a diff of one 8 KB line names nothing.
- `keys` is the **union** - what the probe recorded plus whatever
  `handTranscribed` lists. That is what keeps the invariant below checkable over
  one field. `handTranscribed` then names which of those keys are a reading of
  the source rather than a recording of a call, and `source` says where they were
  read; both are absent where nothing was hand-listed, so they show up in a diff
  the day one is added. (§6a of the design writes this marker as
  `handTranscribed: true`; a list of the key names is the same marker carrying
  the thing T04 needs to report them with.)
- The eleven methods that need it, and why, are the header and the
  `HAND_TRANSCRIBED` table of `probes/baseline-2-5-0.uc`: `bm.snapshot.take()`
  cannot succeed against the fake fs, `bm.guard.arm()` dies at that same step,
  `system()` is deliberately never seeded for the updater's fetch and signature
  check, and two branches - `capacity`'s re-entrant answer and `update_status`'s
  record of a finished update - need a state one thread calling handlers in order
  cannot produce.
- The invariant T04 checks: **every key in the baseline appears in that method's
  `reply` map.** The reverse is allowed - a `reply` key the probe never reached
  is exactly what `handTranscribed` and an unreachable branch look like.

`baseline/2.5.0-cli.json` pins the two CLI shapes that other code parses:
`bmctl version --json` (read by 2.5.0's own updater) and `bmctl info --json`
(the app's bootstrap fallback, `openwrt/main/probe/command.ts:189`). It is one
level, keyed by the command line, each value the sorted key list - there is no
method to nest under and nothing here is hand-listed, so it carries neither the
`{keys}` wrapper nor `handTranscribed`.

**Keep both baseline files fixed during implementation.** The current
`check-ucode.sh` writes probe output only under `packages/ci/fixtures/`,
including `replies-2.5.0.json` and `cli-2.5.0.json`. The contract checker
compares those fresh recordings with the committed compatibility floors.
It does not regenerate `packages/contract/baseline/`. Moving the baseline
along with a changed handler would hide a regression; an intentional baseline
change needs separate compatibility review and supporting historical evidence.

## Two more recordings, neither a baseline

Unlike the two files above, these carry no committed floor of their own - each
is checked against something else that already has one (the contract, or the
2.5.0 anchor), and each check that reads them prints a `skip` line, not a
failure, when the file is absent. Both live under `packages/ci/fixtures/`,
never under `packages/contract/`, for the same reason `replies-2.5.0.json`
does: a fixture a probe writes is not something a person hand-maintains.

**`packages/ci/fixtures/replies-agent.json`** (O85, T42). What
`packages/ci/probes/view/agent_ubus.uc` records calling every `bm.agent`
method through the real `bm.agent.view.ubus` table, the same `recordReply`
primitive `baseline_2_5_0.uc` uses - "a reply fixture so the gate goes red
when the contract is forgotten." `scripts/check-contract.mjs` checks ONE
direction, scoped to `bm.agent`: every key it records is in that method's
contract `reply` map - proven against a real run (11 real gaps found, the
contract not yet listing keys the router already answers).

The other direction - every key the 2.5.0 anchor remembers a `bm.agent`
method answering must still come back - is deliberately **not** checked
against this recording, even though it is check 4b's own shape against
`replies-2.5.0.json`. `agent_ubus.uc` exists to catch the contract falling
behind the router, and reaches most legacy methods on a light, refusal-side
road to do that cheaply; it does not re-exercise the full 2.5.0
success-branch surface the way `baseline_2_5_0.uc` does, and holding the
anchor to it produced 34 failures that were gaps in this fixture's own
coverage, not real regressions. `baseline_2_5_0.uc` already does that job,
and has done it for `bm.agent`'s NEW view since T42: it calls through the
`bm/agent.uc` shim, which resolves into `bm.agent.view.ubus.table()`, so
check 4b's baseline ⊆ `replies-2.5.0.json` already holds the new router to
the 2.5.0 floor. A second, weaker copy of that direction here would only
repeat what 4b already found.

**`packages/ci/fixtures/contract-when.json`** (O06, T42). One VIOLATING call
per `when` condition against the real (legacy) daemon tables, recorded by
`packages/ci/probes/contract/when.uc` as `{ "<object> <method> <arg>":
{ args, reply } }`. `scripts/check-contract.mjs` checks it two ways: every
`when` entry in every contract has a recording whose `reply.ok === false` (the
condition really is enforced, not just stated), and every recording still
names a `when` entry that exists (so a condition deleted from the contract
cannot leave a recording passing forever with nothing left to prove).

<a id="undecided"></a>
<!-- anchor:Undecided -->
## Guard compatibility decisions

These decisions are settled. `bm.agent update_apply/update_rollback` use
`guardSince:4`, the API at which callers may send the string `guard:'arm'` and
`AGENT_GUARD_API` becomes applicable. Their2.5.0 argument was a default-on bool;
at API4 ubus rejects that bool before dispatch. The legacy bool path remains
reachable only through in-process `bmctl` controller calls. Keep this distinction
for package3.0.0/module<3.7.0 compatibility.

The closed arming policy also records `guard:"never"` for:

- `install_packages` and `requirements`, explicitly retired from the bus in
  `gen.json.retired` but still reachable through `bmctl`; `install_packages`
  can still issue `apk add`, so mutability alone never defines the arming list;
- nonmutating write-bucket checks: `update_check`, `pool_check`, `bind_check`
  and `instance_check`;
- all read verbs, including `info`, `stats`, `capacity`, `tune_get`,
  `settings_get`, `config_list/show/diff/export`, `update_status`, `readiness`,
  `waiting`, `assignments`, `bindings`, `layout`, `wans`, `rules`,
  `rule_explain`, `verify`, `sessions` and `carriers`.

## Worked example

`bm.wanbind.json` with three of its 28 methods - a method no browser may reach, a
read that windows, and a write that will arm - in the order the daemon's table
declares them. Every key the format has appears at least once. Every value is the
file as it stood at contractRev 2 (with `luci` spelled `ui`, T75's one rename), copied out of it rather than retyped - so the line numbers inside
each `note` are that file's, and the live `bm.wanbind.json` cites where each
line has moved since.

```json
{
	"object": "bm.wanbind",
	"apiVersion": 3,
	"contractRev": 2,
	"feature": "bm-wanbind",
	"methods": {
		"lease": {
			"access": "none",
			"since": 1,
			"ui": false,
			"app": false,
			"guard": "never",
			"args": {
				"action": "string",
				"mac": "string",
				"ip": "string",
				"host": "string"
			},
			"required": [
				"action",
				"mac"
			],
			"requiredOneOf": [],
			"reply": {
				"ok": "bool",
				"action": "string",
				"handled": "array",
				"reason": "string"
			},
			"controller": "pending:bm.wanbind.ctl.lease_events.onLease",
			"note": "The dhcp hotplug hook's own call (/etc/hotplug.d/dhcp/30-bm-wanbind:47) and nothing else's; in no ACL bucket, so no browser can reach it. `action` on the reply is the daemon's word for what it did ('ignored' when nothing matched), not the caller's. REQUIRED action, mac: leases.fromEvent returns null without a normalisable mac (leases.uc:120-122) or an action outside add/update/remove (:124-126), and service.uc:1387-1389 turns that into ok:false. ip and host are optional (:128, :133)."
		},
		"waiting": {
			"access": "read",
			"since": 1,
			"ui": true,
			"app": true,
			"guard": "never",
			"args": {
				"instance": "string",
				"limit": "int",
				"offset": "int",
				"include_reserved": "bool"
			},
			"required": [],
			"requiredOneOf": [],
			"paging": {
				"rows": "waiting",
				"default": 500,
				"max": 2000,
				"legacy": 500
			},
			"reply": {
				"waiting": "WaitingRow[]",
				"total": "int",
				"counts": "object",
				"limit": "int",
				"offset": "int",
				"capped": "bool"
			},
			"controller": "pending:bm.wanbind.ctl.seats.waiting",
			"note": "The one 2.5.0 list verb whose window applies whether or not `limit` is sent, which is why `legacy` is 500 and not \"unbounded\" (service.uc:264-265, 1265-1273)."
		},
		"bind": {
			"access": "write",
			"since": 1,
			"ui": true,
			"app": true,
			"guard": "arm",
			"guardSince": 4,
			"args": {
				"id": "string",
				"name": "string",
				"ip": "string",
				"mac": "string",
				"wan": "string",
				"lan": "string",
				"when_down": "string",
				"pref": "int",
				"table": "int",
				"enabled": "bool"
			},
			"required": [
				"id",
				"wan"
			],
			"requiredOneOf": [
				[
					"ip",
					"mac"
				]
			],
			"when": {
				"ip": {
					"excludes": [
						"mac"
					]
				}
			},
			"reply": {
				"ok": "bool",
				"binding": "Binding",
				"pending": "bool",
				"due": "int",
				"reason": "string"
			},
			"controller": "pending:bm.wanbind.ctl.bind.bind",
			"note": "No `guard` argument at 2.5.0: the key arrives with apiVersion 4 in 2.6.0. `pending`/`due` appear only when a pass was already due and this write joined it (service.uc:3970). REQUIRED id, wan and one of ip/mac: bindPlan refuses an empty id (packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/service.uc:3562-3563), an empty wan (:3591-3592) and neither-ip-nor-mac (:3588-3589); bind returns that refusal unchanged (:3865-3866). ip and mac are also mutually exclusive - both together is refused at :3585-3586 - which requiredOneOf cannot say and the TypeScript cannot say either."
		}
	},
	"enums": {
		"bindingState": [
			"bound",
			"held",
			"fallback",
			"stranded",
			"shadowed",
			"waiting",
			"disabled",
			"refused"
		]
	}
}
```

Read against the daemon: `wanbind/service.uc:171` (`lease`), `:170`
(`waiting`), `:180` (`bind`); `wanbind/ctl/seats.uc:38-39` (`WAITING_LIMIT`,
`WAITING_LIMIT_MAX`); `:188-309` (what `waiting` answers);
`bm/wanbind/ctl/bind.uc:766-880` (what `bind` writes) and
`bm/wanbind/view/ubus_write.uc:54-68` (the receipt it answers with, moved out
of `service.uc` at T64).
