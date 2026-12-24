/**
 * The single generator behind every derived shape of the ubus contract.
 *
 * `packages/contract/{bm.agent,bm.wanbind,bm.pppoe,enums}.json` (T02) state the
 * surface once; everything a person or a router reads instead - docs, TS
 * interfaces, the rpcd ACL, the router UI's typed client and its vocabulary,
 * the ucode method table, the router's own copy of the contract - is emitted
 * from that one source so none of them can drift from it the way
 * `maps/critique.md` "Method drift" records they already had.
 *
 * One emitter per output, always written by this file whether or not its
 * output is enabled: `packages/contract/gen.json` says which ones land in the
 * tree at this milestone, and the milestone that needs an output flips its
 * flag rather than waiting for someone to come back and write the emitter
 * then. An emitter nobody can run is an emitter nobody has tested, so every
 * one of them is reachable through `--force` regardless of `gen.json`.
 *
 * `gen.json.methods` is the one flag that is not a plain boolean (D174, T42):
 * an object whose controllers do not exist yet cannot receive a
 * `methods_gen.uc` the router has nothing to bind, so `methods` turns on per
 * OBJECT - `false`, `true` (every object), or an array of object names - and
 * `methodsEnabledObjects` below is the one place that reads it.
 *
 * There is no catalogue mode any more (T75): the router UI's sentences are keys
 * of `packages/bm-ui/src/i18n/vi.json`, gated by `scripts/check-ui.mjs` on
 * plain Node, so nothing here shells out to gettext.
 *
 * Determinism is the point: every emitter is a pure function of the contract
 * files it is given, object keys are read in the order the JSON already
 * carries them (V8 preserves insertion order for non-numeric string keys, and
 * every key `JSON.parse` here sees is one), and every list this file builds
 * itself is sorted explicitly rather than left to whatever order a `Set` or a
 * directory listing happened to produce.
 */

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CONTRACT_DIR_DEFAULT = join(ROOT, 'packages', 'contract')

/** The five literals a 2.5.0 `method({ ... })` template ever carries. */
const PRIMS = {
  string: { ts: 'string', js: "''" },
  int: { ts: 'number', js: '0' },
  bool: { ts: 'boolean', js: 'false' },
  array: { ts: 'unknown[]', js: '[]' },
  object: { ts: 'Record<string, unknown>', js: '{}' }
}

/** `bm.agent bm.wanbind bm.pppoe` land in this order everywhere they combine. */
const CANONICAL_OBJECT_ORDER = ['bm.agent', 'bm.wanbind', 'bm.pppoe']

const DEFAULT_GEN = {
  docs: true,
  ts: true,
  contractCopy: false,
  methods: false,
  acl: false,
  ui: false,
  cutover: false
}

const EMITTER_KEYS = ['docs', 'ts', 'contractCopy', 'methods', 'acl', 'ui']

// ---------------------------------------------------------------------------
// naming
// ---------------------------------------------------------------------------

function pascalCase(name) {
  return name
    .split('_')
    .filter((part) => part.length > 0)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join('')
}

function camelCase(name) {
  const pascal = pascalCase(name)
  return pascal[0].toLowerCase() + pascal.slice(1)
}

function upperSnake(pascal) {
  return pascal.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase()
}

/** `bm.agent` -> `bm-agent`, the slug every non-ucode generated filename uses. */
function objSlug(object) {
  return object.split('.').join('-')
}

/** `bm.agent` -> `agent`, the §1.1 path segment and the install-path segment. */
function objShort(object) {
  return object.split('.')[1]
}

function tsIdent(key) {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key)
}

/**
 * The inside of a single-quoted TS string. The labels this carries include
 * "out on the router's own connection", whose apostrophe is the reason it is
 * escaped by hand rather than left to a template: `vocab.gen.ts` writes each
 * label inside `N_('…')`, and `scripts/check-ui.mjs` reads the literal's VALUE
 * off the TypeScript AST, so the escaping only has to be valid TypeScript and
 * the catalogue key comes out exactly as `enums.json` spells it.
 */
function tsString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n')
}

// ---------------------------------------------------------------------------
// loading
// ---------------------------------------------------------------------------

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

/** `args` names one of the five literals, exactly - README.md "args never names a type". */
function isValidArgType(raw) {
  return Object.prototype.hasOwnProperty.call(PRIMS, raw)
}

/**
 * The four primitives a `reply` or `records` field may carry as an array -
 * `string[]`, `int[]`, `double[]` and `bool[]` (T70, for `reply` and `records`
 * alike - packages/contract/README.md "The type vocabulary"). `array[]` and `object[]` are not in
 * this list: both primitives already name a collection on their own, so an
 * array of either would be a shape with no reader-visible difference from the
 * bare word.
 */
const RECORD_ARRAYABLE_PRIMS = ['string', 'int', 'double', 'bool']

/**
 * The TS spelling of a `reply`/`records` field's primitive, `double`
 * included - the one primitive `args` never carries. Built from `PRIMS`
 * rather than beside it so `args`'s five-literal vocabulary
 * (`isValidArgType`) stays exactly what it was; `double` only ever reaches
 * this map.
 */
const RECORD_PRIM_TS = {
  ...Object.fromEntries(Object.entries(PRIMS).map(([name, entry]) => [name, entry.ts])),
  double: 'number'
}

/**
 * A `reply` or `records` field's type, parsed into its shape - `null` when
 * the string is not one of the vocabulary's forms at all (`validateRecords`
 * and `isValidReplyType` each turn that into their own refusal; every caller
 * past validation - `fieldTypeTs` included - only ever sees an already-valid
 * one). One vocabulary serves both keys (T70,
 * packages/contract/README.md "The type vocabulary"; `reply` was widened
 * to match `records` exactly in the same task). `args` is not
 * this function's business at all: it names one of the five literals,
 * exactly (`isValidArgType`) - there is no wire concept of an optional
 * request field carrying `null`.
 *
 * The nullable-primitive form (`T?`) is what lets `bm.agent`'s
 * `newer`/`verified`/`running`/`flowOffload` - JS `null` on the wire today
 * (`update.uc:267`, `:493-494`, `tune.uc:501`) - be typed as such; nothing in
 * the committed contract uses it yet.
 *
 * Four shapes, tried in the order a value can only ever match one of:
 * `T?` (`T` a primitive or an Uppercase record name), `enumName|''`, `T[]`
 * (`T` a primitive-array-eligible primitive, a lowercase enum, or an
 * Uppercase record name), and the bare form of each of those three kinds.
 */
function parseFieldType(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return null

  if (raw.endsWith('?')) {
    const base = raw.slice(0, -1)
    if (PRIMS[base] || base === 'double') return { kind: 'prim', base, nullable: true, array: false }
    if (/^[A-Z]/.test(base)) return { kind: 'record', base, nullable: true, array: false }
    return null
  }
  if (raw.endsWith("|''")) {
    const base = raw.slice(0, -3)
    return /^[a-z]/.test(base) ? { kind: 'enumOrEmpty', base } : null
  }
  if (raw.endsWith('[]')) {
    const base = raw.slice(0, -2)
    if (RECORD_ARRAYABLE_PRIMS.includes(base)) return { kind: 'prim', base, nullable: false, array: true }
    if (/^[a-z]/.test(base)) return { kind: 'enum', base, array: true }
    if (/^[A-Z]/.test(base)) return { kind: 'record', base, nullable: false, array: true }
    return null
  }
  if (PRIMS[raw] || raw === 'double') return { kind: 'prim', base: raw, nullable: false, array: false }
  if (/^[a-z]/.test(raw)) return { kind: 'enum', base: raw, array: false }
  if (/^[A-Z]/.test(raw)) return { kind: 'record', base: raw, nullable: false, array: false }
  return null
}

/** The Uppercase record name a `reply` value references, or `null` (bare,
 * arrayed or nullable - `Binding`, `Binding[]`, `MainRoute?` all resolve to
 * `MainRoute`/`Binding`) - used here only to feed `validateRecords` the
 * cross-reference `records` needs. `parseFieldType` has already told apart
 * every other shape the value could be, so this only has to ask whether the
 * parsed shape is a record reference at all. */
function replyRecordRef(raw) {
  const parsed = parseFieldType(raw)
  return parsed && parsed.kind === 'record' ? parsed.base : null
}

/**
 * `records` (T70): one object's own nested/row shapes, validated the same
 * way `args`/`reply` already are - a sentence naming the file, the record and
 * the field, before any emitter runs (README.md "records").
 *
 * An object with no `records` key at all returns at once: that object keeps
 * working exactly as it did before T70 (`bm.agent`, today), and a
 * `reply` key naming an Uppercase type it does not define still gets the old
 * untyped stub (`emitRepliesTs`) rather than being refused here - refusing it
 * would make every object's `reply` retroactively subject to a rule only
 * `records` opts an object into.
 *
 * `replyRecordRefs` is what `validateContract`'s own reply-type loop already
 * collected for this object (each Uppercase name a `reply` key names, with
 * where); folded in here so the SAME two rules - a referenced name that is
 * not defined, a defined name nothing references - cover a `reply` key
 * exactly the way they cover a record field, in one pass.
 */
function validateRecords(obj, enumsRegistry, replyRecordRefs) {
  const records = obj.records
  if (records == null) return

  const referencedFrom = replyRecordRefs.map((ref) => ({
    base: ref.base,
    source: `method ${ref.methodName} reply ${ref.key}`
  }))

  for (const [name, record] of Object.entries(records)) {
    const label = `packages/contract/${obj.object}.json: record ${name}`

    if (!Array.isArray(record.builtBy) || record.builtBy.length === 0 || record.builtBy.some((s) => typeof s !== 'string')) {
      throw new Error(`${label} has no builtBy (a non-empty array of strings)`)
    }
    if (!record.fields || typeof record.fields !== 'object' || Array.isArray(record.fields) || Object.keys(record.fields).length === 0) {
      throw new Error(`${label} has no fields (a non-empty object)`)
    }

    const fieldNames = new Set(Object.keys(record.fields))
    for (const key of record.optional ?? []) {
      if (!fieldNames.has(key)) {
        throw new Error(`${label} optional names ${JSON.stringify(key)}, which is not one of its fields`)
      }
    }

    for (const [field, rawType] of Object.entries(record.fields)) {
      const parsed = parseFieldType(rawType)
      if (!parsed) {
        throw new Error(
          `${label} field ${field} has type ${JSON.stringify(rawType)}, not one of the record type vocabulary ` +
            `(string, int, bool, array, object, double, optionally "?"; string[]/int[]/double[]/bool[]; a lowercase enum name, ` +
            `optionally "[]" or "|''"; an Uppercase record name, optionally "[]" or "?" - packages/contract/README.md "The type vocabulary")`
        )
      }
      if (parsed.kind === 'enum' || parsed.kind === 'enumOrEmpty') {
        const entry = (enumsRegistry.enums ?? {})[parsed.base]
        if (!entry || (entry.direction !== 'reply' && entry.direction !== 'both')) {
          throw new Error(
            `${label} field ${field} names enum ${JSON.stringify(parsed.base)}, which is not in enums.json with direction "reply" or "both"`
          )
        }
      }
      if (parsed.kind === 'record') referencedFrom.push({ base: parsed.base, source: `record ${name} field ${field}` })
    }
  }

  for (const { base, source } of referencedFrom) {
    if (!Object.prototype.hasOwnProperty.call(records, base)) {
      throw new Error(`packages/contract/${obj.object}.json: ${source} references record ${base}, which packages/contract/${obj.object}.json does not define`)
    }
  }

  const referencedNames = new Set(referencedFrom.map((r) => r.base))
  for (const name of Object.keys(records)) {
    if (!referencedNames.has(name)) {
      throw new Error(
        `packages/contract/${obj.object}.json: record ${name} is defined but nothing references it (not a field, not a reply) - an unused record is a shape nobody reads`
      )
    }
  }
}

/**
 * `reply` names exactly the `records` field vocabulary (T70 widened it to
 * match, README.md "The type vocabulary" - the two used to differ, `reply` the
 * narrower of the two): one of the five literals or `double` (nullable form
 * allowed), a primitive array, a lowercase enum registered in `enums.json`
 * with a `reply`/`both` direction (bare, arrayed, or `|''`), or an Uppercase
 * record name (bare, arrayed, or nullable). `parseFieldType` does the parsing
 * both `records` fields and this now share; this function adds only the one
 * check that is reply-specific - an enum's direction - the same way
 * `validateRecords` does for a record field. Anything a reply key names that
 * still fails this is not a type this generator knows how to emit and must
 * refuse the run rather than hand an emitter a value it silently mishandles
 * (`ucTemplateLiteral`'s `undefined` being the sharpest example - T03 review,
 * ucode dies at module load on it).
 */
function isValidReplyType(raw, enumsRegistry) {
  const parsed = parseFieldType(raw)
  if (!parsed) return false
  if (parsed.kind === 'enum' || parsed.kind === 'enumOrEmpty') {
    const entry = (enumsRegistry.enums ?? {})[parsed.base]
    return !!entry && (entry.direction === 'reply' || entry.direction === 'both')
  }
  return true
}

/**
 * O06's closed vocabulary for a method's `when` key (packages/contract/
 * README.md "`when`"): a per-argument condition `required`/`requiredOneOf`
 * cannot state at all, because it depends on another argument's VALUE, on a
 * fact about the router, or is a mutual exclusion rather than a requirement.
 * Three shapes and nothing else - `validateWhenCondition` refuses everything
 * outside them so a typo in a condition cannot silently mean "no condition".
 */
const ROUTER_FACTS = ['instances>1']

/**
 * The four keys `paging.pagingSince` gates (README.md "`paging`") - the
 * closed vocabulary `paging.declaredBefore` (T70) may name. A method whose
 * `declaredBefore` names anything else is not recording an older declaration,
 * it is recording a typo with a straight face.
 */
const PAGING_DECLARABLE_KEYS = ['offset', 'limit', 'filter', 'sort']

/**
 * T70: `paging.declaredBefore` says that PART of a method's paged key set was
 * declared before `pagingSince`, back to the method's own `since`
 * (README.md "`paging`") - three 2.5.0 methods (`bm.wanbind waiting`/`rules`,
 * `bm.pppoe sessions`) already took some of these keys in their 2.5.0
 * templates. Refused the same way `required`/`requiredOneOf`/`when` are: a
 * key that marks nothing (not a paging key at all, or not one this method's
 * `args` even carries) would leave a caller gating on the wrong floor.
 */
function validateDeclaredBefore(obj, methodName, method) {
  const declaredBefore = method.paging?.declaredBefore
  if (declaredBefore === undefined) return
  const label = `packages/contract/${obj.object}.json: method ${methodName} paging.declaredBefore`
  if (!Array.isArray(declaredBefore) || declaredBefore.length === 0) {
    throw new Error(`${label} must be a non-empty array of distinct paging key names`)
  }
  const seen = new Set()
  for (const key of declaredBefore) {
    if (seen.has(key)) {
      throw new Error(`${label} names ${JSON.stringify(key)} more than once`)
    }
    seen.add(key)
    if (!PAGING_DECLARABLE_KEYS.includes(key)) {
      throw new Error(`${label} names ${JSON.stringify(key)}, not one of ${PAGING_DECLARABLE_KEYS.join('/')}`)
    }
    if (!Object.prototype.hasOwnProperty.call(method.args ?? {}, key)) {
      throw new Error(`${label} names ${JSON.stringify(key)}, which is not one of its args`)
    }
  }
}

/**
 * The sentence a router fact renders as - both `emitDocs` and `emitArgsTs`
 * call `whenSentences` below rather than writing this prose twice. Keyed on
 * the fact string itself so a second entry, the day `ROUTER_FACTS` grows one,
 * is a label added here and nowhere else.
 */
const ROUTER_FACT_PROSE = {
  'instances>1': 'the router has more than one instance'
}

/**
 * Refuses a `when` condition that is not one of O06's three shapes:
 * `{ requiredIf: { arg, equals } }`, `{ requiredIf: { router } }` or
 * `{ excludes: [...] }`. Called once per `when` entry from `validateContract`,
 * which has already resolved `argName` itself against the method's `args`
 * before this runs - this function checks the CONDITION, not the key it
 * hangs off.
 */
function validateWhenCondition(obj, methodName, argName, condition, argNames) {
  const label = `packages/contract/${obj.object}.json: method ${methodName} when.${argName}`
  if (!condition || typeof condition !== 'object' || Array.isArray(condition)) {
    throw new Error(`${label} must be an object naming exactly one condition (requiredIf or excludes); got ${JSON.stringify(condition)}`)
  }
  const kinds = ['requiredIf', 'excludes'].filter((k) => Object.prototype.hasOwnProperty.call(condition, k))
  if (kinds.length !== 1) {
    throw new Error(`${label} names ${kinds.length} condition kind(s) (${kinds.join(', ') || 'none'}) - exactly one of requiredIf or excludes is required`)
  }

  if (kinds[0] === 'excludes') {
    const list = condition.excludes
    if (!Array.isArray(list) || list.length === 0) {
      throw new Error(`${label}.excludes must be a non-empty array of arg names`)
    }
    for (const other of list) {
      if (other === argName) throw new Error(`${label}.excludes names itself - an arg cannot exclude itself`)
      if (!argNames.has(other)) throw new Error(`${label}.excludes names "${other}", which is not one of its args`)
    }
    return
  }

  const req = condition.requiredIf
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    throw new Error(`${label}.requiredIf must be an object`)
  }
  const hasArg = Object.prototype.hasOwnProperty.call(req, 'arg')
  const hasRouter = Object.prototype.hasOwnProperty.call(req, 'router')
  if (hasArg === hasRouter) {
    throw new Error(`${label}.requiredIf must name exactly one of "arg" (with "equals") or "router"`)
  }
  if (hasArg) {
    const extra = Object.keys(req).filter((k) => k !== 'arg' && k !== 'equals')
    if (extra.length > 0 || !Object.prototype.hasOwnProperty.call(req, 'equals')) {
      throw new Error(`${label}.requiredIf must be exactly { arg, equals } when it names an arg`)
    }
    if (!argNames.has(req.arg)) {
      throw new Error(`${label}.requiredIf.arg names "${req.arg}", which is not one of its args`)
    }
    const equalsType = typeof req.equals
    if (equalsType !== 'string' && equalsType !== 'number' && equalsType !== 'boolean') {
      throw new Error(`${label}.requiredIf.equals must be a string, number or boolean; got ${JSON.stringify(req.equals)}`)
    }
    return
  }

  const extra = Object.keys(req).filter((k) => k !== 'router')
  if (extra.length > 0) {
    throw new Error(`${label}.requiredIf must be exactly { router } when it names a router fact`)
  }
  if (!ROUTER_FACTS.includes(req.router)) {
    throw new Error(`${label}.requiredIf.router is ${JSON.stringify(req.router)}, not one of the closed list (${ROUTER_FACTS.join(', ')})`)
  }
}

/**
 * One prose sentence per `when` condition, in the exact wording both
 * `emitDocs` (under the args table) and `emitArgsTs` (in the args
 * interface's doc comment) render - written once so the two outputs can
 * never disagree about what a condition says (README.md "`when`").
 */
function whenSentences(method) {
  const sentences = []
  for (const [argName, condition] of Object.entries(method.when ?? {})) {
    if (condition.excludes) {
      const others = condition.excludes.map((k) => `\`${k}\``).join(' or ')
      sentences.push(`\`${argName}\` cannot be sent together with ${others}.`)
      continue
    }
    const req = condition.requiredIf
    if (Object.prototype.hasOwnProperty.call(req, 'arg')) {
      const equalsText = typeof req.equals === 'string' ? req.equals : JSON.stringify(req.equals)
      sentences.push(`\`${argName}\` is required when \`${req.arg}\` is \`${equalsText}\`.`)
    } else {
      sentences.push(`\`${argName}\` is required when ${ROUTER_FACT_PROSE[req.router]}.`)
    }
  }
  return sentences
}

/**
 * Refuses the whole run the moment one method's `args` or `reply` names a
 * type nothing downstream can render, instead of letting each emitter guess
 * (or, for `emitMethodsUc`'s `ucTemplateLiteral`, write the literal token
 * `undefined` into a file a router then dies loading). One pass, before any
 * emitter runs, so a bad contract writes zero files rather than a partial set.
 */
function validateContract(objects, enumsRegistry) {
  const primNames = Object.keys(PRIMS).join('|')

  for (const obj of objects) {
    // The router UI's client names each method `camelCase(method)` inside its
    // object's namespace (`emitClientTs`), so two methods deriving one name
    // would be one function silently overwriting the other - a page call that
    // reaches the wrong daemon method, which nothing about the generated
    // file's syntax would catch. Per object: `agent.info` and `wanbind.info`
    // live in different namespaces.
    const clientNames = new Map()
    // Every Uppercase name a `reply` key of THIS object names, collected as
    // the loop below validates each one - fed to `validateRecords` after the
    // methods loop so a `records` block's two cross-reference rules (not
    // defined, not referenced) cover a `reply` key the same way they cover a
    // record field, in one place rather than two.
    const replyRecordRefs = []
    // `citedFiles` is what makes the bare basenames in the notes resolvable
    // (see `emitDocs`). A basename that does not match the tail of its own
    // path is a typo that would send a reader - and `check-docs.mjs` - to a
    // different file with a straight face, so both halves are checked here
    // rather than trusted. The file's existence is not checked in this
    // function: the golden tests generate from fixture directories that carry
    // no tree, and `scripts/check-docs.mjs` opens every one of these paths on
    // every run anyway.
    for (const [name, path] of Object.entries(obj.citedFiles ?? {})) {
      if (typeof path !== 'string' || !path.endsWith(`/${name}`)) {
        throw new Error(
          `packages/contract/${obj.object}.json: citedFiles["${name}"] is ${JSON.stringify(path)}, which does not end in "/${name}"`
        )
      }
    }

    for (const [methodName, method] of Object.entries(obj.methods)) {
      // A `required` key that is not in `args` marks nothing, so the emitted
      // interface would quietly stay all-optional and the contract would read
      // as if it had been checked. Same for `requiredOneOf`.
      for (const key of method.required ?? []) {
        if (!Object.prototype.hasOwnProperty.call(method.args ?? {}, key)) {
          throw new Error(
            `packages/contract/${obj.object}.json: method ${methodName} requires ${JSON.stringify(key)}, which is not one of its args`
          )
        }
      }
      for (const group of method.requiredOneOf ?? []) {
        if (!Array.isArray(group) || group.length < 2) {
          throw new Error(
            `packages/contract/${obj.object}.json: method ${methodName} requiredOneOf entries are arrays of at least two arg names; got ${JSON.stringify(group)}`
          )
        }
        for (const key of group) {
          if (!Object.prototype.hasOwnProperty.call(method.args ?? {}, key)) {
            throw new Error(
              `packages/contract/${obj.object}.json: method ${methodName} requiredOneOf names ${JSON.stringify(key)}, which is not one of its args`
            )
          }
        }
      }

      // O06's `when`: a key not in `args`, or a condition naming an arg not
      // in `args`, would mark nothing - the same failure mode `required` and
      // `requiredOneOf` are refused for above, and for the same reason.
      const whenArgNames = new Set(Object.keys(method.args ?? {}))
      for (const [argName, condition] of Object.entries(method.when ?? {})) {
        if (!whenArgNames.has(argName)) {
          throw new Error(
            `packages/contract/${obj.object}.json: method ${methodName} when names ${JSON.stringify(argName)}, which is not one of its args`
          )
        }
        validateWhenCondition(obj, methodName, argName, condition, whenArgNames)
      }

      // T70: `paging.declaredBefore` names paging keys this method already
      // took before `pagingSince` - see the function's own doc comment.
      validateDeclaredBefore(obj, methodName, method)

      // T75 renamed `luci` to `ui` and dropped `luciName` (D437). A contract
      // still spelling either is one written against the retired LuCI client:
      // `ui` would read as absent and the method would silently leave the ACL.
      for (const retired of ['luci', 'luciName']) {
        if (Object.prototype.hasOwnProperty.call(method, retired)) {
          throw new Error(
            `packages/contract/${obj.object}.json: method ${methodName} carries "${retired}", which T75 retired - the flag is "ui" (a boolean), and the client derives every name itself`
          )
        }
      }
      if (typeof method.ui !== 'boolean') {
        throw new Error(
          `packages/contract/${obj.object}.json: method ${methodName} has ui ${JSON.stringify(method.ui)}, not true or false - the ACL and the router UI's client are generated from it`
        )
      }
      const clientName = camelCase(methodName)
      const taken = clientNames.get(clientName)
      if (taken) {
        throw new Error(
          `packages/contract/${obj.object}.json: methods ${taken} and ${methodName} both derive the client function name ${clientName}`
        )
      }
      clientNames.set(clientName, methodName)

      for (const [argName, argType] of Object.entries(method.args ?? {})) {
        if (!isValidArgType(argType)) {
          throw new Error(
            `packages/contract/${obj.object}.json: method ${methodName} arg ${argName} has type ${JSON.stringify(argType)}, not one of ${primNames}`
          )
        }
      }
      for (const [replyKey, replyType] of Object.entries(method.reply ?? {})) {
        if (!isValidReplyType(replyType, enumsRegistry)) {
          throw new Error(
            `packages/contract/${obj.object}.json: method ${methodName} reply ${replyKey} has type ${JSON.stringify(replyType)}, ` +
              `not one of the type vocabulary (string, int, bool, array, object, double, optionally "?"; string[]/int[]/double[]/bool[]; ` +
              `a lowercase enum name in enums.json with direction "reply"/"both", optionally "[]" or "|''"; an Uppercase record name, optionally "[]" or "?" ` +
              `- packages/contract/README.md "The type vocabulary")`
          )
        }
        const recRef = replyRecordRef(replyType)
        if (recRef) replyRecordRefs.push({ base: recRef, methodName, key: replyKey })
      }
    }

    validateRecords(obj, enumsRegistry, replyRecordRefs)
  }

  // A label keyed on a member the enum does not have is a sentence that will
  // never be emitted, and reads in the file as though it had been.
  for (const [enumName, entry] of Object.entries(enumsRegistry.enums ?? {})) {
    for (const member of Object.keys(entry.labels ?? {})) {
      if (!(entry.members ?? []).includes(member)) {
        throw new Error(
          `packages/contract/enums.json: enum ${enumName} has a label for ${JSON.stringify(member)}, which is not one of its members`
        )
      }
    }
  }
}

/**
 * Every `{ object, methods, ... }` file in `dir`, plus `enums.json` and
 * `gen.json`. Object files are told apart from `enums.json`/`gen.json` by
 * carrying an `object` key - the fixture directories the golden tests build
 * need nothing more specific than that, and the real `packages/contract/`
 * satisfies it exactly as well.
 */
function loadContractDir(dir) {
  const names = readdirSync(dir).filter((name) => name.endsWith('.json'))
  const objects = []
  let enums = { about: '', enums: {} }
  let gen = { ...DEFAULT_GEN }

  for (const name of names) {
    const path = join(dir, name)
    const data = readJson(path)
    if (name === 'enums.json') {
      enums = data
    } else if (name === 'gen.json') {
      gen = { ...DEFAULT_GEN, ...data }
    } else if (data && typeof data === 'object' && typeof data.object === 'string') {
      objects.push(data)
    }
  }

  objects.sort((a, b) => {
    const ia = CANONICAL_OBJECT_ORDER.indexOf(a.object)
    const ib = CANONICAL_OBJECT_ORDER.indexOf(b.object)
    if (ia !== -1 && ib !== -1) return ia - ib
    if (ia !== -1) return -1
    if (ib !== -1) return 1
    return a.object < b.object ? -1 : a.object > b.object ? 1 : 0
  })

  validateContract(objects, enums)
  methodsEnabledObjects(gen.methods, objects) // D174: validates gen.json.methods' shape once, for every caller

  return { objects, enums, gen }
}

// ---------------------------------------------------------------------------
// header banners, one shape per format that can carry one
// ---------------------------------------------------------------------------

function headerLines(sources) {
  const src = Array.isArray(sources) ? sources.join(', ') : sources
  return [
    `GENERATED by scripts/gen-contract.mjs from ${src}.`,
    'Edit the contract, not this file - see packages/contract/README.md.'
  ]
}

/**
 * A blank line inside a banner is ` *` and never ` * `: every generated file
 * is checked for trailing whitespace, and a paragraph break would otherwise
 * put one on every line that separates two paragraphs.
 */
function blockComment(lines, { lineComment = false } = {}) {
  if (lineComment) return lines.map((line) => (line ? `// ${line}` : '//')).join('\n')
  return `/*\n${lines.map((line) => (line ? ` * ${line}` : ' *')).join('\n')}\n */`
}

function mdHeader(sources) {
  return headerLines(sources)
    .map((line) => line)
    .join('\n')
}

// ---------------------------------------------------------------------------
// emitDocs — packages/docs/contract/<slug>.md
// ---------------------------------------------------------------------------

function mdTable(rows) {
  if (rows.length === 0) return '_(none)_\n'
  const lines = ['| key | type |', '| --- | --- |']
  for (const [key, type] of rows) lines.push(`| ${key} | ${type} |`)
  return lines.join('\n') + '\n'
}

/**
 * What the handler will not proceed without, as sentences under the args
 * table. A method that refuses on nothing says so out loud rather than
 * leaving a reader to infer it from a heading that is not there - "every key
 * is optional" is the surprising half of this contract and the half a caller
 * most needs told.
 */
function requiredProse(method) {
  const required = method.required ?? []
  const groups = method.requiredOneOf ?? []
  const lines = []

  // Nothing to say about optionality when there is no argument to be optional.
  if (Object.keys(method.args).length === 0) return lines

  if (required.length === 0 && groups.length === 0) {
    lines.push('_The handler refuses on no absent key: every argument is optional._', '')
  } else if (required.length > 0) {
    lines.push(`**required**: ${required.map((k) => `\`${k}\``).join(', ')}`, '')
  }

  for (const group of groups) {
    lines.push(`**required, one of**: ${group.map((k) => `\`${k}\``).join(' or ')}`, '')
  }

  return lines
}

function emitDocs(obj) {
  const parts = [
    `# ${obj.object}`,
    '',
    mdHeader(`\`packages/contract/${obj.object}.json\``),
    '',
    `apiVersion ${obj.apiVersion} · contractRev ${obj.contractRev} · feature \`${obj.feature}\``,
    ''
  ]

  // The notes below cite the handlers by bare basename, the way the person
  // reading one method at a time wants to read them. `scripts/check-docs.mjs`
  // resolves a bare basename only against paths the document itself has put
  // on the page, and will not guess from an index of the tree - so the
  // document puts them on the page, here, once. Before this table existed the
  // three generated documents were not read by that gate at all (it walked
  // one directory deep); once it was made to walk the whole of
  // `packages/docs`, 38 of these citations resolved to nothing and the gate
  // said so. The mapping is contract data (`citedFiles`), not something this
  // generator infers, precisely so a wrong path is a line in a reviewable
  // file rather than a lucky guess.
  const cited = Object.entries(obj.citedFiles ?? {})
  if (cited.length) {
    parts.push(
      'The notes below cite these files by basename:',
      '',
      '| basename | path |',
      '| --- | --- |',
      ...cited.map(([name, path]) => `| \`${name}\` | \`${path}\` |`),
      ''
    )
  }

  for (const [methodName, method] of Object.entries(obj.methods)) {
    parts.push(`## ${methodName}`, '')
    const flags = [
      `access \`${method.access}\``,
      `since ${method.since}`,
      // The docs render the whole file (README.md's output table): `ui` is
      // what the ACL and the router UI's client are generated from.
      `ui \`${method.ui}\``,
      `app \`${method.app}\``,
      `guard \`${method.guard}\`` + (method.guardSince != null ? ` (guardSince ${method.guardSince})` : '')
    ]
    parts.push(flags.join(' · '), '')
    parts.push('**args**', '', mdTable(Object.entries(method.args)))
    // Said here in prose because it is the only output that can say it. The
    // TS emitter marks `required` and stops: `requiredOneOf` is a choice
    // between keys, which an interface has no way to write down.
    parts.push(...requiredProse(method))
    // O06's `when`: the three conditions the "Three things these two arrays
    // deliberately do not carry" table (README.md) used to send a reader to
    // `note` for - a requirement depending on another arg's value, one
    // depending on the router, and a mutual exclusion - render here now,
    // read off the contract rather than retyped by hand into prose.
    for (const sentence of whenSentences(method)) parts.push(sentence, '')
    if (method.paging) {
      const pagingRows = Object.entries(method.paging).map(([k, v]) => [k, JSON.stringify(v)])
      parts.push('**paging**', '', mdTable(pagingRows))
    }
    parts.push('**reply**', '', mdTable(Object.entries(method.reply)))
    parts.push(`controller: \`${method.controller}\``, '')
    if (method.note) parts.push(`note: ${method.note}`, '')
    parts.push('---', '')
  }

  // `records` (T70): one `### Name` section per record, in the same order
  // the contract file lists them (alphabetical, README.md "The file, top to
  // bottom") - its `note`, a `built by:` line whose entries `builtByCitation`
  // renders citation-first (T70) so `scripts/check-docs.mjs` checks
  // each one the same way it checks a method `note`'s citations, and the
  // field table, an optional key spelled `key (optional)` since a bare `|`
  // column here would otherwise read the same as an always-present one.
  if (obj.records && Object.keys(obj.records).length > 0) {
    parts.push('## records', '')
    for (const [name, record] of Object.entries(obj.records)) {
      parts.push(`### ${name}`, '')
      if (record.note) parts.push(record.note, '')
      parts.push(`built by: ${record.builtBy.map(builtByCitation).join(', ')}`, '')
      const optional = new Set(record.optional ?? [])
      // A record field type can carry a literal `|` (`enumName|''`, T70's one
      // new suffix) - unescaped, that reads to a markdown table as an extra
      // column separator, not a character. Everything else `mdTable` renders
      // (args/reply/paging values) never carries one, so this escape is
      // local to the records table rather than added to `mdTable` itself.
      const rows = Object.entries(record.fields).map(([key, type]) => [
        optional.has(key) ? `${key} (optional)` : key,
        type.replace(/\|/g, '\\|')
      ])
      parts.push(mdTable(rows))
    }
  }

  if (Object.keys(obj.enums).length > 0) {
    parts.push('## enums used here', '')
    for (const [name, members] of Object.entries(obj.enums)) {
      parts.push(`- \`${name}\`: ${members.map((m) => `\`${m}\``).join(', ')}`)
    }
    parts.push('')
  }

  return { relPath: join('packages', 'docs', 'contract', `${objSlug(obj.object)}.md`), content: parts.join('\n') }
}

// ---------------------------------------------------------------------------
// emitTs — openwrt/main/agent/contract/*.gen.ts
// ---------------------------------------------------------------------------

function tsHeader(sources) {
  return blockComment(headerLines(sources)) + '\n'
}

/**
 * `optional` is asked per key rather than set for the whole interface: an
 * `args` interface has both kinds side by side - `bm.wanbind bind` refuses
 * without `id` and `wan` and carries eight keys it is happy to be sent
 * without - and a `reply` interface answers the same `true` for every key.
 */
function tsInterface(name, kind, fields, valueType, { optional = false } = {}) {
  if (fields.length === 0) return `export type ${name}${kind} = Record<string, never>\n`
  const isOptional = typeof optional === 'function' ? optional : () => optional
  const lines = fields.map(([key, value]) => `  ${tsIdent(key)}${isOptional(key) ? '?' : ''}: ${valueType(value)}`)
  return `export interface ${name}${kind} {\n${lines.join('\n')}\n}\n`
}

/**
 * `since apiVersion N` is not "safe to call once a daemon reports apiVersion
 * >= N": adding a method moves `contractRev` alone, never `apiVersion`
 * (README.md "What a contract file states"), so an additive method can be
 * absent from a daemon whose apiVersion already reads N - the caller's real
 * gate is the release, and an agent without the method answers
 * METHOD_NOT_FOUND (`agent.uc:241-243`). Spelling that out here rather than
 * promising a `>=` check the number cannot actually back.
 */
function sinceNote(obj, methodName, method, extra = '') {
  return `/** \`${obj.object} ${methodName}\` args - present from apiVersion ${method.since}; an additive method does not move apiVersion, so check the release before relying on \`>=\` alone.${extra} */`
}

/**
 * Optional unless the handler refuses without it.
 *
 * At the ubus protocol level every key of a template is optional - the daemon
 * declares the shape, and it is the handler underneath that decides what it
 * cannot proceed without. Marking all of them required, which is what this
 * emitter did first, contradicted the two commonest handlers on the router:
 * `tune_set` and `instance_set` read an absent key as "leave it as it is"
 * (`agent.uc:255-263`, `service.uc:7156-7158`). So the default is `?` and
 * `required` - read off the handler, method by method, and cited in each
 * method's `note` - is what takes it off again.
 *
 * `requiredOneOf` cannot be said in TypeScript: "`ip` or `mac`, and not both"
 * is a union of two interfaces, and generating one would rename the type every
 * call site already imports. Both keys stay optional here and the rule is
 * stated in the doc comment and in prose in `packages/docs/contract/*.md`.
 */
function emitArgsTs(obj) {
  const parts = [tsHeader(`\`packages/contract/${obj.object}.json\` (\`args\`)`)]
  for (const [methodName, method] of Object.entries(obj.methods)) {
    const name = pascalCase(methodName)
    const required = new Set(method.required ?? [])
    const groups = method.requiredOneOf ?? []
    // One doc comment, not two: a second `/** */` above the same declaration
    // replaces the first everywhere an editor shows it.
    const oneOf = groups.length === 0
      ? ''
      : ` Also refused without ${groups.map((g) => g.map((k) => `\`${k}\``).join(' or ')).join(', and without ')}` +
        ' - a choice TypeScript cannot express here, so those keys stay optional.'
    // O06: the same `when` sentences `emitDocs` renders under the args table,
    // appended to this one doc comment rather than typed a second time here.
    const whenExtra = whenSentences(method).map((s) => ` ${s}`).join('')
    parts.push(sinceNote(obj, methodName, method, oneOf + whenExtra))
    parts.push(tsInterface(name, 'Args', Object.entries(method.args), (v) => PRIMS[v].ts, { optional: (key) => !required.has(key) }))
  }
  return { relPath: join('openwrt', 'main', 'agent', 'contract', `${objSlug(obj.object)}.args.gen.ts`), content: parts.join('\n') }
}

/**
 * A `reply` or `records` field's type into TS. One function since T70
 * widened `reply` to exactly the vocabulary `records` fields already carried
 * (README.md "The type vocabulary") - `replyFieldType` and `recordFieldTs` used
 * to differ only in which raw strings each was ever handed, and now nothing
 * does. `used.enums` collects every enum a field references; the caller
 * (`emitRepliesTs` or `emitRecordsTs`) inlines each one into its OWN file
 * rather than importing it - each block is derived fresh from the same
 * `enums.json` entry `enums.gen.ts` reads, in the same generator run, so no
 * two copies can drift from one another, and a duplicate inline across two
 * files costs nothing a shared import would save. `used.records` collects
 * every Uppercase name a REPLY field references (a record-kind reference from
 * `emitRecordsTs`'s own call lands here too, but nothing downstream reads it
 * there - every name that file needs is `Object.keys(obj.records)` already):
 * `emitRepliesTs` turns a non-empty `used.records` into an `import type
 * { ... } from './<slug>.records.gen'` line for an object that HAS a
 * `records` block, or the old untyped `Record<string, unknown>` stub for one
 * that does not.
 */
function fieldTypeTs(raw, used) {
  const parsed = parseFieldType(raw)
  if (parsed.kind === 'prim') {
    const base = RECORD_PRIM_TS[parsed.base]
    const ts = parsed.array ? `${base}[]` : base
    return parsed.nullable ? `${ts} | null` : ts
  }
  if (parsed.kind === 'enumOrEmpty') {
    used.enums.add(parsed.base)
    return `${pascalCase(parsed.base)} | ''`
  }
  if (parsed.kind === 'enum') {
    used.enums.add(parsed.base)
    const name = pascalCase(parsed.base)
    return parsed.array ? `${name}[]` : name
  }
  // kind === 'record'
  used.records.add(parsed.base)
  const ts = parsed.array ? `${parsed.base}[]` : parsed.base
  return parsed.nullable ? `${ts} | null` : ts
}

/**
 * `built by:` renders each citation split at its first space - the token
 * before it in backticks, the rest (a function name, a parenthetical) left as
 * plain text - so `scripts/check-docs.mjs` can actually resolve it (T70,
 * README.md "records"). Backticking the WHOLE entry, as this
 * generator first did, put the trailing prose inside the same
 * backtick span as the path; that gate matches a citation against the FULL
 * text of a backticked span (`WITH_LINES` in check-docs.mjs is anchored start
 * to end), so `` `rows.uc:10-20 pushRow()` `` never matched it and was set
 * aside as merely citation-shaped, never actually examined.
 */
function builtByCitation(entry) {
  const space = entry.indexOf(' ')
  return space === -1 ? `\`${entry}\`` : `\`${entry.slice(0, space)}\`${entry.slice(space)}`
}

/** One doc comment per record: its `note` first when it has one, then a
 * `builtBy` line - each entry rendered by `builtByCitation` so
 * `scripts/check-docs.mjs` checks it the same way it checks a method `note`'s
 * citations. */
function recordDocComment(record) {
  const builtBy = record.builtBy.map(builtByCitation).join(', ')
  const notePart = record.note ? `${record.note} ` : ''
  return `/** ${notePart}Built by: ${builtBy}. */`
}

/** Required keys bare, `optional` keys `?` - unlike a `reply` interface
 * (always all-optional) or an `args` interface (optional unless `required`
 * names it), a record's `optional` array is the one place this generator
 * reads presence to MEAN "every other key always arrives" (README.md
 * "records": every key not listed there is always present). */
function tsRecordInterface(name, record, used) {
  const optionalKeys = new Set(record.optional ?? [])
  const lines = Object.entries(record.fields).map(
    ([key, type]) => `  ${tsIdent(key)}${optionalKeys.has(key) ? '?' : ''}: ${fieldTypeTs(type, used)}`
  )
  return `${recordDocComment(record)}\nexport interface ${name} {\n${lines.join('\n')}\n}\n`
}

/**
 * `openwrt/main/agent/contract/<slug>.records.gen.ts` - a record's own kind
 * file, split out of `<slug>.replies.gen.ts` in T70
 * (README.md "records"): `bm-wanbind.replies.gen.ts` was 649 lines
 * at 19 records and `bm.wanbind.json` carries 39 now, and
 * `scripts/check-size.mjs`'s 600-line ceiling on a `*.gen.ts` file carries no
 * allowlist, by design. `null` for an object with no `records` key at all -
 * it writes no file, so `scripts/check-contract.mjs`'s orphan check (every
 * file sitting in a directory an enabled emitter owns that this run did not
 * produce) never has one to complain about for it.
 */
function emitRecordsTs(obj, enumsRegistry) {
  if (obj.records == null) return null
  const used = { enums: new Set(), records: new Set() }
  const recordInterfaces = Object.keys(obj.records)
    .sort()
    .map((name) => tsRecordInterface(name, obj.records[name], used))

  const parts = [tsHeader(`\`packages/contract/${obj.object}.json\` (\`records\`)`)]
  const enumNames = [...used.enums].sort()
  if (enumNames.length > 0) {
    parts.push(
      '/** Inlined from `packages/contract/enums.json`, not imported - see `fieldTypeTs` in gen-contract.mjs. */'
    )
    for (const enumName of enumNames) {
      const entry = enumsRegistry.enums[enumName]
      const members = entry.members.map((m) => `'${m}'`).join(' | ')
      parts.push(`export type ${pascalCase(enumName)} = ${members}\n`)
    }
  }
  parts.push(...recordInterfaces)

  return { relPath: join('openwrt', 'main', 'agent', 'contract', `${objSlug(obj.object)}.records.gen.ts`), content: parts.join('\n') }
}

/**
 * Every field optional. `reply` records the union of keys across every
 * branch of the handler, not the shape of any one reply (README.md
 * "reply": "the key is still recorded once, and the disagreement goes in
 * `note`") - the contract has no per-branch presence data, so an interface
 * that marked every key required would promise a shape no single reply
 * necessarily has (T03 review; `bm.agent guard_status`'s not-armed branch is
 * `{ armed: false }` alone, four keys short of `GuardStatusReply` otherwise).
 * `openwrt/main/agent/tune.ts`'s hand-written `TuneApplied` already marks its
 * five variable keys this way for the same reason.
 */
function emitRepliesTs(obj, enumsRegistry) {
  const used = { enums: new Set(), records: new Set() }
  const bodies = []
  for (const [methodName, method] of Object.entries(obj.methods)) {
    const name = pascalCase(methodName)
    const doc = `/** \`${obj.object} ${methodName}\` reply - union of every branch's keys; every key optional because the contract does not record which branch contributes which (README.md "reply"). */`
    const body = tsInterface(name, 'Reply', Object.entries(method.reply), (v) => fieldTypeTs(v, used), { optional: true })
    bodies.push(doc, body)
  }

  // `records` (T70; its own kind file, `emitRecordsTs` above):
  // an object that defines the block gets its record interfaces from THAT
  // file, imported here by name rather than declared again - every Uppercase
  // name a reply key names is one of them, because `validateRecords` already
  // refused any that is not. An object with no `records` key at all (today
  // `bm.agent`) falls through to the old untyped stub path unchanged -
  // README.md "Uppercase".
  const hasRecords = obj.records != null

  const parts = [tsHeader(`\`packages/contract/${obj.object}.json\` (\`reply\`)`)]

  if (hasRecords) {
    const recordNames = [...used.records].sort()
    if (recordNames.length > 0) {
      // A same-folder import: `scripts/check-size.mjs`'s barrel rule allows a
      // target in the SAME directory (`targetDir === own`) with no barrel -
      // only a reach INTO a different folder needs one. That is the same rule
      // `tests/unit/openwrt-layer-gate.test.ts` "a folder may import its own
      // files directly" proves against this gate.
      parts.push(`import type { ${recordNames.join(', ')} } from './${objSlug(obj.object)}.records.gen'\n`)
    }
  }

  // Enum unions are inlined here, never imported from `./enums.gen` - see
  // `fieldTypeTs`'s comment. Computed after the reply bodies above, so every
  // enum a reply key names directly is covered; an enum only a RECORD field
  // names is `emitRecordsTs`'s own to inline, in its own file.
  const enumNames = [...used.enums].sort()
  if (enumNames.length > 0) {
    parts.push(
      '/** Inlined from `packages/contract/enums.json`, not imported - see `fieldTypeTs` in gen-contract.mjs. */'
    )
    for (const enumName of enumNames) {
      const entry = enumsRegistry.enums[enumName]
      const members = entry.members.map((m) => `'${m}'`).join(' | ')
      parts.push(`export type ${pascalCase(enumName)} = ${members}\n`)
    }
  }

  if (!hasRecords) {
    const recordNames = [...used.records].sort()
    if (recordNames.length > 0) {
      parts.push(
        '/** No structural definition at 2.5.0 (packages/contract/README.md, "Uppercase"). */'
      )
      for (const record of recordNames) parts.push(`export type ${record} = Record<string, unknown>\n`)
    }
  }

  parts.push(...bodies)
  return { relPath: join('openwrt', 'main', 'agent', 'contract', `${objSlug(obj.object)}.replies.gen.ts`), content: parts.join('\n') }
}

/**
 * Finds the single value every method in `entries` agrees on for one field
 * (`paging.pagingSince` or `guardSince`), scoped to `objShort(obj.object)
 * _<suffix>` - the shared machinery behind `pagingApiConstant` and
 * `guardApiConstant` below, which differ only in which methods they look at
 * and which field they read off each one.
 *
 * A disagreement never throws here - `emitEnumsTs` decides what to do with
 * it, so one object's bad data cannot take every other object's constant (or
 * every other emitter entirely) down with it (T03 review). `error` names the
 * methods that disagree; `note` names the methods that agree, so the comment
 * or the doc block visibly says which methods produced the number rather
 * than leaving it to be trusted.
 */
function sinceConstant(obj, suffix, fieldName, methods) {
  const name = `${objShort(obj.object).toUpperCase()}_${suffix}`
  const since = new Map()
  for (const [methodName, value] of methods) {
    if (value == null) continue
    const list = since.get(value) ?? []
    list.push(methodName)
    since.set(value, list)
  }

  if (since.size > 1) {
    const describe = [...since.entries()].map(([value, names]) => `${value} (${names.join(', ')})`).join(' vs ')
    return { name, value: null, note: null, error: `methods disagree on ${fieldName}: ${describe}` }
  }
  if (since.size === 1) {
    const [[value, names]] = since
    return { name, value, note: `from \`${fieldName}\` (${names.join(', ')}).`, error: null }
  }
  return { name, value: null, note: null, error: null, absentField: fieldName }
}

/**
 * `<SHORT>_PAGING_API` - the floor a caller checks with `>=` before it sends
 * a paging key (`limit`/`offset`/`filter`/`sort`) this object has not always
 * declared (README.md "guard and guardSince", "`paging`"). Read off every
 * method's `paging.pagingSince`, independent of `guardApiConstant` below -
 * an object can need one constant, the other, both (`bm.wanbind`,
 * `bm.pppoe`) or neither, and T70 is what stopped the two from being
 * conflated into a single, misnamed constant per object.
 */
function pagingApiConstant(obj) {
  return sinceConstant(
    obj,
    'PAGING_API',
    'paging.pagingSince',
    Object.entries(obj.methods).map(([methodName, method]) => [methodName, method.paging?.pagingSince])
  )
}

/**
 * `<SHORT>_GUARD_API` - the floor a caller checks with `>=` before it dares
 * send the `guard` argument at all (README.md "guard and guardSince"). Read
 * off `guardSince`, but only for a method whose `guard` is `"arm"` - the
 * closed list §5.2 names, the only methods `guardSince` describes anything
 * about.
 */
function guardApiConstant(obj) {
  return sinceConstant(
    obj,
    'GUARD_API',
    'guardSince',
    Object.entries(obj.methods)
      .filter(([, method]) => method.guard === 'arm')
      .map(([methodName, method]) => [methodName, method.guardSince])
  )
}

/**
 * `<SHORT>_PAGING` - every method of this object that pages, mapped to the
 * paging keys it declared BEFORE `pagingSince` (`paging.declaredBefore`).
 *
 * The floor above says when a paging key became safe to send; this says which
 * methods the question is even about, and which of them were already taking
 * `limit`/`offset` beforehand. A caller needs all three facts and cannot
 * derive any of them from the other two: `bm.wanbind waiting` has taken
 * `limit` since apiVersion 1 and `bm.wanbind bindings` refuses one below 4,
 * and ubus refuses the WHOLE call for an undeclared key - so a page walk that
 * guessed wrong would not read a short list, it would read nothing at all.
 *
 * Emitted as a map rather than as two arrays because a method that pages and
 * declares nothing beforehand is an empty array here, while a method that
 * does not page at all is simply absent - two states one array cannot tell
 * apart.
 */
function pagingTable(obj) {
  const rows = Object.entries(obj.methods)
    .filter(([, method]) => method.paging != null)
    .map(([methodName, method]) => [methodName, [...(method.paging.declaredBefore ?? [])]])
  return { name: `${objShort(obj.object).toUpperCase()}_PAGING`, rows }
}

/**
 * `<SHORT>_GUARD_METHODS` - §5.2's closed arming list for this object, read
 * off `guard: "arm"`.
 *
 * The `guard` argument goes only to these: every other method declares no
 * `guard` key at all, and ubus refuses a call carrying one it has no template
 * for. Generated rather than written out on the app side because the list is
 * the contract's and a second copy of it would be a copy that can drift.
 */
function guardMethodsConstant(obj) {
  return {
    name: `${objShort(obj.object).toUpperCase()}_GUARD_METHODS`,
    methods: Object.entries(obj.methods)
      .filter(([, method]) => method.guard === 'arm')
      .map(([methodName]) => methodName)
  }
}

function emitEnumsTs(objects, enumsRegistry) {
  const parts = [tsHeader('`packages/contract/enums.json`, `guardSince`, `paging.pagingSince`')]

  for (const [name, entry] of Object.entries(enumsRegistry.enums ?? {})) {
    const typeName = pascalCase(name)
    const members = entry.members.map((m) => `'${m}'`).join(' | ')
    parts.push(`export type ${typeName} = ${members}\n`)
    parts.push(`export const ${upperSnake(typeName)}_MEMBERS: ${typeName}[] = [${entry.members.map((m) => `'${m}'`).join(', ')}]\n`)
  }

  parts.push(
    blockComment([
      'The floors a caller checks with `>=` before sending a key this object',
      'has not always carried - two independent constants per object, see',
      '`pagingApiConstant`/`guardApiConstant` in gen-contract.mjs for how each',
      'is derived, and packages/contract/README.md "guard and guardSince".'
    ]) + '\n'
  )
  const errors = []
  for (const obj of objects) {
    for (const constant of [pagingApiConstant(obj), guardApiConstant(obj)]) {
      if (constant.error) {
        parts.push(`// ${constant.name} not emitted: ${obj.object} ${constant.error}.\n`)
        errors.push(`${obj.object} ${constant.error}`)
      } else if (constant.value == null) {
        parts.push(`// ${constant.name} not emitted: ${obj.object} carries no ${constant.absentField}.\n`)
      } else {
        parts.push(`/** ${constant.note} */`)
        parts.push(`export const ${constant.name} = ${constant.value}\n`)
      }
    }
  }

  parts.push(
    blockComment([
      'WHICH methods each floor above is about - the two tables T72 reads',
      'before it sends a `limit`, an `offset` or a `guard`. See `pagingTable`',
      'and `guardMethodsConstant` in gen-contract.mjs.'
    ]) + '\n'
  )
  for (const obj of objects) {
    const paging = pagingTable(obj)
    if (paging.rows.length) {
      const body = paging.rows
        .map(([methodName, before]) => `  ${methodName}: [${before.map((k) => `'${k}'`).join(', ')}]`)
        .join(',\n')
      parts.push('/** Paged method -> the paging keys it took before it paged (`paging.declaredBefore`). */')
      parts.push(`export const ${paging.name}: Readonly<Record<string, readonly string[]>> = {\n${body}\n}\n`)
    }

    const guarded = guardMethodsConstant(obj)
    if (guarded.methods.length) {
      parts.push('/** The methods that take a `guard` argument at all (`guard: "arm"`). */')
      parts.push(
        `export const ${guarded.name}: readonly string[] = [${guarded.methods.map((m) => `'${m}'`).join(', ')}]\n`
      )
    }
  }

  return { relPath: join('openwrt', 'main', 'agent', 'contract', 'enums.gen.ts'), content: parts.join('\n'), errors }
}

function emitTs(objects, enumsRegistry) {
  const files = []
  for (const obj of objects) {
    files.push(emitArgsTs(obj))
    // `emitRecordsTs` returns `null` for an object with no `records` key at
    // all (today `bm.agent`) - no file, so nothing pushed for it.
    const records = emitRecordsTs(obj, enumsRegistry)
    if (records) files.push(records)
    files.push(emitRepliesTs(obj, enumsRegistry))
  }
  files.push(emitEnumsTs(objects, enumsRegistry))
  return files
}

// ---------------------------------------------------------------------------
// emitContractCopy — packages/bm-agent/files/usr/share/bm/contract/<object>.json
// ---------------------------------------------------------------------------

function emitContractCopy(obj) {
  const copy = {
    about: `GENERATED by scripts/gen-contract.mjs from packages/contract/${obj.object}.json. Edit that file, not this one.`,
    ...obj
  }
  return {
    relPath: join('packages', 'bm-agent', 'files', 'usr', 'share', 'bm', 'contract', `${obj.object}.json`),
    content: JSON.stringify(copy, null, '\t') + '\n'
  }
}

// ---------------------------------------------------------------------------
// emitMethodsUc — <feature's own package>/files/usr/share/ucode/bm/<short>/view/methods_gen.uc
// ---------------------------------------------------------------------------

/**
 * D174: `gen.json.methods` turns this emitter on per OBJECT, not for every
 * object in the contract at once - T42 flips it on for `bm.agent` alone, T50
 * for `bm.pppoe`, T64 for `bm.wanbind`, because a router built against an
 * object whose controllers do not exist yet has nothing for `view/ubus.uc`
 * to bind `methods_gen.uc`'s `controller` strings to (§1.3; packages/
 * contract/README.md "controller" - "no controller exists before M3").
 * `false`/absent is 2.5.0: nothing emitted. `true` is every object at once (a
 * golden-test fixture, or the eventual milestone that turns every object on
 * together, is entitled to want that). An array names exactly the objects
 * switched on, and a name that is not one of the contract's own objects is
 * refused HERE, by name, rather than silently matching nothing - the same
 * rule `enabledSet` already applies to a bad `--only`/`--force` name.
 *
 * Called from `loadContractDir` once, to validate the shape for every
 * caller (gen-contract's own `main` and check-contract.mjs alike), and again
 * wherever the actual enabled set is needed - the answer depends on
 * `objects`, which `loadContractDir` does not hand back bundled with `gen`.
 */
function methodsEnabledObjects(methodsField, objects) {
  if (methodsField === false || methodsField == null) return new Set()
  if (methodsField === true) return new Set(objects.map((o) => o.object))
  if (Array.isArray(methodsField)) {
    const known = new Set(objects.map((o) => o.object))
    const unknown = methodsField.filter((name) => !known.has(name))
    if (unknown.length > 0) {
      throw new Error(
        `packages/contract/gen.json: methods names ${unknown.map((n) => JSON.stringify(n)).join(', ')}, which ${unknown.length === 1 ? 'is' : 'are'} not one of the contract objects (${[...known].sort().join(', ')})`
      )
    }
    return new Set(methodsField)
  }
  throw new Error(`packages/contract/gen.json: methods must be false, true, or an array of object names; got ${JSON.stringify(methodsField)}`)
}

/**
 * The one relPath `emitMethodsUc` ever writes for an object -
 * `packages/<feature>/files/usr/share/ucode/bm/<short>/view/methods_gen.uc`
 * (§1.1) - factored out so `scripts/check-contract.mjs` can compute where a
 * NOT-enabled object's file would land without calling the emitter itself
 * (its own orphan check for a methods_gen.uc left behind by narrowing
 * gen.json.methods, D174).
 */
function methodsUcRelPath(obj) {
  return join('packages', obj.feature, 'files', 'usr', 'share', 'ucode', 'bm', objShort(obj.object), 'view', 'methods_gen.uc')
}

/** The typed template literal §1.3 says ubus's policy builder wants. */
function ucTemplateLiteral(type) {
  return { string: "''", int: '0', bool: 'false', array: '[]', object: '{}' }[type]
}

function ucObjectLiteral(entries, indent) {
  if (entries.length === 0) return '{}'
  const pad = '\t'.repeat(indent)
  const closePad = '\t'.repeat(indent - 1)
  const lines = entries.map(([key, value]) => `${pad}${key}: ${value}`)
  return `{\n${lines.join(',\n')}\n${closePad}}`
}

function emitMethodsUc(obj) {
  const lines = [
    blockComment(headerLines(`\`packages/contract/${obj.object}.json\``), { lineComment: true }),
    '//',
    blockComment(
      [
        'A pure data table: no imports, so this file loads whether or not every',
        "controller it names exists yet (design.md §1.3). `view/ubus.uc` binds each",
        '`controller` string to the function it imports itself.'
      ],
      { lineComment: true }
    ),
    '',
    'export const methods = {'
  ]

  const methodNames = Object.keys(obj.methods)
  methodNames.forEach((methodName, index) => {
    const method = obj.methods[methodName]
    const argEntries = Object.entries(method.args).map(([k, v]) => [k, ucTemplateLiteral(v)])
    argEntries.push(['ubus_rpc_session', "''"])

    const fieldLines = [
      `\t\targs: ${ucObjectLiteral(argEntries, 3)}`,
      `\t\taccess: '${method.access}'`,
      `\t\tcontroller: '${method.controller}'`,
      `\t\tguard: '${method.guard}'`
    ]
    if (method.paging) {
      const pagingEntries = Object.entries(method.paging).map(([k, v]) => [
        k,
        typeof v === 'string' ? `'${v}'` : JSON.stringify(v)
      ])
      fieldLines.push(`\t\tpaging: ${ucObjectLiteral(pagingEntries, 3)}`)
    }

    lines.push(`\t${methodName}: {`)
    lines.push(fieldLines.join(',\n'))
    lines.push(`\t}${index < methodNames.length - 1 ? ',' : ''}`)
  })

  lines.push('};')

  return {
    relPath: methodsUcRelPath(obj),
    content: lines.join('\n') + '\n'
  }
}

// ---------------------------------------------------------------------------
// emitAcl — packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json
// ---------------------------------------------------------------------------

/**
 * The one ACL part no contract field states (README.md "The ACL part this
 * file does not state"): `description`, the package's own sentence about who
 * should be given this group - carried here, not derived. The `uci` read
 * bucket the LuCI-era file carried is gone since T75 (design §6b): the router
 * UI never reads a uci file itself, and `bm.status config` - a ubus method
 * this contract grants like any other - is its one road to one. Method order
 * inside a bucket follows contract order; `scripts/check-contract.mjs` holds
 * the file byte-equal to this output (check 1) and ties every grant to the
 * contract both ways (check 2b).
 */
const ACL_GROUP = 'bm-ui'
const ACL_DESCRIPTION =
  "Read and drive the Bored Manager daemons: snapshots, the commit-confirm guard, the updater, the PPPoE Dialer and the WAN bindings. Reading the pools and their sessions returns the account name each one dials with (never a password), creating or editing a pool sends account credentials over this connection, and a session with this grant can put any client on any WAN or take every binding rule off the router, so grant it to the same people who would be given the router's root password."

/** The methods the router UI may call: `ui:true` and in an ACL bucket. The
 * ACL and the client read the same two fields through this one function, so
 * they cannot reach two different answers (`access:"none"` already implies
 * `ui:false` - README.md, D1, check 6 - and is tested here anyway rather than
 * trusted). */
function uiMethods(obj) {
  return Object.entries(obj.methods).filter(([, method]) => method.ui === true && method.access !== 'none')
}

function emitAcl(objects) {
  const read = {}
  const write = {}

  for (const obj of objects) {
    for (const [methodName, method] of uiMethods(obj)) {
      if (method.access === 'read') {
        read[obj.object] = read[obj.object] ?? []
        read[obj.object].push(methodName)
      } else if (method.access === 'write') {
        write[obj.object] = write[obj.object] ?? []
        write[obj.object].push(methodName)
      }
    }
  }

  const acl = {
    [ACL_GROUP]: {
      description: ACL_DESCRIPTION,
      read: { ubus: read },
      write: { ubus: write }
    }
  }

  return {
    relPath: join('packages', 'bm-ui', 'files', 'usr', 'share', 'rpcd', 'acl.d', 'bm-ui.json'),
    // No embedded header: this is strict JSON with a real consumer (rpcd's ACL
    // loader), and an extra top-level key would be read as a second group.
    // JSON cannot carry a comment either (packages/contract/README.md "JSON
    // has no comments").
    content: JSON.stringify(acl, null, '\t') + '\n'
  }
}

// ---------------------------------------------------------------------------
// emitClientTs — packages/bm-ui/src/api/client.gen.ts
// ---------------------------------------------------------------------------

/** `bm.agent` -> `agent`: the namespace an object's client functions live in. */
function clientNamespace(object) {
  return camelCase(objShort(object))
}

/** `bm.agent` -> `Agent`: the prefix of the two type-only namespaces the
 * client imports for an object (`AgentArgs`, `AgentReplies`) - the same names
 * the module's own barrel re-exports them under (`agent/contract/index.ts`). */
function clientTypePrefix(object) {
  return pascalCase(objShort(object))
}

/** A JSON value as a one-line TS literal, strings single-quoted - the metadata
 * tables are plain data, and `as const` on the table keeps every string a
 * literal type a form or a table can switch on. */
function tsLiteral(value) {
  if (Array.isArray(value)) return `[${value.map(tsLiteral).join(', ')}]`
  if (value && typeof value === 'object') {
    const entries = Object.entries(value)
    if (entries.length === 0) return '{}'
    return `{ ${entries.map(([key, inner]) => `${tsIdent(key)}: ${tsLiteral(inner)}`).join(', ')} }`
  }
  if (typeof value === 'string') return `'${tsString(value)}'`
  return JSON.stringify(value)
}

/** `{ 'bm.agent': { info: <entry> }, ... }` over the `ui:true` methods `pick`
 * answers non-null for; an object with none is left out rather than written
 * as `{}` - there is nothing for a page to look up there. */
function clientTable(objects, pick) {
  const groups = []
  for (const obj of objects) {
    const rows = []
    for (const [methodName, method] of uiMethods(obj)) {
      const entry = pick(method)
      if (entry === undefined) continue
      rows.push(`    ${tsIdent(methodName)}: ${tsLiteral(entry)}`)
    }
    if (rows.length) groups.push(`  '${obj.object}': {\n${rows.join(',\n')}\n  }`)
  }
  return groups.length ? `{\n${groups.join(',\n')}\n} as const` : '{} as const'
}

/**
 * The router UI's typed client (§6b, D437): one namespace per contract object
 * and one function per `ui:true` method, named `camelCase(method)` for every
 * method alike - the 32 `luciName` overrides the LuCI client needed are gone
 * with it. Args and replies are the module's own generated interfaces
 * (`emitArgsTs`/`emitRepliesTs`), imported for their types only through the
 * `@contract` alias, so the page and the module read one copy of every type.
 *
 * `ui:true` is also what the ACL is generated from (`emitAcl`), and
 * `packages/ci/ui/usage.mjs` (check 8) holds it to the functions the pages
 * actually reference - so a function in this file that no page names is a
 * grant nobody uses, and check 8 says so.
 */
function emitClientTs(objects) {
  const withMethods = objects.filter((obj) => uiMethods(obj).length > 0)
  const lines = [
    blockComment(headerLines('`packages/contract/*.json` (`ui:true` methods)')),
    '',
    blockComment([
      'One namespace per contract object, one function per `ui:true` method. A',
      'function resolves to the reply, or rejects with the `UbusError` `./ubus`',
      'describes; pages call these through `ask`/`run` (`./run`), which never',
      'reject and turn every failure into a sentence. The tables below are the',
      'same contract, read by forms (`ARGS`), paged tables (`PAGING`), the guard',
      '(`GUARD`) and feature detection (`SINCE`) - each lists `ui:true` methods',
      'only, so a page cannot lean on a method the ACL does not grant.'
    ]),
    '',
    "import { call } from './ubus'"
  ]
  for (const obj of withMethods) {
    const prefix = clientTypePrefix(obj.object)
    lines.push(`import type * as ${prefix}Args from '@contract/${objSlug(obj.object)}.args.gen'`)
    lines.push(`import type * as ${prefix}Replies from '@contract/${objSlug(obj.object)}.replies.gen'`)
  }
  lines.push('')

  for (const obj of objects) {
    const namespace = clientNamespace(obj.object)
    const methods = uiMethods(obj)
    if (methods.length === 0) {
      lines.push(`/** \`${obj.object}\` - apiVersion ${obj.apiVersion}, contractRev ${obj.contractRev}; no \`ui:true\` method yet. */`)
      lines.push(`export const ${namespace} = {} as const`)
      lines.push('')
      continue
    }
    const prefix = clientTypePrefix(obj.object)
    lines.push(`/** \`${obj.object}\` - apiVersion ${obj.apiVersion}, contractRev ${obj.contractRev}. */`)
    lines.push(`export const ${namespace} = {`)
    const fns = methods.map(([methodName, method]) => {
      const argsType = `${prefix}Args.${pascalCase(methodName)}Args`
      const replyType = `${prefix}Replies.${pascalCase(methodName)}Reply`
      const optional = (method.required ?? []).length === 0 && (method.requiredOneOf ?? []).length === 0
      return [
        `  /** \`${obj.object} ${methodName}\` - ${method.access}, since apiVersion ${method.since}. */`,
        `  ${camelCase(methodName)}: (args: ${argsType}${optional ? ' = {}' : ''}): Promise<${replyType}> =>`,
        `    call<${replyType}>('${obj.object}', '${methodName}', args)`
      ].join('\n')
    })
    lines.push(fns.join(',\n'))
    lines.push('} as const')
    lines.push('')
  }

  lines.push('/** Every `ui:true` method\'s argument template, `required` and `requiredOneOf` - what a form is built from. */')
  lines.push(
    `export const ARGS = ${clientTable(objects, (method) => ({
      args: method.args ?? {},
      required: method.required ?? [],
      requiredOneOf: method.requiredOneOf ?? []
    }))}`
  )
  lines.push('')
  lines.push('/** Every paged `ui:true` method\'s `paging` block - the sort keys and filter fields its table may send. */')
  lines.push(`export const PAGING = ${clientTable(objects, (method) => method.paging ?? undefined)}`)
  lines.push('')
  lines.push('/** Every `ui:true` method on the arming list (`guard: "arm"`) -> the apiVersion its `guard` key arrived in (`null`: not recorded). */')
  lines.push(`export const GUARD = ${clientTable(objects, (method) => (method.guard === 'arm' ? (method.guardSince ?? null) : undefined))}`)
  lines.push('')
  lines.push('/** Every `ui:true` method -> its contract `since`, for a router that publishes no `methods[]` to read. */')
  lines.push(`export const SINCE = ${clientTable(objects, (method) => method.since)}`)

  return {
    relPath: join('packages', 'bm-ui', 'src', 'api', 'client.gen.ts'),
    content: lines.join('\n') + '\n'
  }
}

// ---------------------------------------------------------------------------
// emitVocabTs — packages/bm-ui/src/i18n/vocab.gen.ts
// ---------------------------------------------------------------------------

/**
 * Every enum member that has a `labels` entry in `enums.json`, as a catalogue
 * key. `N_()` marks the English sentence for `scripts/check-ui.mjs`'s
 * catalogue tie without translating it; `label()` translates at render time,
 * because the language can change after this module has loaded. A member with
 * no label would read as its own wire token, untranslated; since T76 decided
 * O07 every member has one. An enum with no label at all is left out, so
 * `label()` refuses it at compile time.
 */
function emitVocabTs(enumsRegistry) {
  const groups = []
  for (const [name, entry] of Object.entries(enumsRegistry.enums ?? {})) {
    const labels = entry.labels ?? {}
    const rows = entry.members
      .filter((member) => labels[member]?.label)
      .map((member) => `    ${tsIdent(member)}: N_('${tsString(labels[member].label)}')`)
    if (rows.length) groups.push(`  ${tsIdent(name)}: {\n${rows.join(',\n')}\n  }`)
  }

  const lines = [
    blockComment(headerLines('`packages/contract/enums.json`')),
    '',
    "import { N_, t } from './t'",
    '',
    '/** Enum -> member -> the English sentence a page shows for it (a catalogue key). */',
    `export const LABELS = {\n${groups.join(',\n')}\n} as const`,
    '',
    'export type LabelledEnum = keyof typeof LABELS',
    '',
    '/** The sentence for `member` of `enumName`, translated; the member itself when it has no label. */',
    'export function label(enumName: LabelledEnum, member: string): string {',
    '  const table: Readonly<Record<string, string>> = LABELS[enumName]',
    '  const text = table[member]',
    '  return text === undefined ? member : t(text)',
    '}'
  ]

  return {
    relPath: join('packages', 'bm-ui', 'src', 'i18n', 'vocab.gen.ts'),
    content: lines.join('\n') + '\n'
  }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function writeGenerated(root, file) {
  const full = join(root, file.relPath)
  mkdirSync(dirname(full), { recursive: true })
  writeFileSync(full, file.content)
  return full
}

function parseArgs(argv) {
  const opts = { contractDir: CONTRACT_DIR_DEFAULT, root: ROOT, force: [], only: null, quiet: false }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--quiet') opts.quiet = true
    else if (arg === '--contract-dir') opts.contractDir = resolve(argv[++i])
    else if (arg === '--out' || arg === '--root') opts.root = resolve(argv[++i])
    else if (arg === '--force') opts.force = argv[++i].split(',').filter(Boolean)
    else if (arg === '--only') opts.only = argv[++i].split(',').filter(Boolean)
    else throw new Error(`gen-contract.mjs: unknown argument ${arg}`)
  }
  return opts
}

/**
 * `--only`/`--force` are the two ways to reach an emitter `gen.json` has not
 * switched on yet, which is the whole point of carrying every emitter
 * whether or not it is enabled (module header, "An emitter nobody can run").
 * A misspelled name used to be accepted, produce zero files (`--only`) or a
 * silent no-op addition (`--force`), and still exit 0 - a tool driven
 * entirely by name needs the name checked (T03 review).
 *
 * `methods` is the one key `gen[key]` alone cannot answer truthfully since
 * D174: it may be an array naming a SUBSET of objects, and `[]` is truthy in
 * JS regardless of length, so a bare `gen.methods` read would call an empty
 * array "on" - `methodsEnabledObjects(...).size > 0` is what "this run
 * enables the methods emitter for at least one object" actually means.
 */
function enabledSet(gen, opts, objects) {
  const requested = [...(opts.only ?? []), ...opts.force]
  const unknown = requested.filter((name) => !EMITTER_KEYS.includes(name))
  if (unknown.length > 0) {
    throw new Error(
      `gen-contract.mjs: unknown emitter ${unknown.map((n) => JSON.stringify(n)).join(', ')} (valid: ${EMITTER_KEYS.join(', ')})`
    )
  }
  if (opts.only) return new Set(opts.only)
  const methodsOn = methodsEnabledObjects(gen.methods, objects).size > 0
  const set = new Set(EMITTER_KEYS.filter((key) => (key === 'methods' ? methodsOn : gen[key])))
  for (const key of opts.force) set.add(key)
  return set
}

function main() {
  const opts = parseArgs(process.argv.slice(2))

  const { objects, enums, gen } = loadContractDir(opts.contractDir)
  const enabled = enabledSet(gen, opts, objects)
  const written = []
  const problems = []

  if (enabled.has('docs')) for (const obj of objects) written.push(writeGenerated(opts.root, emitDocs(obj)))
  if (enabled.has('ts')) {
    for (const file of emitTs(objects, enums)) {
      written.push(writeGenerated(opts.root, file))
      if (file.errors) problems.push(...file.errors)
    }
  }
  if (enabled.has('contractCopy')) for (const obj of objects) written.push(writeGenerated(opts.root, emitContractCopy(obj)))
  if (enabled.has('methods')) {
    // `--only`/`--force methods` reaches the emitter regardless of gen.json
    // (module header, "An emitter nobody can run") - for `methods` that means
    // every object, not just gen.json.methods' array, the same way forcing
    // `docs`/`ts`/etc. ignores their own boolean rather than half-obeying it.
    const forcedMethods = (opts.only && opts.only.includes('methods')) || opts.force.includes('methods')
    const methodsObjects = forcedMethods ? new Set(objects.map((o) => o.object)) : methodsEnabledObjects(gen.methods, objects)
    for (const obj of objects) {
      if (methodsObjects.has(obj.object)) written.push(writeGenerated(opts.root, emitMethodsUc(obj)))
    }
  }
  if (enabled.has('acl') && objects.length > 0) written.push(writeGenerated(opts.root, emitAcl(objects)))
  if (enabled.has('ui') && objects.length > 0) {
    written.push(writeGenerated(opts.root, emitClientTs(objects)))
    written.push(writeGenerated(opts.root, emitVocabTs(enums)))
  }

  if (!opts.quiet) {
    for (const path of written) console.log(`wrote ${relative(opts.root, path).split('\\').join('/')}`)
    console.log(
      `ok    ${written.length} file(s) from ${objects.length} object(s); enabled: ${[...enabled].sort().join(', ') || '(none)'}`
    )
  }

  // Every other object's files are already written above - only the
  // offending object's *_PAGING_API/*_GUARD_API constant was withheld
  // (`emitEnumsTs`'s comment names it), so this is reported rather than
  // thrown: a `guardSince`/`pagingSince` disagreement is a contract-data
  // problem, not a reason to hand back nothing at all (T03 review).
  if (problems.length > 0) {
    for (const problem of problems) console.error(`error ${problem}`)
    process.exitCode = 1
  }
}

const isMain = (() => {
  try {
    return resolve(process.argv[1] ?? '') === resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isMain) main()

export {
  loadContractDir,
  emitDocs,
  emitTs,
  emitArgsTs,
  emitRecordsTs,
  emitRepliesTs,
  emitEnumsTs,
  emitContractCopy,
  emitMethodsUc,
  emitAcl,
  emitClientTs,
  emitVocabTs,
  pagingApiConstant,
  guardApiConstant,
  methodsEnabledObjects,
  methodsUcRelPath,
  whenSentences,
  objSlug,
  objShort,
  pascalCase,
  camelCase
}
