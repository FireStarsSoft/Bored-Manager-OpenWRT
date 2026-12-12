// usage.mjs - which contract methods the router UI actually references, read
// statically (design §6b, check 8 in `scripts/check-contract.mjs`).
//
// `src/api/client.gen.ts` exports one namespace per contract object
// (`agent`, `wanbind`, `pppoe`, `status`) whose members are the `ui:true`
// methods' client functions, each calling `call('<object>', '<method>', args)`.
// A page reaches a method by referencing its function; this walks every
// non-test source file under `packages/bm-ui/src/`, resolves every identifier
// through the TypeScript checker, and records each use of a client namespace:
//
//   agent.info              -> bm.agent info
//   agent['info']           -> bm.agent info
//   const { info } = agent  -> bm.agent info
//   agent.stats             -> bm.agent stats, even though client.gen.ts has
//                              no such member: the page wants a method the
//                              contract says is ui:false, and check 8 names it
//
// D7's helper rule holds by construction: a helper that names `agent.info` is
// itself a reference, wherever it is called from. What a static reading cannot
// resolve is a problem, never a guess - a computed `agent[name]`, or a
// namespace handed over whole (`f(agent)`, `{...agent}`), which would let any
// member be called.

import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import ts from 'typescript'

import { camelCase, objShort } from '../../../scripts/gen-contract.mjs'
import { lineOf, rel, resolved, SRC, uiProgram } from './program.mjs'

const CLIENT = join(SRC, 'api', 'client.gen.ts')
const CONTRACT_OBJECTS = ['bm.agent', 'bm.wanbind', 'bm.pppoe', 'bm.status']

/** namespace -> object, and (namespace, member) -> method, for every contract method, ui:true or not. */
function contractNames(root) {
  const byNamespace = new Map()
  for (const object of CONTRACT_OBJECTS) {
    const contract = JSON.parse(readFileSync(join(root, 'packages', 'contract', `${object}.json`), 'utf8'))
    const members = new Map()
    for (const method of Object.keys(contract.methods)) members.set(camelCase(method), method)
    byNamespace.set(camelCase(objShort(object)), { object, members })
  }
  return byNamespace
}

/** The client's namespace symbols - one per contract object, named as `names` has them; the
 * metadata tables beside them (`ARGS`, `PAGING`, `GUARD`, `SINCE`) are data, not calls - each
 * with the (object, method) its declared members call. */
function clientNamespaces(checker, clientFile, names) {
  const namespaces = new Map()
  for (const statement of clientFile.statements) {
    if (!ts.isVariableStatement(statement)) continue
    for (const decl of statement.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || !names.has(decl.name.text)) continue
      let init = decl.initializer
      while (init && (ts.isAsExpression(init) || ts.isSatisfiesExpression(init) || ts.isParenthesizedExpression(init))) init = init.expression
      if (!init || !ts.isObjectLiteralExpression(init)) continue
      const symbol = checker.getSymbolAtLocation(decl.name)
      if (!symbol) continue
      const members = new Map()
      for (const prop of init.properties) {
        if (!ts.isPropertyAssignment(prop) || !ts.isIdentifier(prop.name)) continue
        let found = null
        const visit = (node) => {
          if (found) return
          if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'call') {
            const [object, method] = node.arguments
            if (object && method && ts.isStringLiteral(object) && ts.isStringLiteral(method)) found = { object: object.text, method: method.text }
            return
          }
          ts.forEachChild(node, visit)
        }
        visit(prop.initializer)
        if (found) members.set(prop.name.text, found)
      }
      namespaces.set(symbol, { name: decl.name.text, members })
    }
  }
  return namespaces
}

/**
 * `{union, files, problems}`: `union` every `"<object> <method>"` some source
 * references; `files` each source file's own reaches, `{object, method, via,
 * line}`; `problems` every use no static reading can resolve, as a sentence
 * naming the file and line.
 */
export function uiUsage({ root }) {
  const { program, checker, files } = uiProgram(root)
  const problems = []
  const clientPath = join(root, CLIENT)
  const clientFile = program.getSourceFile(clientPath)
  if (!clientFile) {
    return { union: [], files: {}, problems: [`${CLIENT.split('\\').join('/')}: missing - run node scripts/gen-contract.mjs`] }
  }
  const names = contractNames(root)
  const namespaces = clientNamespaces(checker, clientFile, names)
  const union = new Set()
  const out = {}

  const record = (file, node, namespace, member, via) => {
    const declared = namespace.members.get(member)
    const fallback = names.get(namespace.name)
    const target = declared ?? (fallback?.members.has(member) ? { object: fallback.object, method: fallback.members.get(member) } : null)
    const where = `${rel(root, file)}:${lineOf(node)}`
    if (!target) {
      problems.push(`${where}: ${via} names no method of ${fallback?.object ?? namespace.name} - neither src/api/client.gen.ts nor the contract has "${member}"`)
      return
    }
    union.add(`${target.object} ${target.method}`)
    const entry = (out[rel(root, file)] ??= { reaches: [] })
    entry.reaches.push({ object: target.object, method: target.method, via, line: lineOf(node) })
  }

  for (const file of files) {
    if (file === clientPath) continue
    const sourceFile = program.getSourceFile(file)
    if (!sourceFile) continue
    const visit = (node) => {
      if (ts.isIdentifier(node)) {
        const symbol = resolved(checker, node)
        const namespace = symbol ? namespaces.get(symbol) : undefined
        if (namespace) {
          // `client.agent` (a namespace import of the client) is the same
          // reference as a bare `agent`: read what is done with the whole.
          const ref = ts.isPropertyAccessExpression(node.parent) && node.parent.name === node ? node.parent : node
          const parent = ref.parent
          const where = `${rel(root, file)}:${lineOf(node)}`
          if (ts.isImportSpecifier(node.parent) || ts.isExportSpecifier(node.parent) || ts.isImportClause(node.parent)) {
            // the import itself: a name brought in, nothing called yet
          } else if (ts.isPropertyAccessExpression(parent) && parent.expression === ref) {
            record(file, parent, namespace, parent.name.text, `${node.text}.${parent.name.text}`)
          } else if (ts.isElementAccessExpression(parent) && parent.expression === ref) {
            const arg = parent.argumentExpression
            if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) record(file, parent, namespace, arg.text, `${node.text}['${arg.text}']`)
            else problems.push(`${where}: ${node.text}[...] is a computed member - no static reading can tell which methods it reaches; name each function`)
          } else if (ts.isVariableDeclaration(parent) && parent.initializer === ref && ts.isObjectBindingPattern(parent.name)) {
            for (const element of parent.name.elements) {
              const key = element.propertyName ?? element.name
              if (element.dotDotDotToken || !ts.isIdentifier(key)) {
                problems.push(`${where}: a rest or computed destructuring of ${node.text} - no static reading can tell which methods it reaches`)
                continue
              }
              record(file, element, namespace, key.text, `{ ${key.text} } = ${node.text}`)
            }
          } else {
            problems.push(`${where}: ${node.text} is handed over whole - any of its functions could be called from there, so name each function instead`)
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sourceFile)
  }

  return { union: [...union].sort(), files: out, problems }
}
