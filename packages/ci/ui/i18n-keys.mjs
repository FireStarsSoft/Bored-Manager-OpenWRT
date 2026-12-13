// i18n-keys.mjs - every sentence the router UI marks for its catalogue, read
// off the TypeScript AST (design §6b, D438): the string literal each call to
// `t()` or `N_()` from `src/i18n/t.ts` carries. `scripts/check-ui.mjs` holds
// the set equal to `src/i18n/vi.json`'s keys both ways, and
// `scripts/ui-i18n.mjs` rewrites `vi.json` from it.
//
// A call is recognised by what its callee RESOLVES to, through the checker,
// not by its spelling - so `import { t as tr }` is still read, and a local
// function that happens to be called `t` is not. A call whose argument is not
// a literal cannot be read at all, and is a problem anywhere but `src/i18n/`
// itself, where `label()` translates a sentence `N_()` has already marked.

import { join, sep } from 'node:path'

import ts from 'typescript'

import { lineOf, rel, resolved, SRC, uiProgram } from './program.mjs'

const T_FILE = join(SRC, 'i18n', 't.ts')
const I18N_DIR = join(SRC, 'i18n') + sep

/** `{keys, problems}`: `keys` sentence -> the `file:line`s that mark it. */
export function catalogueKeys({ root }) {
  const { program, checker, files } = uiProgram(root)
  const problems = []
  const keys = new Map()
  const tFile = program.getSourceFile(join(root, T_FILE))
  if (!tFile) return { keys, problems: [`${T_FILE.split(sep).join('/')}: missing`] }

  const markers = new Set()
  for (const statement of tFile.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name && (statement.name.text === 't' || statement.name.text === 'N_')) {
      const symbol = checker.getSymbolAtLocation(statement.name)
      if (symbol) markers.add(symbol)
    }
  }

  for (const file of files) {
    const sourceFile = program.getSourceFile(file)
    if (!sourceFile) continue
    const inI18n = file.startsWith(join(root, I18N_DIR))
    const visit = (node) => {
      if (ts.isIdentifier(node) && !(ts.isFunctionDeclaration(node.parent) && node.parent.name === node)) {
        const symbol = resolved(checker, node)
        if (symbol && markers.has(symbol)) {
          const parent = node.parent
          const where = `${rel(root, file)}:${lineOf(node)}`
          if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent)) {
            // the import: nothing marked yet
          } else if (ts.isCallExpression(parent) && parent.expression === node) {
            const [first] = parent.arguments
            if (first && (ts.isStringLiteral(first) || ts.isNoSubstitutionTemplateLiteral(first))) {
              const list = keys.get(first.text) ?? []
              list.push(where)
              keys.set(first.text, list)
            } else if (!inI18n) {
              problems.push(`${where}: ${node.text}() is given a computed sentence - the catalogue gate reads only a literal; write the sentence out, or mark it with N_() where it is defined`)
            }
          } else if (!inI18n) {
            problems.push(`${where}: ${node.text} is used without being called on a literal - the catalogue gate cannot read what it would translate`)
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sourceFile)
  }
  return { keys, problems }
}
