// program.mjs - one TypeScript program over the router UI's sources, built
// with the same compiler options `tsconfig.ui.json` gives `tsc`, for the two
// static readers that need the type checker: `usage.mjs` (which client
// functions a page references - check 8) and `i18n-keys.mjs` (which sentences
// a page marks for the catalogue). Resolving through the checker rather than
// matching text is what makes an alias, a destructured name or a helper land
// on the declaration it came from.
//
// Test files are left out, and so is `src/test/` (the test setup and the
// helpers that stand the mock router behind `fetch`): a test that names a
// client function to fake it is not a page that calls it.

import { readdirSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

import ts from 'typescript'

export const SRC = join('packages', 'bm-ui', 'src')

const TEST_FILE = /\.test\.tsx?$/

export function sourceFiles(root) {
  const out = []
  const tests = join(root, SRC, 'test')
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name)
      if (full === tests) continue
      if (statSync(full).isDirectory()) walk(full)
      else if (/\.tsx?$/.test(name) && !name.endsWith('.d.ts') && !TEST_FILE.test(name)) out.push(full)
    }
  }
  walk(join(root, SRC))
  return out
}

export function compilerOptions(root) {
  const configPath = join(root, 'tsconfig.ui.json')
  const read = ts.readConfigFile(configPath, ts.sys.readFile)
  if (read.error) throw new Error(`tsconfig.ui.json: ${ts.flattenDiagnosticMessageText(read.error.messageText, '\n')}`)
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, root, { noEmit: true }, configPath)
  return parsed.options
}

/** `{program, checker, files}` - `files` the non-test sources, absolute paths. */
export function uiProgram(root) {
  const files = sourceFiles(root)
  const program = ts.createProgram(files, compilerOptions(root))
  return { program, checker: program.getTypeChecker(), files }
}

/** A path as the gates print it: repository-relative, forward slashes. */
export function rel(root, file) {
  return relative(root, file).split(sep).join('/')
}

/** The symbol an identifier stands for, through any import alias. */
export function resolved(checker, node) {
  let symbol = checker.getSymbolAtLocation(node)
  if (symbol && symbol.flags & ts.SymbolFlags.Alias) symbol = checker.getAliasedSymbol(symbol)
  return symbol ?? null
}

/** 1-based line of `node` in its file. */
export function lineOf(node) {
  const sourceFile = node.getSourceFile()
  return sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1
}
