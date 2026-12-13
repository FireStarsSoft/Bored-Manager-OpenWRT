// @vitest-environment node
//
// `Confirm` must not compile without a consequence (design T76's expected
// result; the UI contract "a consequence sentence required
// by its props type"). A `// @ts-expect-error` in a source file would say the
// same to `tsc`, but only a test that names the missing property can fail for
// the RIGHT reason: this one compiles a two-line page against the real
// component, with the router UI's own compiler options (`program.mjs`), and
// reads the diagnostic. It lives here rather than beside the component
// because it needs Node, and `tsconfig.ui.json` gives the router UI none.
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import ts from 'typescript'
import { describe, expect, it } from 'vitest'

import { compilerOptions } from './program.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
const PAGE = join(ROOT, 'packages', 'bm-ui', 'src', 'components', '__confirm_probe__.tsx')

function diagnosticsOf(source) {
  const options = compilerOptions(ROOT)
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile.bind(host)
  const fileExists = host.fileExists.bind(host)
  const getSourceFile = host.getSourceFile.bind(host)
  host.readFile = (name) => (resolve(name) === PAGE ? source : readFile(name))
  host.fileExists = (name) => resolve(name) === PAGE || fileExists(name)
  host.getSourceFile = (name, version, onError, create) =>
    resolve(name) === PAGE ? ts.createSourceFile(name, source, version, true, ts.ScriptKind.TSX) : getSourceFile(name, version, onError, create)
  const program = ts.createProgram([PAGE], options, host)
  return ts
    .getPreEmitDiagnostics(program)
    .filter((one) => one.file && resolve(one.file.fileName) === PAGE)
    .map((one) => ts.flattenDiagnosticMessageText(one.messageText, '\n'))
}

const HEAD = "import { Confirm } from './Confirm'\nexport const page = "

describe('Confirm props', () => {
  it('refuses a Confirm with no consequence at compile time', () => {
    const messages = diagnosticsOf(`${HEAD}<Confirm trigger={<button />} title="Stop?" verb="Stop" onConfirm={() => undefined} />\n`)
    expect(messages.join('\n')).toMatch(/Property 'consequence' is missing/)
  })

  it('compiles the same Confirm once it names its consequence', () => {
    const messages = diagnosticsOf(
      `${HEAD}<Confirm trigger={<button />} title="Stop?" consequence="Stops all 512 sessions." verb="Stop" onConfirm={() => undefined} />\n`
    )
    expect(messages).toEqual([])
  })
})
