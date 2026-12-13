import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

/**
 * A TRIPWIRE, NOT A RULE - and the thing it watches is a note that would
 * otherwise rot in a header.
 *
 * `scripts/check-layering.mjs` and `scripts/check-size.mjs` read import
 * STATEMENTS. A JSDoc declaration - `@type {import('../runtime/x')}`, or an
 * `@import` tag - is not one, and neither gate looks at it. That is deliberate
 * and it is safe for exactly one reason: nothing in this repository honours
 * those declarations either, so they are prose. `tsconfig.json` sets no
 * `allowJs` and no `checkJs`, and its `include` list takes `*.ts` only, so a
 * `.js` file's JSDoc types are never resolved by anything.
 *
 * Turn either option on, or widen `include` to take `.js`, and the same
 * declarations become real edges that the compiler follows and no gate can
 * see - an upward or cross-feature import with nothing to refuse it. The
 * change that does that is one word in a config file, made for an unrelated
 * reason, by somebody who has never read this paragraph.
 *
 * So the note is written as a test. It costs one file read and it fails on the
 * day the assumption stops holding, which is the only day it matters. Recorded
 * as O13; when a gate learns to read declared edges, delete this.
 */

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')

/**
 * `tsconfig.json` is JSON with `//` comments, which `JSON.parse` refuses.
 *
 * Whole-line comments are dropped; a trailing comment after a value is NOT
 * handled, and would throw here rather than be silently mis-read - which is
 * the right way round for a file this test exists to read exactly.
 */
function readTsconfig(): {
  compilerOptions?: Record<string, unknown>
  include?: string[]
} {
  const text = readFileSync(join(ROOT, 'tsconfig.json'), 'utf8')
  const stripped = text
    .split('\n')
    .filter((line) => !line.trim().startsWith('//'))
    .join('\n')
  return JSON.parse(stripped)
}

describe('the tsconfig tripwire for JSDoc-declared edges', () => {
  it('does not turn on allowJs or checkJs', () => {
    const options = readTsconfig().compilerOptions ?? {}
    expect({
      allowJs: options.allowJs ?? false,
      checkJs: options.checkJs ?? false
    }).toEqual({ allowJs: false, checkJs: false })
  })

  it('includes .ts files and nothing else', () => {
    const include = readTsconfig().include ?? []
    expect(include.length).toBeGreaterThan(0)
    expect(include.filter((one) => !one.endsWith('.ts'))).toEqual([])
  })
})
