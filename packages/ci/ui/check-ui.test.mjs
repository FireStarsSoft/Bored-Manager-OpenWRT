// @vitest-environment node
//
// The parts of scripts/check-ui.mjs that read text: the page's policy, and
// the two sides of the tokens tie. The rebuild and the budget are exercised
// by running the gate itself (npm run ui:check, and its teeth cases).

import { describe, expect, it } from 'vitest'

import { budgetProblems, ENTRY_BUDGET, FIRST_LOAD_BUDGET, TOTAL_BUDGET, declaredIn, masterTokens, policyProblems } from '../../../scripts/check-ui.mjs'
import { catalogueFor, serialise } from '../../../scripts/ui-i18n.mjs'

const meta = (content) => `<meta http-equiv="Content-Security-Policy" content="${content}">`

it('refuses excess initial transfer even when total and entry remain within budget', () => {
  expect(budgetProblems({ total: TOTAL_BUDGET, entry: ENTRY_BUDGET, first: FIRST_LOAD_BUDGET })).toEqual([])
  expect(budgetProblems({ total: TOTAL_BUDGET, entry: ENTRY_BUDGET, first: FIRST_LOAD_BUDGET + 1 })).toEqual(['first load'])
  expect(budgetProblems({ total: TOTAL_BUDGET + 1, entry: ENTRY_BUDGET + 1, first: 1 })).toEqual(['total', 'entry'])
})

describe('policyProblems()', () => {
  it('accepts the policy the build writes, entity-escaped quotes and all', () => {
    const html = `<head>${meta("default-src &#39;self&#39;; script-src &#39;self&#39;; style-src &#39;self&#39; &#39;unsafe-inline&#39;; object-src &#39;none&#39;")}<script type="module" src="/bm/assets/index.js"></script></head>`
    expect(policyProblems(html)).toEqual([])
  })

  it('refuses a page with no policy, scripts from anywhere but self, and an inline script body', () => {
    expect(policyProblems('<head></head>')).toEqual([expect.stringContaining('has no <meta http-equiv="Content-Security-Policy">')])
    const loose = `${meta("default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'")}<script>alert(1)</script>`
    const problems = policyProblems(loose)
    expect(problems).toContain("its policy lets scripts come from 'self' 'unsafe-inline' - 'self' alone, no 'unsafe-inline', no 'unsafe-eval'")
    expect(problems).toContain('carries an inline <script> body, which its own policy refuses')
    expect(policyProblems(meta("default-src 'self'; script-src 'self'"))).toEqual(["its policy does not set object-src 'none'"])
  })
})

describe('the tokens tie', () => {
  it('reads explicit light/dark tokens and refuses malformed or empty manifests', () => {
    const master = masterTokens(JSON.stringify({ schema: 1, tokens: {
      '--background': { light: '#F6F8FA', dark: '#0b0f14' },
      '--primary-foreground': { light: '#ffffff', dark: '#ffffff' }
    } }))
    expect(() => masterTokens('{"schema":1,"tokens":{}}')).toThrow('empty design token')
    expect(() => masterTokens('{"schema":1,"tokens":{"--x":{"light":"#fff"}}}')).toThrow('Invalid design token --x')
    expect([...master]).toEqual([
      ['--background', { light: '#f6f8fa', dark: '#0b0f14' }],
      ['--primary-foreground', { light: '#ffffff', dark: '#ffffff' }]
    ])
  })

  it('reads the custom properties of one block, not of the one after it', () => {
    const css = ':root {\n  --background: #F6F8FA;\n  --radius: 0.5rem;\n}\n.dark {\n  --background: #0b0f14;\n}\n'
    expect([...declaredIn(css, ':root')]).toEqual([
      ['--background', '#f6f8fa'],
      ['--radius', '0.5rem']
    ])
    expect([...declaredIn(css, '.dark')]).toEqual([['--background', '#0b0f14']])
  })
})

describe('the catalogue ui:i18n writes', () => {
  it('keeps a translation, takes 2.5.0\'s for a new key, leaves the rest empty, and drops what no source marks', () => {
    const next = catalogueFor(['b', 'a', 'c'], { a: 'A cũ', gone: 'x' }, { b: 'B 2.5.0', a: 'không dùng' })
    expect(next).toEqual({ a: 'A cũ', b: 'B 2.5.0', c: '' })
    expect(Object.keys(next)).toEqual(['a', 'b', 'c'])
    expect(serialise(next)).toBe('{\n\t"a": "A cũ",\n\t"b": "B 2.5.0",\n\t"c": ""\n}\n')
  })
})
