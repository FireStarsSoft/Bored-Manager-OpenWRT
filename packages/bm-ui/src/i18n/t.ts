/**
 * The router UI's sentences (design §6b, D438).
 *
 * A sentence is written in the source in English, exactly once, as the
 * argument of `t('...')`: that literal IS its catalogue key. `vi.json` maps
 * each key to Vietnamese; English is the identity, so an untranslated key
 * (an empty string in `vi.json`) reads in English rather than as a blank.
 * `%s` and `%d` are the placeholders, as they were in the LuCI catalogue this
 * one was converted from; there are no plurals and no contexts.
 *
 * `scripts/check-ui.mjs` reads every `t('...')` and `N_('...')` literal off
 * the TypeScript AST and holds that set equal to `vi.json`'s keys, both ways -
 * so a call with a computed argument is refused anywhere but `src/i18n/`,
 * where `label()` translates a sentence `N_()` already marked. `N_()` marks
 * a sentence for the catalogue without translating it: for a table of
 * sentences built at module load, which is before a language is chosen.
 *
 * The Vietnamese catalogue is its own chunk, loaded when the language is
 * chosen: English costs the entry chunk nothing.
 */
import { create } from 'zustand'

export type Language = 'en' | 'vi'

export const LANGUAGES: readonly Language[] = ['en', 'vi']

const LANGUAGE_KEY = 'bm-ui.language'

let catalogue: Readonly<Record<string, string>> | null = null

/** Marks `key` as a catalogue sentence without translating it. */
export function N_(key: string): string {
  return key
}

/** `key` in the current language, with `%s`/`%d` filled from `args`. */
export function t(key: string, ...args: ReadonlyArray<string | number>): string {
  const text = (catalogue && catalogue[key]) || key
  return args.length ? format(text, args) : text
}

/**
 * `%s` is the argument as text, `%d` its integer part, `%%` a percent sign -
 * the three the 2.5.0 catalogue used. A placeholder with no argument left is
 * printed as it stands, so a missing argument shows in the page rather than
 * vanishing from the sentence.
 */
export function format(text: string, args: ReadonlyArray<string | number>): string {
  let next = 0
  return text.replace(/%([sd%])/g, (whole, kind: string) => {
    if (kind === '%') return '%'
    if (next >= args.length) return whole
    const arg = args[next++]
    if (kind === 's') return String(arg)
    const n = Math.trunc(Number(arg))
    return Number.isFinite(n) ? String(n) : String(arg)
  })
}

export const useLanguage = create<{ language: Language }>(() => ({ language: 'en' }))

function isLanguage(value: unknown): value is Language {
  return typeof value === 'string' && (LANGUAGES as readonly string[]).includes(value)
}

/**
 * The language a first visit gets: what this browser chose before, else the
 * first of `navigator.languages` this page speaks, else English. Storage can
 * be absent or throw (a private window, blocked site data): that is English
 * too, never an error.
 */
export function preferredLanguage(): Language {
  try {
    const stored = window.localStorage.getItem(LANGUAGE_KEY)
    if (isLanguage(stored)) return stored
  } catch {
    // fall through to the browser's own list
  }
  const wanted = typeof navigator !== 'undefined' ? navigator.languages ?? [navigator.language] : []
  for (const one of wanted) {
    const base = String(one).toLowerCase().split('-')[0]
    if (isLanguage(base)) return base
  }
  return 'en'
}

/** Switches the language, loading its catalogue first; remembered per browser. */
export async function setLanguage(language: Language): Promise<void> {
  catalogue = language === 'vi' ? (await import('./vi.json')).default : null
  try {
    window.localStorage.setItem(LANGUAGE_KEY, language)
  } catch {
    // a private window: the choice lasts as long as the page
  }
  document.documentElement.lang = language
  useLanguage.setState({ language })
}
