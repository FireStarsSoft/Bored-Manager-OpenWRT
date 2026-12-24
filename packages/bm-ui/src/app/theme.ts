import { create } from 'zustand'

/**
 * The page's theme and density (the UI contract, §4): the
 * theme is a class on <html> (`.dark`), chosen from `prefers-color-scheme` on
 * a first visit and remembered per browser; the density is the app's own three
 * root sizes (`data-density`: low 16 px, medium 14 px, high 12 px). Both are
 * conveniences of one browser, so they live in localStorage - which can be
 * absent or throw, and then the page simply starts from the defaults.
 */

export type Theme = 'light' | 'dark'
export type Density = 'low' | 'medium' | 'high'

const THEME_KEY = 'bm-ui.theme'
const DENSITY_KEY = 'bm-ui.density'

function stored<T extends string>(key: string, allowed: readonly T[]): T | null {
  try {
    const value = window.localStorage.getItem(key)
    return allowed.includes(value as T) ? (value as T) : null
  } catch {
    return null
  }
}

function remember(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value)
  } catch {
    // a private window: the choice lasts as long as the page
  }
}

export function preferredTheme(): Theme {
  const saved = stored(THEME_KEY, ['light', 'dark'] as const)
  if (saved) return saved
  return typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function preferredDensity(): Density {
  return stored(DENSITY_KEY, ['low', 'medium', 'high'] as const) ?? 'medium'
}

function paint(theme: Theme, density: Density): void {
  const root = document.documentElement
  root.classList.toggle('dark', theme === 'dark')
  root.style.colorScheme = theme
  root.dataset.density = density
  // The browser's own chrome (a phone's status bar) in the page's colour,
  // read from the token rather than written twice.
  const meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')
  const background = getComputedStyle(root).getPropertyValue('--background').trim()
  if (meta && background) meta.content = background
}

export const useAppearance = create<{ theme: Theme; density: Density }>(() => ({ theme: 'light', density: 'medium' }))

export function setTheme(theme: Theme): void {
  remember(THEME_KEY, theme)
  useAppearance.setState({ theme })
  paint(theme, useAppearance.getState().density)
}

export function setDensity(density: Density): void {
  remember(DENSITY_KEY, density)
  useAppearance.setState({ density })
  paint(useAppearance.getState().theme, density)
}

/** Called once before the first paint, so a dark page never flashes light. */
export function applyAppearance(): void {
  const theme = preferredTheme()
  const density = preferredDensity()
  useAppearance.setState({ theme, density })
  paint(theme, density)
}
