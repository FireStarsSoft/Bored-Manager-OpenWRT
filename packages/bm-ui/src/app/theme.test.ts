import { afterEach, describe, expect, it, vi } from 'vitest'

import { applyAppearance, preferredDensity, preferredTheme, setDensity, useAppearance } from './theme'

afterEach(() => {
  vi.restoreAllMocks()
})

describe('theme and density', () => {
  it('starts from the system scheme on a first visit and from the saved choice after it', () => {
    vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({ matches: query === '(prefers-color-scheme: dark)' }) as MediaQueryList)
    expect(preferredTheme()).toBe('dark')
    window.localStorage.setItem('bm-ui.theme', 'light')
    expect(preferredTheme()).toBe('light')
  })

  it('paints <html> before the first render: the class, the colour scheme and the density', () => {
    window.localStorage.setItem('bm-ui.theme', 'dark')
    window.localStorage.setItem('bm-ui.density', 'high')
    applyAppearance()
    expect(document.documentElement).toHaveClass('dark')
    expect(document.documentElement.style.colorScheme).toBe('dark')
    expect(document.documentElement.dataset.density).toBe('high')
    expect(useAppearance.getState()).toEqual({ theme: 'dark', density: 'high' })
  })

  it('starts from the defaults when storage is blocked, and still applies a choice for the page\'s life', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    expect(preferredDensity()).toBe('medium')
    setDensity('low')
    expect(document.documentElement.dataset.density).toBe('low')
  })

  it('ignores a saved value it does not know', () => {
    window.localStorage.setItem('bm-ui.density', 'huge')
    expect(preferredDensity()).toBe('medium')
  })
})
