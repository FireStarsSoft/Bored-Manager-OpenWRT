import { Languages, Moon, Rows3, Sun } from 'lucide-react'

import { setDensity, setTheme, useAppearance, type Density } from '../app/theme'
import { setLanguage, t, useLanguage, type Language } from '../i18n/t'
import { Button } from './ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger
} from './ui/dropdown-menu'

/**
 * The three settings the top bar carries (the UI contract): theme, density and
 * language. Each is a setting of this browser only - kept in its storage, not
 * on the router - and each is one icon button whose name says what it is set
 * to or what it will do, so none of them is an unlabelled glyph.
 */

/** Light or dark: one press switches, and the name says to what. */
export function ThemeToggle() {
  const theme = useAppearance((state) => state.theme)
  const dark = theme === 'dark'
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      aria-label={dark ? t('Switch to the light theme') : t('Switch to the dark theme')}
      title={dark ? t('Switch to the light theme') : t('Switch to the dark theme')}
      onClick={() => setTheme(dark ? 'light' : 'dark')}
    >
      {dark ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
    </Button>
  )
}

function densityName(density: Density): string {
  switch (density) {
    case 'low':
      return t('Roomy')
    case 'medium':
      return t('Standard')
    case 'high':
      return t('Compact')
  }
}

/** The app's three root sizes - 16, 14 and 12 px - which scale every rem on the page. */
export function DensityToggle() {
  const density = useAppearance((state) => state.density)
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button type="button" variant="ghost" size="icon" aria-label={t('Density: %s', densityName(density))} title={t('Density: %s', densityName(density))}>
          <Rows3 aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuLabel>{t('Density')}</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={density} onValueChange={(next) => setDensity(next as Density)}>
          {(['low', 'medium', 'high'] as const).map((one) => (
            <DropdownMenuRadioItem key={one} value={one}>
              {densityName(one)}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** Each language named in itself, so a person who cannot read the current one still finds theirs. */
const LANGUAGE_NAMES: ReadonlyArray<{ value: Language; name: string }> = [
  { value: 'en', name: 'English' },
  { value: 'vi', name: 'Tiếng Việt' }
]

export function LanguageToggle() {
  const language = useLanguage((state) => state.language)
  const current = LANGUAGE_NAMES.find((one) => one.value === language)?.name ?? language
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button type="button" variant="ghost" size="icon" aria-label={`Language / Ngôn ngữ: ${current}`} title={`Language / Ngôn ngữ: ${current}`}>
          <Languages aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuLabel translate="no">Language / Ngôn ngữ</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={language} onValueChange={(next) => void setLanguage(next as Language)}>
          {LANGUAGE_NAMES.map((one) => (
            <DropdownMenuRadioItem key={one.value} value={one.value} lang={one.value} translate="no">
              {one.name}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
