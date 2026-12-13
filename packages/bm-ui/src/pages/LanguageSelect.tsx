import { useId } from 'react'

import { setLanguage, useLanguage, type Language } from '../i18n/t'

/**
 * The sign-in page's language switch (the shell's top bar has its own, the
 * `LanguageToggle` in `components/toggles.tsx`, from T76). Two
 * choices, so a native `<select>` is the whole control: each option names its
 * language in that language, which is how a person who cannot read the
 * current one still finds their own.
 */
export function LanguageSelect() {
  const language = useLanguage((state) => state.language)
  const id = useId()
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={id}>Language / Ngôn ngữ</label>
      <select
        id={id}
        value={language}
        onChange={(event) => void setLanguage(event.target.value as Language)}
        className="min-h-[44px] rounded-md border border-input bg-field px-2 text-foreground"
      >
        <option value="en" lang="en">
          English
        </option>
        <option value="vi" lang="vi">
          Tiếng Việt
        </option>
      </select>
    </div>
  )
}
