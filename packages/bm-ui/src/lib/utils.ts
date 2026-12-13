// Copied from the desktop app (BoredManager-Main, src/lib/utils.ts, app 0.7.0)
// at T76 with the components under components/ui/, and owned here from then
// on. Only `cn()` came across - the class-name joiner every copied component
// imports. The app's formatters stayed behind: these pages format numbers,
// sizes and times through `Intl` for the language the page is in
// (`src/lib/format.ts`), which the app's English-only helpers do not.
import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs))
}
