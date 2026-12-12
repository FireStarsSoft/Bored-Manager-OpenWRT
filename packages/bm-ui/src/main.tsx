import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'

import './styles/app.css'
import { App } from './app/App'
import { startLuciBridge } from './app/luci'
import { applyAppearance } from './app/theme'
import { preferredLanguage, setLanguage } from './i18n/t'

/**
 * The theme and density are on `<html>` before anything draws, so a dark page
 * never flashes light; the catalogue loads before the first paint, so a
 * Vietnamese page never flashes English.
 */
async function start(): Promise<void> {
  if (!startLuciBridge().render) return
  applyAppearance()
  try {
    await setLanguage(preferredLanguage())
  } catch {
    // the catalogue chunk did not load: English, which needs none
  }
  const root = document.getElementById('root')
  if (!root) return
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>
  )
}

void start()
