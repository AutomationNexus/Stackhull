/* Shell persistence: the theme and the rail state in localStorage, and the rail default from
   matchMedia. Every browser access sits in its own try/catch, so a blocked or throwing store (private
   mode, an embedded webview, a policy) still renders the defaults — nothing here can break a render. */

import { STORAGE } from '../../lib/naming'

export type Theme = 'dark' | 'light'

const THEME_KEY = STORAGE.theme
const RAIL_KEY = STORAGE.nav

/** The stored theme; dark is the default and the fallback when storage is unavailable. */
export function readTheme(): Theme {
  try {
    return localStorage.getItem(THEME_KEY) === 'light' ? 'light' : 'dark'
  } catch {
    // blocked storage: the default theme, never an exception
    return 'dark'
  }
}

export function writeTheme(theme: Theme): void {
  try {
    localStorage.setItem(THEME_KEY, theme)
  } catch {
    // blocked storage: the switch still applies for this page
  }
}

/** The stored rail preference: `true` rail, `false` expanded, `null` when the operator never chose. */
export function readRail(): boolean | null {
  try {
    const stored = localStorage.getItem(RAIL_KEY)
    return stored === 'rail' ? true : stored === 'full' ? false : null
  } catch {
    // blocked storage: no preference, so the viewport decides
    return null
  }
}

export function writeRail(rail: boolean): void {
  try {
    localStorage.setItem(RAIL_KEY, rail ? 'rail' : 'full')
  } catch {
    // blocked storage: the rail still toggles for this page
  }
}

/** The narrow viewport: the same breakpoint as `.app` in components.css. There the sidebar is the rail, and
    expanding it opens an overlay drawer instead of widening the layout. */
const NARROW_QUERY = '(max-width: 1024px)'

/** Whether the viewport is narrow (1024 px or less). */
export function isNarrow(): boolean {
  try {
    return window.matchMedia(NARROW_QUERY).matches
  } catch {
    // no matchMedia: a wide viewport
    return false
  }
}

/** Call `onChange` whenever the viewport crosses the narrow breakpoint; returns the unsubscribe. */
export function watchNarrow(onChange: () => void): () => void {
  try {
    const query = window.matchMedia(NARROW_QUERY)
    query.addEventListener('change', onChange)
    return () => query.removeEventListener('change', onChange)
  } catch {
    // no matchMedia (or no change events): the viewport is never re-read
    return () => {}
  }
}
