/* The theme: dark by default, `data-theme` on the root element, persisted when storage allows.
   Both the shell and the login page apply it, so signing out does not flash the wrong theme. */
import { useCallback, useEffect, useState } from 'react'
import { readTheme, writeTheme, type Theme } from './storage'

export interface ThemeControl {
  theme: Theme
  setTheme: (theme: Theme) => void
  toggle: () => void
}

export function useTheme(): ThemeControl {
  const [theme, setThemeState] = useState<Theme>(readTheme)

  useEffect(() => {
    // The root element, which is where tokens.css expects `[data-theme]`; dark stays the default.
    document.documentElement.dataset.theme = theme
  }, [theme])

  const setTheme = useCallback((next: Theme) => {
    writeTheme(next)
    setThemeState(next)
  }, [])

  const toggle = useCallback(() => {
    setTheme(theme === 'light' ? 'dark' : 'light')
  }, [theme, setTheme])

  return { theme, setTheme, toggle }
}
