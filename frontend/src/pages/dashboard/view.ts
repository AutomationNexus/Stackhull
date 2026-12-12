/* The remembered apps view (including "By stack"): `localStorage` is a convenience, never a requirement. Every access
   is inside try/catch, and a browser that refuses storage still gets a working grid/table toggle. */
import { STORAGE } from '../../lib/naming'

export type AppView = 'grid' | 'table' | 'stack'

export const APP_VIEW_KEY = STORAGE.appsView

export function readView(): AppView {
  try {
    const v = window.localStorage.getItem(APP_VIEW_KEY)
    return v === 'table' || v === 'stack' ? v : 'grid'
  } catch {
    return 'grid'
  }
}

export function writeView(view: AppView): void {
  try {
    window.localStorage.setItem(APP_VIEW_KEY, view)
  } catch {
    // private mode, a blocked origin or a full store: the choice holds for this visit only
  }
}
