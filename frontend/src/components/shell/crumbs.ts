/* The topbar's breadcrumb: derived from the matched route and nav.ts, never from the page body.
   The section crumb links to that section's first page, then the nav entry, then any deeper segments —
   so `/store/custom/new` reads "Apps / Store / Custom / New" and the last crumb is the page title. */
import { NAV } from '../../nav'

export interface Crumb {
  label: string
  /** Present when the crumb links somewhere; the last crumb never does. */
  to?: string
}

function humanise(segment: string): string {
  const words = segment.replace(/[-_]+/g, ' ').trim()
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : words
}

function firstPath(section: string): string {
  return NAV.find((n) => n.section === section)?.path ?? '/'
}

export function crumbsFor(pathname: string): Crumb[] {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname
  const item = NAV.find((n) => n.path === path)
  if (item) return [{ label: item.section, to: firstPath(item.section) }, { label: item.label }]

  if (path.startsWith('/apps/')) {
    const id = path.split('/')[2]
    return [{ label: 'Apps', to: '/apps' }, { label: 'App detail' }, ...(id ? [{ label: humanise(id) }] : [])]
  }

  const parent = NAV.filter((n) => n.path !== '/' && path.startsWith(n.path + '/'))
    .sort((a, b) => b.path.length - a.path.length)[0]
  const rest = (parent ? path.slice(parent.path.length) : path).split('/').filter(Boolean).map((s) => ({ label: humanise(s) }))
  if (!parent) return [{ label: 'Overview', to: '/' }, ...rest]
  return [{ label: parent.section, to: firstPath(parent.section) }, { label: parent.label }, ...rest]
}
