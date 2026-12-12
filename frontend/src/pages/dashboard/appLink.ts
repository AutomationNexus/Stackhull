/* The app link shared by the dashboard grid and the installed-apps page. */
import type { Schemas } from '../../api/client'
import { safeHref } from '../../lib/safeHref'

/** The API may add a link to an app: a full `url`, or a LAN `lan_port`. */
export type Tile = Schemas['AppSummary'] & { url?: string | null; lan_port?: number | null }

/**
 * Where "Open" goes, or `null` for no link. A `url` is used only when `safeHref` accepts it (http or https), so
 * a `javascript:` or `data:` value never becomes an href; the `lan_port` form is built here and checked the same way.
 */
export function tileLink(app: Pick<Tile, 'url' | 'lan_port'>): string | null {
  const url = safeHref(app.url)
  if (url) return url
  if (app.lan_port) return safeHref(`${window.location.protocol}//${window.location.hostname}:${app.lan_port}`)
  return null
}
