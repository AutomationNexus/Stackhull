import { useId, useState } from 'react'
import { api, ApiError, type Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'

type Edge = Schemas['EdgeSettingsResponse']

/**
 * Settings → Domain & certs: the opt-in raw TCP routes. Off by default; an app that declares a raw route is then
 * served on its own Traefik port with no StackHull sign-in and no TLS termination by us, so the app's own login is
 * the only gate. Needs a domain; the ports must be forwarded at the router. A change restarts Traefik once.
 */
export function RawTcpRoutes() {
  const edge = useApi<Edge>('/api/settings/edge')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [on, setOn] = useState<boolean | null>(null)
  const help = useId()
  if (edge.error) return <p role="alert">{edge.error}</p>
  if (!edge.data) return <p>Loading...</p>
  const values = edge.data.values
  const domain = values.domain ?? ''
  const checked = on ?? values.raw_tcp ?? false

  async function toggle(next: boolean) {
    setError(null)
    setSaving(true)
    try {
      await api('/api/settings/edge', { method: 'PUT', body: { raw_tcp: next } })
      setOn(next)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Request failed')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="stack">
      <label>
        <input type="checkbox" checked={checked} disabled={saving || (!domain && !checked)}
          aria-describedby={help} onChange={(e) => void toggle(e.target.checked)} />
        Raw TCP routes
      </label>
      <div id={help}>
        {domain ? (
          <p className="muted">Serves an app&apos;s declared raw TCP port through Traefik on its own port, beside the web routes. There is no StackHull sign-in and StackHull does not terminate TLS: the app&apos;s own login is the only gate, and every client looks like the Traefik container to the app. Forward those ports at your router. Turning it on or off restarts Traefik once; apps are not redeployed.</p>
        ) : (
          <p className="muted">Needs a domain: set one above first.</p>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
    </div>
  )
}
