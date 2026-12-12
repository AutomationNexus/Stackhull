import { useId, useState } from 'react'
import { Link } from 'react-router'
import { api, ApiError, type Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'

type Edge = Schemas['EdgeSettingsResponse']

/**
 * Settings → Domain & certs: the opt-in Traefik dashboard. Off by default; it works only
 * with a domain, on `traefik.<domain>` behind the panel sign-in. A change re-renders the edge and restarts Traefik.
 */
export function TraefikDashboard() {
  const edge = useApi<Edge>('/api/settings/edge')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [on, setOn] = useState<boolean | null>(null)
  const help = useId()
  if (edge.error) return <p role="alert">{edge.error}</p>
  if (!edge.data) return <p>Loading...</p>
  const values = edge.data.values
  const domain = values.domain ?? ''
  const checked = on ?? values.traefik_dashboard ?? false

  async function toggle(next: boolean) {
    setError(null)
    setSaving(true)
    try {
      await api('/api/settings/edge', { method: 'PUT', body: { traefik_dashboard: next } })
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
        <input type="checkbox" checked={checked} disabled={!domain || saving} aria-describedby={help}
          onChange={(e) => void toggle(e.target.checked)} />
        Traefik dashboard
      </label>
      <div id={help}>
        {domain ? (
          <p className="muted">{`Read-only view of Traefik's routers, services and middlewares on https://traefik.${domain}, behind the panel sign-in. It shows every route's backend address. Turning it on or off restarts Traefik once.`}</p>
        ) : (
          <p className="muted">Needs a domain: set one above first.</p>
        )}
        <p className="muted">To publish another web service on your domain, use <Link to="/settings/external-routes">External routes</Link>.</p>
      </div>
      {error && <p role="alert">{error}</p>}
    </div>
  )
}
