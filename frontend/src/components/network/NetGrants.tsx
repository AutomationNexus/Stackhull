import { useEffect, useId, useState } from 'react'
import { api, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Button } from '../ui/Button'
import { Field, Select } from '../ui/Field'
import { Panel } from '../ui/Panel'

type Grant = Schemas['GrantOut']

const DURATIONS = [
  { value: '15', label: '15 minutes' }, { value: '60', label: '1 hour' },
  { value: '240', label: '4 hours' }, { value: '1440', label: '24 hours' },
]

const clock = (iso: string): string => {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

/** The minutes left until an expiry, re-read every 30 s so a page left open keeps counting down. */
function useLeft(expiresAt: string): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000)
    return () => clearInterval(timer)
  }, [])
  return Math.max(0, Math.ceil((Date.parse(expiresAt) - now) / 60_000))
}

function Left({ expiresAt }: { expiresAt: string }) {
  const min = useLeft(expiresAt)
  const text = min >= 60 ? `${Math.floor(min / 60)}h ${String(min % 60).padStart(2, '0')}m left` : `${min} min left`
  return <span className="muted row-detail">{text}</span>
}

/**
 * Temporary access: a timed grant lets an installed tool reach every app on one stack network for 1m..24h.
 * The list shows each grant with its countdown and a Revoke; the form takes an installed tool, an app and a duration.
 * The server checks every guard, so a refusal arrives as its own message; here only an empty form is blocked.
 */
export function NetGrants() {
  const list = useApi<Schemas['GrantList']>('/api/network/grants')
  const apps = useApi<Schemas['AppList']>('/api/apps?installed=true')
  const [tool, setTool] = useState('')
  const [app, setApp] = useState('')
  const [minutes, setMinutes] = useState('60')
  const [ok, setOk] = useState<string | null>(null)
  const { error, run } = useAction()
  const ids = { tool: useId(), app: useId(), dur: useId() }
  const options = [{ value: '', label: 'Choose an app' }, ...(apps.data?.apps ?? []).map((a) => ({ value: a.id, label: a.id }))]
  const invalid = tool !== '' && tool === app

  const grant = () =>
    run(async () => {
      setOk(null)
      const g = await api<Grant>('/api/network/grants', { method: 'POST', body: { tool, app, minutes: Number(minutes) } })
      const reach = g.reachable_apps.join(', ') || 'no running app'
      setOk(`${g.tool} can now reach every app on ${g.network} (${reach}) until ${clock(g.expires_at)}`)
      list.reload()
    })
  const revoke = (g: Grant) =>
    run(async () => {
      setOk(null)
      await api(`/api/network/grants/${g.id}`, { method: 'DELETE' })
      list.reload()
    })

  return (
    <Panel title="Temporary access" loading={!list.data && !list.error}>
      <p className="setting-note">
        A grant lets one installed tool reach every app on another app&apos;s stack network for a bounded time — raw
        internal access, both ways, for the whole network. It ends at revocation or at its expiry.
      </p>
      {list.error && <p role="alert">{list.error}</p>}
      <ul className="compact-rows" aria-label="Temporary access grants">
        {list.data?.grants.length === 0 && <li className="muted">No active grants.</li>}
        {list.data?.grants.map((g) => (
          <li key={g.id}>
            <span className="row-name">{`${g.tool} → ${g.app}`}</span>
            <span className="muted row-detail">{`every app on ${g.network}`}</span>
            <Left expiresAt={g.expires_at} />
            <span className="row-actions">
              <Button size="sm" variant="danger" aria-label={`Revoke ${g.tool} on ${g.network}`}
                onClick={() => void revoke(g)}>Revoke</Button>
            </span>
          </li>
        ))}
      </ul>
      <form className="field-grid" onSubmit={(ev) => { ev.preventDefault(); void grant() }}>
        <Field label="Tool" id={ids.tool} help="The installed app that gets access.">
          <Select id={ids.tool} value={tool} options={options}
            onChange={(ev) => { setOk(null); setTool(ev.target.value) }} />
        </Field>
        <Field label="App" id={ids.app} help="Its whole stack network becomes reachable.">
          <Select id={ids.app} value={app} options={options}
            onChange={(ev) => { setOk(null); setApp(ev.target.value) }} />
        </Field>
        <Field label="For" id={ids.dur}>
          <Select id={ids.dur} value={minutes} options={DURATIONS} onChange={(ev) => setMinutes(ev.target.value)} />
        </Field>
        <div className="save-bar">
          {invalid && <p role="alert">The tool and the app must be different apps.</p>}
          {error && <p role="alert">{error}</p>}
          {ok && <p role="status">{ok}</p>}
          <Button type="submit" variant="primary" disabled={!tool || !app || invalid}>Grant access</Button>
        </div>
      </form>
    </Panel>
  )
}
