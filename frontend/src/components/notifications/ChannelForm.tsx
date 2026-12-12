import { useRef, useState, type FormEvent } from 'react'
import { api, ApiError, type Schemas } from '../../api/client'
import { Button } from '../ui/Button'
import { Field, Input, Select, Toggle } from '../ui/Field'

type Channel = Schemas['ChannelOut']
type EventInfo = Schemas['EventOut']

interface FieldSpec {
  name: string
  label: string
  options?: string[]
}

/** Per kind: the public config fields and the write-only secret fields (mirrors `notify.channels.KINDS`). */
const KINDS: Record<string, { config: FieldSpec[]; secrets: FieldSpec[] }> = {
  ntfy: { config: [{ name: 'server', label: 'Server URL' }], secrets: [{ name: 'topic', label: 'Topic' }, { name: 'token', label: 'Access token' }] },
  discord: { config: [], secrets: [{ name: 'webhook', label: 'Webhook URL' }] },
  telegram: { config: [{ name: 'chat_id', label: 'Chat ID' }], secrets: [{ name: 'token', label: 'Bot token' }] },
  smtp: {
    config: [
      { name: 'host', label: 'Host' },
      { name: 'port', label: 'Port' },
      { name: 'security', label: 'Security', options: ['starttls', 'tls', 'none'] },
      { name: 'username', label: 'Username' },
      { name: 'from', label: 'From' },
      { name: 'to', label: 'To' },
    ],
    secrets: [{ name: 'password', label: 'Password' }],
  },
}

interface Props {
  /** The channel being edited, or `null` for a new one. */
  channel: Channel | null
  events: EventInfo[]
  onSaved: () => void
  onCancel: () => void
}

export function ChannelForm({ channel, events, onSaved, onCancel }: Props) {
  const [id, setId] = useState(channel?.id ?? '')
  const [kind, setKind] = useState(channel?.kind ?? 'ntfy')
  const [config, setConfig] = useState<Record<string, string>>(
    Object.fromEntries(Object.entries(channel?.config ?? {}).map(([k, v]) => [k, String(v)])),
  )
  const [chosen, setChosen] = useState<string[]>(channel?.events ?? events.filter((e) => e.default_on).map((e) => e.name))
  const [enabled, setEnabled] = useState(channel?.enabled ?? true)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // write-only: read from the inputs at save time and cleared right after, never held in state
  const form = useRef<HTMLFormElement>(null)
  const spec = KINDS[kind]
  const stored = (name: string) => channel?.kind === kind && channel.secrets[name]?.set === true

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    const secrets: Record<string, string> = {}
    for (const f of spec.secrets) {
      const v = (form.current?.elements.namedItem(`secret-${f.name}`) as HTMLInputElement | null)?.value ?? ''
      if (v) secrets[f.name] = v
    }
    const cfg: Record<string, unknown> = {}
    for (const f of spec.config) {
      const v = (config[f.name] ?? '').trim()
      if (v) cfg[f.name] = f.name === 'port' ? Number(v) : v
    }
    const body = { kind, config: cfg, events: chosen, enabled, secrets }
    setBusy(true)
    try {
      if (channel) await api(`/api/notifications/channels/${channel.id}`, { method: 'PUT', body })
      else await api('/api/notifications/channels', { method: 'POST', body: { ...body, id: id.trim() } })
      form.current?.reset()
      onSaved()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  const toggle = (name: string) =>
    setChosen((cur) => (cur.includes(name) ? cur.filter((n) => n !== name) : [...cur, name]))

  return (
    <form ref={form} className="nu-form" onSubmit={(e) => void submit(e)} aria-label={channel ? `Edit ${channel.id}` : 'Add channel'}>
      <div className="nu-grid">
        <Field label="Channel ID" id="nu-channel-id" help={channel ? undefined : 'Fixed once saved.'}>
          <Input value={id} onChange={(e) => setId(e.target.value)} disabled={channel !== null} required />
        </Field>
        <Field label="Kind" id="nu-channel-kind">
          <Select value={kind} onChange={(e) => setKind(e.target.value)}
            options={Object.keys(KINDS).map((k) => ({ value: k, label: k }))} />
        </Field>
        {spec.config.map((f) => (
          <Field key={`${kind}-${f.name}`} label={f.label} id={`nu-config-${f.name}`}>
            {f.options ? (
              <Select value={config[f.name] ?? ''} onChange={(e) => setConfig({ ...config, [f.name]: e.target.value })}
                options={[{ value: '', label: 'default' }, ...f.options.map((o) => ({ value: o, label: o }))]} />
            ) : (
              <Input value={config[f.name] ?? ''} onChange={(e) => setConfig({ ...config, [f.name]: e.target.value })} />
            )}
          </Field>
        ))}
        {spec.secrets.map((f) => (
          // write-only: uncontrolled, never prefilled; a stored value shows only as "set"
          <Field key={`${kind}-${f.name}`} label={f.label} id={`nu-secret-${kind}-${f.name}`}
            help={stored(f.name) ? 'Set. Leave empty to keep it.' : channel ? 'Not set.' : undefined}>
            <Input type="password" name={`secret-${f.name}`} autoComplete="off"
              placeholder={stored(f.name) ? 'stored - type to replace' : ''} />
          </Field>
        ))}
      </div>
      <Toggle label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
      <fieldset className="nu-events">
        <legend>Events</legend>
        {events.map((ev) => (
          <label key={ev.name}>
            <input type="checkbox" checked={chosen.includes(ev.name)} onChange={() => toggle(ev.name)} /> {ev.name}
          </label>
        ))}
      </fieldset>
      <div className="save-bar">
        {error && <p role="alert">{error}</p>}
        <Button onClick={onCancel}>Cancel</Button>
        <Button type="submit" variant="primary" busy={busy}>Save</Button>
      </div>
    </form>
  )
}
