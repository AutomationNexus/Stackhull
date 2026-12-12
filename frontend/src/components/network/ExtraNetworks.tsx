import { useId, useState } from 'react'
import { api, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { JobView } from '../JobView'
import { Setting } from '../settings/Setting'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { Field, Select, Toggle } from '../ui/Field'
import { Panel } from '../ui/Panel'

type Extra = Schemas['ExtraOut']
type Preview = Schemas['ExtraPreview']
type Draft = Record<(typeof FIELDS)[number][0], string>

const FIELDS = [
  ['parent', 'Parent interface'], ['v4_subnet', 'Subnet (IPv4)'], ['v4_gateway', 'Gateway (IPv4)'], ['v4_ip_range', 'Range (IPv4)'],
  ['v6_subnet', 'Subnet (IPv6)'], ['v6_gateway', 'Gateway (IPv6)'], ['v6_ip_range', 'Range (IPv6)'],
] as const
const DRIVERS = ['bridge', 'macvlan', 'ipvlan'].map((v) => ({ value: v, label: v }))
const MODES = ['l2', 'l3'].map((v) => ({ value: v, label: v }))

const blank = (): Draft => ({ parent: '', v4_subnet: '', v4_gateway: '', v4_ip_range: '', v6_subnet: '', v6_gateway: '', v6_ip_range: '' })

/** A finding's tone follows its own status; an unknown word reads as a plain note, never as a success. */
const findingTone = (status: string) =>
  status === 'blocked' || status === 'fail' ? 'fail' : status === 'warn' ? 'warn' : status === 'ok' ? 'ok' : 'neutral'

/**
 * Extra networks (compact rows with inline Edit and Delete). Every change is a preview
 * first, validated by the server; Apply queues the job and the list comes from a reload after it.
 */
export function ExtraNetworks() {
  const list = useApi<{ extras: Extra[] }>('/api/network/extra')
  const [editing, setEditing] = useState<string | null>(null) // null: creating
  const [name, setName] = useState('')
  const [driver, setDriver] = useState<Extra['driver']>('bridge')
  const [mode, setMode] = useState<Extra['ipvlan_mode']>('l2')
  const [d, setD] = useState<Draft>(blank())
  const [detach, setDetach] = useState(false)
  const [preview, setPreview] = useState<{ p: Preview; apply: () => Promise<void> } | null>(null)
  const [jobId, setJobId] = useState<number | null>(null)
  const [running, setRunning] = useState(false)
  const { error, run } = useAction()
  const ids = { driver: useId(), mode: useId() }

  const spec = () => ({
    name, driver, ipvlan_mode: driver === 'ipvlan' ? mode : 'l2',
    ...Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.trim() || null])),
  })
  const show = (call: (apply: boolean) => Promise<Preview>) =>
    run(async () => {
      setPreview(null)
      const p = await call(false)
      setPreview({ p, apply: async () => { setPreview(null); const r = await call(true); setJobId(r.job_id ?? null); setRunning(r.job_id != null) } })
    })
  const send = (apply: boolean) =>
    api<Preview>(editing ? `/api/network/extra/${editing}` : '/api/network/extra', {
      method: editing ? 'PUT' : 'POST', body: { network: spec(), apply },
    })
  const edit = (e: Extra) => {
    setEditing(e.name); setName(e.name); setDriver(e.driver); setMode(e.ipvlan_mode); setPreview(null)
    setD(Object.fromEntries(FIELDS.map(([k]) => [k, e[k] ?? ''])) as Draft)
  }
  const reset = () => { setEditing(null); setName(''); setDriver('bridge'); setD(blank()); setPreview(null) }

  return (
    <>
      <Panel title="Extra networks" loading={!list.data && !list.error}>
        {list.error && <p role="alert">{list.error}</p>}
        <ul className="compact-rows" aria-label="Extra networks">
          {list.data?.extras.length === 0 && <li className="muted">No extra networks.</li>}
          {list.data?.extras.map((e) => (
            <li key={e.name} data-editing={editing === e.name || undefined}>
              <span className="row-name">{e.name}</span>
              <Badge>{e.driver}</Badge>
              <span className="muted row-detail">
                {[e.parent, e.v4_subnet, e.v6_subnet].filter(Boolean).join(', ')}
                {e.attached_apps.length ? ` · used by ${e.attached_apps.join(', ')}` : ''}
              </span>
              {e.warnings.map((w) => <span key={w.code} className="row-warn" role="status" data-tone="warn">{w.message}</span>)}
              <span className="row-actions">
                <Button size="sm" disabled={running} onClick={() => edit(e)}>{`Edit ${e.name}`}</Button>
                <Button size="sm" variant="danger" disabled={running}
                  onClick={() => void show((apply) => api<Preview>(`/api/network/extra/${e.name}?detach=${detach}&apply=${apply}`, { method: 'DELETE' }))}>
                  {`Delete ${e.name}`}
                </Button>
              </span>
            </li>
          ))}
        </ul>
        <Toggle label="Detach attached apps when deleting" checked={detach} onChange={(ev) => setDetach(ev.target.checked)} />
      </Panel>
      <Panel title={editing ? `Change ${editing}` : 'New network'}>
        <form className="extra-form" onSubmit={(ev) => { ev.preventDefault(); void show(send) }}>
          <Setting label="Extra network name" value={name} reason={editing ? 'A network cannot be renamed.' : undefined} onChange={setName} />
          <div className="setting-row">
            <Field label="Driver" id={ids.driver}>
              <Select value={driver} options={DRIVERS} onChange={(ev) => setDriver(ev.target.value as Extra['driver'])} />
            </Field>
          </div>
          {driver === 'ipvlan' && (
            <div className="setting-row">
              <Field label="IPvlan mode" id={ids.mode}>
                <Select value={mode} options={MODES} onChange={(ev) => setMode(ev.target.value as Extra['ipvlan_mode'])} />
              </Field>
            </div>
          )}
          {FIELDS.map(([k, label]) => <Setting key={k} label={label} value={d[k]} onChange={(v) => setD({ ...d, [k]: v })} />)}
          <div className="save-bar">
            {editing && <Button onClick={reset}>Cancel</Button>}
            <Button type="submit" variant="primary" disabled={running || !name.trim()}>Preview</Button>
          </div>
        </form>
      </Panel>
      {error && <p role="alert">{error}</p>}
      {preview && (
        <div className="change-preview" aria-label="Change preview">
          <pre>{preview.p.lines.join('\n')}</pre>
          {preview.p.findings.map((f) => <p key={f.code + f.path} role="status" data-tone={findingTone(f.status)}>{`${f.status}: ${f.message}${f.hint ? ` (${f.hint})` : ''}`}</p>)}
          <div className="actions">
            <Button variant="primary" disabled={running} onClick={() => void run(preview.apply)}>Apply</Button>
          </div>
        </div>
      )}
      {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={() => { setRunning(false); list.reload(); reset() }} />}
    </>
  )
}
