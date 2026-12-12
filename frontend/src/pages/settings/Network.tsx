import { useId, useState } from 'react'
import { api, fieldMessage, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { ExtraNetworks } from '../../components/network/ExtraNetworks'
import { NetGrants } from '../../components/network/NetGrants'
import { Setting } from '../../components/settings/Setting'
import { StatusDot, type Tone } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Field, Select } from '../../components/ui/Field'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

type Net = Schemas['NetworkSettingsResponse']
type Mode = Net['values']['v6_mode']

/**
 * Networking → Networks & ports (formerly Settings → Network): the default network with its save bar, the static addresses and host
 * ports in use, the extra networks and the doctor's network checks, each in its own Panel.
 */
export function Network() {
  const net = useApi<Net>('/api/settings/network')
  const addresses = useApi<Schemas['AddressList']>('/api/network/addresses')
  const ports = useApi<Schemas['PortList']>('/api/network/ports')
  return (
    <div className="stack settings-network">
      <PageHeader title="Networks & ports" summary="The panel's Docker network, the addresses and ports the apps use, and extra networks." />
      {net.error && <p role="alert">{net.error}</p>}
      {net.data ? <Basics net={net.data} onSaved={net.reload} /> : !net.error && <Panel title="Default network" loading>{null}</Panel>}
      <Panel title="Static addresses" loading={!addresses.data && !addresses.error}>
        {addresses.error && <p role="alert">{addresses.error}</p>}
        <ul className="compact-rows" aria-label="Static addresses">
          {addresses.data?.addresses.length === 0 && <li className="muted">None.</li>}
          {addresses.data?.addresses.map((a) => <li key={`${a.app_id}${a.container}${a.network}${a.family}`}>{`${a.app_id} / ${a.container}: ${a.address} (${a.network}, ${a.family})`}</li>)}
        </ul>
      </Panel>
      <Panel title="Host ports" loading={!ports.data && !ports.error}>
        {ports.error && <p role="alert">{ports.error}</p>}
        <ul className="compact-rows" aria-label="Host ports">
          {ports.data?.ports.length === 0 && <li className="muted">None.</li>}
          {ports.data?.ports.map((p) => <li key={`${p.app_id}${p.container}${p.container_port}${p.proto}${p.family}`}>{`${p.app_id} / ${p.container}: ${p.host_ip}:${p.host_port}/${p.proto} -> ${p.container_port} (${p.family})`}</li>)}
        </ul>
      </Panel>
      <NetGrants />
      <ExtraNetworks />
      <Preflight />
    </div>
  )
}

const MODES = (['nat66', 'ula', 'off', 'routed'] as Mode[]).map((m) => ({ value: m, label: m }))
/** What a publish address does not do (docs/networking.md, "The publish address"): saving it rewrites no stored bind. */
const PUBLISH_SCOPE = 'Each app moves to it at its next redeploy. Ports that need a router forward, and the edge on 80 and 443, stay on every address.'

function Basics({ net, onSaved }: { net: Net; onSaved: () => void }) {
  const v = net.values
  const [d, setD] = useState({
    name: v.name, v4_subnet: v.v4_subnet ?? '', v6_subnet: v.v6_subnet ?? '', v6_mode: v.v6_mode,
    publish_ip_v4: v.publish_ip_v4 ?? '', publish_ip_v6: v.publish_ip_v6 ?? '',
  })
  const [saved, setSaved] = useState(false)
  const { error, failure, run } = useAction()
  const bad = (k: string) => fieldMessage(failure, k)
  const modeId = useId()
  const exId = useId()
  const was = (v.ipam_exclude ?? []).join('\n')
  const [ex, setEx] = useState(was)
  const set = (k: keyof typeof d, x: string) => { setSaved(false); setD({ ...d, [k]: x }) }
  const save = () =>
    run(async () => {
      const cur: Record<string, string> = {
        name: v.name, v4_subnet: v.v4_subnet ?? '', v6_subnet: v.v6_subnet ?? '', v6_mode: v.v6_mode,
        publish_ip_v4: v.publish_ip_v4 ?? '', publish_ip_v6: v.publish_ip_v6 ?? '',
      }
      const patch = Object.fromEntries(Object.entries(d).filter(([k, x]) => !net.read_only.includes(k) && x !== cur[k]).map(([k, x]) => [k, x.trim() || null]))
      const lines = ex.split('\n').map((l) => l.trim()).filter(Boolean)
      const body: Record<string, unknown> = { ...patch, ...(ex.trim() !== was.trim() ? { ipam_exclude: lines } : {}) }
      if (Object.keys(body).length) await api('/api/settings/network', { method: 'PUT', body })
      setSaved(true)
      onSaved()
    })
  const why = net.read_only_reasons
  return (
    <form onSubmit={(e) => { e.preventDefault(); void save() }}>
      <Panel title="Default network">
        <Setting label="Network name" value={d.name} reason={why.name} error={bad('name')} onChange={(x) => set('name', x)} />
        <Setting label="IPv4 subnet" value={d.v4_subnet} reason={why.v4_subnet} error={bad('v4_subnet')} onChange={(x) => set('v4_subnet', x)} />
        <Setting label="IPv6 subnet" value={d.v6_subnet} reason={why.v6_subnet} error={bad('v6_subnet')} onChange={(x) => set('v6_subnet', x)} />
        <div className="setting-row" data-locked={'v6_mode' in why || undefined}>
          <Field label="IPv6 mode" id={modeId} help={why.v6_mode} error={bad('v6_mode')}>
            <Select value={d.v6_mode} options={MODES} disabled={'v6_mode' in why} onChange={(e) => set('v6_mode', e.target.value)} />
          </Field>
        </div>
        <Setting label="IPv4 publish address" value={d.publish_ip_v4} reason={why.publish_ip_v4} error={bad('publish_ip_v4')}
          help={`The host address LAN and Domain ports bind to. Empty binds every address. ${PUBLISH_SCOPE}`}
          onChange={(x) => set('publish_ip_v4', x)} />
        <Setting label="IPv6 publish address" value={d.publish_ip_v6} reason={why.publish_ip_v6} error={bad('publish_ip_v6')}
          help={`The host address LAN and Domain ports bind to over IPv6. Empty binds every address; a set address needs an IPv6 mode other than off. ${PUBLISH_SCOPE}`}
          onChange={(x) => set('publish_ip_v6', x)} />
        <div className="setting-row">
          <Field label="Keep StackHull off these ranges" id={exId} error={bad('ipam_exclude')}
            help="One CIDR per line, for a remote LAN the host has no route to. New networks never pick inside them.">
            <textarea id={exId} rows={3} value={ex} onChange={(e) => { setSaved(false); setEx(e.target.value) }}
              aria-invalid={bad('ipam_exclude') ? true : undefined}
              aria-describedby={bad('ipam_exclude') ? `${exId}-help ${exId}-error` : `${exId}-help`} />
          </Field>
        </div>
        <p className="setting-note">
          {`Trusted proxy ranges: ${v.trusted_proxy_cidrs.join(', ') || 'none'}`}
          {why.trusted_proxy_cidrs && <small className="muted"> {why.trusted_proxy_cidrs}</small>}
        </p>
        <div className="save-bar">
          {error && <p role="alert">{error}</p>}
          {saved && <p role="status">Saved.</p>}
          <Button type="submit" variant="primary">Save</Button>
        </div>
      </Panel>
    </form>
  )
}

const TONE: Record<string, Tone> = { ok: 'ok', warn: 'warn', fail: 'fail' }

/** The doctor's network checks (the wizard's setup preflight only works before the network exists). */
function Preflight() {
  const [checks, setChecks] = useState<Schemas['CheckOut'][] | null>(null)
  const { error, run } = useAction()
  return (
    <Panel title="Network checks" actions={
      <Button onClick={() => void run(async () => setChecks((await post<Schemas['Doctor']>('/api/system/doctor')).checks.filter((c) => c.id.startsWith('net.'))))}>
        Run network checks
      </Button>
    }>
      {error && <p role="alert">{error}</p>}
      {!checks && !error && <p className="muted">Not run yet.</p>}
      <ul className="check-rows" aria-label="Network checks">
        {checks?.map((c) => (
          <li key={c.id} data-status={c.status}>
            <StatusDot tone={TONE[c.status] ?? 'info'} />
            <span>{`${c.id}: ${c.status}, ${c.summary}`}{c.hint && <span className="muted">{` (${c.hint})`}</span>}</span>
          </li>
        ))}
      </ul>
    </Panel>
  )
}
