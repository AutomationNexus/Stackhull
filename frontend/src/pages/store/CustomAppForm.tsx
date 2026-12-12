/* The custom app form: the definition's sections as Panels, the live preview beside the form
   at 1440 px and below it when narrower (styles/pages/store.css), and the guardrail acknowledgement
   through GuardrailDialog, one box per guardrail, unchanged. Every value is judged by the API, whose
   422s show at their field or, when the form has no field for them, in the form's alert. */
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router'
import { api, ApiError, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { GuardrailDialog } from '../../components/GuardrailDialog'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Field, Input, Select, Toggle } from '../../components/ui/Field'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Skeleton } from '../../components/ui/Skeleton'
import { fieldErrors } from '../apps/fields/model'
import { ComposeImport } from './ComposeImport'
import { emptyDraft, fromOut, toBody, type Draft, type EnvRow, type MountRow, type PortRow } from './customDraft'

type Out = Schemas['CustomAppOut']
type Preview = Schemas['PreviewOut']
type Guardrails = Schemas['Guardrail'][]
type Errors = Record<string, string[]>

// the 422 paths the form shows at a field; any other (the model's own check at `body`, a whole list,
// a guarded setting) goes in the form's alert, so no API error is ever dropped
const PLACED = /^body\.((slug|image|tag|runs_as|web_port|health_path|exposure|auth|cap_add|login_check(\.(path|expect|location))?)$|(env|mounts|ports)\.\d+(\.|$))/
const RUNS_AS = [{ value: 'image', label: 'image' }, { value: 'uid', label: 'uid' }, { value: 'lsio', label: 'lsio' }]

const Back = () => <Link to="/store">Back to the store</Link>

/** `/store/custom/new` or `/store/custom/:id`: one definition, saved with its guardrails confirmed. */
export function CustomAppForm() {
  const { id = 'new' } = useParams()
  return id === 'new' ? <Editor key="new" id={null} initial={emptyDraft} /> : <Loader id={id} />
}

function Loader({ id }: { id: string }) {
  const stored = useApi<Out>(`/api/custom-apps/${id}`)
  if (stored.data) return <Editor key={id} id={id} initial={fromOut(stored.data)} installed={stored.data.installed} />
  return (
    <div className="stack" aria-busy={!stored.error || undefined}>
      <PageHeader title={`Edit ${id}`} actions={<Back />} />
      {stored.error ? <p role="alert">{stored.error}</p> : <Skeleton lines={6} />}
    </div>
  )
}

function Editor({ id, initial, installed }: { id: string | null; initial: Draft; installed?: boolean }) {
  const navigate = useNavigate()
  const [saved, setSaved] = useState((useLocation().state as { saved?: boolean } | null)?.saved === true)
  const [d, setD] = useState<Draft>(initial)
  const [errors, setErrors] = useState<Errors>({})
  const [previewErrors, setPreviewErrors] = useState<Errors>({})
  const [preview, setPreview] = useState<Preview | null>(null)
  const [pending, setPending] = useState<{ guardrails: Guardrails; ack: string[] } | null>(null)
  const [busy, setBusy] = useState(false)
  const { error, run } = useAction()
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => { setSaved(false); setD((x) => ({ ...x, [k]: v })) }
  const rows = <K extends 'env' | 'mounts' | 'ports'>(k: K, i: number, patch: Partial<Draft[K][number]>) =>
    set(k, d[k].map((r, j) => (j === i ? { ...r, ...patch } : r)) as Draft[K])
  const drop = (k: 'env' | 'mounts' | 'ports', i: number) => set(k, d[k].filter((_, j) => j !== i) as never)

  // live preview: debounced, writes nothing; its 422s show at the fields without stopping the typing
  const body = JSON.stringify(toBody(d, []))
  useEffect(() => {
    if (!d.slug || !d.image) return
    let live = true
    const t = setTimeout(() => {
      api<Preview>('/api/custom-apps/preview', { method: 'POST', body: JSON.parse(body) })
        .then((p) => { if (live) { setPreview(p); setPreviewErrors({}) } })
        .catch((e) => { if (live) setPreviewErrors(fieldErrors(e)) })
    }, 400)
    return () => { live = false; clearTimeout(t) }
  }, [body, d.slug, d.image])

  const all = { ...previewErrors, ...errors }
  const err = (path: string) => all[`body.${path}`]?.join(' ')
  const rest = Object.entries(all).filter(([k]) => !PLACED.test(k))
    .map(([k, v]) => (k === 'body' ? '' : `${k.replace(/^body\./, '')}: `) + v.join(' '))
  const under = (prefix: string) => Object.entries(all).filter(([k]) => k.startsWith(`body.${prefix}`)).map(([, v]) => v.join(' ')).join(' ')

  function save(ack: string[]) {
    setBusy(true)
    setErrors({})
    return run(async () => {
      try {
        const out = await api<Out>(id ? `/api/custom-apps/${id}` : '/api/custom-apps',
          { method: id ? 'PUT' : 'POST', body: toBody(d, ack) })
        setPending(null)
        if (id) { setD(fromOut(out)); setSaved(true) } else navigate(`/store/custom/${out.id}`, { replace: true, state: { saved: true } })
      } catch (e) {
        if (e instanceof ApiError && e.code === 'guardrail_confirmation_required') {
          setPending({ guardrails: (e.detail?.guardrails ?? []) as Guardrails, ack })
          return
        }
        setPending(null)
        setErrors(fieldErrors(e))
        throw e
      }
    }).finally(() => setBusy(false))
  }

  // a compose import replaces the whole draft: it is offered only on a new app, so nothing typed is lost
  const applyImport = (next: Draft) => { setErrors({}); setPreviewErrors({}); setPreview(null); setD(next) }
  const submit = (e: FormEvent) => { e.preventDefault(); void save([]) }
  const host = d.host_network
  const canDomain = !host && d.web_port.trim() !== ''
  const shown = [...(error && (rest.length > 0 || Object.keys(errors).length === 0) ? [error] : []), ...rest]
  const text = (k: 'slug' | 'image' | 'tag' | 'web_port' | 'health_path') =>
    ({ value: d[k], onChange: (e: { target: { value: string } }) => set(k, e.target.value) })
  const rowError = (prefix: string) => under(prefix) && <p className="field-error" role="alert">{under(prefix)}</p>

  return (
    <div className="stack custom-app">
      <PageHeader title={id ? `Edit ${id}` : 'Custom app'} actions={<Back />}
        summary={installed
          ? <><Badge tone="ok">installed</Badge> Installed: changes apply when the app is next redeployed.</>
          : 'Any container image, with the same storage, network and login handling as a store app.'} />
      <div className="custom-app-grid">
        <form className="stack" onSubmit={submit}>
          {id === null && <ComposeImport onDraft={applyImport} />}
          <Panel title="Container">
            <div className="ca-fields">
              <Field label="Slug" id="ca-slug" error={err('slug')}><Input {...text('slug')} disabled={id !== null} /></Field>
              <Field label="Image" id="ca-image" error={err('image')}><Input {...text('image')} /></Field>
              <Field label="Tag" id="ca-tag" error={err('tag')}><Input {...text('tag')} /></Field>
              <Field label="Runs as" id="ca-runs-as" error={err('runs_as')}>
                <Select options={RUNS_AS} value={d.runs_as} onChange={(e) => set('runs_as', e.target.value as Draft['runs_as'])} />
              </Field>
              <Field label="Web port" id="ca-web-port" error={err('web_port')}><Input inputMode="numeric" {...text('web_port')} /></Field>
              <Field label="Health path" id="ca-health-path" error={err('health_path')}>
                <Input placeholder="empty: TCP check on the web port" {...text('health_path')} />
              </Field>
            </div>
          </Panel>

          <Panel title="Environment">
            {d.env.map((r: EnvRow, i) => (
              <div key={i} className="ca-row">
                <Input aria-label={`Variable ${i + 1} name`} value={r.name} onChange={(e) => rows('env', i, { name: e.target.value })} />
                <Input aria-label={`Variable ${i + 1} value`} type={r.secret ? 'password' : 'text'} autoComplete="off" value={r.value}
                  placeholder={r.secret && r.set ? 'set: type to replace' : ''} onChange={(e) => rows('env', i, { value: e.target.value })} />
                <Toggle label="Secret" checked={r.secret} onChange={(e) => rows('env', i, { secret: e.target.checked, value: '' })} />
                {r.secret && r.set && r.value === '' && <Badge tone="info">set</Badge>}
                <Button size="sm" variant="ghost" onClick={() => drop('env', i)}>{`Remove variable ${i + 1}`}</Button>
                {rowError(`env.${i}`)}
              </div>
            ))}
            <Button size="sm" onClick={() => set('env', [...d.env, { name: '', secret: false, value: '', set: false }])}>Add variable</Button>
          </Panel>

          <Panel title="Mounts">
            <p className="muted">Host mounts and the data mount are not backed up.</p>
            {d.mounts.map((r: MountRow, i) => (
              <div key={i} className="ca-row">
                <select aria-label={`Mount ${i + 1} kind`} value={r.kind} onChange={(e) => rows('mounts', i, { kind: e.target.value as MountRow['kind'], read_only: e.target.value === 'host' })}>
                  <option value="config">config</option><option value="data">data</option><option value="host">host</option>
                </select>
                {r.kind === 'host' && <Input aria-label={`Mount ${i + 1} source`} value={r.source} onChange={(e) => rows('mounts', i, { source: e.target.value })} />}
                {r.kind === 'config' && <Input aria-label={`Mount ${i + 1} subpath`} value={r.subpath} placeholder="subpath" onChange={(e) => rows('mounts', i, { subpath: e.target.value })} />}
                <Input aria-label={`Mount ${i + 1} target`} value={r.target} onChange={(e) => rows('mounts', i, { target: e.target.value })} />
                <Toggle label="Read only" checked={r.read_only} onChange={(e) => rows('mounts', i, { read_only: e.target.checked })} />
                <Button size="sm" variant="ghost" onClick={() => drop('mounts', i)}>{`Remove mount ${i + 1}`}</Button>
                {rowError(`mounts.${i}`)}
              </div>
            ))}
            <Button size="sm" onClick={() => set('mounts', [...d.mounts, { kind: 'config', target: '', source: '', subpath: '', read_only: false }])}>Add mount</Button>
          </Panel>

          <Panel title="Ports">
            {/* a bare fieldset, so host networking disables every port control at once */}
            <fieldset className="bare" disabled={host}>
              {host && <p className="muted">Host networking publishes no ports.</p>}
              {d.ports.map((r: PortRow, i) => (
                <div key={i} className="ca-row">
                  <Input aria-label={`Port ${i + 1} container`} inputMode="numeric" value={r.container} onChange={(e) => rows('ports', i, { container: e.target.value })} />
                  <Input aria-label={`Port ${i + 1} host`} inputMode="numeric" value={r.host} placeholder="auto" onChange={(e) => rows('ports', i, { host: e.target.value })} />
                  <select aria-label={`Port ${i + 1} protocol`} value={r.proto} onChange={(e) => rows('ports', i, { proto: e.target.value as PortRow['proto'] })}>
                    <option value="tcp">tcp</option><option value="udp">udp</option>
                  </select>
                  <Button size="sm" variant="ghost" onClick={() => drop('ports', i)}>{`Remove port ${i + 1}`}</Button>
                  {rowError(`ports.${i}`)}
                </div>
              ))}
              <Button size="sm" onClick={() => set('ports', [...d.ports, { container: '', host: '', proto: 'tcp' }])}>Add port</Button>
            </fieldset>
          </Panel>

          <Panel title="Access">
            <Field label="Exposure" id="ca-exposure" error={err('exposure')}>
              <select id="ca-exposure" aria-invalid={Boolean(err('exposure')) || undefined} value={d.exposure}
                onChange={(e) => set('exposure', e.target.value as Draft['exposure'])}>
                <option value="internal">internal</option><option value="lan" disabled={host}>lan</option>
                <option value="domain" disabled={!canDomain}>domain</option>
              </select>
            </Field>
            {host ? <p className="muted">Host networking allows internal exposure only.</p>
              : !canDomain && <p className="muted">Domain exposure needs a web port.</p>}
            <Toggle label="This app has its own login" checked={d.own_login}
              onChange={(e) => { set('own_login', e.target.checked); if (!e.target.checked && d.auth === 'app') set('auth', 'sso') }} />
            <Field label="Auth" id="ca-auth" error={err('auth')}>
              <select id="ca-auth" aria-invalid={Boolean(err('auth')) || undefined} value={d.auth}
                onChange={(e) => set('auth', e.target.value as Draft['auth'])}>
                <option value="sso">StackHull login on every page</option>
                {/* a custom app has no bypass paths, so sso+bypass is plain sso; kept only for an older definition */}
                {d.auth === 'sso+bypass' && <option value="sso+bypass">StackHull login on every page (older setting)</option>}
                <option value="app" disabled={!d.own_login}>Its own login only</option>
              </select>
            </Field>
            {d.own_login && (
              <div className="ca-fields">
                <Field label="Login check path" id="ca-lc-path" error={err('login_check.path')}>
                  <Input value={d.lc_path} onChange={(e) => set('lc_path', e.target.value)} />
                </Field>
                <Field label="Login check expected status" id="ca-lc-expect" error={err('login_check.expect')}>
                  <Input value={d.lc_expect} placeholder="200 or 3xx" onChange={(e) => set('lc_expect', e.target.value)} />
                </Field>
                <Field label="Login page path (for a redirect)" id="ca-lc-location" error={err('login_check.location')}>
                  <Input value={d.lc_location} onChange={(e) => set('lc_location', e.target.value)} />
                </Field>
                {err('login_check') && <p className="field-error" role="alert">{err('login_check')}</p>}
              </div>
            )}
          </Panel>

          <Panel title="Guarded settings">
            <p className="muted">Each one needs your confirmation when you save.</p>
            <Toggle label="Privileged" checked={d.privileged} onChange={(e) => set('privileged', e.target.checked)} />
            <Toggle label="Host networking" checked={host}
              onChange={(e) => { set('host_network', e.target.checked); if (e.target.checked) { set('ports', []); set('exposure', 'internal') } }} />
            <Field label="Added capabilities" id="ca-cap-add" error={err('cap_add')}>
              <Input value={d.cap_add} placeholder="e.g. NET_ADMIN" onChange={(e) => set('cap_add', e.target.value)} />
            </Field>
          </Panel>

          <Panel title="Updates">
            <Toggle label="Update automatically" checked={d.auto_update} onChange={(e) => set('auto_update', e.target.checked)} />
          </Panel>

          {shown.length > 0 && <p role="alert">{shown.join('; ')}</p>}
          {saved && <p role="status">Saved.</p>}
          <div className="actions"><Button type="submit" variant="primary" busy={busy}>Save</Button></div>
        </form>

        <div className="custom-app-preview">
          <Panel title="Preview">
            {!preview && <p className="muted">Fill in the slug and image to see what will run.</p>}
            {preview && (
              <>
                {preview.warnings.map((w) => <p key={w} role="note">{w}</p>)}
                <pre>{preview.compose}</pre>
                <p>{`Variables: ${Object.keys(preview.env_vars).join(', ') || 'none'}`}</p>
                {preview.guardrails.length > 0 && <p>{`Needs confirmation: ${preview.guardrails.map((g) => g.id).join(', ')}`}</p>}
              </>
            )}
          </Panel>
        </div>
      </div>

      {pending && (
        <GuardrailDialog guardrails={pending.guardrails} busy={busy} onCancel={() => setPending(null)}
          onConfirm={(ids) => void save([...new Set([...pending.ack, ...ids])])} />
      )}
    </div>
  )
}
