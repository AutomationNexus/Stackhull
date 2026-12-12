import { useRef, useState } from 'react'
import { api, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { JobView } from '../../components/JobView'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { LanConfirm, type LanHold } from '../apps/fields/LanConfirm'
import { fieldErrors, LAN_ACK, lanConfirmOf, message, strings, tunnelOut, vpnFrom, type Errors, type Row } from '../apps/fields/model'
import { VpnFields } from '../apps/fields/VpnFields'

type Tunnel = Schemas['SharedVpnOut']

/** The one shared VPN tunnel: its settings, its members, its state and its redeploy. */
export function SharedVpn() {
  const vpn = useApi<Tunnel>('/api/vpn')
  const [jobId, setJobId] = useState<number | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [note, setNote] = useState<string | null>(null) // kept here: a save that changes the options remounts the form
  const { error, run } = useAction()
  const t = vpn.data
  const all = t ? [...new Set([...t.members, ...t.deployed])].sort() : []
  const redeploy = () =>
    run(async () => {
      setConfirm(false)
      setJobId((await post<Schemas['JobAccepted']>('/api/vpn/redeploy')).job_id)
    })
  return (
    <div className="stack nu-page">
      <PageHeader title="Shared VPN"
        summary="One VPN tunnel that apps join from their Settings tab. Credentials are write-only: the panel only says whether one is saved." />
      {(vpn.error ?? error) && <p role="alert">{vpn.error ?? error}</p>}
      <Panel title="Tunnel state" loading={!t && !vpn.error}>
        {t && (
          <>
            <p>
              <Badge tone={t.running ? 'ok' : 'warn'} dot>{t.running ? 'running' : 'not running'}</Badge>{' '}
              {t.pending_redeploy && <span className="muted">Saved settings reach the tunnel when it is redeployed.</span>}
            </p>
            {t.problems.length > 0 && (
              <ul aria-label="Not set up yet">
                {t.problems.map((p) => <li key={p.path + p.message}>{`${p.path.replace(/^vpn\./, '')}: ${p.message}`}</li>)}
              </ul>
            )}
            <ul className="nu-list" aria-label="Members">
              {all.map((a) => (
                <li key={a} className="nu-row">
                  <strong className="nu-name">{a}</strong>{' '}
                  <span className="muted">{memberState(t, a)}</span>
                </li>
              ))}
            </ul>
            {all.length === 0 && <p className="muted">No app is on the shared VPN yet.</p>}
            <div className="actions row">
              <Button disabled={jobId !== null || confirm} onClick={() => setConfirm(true)}>Redeploy shared VPN</Button>
            </div>
            {confirm && (
              <div className="nu-confirm" role="alertdialog" aria-label="Redeploy the shared VPN?">
                <p>{`Redeploying recreates the shared VPN container: ${restarts(t.deployed.length)}.`}</p>
                <div className="actions row">
                  <Button size="sm" variant="primary" onClick={() => void redeploy()}>Confirm redeploy</Button>
                  <Button size="sm" variant="ghost" onClick={() => setConfirm(false)}>Cancel</Button>
                </div>
              </div>
            )}
          </>
        )}
      </Panel>
      {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={() => { setJobId(null); vpn.reload() }} />}
      {t && (
        <Panel title="Tunnel settings">
          <TunnelForm key={JSON.stringify(t.options)} stored={t.options} onSaved={(n) => { setNote(n); vpn.reload() }} />
          {note && <p role="status">{note}</p>}
        </Panel>
      )}
    </div>
  )
}

const restarts = (n: number) => `${n} ${n === 1 ? 'app restarts' : 'apps restart'}`

function memberState(t: Tunnel, a: string) {
  const member = t.members.includes(a), on = t.deployed.includes(a)
  if (member && on) return 'on the tunnel'
  return member ? 'joins at its next redeploy' : 'leaves at its next redeploy'
}

function TunnelForm({ stored, onSaved }: { stored: Row; onSaved: (note: string | null) => void }) {
  const [draft, setDraft] = useState(() => ({ ...vpnFrom(stored), enabled: true }))
  const [errors, setErrors] = useState<Errors>({})
  const [error, setError] = useState<string | null>(null)
  const [lanConfirm, setLanConfirm] = useState<LanHold | null>(null) // a LAN subnet that holds the StackHull network, and the body refused
  const [saving, setSaving] = useState(false) // a save is in flight: the state disables the button, the ref also blocks a second submit in the same tick
  const inFlight = useRef(false)
  const lanRef = useRef<HTMLInputElement>(null) // focus goes back here when the LAN confirm is dismissed
  /**
   * `again` is the body a LAN confirm held: it is re-sent as it was, plus the acknowledgement, never rebuilt from the
   * form. One request at a time: the first submit clears the typed credentials from the draft, so a second one would
   * go out without them and its refusal would replace the held body.
   */
  async function save(again?: Row) {
    if (inFlight.current) return
    inFlight.current = true
    setSaving(true)
    const body = again ? { ...again, acknowledge: LAN_ACK } : tunnelOut(draft, stored)
    setDraft((d) => ({ ...d, creds: {} })) // write-only: never held after the submit, except in a refused body awaiting its confirm
    setLanConfirm(null)
    setErrors({})
    onSaved(null)
    setError(null)
    try {
      const r = await api<Schemas['SharedVpnSaved']>('/api/vpn', { method: 'PUT', body })
      onSaved(r.changed.length === 0 ? 'Nothing changed.'
        : `Saved: ${r.changed.join(', ')}.${r.pending_redeploy ? ' Redeploy the shared VPN to apply it.' : ''}`)
    } catch (e) {
      const paths = again ? null : lanConfirmOf(e) // a refusal of the acknowledged retry is an error, not a second question
      if (paths) return setLanConfirm({ paths, body }) // a confirmation, not a failure: no banner
      const f = fieldErrors(e)
      setErrors(f)
      if (!Object.keys(f).length) setError(message(e))
    } finally {
      inFlight.current = false
      setSaving(false)
    }
  }
  return (
    <form className="app-settings-form" aria-label="Shared VPN settings"
      onSubmit={(e) => { e.preventDefault(); if (!lanConfirm) void save() }}>
      <VpnFields tunnel value={draft} stored={stored} errors={errors} onChange={setDraft} lanRef={lanRef} />
      {error && <p role="alert">{error}</p>}
      <div className="actions"><Button type="submit" variant="primary" disabled={saving || lanConfirm !== null}>Save tunnel</Button></div>
      {lanConfirm && (
        <LanConfirm paths={lanConfirm.paths} subnets={strings(lanConfirm.body.lan_subnets)} busy={saving}
          onConfirm={() => void save(lanConfirm.body)} onCancel={() => { setLanConfirm(null); lanRef.current?.focus() }} />
      )}
    </form>
  )
}
