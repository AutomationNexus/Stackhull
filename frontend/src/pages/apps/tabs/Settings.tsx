import { useCallback, useEffect, useRef, useState } from 'react'
import { api, post, type Schemas } from '../../../api/client'
import { useApi } from '../../../api/useApi'
import { Button } from '../../../components/ui/Button'
import { Panel } from '../../../components/ui/Panel'
import { Skeleton } from '../../../components/ui/Skeleton'
import { AddressField } from '../fields/AddressField'
import { ExtraEnvFields, SettingsFields } from '../fields/EnvFields'
import { GpuField } from '../fields/GpuField'
import { LegacyPorts } from '../fields/LegacyPorts'
import { LoginField } from '../fields/LoginField'
import { LanConfirm, type LanHold } from '../fields/LanConfirm'
import { authOf, draftFrom, envBody, exposureOf, extraFrom, fieldErrors, LAN_ACK, lanConfirmOf, message, strings, vpnFrom, vpnNotes, vpnOut, type Errors, type Row } from '../fields/model'
import { NetworkFields } from '../fields/NetworkFields'
import { VpnFields, VpnUnsupported } from '../fields/VpnFields'

/** The four per-app update profiles (Phase 4); only `safe` turns the schedule on. */
type Profile = 'pinned' | 'notify' | 'safe' | 'manual'
const PROFILES: readonly Profile[] = ['pinned', 'notify', 'safe', 'manual']
const PROFILE_LABEL: Record<Profile, string> = { pinned: 'Pinned', notify: 'Notify', safe: 'Safe auto', manual: 'Manual' }
const PROFILE_HELP: Record<Profile, string> = {
  safe: 'Patch and minor updates at or below the version StackHull has tested apply automatically inside the update window.',
  notify: 'Never applied automatically; you are told when an update is available.',
  manual: 'Never applied automatically and never announced; check the Updates page yourself.',
  pinned: 'Stay on the current image; StackHull stops checking it.',
}
/** A row's `profile` is a plain string; only the four known values select a radio (anything else disables the group). */
const asProfile = (v: string | null | undefined): Profile | null =>
  (PROFILES as readonly string[]).includes(v ?? '') ? (v as Profile) : null

interface Props {
  app: Schemas['AppDetail']
  busy: boolean
  onJob: (jobId: number) => void
  onChanged: () => void
  /** The id of the last job that ended; a change re-reads the views a job changes (never remounts the form). */
  ended?: number | null
}

/** The per-app settings: the Address control, login, GPU, VPN, network and update profile. */
export function Settings({ app, busy, onJob, onChanged, ended = null }: Props) {
  const url = `/api/apps/${app.id}`
  const preview = usePreview(app.id) // the install preview also carries the current exposure and login
  const options = useApi<Schemas['OptionsOut']>(`${url}/options`)
  const updates = useApi<Schemas['UpdateOut'][]>('/api/updates')
  const network = useApi<Row>(`${url}/options/network`)
  const exposure = useApi<Schemas['ExposureOut']>(`${url}/exposure`) // where the app is and each move's plan
  // Kept here, not in Form: a save that changes the stored options remounts Form (its `key`).
  const [saved, setSaved] = useState<Saved | null>(null)
  const [profile, setProfile] = useState<Profile | null>(null)
  // A job changes what the exposure view says (the server clears `publish_legacy` inside the close-ports job, and
  // a move or its rollback changes the exposure), so the views are read again when it ends. Not a `key` on the
  // form: that would wipe the operator's drafts.
  const seen = useRef(ended)
  const { reload: reloadPreview } = preview
  const { reload: reloadExposure } = exposure
  useEffect(() => {
    if (seen.current === ended) return
    seen.current = ended
    reloadPreview()
    reloadExposure()
  }, [ended, reloadPreview, reloadExposure])
  if (!app.installed) return <p className="muted">Install this app from the store to change its settings.</p>
  const err = preview.error ?? options.error
  if (err) return <p role="alert">{err}</p>
  if (!preview.data || !options.data || (!exposure.data && !exposure.error)) return <div className="app-settings" aria-busy="true"><p className="muted">Loading settings...</p><Skeleton lines={4} /></div>
  return (
    <div className="app-settings">
      <Form key={JSON.stringify(options.data.options)} {...{ app, busy, onJob, onChanged, saved }} preview={preview.data}
        options={options.data} profile={profile ?? asProfile(updates.data?.find((u) => u.app === app.id)?.profile)}
        exposure={exposure.data} settling={exposure.refreshing}
        onSaved={setSaved} onProfile={setProfile}
        reload={() => { preview.reload(); options.reload(); exposure.reload() }} />
      {network.data && <NetworkFields app={app.id} stored={network.data} busy={busy} onJob={onJob} />}
    </div>
  )
}

interface Saved { note: string; pending: boolean }

function usePreview(id: string) {
  const [res, setRes] = useState<{ data?: Schemas['InstallPreview']; error?: string }>({})
  const [tick, setTick] = useState(0)
  useEffect(() => {
    let live = true
    post<Schemas['InstallPreview']>(`/api/apps/${id}/install/preview`)
      .then((data) => live && setRes({ data }))
      .catch((e: Error) => live && setRes({ error: e.message }))
    return () => { live = false }
  }, [id, tick])
  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { ...res, reload }
}

function Form({ app, busy, onJob, onChanged, preview, options, profile, saved, exposure: view, settling, onSaved, onProfile, reload }: Props & {
  preview: Schemas['InstallPreview']
  options: Schemas['OptionsOut']
  profile: Profile | null
  exposure: Schemas['ExposureOut'] | undefined
  /** The exposure view is being read again: its actions wait for the answer instead of acting on a stale one. */
  settling: boolean
  saved: Saved | null
  onSaved: (s: Saved | null) => void
  onProfile: (v: Profile) => void
  reload: () => void
}) {
  const caps = app.capabilities
  const stored = options.options
  const [gpu, setGpu] = useState(typeof stored.gpu === 'string' ? stored.gpu : 'none')
  const [vpn, setVpn] = useState(() => vpnFrom(stored.vpn as Row | undefined))
  const specs = options.settings_schema ?? []
  const extraOn = options.extra_env_enabled ?? false
  const [was] = useState(() => draftFrom(specs, stored.settings as Row | undefined))
  const [draft, setDraft] = useState(was)
  const [extraWas] = useState(() => extraFrom(stored.extra_env))
  const [extra, setExtra] = useState(extraWas)
  const hasEnv = specs.length > 0 || extraOn
  const [errors, setErrors] = useState<Errors>({})
  const [error, setError] = useState<string | null>(null)
  const [confirm, setConfirm] = useState<string | null>(null)
  const [lanConfirm, setLanConfirm] = useState<LanHold | null>(null) // a LAN subnet that holds the StackHull network, and the body refused
  const [saving, setSaving] = useState(false) // a save is in flight: the state disables the buttons, the ref also blocks a second submit in the same tick
  const inFlight = useRef(false)
  const lanRef = useRef<HTMLInputElement>(null) // focus goes back here when the LAN confirm is dismissed
  /** Move the app to another exposure (the picker and the legacy-ports notice share it); the panel follows the job. */
  const moveTo = async (to: string, acknowledge: string[]) => {
    const r = await api<Schemas['JobAccepted']>(`/api/apps/${app.id}/exposure`, {
      method: 'PUT', body: { exposure: to, acknowledge },
    })
    onJob(r.job_id)
    reload()
    onChanged()
  }
  const tunnel = useApi<Schemas['SharedVpnOut']>('/api/vpn') // the members, for the restart count
  const auth = authOf(preview.auth)
  const exposure = exposureOf(preview.exposure)
  const mounts = stored.mount_sources as Row | undefined

  async function guarded(fn: () => Promise<void>) {
    setError(null)
    try {
      await fn()
    } catch (e) {
      setError(message(e))
    }
  }
  /** Turning the VPN on or off joins or leaves the shared VPN, which recreates it: name the restart cost before the save. */
  function submit() {
    const was = (stored.vpn as Row | undefined)?.enabled === true
    if (lanConfirm || saving) return // the LAN confirm is open or a save is in flight: only the dialog's own buttons go on
    if (!caps.includes('vpn') || was === vpn.enabled || confirm) return void save()
    const n = new Set([...(tunnel.data?.members ?? []), ...(tunnel.data?.deployed ?? []), app.id]).size
    setConfirm(`${app.name} ${was ? 'leaves' : 'joins'} the shared VPN: ${n} ${n === 1 ? 'app restarts' : 'apps restart'} when it is redeployed, because the shared VPN container is recreated.`)
  }
  /** `again` is the body a LAN confirm held: it is re-sent as it was, plus the acknowledgement, never rebuilt from the form. */
  async function save(again?: Row) {
    if (inFlight.current) return // one request at a time
    inFlight.current = true
    setSaving(true)
    setConfirm(null)
    setLanConfirm(null)
    setErrors({})
    onSaved(null)
    let body: Row = {}
    if (again) body = { ...again, acknowledge: LAN_ACK }
    else {
      if (caps.includes('gpu')) body.gpu = gpu
      if (caps.includes('vpn')) body.vpn = vpnOut(vpn)
      Object.assign(body, envBody(specs, was, draft, extraWas, extra, extraOn))
    }
    try {
      await guarded(async () => {
        try {
          const r = await api<Schemas['OptionsSaved']>(`/api/apps/${app.id}/options`, { method: 'PUT', body })
          onSaved({ note: r.changed.length === 0 ? 'Nothing changed.' : `Saved: ${r.changed.join(', ')}.`, pending: r.pending_redeploy })
          reload()
        } catch (e) {
          const paths = again ? null : lanConfirmOf(e) // a refusal of the acknowledged retry is an error, not a second question
          if (paths) return void setLanConfirm({ paths, body }) // a confirmation, not a failure: no banner
          setErrors(fieldErrors(e))
          throw e
        }
      })
    } finally {
      inFlight.current = false
      setSaving(false)
    }
  }
  const chooseProfile = (v: Profile) =>
    guarded(async () => {
      const r = await api<Schemas['PolicyOut']>(`/api/updates/policy/${app.id}`, { method: 'PUT', body: { profile: v } })
      onProfile(asProfile(r.profile) ?? v)
    })

  return (
    <form className="app-settings-form" onSubmit={(e) => { e.preventDefault(); submit() }}>
      {error && <p role="alert">{error}</p>}
      <Panel title="Access">
        {view && (
          <AddressField name={app.name} view={view} busy={busy || settling} onMove={moveTo} />
        )}
        {view?.publish_legacy && (view.legacy_ports?.length ?? 0) > 0 && (
          <LegacyPorts app={app.id} name={app.name} ports={view.legacy_ports ?? []} busy={busy || settling}
            lan={view.options.find((o) => o.exposure === 'lan')}
            onMove={moveTo}
            onClose={async () => {
              // the shared client already handles a 403 reauth_required (one dialog, one retry)
              const r = await post<Schemas['JobAccepted']>(`/api/apps/${app.id}/ports/close`)
              onJob(r.job_id)
              reload()
              onChanged()
            }} />
        )}
        <LoginField name={app.name} auth={auth} exposure={exposure.mode} mode={auth.mode}
          onSet={async (mode) => { await api(`/api/apps/${app.id}/auth-mode`, { method: 'PUT', body: { mode } }); reload(); onChanged() }} />
        <fieldset className="field-group" disabled={busy || profile == null}>
          <legend>Update profile</legend>
          <div className="address-options">
            {PROFILES.map((p) => {
              const id = `profile-${app.id}-${p}`
              return (
                <div className="address-option" key={p}>
                  <input type="radio" id={id} name={`profile-${app.id}`} value={p}
                    checked={profile === p} aria-describedby={`${id}-help`} onChange={() => void chooseProfile(p)} />
                  <label htmlFor={id}>{PROFILE_LABEL[p]}</label>
                  <p className="field-help" id={`${id}-help`}>{PROFILE_HELP[p]}</p>
                </div>
              )
            })}
          </div>
        </fieldset>
      </Panel>
      {(caps.includes('gpu') || caps.includes('vpn') || hasEnv || app.vpn_unsupported || (mounts && Object.keys(mounts).length > 0)) && (
        <Panel title="Options">
          {caps.includes('gpu') && <GpuField value={gpu} modes={options.gpu_modes} errors={errors} onChange={setGpu} />}
          {app.vpn_unsupported && <VpnUnsupported reason={app.vpn_unsupported} />}
          {caps.includes('vpn') && <VpnFields value={vpn} stored={stored.vpn as Row | undefined} errors={errors} onChange={setVpn} lanRef={lanRef}
            notes={vpnNotes(app.id, app.binds, exposure)} />}
          {mounts && Object.keys(mounts).length > 0 && (
            <p className="muted">{`Mounts: ${Object.entries(mounts).map(([k, v]) => `${k} -> ${String(v)}`).join(', ')} (set by migration; read-only)`}</p>
          )}
          {specs.length > 0 && (
            <section aria-label="Settings"><h4>Settings</h4>
              <SettingsFields specs={specs} draft={draft} errors={errors} onChange={(k, v) => setDraft({ ...draft, [k]: v })} />
            </section>
          )}
          {extraOn && <ExtraEnvFields rows={extra} errors={errors} onChange={setExtra} />}
          {(caps.includes('gpu') || caps.includes('vpn') || hasEnv) && (
            <div className="actions"><Button type="submit" disabled={busy || saving || confirm !== null || lanConfirm !== null}>Save settings</Button></div>
          )}
          {lanConfirm && (
            <LanConfirm paths={lanConfirm.paths} subnets={strings((lanConfirm.body.vpn as Row | undefined)?.lan_subnets)} busy={busy || saving}
              onConfirm={() => void save(lanConfirm.body)} onCancel={() => { setLanConfirm(null); lanRef.current?.focus() }} />
          )}
          {confirm && (
            <div className="nu-confirm" role="alertdialog" aria-label="Change the VPN tunnel?">
              <p>{confirm}</p>
              <div className="actions row">
                <Button size="sm" variant="primary" disabled={busy} onClick={() => void save()}>Confirm and save</Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirm(null)}>Cancel</Button>
              </div>
            </div>
          )}
          {saved && <p role="status">{saved.note}</p>}
          {saved?.pending && (
            <div className="pending-note">
              <p>Saved settings take effect when the app is redeployed.</p>
              <Button variant="primary" disabled={busy}
                onClick={() => void guarded(async () => { onJob((await post<Schemas['JobAccepted']>(`/api/apps/${app.id}/redeploy`)).job_id); onSaved({ ...saved, pending: false }) })}>
                Apply now
              </Button>
            </div>
          )}
        </Panel>
      )}
    </form>
  )
}
