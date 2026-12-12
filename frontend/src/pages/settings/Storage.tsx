import { useState } from 'react'
import { api, fieldMessage, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { JobView } from '../../components/JobView'
import { Setting } from '../../components/settings/Setting'
import { MediaEditor } from '../../components/storage/MediaEditor'
import { StorageChecks } from '../../components/storage/StorageChecks'
import { Button } from '../../components/ui/Button'
import { Toggle } from '../../components/ui/Field'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

type Paths = Schemas['PathsSettingsResponse']
type Media = Schemas['MediaSettingsResponse']

/**
 * Settings → Storage: the folders and the owner ids in one form with one save bar, then the
 * storage check, the ownership tools and the categories and libraries, each in its own Panel.
 */
export function Storage() {
  const paths = useApi<Paths>('/api/settings/paths')
  const media = useApi<Media>('/api/settings/media')
  const [jobId, setJobId] = useState<number | null>(null)
  const [running, setRunning] = useState(false)
  const error = paths.error ?? media.error
  const start = (id: number) => { setJobId(id); setRunning(true) }
  return (
    <div className="stack settings-storage">
      <PageHeader title="Storage" summary="Where the apps keep their config and data, who owns it, and the media folders." />
      {error && <p role="alert">{error}</p>}
      {paths.data && media.data ? (
        <>
          <Roots paths={paths.data} media={media.data} onSaved={() => { paths.reload(); media.reload() }} />
          <Health busy={running} onJob={start} paths={paths.data} media={media.data} />
          <Panel title="Categories and libraries">
            <MediaEditor initial={media.data.values} onSaved={media.reload} />
          </Panel>
        </>
      ) : !error && <Panel title="Folders" loading>{null}</Panel>}
      {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={() => setRunning(false)} />}
    </div>
  )
}

type Draft = Record<'config_root' | 'data_root' | 'backup_target' | 'puid' | 'pgid' | 'umask', string>

function Roots({ paths, media, onSaved }: { paths: Paths; media: Media; onSaved: () => void }) {
  const [d, setD] = useState<Draft>({
    config_root: paths.values.config_root, data_root: paths.values.data_root, backup_target: paths.values.backup_target ?? '',
    puid: String(media.values.puid), pgid: String(media.values.pgid), umask: media.values.umask,
  })
  const [saved, setSaved] = useState(false)
  const { error, failure, pending, run } = useAction()
  const field = (k: keyof Draft, label: string, why: Record<string, string>) => (
    <Setting label={label} value={d[k]} reason={why[k]} error={fieldMessage(failure, k)}
      onChange={(v) => { setSaved(false); setD({ ...d, [k]: v }) }} />
  )

  // only what changed, and never a read-only field
  const patch = (keys: (keyof Draft)[], cur: Record<string, unknown>, locked: string[]) =>
    Object.fromEntries(keys.filter((k) => !locked.includes(k) && d[k] !== String(cur[k] ?? ''))
      .map((k) => [k, k === 'backup_target' && !d[k].trim() ? null : k === 'puid' || k === 'pgid' ? Number(d[k]) : d[k].trim()]))

  const save = () =>
    run(async () => {
      const p = patch(['config_root', 'data_root', 'backup_target'], paths.values, paths.read_only)
      const m = patch(['puid', 'pgid', 'umask'], media.values, media.read_only)
      if (Object.keys(p).length) await api('/api/settings/paths', { method: 'PUT', body: p })
      if (Object.keys(m).length) await api('/api/settings/media', { method: 'PUT', body: m })
      setSaved(true)
      onSaved()
    })

  return (
    <form className="stack" onSubmit={(e) => { e.preventDefault(); void save() }}>
      <Panel title="Folders">
        {field('config_root', 'Config root', paths.read_only_reasons)}
        {field('data_root', 'Data root', paths.read_only_reasons)}
        {field('backup_target', 'Backup target', paths.read_only_reasons)}
      </Panel>
      <Panel title="Owner and permissions">
        {field('puid', 'PUID', media.read_only_reasons)}
        {field('pgid', 'PGID', media.read_only_reasons)}
        {field('umask', 'Umask', media.read_only_reasons)}
      </Panel>
      <div className="save-bar">
        {error && <p role="alert">{error}</p>}
        {saved && <p role="status">Saved.</p>}
        <Button type="submit" variant="primary" busy={pending}>Save</Button>
      </div>
    </form>
  )
}

type Job = 'ownership' | 'layout'

/** The storage check, ownership health and the layout job. Both jobs ask first: they rewrite owners and modes on disk. */
function Health({ busy, onJob, paths, media }: { busy: boolean; onJob: (id: number) => void; paths: Paths; media: Media }) {
  const [checks, setChecks] = useState<Schemas['CheckOut'][] | null>(null)
  const [cross, setCross] = useState(false)
  const [scan, setScan] = useState<Schemas['OwnershipPreview'] | null>(null)
  const [ask, setAsk] = useState<Job | null>(null)
  const { error, pending, run } = useAction()
  const probe = useAction()
  const session = useApi<Schemas['SessionInfo']>('/api/auth/session')
  // The jobs need a recent sign-in; the client asks for the password only when the last one has lapsed. The
  // sentence is fixed as the confirmation opens, so the render itself never reads the clock.
  const [askPassword, setAskPassword] = useState(true)
  const askFirst = (job: Job) => {
    const until = session.data?.reauth_valid_until
    setAskPassword(until === undefined || until === null || Date.parse(until) <= Date.now())
    setAsk(job)
  }
  const job = (path: string, body?: unknown) =>
    run(async () => {
      onJob((await post<Schemas['JobAccepted']>(path, body)).job_id)
      setAsk(null)
    })
  const { data_root: data, config_root: config } = paths.values
  const owner = `${media.values.puid}:${media.values.pgid}`
  return (
    <>
      <Panel title="Storage check" actions={
        <Button onClick={() => void probe.run(async () => setChecks((await post<Schemas['Doctor']>('/api/settings/storage/check')).checks))}>
          Run storage check
        </Button>
      }>
        {probe.error && <p role="alert">{probe.error}</p>}
        {checks ? <StorageChecks checks={checks} /> : !probe.error && <p className="muted">Not run yet.</p>}
      </Panel>
      <Panel title="Ownership">
        <Toggle label="Include other mounts" checked={cross} onChange={(e) => setCross(e.target.checked)} />
        <div className="actions row">
          <Button onClick={() => void run(async () => setScan(await post<Schemas['OwnershipPreview']>('/api/settings/storage/ownership/preview', { cross_mounts: cross })))}>
            Preview ownership
          </Button>
          <Button disabled={busy} onClick={() => askFirst('ownership')}>Fix ownership</Button>
          <Button disabled={busy} onClick={() => askFirst('layout')}>Re-create layout</Button>
        </div>
        {ask === 'ownership' && (
          <div className="nu-confirm" role="alertdialog" aria-label="Fix ownership?">
            <p>
              {`Sets the owner of every file and folder under ${data}, and of the app folders in ${config}, to ${owner}. `}
              {cross ? 'Other mounts are included. ' : 'Other mounts are left alone. '}
              {askPassword ? 'You confirm your password first.' : 'Your recent sign-in still covers this, so no password is asked.'}
            </p>
            <div className="actions row">
              <Button size="sm" variant="danger" busy={pending} disabled={busy} onClick={() => void job('/api/settings/storage/ownership', { cross_mounts: cross })}>
                Confirm fix ownership
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setAsk(null)}>Cancel</Button>
            </div>
          </div>
        )}
        {ask === 'layout' && (
          <div className="nu-confirm" role="alertdialog" aria-label="Re-create the folder layout?">
            <p>
              {`Creates the missing category and library folders under ${data} as ${owner} with mode 0775, and raises the mode of existing ones that are below it. Nothing is deleted. `}
              {askPassword ? 'You confirm your password first.' : 'Your recent sign-in still covers this, so no password is asked.'}
            </p>
            <div className="actions row">
              <Button size="sm" variant="danger" busy={pending} disabled={busy} onClick={() => void job('/api/settings/storage/layout')}>
                Confirm re-create layout
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setAsk(null)}>Cancel</Button>
            </div>
          </div>
        )}
        {error && <p role="alert">{error}</p>}
        {scan && (
          <div className="ownership-preview" aria-label="Ownership preview">
            <p>{`${scan.wrong} of ${scan.entries} entries have the wrong owner; ${scan.skipped_mounts} other mounts skipped${scan.truncated ? '; the scan stopped at its limit' : ''}.`}</p>
            <ul className="compact-rows">{scan.roots.map((r) => <li key={r.root}>{`${r.root}: ${r.wrong} of ${r.entries}`}{r.samples.length > 0 && ` (e.g. ${r.samples.join(', ')})`}</li>)}</ul>
          </div>
        )}
      </Panel>
    </>
  )
}
