import { useState } from 'react'
import { ApiError, post, type Schemas } from '../../api/client'
import { fieldErrors } from '../updates/digest'
import { useModal } from '../useModal'

type Preview = Schemas['RestorePreview']

/** Restore one app from a set: preview, then (after a re-auth) apply. The recovery key lives only in this component's state. */
export function RestoreDialog({ set, onClose, onStarted }: {
  set: Schemas['BackupOut']
  onClose: () => void
  onStarted: (jobId: number) => void
}) {
  const ref = useModal()
  const apps = set.apps ?? []
  const [app, setApp] = useState(apps[0] ?? '')
  const [preview, setPreview] = useState<Preview | null>(null)
  const [key, setKey] = useState('')
  const [needKey, setNeedKey] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  async function call<T>(path: string): Promise<T | null> {
    setBusy(true)
    setMessage(null)
    const sent = key.trim()
    try {
      return await post<T>(`/api/backups/${set.id}/restore/${path}`, { app, recovery_key: sent || null })
    } catch (e) {
      const why = e instanceof ApiError && e.code === 'conflict' ? e.detail?.encrypted : undefined
      if (why === 'key_required' || why === 'wrong_key') {
        setNeedKey(true)
        setMessage(why === 'wrong_key' ? 'That recovery key does not match this set.' : 'This set is encrypted: enter its recovery key.')
        setKey('')
      } else {
        setMessage(fieldErrors(e).recovery_key ?? (e instanceof ApiError ? e.message : 'Request failed'))
      }
      return null
    } finally {
      setBusy(false)
    }
  }
  const runPreview = async () => setPreview(await call<Preview>('preview'))
  const apply = async () => {
    const r = await call<Schemas['JobAccepted']>('apply')
    if (r) {
      setKey('')
      onStarted(r.job_id)
    }
  }
  const changeApp = (x: string) => { setApp(x); setPreview(null) }

  return (
    <dialog ref={ref} className="wide" aria-label={`Restore from ${set.id}`} onCancel={onClose}>
      <h2>{`Restore from ${set.id}`}</h2>
      <label>App
        <select value={app} onChange={(e) => changeApp(e.target.value)}>
          {apps.map((a) => <option key={a}>{a}</option>)}
        </select>
      </label>
      {needKey && (
        <label>Recovery key
          <input type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} />
        </label>
      )}
      {message && <p role="alert">{message}</p>}
      {busy && <p role="status" data-tone="neutral">Working...</p>}
      {preview && (
        <section aria-label="Restore preview">
          <p>{`Archive ${preview.archive}: checksum ${preview.sha256_ok ? 'ok' : 'FAILED'}, ${preview.size} bytes, ${preview.free} bytes free.`}</p>
          {/* The set's own flag and key id; a differing live key is the API's warning below. */}
          <p>{preview.encrypted
            ? `Encrypted with backup key ${preview.key_id ?? 'unknown'}.`
            : 'Stored unencrypted; no recovery key is needed.'}</p>
          <p>{`Excluded paths: ${preview.excluded.join(', ') || 'none'}`}</p>
          <p>{`Restarts: ${preview.restarts.join(', ') || 'none'}`}</p>
          <p>{`Rotated secrets: ${preview.rotated_secrets.join(', ') || 'none'}`}</p>
          <ul aria-label="Images">
            {Object.keys(preview.images_backup).map((c) => (
              <li key={c}>{`${c}: now ${preview.images_now[c] ?? 'none'}, backup ${preview.images_backup[c] ?? 'none'}`}</li>
            ))}
          </ul>
          {preview.warnings.map((w) => <p key={w} role="note">{w}</p>)}
        </section>
      )}
      <div className="actions row">
        <button type="button" onClick={onClose}>Cancel</button>
        <button type="button" disabled={busy || !app || (needKey && !key.trim())} onClick={() => void runPreview()}>Preview</button>
        <button type="button" disabled={busy || !preview?.sha256_ok || (needKey && !key.trim())} onClick={() => void apply()}>Apply restore</button>
      </div>
    </dialog>
  )
}
