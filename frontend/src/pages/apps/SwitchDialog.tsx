/* The switch dialog: the same preview the CLI prints for `cs switch`, then a confirm that repeats the
   preview's hash. A 409 `preview_stale` means the world moved since the preview: it is reloaded, not retried.
   The re-auth prompt is the client's. The job that the confirm queues is followed by the caller (JobView).
   the target is a new install, so a risky placement of it (a LAN port with no login, a domain with no sign-in
   in front) is a 422 until the confirm acknowledges it. The dialog never sends that unseen: the first confirm sends no
   acknowledgement, the 422's sentences are put on screen, and the next confirm (with them in view) acknowledges. */
import { useEffect, useState, type FormEvent } from 'react'
import { api, ApiError, post, type Schemas } from '../../api/client'
import { Button } from '../../components/ui/Button'
import { useModal } from '../../components/useModal'
import { DATA_LOSS } from './switchRules'

type Preview = Schemas['SwitchPreviewOut']
type Row = Record<string, unknown>

const str = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '')
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.map(str) : [])
const rows = (v: unknown): Row[] => (Array.isArray(v) ? (v as Row[]) : [])

/** The sentences of a 422 that names `app` as a risky install nobody acknowledged; empty for any other error. */
function riskOf(err: unknown, app: string): string[] {
  if (!(err instanceof ApiError) || err.code !== 'validation_error') return []
  const found = (err.detail?.messages as Record<string, Record<string, string>> | undefined)?.[app]
  return found ? Object.values(found) : []
}

function Section({ title, items }: { title: string; items: string[] }) {
  return (
    <>
      <h3>{title}</h3>
      {items.length === 0 ? <p className="muted">Nothing.</p> : <ul>{items.map((i, n) => <li key={n}>{i}</li>)}</ul>}
    </>
  )
}

export function SwitchDialog({ to, from, toName, fromName, onClose, onStarted }: {
  to: string
  from: string
  toName?: string
  fromName?: string
  onClose: () => void
  onStarted: (jobId: number) => void
}) {
  const ref = useModal()
  const [keep, setKeep] = useState('7')
  const [nonce, setNonce] = useState(0)
  const [loaded, setPreview] = useState<Preview | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const [risk, setRisk] = useState<string[]>([]) // the target's risk the server named, now on screen: the next confirm accepts it
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const days = Number(keep)
  const preview = loaded && loaded.keep_days === days ? loaded : null
  const validDays = Number.isInteger(days) && days >= 1 && days <= 365

  useEffect(() => {
    if (!validDays) return
    let live = true
    api<Preview>(`/api/apps/${to}/switch/preview?from=${encodeURIComponent(from)}&keep_days=${days}`)
      .then((p) => { if (live) { setPreview(p); setError(null) } })
      .catch((e: unknown) => { if (live) setError(e instanceof ApiError ? e.message : 'Request failed') })
    return () => { live = false }
  }, [to, from, days, validDays, nonce])

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!preview) return
    setBusy(true)
    setError(null)
    try {
      const r = await post<Schemas['JobAccepted']>(`/api/apps/${to}/switch`,
        { from, keep_days: preview.keep_days, preview_hash: preview.preview_hash, ...(risk.length > 0 ? { acknowledge: [to] } : {}) })
      onStarted(r.job_id)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'preview_stale') {
        setPreview(null) // never confirm the old hash again
        setNote('The preview changed since it was shown. It was reloaded: read it again before confirming.')
        setNonce((n) => n + 1)
      } else if (riskOf(err, to).length > 0) {
        setRisk(riskOf(err, to)) // shown below; confirming again, with it in view, acknowledges it
      } else {
        setError(err instanceof ApiError ? err.message : 'Request failed')
      }
      setBusy(false)
    }
  }

  const to_ = toName ?? to
  const from_ = fromName ?? from
  const dns = (preview?.dns ?? {}) as Row
  const gname = dns.group_name as Row | null | undefined
  const forwards = preview?.forwards ?? {}
  return (
    <dialog ref={ref} className="wide app-dialog" aria-label="Switch summary" onCancel={onClose}>
      <form onSubmit={(e) => void submit(e)}>
        <h2>{`Switch ${from_} to ${to_}`}</h2>
        <label className="field">
          Keep the old app for (days)
          <input type="number" min={1} max={365} value={keep} onChange={(e) => setKeep(e.target.value)} />
        </label>
        {!validDays && <p role="alert">Keep days must be a whole number from 1 to 365.</p>}
        {note && <p role="status" data-tone="warn">{note}</p>}
        {!preview && validDays && !error && <p>Loading the preview...</p>}
        {preview && (
          <>
            {preview.warnings.length > 0 && (
              <div role="note" aria-label="Warnings">
                <h3>Warnings</h3>
                <ul>{preview.warnings.map((w, n) => <li key={n}>{w}</li>)}</ul>
              </div>
            )}
            <Section title="Carries over" items={preview.carries} />
            <Section title="Not carried over" items={preview.drops} />
            <Section title="Files" items={preview.files.map((f) =>
              `${str(f.src)} to ${str(f.dst)} (${str(f.kind)}, ${f.required ? 'required' : 'optional'}, ${f.present ? 'present' : 'missing'})`)} />
            <Section title="Ports" items={[
              ...preview.ports.released.map((p) => `${p} released`),
              ...preview.ports.new.map((p) => `${p} new`),
              ...preview.ports.shared.map((p) => `${p} shared`),
            ]} />
            <Section title="Forwards" items={[
              ...rows(forwards.new).map((f) => `${str(f.port)}/${str(f.proto)} new: confirm it on the router`),
              ...rows(forwards.no_longer_needed).map((f) => `${str(f.port)}/${str(f.proto)} no longer needed`),
            ]} />
            <Section title="DNS" items={[
              ...(gname ? [`Group name ${str(gname.name)}`] : []),
              ...strs(dns.names_added).map((n) => `${n} added`),
              ...strs(dns.names_dropped).map((n) => `${n} dropped`),
              ...strs(dns.aliases_added).map((n) => `${n} kept as an alias`),
              ...strs(dns.aliases_kept).map((n) => `${n} alias stays`),
            ]} />
            <Section title="Links" items={preview.relinks.map((r) =>
              `${str(r.consumer)} uses ${str(r.capability)} from ${str(r.to_provides) || to_}`)} />
            <p>{`The old app is kept parked for ${preview.keep_days} days, then you finalize or roll back.`}</p>
            <p role="note">{preview.rollback_note || DATA_LOSS}</p>
          </>
        )}
        {risk.map((t, n) => <p key={n} role="status" data-tone="warn">{t}</p>)}
        {risk.length > 0 && <p className="muted">{`Confirming the switch accepts the ${risk.length === 1 ? 'warning' : 'warnings'} above.`}</p>}
        {error && <p role="alert">{error}</p>}
        <div className="actions">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={!preview || !validDays}>Confirm switch</Button>
        </div>
      </form>
    </dialog>
  )
}
