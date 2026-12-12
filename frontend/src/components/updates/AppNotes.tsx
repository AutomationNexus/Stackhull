import { useState } from 'react'
import { ApiError, api, type Schemas } from '../../api/client'
import { when } from '../../pages/dashboard/format'
import { Alert } from '../ui/Alert'
import { Button } from '../ui/Button'
import { NoteText } from './NoteText'

type Notes = Schemas['AppNotesOut']

/**
 * An app's own release notes for the offered move, read from its GitHub releases on request, so the
 * update can be judged inside the panel instead of on another site. Nothing leaves the host until the button
 * is pressed; the server caches the answer for six hours, so pressing it again is cheap. The move's warning is
 * shown by the summary above, not repeated here. Notes kept over a failed re-read say when they were read and
 * why the newer read failed.
 */
export function AppNotes({ app, container }: { app: string; container: string }) {
  const [notes, setNotes] = useState<Notes | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  const read = (refresh: boolean) => {
    setBusy(true)
    setFailed(null)
    const q = `/api/updates/${encodeURIComponent(app)}/notes?container=${encodeURIComponent(container)}${refresh ? '&refresh=true' : ''}`
    api<Notes>(q)
      .then(setNotes, (e: unknown) => setFailed(e instanceof ApiError ? e.message : 'Request failed'))
      .finally(() => setBusy(false))
  }
  const ready = notes?.state === 'ready'
  const older = notes?.stale ? (
    <Alert tone="warn" label="Older notes.">
      {`The newer read from GitHub failed (${notes.stale}), so this is from the notes read ${notes.read_at ? when(notes.read_at) : 'earlier'}.`}
    </Alert>
  ) : null
  const move = ready && notes.from_version && notes.to_version ? `${notes.from_version} → ${notes.to_version}` : null
  return (
    <div className="nu-notes">
      {!notes && <Button size="sm" busy={busy} disabled={busy} onClick={() => read(false)}>Read release notes</Button>}
      {failed && <p role="alert">{failed}</p>}
      {ready && (
        <>
          <p className="nu-meta muted">{`Release notes for ${move ?? 'this update'} from ${notes.source}`}</p>
          {older}
          {notes.notes.map((n) => <NoteText key={n.version} note={n} />)}
        </>
      )}
      {notes?.state === 'none' && (
        <>
          <p className="nu-meta muted">{notes.reason ?? 'No release notes cover this update.'}</p>
          {older}
        </>
      )}
      {notes?.state === 'no_offer' && <p className="nu-meta muted">No version is on offer, so there is nothing to read notes for.</p>}
      {notes?.state === 'unavailable' && (
        <p role="alert">{`The release notes could not be read: ${notes.reason ?? 'the source gave no answer'}`}</p>
      )}
      {(ready || notes?.state === 'unavailable' || (notes?.state === 'none' && notes.stale)) && (
        <div className="actions row">
          <Button size="sm" busy={busy} disabled={busy} onClick={() => read(true)}>
            {ready ? 'Check for newer notes' : 'Try again'}
          </Button>
        </div>
      )}
    </div>
  )
}
