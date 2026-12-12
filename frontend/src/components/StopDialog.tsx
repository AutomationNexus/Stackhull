import { useState } from 'react'
import { ApiError, post, type Schemas } from '../api/client'
import { Button } from './ui/Button'
import { useModal } from './useModal'

export type LifecycleVerb = 'stop' | 'restart'

const HEADING: Record<LifecycleVerb, string> = { stop: 'Stop', restart: 'Restart' }

/** The apps a stop or restart takes down, one sentence per non-empty list. */
export function StopDialog({ appId, name, verb, dependents, onClose, onStarted }: {
  appId: string
  name: string
  verb: LifecycleVerb
  dependents: Schemas['AppDependents']
  onClose: () => void
  onStarted: (jobId: number) => void
}) {
  const ref = useModal()
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const requiredBy = dependents.required_by
  const linkedBy = dependents.linked_by

  async function confirm() {
    setBusy(true)
    setError(null)
    try {
      onStarted((await post<Schemas['JobAccepted']>(`/api/apps/${appId}/${verb}?confirm=true`)).job_id)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Request failed')
      setBusy(false)
    }
  }

  return (
    <dialog ref={ref} className="app-dialog" aria-label={`${HEADING[verb]} ${name}`} onCancel={onClose}>
      <h2>{`${HEADING[verb]} ${name}`}</h2>
      {requiredBy.length === 0 && linkedBy.length === 0 && <p>{`${HEADING[verb]} ${name}?`}</p>}
      {requiredBy.length > 0 && <p>{`Needed by: ${requiredBy.join(', ')}`}</p>}
      {linkedBy.length > 0 && <p>{`Linked apps that lose it: ${linkedBy.join(', ')}`}</p>}
      {verb === 'restart' && (
        <p role="note">Restarting can briefly pause webhook sinks other apps feed, such as crossseed-style tools.</p>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="actions">
        <Button autoFocus onClick={onClose}>Cancel</Button>
        <Button variant={verb === 'stop' ? 'danger' : 'primary'} busy={busy} onClick={() => void confirm()}>
          {`${HEADING[verb]} ${name}`}
        </Button>
      </div>
    </dialog>
  )
}
