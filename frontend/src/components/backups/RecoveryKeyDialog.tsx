import { useState } from 'react'
import { ApiError, post } from '../../api/client'
import { Button } from '../ui/Button'
import { useModal } from '../useModal'

/** A repeated Escape closes a dialog without a cancel the page can prevent: open it again. */
function reopen(d: HTMLDialogElement | null) {
  if (!d || d.open) return
  if (typeof d.showModal === 'function') d.showModal()
  else d.setAttribute('open', '')
}

/**
 * Shows the recovery key and records that the operator saved it. The text arrives as a prop
 * from the one re-auth'd POST that fetched it; it is never read, refetched or stored again here.
 *
 * The dialog cannot be dismissed (no Escape, no backdrop) until the box is ticked *and* the ack route
 * took: the activity row it writes is what later hides the "save your key" card, so a dismissal that
 * skipped it would leave the operator warned forever or silently unacknowledged.
 */
export function RecoveryKeyDialog({ recoveryKey, onClose }: { recoveryKey: string; onClose: () => void }) {
  const ref = useModal()
  const [saved, setSaved] = useState(false)
  const [acked, setAcked] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function acknowledge() {
    setBusy(true)
    setError(null)
    try {
      await post('/api/backups/encryption/recovery-key/ack')
      setAcked(true)
      onClose()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'The acknowledgement could not be recorded')
      setBusy(false)
    }
  }

  return (
    <dialog ref={ref} aria-labelledby="rk-title"
      onCancel={(e) => {
        e.preventDefault() // Escape never drops the key without the ack
        if (saved && !busy && !acked) void acknowledge()
      }}
      onClose={() => { if (!acked) reopen(ref.current) }}>
      <h2 id="rk-title">Backup recovery key</h2>
      <p>This key is shown once. Without it an encrypted backup cannot be restored on another host.</p>
      <code aria-label="Recovery key">{recoveryKey}</code>
      <div className="actions row">
        <Button onClick={() => void navigator.clipboard?.writeText(recoveryKey)}>Copy</Button>
      </div>
      <label>
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I saved the recovery key somewhere safe
      </label>
      {error && <p role="alert">{error}</p>}
      <div className="actions">
        <Button disabled={!saved} busy={busy} onClick={() => void acknowledge()}>Close</Button>
      </div>
    </dialog>
  )
}
