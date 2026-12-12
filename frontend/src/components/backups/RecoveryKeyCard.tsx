import { type Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { Badge } from '../ui/Badge'
import { Panel } from '../ui/Panel'
import { RecoveryKeyButton } from './RecoveryKeyButton'

/**
 * "Save your recovery key": shown wherever a set may already be encrypted but the operator
 * has not acknowledged the key yet — the wizard's Review step and the dashboard.
 *
 * The server owns the visibility. `recovery_key_saved` comes from `GET /api/backups/encryption` (no key
 * value), and the card disappears only when that same GET says the ack row now names the live key id:
 * closing the dialog reloads the state instead of trusting a local flag or a storage write.
 * A host with encryption off, or with the key missing (`key_id: null`), has nothing to show here.
 */
export function RecoveryKeyCard() {
  const state = useApi<Schemas['EncryptionState']>('/api/backups/encryption')
  const s = state.data
  if (!s || !s.encrypt || s.key_id === null || s.recovery_key_saved) return null
  return (
    <Panel title="Save your recovery key" actions={<Badge tone="warn" dot>not saved</Badge>}>
      <p>
        Backups are encrypted. Without the recovery key they cannot be restored on another host, so
        save it somewhere safe before you need it.
      </p>
      <div className="actions row">
        <RecoveryKeyButton onSaved={state.reload} />
      </div>
    </Panel>
  )
}
