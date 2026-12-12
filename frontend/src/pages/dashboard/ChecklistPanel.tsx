/* Setup checklist: the two things an operator should do once, hidden one by one as they are
   done, and gone when both are. 2FA comes from `/api/auth/session`; the recovery key from
   `/api/backups/encryption`, where the existing card is *placed* rather than re-implemented — the
   card owns its own visibility rule, so an unencrypted host is not told to save a key that
   does not exist. Nothing renders until both answers are in: no flash of an item that is already done. */
import { Link } from 'react-router'
import type { Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { RecoveryKeyCard } from '../../components/backups/RecoveryKeyCard'
import { Panel } from '../../components/ui/Panel'

/** Both reads refresh when the operator comes back to the dashboard. */
const REFRESH_ON_FOCUS = { focusRefresh: true } as const

export function ChecklistPanel() {
  const session = useApi<Schemas['SessionInfo']>('/api/auth/session', REFRESH_ON_FOCUS)
  const enc = useApi<Schemas['EncryptionState']>('/api/backups/encryption', REFRESH_ON_FOCUS)
  const twoFactor = session.data?.totp_enabled
  const e = enc.data
  if (twoFactor === undefined || e === undefined) return null

  // The card's own rule (RecoveryKeyCard): there is a key to save only while encryption is on and a
  // live key id exists. Without one, the item is not undone — it does not exist.
  const needsKey = e.encrypt && e.key_id !== null && !e.recovery_key_saved
  if (twoFactor && !needsKey) return null

  return (
    <>
      <Panel title="Setup checklist">
        <ul className="checks">
          {!twoFactor && (
            <li data-status="warn">
              Turn on two-factor sign-in. <Link to="/settings/auth">Open Auth</Link>
            </li>
          )}
          {needsKey && (
            <li data-status="warn">
              Save your backup recovery key. <Link to="/settings/backups">Open Backups</Link>
            </li>
          )}
        </ul>
      </Panel>
      {needsKey && <RecoveryKeyCard />}
    </>
  )
}
