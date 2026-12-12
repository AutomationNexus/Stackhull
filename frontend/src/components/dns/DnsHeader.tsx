import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { Panel } from '../ui/Panel'
import { Segmented } from '../ui/Toolbar'
import type { DnsStatus, Mode } from './types'

const MODES: readonly (readonly [Mode, string])[] = [['off', 'Off'], ['review', 'Review'], ['auto', 'Auto']]

/** The token check reads Cloudflare, so it is mounted only while DNS is not off. */
function TokenCheck() {
  const token = useApi<{ valid: boolean; zone_found: boolean }>('/api/dns/token/verify')
  if (!token.data) return null
  return (
    <>
      <Badge tone={token.data.valid ? 'ok' : 'fail'} dot>{token.data.valid ? 'valid' : 'not valid'}</Badge>{' '}
      <Badge tone={token.data.zone_found ? 'ok' : 'fail'} dot>{token.data.zone_found ? 'zone found' : 'zone not found'}</Badge>{' '}
    </>
  )
}

/** Mode, last run, Run now and the token state; the token itself is set on Domain & certs. */
export function DnsHeader({ status, onChanged }: { status: DnsStatus; onChanged: () => void }) {
  const [asking, setAsking] = useState(false)
  const { error, run } = useAction()
  const setMode = (mode: Mode) =>
    run(async () => {
      await api('/api/settings/dns', { method: 'PUT', body: { mode } })
      setAsking(false)
      onChanged()
    })
  const pick = (m: Mode) => (m === 'auto' && status.mode !== 'auto' ? setAsking(true) : void setMode(m))
  const last = status.last_run
  const runNow = () => run(async () => { await api('/api/dns/run', { method: 'POST' }); onChanged() })
  return (
    <Panel title="Mode and run" actions={
      <Button variant="primary" disabled={status.mode === 'off'} onClick={() => void runNow()}>Run now</Button>}>
      <div className="stack">
        <Segmented label="DNS mode" value={status.mode as Mode} options={MODES} onChange={pick} />
        {status.mode === 'off' && <p className="muted">DNS is off: StackHull makes no Cloudflare call. Switch to Review to check the token, preview a plan or import the zone.</p>}
        {asking && (
          <div className="nu-confirm" role="alertdialog" aria-label="Switch to auto?">
            <p>StackHull creates and updates its own records automatically; deletes and changes to records it does not own still wait for you.</p>
            <div className="actions row">
              <Button size="sm" variant="primary" onClick={() => void setMode('auto')}>Switch to auto</Button>
              <Button size="sm" variant="ghost" onClick={() => setAsking(false)}>Cancel</Button>
            </div>
          </div>
        )}
        <p>
          Last run:{' '}
          {last ? <><Badge tone={last.status === 'ok' ? 'ok' : 'warn'} dot>{last.status}</Badge> {last.at ?? ''} {last.reason}</> : 'never'}
        </p>
        <p>
          Token:{' '}
          {status.cloudflare_configured ? <Badge tone="ok" dot>stored</Badge> : <Badge tone="warn" dot>not stored</Badge>}{' '}
          {status.cloudflare_configured && status.mode !== 'off' && <TokenCheck />}
          <Link to="/settings/domain">Set the Cloudflare token in Domain &amp; certs</Link>
        </p>
        {!status.domain_set && <p role="note">No domain is set yet. DNS needs one first.</p>}
        {error && <p role="alert">{error}</p>}
      </div>
    </Panel>
  )
}
